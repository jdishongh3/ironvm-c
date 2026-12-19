#include "ironvm.h"

#include <stdio.h>
#include <string.h>

static bool sfi_bounds_ok(uint64_t addr, uint64_t width) {
    /* Wrap-safe unsigned Software Fault Isolation check */
    return addr <= (uint64_t)IRON_MEM_SIZE && width <= ((uint64_t)IRON_MEM_SIZE - addr);
}

static IronStatus set_trap(IronVM *vm, IronStatus st, uint32_t pc, uint8_t op, uint8_t taint, const char *detail) {
    vm->status = st;
    vm->trap_pc = pc;
    vm->trap_opcode = op;
    vm->trap_taint_seen = taint;
    if (detail) {
        (void)snprintf(vm->trap_detail, sizeof(vm->trap_detail), "%s", detail);
    } else {
        vm->trap_detail[0] = '\0';
    }
    return st;
}

static uint64_t opcode_gas_cost(IronOpcode op) {
    switch (op) {
        case IRON_OP_LOAD8:
        case IRON_OP_LOAD64:
        case IRON_OP_STORE8:
        case IRON_OP_STORE64:
        case IRON_OP_JMP:
        case IRON_OP_JZ:
        case IRON_OP_JNZ:
        case IRON_OP_JEQ:
        case IRON_OP_JNE:
        case IRON_OP_JLT:
        case IRON_OP_JGE:
        case IRON_OP_CALL:
        case IRON_OP_RET:
            return 2u;
        case IRON_OP_HOSTCALL:
            return 5u;
        default:
            return 1u;
    }
}

void iron_vm_init(IronVM *vm, uint64_t gas_limit, uint32_t capabilities) {
    if (!vm) {
        return;
    }
    memset(vm, 0, sizeof(*vm));
    vm->gas_limit = gas_limit;
    vm->capabilities = capabilities;
    vm->status = IRON_OK;
}

bool iron_vm_write_mem(IronVM *vm, uint32_t addr, const uint8_t *data, size_t len, uint8_t taint) {
    if (!vm || (!data && len > 0u)) {
        return false;
    }
    if (!sfi_bounds_ok((uint64_t)addr, (uint64_t)len)) {
        return false;
    }
    if (len > 0u) {
        memcpy(&vm->mem[addr], data, len);
        memset(&vm->taint_mem[addr], (int)taint, len);
    }
    return true;
}

void iron_snapshot_take(const IronVM *vm, IronSnapshot *snap) {
    if (!vm || !snap) {
        return;
    }
    memcpy(snap->regs, vm->regs, sizeof(vm->regs));
    memcpy(snap->reg_taint, vm->reg_taint, sizeof(vm->reg_taint));
    memcpy(snap->mem, vm->mem, sizeof(vm->mem));
    memcpy(snap->taint_mem, vm->taint_mem, sizeof(vm->taint_mem));
    snap->pc = vm->pc;
    snap->pc_taint = vm->pc_taint;
    memcpy(snap->call_stack, vm->call_stack, sizeof(vm->call_stack));
    snap->sp = vm->sp;
    snap->gas_used = vm->gas_used;
    snap->insns_executed = vm->insns_executed;
    snap->egress_len = vm->egress_len;
    snap->log_count = vm->log_count;
    snap->valid = true;
}

bool iron_snapshot_restore(IronVM *vm, const IronSnapshot *snap) {
    if (!vm || !snap || !snap->valid) {
        return false;
    }
    memcpy(vm->regs, snap->regs, sizeof(vm->regs));
    memcpy(vm->reg_taint, snap->reg_taint, sizeof(vm->reg_taint));
    memcpy(vm->mem, snap->mem, sizeof(vm->mem));
    memcpy(vm->taint_mem, snap->taint_mem, sizeof(vm->taint_mem));
    vm->pc = snap->pc;
    vm->pc_taint = snap->pc_taint;
    memcpy(vm->call_stack, snap->call_stack, sizeof(vm->call_stack));
    vm->sp = snap->sp;
    vm->gas_used = snap->gas_used;
    vm->insns_executed = snap->insns_executed;
    vm->egress_len = snap->egress_len;
    vm->log_count = snap->log_count;
    vm->status = IRON_OK;
    vm->trap_pc = 0u;
    vm->trap_opcode = 0u;
    vm->trap_taint_seen = 0u;
    vm->trap_detail[0] = '\0';
    return true;
}

static IronStatus exec_hostcall(IronVM *vm, int32_t hc_id, uint32_t pc) {
    switch ((IronHostcallId)hc_id) {
        case IRON_HC_EGRESS: {
            if ((vm->capabilities & IRON_CAP_EGRESS) == 0u) {
                return set_trap(vm, IRON_TRAP_CAP_DENIED, pc, (uint8_t)IRON_OP_HOSTCALL, 0u,
                                "HOSTCALL EGRESS denied: missing IRON_CAP_EGRESS");
            }
            uint64_t addr = vm->regs[1];
            uint64_t len  = vm->regs[2];
            if (!sfi_bounds_ok(addr, len)) {
                return set_trap(vm, IRON_TRAP_OOB_MEMORY, pc, (uint8_t)IRON_OP_HOSTCALL, 0u,
                                "HOSTCALL EGRESS buffer out of SFI memory bounds");
            }
            uint8_t agg_taint = (uint8_t)(vm->reg_taint[1] | vm->reg_taint[2] | vm->pc_taint);
            for (uint64_t i = 0u; i < len; i++) {
                agg_taint |= vm->taint_mem[addr + i];
            }
            if ((agg_taint & IRON_TAINT_SECRET) != 0u) {
                return set_trap(vm, IRON_TRAP_TAINT_VIOLATION, pc, (uint8_t)IRON_OP_HOSTCALL, agg_taint,
                                "HOSTCALL EGRESS blocked: SECRET taint detected in payload, pointer, or pc_taint");
            }
            if (len > (uint64_t)(IRON_EGRESS_MAX - vm->egress_len)) {
                return set_trap(vm, IRON_TRAP_OOB_MEMORY, pc, (uint8_t)IRON_OP_HOSTCALL, agg_taint,
                                "HOSTCALL EGRESS exceeds host capture buffer");
            }
            if (len > 0u) {
                memcpy(&vm->egress_buf[vm->egress_len], &vm->mem[addr], (size_t)len);
                vm->egress_len += (size_t)len;
            }
            vm->regs[0] = len;
            vm->reg_taint[0] = IRON_TAINT_CLEAN;
            return IRON_OK;
        }
        case IRON_HC_LOG_U64: {
            if ((vm->capabilities & IRON_CAP_LOG) == 0u) {
                return set_trap(vm, IRON_TRAP_CAP_DENIED, pc, (uint8_t)IRON_OP_HOSTCALL, 0u,
                                "HOSTCALL LOG_U64 denied: missing IRON_CAP_LOG");
            }
            uint8_t t = (uint8_t)(vm->reg_taint[1] | vm->pc_taint);
            if ((t & IRON_TAINT_SECRET) != 0u) {
                return set_trap(vm, IRON_TRAP_TAINT_VIOLATION, pc, (uint8_t)IRON_OP_HOSTCALL, t,
                                "HOSTCALL LOG_U64 blocked: SECRET taint detected");
            }
            if (vm->log_count < IRON_LOG_MAX) {
                vm->log_vals[vm->log_count++] = vm->regs[1];
            }
            vm->regs[0] = 0u;
            vm->reg_taint[0] = IRON_TAINT_CLEAN;
            return IRON_OK;
        }
        case IRON_HC_FS_WRITE: {
            if ((vm->capabilities & IRON_CAP_FS_WRITE) == 0u) {
                return set_trap(vm, IRON_TRAP_CAP_DENIED, pc, (uint8_t)IRON_OP_HOSTCALL, 0u,
                                "HOSTCALL FS_WRITE denied: missing IRON_CAP_FS_WRITE");
            }
            uint64_t addr = vm->regs[1];
            uint64_t len  = vm->regs[2];
            if (!sfi_bounds_ok(addr, len)) {
                return set_trap(vm, IRON_TRAP_OOB_MEMORY, pc, (uint8_t)IRON_OP_HOSTCALL, 0u,
                                "HOSTCALL FS_WRITE buffer out of SFI memory bounds");
            }
            uint8_t agg_taint = (uint8_t)(vm->reg_taint[1] | vm->reg_taint[2] | vm->pc_taint);
            for (uint64_t i = 0u; i < len; i++) {
                agg_taint |= vm->taint_mem[addr + i];
            }
            if ((agg_taint & (IRON_TAINT_SECRET | IRON_TAINT_UNTRUSTED)) != 0u) {
                return set_trap(vm, IRON_TRAP_TAINT_VIOLATION, pc, (uint8_t)IRON_OP_HOSTCALL, agg_taint,
                                "HOSTCALL FS_WRITE blocked: untrusted or secret data cannot mutate trusted FS");
            }
            vm->regs[0] = len;
            vm->reg_taint[0] = IRON_TAINT_CLEAN;
            return IRON_OK;
        }
        case IRON_HC_SANITIZE_ENUM: {
            if ((vm->capabilities & IRON_CAP_AIRLOCK) == 0u) {
                return set_trap(vm, IRON_TRAP_CAP_DENIED, pc, (uint8_t)IRON_OP_HOSTCALL, 0u,
                                "HOSTCALL SANITIZE_ENUM denied: missing IRON_CAP_AIRLOCK");
            }
            /* Two-Room Airlock: strips UNTRUSTED on strictly bounded enum [0..4], NEVER declassifies SECRET */
            uint8_t t = (uint8_t)(vm->reg_taint[1] | vm->pc_taint);
            if ((t & IRON_TAINT_SECRET) != 0u) {
                return set_trap(vm, IRON_TRAP_TAINT_VIOLATION, pc, (uint8_t)IRON_OP_HOSTCALL, t,
                                "HOSTCALL SANITIZE_ENUM blocked: airlock cannot declassify SECRET taint");
            }
            if (vm->regs[1] > 4u) {
                return set_trap(vm, IRON_TRAP_AIRLOCK_REJECT, pc, (uint8_t)IRON_OP_HOSTCALL, t,
                                "HOSTCALL SANITIZE_ENUM rejected out-of-range enum (> 4)");
            }
            vm->regs[0] = vm->regs[1];
            vm->reg_taint[0] = IRON_TAINT_CLEAN;
            return IRON_OK;
        }
        case IRON_HC_GET_TAINT: {
            if ((vm->capabilities & IRON_CAP_INSPECT) == 0u) {
                return set_trap(vm, IRON_TRAP_CAP_DENIED, pc, (uint8_t)IRON_OP_HOSTCALL, 0u,
                                "HOSTCALL GET_TAINT denied: missing IRON_CAP_INSPECT");
            }
            uint64_t idx = vm->regs[1];
            if (idx >= IRON_NUM_REGS) {
                return set_trap(vm, IRON_TRAP_OOB_MEMORY, pc, (uint8_t)IRON_OP_HOSTCALL, 0u,
                                "HOSTCALL GET_TAINT register index out of bounds");
            }
            vm->regs[0] = (uint64_t)vm->reg_taint[idx];
            vm->reg_taint[0] = IRON_TAINT_CLEAN;
            return IRON_OK;
        }
        default:
            return set_trap(vm, IRON_TRAP_INVALID_OP, pc, (uint8_t)IRON_OP_HOSTCALL, 0u,
                            "unknown hostcall ID");
    }
}

IronStatus iron_vm_exec(IronVM *vm, const IronProgram *prog) {
    if (!vm || !prog) {
        return IRON_TRAP_VERIFY_FAILED;
    }

    char verr[IRON_ERR_MAX];
    if (!iron_verify(prog, verr, sizeof(verr))) {
        return set_trap(vm, IRON_TRAP_VERIFY_FAILED, 0u, 0u, 0u, verr);
    }

    while (vm->pc < prog->code_len) {
        uint32_t cur_pc = vm->pc;
        uint64_t insn = prog->code[cur_pc];
        IronOpcode op = iron_op(insn);
        uint8_t rd = iron_rd(insn);
        uint8_t ra = iron_ra(insn);
        uint8_t rb = iron_rb(insn);
        int32_t imm = iron_imm32(insn);

        uint64_t cost = opcode_gas_cost(op);
        if (vm->gas_used > vm->gas_limit || cost > (vm->gas_limit - vm->gas_used)) {
            return set_trap(vm, IRON_TRAP_OUT_OF_GAS, cur_pc, (uint8_t)op, vm->pc_taint,
                            "deterministic gas budget exhausted");
        }
        vm->gas_used += cost;
        vm->insns_executed++;
        vm->pc = cur_pc + 1u;

        switch (op) {
            case IRON_OP_NOP:
                break;

            case IRON_OP_HALT:
                vm->status = IRON_OK;
                return IRON_OK;

            case IRON_OP_MOVI:
                vm->regs[rd] = (uint64_t)(int64_t)imm;
                vm->reg_taint[rd] = vm->pc_taint;
                break;

            case IRON_OP_MOV:
                vm->regs[rd] = vm->regs[ra];
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->pc_taint);
                break;

            case IRON_OP_ADDI:
                vm->regs[rd] = vm->regs[ra] + (uint64_t)(int64_t)imm;
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->pc_taint);
                break;

            case IRON_OP_ADD:
                vm->regs[rd] = vm->regs[ra] + vm->regs[rb];
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb] | vm->pc_taint);
                break;

            case IRON_OP_SUB:
                vm->regs[rd] = vm->regs[ra] - vm->regs[rb];
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb] | vm->pc_taint);
                break;

            case IRON_OP_MUL:
                vm->regs[rd] = vm->regs[ra] * vm->regs[rb];
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb] | vm->pc_taint);
                break;

            case IRON_OP_UDIV:
                if (vm->regs[rb] == 0u) {
                    return set_trap(vm, IRON_TRAP_DIV_ZERO, cur_pc, (uint8_t)op, vm->reg_taint[rb],
                                    "unsigned division by zero");
                }
                vm->regs[rd] = vm->regs[ra] / vm->regs[rb];
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb] | vm->pc_taint);
                break;

            case IRON_OP_UMOD:
                if (vm->regs[rb] == 0u) {
                    return set_trap(vm, IRON_TRAP_DIV_ZERO, cur_pc, (uint8_t)op, vm->reg_taint[rb],
                                    "unsigned modulo by zero");
                }
                vm->regs[rd] = vm->regs[ra] % vm->regs[rb];
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb] | vm->pc_taint);
                break;

            case IRON_OP_AND:
                vm->regs[rd] = vm->regs[ra] & vm->regs[rb];
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb] | vm->pc_taint);
                break;

            case IRON_OP_OR:
                vm->regs[rd] = vm->regs[ra] | vm->regs[rb];
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb] | vm->pc_taint);
                break;

            case IRON_OP_XOR:
                vm->regs[rd] = vm->regs[ra] ^ vm->regs[rb];
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb] | vm->pc_taint);
                break;

            case IRON_OP_SHL:
                vm->regs[rd] = vm->regs[ra] << (vm->regs[rb] & 63u);
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb] | vm->pc_taint);
                break;

            case IRON_OP_SHR:
                vm->regs[rd] = vm->regs[ra] >> (vm->regs[rb] & 63u);
                vm->reg_taint[rd] = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb] | vm->pc_taint);
                break;

            case IRON_OP_LOAD8: {
                uint64_t addr = vm->regs[ra] + (uint64_t)(int64_t)imm;
                if (!sfi_bounds_ok(addr, 1u)) {
                    return set_trap(vm, IRON_TRAP_OOB_MEMORY, cur_pc, (uint8_t)op, vm->reg_taint[ra],
                                    "LOAD8 out of SFI linear memory bounds");
                }
                vm->regs[rd] = (uint64_t)vm->mem[addr];
                /* Pointer-taint propagation defeats S-Box lookup table laundering */
                vm->reg_taint[rd] = (uint8_t)(vm->taint_mem[addr] | vm->reg_taint[ra] | vm->pc_taint);
                break;
            }

            case IRON_OP_LOAD64: {
                uint64_t addr = vm->regs[ra] + (uint64_t)(int64_t)imm;
                if (!sfi_bounds_ok(addr, 8u)) {
                    return set_trap(vm, IRON_TRAP_OOB_MEMORY, cur_pc, (uint8_t)op, vm->reg_taint[ra],
                                    "LOAD64 out of SFI linear memory bounds (wrap-safe)");
                }
                uint64_t val = 0u;
                uint8_t mt = 0u;
                for (uint32_t i = 0u; i < 8u; i++) {
                    val |= ((uint64_t)vm->mem[addr + i]) << (i * 8u);
                    mt |= vm->taint_mem[addr + i];
                }
                vm->regs[rd] = val;
                vm->reg_taint[rd] = (uint8_t)(mt | vm->reg_taint[ra] | vm->pc_taint);
                break;
            }

            case IRON_OP_STORE8: {
                uint64_t addr = vm->regs[ra] + (uint64_t)(int64_t)imm;
                if (!sfi_bounds_ok(addr, 1u)) {
                    return set_trap(vm, IRON_TRAP_OOB_MEMORY, cur_pc, (uint8_t)op, vm->reg_taint[ra],
                                    "STORE8 out of SFI linear memory bounds");
                }
                vm->mem[addr] = (uint8_t)(vm->regs[rb] & 0xFFu);
                vm->taint_mem[addr] = (uint8_t)(vm->reg_taint[rb] | vm->reg_taint[ra] | vm->pc_taint);
                break;
            }

            case IRON_OP_STORE64: {
                uint64_t addr = vm->regs[ra] + (uint64_t)(int64_t)imm;
                if (!sfi_bounds_ok(addr, 8u)) {
                    return set_trap(vm, IRON_TRAP_OOB_MEMORY, cur_pc, (uint8_t)op, vm->reg_taint[ra],
                                    "STORE64 out of SFI linear memory bounds (wrap-safe)");
                }
                uint64_t val = vm->regs[rb];
                uint8_t mt = (uint8_t)(vm->reg_taint[rb] | vm->reg_taint[ra] | vm->pc_taint);
                for (uint32_t i = 0u; i < 8u; i++) {
                    vm->mem[addr + i] = (uint8_t)((val >> (i * 8u)) & 0xFFu);
                    vm->taint_mem[addr + i] = mt;
                }
                break;
            }

            case IRON_OP_JMP:
                vm->pc = (uint32_t)imm;
                break;

            case IRON_OP_JZ:
                if (vm->reg_taint[ra] != 0u) {
                    vm->pc_taint |= (uint8_t)(vm->reg_taint[ra] | IRON_TAINT_DERIVED);
                }
                if (vm->regs[ra] == 0u) {
                    vm->pc = (uint32_t)imm;
                }
                break;

            case IRON_OP_JNZ:
                if (vm->reg_taint[ra] != 0u) {
                    vm->pc_taint |= (uint8_t)(vm->reg_taint[ra] | IRON_TAINT_DERIVED);
                }
                if (vm->regs[ra] != 0u) {
                    vm->pc = (uint32_t)imm;
                }
                break;

            case IRON_OP_JEQ: {
                uint8_t ct = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb]);
                if (ct != 0u) {
                    vm->pc_taint |= (uint8_t)(ct | IRON_TAINT_DERIVED);
                }
                if (vm->regs[ra] == vm->regs[rb]) {
                    vm->pc = (uint32_t)imm;
                }
                break;
            }

            case IRON_OP_JNE: {
                uint8_t ct = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb]);
                if (ct != 0u) {
                    vm->pc_taint |= (uint8_t)(ct | IRON_TAINT_DERIVED);
                }
                if (vm->regs[ra] != vm->regs[rb]) {
                    vm->pc = (uint32_t)imm;
                }
                break;
            }

            case IRON_OP_JLT: {
                uint8_t ct = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb]);
                if (ct != 0u) {
                    vm->pc_taint |= (uint8_t)(ct | IRON_TAINT_DERIVED);
                }
                if (vm->regs[ra] < vm->regs[rb]) {
                    vm->pc = (uint32_t)imm;
                }
                break;
            }

            case IRON_OP_JGE: {
                uint8_t ct = (uint8_t)(vm->reg_taint[ra] | vm->reg_taint[rb]);
                if (ct != 0u) {
                    vm->pc_taint |= (uint8_t)(ct | IRON_TAINT_DERIVED);
                }
                if (vm->regs[ra] >= vm->regs[rb]) {
                    vm->pc = (uint32_t)imm;
                }
                break;
            }

            case IRON_OP_CALL:
                if (vm->sp >= IRON_MAX_CALL_DEPTH) {
                    return set_trap(vm, IRON_TRAP_STACK_OVERFLOW, cur_pc, (uint8_t)op, vm->pc_taint,
                                    "isolated shadow call stack overflow (depth > 64)");
                }
                vm->call_stack[vm->sp++] = vm->pc;
                vm->pc = (uint32_t)imm;
                break;

            case IRON_OP_RET:
                if (vm->sp == 0u) {
                    return set_trap(vm, IRON_TRAP_STACK_UNDERFLOW, cur_pc, (uint8_t)op, vm->pc_taint,
                                    "isolated shadow call stack underflow");
                }
                vm->pc = vm->call_stack[--vm->sp];
                break;

            case IRON_OP_TAINT_SET:
                /* Monotonic security lattice: guest can only ADD taint, never clear it */
                vm->reg_taint[rd] |= (uint8_t)((uint32_t)imm & 0x03u);
                break;

            case IRON_OP_HOSTCALL: {
                IronStatus hc_st = exec_hostcall(vm, imm, cur_pc);
                if (hc_st != IRON_OK) {
                    return hc_st;
                }
                break;
            }

            default:
                return set_trap(vm, IRON_TRAP_INVALID_OP, cur_pc, (uint8_t)op, 0u, "illegal opcode");
        }
    }

    vm->status = IRON_OK;
    return IRON_OK;
}
