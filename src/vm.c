#include "ironvm.h"

#include <stdio.h>
#include <string.h>

static inline bool sfi_bounds_ok(uint64_t addr, uint64_t width) {
    /* Wrap-safe unsigned Software Fault Isolation check */
    return addr <= (uint64_t)IRON_MEM_SIZE && width <= ((uint64_t)IRON_MEM_SIZE - addr);
}

static inline int32_t decode_imm32(uint64_t insn) {
    uint32_t u = (uint32_t)(insn & 0xFFFFFFFFu);
    int32_t v = 0;
    memcpy(&v, &u, sizeof(v));
    return v;
}

static inline uint8_t scan_taint_range(const uint8_t *taint_mem, uint64_t addr, uint64_t len) {
    uint64_t i = 0u;
    uint64_t acc64 = 0u;
    for (; i + 8u <= len; i += 8u) {
        uint64_t chunk = 0u;
        memcpy(&chunk, &taint_mem[addr + i], sizeof(chunk));
        acc64 |= chunk;
    }
    acc64 |= acc64 >> 32u;
    acc64 |= acc64 >> 16u;
    acc64 |= acc64 >> 8u;
    uint8_t agg = (uint8_t)(acc64 & 0xFFu);
    for (; i < len; i++) {
        agg |= taint_mem[addr + i];
    }
    return agg;
}

static IronStatus set_trap(IronVM *vm, IronStatus st, uint32_t pc, uint8_t op, uint8_t taint, const char *detail) {
    vm->status = st;
    vm->pc = pc;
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

/* Power-of-two 32-entry table allows branch-free masked indexing (op & 0x1Fu). */
static const uint8_t OPCODE_GAS_COST[32] = {
    [IRON_OP_NOP]       = 1u,
    [IRON_OP_HALT]      = 1u,
    [IRON_OP_MOVI]      = 1u,
    [IRON_OP_MOV]       = 1u,
    [IRON_OP_ADD]       = 1u,
    [IRON_OP_SUB]       = 1u,
    [IRON_OP_MUL]       = 1u,
    [IRON_OP_UDIV]      = 1u,
    [IRON_OP_UMOD]      = 1u,
    [IRON_OP_AND]       = 1u,
    [IRON_OP_OR]        = 1u,
    [IRON_OP_XOR]       = 1u,
    [IRON_OP_SHL]       = 1u,
    [IRON_OP_SHR]       = 1u,
    [IRON_OP_ADDI]      = 1u,
    [IRON_OP_LOAD8]     = 2u,
    [IRON_OP_LOAD64]    = 2u,
    [IRON_OP_STORE8]    = 2u,
    [IRON_OP_STORE64]   = 2u,
    [IRON_OP_JMP]       = 2u,
    [IRON_OP_JZ]        = 2u,
    [IRON_OP_JNZ]       = 2u,
    [IRON_OP_JEQ]       = 2u,
    [IRON_OP_JNE]       = 2u,
    [IRON_OP_JLT]       = 2u,
    [IRON_OP_JGE]       = 2u,
    [IRON_OP_CALL]      = 2u,
    [IRON_OP_RET]       = 2u,
    [IRON_OP_TAINT_SET] = 1u,
    [IRON_OP_HOSTCALL]  = 5u,
    [30]                = 1u,
    [31]                = 1u
};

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
    if (vm->sp > IRON_MAX_CALL_DEPTH ||
        vm->egress_len > IRON_EGRESS_MAX ||
        vm->log_count > IRON_LOG_MAX) {
        snap->valid = false;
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
    if (snap->sp > IRON_MAX_CALL_DEPTH ||
        snap->egress_len > IRON_EGRESS_MAX ||
        snap->log_count > IRON_LOG_MAX) {
        return false;
    }
    /* Scrub any speculative egress/log tail appended since the snapshot */
    if (vm->egress_len > snap->egress_len) {
        size_t old_len = (vm->egress_len <= IRON_EGRESS_MAX) ? vm->egress_len : IRON_EGRESS_MAX;
        memset(&vm->egress_buf[snap->egress_len], 0, old_len - snap->egress_len);
    }
    if (vm->log_count > snap->log_count) {
        size_t old_cnt = (vm->log_count <= IRON_LOG_MAX) ? vm->log_count : IRON_LOG_MAX;
        memset(&vm->log_vals[snap->log_count], 0,
               (old_cnt - snap->log_count) * sizeof(vm->log_vals[0]));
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
                return set_trap(vm, IRON_TRAP_CAP_DENIED, pc, (uint8_t)IRON_OP_HOSTCALL, vm->pc_taint,
                                "HOSTCALL EGRESS denied: missing IRON_CAP_EGRESS");
            }
            uint64_t addr = vm->regs[1];
            uint64_t len  = vm->regs[2];
            uint8_t arg_taint = (uint8_t)(vm->reg_taint[1] | vm->reg_taint[2] | vm->pc_taint);
            if (!sfi_bounds_ok(addr, len)) {
                return set_trap(vm, IRON_TRAP_OOB_MEMORY, pc, (uint8_t)IRON_OP_HOSTCALL, arg_taint,
                                "HOSTCALL EGRESS buffer out of SFI memory bounds");
            }
            uint8_t agg_taint = (uint8_t)(arg_taint | scan_taint_range(vm->taint_mem, addr, len));
            if ((agg_taint & IRON_TAINT_SECRET) != 0u) {
                return set_trap(vm, IRON_TRAP_TAINT_VIOLATION, pc, (uint8_t)IRON_OP_HOSTCALL, agg_taint,
                                "HOSTCALL EGRESS blocked: SECRET taint detected in payload, pointer, or pc_taint");
            }
            if (vm->egress_len > IRON_EGRESS_MAX ||
                len > (uint64_t)(IRON_EGRESS_MAX - vm->egress_len)) {
                return set_trap(vm, IRON_TRAP_OOB_MEMORY, pc, (uint8_t)IRON_OP_HOSTCALL, agg_taint,
                                "HOSTCALL EGRESS exceeds host capture buffer");
            }
            if (len > 0u) {
                memcpy(&vm->egress_buf[vm->egress_len], &vm->mem[addr], (size_t)len);
                vm->egress_len += (size_t)len;
            }
            vm->regs[0] = len;
            /* Preserve argument/payload/pc taint on r0 so EGRESS cannot launder UNTRUSTED lengths past Airlock */
            vm->reg_taint[0] = agg_taint;
            return IRON_OK;
        }
        case IRON_HC_LOG_U64: {
            if ((vm->capabilities & IRON_CAP_LOG) == 0u) {
                return set_trap(vm, IRON_TRAP_CAP_DENIED, pc, (uint8_t)IRON_OP_HOSTCALL, vm->pc_taint,
                                "HOSTCALL LOG_U64 denied: missing IRON_CAP_LOG");
            }
            uint8_t t = (uint8_t)(vm->reg_taint[1] | vm->pc_taint);
            if ((t & IRON_TAINT_SECRET) != 0u) {
                return set_trap(vm, IRON_TRAP_TAINT_VIOLATION, pc, (uint8_t)IRON_OP_HOSTCALL, t,
                                "HOSTCALL LOG_U64 blocked: SECRET taint detected");
            }
            if (vm->log_count >= IRON_LOG_MAX) {
                return set_trap(vm, IRON_TRAP_OOB_MEMORY, pc, (uint8_t)IRON_OP_HOSTCALL, t,
                                "HOSTCALL LOG_U64 exceeds audit log capacity");
            }
            vm->log_vals[vm->log_count++] = vm->regs[1];
            vm->regs[0] = 0u;
            vm->reg_taint[0] = vm->pc_taint;
            return IRON_OK;
        }
        case IRON_HC_FS_WRITE: {
            if ((vm->capabilities & IRON_CAP_FS_WRITE) == 0u) {
                return set_trap(vm, IRON_TRAP_CAP_DENIED, pc, (uint8_t)IRON_OP_HOSTCALL, vm->pc_taint,
                                "HOSTCALL FS_WRITE denied: missing IRON_CAP_FS_WRITE");
            }
            uint64_t addr = vm->regs[1];
            uint64_t len  = vm->regs[2];
            uint8_t arg_taint = (uint8_t)(vm->reg_taint[1] | vm->reg_taint[2] | vm->pc_taint);
            if (!sfi_bounds_ok(addr, len)) {
                return set_trap(vm, IRON_TRAP_OOB_MEMORY, pc, (uint8_t)IRON_OP_HOSTCALL, arg_taint,
                                "HOSTCALL FS_WRITE buffer out of SFI memory bounds");
            }
            uint8_t agg_taint = (uint8_t)(arg_taint | scan_taint_range(vm->taint_mem, addr, len));
            if ((agg_taint & (IRON_TAINT_SECRET | IRON_TAINT_UNTRUSTED)) != 0u) {
                return set_trap(vm, IRON_TRAP_TAINT_VIOLATION, pc, (uint8_t)IRON_OP_HOSTCALL, agg_taint,
                                "HOSTCALL FS_WRITE blocked: untrusted or secret data cannot mutate trusted FS");
            }
            vm->regs[0] = len;
            vm->reg_taint[0] = agg_taint;
            return IRON_OK;
        }
        case IRON_HC_SANITIZE_ENUM: {
            if ((vm->capabilities & IRON_CAP_AIRLOCK) == 0u) {
                return set_trap(vm, IRON_TRAP_CAP_DENIED, pc, (uint8_t)IRON_OP_HOSTCALL, vm->pc_taint,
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
                return set_trap(vm, IRON_TRAP_CAP_DENIED, pc, (uint8_t)IRON_OP_HOSTCALL, vm->pc_taint,
                                "HOSTCALL GET_TAINT denied: missing IRON_CAP_INSPECT");
            }
            uint64_t idx = vm->regs[1];
            uint8_t idx_taint = (uint8_t)(vm->reg_taint[1] | vm->pc_taint);
            if (idx >= IRON_NUM_REGS) {
                return set_trap(vm, IRON_TRAP_OOB_MEMORY, pc, (uint8_t)IRON_OP_HOSTCALL, idx_taint,
                                "HOSTCALL GET_TAINT register index out of bounds");
            }
            uint8_t inspected = vm->reg_taint[idx];
            vm->regs[0] = (uint64_t)inspected;
            /* Propagate index taint, pc_taint, and SECRET bit from inspected register to prevent DIFT oracle laundering */
            vm->reg_taint[0] = (uint8_t)(idx_taint | (inspected & IRON_TAINT_SECRET));
            return IRON_OK;
        }
        default:
            return set_trap(vm, IRON_TRAP_INVALID_OP, pc, (uint8_t)IRON_OP_HOSTCALL, vm->pc_taint,
                            "unknown hostcall ID");
    }
}

IronStatus iron_vm_exec(IronVM *vm, const IronProgram *prog) {
    if (!vm || !prog) {
        return IRON_TRAP_VERIFY_FAILED;
    }

    /* Clear any stale trap telemetry before starting or resuming execution */
    vm->status = IRON_OK;
    vm->trap_pc = 0u;
    vm->trap_opcode = 0u;
    vm->trap_taint_seen = 0u;
    vm->trap_detail[0] = '\0';

    char verr[IRON_ERR_MAX];
    if (!iron_verify(prog, verr, sizeof(verr))) {
        return set_trap(vm, IRON_TRAP_VERIFY_FAILED, 0u, 0u, vm->pc_taint, verr);
    }

    if (vm->sp > IRON_MAX_CALL_DEPTH) {
        return set_trap(vm, IRON_TRAP_STACK_OVERFLOW, vm->pc, 0u, vm->pc_taint,
                        "isolated shadow call stack pointer out of bounds");
    }
    if (vm->pc >= prog->code_len) {
        return set_trap(vm, IRON_TRAP_BAD_PC, vm->pc, 0u, vm->pc_taint,
                        "program counter out of verified code bounds");
    }

    const uint64_t *code = prog->code;
    const uint32_t code_len = prog->code_len;
    if (vm->gas_used > vm->gas_limit) {
        return set_trap(vm, IRON_TRAP_OUT_OF_GAS, vm->pc, (uint8_t)(code[vm->pc] >> 56u),
                        vm->pc_taint, "deterministic gas budget exhausted");
    }

    uint64_t *regs = vm->regs;
    uint8_t *reg_taint = vm->reg_taint;
    uint8_t *mem = vm->mem;
    uint8_t *taint_mem = vm->taint_mem;
    uint32_t *call_stack = vm->call_stack;

    uint32_t pc = vm->pc;
    uint32_t sp = vm->sp;
    uint8_t pc_taint = vm->pc_taint;
    const uint64_t gas_limit = vm->gas_limit;
    uint64_t gas_rem = gas_limit - vm->gas_used;
    uint64_t insns_executed = vm->insns_executed;

#define INSN_RD(w)  ((uint8_t)(((w) >> 52u) & 0x0Fu))
#define INSN_RA(w)  ((uint8_t)(((w) >> 48u) & 0x0Fu))
#define INSN_RB(w)  ((uint8_t)(((w) >> 44u) & 0x0Fu))
#define SYNC_VM_STATE() do { \
    vm->pc = pc; \
    vm->sp = sp; \
    vm->pc_taint = pc_taint; \
    vm->gas_used = gas_limit - gas_rem; \
    vm->insns_executed = insns_executed; \
} while (0)

    while (pc < code_len) {
        uint32_t cur_pc = pc;
        uint64_t insn = code[cur_pc];
        uint8_t op = (uint8_t)(insn >> 56u);

        uint64_t cost = (uint64_t)OPCODE_GAS_COST[op & 0x1Fu];
        if (cost > gas_rem) {
            SYNC_VM_STATE();
            return set_trap(vm, IRON_TRAP_OUT_OF_GAS, cur_pc, op, pc_taint,
                            "deterministic gas budget exhausted");
        }
        gas_rem -= cost;
        insns_executed++;
        pc = cur_pc + 1u;

        switch ((IronOpcode)op) {
            case IRON_OP_NOP:
                break;

            case IRON_OP_HALT:
                SYNC_VM_STATE();
                vm->status = IRON_OK;
                return IRON_OK;

            case IRON_OP_MOVI: {
                uint8_t rd = INSN_RD(insn);
                regs[rd] = (uint64_t)(int64_t)decode_imm32(insn);
                reg_taint[rd] = pc_taint;
                break;
            }

            case IRON_OP_MOV: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                regs[rd] = regs[ra];
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | pc_taint);
                break;
            }

            case IRON_OP_ADDI: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                regs[rd] = regs[ra] + (uint64_t)(int64_t)decode_imm32(insn);
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | pc_taint);
                break;
            }

            case IRON_OP_ADD: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                regs[rd] = regs[ra] + regs[rb];
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | reg_taint[rb] | pc_taint);
                break;
            }

            case IRON_OP_SUB: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                regs[rd] = regs[ra] - regs[rb];
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | reg_taint[rb] | pc_taint);
                break;
            }

            case IRON_OP_MUL: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                regs[rd] = regs[ra] * regs[rb];
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | reg_taint[rb] | pc_taint);
                break;
            }

            case IRON_OP_UDIV: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                if (regs[rb] == 0u) {
                    SYNC_VM_STATE();
                    return set_trap(vm, IRON_TRAP_DIV_ZERO, cur_pc, op,
                                    (uint8_t)(reg_taint[rb] | pc_taint),
                                    "unsigned division by zero");
                }
                regs[rd] = regs[ra] / regs[rb];
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | reg_taint[rb] | pc_taint);
                break;
            }

            case IRON_OP_UMOD: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                if (regs[rb] == 0u) {
                    SYNC_VM_STATE();
                    return set_trap(vm, IRON_TRAP_DIV_ZERO, cur_pc, op,
                                    (uint8_t)(reg_taint[rb] | pc_taint),
                                    "unsigned modulo by zero");
                }
                regs[rd] = regs[ra] % regs[rb];
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | reg_taint[rb] | pc_taint);
                break;
            }

            case IRON_OP_AND: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                regs[rd] = regs[ra] & regs[rb];
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | reg_taint[rb] | pc_taint);
                break;
            }

            case IRON_OP_OR: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                regs[rd] = regs[ra] | regs[rb];
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | reg_taint[rb] | pc_taint);
                break;
            }

            case IRON_OP_XOR: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                regs[rd] = regs[ra] ^ regs[rb];
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | reg_taint[rb] | pc_taint);
                break;
            }

            case IRON_OP_SHL: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                regs[rd] = regs[ra] << (regs[rb] & 63u);
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | reg_taint[rb] | pc_taint);
                break;
            }

            case IRON_OP_SHR: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                regs[rd] = regs[ra] >> (regs[rb] & 63u);
                reg_taint[rd] = (uint8_t)(reg_taint[ra] | reg_taint[rb] | pc_taint);
                break;
            }

            case IRON_OP_LOAD8: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint64_t addr = regs[ra] + (uint64_t)(int64_t)decode_imm32(insn);
                if (!sfi_bounds_ok(addr, 1u)) {
                    SYNC_VM_STATE();
                    return set_trap(vm, IRON_TRAP_OOB_MEMORY, cur_pc, op,
                                    (uint8_t)(reg_taint[ra] | pc_taint),
                                    "LOAD8 out of SFI linear memory bounds");
                }
                regs[rd] = (uint64_t)mem[addr];
                /* Pointer-taint propagation defeats S-Box lookup table laundering */
                reg_taint[rd] = (uint8_t)(taint_mem[addr] | reg_taint[ra] | pc_taint);
                break;
            }

            case IRON_OP_LOAD64: {
                uint8_t rd = INSN_RD(insn);
                uint8_t ra = INSN_RA(insn);
                uint64_t addr = regs[ra] + (uint64_t)(int64_t)decode_imm32(insn);
                if (!sfi_bounds_ok(addr, 8u)) {
                    SYNC_VM_STATE();
                    return set_trap(vm, IRON_TRAP_OOB_MEMORY, cur_pc, op,
                                    (uint8_t)(reg_taint[ra] | pc_taint),
                                    "LOAD64 out of SFI linear memory bounds (wrap-safe)");
                }
                uint64_t val =
                    ((uint64_t)mem[addr + 0u])        |
                    ((uint64_t)mem[addr + 1u] << 8u)  |
                    ((uint64_t)mem[addr + 2u] << 16u) |
                    ((uint64_t)mem[addr + 3u] << 24u) |
                    ((uint64_t)mem[addr + 4u] << 32u) |
                    ((uint64_t)mem[addr + 5u] << 40u) |
                    ((uint64_t)mem[addr + 6u] << 48u) |
                    ((uint64_t)mem[addr + 7u] << 56u);
                uint64_t mt64 = 0u;
                memcpy(&mt64, &taint_mem[addr], sizeof(mt64));
                mt64 |= mt64 >> 32u;
                mt64 |= mt64 >> 16u;
                mt64 |= mt64 >> 8u;
                regs[rd] = val;
                reg_taint[rd] = (uint8_t)((uint8_t)(mt64 & 0xFFu) | reg_taint[ra] | pc_taint);
                break;
            }

            case IRON_OP_STORE8: {
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                uint64_t addr = regs[ra] + (uint64_t)(int64_t)decode_imm32(insn);
                if (!sfi_bounds_ok(addr, 1u)) {
                    SYNC_VM_STATE();
                    return set_trap(vm, IRON_TRAP_OOB_MEMORY, cur_pc, op,
                                    (uint8_t)(reg_taint[ra] | pc_taint),
                                    "STORE8 out of SFI linear memory bounds");
                }
                if (reg_taint[ra] != 0u) {
                    /* Tainted-address store selects which memory cell changes (implicit flow) */
                    pc_taint |= (uint8_t)(reg_taint[ra] | IRON_TAINT_DERIVED);
                }
                mem[addr] = (uint8_t)(regs[rb] & 0xFFu);
                taint_mem[addr] = (uint8_t)(reg_taint[rb] | reg_taint[ra] | pc_taint);
                break;
            }

            case IRON_OP_STORE64: {
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                uint64_t addr = regs[ra] + (uint64_t)(int64_t)decode_imm32(insn);
                if (!sfi_bounds_ok(addr, 8u)) {
                    SYNC_VM_STATE();
                    return set_trap(vm, IRON_TRAP_OOB_MEMORY, cur_pc, op,
                                    (uint8_t)(reg_taint[ra] | pc_taint),
                                    "STORE64 out of SFI linear memory bounds (wrap-safe)");
                }
                if (reg_taint[ra] != 0u) {
                    /* Tainted-address store selects which memory cells change (implicit flow) */
                    pc_taint |= (uint8_t)(reg_taint[ra] | IRON_TAINT_DERIVED);
                }
                uint64_t val = regs[rb];
                mem[addr + 0u] = (uint8_t)(val & 0xFFu);
                mem[addr + 1u] = (uint8_t)((val >> 8u) & 0xFFu);
                mem[addr + 2u] = (uint8_t)((val >> 16u) & 0xFFu);
                mem[addr + 3u] = (uint8_t)((val >> 24u) & 0xFFu);
                mem[addr + 4u] = (uint8_t)((val >> 32u) & 0xFFu);
                mem[addr + 5u] = (uint8_t)((val >> 40u) & 0xFFu);
                mem[addr + 6u] = (uint8_t)((val >> 48u) & 0xFFu);
                mem[addr + 7u] = (uint8_t)((val >> 56u) & 0xFFu);
                uint8_t mt = (uint8_t)(reg_taint[rb] | reg_taint[ra] | pc_taint);
                uint64_t mt64 = (uint64_t)mt * 0x0101010101010101ULL;
                memcpy(&taint_mem[addr], &mt64, sizeof(mt64));
                break;
            }

            case IRON_OP_JMP:
                pc = (uint32_t)(insn & 0xFFFFFFFFu);
                break;

            case IRON_OP_JZ: {
                uint8_t ra = INSN_RA(insn);
                if (reg_taint[ra] != 0u) {
                    pc_taint |= (uint8_t)(reg_taint[ra] | IRON_TAINT_DERIVED);
                }
                if (regs[ra] == 0u) {
                    pc = (uint32_t)(insn & 0xFFFFFFFFu);
                }
                break;
            }

            case IRON_OP_JNZ: {
                uint8_t ra = INSN_RA(insn);
                if (reg_taint[ra] != 0u) {
                    pc_taint |= (uint8_t)(reg_taint[ra] | IRON_TAINT_DERIVED);
                }
                if (regs[ra] != 0u) {
                    pc = (uint32_t)(insn & 0xFFFFFFFFu);
                }
                break;
            }

            case IRON_OP_JEQ: {
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                uint8_t ct = (uint8_t)(reg_taint[ra] | reg_taint[rb]);
                if (ct != 0u) {
                    pc_taint |= (uint8_t)(ct | IRON_TAINT_DERIVED);
                }
                if (regs[ra] == regs[rb]) {
                    pc = (uint32_t)(insn & 0xFFFFFFFFu);
                }
                break;
            }

            case IRON_OP_JNE: {
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                uint8_t ct = (uint8_t)(reg_taint[ra] | reg_taint[rb]);
                if (ct != 0u) {
                    pc_taint |= (uint8_t)(ct | IRON_TAINT_DERIVED);
                }
                if (regs[ra] != regs[rb]) {
                    pc = (uint32_t)(insn & 0xFFFFFFFFu);
                }
                break;
            }

            case IRON_OP_JLT: {
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                uint8_t ct = (uint8_t)(reg_taint[ra] | reg_taint[rb]);
                if (ct != 0u) {
                    pc_taint |= (uint8_t)(ct | IRON_TAINT_DERIVED);
                }
                if (regs[ra] < regs[rb]) {
                    pc = (uint32_t)(insn & 0xFFFFFFFFu);
                }
                break;
            }

            case IRON_OP_JGE: {
                uint8_t ra = INSN_RA(insn);
                uint8_t rb = INSN_RB(insn);
                uint8_t ct = (uint8_t)(reg_taint[ra] | reg_taint[rb]);
                if (ct != 0u) {
                    pc_taint |= (uint8_t)(ct | IRON_TAINT_DERIVED);
                }
                if (regs[ra] >= regs[rb]) {
                    pc = (uint32_t)(insn & 0xFFFFFFFFu);
                }
                break;
            }

            case IRON_OP_CALL:
                if (sp >= IRON_MAX_CALL_DEPTH) {
                    SYNC_VM_STATE();
                    return set_trap(vm, IRON_TRAP_STACK_OVERFLOW, cur_pc, op, pc_taint,
                                    "isolated shadow call stack overflow (depth > 64)");
                }
                call_stack[sp++] = pc;
                pc = (uint32_t)(insn & 0xFFFFFFFFu);
                break;

            case IRON_OP_RET:
                if (sp == 0u) {
                    SYNC_VM_STATE();
                    return set_trap(vm, IRON_TRAP_STACK_UNDERFLOW, cur_pc, op, pc_taint,
                                    "isolated shadow call stack underflow");
                }
                {
                    uint32_t ret_pc = call_stack[--sp];
                    if (ret_pc > code_len) {
                        SYNC_VM_STATE();
                        return set_trap(vm, IRON_TRAP_BAD_PC, cur_pc, op, pc_taint,
                                        "return address out of verified code bounds");
                    }
                    pc = ret_pc;
                }
                break;

            case IRON_OP_TAINT_SET: {
                uint8_t rd = INSN_RD(insn);
                /* Monotonic security lattice: guest can only ADD taint, never clear it */
                reg_taint[rd] |= (uint8_t)(((uint32_t)(insn & 0xFFFFFFFFu) & 0x03u) | pc_taint);
                break;
            }

            case IRON_OP_HOSTCALL: {
                SYNC_VM_STATE();
                IronStatus hc_st = exec_hostcall(vm, decode_imm32(insn), cur_pc);
                if (hc_st != IRON_OK) {
                    return hc_st;
                }
                pc_taint = vm->pc_taint;
                break;
            }

            default:
                SYNC_VM_STATE();
                return set_trap(vm, IRON_TRAP_INVALID_OP, cur_pc, op, pc_taint, "illegal opcode");
        }
    }

#undef INSN_RD
#undef INSN_RA
#undef INSN_RB
#undef SYNC_VM_STATE

    vm->pc = pc;
    vm->sp = sp;
    vm->pc_taint = pc_taint;
    vm->gas_used = gas_limit - gas_rem;
    vm->insns_executed = insns_executed;
    vm->status = IRON_OK;
    return IRON_OK;
}
