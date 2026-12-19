#include "ironvm.h"

#include <stdio.h>

static void v_err(char *buf, size_t sz, uint32_t pc, const char *msg) {
    if (buf && sz > 0u) {
        (void)snprintf(buf, sz, "verify@pc=%u: %s", (unsigned)pc, msg);
    }
}

bool iron_verify(const IronProgram *prog, char *err_buf, size_t err_sz) {
    if (!prog) {
        v_err(err_buf, err_sz, 0u, "null program");
        return false;
    }
    if (prog->code_len == 0u || prog->code_len > IRON_MAX_CODE) {
        v_err(err_buf, err_sz, 0u, "code length out of bounds (1..4096)");
        return false;
    }

    for (uint32_t pc = 0u; pc < prog->code_len; pc++) {
        uint64_t insn = prog->code[pc];
        IronOpcode op = iron_op(insn);
        uint16_t flags = iron_flags(insn);
        int32_t imm = iron_imm32(insn);

        if ((unsigned)op >= (unsigned)IRON_OP_MAX) {
            v_err(err_buf, err_sz, pc, "illegal opcode");
            return false;
        }
        if (flags != 0u) {
            v_err(err_buf, err_sz, pc, "non-zero reserved instruction flags");
            return false;
        }

        switch (op) {
            case IRON_OP_JMP:
            case IRON_OP_JZ:
            case IRON_OP_JNZ:
            case IRON_OP_JEQ:
            case IRON_OP_JNE:
            case IRON_OP_JLT:
            case IRON_OP_JGE:
            case IRON_OP_CALL:
                if (imm < 0 || (uint32_t)imm >= prog->code_len) {
                    v_err(err_buf, err_sz, pc, "branch/call target out of verified code bounds");
                    return false;
                }
                break;
            case IRON_OP_HOSTCALL:
                if (imm < (int32_t)IRON_HC_EGRESS || imm > (int32_t)IRON_HC_GET_TAINT) {
                    v_err(err_buf, err_sz, pc, "unknown hostcall identifier");
                    return false;
                }
                break;
            case IRON_OP_TAINT_SET:
                if (imm < 0 || (imm & ~0x03) != 0) {
                    v_err(err_buf, err_sz, pc, "invalid taint mask (allowed: UNTRUSTED=1, SECRET=2)");
                    return false;
                }
                break;
            default:
                break;
        }
    }

    return true;
}
