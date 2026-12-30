#include "ironvm.h"

#include <stdio.h>
#include <string.h>

static void v_err(char *buf, size_t sz, uint32_t pc, const char *msg) {
    if (buf && sz > 0u) {
        (void)snprintf(buf, sz, "verify@pc=%u: %s", (unsigned)pc, msg);
    }
}

static inline int32_t decode_imm32(uint64_t insn) {
    uint32_t u = (uint32_t)(insn & 0xFFFFFFFFu);
    int32_t v = 0;
    memcpy(&v, &u, sizeof(v));
    return v;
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
        uint8_t op_raw = (uint8_t)((insn >> 56u) & 0xFFu);
        uint8_t rd = (uint8_t)((insn >> 52u) & 0x0Fu);
        uint8_t ra = (uint8_t)((insn >> 48u) & 0x0Fu);
        uint8_t rb = (uint8_t)((insn >> 44u) & 0x0Fu);
        uint16_t flags = (uint16_t)((insn >> 32u) & 0x0FFFu);
        uint32_t imm_u = (uint32_t)(insn & 0xFFFFFFFFu);
        int32_t imm = decode_imm32(insn);

        if (op_raw >= (uint8_t)IRON_OP_MAX) {
            v_err(err_buf, err_sz, pc, "illegal opcode");
            return false;
        }
        if (flags != 0u) {
            v_err(err_buf, err_sz, pc, "non-zero reserved instruction flags");
            return false;
        }

        switch ((IronOpcode)op_raw) {
            case IRON_OP_NOP:
            case IRON_OP_HALT:
            case IRON_OP_RET:
                if (rd != 0u || ra != 0u || rb != 0u || imm_u != 0u) {
                    v_err(err_buf, err_sz, pc, "non-zero unused operand field");
                    return false;
                }
                break;
            case IRON_OP_MOVI:
                if (ra != 0u || rb != 0u) {
                    v_err(err_buf, err_sz, pc, "non-zero unused operand field");
                    return false;
                }
                break;
            case IRON_OP_MOV:
                if (rb != 0u || imm_u != 0u) {
                    v_err(err_buf, err_sz, pc, "non-zero unused operand field");
                    return false;
                }
                break;
            case IRON_OP_ADDI:
            case IRON_OP_LOAD8:
            case IRON_OP_LOAD64:
                if (rb != 0u) {
                    v_err(err_buf, err_sz, pc, "non-zero unused operand field");
                    return false;
                }
                break;
            case IRON_OP_ADD:
            case IRON_OP_SUB:
            case IRON_OP_MUL:
            case IRON_OP_UDIV:
            case IRON_OP_UMOD:
            case IRON_OP_AND:
            case IRON_OP_OR:
            case IRON_OP_XOR:
            case IRON_OP_SHL:
            case IRON_OP_SHR:
                if (imm_u != 0u) {
                    v_err(err_buf, err_sz, pc, "non-zero unused immediate field");
                    return false;
                }
                break;
            case IRON_OP_STORE8:
            case IRON_OP_STORE64:
                if (rd != 0u) {
                    v_err(err_buf, err_sz, pc, "non-zero unused operand field");
                    return false;
                }
                break;
            case IRON_OP_JMP:
            case IRON_OP_CALL:
                if (rd != 0u || ra != 0u || rb != 0u) {
                    v_err(err_buf, err_sz, pc, "non-zero unused operand field");
                    return false;
                }
                if (imm < 0 || (uint32_t)imm >= prog->code_len) {
                    v_err(err_buf, err_sz, pc, "branch/call target out of verified code bounds");
                    return false;
                }
                break;
            case IRON_OP_JZ:
            case IRON_OP_JNZ:
                if (rd != 0u || rb != 0u) {
                    v_err(err_buf, err_sz, pc, "non-zero unused operand field");
                    return false;
                }
                if (imm < 0 || (uint32_t)imm >= prog->code_len) {
                    v_err(err_buf, err_sz, pc, "branch/call target out of verified code bounds");
                    return false;
                }
                break;
            case IRON_OP_JEQ:
            case IRON_OP_JNE:
            case IRON_OP_JLT:
            case IRON_OP_JGE:
                if (rd != 0u) {
                    v_err(err_buf, err_sz, pc, "non-zero unused operand field");
                    return false;
                }
                if (imm < 0 || (uint32_t)imm >= prog->code_len) {
                    v_err(err_buf, err_sz, pc, "branch/call target out of verified code bounds");
                    return false;
                }
                break;
            case IRON_OP_HOSTCALL:
                if (rd != 0u || ra != 0u || rb != 0u) {
                    v_err(err_buf, err_sz, pc, "non-zero unused operand field");
                    return false;
                }
                if (imm < (int32_t)IRON_HC_EGRESS || imm > (int32_t)IRON_HC_GET_TAINT) {
                    v_err(err_buf, err_sz, pc, "unknown hostcall identifier");
                    return false;
                }
                break;
            case IRON_OP_TAINT_SET:
                if (ra != 0u || rb != 0u) {
                    v_err(err_buf, err_sz, pc, "non-zero unused operand field");
                    return false;
                }
                if (imm < 0 || (imm & ~0x03) != 0) {
                    v_err(err_buf, err_sz, pc, "invalid taint mask (allowed: UNTRUSTED=1, SECRET=2)");
                    return false;
                }
                break;
            default:
                v_err(err_buf, err_sz, pc, "illegal opcode");
                return false;
        }
    }

    return true;
}
