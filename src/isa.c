#include "ironvm.h"

#include <stdio.h>
#include <string.h>

uint64_t iron_encode(IronOpcode op, uint8_t rd, uint8_t ra, uint8_t rb, uint16_t flags, int32_t imm32) {
    uint64_t w = 0u;
    w |= ((uint64_t)((uint8_t)op) & 0xFFu) << 56u;
    w |= ((uint64_t)(rd & 0x0Fu)) << 52u;
    w |= ((uint64_t)(ra & 0x0Fu)) << 48u;
    w |= ((uint64_t)(rb & 0x0Fu)) << 44u;
    w |= ((uint64_t)(flags & 0x0FFFu)) << 32u;
    w |= (uint64_t)(uint32_t)imm32;
    return w;
}

IronOpcode iron_op(uint64_t insn) {
    return (IronOpcode)((insn >> 56u) & 0xFFu);
}

uint8_t iron_rd(uint64_t insn) {
    return (uint8_t)((insn >> 52u) & 0x0Fu);
}

uint8_t iron_ra(uint64_t insn) {
    return (uint8_t)((insn >> 48u) & 0x0Fu);
}

uint8_t iron_rb(uint64_t insn) {
    return (uint8_t)((insn >> 44u) & 0x0Fu);
}

uint16_t iron_flags(uint64_t insn) {
    return (uint16_t)((insn >> 32u) & 0x0FFFu);
}

int32_t iron_imm32(uint64_t insn) {
    uint32_t u = (uint32_t)(insn & 0xFFFFFFFFu);
    int32_t v = 0;
    memcpy(&v, &u, sizeof(v));
    return v;
}

const char *iron_opcode_name(IronOpcode op) {
    switch (op) {
        case IRON_OP_NOP:       return "NOP";
        case IRON_OP_HALT:      return "HALT";
        case IRON_OP_MOVI:      return "MOVI";
        case IRON_OP_MOV:       return "MOV";
        case IRON_OP_ADD:       return "ADD";
        case IRON_OP_SUB:       return "SUB";
        case IRON_OP_MUL:       return "MUL";
        case IRON_OP_UDIV:      return "UDIV";
        case IRON_OP_UMOD:      return "UMOD";
        case IRON_OP_AND:       return "AND";
        case IRON_OP_OR:        return "OR";
        case IRON_OP_XOR:       return "XOR";
        case IRON_OP_SHL:       return "SHL";
        case IRON_OP_SHR:       return "SHR";
        case IRON_OP_ADDI:      return "ADDI";
        case IRON_OP_LOAD8:     return "LOAD8";
        case IRON_OP_LOAD64:    return "LOAD64";
        case IRON_OP_STORE8:    return "STORE8";
        case IRON_OP_STORE64:   return "STORE64";
        case IRON_OP_JMP:       return "JMP";
        case IRON_OP_JZ:        return "JZ";
        case IRON_OP_JNZ:       return "JNZ";
        case IRON_OP_JEQ:       return "JEQ";
        case IRON_OP_JNE:       return "JNE";
        case IRON_OP_JLT:       return "JLT";
        case IRON_OP_JGE:       return "JGE";
        case IRON_OP_CALL:      return "CALL";
        case IRON_OP_RET:       return "RET";
        case IRON_OP_TAINT_SET: return "TAINT_SET";
        case IRON_OP_HOSTCALL:  return "HOSTCALL";
        default:                return "UNKNOWN";
    }
}

const char *iron_status_name(IronStatus st) {
    switch (st) {
        case IRON_OK:                   return "OK";
        case IRON_TRAP_INVALID_OP:      return "TRAP_INVALID_OP";
        case IRON_TRAP_OOB_MEMORY:      return "TRAP_OOB_MEMORY";
        case IRON_TRAP_TAINT_VIOLATION: return "TRAP_TAINT_VIOLATION";
        case IRON_TRAP_CAP_DENIED:      return "TRAP_CAP_DENIED";
        case IRON_TRAP_OUT_OF_GAS:      return "TRAP_OUT_OF_GAS";
        case IRON_TRAP_STACK_OVERFLOW:  return "TRAP_STACK_OVERFLOW";
        case IRON_TRAP_STACK_UNDERFLOW: return "TRAP_STACK_UNDERFLOW";
        case IRON_TRAP_DIV_ZERO:        return "TRAP_DIV_ZERO";
        case IRON_TRAP_BAD_PC:          return "TRAP_BAD_PC";
        case IRON_TRAP_VERIFY_FAILED:   return "TRAP_VERIFY_FAILED";
        case IRON_TRAP_AIRLOCK_REJECT:  return "TRAP_AIRLOCK_REJECT";
        default:                        return "TRAP_UNKNOWN";
    }
}

static const char *hostcall_name(int32_t id) {
    switch (id) {
        case IRON_HC_EGRESS:        return "EGRESS";
        case IRON_HC_LOG_U64:       return "LOG_U64";
        case IRON_HC_FS_WRITE:      return "FS_WRITE";
        case IRON_HC_SANITIZE_ENUM: return "SANITIZE_ENUM";
        case IRON_HC_GET_TAINT:     return "GET_TAINT";
        default:                    return "UNKNOWN_HC";
    }
}

void iron_disasm_insn(uint64_t insn, char *out, size_t out_sz) {
    if (!out || out_sz == 0u) {
        return;
    }
    IronOpcode op = iron_op(insn);
    uint8_t rd = iron_rd(insn);
    uint8_t ra = iron_ra(insn);
    uint8_t rb = iron_rb(insn);
    int32_t imm = iron_imm32(insn);

    switch (op) {
        case IRON_OP_NOP:
        case IRON_OP_HALT:
        case IRON_OP_RET:
            (void)snprintf(out, out_sz, "%s", iron_opcode_name(op));
            break;
        case IRON_OP_MOVI:
            (void)snprintf(out, out_sz, "MOVI r%u, %d", (unsigned)rd, imm);
            break;
        case IRON_OP_MOV:
            (void)snprintf(out, out_sz, "MOV r%u, r%u", (unsigned)rd, (unsigned)ra);
            break;
        case IRON_OP_ADDI:
            (void)snprintf(out, out_sz, "ADDI r%u, r%u, %d", (unsigned)rd, (unsigned)ra, imm);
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
            (void)snprintf(out, out_sz, "%s r%u, r%u, r%u",
                           iron_opcode_name(op), (unsigned)rd, (unsigned)ra, (unsigned)rb);
            break;
        case IRON_OP_LOAD8:
        case IRON_OP_LOAD64:
            if (imm < 0) {
                uint32_t mag = (uint32_t)(0u - (uint32_t)imm);
                (void)snprintf(out, out_sz, "%s r%u, [r%u - %u]",
                               iron_opcode_name(op), (unsigned)rd, (unsigned)ra, (unsigned)mag);
            } else {
                (void)snprintf(out, out_sz, "%s r%u, [r%u + %d]",
                               iron_opcode_name(op), (unsigned)rd, (unsigned)ra, imm);
            }
            break;
        case IRON_OP_STORE8:
        case IRON_OP_STORE64:
            if (imm < 0) {
                uint32_t mag = (uint32_t)(0u - (uint32_t)imm);
                (void)snprintf(out, out_sz, "%s [r%u - %u], r%u",
                               iron_opcode_name(op), (unsigned)ra, (unsigned)mag, (unsigned)rb);
            } else {
                (void)snprintf(out, out_sz, "%s [r%u + %d], r%u",
                               iron_opcode_name(op), (unsigned)ra, imm, (unsigned)rb);
            }
            break;
        case IRON_OP_JMP:
        case IRON_OP_CALL:
            (void)snprintf(out, out_sz, "%s @%d", iron_opcode_name(op), imm);
            break;
        case IRON_OP_JZ:
        case IRON_OP_JNZ:
            (void)snprintf(out, out_sz, "%s r%u, @%d", iron_opcode_name(op), (unsigned)ra, imm);
            break;
        case IRON_OP_JEQ:
        case IRON_OP_JNE:
        case IRON_OP_JLT:
        case IRON_OP_JGE:
            (void)snprintf(out, out_sz, "%s r%u, r%u, @%d",
                           iron_opcode_name(op), (unsigned)ra, (unsigned)rb, imm);
            break;
        case IRON_OP_TAINT_SET:
            (void)snprintf(out, out_sz, "TAINT_SET r%u, 0x%x", (unsigned)rd, (unsigned)(uint32_t)imm);
            break;
        case IRON_OP_HOSTCALL:
            (void)snprintf(out, out_sz, "HOSTCALL %s (%d)", hostcall_name(imm), imm);
            break;
        default:
            (void)snprintf(out, out_sz, "INVALID(0x%02x)", (unsigned)op);
            break;
    }
}
