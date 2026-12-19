#include "ironvm.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASM_MAX_LABELS 256u
#define ASM_MAX_LINE   256u

typedef struct {
    char     name[64];
    uint32_t pc;
} AsmLabel;

static void set_err(char *buf, size_t sz, uint32_t line_no, const char *msg) {
    if (buf && sz > 0u) {
        (void)snprintf(buf, sz, "line %u: %s", (unsigned)line_no, msg);
    }
}

static bool streq_ci(const char *a, const char *b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static char *trim_inplace(char *s) {
    while (*s && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0u && isspace((unsigned char)s[len - 1u])) {
        s[--len] = '\0';
    }
    return s;
}

static void strip_comment(char *s) {
    for (size_t i = 0u; s[i] != '\0'; i++) {
        if (s[i] == ';' || s[i] == '#') {
            s[i] = '\0';
            return;
        }
    }
}

static bool parse_reg(const char *tok, uint8_t *out) {
    if (!tok || (tok[0] != 'r' && tok[0] != 'R') || tok[1] == '\0') {
        return false;
    }
    char *end = NULL;
    unsigned long v = strtoul(tok + 1, &end, 10);
    if (!end || *end != '\0' || v >= IRON_NUM_REGS) {
        return false;
    }
    *out = (uint8_t)v;
    return true;
}

static bool parse_imm32(const char *tok, int32_t *out) {
    if (!tok || tok[0] == '\0') {
        return false;
    }
    if (streq_ci(tok, "EGRESS"))        { *out = (int32_t)IRON_HC_EGRESS; return true; }
    if (streq_ci(tok, "LOG_U64"))       { *out = (int32_t)IRON_HC_LOG_U64; return true; }
    if (streq_ci(tok, "FS_WRITE"))      { *out = (int32_t)IRON_HC_FS_WRITE; return true; }
    if (streq_ci(tok, "SANITIZE_ENUM")) { *out = (int32_t)IRON_HC_SANITIZE_ENUM; return true; }
    if (streq_ci(tok, "GET_TAINT"))     { *out = (int32_t)IRON_HC_GET_TAINT; return true; }
    if (streq_ci(tok, "UNTRUSTED"))     { *out = (int32_t)IRON_TAINT_UNTRUSTED; return true; }
    if (streq_ci(tok, "SECRET"))        { *out = (int32_t)IRON_TAINT_SECRET; return true; }

    char *end = NULL;
    if (tok[0] == '-') {
        long long v = strtoll(tok, &end, 0);
        if (!end || *end != '\0') {
            return false;
        }
        *out = (int32_t)v;
        return true;
    }
    unsigned long long uv = strtoull(tok, &end, 0);
    if (!end || *end != '\0') {
        return false;
    }
    *out = (int32_t)(uint32_t)uv;
    return true;
}

static bool parse_target(const char *tok, const AsmLabel *labels, size_t nlabels, int32_t *out) {
    if (!tok || tok[0] == '\0') {
        return false;
    }
    if (tok[0] == '@') {
        return parse_imm32(tok + 1, out);
    }
    for (size_t i = 0u; i < nlabels; i++) {
        if (strcmp(tok, labels[i].name) == 0) {
            *out = (int32_t)labels[i].pc;
            return true;
        }
    }
    return parse_imm32(tok, out);
}

/* Parse memory operand "[rA]" or "[rA + imm]" or "[rA - imm]" */
static bool parse_mem_operand(const char *tok, uint8_t *ra, int32_t *imm) {
    size_t len = strlen(tok);
    if (len < 4u || tok[0] != '[' || tok[len - 1u] != ']') {
        return false;
    }
    char inner[64];
    if (len - 2u >= sizeof(inner)) {
        return false;
    }
    memcpy(inner, tok + 1, len - 2u);
    inner[len - 2u] = '\0';

    char *plus = strchr(inner, '+');
    char *minus = strchr(inner, '-');
    char *op_pos = plus ? plus : minus;

    if (!op_pos) {
        char *rstr = trim_inplace(inner);
        *imm = 0;
        return parse_reg(rstr, ra);
    }

    char sign = *op_pos;
    *op_pos = '\0';
    char *rstr = trim_inplace(inner);
    char *istr = trim_inplace(op_pos + 1);
    if (!parse_reg(rstr, ra)) {
        return false;
    }
    int32_t v = 0;
    if (!parse_imm32(istr, &v)) {
        return false;
    }
    *imm = (sign == '-') ? -v : v;
    return true;
}

/* Split operand string by commas while respecting bracketed "[r1 + 8]" groups */
static size_t split_operands(char *ops, char *out_toks[4]) {
    size_t count = 0u;
    char *p = ops;
    while (*p && count < 4u) {
        while (*p && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        char *start = p;
        int bracket = 0;
        while (*p) {
            if (*p == '[') {
                bracket++;
            } else if (*p == ']') {
                bracket--;
            } else if (*p == ',' && bracket == 0) {
                *p = '\0';
                p++;
                break;
            }
            p++;
        }
        out_toks[count++] = trim_inplace(start);
    }
    return count;
}

static bool lookup_opcode(const char *mnem, IronOpcode *out) {
    for (int i = 0; i < (int)IRON_OP_MAX; i++) {
        if (streq_ci(mnem, iron_opcode_name((IronOpcode)i))) {
            *out = (IronOpcode)i;
            return true;
        }
    }
    return false;
}

bool iron_asm_compile(const char *source, IronProgram *prog, char *err_buf, size_t err_sz) {
    if (!source || !prog) {
        set_err(err_buf, err_sz, 0u, "null source or program pointer");
        return false;
    }
    memset(prog, 0, sizeof(*prog));

    AsmLabel labels[ASM_MAX_LABELS];
    size_t nlabels = 0u;

    /* Pass 1: Collect label PCs */
    {
        const char *cur = source;
        uint32_t pc = 0u;
        uint32_t line_no = 0u;
        while (*cur) {
            line_no++;
            char line[ASM_MAX_LINE];
            size_t li = 0u;
            while (*cur && *cur != '\n' && li + 1u < sizeof(line)) {
                line[li++] = *cur++;
            }
            while (*cur && *cur != '\n') {
                cur++;
            }
            if (*cur == '\n') {
                cur++;
            }
            line[li] = '\0';
            strip_comment(line);
            char *s = trim_inplace(line);
            if (*s == '\0') {
                continue;
            }
            char *colon = strchr(s, ':');
            if (colon) {
                *colon = '\0';
                char *lbl = trim_inplace(s);
                if (nlabels >= ASM_MAX_LABELS || strlen(lbl) >= sizeof(labels[0].name) || lbl[0] == '\0') {
                    set_err(err_buf, err_sz, line_no, "invalid or too many labels");
                    return false;
                }
                strcpy(labels[nlabels].name, lbl);
                labels[nlabels].pc = pc;
                nlabels++;
                s = trim_inplace(colon + 1);
                if (*s == '\0') {
                    continue;
                }
            }
            pc++;
        }
    }

    /* Pass 2: Assemble instructions */
    const char *cur = source;
    uint32_t line_no = 0u;
    while (*cur) {
        line_no++;
        char line[ASM_MAX_LINE];
        size_t li = 0u;
        while (*cur && *cur != '\n' && li + 1u < sizeof(line)) {
            line[li++] = *cur++;
        }
        while (*cur && *cur != '\n') {
            cur++;
        }
        if (*cur == '\n') {
            cur++;
        }
        line[li] = '\0';
        strip_comment(line);
        char *s = trim_inplace(line);
        if (*s == '\0') {
            continue;
        }
        char *colon = strchr(s, ':');
        if (colon) {
            s = trim_inplace(colon + 1);
            if (*s == '\0') {
                continue;
            }
        }
        if (prog->code_len >= IRON_MAX_CODE) {
            set_err(err_buf, err_sz, line_no, "program exceeds IRON_MAX_CODE");
            return false;
        }

        /* Extract mnemonic */
        char *sp = s;
        while (*sp && !isspace((unsigned char)*sp)) {
            sp++;
        }
        char *ops_str = sp;
        if (*sp) {
            *sp = '\0';
            ops_str = trim_inplace(sp + 1);
        }

        IronOpcode op = IRON_OP_NOP;
        if (!lookup_opcode(s, &op)) {
            set_err(err_buf, err_sz, line_no, "unknown mnemonic");
            return false;
        }

        char *toks[4] = {NULL, NULL, NULL, NULL};
        size_t ntoks = split_operands(ops_str, toks);
        uint8_t rd = 0u, ra = 0u, rb = 0u;
        int32_t imm = 0;
        bool ok = false;

        switch (op) {
            case IRON_OP_NOP:
            case IRON_OP_HALT:
            case IRON_OP_RET:
                ok = (ntoks == 0u);
                break;
            case IRON_OP_MOVI:
            case IRON_OP_TAINT_SET:
                ok = (ntoks == 2u && parse_reg(toks[0], &rd) && parse_imm32(toks[1], &imm));
                break;
            case IRON_OP_MOV:
                ok = (ntoks == 2u && parse_reg(toks[0], &rd) && parse_reg(toks[1], &ra));
                break;
            case IRON_OP_ADDI:
                ok = (ntoks == 3u && parse_reg(toks[0], &rd) && parse_reg(toks[1], &ra) && parse_imm32(toks[2], &imm));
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
                ok = (ntoks == 3u && parse_reg(toks[0], &rd) && parse_reg(toks[1], &ra) && parse_reg(toks[2], &rb));
                break;
            case IRON_OP_LOAD8:
            case IRON_OP_LOAD64:
                ok = (ntoks == 2u && parse_reg(toks[0], &rd) && parse_mem_operand(toks[1], &ra, &imm));
                break;
            case IRON_OP_STORE8:
            case IRON_OP_STORE64:
                ok = (ntoks == 2u && parse_mem_operand(toks[0], &ra, &imm) && parse_reg(toks[1], &rb));
                break;
            case IRON_OP_JMP:
            case IRON_OP_CALL:
                ok = (ntoks == 1u && parse_target(toks[0], labels, nlabels, &imm));
                break;
            case IRON_OP_JZ:
            case IRON_OP_JNZ:
                ok = (ntoks == 2u && parse_reg(toks[0], &ra) && parse_target(toks[1], labels, nlabels, &imm));
                break;
            case IRON_OP_JEQ:
            case IRON_OP_JNE:
            case IRON_OP_JLT:
            case IRON_OP_JGE:
                ok = (ntoks == 3u && parse_reg(toks[0], &ra) && parse_reg(toks[1], &rb) && parse_target(toks[2], labels, nlabels, &imm));
                break;
            case IRON_OP_HOSTCALL:
                ok = (ntoks == 1u && parse_imm32(toks[0], &imm));
                break;
            default:
                ok = false;
                break;
        }

        if (!ok) {
            set_err(err_buf, err_sz, line_no, "invalid operands for instruction");
            return false;
        }

        prog->code[prog->code_len++] = iron_encode(op, rd, ra, rb, 0u, imm);
    }

    if (prog->code_len == 0u) {
        set_err(err_buf, err_sz, 0u, "empty program");
        return false;
    }
    return true;
}
