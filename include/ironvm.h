#ifndef IRONVM_H
#define IRONVM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * IronVM Architectural Constants
 * ============================================================================ */
#define IRON_VERSION_STR     "1.0.0"
#define IRON_NUM_REGS        16u
#define IRON_MEM_SIZE        65536u   /* 64 KiB sandboxed linear RAM */
#define IRON_MAX_CODE        4096u    /* Max 4096 64-bit instructions */
#define IRON_MAX_CALL_DEPTH  64u      /* Isolated hardware return stack depth */
#define IRON_EGRESS_MAX      4096u    /* Captured host egress buffer */
#define IRON_LOG_MAX         64u      /* Captured audit log entries */
#define IRON_ERR_MAX         256u

/* ============================================================================
 * Dynamic Information-Flow Tracking (DIFT) Taint Lattice Bitmasks
 * ============================================================================ */
#define IRON_TAINT_CLEAN     ((uint8_t)0x00u)
#define IRON_TAINT_UNTRUSTED ((uint8_t)0x01u) /* External untrusted data (Room 1) */
#define IRON_TAINT_SECRET    ((uint8_t)0x02u) /* Confidential secret material */
#define IRON_TAINT_DERIVED   ((uint8_t)0x04u) /* Implicit control-flow derived bit */

/* ============================================================================
 * Least-Privilege Hostcall Capability Bitmasks
 * ============================================================================ */
#define IRON_CAP_NONE        ((uint32_t)0x00u)
#define IRON_CAP_EGRESS      ((uint32_t)0x01u)
#define IRON_CAP_LOG         ((uint32_t)0x02u)
#define IRON_CAP_FS_WRITE    ((uint32_t)0x04u)
#define IRON_CAP_AIRLOCK     ((uint32_t)0x08u)
#define IRON_CAP_INSPECT     ((uint32_t)0x10u)
#define IRON_CAP_ALL         ((uint32_t)0x1Fu)

/* ============================================================================
 * Hostcall Identifiers
 * ============================================================================ */
typedef enum {
    IRON_HC_EGRESS        = 1, /* r1=addr, r2=len -> emit clean data (forbids SECRET) */
    IRON_HC_LOG_U64       = 2, /* r1=val -> log integer (forbids SECRET) */
    IRON_HC_FS_WRITE      = 3, /* r1=addr, r2=len -> write trusted file (forbids SECRET|UNTRUSTED) */
    IRON_HC_SANITIZE_ENUM = 4, /* r1=val -> Room-1 airlock [0..4] (forbids SECRET, strips UNTRUSTED) */
    IRON_HC_GET_TAINT     = 5  /* r1=reg_idx (0..15) -> returns taint bitmask in r0 */
} IronHostcallId;

/* ============================================================================
 * IronISA v1 Fixed-Width 64-Bit RISC Opcodes
 *   [63:56] op   [55:52] rd   [51:48] ra   [47:44] rb   [43:32] flags   [31:0] imm32
 * ============================================================================ */
typedef enum {
    IRON_OP_NOP       = 0x00,
    IRON_OP_HALT      = 0x01,
    IRON_OP_MOVI      = 0x02,
    IRON_OP_MOV       = 0x03,
    IRON_OP_ADD       = 0x04,
    IRON_OP_SUB       = 0x05,
    IRON_OP_MUL       = 0x06,
    IRON_OP_UDIV      = 0x07,
    IRON_OP_UMOD      = 0x08,
    IRON_OP_AND       = 0x09,
    IRON_OP_OR        = 0x0A,
    IRON_OP_XOR       = 0x0B,
    IRON_OP_SHL       = 0x0C,
    IRON_OP_SHR       = 0x0D,
    IRON_OP_ADDI      = 0x0E,
    IRON_OP_LOAD8     = 0x0F,
    IRON_OP_LOAD64    = 0x10,
    IRON_OP_STORE8    = 0x11,
    IRON_OP_STORE64   = 0x12,
    IRON_OP_JMP       = 0x13,
    IRON_OP_JZ        = 0x14,
    IRON_OP_JNZ       = 0x15,
    IRON_OP_JEQ       = 0x16,
    IRON_OP_JNE       = 0x17,
    IRON_OP_JLT       = 0x18,
    IRON_OP_JGE       = 0x19,
    IRON_OP_CALL      = 0x1A,
    IRON_OP_RET       = 0x1B,
    IRON_OP_TAINT_SET = 0x1C,
    IRON_OP_HOSTCALL  = 0x1D,
    IRON_OP_MAX       = 0x1E
} IronOpcode;

/* ============================================================================
 * Deterministic VM Trap & Status Codes
 * ============================================================================ */
typedef enum {
    IRON_OK                  = 0,
    IRON_TRAP_INVALID_OP     = 1,
    IRON_TRAP_OOB_MEMORY     = 2,
    IRON_TRAP_TAINT_VIOLATION= 3,
    IRON_TRAP_CAP_DENIED     = 4,
    IRON_TRAP_OUT_OF_GAS     = 5,
    IRON_TRAP_STACK_OVERFLOW = 6,
    IRON_TRAP_STACK_UNDERFLOW= 7,
    IRON_TRAP_DIV_ZERO       = 8,
    IRON_TRAP_BAD_PC         = 9,
    IRON_TRAP_VERIFY_FAILED  = 10,
    IRON_TRAP_AIRLOCK_REJECT = 11
} IronStatus;

/* ============================================================================
 * Core Data Structures
 * ============================================================================ */
typedef struct {
    uint64_t code[IRON_MAX_CODE];
    uint32_t code_len;
} IronProgram;

typedef struct {
    uint64_t regs[IRON_NUM_REGS];
    uint8_t  reg_taint[IRON_NUM_REGS];
    uint8_t  mem[IRON_MEM_SIZE];
    uint8_t  taint_mem[IRON_MEM_SIZE];

    uint32_t pc;
    uint8_t  pc_taint;              /* Implicit control-flow taint latch */
    uint32_t call_stack[IRON_MAX_CALL_DEPTH];
    uint32_t sp;

    uint64_t gas_limit;
    uint64_t gas_used;
    uint64_t insns_executed;
    uint32_t capabilities;

    /* Forensic trap telemetry */
    IronStatus status;
    uint32_t   trap_pc;
    uint8_t    trap_opcode;
    uint8_t    trap_taint_seen;
    char       trap_detail[IRON_ERR_MAX];

    /* Captured host outputs */
    uint8_t  egress_buf[IRON_EGRESS_MAX];
    size_t   egress_len;
    uint64_t log_vals[IRON_LOG_MAX];
    size_t   log_count;
} IronVM;

typedef struct {
    uint64_t regs[IRON_NUM_REGS];
    uint8_t  reg_taint[IRON_NUM_REGS];
    uint8_t  mem[IRON_MEM_SIZE];
    uint8_t  taint_mem[IRON_MEM_SIZE];
    uint32_t pc;
    uint8_t  pc_taint;
    uint32_t call_stack[IRON_MAX_CALL_DEPTH];
    uint32_t sp;
    uint64_t gas_used;
    uint64_t insns_executed;
    size_t   egress_len;
    size_t   log_count;
    bool     valid;
} IronSnapshot;

typedef struct {
    const char *id;
    const char *name;
    const char *category;     /* "DIFT", "SFI", "CAP", "GAS", "VERIFY", "ROLLBACK", "BENIGN" */
    bool        is_attack;
    IronStatus  expected;
    IronStatus  actual;
    bool        passed;
    uint64_t    insns;
    uint64_t    gas_used;
    uint8_t     taint_seen;
    char        detail[IRON_ERR_MAX];
} IronChaosResult;

typedef struct {
    size_t          total;
    size_t          attacks_total;
    size_t          attacks_blocked;
    size_t          benign_total;
    size_t          benign_passed;
    IronChaosResult results[16];
} IronChaosReport;

typedef struct {
    double mips_dift;             /* Million instructions/sec with full DIFT */
    double ns_per_insn;
    double snapshot_us;           /* Microseconds per snapshot+restore cycle */
    double verify_us;             /* Microseconds per static verification */
    uint64_t total_insns;
} IronBenchReport;

/* ============================================================================
 * Instruction Packing / Unpacking & Disassembly (src/isa.c)
 * ============================================================================ */
uint64_t    iron_encode(IronOpcode op, uint8_t rd, uint8_t ra, uint8_t rb, uint16_t flags, int32_t imm32);
IronOpcode  iron_op(uint64_t insn);
uint8_t     iron_rd(uint64_t insn);
uint8_t     iron_ra(uint64_t insn);
uint8_t     iron_rb(uint64_t insn);
uint16_t    iron_flags(uint64_t insn);
int32_t     iron_imm32(uint64_t insn);
const char *iron_opcode_name(IronOpcode op);
const char *iron_status_name(IronStatus st);
void        iron_disasm_insn(uint64_t insn, char *out, size_t out_sz);

/* ============================================================================
 * Two-Pass IronISA Assembler (src/asm.c)
 * ============================================================================ */
bool iron_asm_compile(const char *source, IronProgram *prog, char *err_buf, size_t err_sz);

/* ============================================================================
 * Static Bytecode Verifier (src/verify.c)
 * ============================================================================ */
bool iron_verify(const IronProgram *prog, char *err_buf, size_t err_sz);

/* ============================================================================
 * DIFT + SFI + Gas-Metered Virtual Machine & Snapshots (src/vm.c)
 * ============================================================================ */
void       iron_vm_init(IronVM *vm, uint64_t gas_limit, uint32_t capabilities);
bool       iron_vm_write_mem(IronVM *vm, uint32_t addr, const uint8_t *data, size_t len, uint8_t taint);
IronStatus iron_vm_exec(IronVM *vm, const IronProgram *prog);
void       iron_snapshot_take(const IronVM *vm, IronSnapshot *snap);
bool       iron_snapshot_restore(IronVM *vm, const IronSnapshot *snap);

/* ============================================================================
 * 10-Attack Chaos Suite, Benchmark & HTML/SVG Report (src/chaos.c, src/report.c)
 * ============================================================================ */
void iron_run_chaos(IronChaosReport *report);
void iron_run_bench(IronBenchReport *bench);
bool iron_write_html_report(const char *path, const IronChaosReport *chaos, const IronBenchReport *bench);

#ifdef __cplusplus
}
#endif

#endif /* IRONVM_H */
