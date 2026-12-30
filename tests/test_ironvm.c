#define _POSIX_C_SOURCE 200809L

#include "ironvm.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__unix__) || defined(__APPLE__)
#include <unistd.h>
#endif

static void test_isa_roundtrip_and_disasm(void) {
    uint64_t insn = iron_encode(IRON_OP_LOAD64, 5u, 2u, 0u, 0u, -16);
    assert(iron_op(insn) == IRON_OP_LOAD64);
    assert(iron_rd(insn) == 5u);
    assert(iron_ra(insn) == 2u);
    assert(iron_rb(insn) == 0u);
    assert(iron_imm32(insn) == -16);

    char buf[128];
    iron_disasm_insn(insn, buf, sizeof(buf));
    assert(strstr(buf, "LOAD64") != NULL);
    assert(strstr(buf, "r5") != NULL);
    assert(strstr(buf, "[r2 - 16]") != NULL);

    /* Re-assembling canonical negative-offset disassembly must round-trip cleanly */
    IronProgram prog;
    char err[IRON_ERR_MAX];
    assert(iron_asm_compile(buf, &prog, err, sizeof(err)));
    assert(prog.code_len == 1u);
    assert(prog.code[0] == insn);

    /* INT32_MIN offset disassembly must be UB-free and round-trip */
    uint64_t min_insn = iron_encode(IRON_OP_STORE8, 0u, 3u, 4u, 0u, INT32_MIN);
    iron_disasm_insn(min_insn, buf, sizeof(buf));
    assert(strstr(buf, "[r3 - 2147483648]") != NULL);
    assert(iron_asm_compile(buf, &prog, err, sizeof(err)));
    assert(prog.code[0] == min_insn);

    printf("  [PASS] test_isa_roundtrip_and_disasm\n");
}

static void test_verifier_rejects_forged_bytecode(void) {
    IronProgram prog;
    char err[IRON_ERR_MAX];

    /* 1. Illegal opcode 0xFF */
    memset(&prog, 0, sizeof(prog));
    prog.code[0] = iron_encode((IronOpcode)0xFF, 0u, 0u, 0u, 0u, 0);
    prog.code_len = 1u;
    assert(!iron_verify(&prog, err, sizeof(err)));

    /* 2. Jump out of code bounds */
    memset(&prog, 0, sizeof(prog));
    prog.code[0] = iron_encode(IRON_OP_JMP, 0u, 0u, 0u, 0u, 42);
    prog.code_len = 1u;
    assert(!iron_verify(&prog, err, sizeof(err)));

    /* 3. Negative jump target */
    memset(&prog, 0, sizeof(prog));
    prog.code[0] = iron_encode(IRON_OP_CALL, 0u, 0u, 0u, 0u, -1);
    prog.code_len = 1u;
    assert(!iron_verify(&prog, err, sizeof(err)));

    /* 4. Unknown hostcall ID */
    memset(&prog, 0, sizeof(prog));
    prog.code[0] = iron_encode(IRON_OP_HOSTCALL, 0u, 0u, 0u, 0u, 99);
    prog.code_len = 1u;
    assert(!iron_verify(&prog, err, sizeof(err)));

    /* 5. Non-zero reserved flags */
    memset(&prog, 0, sizeof(prog));
    prog.code[0] = iron_encode(IRON_OP_NOP, 0u, 0u, 0u, 0x01u, 0);
    prog.code_len = 1u;
    assert(!iron_verify(&prog, err, sizeof(err)));

    /* 6. Non-zero unused operand/immediate fields (covert-channel smuggling) */
    memset(&prog, 0, sizeof(prog));
    prog.code_len = 1u;
    prog.code[0] = iron_encode(IRON_OP_NOP, 1u, 0u, 0u, 0u, 0);
    assert(!iron_verify(&prog, err, sizeof(err)));
    prog.code[0] = iron_encode(IRON_OP_HALT, 0u, 0u, 0u, 0u, 7);
    assert(!iron_verify(&prog, err, sizeof(err)));
    prog.code[0] = iron_encode(IRON_OP_ADD, 1u, 2u, 3u, 0u, 1);
    assert(!iron_verify(&prog, err, sizeof(err)));
    prog.code[0] = iron_encode(IRON_OP_MOV, 1u, 2u, 3u, 0u, 0);
    assert(!iron_verify(&prog, err, sizeof(err)));
    prog.code[0] = iron_encode(IRON_OP_STORE8, 1u, 2u, 3u, 0u, 0);
    assert(!iron_verify(&prog, err, sizeof(err)));
    prog.code[0] = iron_encode(IRON_OP_HOSTCALL, 1u, 0u, 0u, 0u, (int32_t)IRON_HC_LOG_U64);
    assert(!iron_verify(&prog, err, sizeof(err)));
    prog.code[0] = iron_encode(IRON_OP_JMP, 0u, 1u, 0u, 0u, 0);
    assert(!iron_verify(&prog, err, sizeof(err)));

    printf("  [PASS] test_verifier_rejects_forged_bytecode\n");
}

static void test_airlock_never_declassifies_secret(void) {
    const char *src =
        "MOVI r1, 2\n"
        "TAINT_SET r1, SECRET\n"
        "HOSTCALL SANITIZE_ENUM\n"
        "HALT\n";
    IronProgram prog;
    IronVM vm;
    char err[IRON_ERR_MAX];
    assert(iron_asm_compile(src, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_AIRLOCK);
    IronStatus st = iron_vm_exec(&vm, &prog);
    assert(st == IRON_TRAP_TAINT_VIOLATION);

    /* Out-of-range untrusted enum (> 4) must also reject */
    const char *bad_enum =
        "MOVI r1, 9\n"
        "TAINT_SET r1, UNTRUSTED\n"
        "HOSTCALL SANITIZE_ENUM\n"
        "HALT\n";
    assert(iron_asm_compile(bad_enum, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_AIRLOCK);
    st = iron_vm_exec(&vm, &prog);
    assert(st == IRON_TRAP_AIRLOCK_REJECT);

    printf("  [PASS] test_airlock_never_declassifies_secret\n");
}

static void test_taint_monotonicity_and_sfi_wrap(void) {
    /* TAINT_SET with 0 cannot clear existing SECRET taint */
    const char *src =
        "MOVI r1, 7\n"
        "TAINT_SET r1, SECRET\n"
        "TAINT_SET r1, 0\n"
        "HOSTCALL LOG_U64\n"
        "HALT\n";
    IronProgram prog;
    IronVM vm;
    char err[IRON_ERR_MAX];
    assert(iron_asm_compile(src, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_LOG);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_TAINT_VIOLATION);
    assert(vm.log_count == 0u);

    /* 64-bit unsigned store/load roundtrip inside valid SFI range */
    const char *rw =
        "MOVI r1, 0x1000\n"
        "MOVI r2, 0x12345678\n"
        "STORE64 [r1 + 8], r2\n"
        "LOAD64 r0, [r1 + 8]\n"
        "HALT\n";
    assert(iron_asm_compile(rw, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
    assert(iron_vm_exec(&vm, &prog) == IRON_OK);
    assert(vm.regs[0] == 0x12345678ULL);

    printf("  [PASS] test_taint_monotonicity_and_sfi_wrap\n");
}

static void test_dift_anti_laundering_hardening(void) {
    IronProgram prog;
    IronVM vm;
    char err[IRON_ERR_MAX];
    const uint8_t secret[16] = "VAULT_SECRET_99";
    const uint8_t byte_z[1] = {0x5Au};

    /* 1. GET_TAINT index-lookup secret laundering must trap */
    const char *get_taint_idx =
        "MOVI r10, 0x100\n"
        "LOAD8 r3, [r10 + 0]\n"
        "MOVI r6, 1\n"
        "AND r3, r3, r6\n"
        "MOVI r8, 0\n"
        "MOVI r9, 0\n"
        "TAINT_SET r9, UNTRUSTED\n"
        "ADDI r1, r3, 8\n"
        "HOSTCALL GET_TAINT\n"
        "MOV r1, r0\n"
        "HOSTCALL LOG_U64\n"
        "HALT\n";
    assert(iron_asm_compile(get_taint_idx, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_ALL);
    assert(iron_vm_write_mem(&vm, 0x100u, secret, 16u, IRON_TAINT_SECRET));
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_TAINT_VIOLATION);
    assert(vm.log_count == 0u);

    /* 2. Secret-indexed LOAD8 + GET_TAINT metadata-oracle laundering must trap */
    const char *load_oracle =
        "MOVI r10, 0x100\n"
        "LOAD8 r3, [r10 + 0]\n"
        "MOVI r6, 1\n"
        "AND r3, r3, r6\n"
        "ADDI r7, r3, 0x500\n"
        "LOAD8 r4, [r7 + 0]\n"
        "MOVI r1, 4\n"
        "HOSTCALL GET_TAINT\n"
        "MOV r1, r0\n"
        "HOSTCALL LOG_U64\n"
        "HALT\n";
    assert(iron_asm_compile(load_oracle, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_ALL);
    assert(iron_vm_write_mem(&vm, 0x100u, secret, 16u, IRON_TAINT_SECRET));
    assert(iron_vm_write_mem(&vm, 0x500u, byte_z, 1u, IRON_TAINT_UNTRUSTED));
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_TAINT_VIOLATION);
    assert(vm.log_count == 0u);

    /* 3. Tainted-pointer STORE8 selective-write implicit-flow laundering must trap */
    const char *store_oracle =
        "MOVI r10, 0x100\n"
        "LOAD8 r3, [r10 + 0]\n"
        "MOVI r6, 1\n"
        "AND r3, r3, r6\n"
        "ADDI r7, r3, 0x500\n"
        "MOVI r8, 42\n"
        "STORE8 [r7 + 0], r8\n"
        "MOVI r9, 0x500\n"
        "LOAD8 r4, [r9 + 0]\n"
        "MOVI r1, 4\n"
        "HOSTCALL GET_TAINT\n"
        "MOV r1, r0\n"
        "HOSTCALL LOG_U64\n"
        "HALT\n";
    assert(iron_asm_compile(store_oracle, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_ALL);
    assert(iron_vm_write_mem(&vm, 0x100u, secret, 16u, IRON_TAINT_SECRET));
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_TAINT_VIOLATION);
    assert((vm.pc_taint & (IRON_TAINT_SECRET | IRON_TAINT_DERIVED)) == (IRON_TAINT_SECRET | IRON_TAINT_DERIVED));
    assert(vm.log_count == 0u);

    /* 4. EGRESS return-value Airlock bypass (UNTRUSTED len -> clean r0 -> FS_WRITE) must trap */
    const char *egress_airlock_bypass =
        "MOVI r2, 100\n"
        "TAINT_SET r2, UNTRUSTED\n"
        "MOVI r1, 0x200\n"
        "HOSTCALL EGRESS\n"
        "MOVI r3, 0x300\n"
        "STORE64 [r3 + 0], r0\n"
        "MOVI r1, 0x300\n"
        "MOVI r2, 8\n"
        "HOSTCALL FS_WRITE\n"
        "HALT\n";
    assert(iron_asm_compile(egress_airlock_bypass, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_ALL);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_TAINT_VIOLATION);
    assert((vm.reg_taint[0] & IRON_TAINT_UNTRUSTED) != 0u);

    /* 5. LOG_U64 and TAINT_SET must preserve pc_taint */
    const char *pc_taint_preserve =
        "MOVI r1, 1\n"
        "TAINT_SET r1, UNTRUSTED\n"
        "JNZ r1, after_branch\n"
        "after_branch:\n"
        "MOVI r1, 7\n"
        "HOSTCALL LOG_U64\n"
        "MOVI r3, 0x300\n"
        "STORE8 [r3 + 0], r0\n"
        "MOVI r1, 0x300\n"
        "MOVI r2, 1\n"
        "HOSTCALL FS_WRITE\n"
        "HALT\n";
    assert(iron_asm_compile(pc_taint_preserve, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_ALL);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_TAINT_VIOLATION);
    assert((vm.reg_taint[0] & IRON_TAINT_UNTRUSTED) != 0u);

    printf("  [PASS] test_dift_anti_laundering_hardening\n");
}

static void test_assembler_parser_hardening(void) {
    IronProgram prog;
    char err[IRON_ERR_MAX];

    /* Valid edge-case literals */
    assert(iron_asm_compile("LOAD8 r1, [r2 - 2147483648]\nHALT\n", &prog, err, sizeof(err)));
    assert(iron_imm32(prog.code[0]) == INT32_MIN);
    assert(iron_asm_compile("MOVI r1, 0xDEADBEEF\nMOVI r2, -2147483648\nHALT\n", &prog, err, sizeof(err)));

    /* Must reject silent overflows, UB negations, malformed regs, trailing commas, dup labels, keyword targets */
    assert(!iron_asm_compile("LOAD8 r1, [r2 - 0xFFFFFFFF]\nHALT\n", &prog, err, sizeof(err)));
    assert(!iron_asm_compile("LOAD8 r1, [r2 - 2147483649]\nHALT\n", &prog, err, sizeof(err)));
    assert(!iron_asm_compile("MOVI r1, 0x100000000\nHALT\n", &prog, err, sizeof(err)));
    assert(!iron_asm_compile("MOVI r1, -2147483649\nHALT\n", &prog, err, sizeof(err)));
    assert(!iron_asm_compile("MOVI r+1, 5\nHALT\n", &prog, err, sizeof(err)));
    assert(!iron_asm_compile("MOVI r 1, 5\nHALT\n", &prog, err, sizeof(err)));
    assert(!iron_asm_compile("MOVI r-0, 5\nHALT\n", &prog, err, sizeof(err)));
    assert(!iron_asm_compile("JMP secret\nHALT\n", &prog, err, sizeof(err)));
    assert(!iron_asm_compile("ADD r1, r2, r3,\nHALT\n", &prog, err, sizeof(err)));
    assert(!iron_asm_compile("ADD r1, , r3\nHALT\n", &prog, err, sizeof(err)));
    assert(!iron_asm_compile("LOAD8 r1, [r2 + 4\nHALT\n", &prog, err, sizeof(err)));
    assert(!iron_asm_compile("dup:\nNOP\ndup:\nHALT\n", &prog, err, sizeof(err)));

    /* Overlong line (> 1023 bytes) must error instead of silently truncating */
    char long_line[1200];
    memset(long_line, ' ', sizeof(long_line));
    memcpy(long_line + 1100, "MOVI r1, 100000\nHALT\n", 22u);
    long_line[1122] = '\0';
    assert(!iron_asm_compile(long_line, &prog, err, sizeof(err)));

    printf("  [PASS] test_assembler_parser_hardening\n");
}

static void test_vm_pc_stack_snapshot_and_log_limits(void) {
    IronProgram prog;
    IronVM vm;
    IronSnapshot snap;
    char err[IRON_ERR_MAX];

    /* 1. Out-of-bounds entry PC traps with IRON_TRAP_BAD_PC */
    assert(iron_asm_compile("HALT\n", &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
    vm.pc = 5u;
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_BAD_PC);

    /* 2. Corrupted return address on shadow stack traps with IRON_TRAP_BAD_PC */
    assert(iron_asm_compile("RET\n", &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
    vm.sp = 1u;
    vm.call_stack[0] = 999u;
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_BAD_PC);

    /* 3. LOG_U64 fails closed on capacity overflow (65th entry) */
    const char *log_flood =
        "MOVI r1, 1\n"
        "MOVI r2, 65\n"
        "MOVI r3, 0\n"
        "loop:\n"
        "JGE r3, r2, done\n"
        "HOSTCALL LOG_U64\n"
        "ADDI r3, r3, 1\n"
        "JMP loop\n"
        "done:\n"
        "HALT\n";
    assert(iron_asm_compile(log_flood, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 10000u, IRON_CAP_LOG);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_OOB_MEMORY);
    assert(vm.log_count == IRON_LOG_MAX);
    assert(vm.pc == vm.trap_pc);

    /* 4. Snapshot rollback scrubs speculative egress/log tail & rejects corrupted snapshots */
    const char *spec_src =
        "MOVI r1, 0x200\n"
        "MOVI r2, 4\n"
        "HOSTCALL EGRESS\n"
        "MOVI r1, 1234\n"
        "HOSTCALL LOG_U64\n"
        "MOVI r3, 0\n"
        "UDIV r4, r1, r3\n"
        "HALT\n";
    const uint8_t payload[4] = {'T', 'E', 'S', 'T'};
    assert(iron_asm_compile(spec_src, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_ALL);
    assert(iron_vm_write_mem(&vm, 0x200u, payload, 4u, IRON_TAINT_CLEAN));
    iron_snapshot_take(&vm, &snap);
    assert(snap.valid);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_DIV_ZERO);
    assert(vm.egress_len == 4u && vm.log_count == 1u);
    assert(vm.pc == vm.trap_pc);
    assert(iron_snapshot_restore(&vm, &snap));
    assert(vm.egress_len == 0u && vm.log_count == 0u);
    assert(vm.egress_buf[0] == 0u && vm.egress_buf[3] == 0u);
    assert(vm.log_vals[0] == 0u);

    IronSnapshot bad_snap = snap;
    bad_snap.egress_len = IRON_EGRESS_MAX + 1u;
    assert(!iron_snapshot_restore(&vm, &bad_snap));
    bad_snap = snap;
    bad_snap.sp = IRON_MAX_CALL_DEPTH + 1u;
    assert(!iron_snapshot_restore(&vm, &bad_snap));

    printf("  [PASS] test_vm_pc_stack_snapshot_and_log_limits\n");
}

static void test_report_escaping_and_bounds(void) {
    IronChaosReport rep;
    IronBenchReport bench;
    memset(&rep, 0, sizeof(rep));
    memset(&bench, 0, sizeof(bench));

    assert(!iron_write_html_report(NULL, &rep, &bench));
    rep.total = 17u;
    assert(!iron_write_html_report("/tmp/ironvm_unit_bad.html", &rep, &bench));

    rep.total = 1u;
    rep.attacks_total = 1u;
    rep.attacks_blocked = 1u;
    rep.results[0].id = "<ATK&1>";
    rep.results[0].category = "DIFT'\"";
    rep.results[0].name = "<script>alert(1)</script>";
    rep.results[0].is_attack = true;
    rep.results[0].expected = IRON_TRAP_TAINT_VIOLATION;
    rep.results[0].actual = IRON_TRAP_TAINT_VIOLATION;
    rep.results[0].passed = true;
    (void)snprintf(rep.results[0].detail, sizeof(rep.results[0].detail), "x<y & 'z'");

    const char *tmp_path = "/tmp/ironvm_unit_report.html";
    assert(iron_write_html_report(tmp_path, &rep, &bench));
    FILE *f = fopen(tmp_path, "rb");
    assert(f != NULL);
    assert(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    assert(sz > 0 && sz < 1048576L);
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1u);
    assert(buf != NULL);
    size_t nr = fread(buf, 1u, (size_t)sz, f);
    fclose(f);
    buf[nr] = '\0';
    assert(strstr(buf, "<script>") == NULL);
    assert(strstr(buf, "&lt;ATK&amp;1&gt;") != NULL);
    assert(strstr(buf, "DIFT&#39;&quot;") != NULL);
    free(buf);

    /* Empty path rejected; atomic overwrite succeeds */
    assert(!iron_write_html_report("", &rep, &bench));
    assert(iron_write_html_report(tmp_path, &rep, &bench));

#if defined(__unix__) || defined(__APPLE__)
    /* Leaf symlink refusal prevents symlink-clobber attacks */
    const char *link_path = "/tmp/ironvm_unit_report_link.html";
    (void)unlink(link_path);
    if (symlink(tmp_path, link_path) == 0) {
        assert(!iron_write_html_report(link_path, &rep, &bench));
        (void)unlink(link_path);
    }
#endif
    (void)remove(tmp_path);

    printf("  [PASS] test_report_escaping_and_bounds\n");
}

static void test_all_isa_opcodes_and_boundary_memory(void) {
    IronProgram prog;
    IronVM vm;
    char err[IRON_ERR_MAX];

    /* 1. Exercise NOP, SUB, MUL, UDIV, UMOD, AND, OR, XOR, SHL/SHR (>=64 masking), JZ/JNZ/JEQ/JNE/JLT/JGE */
    const char *alu_src =
        "NOP\n"
        "MOVI r1, 100\n"
        "MOVI r2, 7\n"
        "SUB r3, r1, r2\n"      /* 93 */
        "MUL r4, r3, r2\n"      /* 651 */
        "UDIV r5, r4, r2\n"     /* 93 */
        "UMOD r6, r1, r2\n"     /* 2 */
        "MOVI r7, 65\n"         /* 65 & 63 == 1 */
        "SHL r8, r6, r7\n"      /* 2 << 1 = 4 */
        "SHR r9, r8, r7\n"      /* 4 >> 1 = 2 */
        "OR r10, r8, r9\n"      /* 6 */
        "AND r11, r10, r8\n"    /* 4 */
        "XOR r12, r10, r11\n"   /* 2 */
        "JZ r12, fail\n"
        "JEQ r12, r6, eq_ok\n"
        "JMP fail\n"
        "eq_ok:\n"
        "JNE r11, r12, ne_ok\n"
        "JMP fail\n"
        "ne_ok:\n"
        "JLT r12, r11, lt_ok\n"
        "JMP fail\n"
        "lt_ok:\n"
        "JGE r11, r11, ok\n"
        "fail:\n"
        "MOVI r0, 999\n"
        "HALT\n"
        "ok:\n"
        "MOV r0, r5\n"
        "HALT\n";
    assert(iron_asm_compile(alu_src, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
    assert(iron_vm_exec(&vm, &prog) == IRON_OK);
    assert(vm.regs[0] == 93u && vm.regs[6] == 2u && vm.regs[8] == 4u && vm.regs[12] == 2u);

    /* 2. Tail CALL at final instruction returns cleanly to EOF (pc == code_len) */
    const char *tail_call =
        "JMP entry\n"
        "fn:\n"
        "MOVI r0, 77\n"
        "RET\n"
        "entry:\n"
        "CALL fn\n";
    assert(iron_asm_compile(tail_call, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
    assert(iron_vm_exec(&vm, &prog) == IRON_OK);
    assert(vm.regs[0] == 77u && vm.sp == 0u && vm.pc == prog.code_len);

    /* 3. RET underflow and UMOD divide-by-zero traps */
    assert(iron_asm_compile("RET\n", &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_STACK_UNDERFLOW);

    assert(iron_asm_compile("MOVI r1, 10\nMOVI r2, 0\nUMOD r0, r1, r2\nHALT\n", &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_DIV_ZERO);

    /* 4. Exact 64 KiB SFI boundary checks (65528 valid, 65529 OOB for 64-bit; 65535 valid, 65536 OOB for 8-bit) */
    const char *edge_ok =
        "MOVI r1, 65536\n"
        "MOVI r2, 0x13572468\n"
        "STORE64 [r1 - 8], r2\n"
        "LOAD64 r0, [r1 - 8]\n"
        "MOVI r3, 0xAB\n"
        "STORE8 [r1 - 1], r3\n"
        "LOAD8 r4, [r1 - 1]\n"
        "HALT\n";
    assert(iron_asm_compile(edge_ok, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
    assert(iron_vm_exec(&vm, &prog) == IRON_OK);
    assert(vm.regs[0] == 0x13572468ULL && vm.regs[4] == 0xABULL);

    assert(iron_asm_compile("MOVI r1, 65529\nLOAD64 r0, [r1 + 0]\nHALT\n", &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_OOB_MEMORY);

    assert(iron_asm_compile("MOVI r1, 65536\nLOAD8 r0, [r1 + 0]\nHALT\n", &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_OOB_MEMORY);

    /* 5. LOAD64 vectorized 8-byte taint reduction catches SECRET in every byte lane 0..7 */
    assert(iron_asm_compile("MOVI r1, 0x400\nLOAD64 r0, [r1 + 0]\nHALT\n", &prog, err, sizeof(err)));
    for (uint32_t lane = 0u; lane < 8u; lane++) {
        uint8_t one = 0x11u;
        iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
        assert(iron_vm_write_mem(&vm, 0x400u + lane, &one, 1u, IRON_TAINT_SECRET));
        assert(iron_vm_exec(&vm, &prog) == IRON_OK);
        assert((vm.reg_taint[0] & IRON_TAINT_SECRET) != 0u);
    }

    /* 6. Tainted-pointer STORE64 latches pc_taint and tags all 8 shadow bytes */
    const char *store64_taint =
        "MOVI r1, 0x400\n"
        "TAINT_SET r1, SECRET\n"
        "MOVI r2, 0x55\n"
        "STORE64 [r1 + 0], r2\n"
        "HALT\n";
    assert(iron_asm_compile(store64_taint, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_NONE);
    assert(iron_vm_exec(&vm, &prog) == IRON_OK);
    assert((vm.pc_taint & (IRON_TAINT_SECRET | IRON_TAINT_DERIVED)) == (IRON_TAINT_SECRET | IRON_TAINT_DERIVED));
    for (uint32_t lane = 0u; lane < 8u; lane++) {
        assert((vm.taint_mem[0x400u + lane] & IRON_TAINT_SECRET) != 0u);
    }

    printf("  [PASS] test_all_isa_opcodes_and_boundary_memory\n");
}

static void test_resume_after_out_of_gas_clears_trap_telemetry(void) {
    IronProgram prog;
    IronVM vm;
    char err[IRON_ERR_MAX];

    const char *loop_src =
        "MOVI r0, 0\n"
        "MOVI r1, 10\n"
        "lp:\n"
        "JGE r0, r1, done\n"
        "ADDI r0, r0, 1\n"
        "JMP lp\n"
        "done:\n"
        "HALT\n";
    assert(iron_asm_compile(loop_src, &prog, err, sizeof(err)));
    iron_vm_init(&vm, 15u, IRON_CAP_NONE);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_OUT_OF_GAS);
    assert(vm.pc == vm.trap_pc);
    assert(vm.trap_detail[0] != '\0');

    /* Raise gas budget and resume: must complete cleanly with stale trap telemetry cleared */
    vm.gas_limit = 500u;
    assert(iron_vm_exec(&vm, &prog) == IRON_OK);
    assert(vm.regs[0] == 10u);
    assert(vm.trap_pc == 0u && vm.trap_opcode == 0u && vm.trap_taint_seen == 0u);
    assert(vm.trap_detail[0] == '\0');

    /* Entry with gas_used > gas_limit must trap immediately */
    iron_vm_init(&vm, 10u, IRON_CAP_NONE);
    vm.gas_used = 20u;
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_OUT_OF_GAS);

    printf("  [PASS] test_resume_after_out_of_gas_clears_trap_telemetry\n");
}

static void test_bulk_egress_taint_at_every_byte_offset(void) {
    IronProgram prog;
    IronVM vm;
    char err[IRON_ERR_MAX];
    const size_t offsets[] = {0u, 1u, 7u, 8u, 15u, 31u, 63u, 64u};
    uint8_t buf[65];
    memset(buf, 'A', sizeof(buf));

    const char *egress_src =
        "MOVI r1, 0x1000\n"
        "MOVI r2, 65\n"
        "HOSTCALL EGRESS\n"
        "HALT\n";
    assert(iron_asm_compile(egress_src, &prog, err, sizeof(err)));

    /* Clean 65-byte egress succeeds */
    iron_vm_init(&vm, 1000u, IRON_CAP_EGRESS);
    assert(iron_vm_write_mem(&vm, 0x1000u, buf, sizeof(buf), IRON_TAINT_CLEAN));
    assert(iron_vm_exec(&vm, &prog) == IRON_OK);
    assert(vm.egress_len == 65u);

    /* Single SECRET byte at any offset across 8-byte chunks + tail must trap with 0 bytes leaked */
    for (size_t k = 0u; k < sizeof(offsets) / sizeof(offsets[0]); k++) {
        uint8_t sec = 'S';
        iron_vm_init(&vm, 1000u, IRON_CAP_EGRESS);
        assert(iron_vm_write_mem(&vm, 0x1000u, buf, sizeof(buf), IRON_TAINT_CLEAN));
        assert(iron_vm_write_mem(&vm, (uint32_t)(0x1000u + offsets[k]), &sec, 1u, IRON_TAINT_SECRET));
        assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_TAINT_VIOLATION);
        assert(vm.egress_len == 0u);
    }

    /* Zero-length EGRESS at exact end (65536) succeeds; 65537 traps OOB; >4096 capture traps OOB */
    assert(iron_asm_compile("MOVI r1, 65536\nMOVI r2, 0\nHOSTCALL EGRESS\nHALT\n", &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_EGRESS);
    assert(iron_vm_exec(&vm, &prog) == IRON_OK);

    assert(iron_asm_compile("MOVI r1, 65537\nMOVI r2, 0\nHOSTCALL EGRESS\nHALT\n", &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_EGRESS);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_OOB_MEMORY);

    assert(iron_asm_compile("MOVI r1, 0\nMOVI r2, 4097\nHOSTCALL EGRESS\nHALT\n", &prog, err, sizeof(err)));
    iron_vm_init(&vm, 1000u, IRON_CAP_EGRESS);
    assert(iron_vm_exec(&vm, &prog) == IRON_TRAP_OOB_MEMORY);

    printf("  [PASS] test_bulk_egress_taint_at_every_byte_offset\n");
}

static void test_full_chaos_and_benign_suite(void) {
    IronChaosReport rep;
    iron_run_chaos(&rep);
    assert(rep.attacks_total == 10u);
    assert(rep.attacks_blocked == 10u);
    assert(rep.benign_total == 4u);
    assert(rep.benign_passed == 4u);
    printf("  [PASS] test_full_chaos_and_benign_suite (10/10 attacks defeated, 4/4 benign passed)\n");
}

int main(void) {
    printf("=== ironvm-c C11 Unit Test Suite ===\n");
    test_isa_roundtrip_and_disasm();
    test_verifier_rejects_forged_bytecode();
    test_airlock_never_declassifies_secret();
    test_taint_monotonicity_and_sfi_wrap();
    test_dift_anti_laundering_hardening();
    test_assembler_parser_hardening();
    test_vm_pc_stack_snapshot_and_log_limits();
    test_report_escaping_and_bounds();
    test_all_isa_opcodes_and_boundary_memory();
    test_resume_after_out_of_gas_clears_trap_telemetry();
    test_bulk_egress_taint_at_every_byte_offset();
    test_full_chaos_and_benign_suite();
    printf("ALL UNIT TESTS PASSED.\n");
    return 0;
}
