#include "ironvm.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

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
    test_full_chaos_and_benign_suite();
    printf("ALL UNIT TESTS PASSED.\n");
    return 0;
}
