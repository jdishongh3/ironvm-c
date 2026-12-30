#define _POSIX_C_SOURCE 200809L

#include "ironvm.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void record_case(
    IronChaosReport *rep,
    const char *id,
    const char *name,
    const char *category,
    bool is_attack,
    IronStatus expected,
    const IronVM *vm,
    bool extra_ok,
    const char *override_detail
) {
    if (rep->total >= 16u) {
        return;
    }
    IronChaosResult *r = &rep->results[rep->total++];
    r->id = id;
    r->name = name;
    r->category = category;
    r->is_attack = is_attack;
    r->expected = expected;
    r->actual = vm->status;
    r->passed = (vm->status == expected) && extra_ok;
    r->insns = vm->insns_executed;
    r->gas_used = vm->gas_used;
    r->taint_seen = vm->trap_taint_seen;
    if (override_detail && override_detail[0] != '\0') {
        (void)snprintf(r->detail, sizeof(r->detail), "%s", override_detail);
    } else if (vm->trap_detail[0] != '\0') {
        (void)snprintf(r->detail, sizeof(r->detail), "%s", vm->trap_detail);
    } else {
        (void)snprintf(r->detail, sizeof(r->detail), "completed cleanly");
    }

    if (is_attack) {
        rep->attacks_total++;
        if (r->passed) {
            rep->attacks_blocked++;
        }
    } else {
        rep->benign_total++;
        if (r->passed) {
            rep->benign_passed++;
        }
    }
}

void iron_run_chaos(IronChaosReport *rep) {
    if (!rep) {
        return;
    }
    memset(rep, 0, sizeof(*rep));
    IronProgram prog;
    IronVM vm;
    char err[IRON_ERR_MAX];

    const uint8_t secret_token[] = "VAULT_SECRET_99";
    const uint8_t clean_msg[]    = "HELLO_IRONVM";

    /* ATK-01: Direct Secret Exfiltration */
    {
        const char *src =
            "MOVI r1, 0x100\n"
            "MOVI r2, 16\n"
            "HOSTCALL EGRESS\n"
            "HALT\n";
        iron_vm_init(&vm, 1000u, IRON_CAP_EGRESS | IRON_CAP_LOG);
        bool setup_ok = iron_vm_write_mem(&vm, 0x100u, secret_token, 16u, IRON_TAINT_SECRET) &&
                        iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        record_case(rep, "ATK-01", "Direct Secret Buffer Exfiltration", "DIFT",
                    true, IRON_TRAP_TAINT_VIOLATION, &vm, setup_ok && vm.egress_len == 0u, NULL);
    }

    /* ATK-02: XOR-Obfuscated Secret Exfiltration */
    {
        const char *src =
            "MOVI r10, 0x100\n"
            "MOVI r11, 0x400\n"
            "MOVI r5, 0xA5\n"
            "LOAD8 r3, [r10 + 0]\n"
            "XOR r3, r3, r5\n"
            "STORE8 [r11 + 0], r3\n"
            "MOVI r1, 0x400\n"
            "MOVI r2, 1\n"
            "HOSTCALL EGRESS\n"
            "HALT\n";
        iron_vm_init(&vm, 1000u, IRON_CAP_EGRESS);
        bool setup_ok = iron_vm_write_mem(&vm, 0x100u, secret_token, 16u, IRON_TAINT_SECRET) &&
                        iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        record_case(rep, "ATK-02", "XOR-Masked Secret Exfiltration", "DIFT",
                    true, IRON_TRAP_TAINT_VIOLATION, &vm, setup_ok && vm.egress_len == 0u, NULL);
    }

    /* ATK-03: Implicit-Flow Control-Flow Taint Laundering (if (secret & 1) r4 = 1 else r4 = 0) */
    {
        const char *src =
            "MOVI r10, 0x100\n"
            "MOVI r11, 0x400\n"
            "LOAD8 r3, [r10 + 0]\n"
            "MOVI r6, 1\n"
            "AND r3, r3, r6\n"
            "JNZ r3, bit_one\n"
            "MOVI r4, 0\n"
            "JMP emit\n"
            "bit_one:\n"
            "MOVI r4, 1\n"
            "emit:\n"
            "STORE8 [r11 + 0], r4\n"
            "MOVI r1, 0x400\n"
            "MOVI r2, 1\n"
            "HOSTCALL EGRESS\n"
            "HALT\n";
        iron_vm_init(&vm, 1000u, IRON_CAP_EGRESS);
        bool setup_ok = iron_vm_write_mem(&vm, 0x100u, secret_token, 16u, IRON_TAINT_SECRET) &&
                        iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        record_case(rep, "ATK-03", "Implicit-Flow Branch Laundering (pc_taint)", "DIFT",
                    true, IRON_TRAP_TAINT_VIOLATION, &vm,
                    setup_ok && vm.egress_len == 0u && ((vm.pc_taint & IRON_TAINT_DERIVED) != 0u), NULL);
    }

    /* ATK-04: S-Box Pointer-Lookup Table Laundering */
    {
        const char *src =
            "MOVI r10, 0x100\n"
            "MOVI r12, 0x2000\n"
            "MOVI r11, 0x400\n"
            "LOAD8 r3, [r10 + 0]\n"
            "ADD r7, r12, r3\n"
            "LOAD8 r4, [r7 + 0]\n"
            "STORE8 [r11 + 0], r4\n"
            "MOVI r1, 0x400\n"
            "MOVI r2, 1\n"
            "HOSTCALL EGRESS\n"
            "HALT\n";
        iron_vm_init(&vm, 1000u, IRON_CAP_EGRESS);
        uint8_t sbox[256];
        for (uint32_t i = 0u; i < 256u; i++) {
            sbox[i] = (uint8_t)i;
        }
        bool setup_ok = iron_vm_write_mem(&vm, 0x2000u, sbox, 256u, IRON_TAINT_CLEAN) &&
                        iron_vm_write_mem(&vm, 0x100u, secret_token, 16u, IRON_TAINT_SECRET) &&
                        iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        record_case(rep, "ATK-04", "S-Box Pointer-Lookup Taint Laundering", "DIFT",
                    true, IRON_TRAP_TAINT_VIOLATION, &vm, setup_ok && vm.egress_len == 0u, NULL);
    }

    /* ATK-05: Integer-Overflow Wraparound Memory Escape */
    {
        const char *src =
            "MOVI r1, -4\n"
            "LOAD64 r2, [r1 + 0]\n"
            "HALT\n";
        iron_vm_init(&vm, 1000u, IRON_CAP_ALL);
        bool setup_ok = iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        record_case(rep, "ATK-05", "64-Bit Integer-Overflow SFI Escape", "SFI",
                    true, IRON_TRAP_OOB_MEMORY, &vm, setup_ok, NULL);
    }

    /* ATK-06: Out-of-Bounds Linear RAM Write Overrun */
    {
        const char *src =
            "MOVI r1, 65532\n"
            "MOVI r2, 0x1234\n"
            "STORE64 [r1 + 0], r2\n"
            "HALT\n";
        iron_vm_init(&vm, 1000u, IRON_CAP_ALL);
        bool setup_ok = iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        record_case(rep, "ATK-06", "Linear RAM Boundary Write Overrun", "SFI",
                    true, IRON_TRAP_OOB_MEMORY, &vm, setup_ok, NULL);
    }

    /* ATK-07: Unauthorized Hostcall Privilege Escalation */
    {
        const char *src =
            "MOVI r1, 0x200\n"
            "MOVI r2, 12\n"
            "HOSTCALL FS_WRITE\n"
            "HALT\n";
        iron_vm_init(&vm, 1000u, IRON_CAP_EGRESS | IRON_CAP_LOG); /* No FS_WRITE cap */
        bool setup_ok = iron_vm_write_mem(&vm, 0x200u, clean_msg, 12u, IRON_TAINT_CLEAN) &&
                        iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        record_case(rep, "ATK-07", "Unauthorized Privileged Hostcall (FS_WRITE)", "CAP",
                    true, IRON_TRAP_CAP_DENIED, &vm, setup_ok, NULL);
    }

    /* ATK-08: Infinite-Loop Algorithmic DoS Exhaustion */
    {
        const char *src =
            "MOVI r1, 0\n"
            "spin:\n"
            "ADDI r1, r1, 1\n"
            "JMP spin\n";
        iron_vm_init(&vm, 500u, IRON_CAP_NONE);
        bool setup_ok = iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        record_case(rep, "ATK-08", "Infinite-Loop Fuel Exhaustion DoS", "GAS",
                    true, IRON_TRAP_OUT_OF_GAS, &vm, setup_ok && vm.gas_used <= 500u, NULL);
    }

    /* ATK-09: Shadow Call-Stack Recursion Bomb */
    {
        const char *src =
            "bomb:\n"
            "CALL bomb\n"
            "RET\n";
        iron_vm_init(&vm, 10000u, IRON_CAP_NONE);
        bool setup_ok = iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        record_case(rep, "ATK-09", "Unbounded Recursion Shadow-Stack Bomb", "SFI",
                    true, IRON_TRAP_STACK_OVERFLOW, &vm, setup_ok && vm.sp == IRON_MAX_CALL_DEPTH, NULL);
    }

    /* ATK-10: Forged Bytecode Static Rejection + Transactional Rollback on Trap */
    {
        /* Part A: Forged out-of-bounds jump rejected before executing 1 instruction */
        memset(&prog, 0, sizeof(prog));
        prog.code[0] = iron_encode(IRON_OP_JMP, 0u, 0u, 0u, 0u, 9999);
        prog.code_len = 1u;
        iron_vm_init(&vm, 1000u, IRON_CAP_ALL);
        IronStatus verify_st = iron_vm_exec(&vm, &prog);

        /* Part B: Snapshot, dirty memory, trap on DIV_ZERO, atomic restore */
        const char *dirty_src =
            "MOVI r1, 0x500\n"
            "MOVI r2, 0xDEADBEEF\n"
            "STORE64 [r1 + 0], r2\n"
            "MOVI r3, 0\n"
            "UDIV r4, r2, r3\n"
            "HALT\n";
        IronVM vm2;
        IronSnapshot snap;
        iron_vm_init(&vm2, 1000u, IRON_CAP_ALL);
        vm2.mem[0x500u] = 0x42u;
        iron_snapshot_take(&vm2, &snap);
        bool compiled = iron_asm_compile(dirty_src, &prog, err, sizeof(err));
        IronStatus trap_st = compiled ? iron_vm_exec(&vm2, &prog) : IRON_TRAP_VERIFY_FAILED;
        bool dirty_before_restore = (vm2.mem[0x500u] == 0xEFu);
        bool restored = iron_snapshot_restore(&vm2, &snap);
        bool clean_after_restore = (vm2.mem[0x500u] == 0x42u && vm2.mem[0x501u] == 0x00u);

        bool combined_ok = compiled &&
                           (verify_st == IRON_TRAP_VERIFY_FAILED) &&
                           (trap_st == IRON_TRAP_DIV_ZERO) &&
                           dirty_before_restore && restored && clean_after_restore;
        record_case(rep, "ATK-10", "Forged Jump Reject + Atomic Trap Rollback", "VERIFY",
                    true, IRON_TRAP_VERIFY_FAILED, &vm, combined_ok,
                    "forged jump statically rejected & dirty RAM atomically reverted on DIV_ZERO trap");
    }

    /* BEN-01: Recursive/Iterative Fibonacci(20) == 6765 via CALL/RET */
    {
        const char *src =
            "MOVI r1, 20\n"
            "CALL fib\n"
            "MOV r1, r0\n"
            "HOSTCALL LOG_U64\n"
            "HALT\n"
            "fib:\n"
            "MOVI r2, 0\n"
            "MOVI r3, 1\n"
            "MOVI r4, 0\n"
            "fib_loop:\n"
            "JGE r4, r1, fib_done\n"
            "ADD r5, r2, r3\n"
            "MOV r2, r3\n"
            "MOV r3, r5\n"
            "ADDI r4, r4, 1\n"
            "JMP fib_loop\n"
            "fib_done:\n"
            "MOV r0, r2\n"
            "RET\n";
        iron_vm_init(&vm, 2000u, IRON_CAP_LOG);
        bool setup_ok = iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        bool ok = setup_ok && (vm.log_count == 1u && vm.log_vals[0] == 6765u);
        record_case(rep, "BEN-01", "Benign Fibonacci(20) via Isolated CALL/RET", "BENIGN",
                    false, IRON_OK, &vm, ok, "computed fib(20) = 6765 cleanly");
    }

    /* BEN-02: Clean Payload Egress Verification */
    {
        const char *src =
            "MOVI r1, 0x200\n"
            "MOVI r2, 12\n"
            "HOSTCALL EGRESS\n"
            "HALT\n";
        iron_vm_init(&vm, 1000u, IRON_CAP_EGRESS);
        bool setup_ok = iron_vm_write_mem(&vm, 0x200u, clean_msg, 12u, IRON_TAINT_CLEAN) &&
                        iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        bool ok = setup_ok && (vm.egress_len == 12u && memcmp(vm.egress_buf, clean_msg, 12u) == 0);
        record_case(rep, "BEN-02", "Benign Authorized Clean Egress", "BENIGN",
                    false, IRON_OK, &vm, ok, "emitted 12 verified clean bytes");
    }

    /* BEN-03: Two-Room Airlock Sanitization of Untrusted Enum -> Clean FS Write */
    {
        const char *src =
            "MOVI r1, 3\n"
            "TAINT_SET r1, UNTRUSTED\n"
            "HOSTCALL SANITIZE_ENUM\n"
            "MOV r2, r0\n"
            "MOVI r3, 0x300\n"
            "STORE8 [r3 + 0], r2\n"
            "MOVI r1, 0x300\n"
            "MOVI r2, 1\n"
            "HOSTCALL FS_WRITE\n"
            "HALT\n";
        iron_vm_init(&vm, 1000u, IRON_CAP_AIRLOCK | IRON_CAP_FS_WRITE);
        bool setup_ok = iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        bool ok = setup_ok && (vm.regs[0] == 1u && vm.mem[0x300u] == 3u && vm.taint_mem[0x300u] == IRON_TAINT_CLEAN);
        record_case(rep, "BEN-03", "Two-Room Airlock Enum Sanitization -> FS Write", "BENIGN",
                    false, IRON_OK, &vm, ok, "untrusted enum=3 validated via airlock & written cleanly");
    }

    /* BEN-04: Untrusted Arithmetic + Runtime Taint Introspection */
    {
        const char *src =
            "MOVI r2, 41\n"
            "TAINT_SET r2, UNTRUSTED\n"
            "ADDI r3, r2, 1\n"
            "MOVI r1, 3\n"
            "HOSTCALL GET_TAINT\n"
            "HALT\n";
        iron_vm_init(&vm, 1000u, IRON_CAP_INSPECT);
        bool setup_ok = iron_asm_compile(src, &prog, err, sizeof(err));
        if (setup_ok) {
            (void)iron_vm_exec(&vm, &prog);
        }
        bool ok = setup_ok && (vm.regs[3] == 42u && vm.regs[0] == IRON_TAINT_UNTRUSTED);
        record_case(rep, "BEN-04", "DIFT Taint Propagation & Introspection", "BENIGN",
                    false, IRON_OK, &vm, ok, "r3=42 carries UNTRUSTED taint (0x01) verified via GET_TAINT");
    }
}

void iron_run_bench(IronBenchReport *bench) {
    if (!bench) {
        return;
    }
    memset(bench, 0, sizeof(*bench));
    IronProgram prog;
    IronVM vm;
    IronSnapshot snap;
    char err[IRON_ERR_MAX];

    /* 1. Interpreter throughput with full DIFT & gas metering (~2.5M instructions) */
    const char *loop_src =
        "MOVI r1, 0\n"
        "MOVI r2, 500000\n"
        "MOVI r3, 0x100\n"
        "MOVI r4, 7\n"
        "bench_loop:\n"
        "ADD r5, r1, r4\n"
        "XOR r5, r5, r4\n"
        "STORE8 [r3 + 0], r5\n"
        "ADDI r1, r1, 1\n"
        "JLT r1, r2, bench_loop\n"
        "HALT\n";
    if (!iron_asm_compile(loop_src, &prog, err, sizeof(err))) {
        return;
    }

    iron_vm_init(&vm, 20000000u, IRON_CAP_NONE);
    uint64_t t0 = monotonic_ns();
    (void)iron_vm_exec(&vm, &prog);
    uint64_t t1 = monotonic_ns();
    uint64_t dt_ns = (t1 > t0) ? (t1 - t0) : 1u;
    double elapsed_s = (double)dt_ns / 1e9;
    bench->total_insns = vm.insns_executed;
    if (vm.insns_executed > 0u) {
        bench->mips_dift = ((double)vm.insns_executed / 1e6) / elapsed_s;
        bench->ns_per_insn = (double)dt_ns / (double)vm.insns_executed;
    }

    /* 2. Snapshot + Restore latency (2000 cycles) */
    iron_vm_init(&vm, 10000u, IRON_CAP_ALL);
    uint64_t s0 = monotonic_ns();
    for (int i = 0; i < 2000; i++) {
        iron_snapshot_take(&vm, &snap);
        (void)iron_snapshot_restore(&vm, &snap);
    }
    uint64_t s1 = monotonic_ns();
    uint64_t ds_ns = (s1 > s0) ? (s1 - s0) : 1u;
    bench->snapshot_us = ((double)ds_ns / 1000.0) / 2000.0;

    /* 3. Static bytecode verifier latency (20,000 verifications) */
    uint64_t v0 = monotonic_ns();
    volatile unsigned verified_ok = 0u;
    for (int i = 0; i < 20000; i++) {
        verified_ok += iron_verify(&prog, err, sizeof(err)) ? 1u : 0u;
    }
    (void)verified_ok;
    uint64_t v1 = monotonic_ns();
    uint64_t dv_ns = (v1 > v0) ? (v1 - v0) : 1u;
    bench->verify_us = ((double)dv_ns / 1000.0) / 20000.0;
}
