#include "ironvm.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(void) {
    printf(
        "ironvm-c v%s — 100%% Pure C11 DIFT + SFI + Gas-Metered Sandbox Virtual Machine\n\n"
        "Usage:\n"
        "  ironvm selftest                        Run quick chaos & benign self-verification\n"
        "  ironvm chaos [--report out.html]       Run 10-attack breakout suite + 4 benign baselines\n"
        "  ironvm bench                           Run DIFT MIPS, snapshot/restore & verifier benchmarks\n"
        "  ironvm run <file.iasm> [--gas N]       Assemble, statically verify & execute IronISA file\n"
        "  ironvm disasm <file.iasm>              Assemble & print annotated 64-bit bytecode disassembly\n"
        "  ironvm version                         Print version & architecture limits\n",
        IRON_VERSION_STR
    );
}

static bool parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || !out || !isdigit((unsigned char)s[0])) {
        return false;
    }
    for (const char *p = s; *p != '\0'; p++) {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static char *read_file_all(const char *path) {
    static const size_t max_src_bytes = 1048576u;
    FILE *f = fopen(path, "rb");
    if (!f) {
        return NULL;
    }
    size_t cap = 4096u;
    size_t len = 0u;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        fclose(f);
        return NULL;
    }

    for (;;) {
        if (cap - len <= 1u) {
            if (len >= max_src_bytes) {
                /* Probe one extra byte to fail closed if input exceeds 1 MiB */
                char extra = 0;
                size_t probe = fread(&extra, 1u, 1u, f);
                bool bad = (probe > 0u) || (ferror(f) != 0);
                fclose(f);
                if (bad) {
                    free(buf);
                    return NULL;
                }
                break;
            }
            size_t next_cap = (cap < max_src_bytes / 2u) ? (cap * 2u) : (max_src_bytes + 1u);
            char *grown = (char *)realloc(buf, next_cap);
            if (!grown) {
                fclose(f);
                free(buf);
                return NULL;
            }
            buf = grown;
            cap = next_cap;
        }
        size_t want = (cap - 1u) - len;
        size_t nr = fread(buf + len, 1u, want, f);
        len += nr;
        if (nr < want) {
            bool io_err = (ferror(f) != 0);
            fclose(f);
            if (io_err) {
                free(buf);
                return NULL;
            }
            break;
        }
    }

    if (memchr(buf, '\0', len) != NULL) {
        free(buf);
        return NULL;
    }
    buf[len] = '\0';
    return buf;
}

static int cmd_chaos(const char *report_path) {
    IronChaosReport chaos;
    IronBenchReport bench;
    iron_run_chaos(&chaos);
    iron_run_bench(&bench);

    printf("=== ironvm-c v%s — 10-Attack Adversarial Chaos & Benign Suite ===\n", IRON_VERSION_STR);
    for (size_t i = 0u; i < chaos.total; i++) {
        const IronChaosResult *r = &chaos.results[i];
        printf("  [%s] %-6s %-6s | %-44s | %s (gas=%llu)\n",
               r->passed ? "PASS" : "FAIL",
               r->id,
               r->category,
               r->name,
               iron_status_name(r->actual),
               (unsigned long long)r->gas_used);
    }
    printf("--------------------------------------------------------------------------\n");
    printf("Attacks Defeated: %zu/%zu  |  Benign Passed: %zu/%zu  |  DIFT Speed: %.1f MIPS\n",
           chaos.attacks_blocked, chaos.attacks_total,
           chaos.benign_passed, chaos.benign_total,
           bench.mips_dift);

    if (report_path) {
        if (!iron_write_html_report(report_path, &chaos, &bench)) {
            fprintf(stderr, "error: failed to write HTML report to %s\n", report_path);
            return 1;
        }
        printf("Wrote HTML/SVG executive report to %s\n", report_path);
    }

    return (chaos.attacks_blocked == chaos.attacks_total &&
            chaos.benign_passed == chaos.benign_total) ? 0 : 1;
}

static int cmd_bench(void) {
    IronBenchReport bench;
    iron_run_bench(&bench);
    printf("=== ironvm-c v%s — Pure C11 DIFT + SFI Performance Benchmark ===\n", IRON_VERSION_STR);
    printf("  DIFT Interpreter Throughput : %.2f MIPS (%.2f ns/insn over %llu insns)\n",
           bench.mips_dift, bench.ns_per_insn, (unsigned long long)bench.total_insns);
    printf("  Atomic Snapshot + Restore   : %.2f us/cycle (64 KiB RAM + 64 KiB shadow taint)\n",
           bench.snapshot_us);
    printf("  Static Bytecode Verifier    : %.3f us/program\n", bench.verify_us);
    return 0;
}

static int cmd_run_or_disasm(const char *path, bool do_disasm, uint64_t gas_limit) {
    char *src = read_file_all(path);
    if (!src) {
        fprintf(stderr, "error: cannot read %s\n", path);
        return 1;
    }
    IronProgram prog;
    char err[IRON_ERR_MAX];
    if (!iron_asm_compile(src, &prog, err, sizeof(err))) {
        fprintf(stderr, "assemble error: %s\n", err);
        free(src);
        return 1;
    }
    free(src);

    if (!iron_verify(&prog, err, sizeof(err))) {
        fprintf(stderr, "verify error: %s\n", err);
        return 1;
    }

    if (do_disasm) {
        printf("=== IronISA Disassembly (%u instructions) ===\n", (unsigned)prog.code_len);
        for (uint32_t pc = 0u; pc < prog.code_len; pc++) {
            char line[128];
            iron_disasm_insn(prog.code[pc], line, sizeof(line));
            printf("  %04u:  %016llx  %s\n", (unsigned)pc, (unsigned long long)prog.code[pc], line);
        }
        return 0;
    }

    IronVM vm;
    iron_vm_init(&vm, gas_limit, IRON_CAP_ALL);
    IronStatus st = iron_vm_exec(&vm, &prog);
    printf("status=%s insns=%llu gas=%llu/%llu pc_taint=0x%02x r0=%llu\n",
           iron_status_name(st),
           (unsigned long long)vm.insns_executed,
           (unsigned long long)vm.gas_used,
           (unsigned long long)vm.gas_limit,
           (unsigned)vm.pc_taint,
           (unsigned long long)vm.regs[0]);
    if (st != IRON_OK) {
        fprintf(stderr, "trap@pc=%u (%s): %s\n", (unsigned)vm.trap_pc,
                iron_opcode_name((IronOpcode)vm.trap_opcode), vm.trap_detail);
        return 1;
    }
    for (size_t i = 0u; i < vm.log_count; i++) {
        printf("log[%zu] = %llu\n", i, (unsigned long long)vm.log_vals[i]);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage();
        return 2;
    }

    if (strcmp(argv[1], "selftest") == 0) {
        if (argc != 2) {
            fprintf(stderr, "error: unexpected argument for selftest: %s\n", argv[2]);
            return 2;
        }
        return cmd_chaos(NULL);
    }
    if (strcmp(argv[1], "chaos") == 0) {
        const char *rep_path = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--report") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "error: --report requires an output path\n");
                    return 2;
                }
                rep_path = argv[++i];
            } else {
                fprintf(stderr, "error: unknown option for chaos: %s\n", argv[i]);
                return 2;
            }
        }
        return cmd_chaos(rep_path);
    }
    if (strcmp(argv[1], "bench") == 0) {
        if (argc != 2) {
            fprintf(stderr, "error: unexpected argument for bench: %s\n", argv[2]);
            return 2;
        }
        return cmd_bench();
    }
    if (strcmp(argv[1], "run") == 0 && argc >= 3) {
        uint64_t gas = 100000u;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--gas") == 0) {
                if (i + 1 >= argc || !parse_u64_strict(argv[i + 1], &gas)) {
                    fprintf(stderr, "error: --gas requires a non-negative 64-bit integer\n");
                    return 2;
                }
                i++;
            } else {
                fprintf(stderr, "error: unknown option for run: %s\n", argv[i]);
                return 2;
            }
        }
        return cmd_run_or_disasm(argv[2], false, gas);
    }
    if (strcmp(argv[1], "disasm") == 0 && argc == 3) {
        return cmd_run_or_disasm(argv[2], true, 0u);
    }
    if (strcmp(argv[1], "version") == 0 || strcmp(argv[1], "--version") == 0) {
        printf("ironvm-c v%s (pure C11, %u regs, %u KiB SFI RAM, shadow DIFT + pc_taint)\n",
               IRON_VERSION_STR, IRON_NUM_REGS, IRON_MEM_SIZE / 1024u);
        return 0;
    }
    if (strcmp(argv[1], "help") == 0 || strcmp(argv[1], "--help") == 0) {
        print_usage();
        return 0;
    }

    print_usage();
    return 2;
}
