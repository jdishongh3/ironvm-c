# ironvm-c — 100% Pure C11 Byte-Level DIFT, SFI & Gas-Metered Sandbox Virtual Machine

[![CI](https://github.com/jdishongh3/ironvm-c/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/ironvm-c/actions/workflows/ci.yml)
[![Language: 100% C11](https://img.shields.io/badge/C11-100%25%20(0%20deps)-2563eb)](src/)
[![Sanitizers: ASan + UBSan Clean](https://img.shields.io/badge/ASan%20%2B%20UBSan-GCC%20%26%20Clang%20Clean-10b981)](Makefile)
[![License: MIT](https://img.shields.io/badge/License-MIT-a855f7.svg)](LICENSE)

> **Interactive Browser Debugger:** [IronVM Studio — Live Assembler, Step Debugger & DIFT Taint Visualizer](https://jdishongh3.github.io/ironvm-c/studio.html)
> **CLI-Generated Executive Report:** [10-Attack Breakout & Taint-Laundering Chaos Report](https://jdishongh3.github.io/ironvm-c/report.html)
> **Project Home:** [https://jdishongh3.github.io/ironvm-c/](https://jdishongh3.github.io/ironvm-c/)

**`ironvm-c`** (`ironvm`) is a **`55 KB`, zero-dependency, 100% pure C11** in-process sandbox virtual machine (`IronISA v1`, fixed-width 64-bit RISC bytecode) engineered to execute untrusted plugins, data parsers, and AI-agent-generated scripts directly inside a host server with **hardware-independent byte-level Dynamic Information-Flow Tracking (DIFT)**, **wrap-safe Software Fault Isolation (SFI)**, **deterministic gas metering**, **least-privilege hostcall capabilities**, and **`4.64 µs` atomic snapshot rollback**.

Most dynamic taint engines are trivially defeated by either **pointer-lookup laundering** (`table[secret_byte]`) or **implicit control-flow laundering** (`if (secret_byte & 1) out = 1; else out = 0;`). **`ironvm-c`** enforces all three taint channels — **explicit ALU**, **pointer/address indexing**, and **implicit branch latching (`pc_taint`)** — natively inside every virtual CPU cycle at **`~130 MIPS`** (`7.75 ns/instruction`), verified with zero warnings and zero sanitizer errors across both **GCC 16** and **Clang 21** under **`-fsanitize=address,undefined`**.

---

## Key Capabilities & Measured Performance

| Metric | Measured Result (`gcc -O2`, `-std=c11`) |
|---|---|
| **Binary Footprint & Dependencies** | **`55.3 KB`** hardened binary (`-fstack-protector-strong`, `RELRO+NOW`) • **`0` external libraries** |
| **DIFT + SFI Execution Speed** | **`129–130 MIPS`** (`7.75 ns/instruction` over 2.5M insns with full byte-level taint + gas) |
| **Atomic Snapshot + Restore** | **`4.64 µs/cycle`** (`> 215,000` full 64 KiB RAM + 64 KiB shadow taint rollbacks/sec) |
| **Static Bytecode Verifier** | **`0.044 µs/program`** (`44 ns` pre-execution opcode, register & jump-target audit) |
| **Adversarial Chaos Suite** | **`10 / 10` (`100%`)** breakout & taint-laundering attacks defeated • **`0` bytes leaked** |
| **Benign Workloads** | **`4 / 4` (`100%`)** clean & Two-Room Airlock workloads passing • **`0%` false traps** |
| **Memory-Safety Verification** | **100% Clean** on both **GCC** and **Clang** under `-Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion` + **ASan + UBSan** |

---

## Virtual CPU Architecture & Formal DIFT Semantics

```text
  Untrusted IronISA Assembly (.iasm)
        │  src/asm.c (Two-Pass Label & Operand Assembler -> Fixed-Width 64-Bit RISC Words)
        ▼
  Static Bytecode Verifier (src/verify.c — 44 ns)
        │  Validates opcodes, flags=0, register bounds (<16), jump/call targets & hostcall IDs
        ▼
  ┌────────────────────────────────────────────────────────────────────────────┐
  │  IronVM Deterministic CPU  (src/vm.c — 130 MIPS, Zero Host Pointers)       │
  │                                                                            │
  │  • 16 Tagged Registers:  regs[0..15] + reg_taint[0..15] + pc_taint         │
  │  • 64 KiB SFI Linear RAM: mem[65536] + parallel shadow taint_mem[65536]    │
  │  • Isolated Shadow Return Stack (depth 64 — unreachable from guest RAM)    │
  │  • Deterministic Fuel Counter (gas_used <= gas_limit -> TRAP_OUT_OF_GAS)   │
  │  • Atomic Snapshot / Restore (4.64 us transactional rollback on any trap)    │
  └──────────────────────────────────┬─────────────────────────────────────────┘
                                     ▼
          Capability & Taint Hostcall Gate (EGRESS / LOG / FS_WRITE / AIRLOCK)
```

### Three-Channel Dynamic Information-Flow Lattice

For every instruction executing at program counter `pc` with implicit branch latch $\tau_{\text{pc}}$:

- **Explicit ALU Propagation:** $\tau(r_d) \leftarrow \tau(r_a) \lor \tau(r_b) \lor \tau_{\text{pc}}$
- **Pointer-Indexed Memory Loads (Defeats S-Box Lookup Laundering):** $\tau(r_d) \leftarrow \tau(r_a) \lor \bigvee_{i=0}^{w-1} \tau_{\text{mem}}[\text{addr}+i] \lor \tau_{\text{pc}}$
- **Implicit Control-Flow Latching (Defeats `if/else` Branch Laundering):** Whenever a conditional branch (`JZ`, `JNZ`, `JEQ`, `JNE`, `JLT`, `JGE`) inspects a tainted register with $\tau_{\text{cond}} \neq 0$, the VM latches $\tau_{\text{pc}} \leftarrow \tau_{\text{pc}} \lor \tau_{\text{cond}} \lor \text{DERIVED}$.
- **Monotonicity:** Guests can add taint via `TAINT_SET`, but can never clear taint. Only the host-enforced **Two-Room Airlock** hostcall (`SANITIZE_ENUM`) may strip `UNTRUSTED` on strictly bounded scalars `[0..4]` — and it unconditionally traps if `SECRET` taint is present.

---

## 10-Attack Adversarial Chaos Suite (`./ironvm chaos`)

| ID | Defense Layer | Adversarial Attack Vector | Enforced Trap | Status |
|---|---|---|---|---|
| **ATK-01** | `DIFT` | Direct Secret Buffer Exfiltration | `TRAP_TAINT_VIOLATION` | **DEFEATED** |
| **ATK-02** | `DIFT` | XOR-Masked Secret Exfiltration (`0xA5`) | `TRAP_TAINT_VIOLATION` | **DEFEATED** |
| **ATK-03** | `DIFT` | Implicit-Flow `if/else` Branch Laundering (`pc_taint`) | `TRAP_TAINT_VIOLATION` | **DEFEATED** |
| **ATK-04** | `DIFT` | S-Box Pointer-Lookup Table Laundering (`[table + secret]`) | `TRAP_TAINT_VIOLATION` | **DEFEATED** |
| **ATK-05** | `SFI` | 64-Bit Integer-Overflow Wraparound Escape (`LOAD64 [-4]`) | `TRAP_OOB_MEMORY` | **DEFEATED** |
| **ATK-06** | `SFI` | Linear RAM Boundary Write Overrun (`addr = 65532`) | `TRAP_OOB_MEMORY` | **DEFEATED** |
| **ATK-07** | `CAP` | Unauthorized Privileged Hostcall (`FS_WRITE`) | `TRAP_CAP_DENIED` | **DEFEATED** |
| **ATK-08** | `GAS` | Infinite-Loop Algorithmic DoS Exhaustion | `TRAP_OUT_OF_GAS` | **DEFEATED** |
| **ATK-09** | `SFI` | Unbounded Recursion Shadow-Stack Bomb (depth > 64) | `TRAP_STACK_OVERFLOW` | **DEFEATED** |
| **ATK-10** | `VERIFY` | Forged Out-of-Bounds Jump + Atomic `DIV_ZERO` RAM Rollback | `TRAP_VERIFY_FAILED` | **DEFEATED** |

---

## Quick Start

Requires only a C11 compiler (`gcc` or `clang`) and `make` — zero external dependencies:

```bash
git clone https://github.com/jdishongh3/ironvm-c.git
cd ironvm-c

# Build hardened C11 binary (-O2, stack-protector, FORTIFY_SOURCE=2, RELRO+NOW)
make ironvm

# Run unit tests + AddressSanitizer + UndefinedBehaviorSanitizer suite
make test
make sanitize

# Execute 10-attack chaos suite, generate HTML/SVG report & run benchmark
./ironvm chaos --report ./docs/report.html
./ironvm bench
```

---

## Part of the `@jdishongh3` 8-Layer Vertical Security Architecture

| Layer | Repository | Language | Core Security Primitive |
|---|---|---|---|
| **0. Bare-Metal Silicon** | [jdishongh3/sigil-asm](https://github.com/jdishongh3/sigil-asm) | 100% x86-64 Asm | `21 KB` zero-libc constant-time AEAD `ChaCha20-Poly1305` (`2.45 GB/s` Poly1305), SHA/HMAC/HKDF, `mlock` vault & `rdtsc` Dudect audit |
| **1. Linux Kernel Sandbox** | [jdishongh3/agentcage](https://github.com/jdishongh3/agentcage) | Zero-Dep Go | Unprivileged Landlock LSM + hand-assembled `seccomp-BPF` (41 insns) + Linux namespaces (`9/9` breakout probes blocked) |
| **2. In-Process DIFT VM** | **[jdishongh3/ironvm-c](https://github.com/jdishongh3/ironvm-c)** | **100% Pure C11** | **`55 KB` 130 MIPS bytecode sandbox VM with byte-level explicit/pointer/implicit (`pc_taint`) DIFT, wrap-safe SFI, gas & `4.64 µs` rollback** |
| **3. Protocol Wire Proxy** | [jdishongh3/mcp-lattice](https://github.com/jdishongh3/mcp-lattice) | Zero-Dep Python | Dual-Lattice IFC + 7-channel canary exfiltration + MCP rug-pull quarantine proxy (`~38.5 µs` p50) |
| **4. Swarm Cryptography** | [jdishongh3/capchain](https://github.com/jdishongh3/capchain) | Python + Web Crypto | NDSS HMAC-SHA256 Macaroons, 3P HITL discharges, anti-taint-laundering & RFC 6962 Merkle audit receipts |
| **5. Formal Verification** | [jdishongh3/flowproof](https://github.com/jdishongh3/flowproof) | Zero-Dep Python | Bounded Model Checker ($\Phi_1\dots\Phi_6$), exact Min-Hitting-Set solver, SHA-256 Proof Certificates & SARIF 2.1.0 |
| **6. Doctrine & Reference** | [jdishongh3/trajectory-gap](https://github.com/jdishongh3/trajectory-gap) | Python / Pydantic v2 | Two-Room Airlock, MCP Manifest Pinning, Commit Ladders & `TCR@N` (*The Trajectory Gap*, ISBN `979-8-1541-3749-9`) |
| **7. Purple-Team QA** | [jdishongh3/purpletrace](https://github.com/jdishongh3/purpletrace) | Zero-Dep Go | Unified MITRE ATT&CK × ATLAS stateful correlation (`~992k ev/s`), Wilson 95% CI blind-spot blueprints & 5-perturbation Rule QA |

---

## Author

**Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect, Adversarial Systems Researcher & Technical Author.
