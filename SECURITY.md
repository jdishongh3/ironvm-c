# Security Policy & Sandbox Isolation Model

## Threat Model & Defensive Guarantees

`ironvm-c` (https://github.com/jdishongh3/ironvm-c) is a **100% pure C11**, zero-dependency in-process bytecode sandbox virtual machine engineered to execute untrusted plugins, data parsers, and agent-generated scripts safely inside a host process.

Five orthogonal isolation boundaries are enforced deterministically:

1. **Static Bytecode Verification (`iron_verify`):** Rejects malformed opcodes, out-of-range registers (`>= 16`), misaligned or out-of-bounds jump/call targets, and unknown hostcall IDs before a single instruction executes.
2. **Software Fault Isolation (SFI):** All guest loads/stores operate inside a bounded linear memory array using unsigned wrap-safe bounds validation (`addr <= mem_size && width <= mem_size - addr`), preventing integer-overflow wraparound escapes. Call return addresses live on an isolated shadow stack unreachable from guest RAM.
3. **Byte-Level Dynamic Information-Flow Tracking (DIFT):** Every register (`r0..r15`) and every byte of linear memory carries a shadow taint bitmask (`TAINT_UNTRUSTED`, `TAINT_SECRET`). Propagation covers **explicit ALU flows**, **pointer/address-indexed table lookups** (blocking S-Box laundering), and **implicit control-flow branches** via monotonic `pc_taint` (blocking `if (secret) x = 1` laundering).
4. **Least-Privilege Capabilities & Deterministic Gas Metering:** Hostcalls require explicit capability bits and pass taint-sink policies; every instruction consumes deterministic fuel to eliminate infinite-loop DoS.
5. **Memory-Safe Hardened C11 Build:** Compiled with `-std=c11 -Wall -Wextra -Werror -Wpedantic -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now` and verified continuously under AddressSanitizer (`ASan`) and UndefinedBehaviorSanitizer (`UBSan`) on both GCC and Clang.

## Reporting a Vulnerability

If you discover a VM escape, SFI bounds bypass, DIFT taint-laundering bypass, or memory-safety defect in `ironvm-c`, please report it privately via a GitHub Security Advisory at `https://github.com/jdishongh3/ironvm-c/security/advisories/new`.
