# Constant-time review — 26 SQIsign2d-push1/2

Scope: initial source triage covered the representative reference instance `Implementations/sqisign2d_lvl1/src/sqisigndim2/ref/sqisigndim2x/sign.c`; the dated checks below extend across all four `sqisign2d_lvl{1..4}` trees. This is a targeted review, not a constant-time certification.

Secret: ideal/isogeny trapdoor, signing randomness and intermediate quaternion/curve values. Public: verification key, challenge and final signature.

- Branch/loop trace: `Implementations/sqisign2d_lvl1/src/sqisigndim2/ref/sqisigndim2x/sign.c:690` — The sampling search `while (!found && count < 50)` processes a secret response candidate; no concrete timing/key-recovery witness has been established.
- Table lookups and division/remainder: this source triage does not certify their absence or constant-time compilation. Only the explicitly traced operands above are classified. Public lengths, fixed parameters and verifier checks are not findings.

Assessment: Every signature computes a Hermite normal form over the secret ideal with GMP's variable-time extended Euclid, filed from the source as `sign-26-8` (Medium, because the repair is not local). The rest of the GMP-based quaternion arithmetic on the secret ideal is also variable-time and is not rated. A compiler/architecture-specific timing and cache test is still needed before claiming constant-time behavior or exploitable leakage.

Recheck the cited source line and its caller before reusing this result. A timing claim requires controlled same-public-input tests with changed secret state and a public-value control.

Checks of 2026-12-28:
- Compiled prime-field subtraction (`fp_{13178,191118,263156,527324}.c`, all four levels): under GCC 15.2.0 with the candidate's shipped CMake Release flags (`.cmake/flags.cmake:28–31`: `-O3 -std=c99 -fvisibility=hidden -funroll-loops`) or static `-O2`/`-O3` (Level-1 static `-O2` in the registered witness; static `-O3` in separate audit runs), `fiat_p*_sub` inlines `fiat_p*_cmovznz_u64`/`addcarryx_u64` and compiles into secret-dependent conditional borrow branches (`je`; `2/4/4/9` Valgrind errors on Levels 1–4, with Level-1 `objdump` confirming `2` `je` jumps), propagating to `28,086/18,360/9,216` errors in Level-1 `xDBLMUL`/`xMUL`/`ec_ladder3pt` under GCC `-O2 -funroll-loops`. By contrast, NGCC harness `-O2 -fPIC -shared` builds without `-fvisibility=hidden` (prebuilt `lvl1..4` `.so` disassembly plus Level-1 dynamic Valgrind control), Clang 21.1.8 (4-level CMake Release and Level-1 EC Valgrind controls; branchless `cmov` disassembly in separate audit runs), and a Level-1 1-line inline-asm barrier in `fiat_p13178_cmovznz_u64` remain branchless (`0` errors in tested runs). Filed as `sign-26-14` (Low); no timing measurement has been made.
