# SDitH-4 — Medium: Measured division-branch timing channel on witness positions and ideal-trace witness recovery

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All 12 parameter sets; the Reference_Implementation tree, and the Optimized_Implementation tree whenever its run-time dispatch falls back to the reference division helper (including x86-64 CPUs without AVX2 or without AES-NI/PCLMULQDQ, builds with -DUSE_REFERENCE_CODE_ONLY=ON, and non-x86 targets if ported)
Discovery: Moderate
Exploitation: Measured fixed-vs-random timing channel in shipped CMake Release key generation isolating rsd.c:264 (and emulated ideal branch trace plus public key recovers the witness for 9 of 9 keys); no key recovery from timings alone
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; measured timing channel and shipped-build verification by Bhabani Sankar Das (@007bsd), with AI assistance (upstream sdith/sdith#20)
Date: 2026-12-16

## Defect

[SDitH-1](/nist/reports/SDitH-1.html) records that the reference helper
`div_rem_u32_ct_ref` branches on `rem >= public_d`
(`ct_utils.c:33` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/ct_utils.c#L33`)) and cites its use while sampling
witness positions (`rsd.c:46-64`), where the branch outcomes are the quotient
of a random 32-bit draw. Key generation also calls the same helper on the
secret witness positions themselves while encoding the solution
(`rsd.c:264` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/rsd.c#L264`)). At that call site the first-level outcomes
equal `pos // mu_1` for each secret position.

Both call sites reach `div_rem_u32_ct_ref` through the `vole_params->ct`
function table, and the package's default CMake `Release` build
(`-O3 -g3 -Wall -Werror -DNDEBUG`, `-DONLY_REF_IMPLEMENTATION`) retains the
secret-dependent conditional jump under both GCC and Clang.

## Evidence

### 1. Emulated ideal branch-trace witness recovery

`reproduce_sdith_4.py` builds `cat1_fast`, `cat3_fast`, and `cat5_fast` from
the reference sources with a temporary instrumented copy of `ct_utils.c` whose
helper logs its branch outcomes, and runs honest key generation for three seeds
per category:

- At `rsd.c:264` the logged outcomes are exactly `pos // mu_1` and match an
  emulation of the helper; at `rsd.c:63` they are the draw quotient.
- From those outcomes, the public matrix, and `y = Hx`, a GF(2) linear solve
  recovers the secret witness for **9 of 9 keys** (224 to 416 unknowns, 488 to
  904 equations, kernel dimension 0).
- Control: without the trace the same system has kernel dimension 9,872 to
  18,960.

### 2. Measured timing channel in shipped CMake `Release` builds

Revised on 2026-12-16 following shipped-build verification and timing
measurements ([ngcc-harness#266](https://github.com/ngcc-dev/ngcc-harness/issues/266),
upstream `sdith/sdith#20`):

- **Shipped object code (`libsdith.a`, CMake `Release` with `-DBUILD_KATS=OFF`):**
  `objdump -d --disassemble=div_rem_u32_ct_ref` confirms that both compilers
  retain the secret `rem < public_d` conditional jump:
  - GCC 15.2 emits `cmp %rsi,%rax` followed by `jb` (`4e`/`51`, 1 secret
    conditional jump inside the 32-round loop).
  - Clang 21.1 unrolls the loop by 2 and emits two `cmp %r8,%r10` + `jb` pairs
    (`74`/`77` and `a4`/`a7`).
  - Replacing the branch with a mask behind an empty-asm value barrier (`NC`)
    eliminates every secret `cmp` + conditional jump, leaving only the public
    `public_d == 0` guard and loop back-edge.
- **Fixed-vs-random timing of `crypto_sign_keypair` (`Reference_Implementation/cat1_fast`):**
  With `pk_seed` held identical across both classes and `randombytes` owned by
  the timing driver (class 0 = fixed `sk_seed` / fixed witness, class 1 = fresh
  random `sk_seed`, interleaved in random order, `rdtsc`/`lfence`, pooled
  95th-percentile crop, Welch `t`-test, threshold `|t| > 4.5` in both replicate
  runs):
  - **Local reproduction on AMD EPYC-Milan (`gcc 15.2`, `N = 40,000` calls/run,
    pinned CPU, seeds `0x4D31A001` / `0x4D31A002`):**
    - Shipped `T-gcc` (both call sites): `-13,105` / `-13,050` cycles
      (`t_crop95 = -947.6` / `-921.5`).
    - Isolated `S264` (only `rsd.c:264` keeps the branchy helper; `rsd.c:63`
      switched to the branch-free helper): **`-3,413` / `-3,315` cycles**
      (`~5.3%`–`5.4%`, `t_crop95 = -343.0` / `-341.4`; repeated runs on this
      host span `~5.2%`–`5.5%`, `-3.3k` to `-3.5k` cycles, `|t| = 267..444`).
    - Negative control `NC` (both sites branch-free via value barrier):
      `-30.8` / `+2.3` cycles (`t_crop95 = -1.56` / `+0.12`).
    - Positive control `PC` (`NC` + injected `inj_work(300)` secret branch):
      `-398.8` / `+372.5` cycles (`t_crop95 = -19.66` / `+18.52`, sign tracking
      bit 0 of `sk_fixed`).
  - **External Kaby Lake and Whiskey Lake measurements ([ngcc-harness#266](https://github.com/ngcc-dev/ngcc-harness/issues/266), `N = 300,000` calls/run):**
    - Intel Xeon E3-1505M v6 (Kaby Lake, `gcc 15.2` and `clang 21.1`): shipped
      `T-gcc` gives `-8,078` to `-8,769` cycles (`|t| = 79..887`), shipped
      `T-clang` gives `-10,612` to `-13,110` cycles (`|t| = 350..1,256`),
      isolated `S264` gives **`-644` to `-884` cycles** on core 3
      (`|t| = 151..189`) and **`-1,053` to `-1,059` cycles** on core 2
      (`|t| = 36.9..188.2`), `NC` stays at `|t| <= 1.3` (core 3) / `<= 1.6`
      (core 2), and `PC` (`inj_work(100)`) fires cleanly (`|t| = 63.5..71.2` on
      core 3).
    - Intel Core i5-8265U (Whiskey Lake, `gcc 13.3`): shipped `gcc` gives
      `-1,783` cycles (`t = -94.1`), `S264` gives `-346` cycles (`t = -22.3`),
      `NC` gives `t = -1.07`, and a **two-fixed-witnesses contrast (A vs B)**
      where both classes have equal branch-predictor training still differs by
      `-162` cycles (`t = -9.7`), confirming that timing depends on witness
      values and not solely on predictor training.
  - Across all hosts, `NC` still executes the portable AES T-table PRG on
    `sk_seed` ([SDitH-1](/nist/reports/SDitH-1.html)), which produces no measurable
    fixed-vs-random timing shift at this resolution.

## Classification and limits

**Medium / Confirmed / Side-channel** (upgraded from `Low` on 2026-12-16 under
the measured-channel row of the constant-time ladder, "repeated secret leakage,
measured channel, or material rewrite; no recovery"):

- **Whole-call aggregation and repeated-witness requirement:** whole-call
  timing aggregates all `224` encoding divisions at Category I (`56` witness
  positions × `4` mux levels) and does not yield per-division branch outcomes.
  In a pre-registered one-shot test on Kaby Lake (`300,000` fresh witnesses per
  run × 2 runs), correlation between cropped `crypto_sign_keypair` cycles and
  the taken-branch count at `rsd.c:264` did not pass the `|t| > 4.5`
  in-both-runs threshold (`|t| <= 2.9` for isolated `S264` covering `rsd.c:264`
  only; `t = 2.5` and `5.3` for shipped `T-gcc`, which also includes `rsd.c:63`,
  failing the pre-registered two-run `|t| > 4.5` criterion). The measured timing
  channel therefore requires repeated
  regeneration of the same witness (for example, deterministic key
  re-derivation from a stored seed); normal once-per-key generation is not
  shown to leak through whole-call timing alone.
- **No key recovery from timings alone:** the 9/9 witness recovery still relies
  on an emulated ideal branch trace rather than physical timings. Because two
  gaps remain between the measured whole-call distinguisher and recovery
  (repeated regeneration and whole-call aggregation rather than per-division
  outcomes), this finding is rated **Medium** rather than **High** (which
  requires at most one gap between oracle and recovery).
- **Coverage:** ideal-trace recovery exercises `cat1_fast`, `cat3_fast`, and
  `cat5_fast`; timing is measured on `cat1_fast` (`ct_utils.c` and `rsd.c` are
  byte-identical across all 12 parameter directories). The AVX2 helper
  `div_rem_u32_ct_avx` uses `cmp`/`sbbq` masks and has no secret branch (source
  check).

**Optimized-tree signing/verification availability note:** Although
`README.txt:10-12` and
`Optimized_Implementation/cat1_fast/CMakeLists.txt:21-27` (`SDitH/submission/submission_package/Optimized_Implementation/cat1_fast/CMakeLists.txt#L21`)
state that `Optimized_Implementation` binaries run on x86-64 machines without
AVX2 via `__builtin_cpu_supports`, only `vole_parameters_init_with_variant`
(`vole_parameters.c:156-170` (`SDitH/submission/submission_package/Optimized_Implementation/cat1_fast/src/vole_parameters.c#L156`))
performs run-time dispatch;
`lib/sha3/CMakeLists.txt:46-49` (`SDitH/submission/submission_package/Optimized_Implementation/cat1_fast/lib/sha3/CMakeLists.txt#L46`)
unconditionally links
`lib/sha3/avx2/KeccakP-1600-AVX2.s` (`SDitH/submission/submission_package/Optimized_Implementation/cat1_fast/lib/sha3/avx2/KeccakP-1600-AVX2.s#L34`)
(starting with `vpxor %ymm0,%ymm0,%ymm0` at `KeccakP1600_Initialize`, byte-identical
across all 12 `Optimized_Implementation` directories) whenever `X86_LINUX` is
set and `USE_REFERENCE_CODE_ONLY` is not enabled
([SDitH-13](/nist/reports/SDitH-13.html), [ngcc-harness#261](https://github.com/ngcc-dev/ngcc-harness/issues/261)).
Because `sdith_keygen` does not call SHAKE, key generation in default
`Optimized_Implementation` builds on non-AVX2 x86-64 CPUs still falls back to
and executes `div_rem_u32_ct_ref` (so those systems remain affected by this
key-generation finding), while subsequent signing and verification fault with
`SIGILL` upon entering AVX2 Keccak (unlike x86-64 CPUs with AVX2 lacking
AES-NI/PCLMULQDQ, or `-DUSE_REFERENCE_CODE_ONLY=ON` builds, where the entire
API runs).

## Remediation

Local: replace the conditional branch in `div_rem_u32_ct_ref`
(`src/ct_utils.c:33-36`) with branch-free masking behind a compiler value
barrier so neither GCC nor Clang can reintroduce a conditional jump (matching
the verified `NC` control and the AVX2 helper's masked design):

```c
uint64_t mask = -((((rem - (uint64_t)public_d) >> 63) ^ 1));  /* ~0 iff rem >= d */
__asm__("" : "+r"(mask));
rem -= (uint64_t)public_d & mask;
quo |= (uint32_t)(mask & 1) << i;
```

This single local change fixes both `rsd.c:264` (this report) and `rsd.c:63`
([SDitH-1](/nist/reports/SDitH-1.html)).

## Reproduction

```sh
python3 SDitH/reproduce_sdith_4.py
```

On x86-64 Linux with `gcc`, `cmake`, `make`, `objdump` (and `clang` if
present), and working Linux CPU affinity pinning
(`os.sched_getaffinity`/`os.sched_setaffinity`), the script runs all
source-pinning checks, the 9-key ideal branch-trace witness recovery with
underdetermined control, the shipped CMake `Release` disassembly check on
`div_rem_u32_ct_ref`, and the two-seed fixed-vs-random timing witness (`T-gcc`,
`S264`, `NC`, and `PC`) pinned to a single CPU; if pinning is unavailable or
fails in default timing mode, it exits `77` (`SKIP`) rather than running
unpinned. Pass `--skip-timing` to run only the source and ideal-trace checks on
non-x86-64 hosts or environments without CPU pinning.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-4
```
