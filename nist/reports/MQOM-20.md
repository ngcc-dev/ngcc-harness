# MQOM-20 — Informational: Stale `sha3/Makefile` `libhash.a` rebuilds silently corrupt hashes across `KECCAK_PLATFORM` switches, `arm32_neon` lacks its Keccak assembly file, and parameter headers misstate `w_tot`

Severity: Informational
Status: Confirmed
Layer: Evaluation
Affected: Reference and Optimized C build system (incremental Keccak archive and ARM32 NEON rule), KAT checker, and parameter headers, all 18 parameter sets
Discovery: Moderate
Exploitation: Build and QA defects with no attacker trigger on clean builds: incremental KECCAK_PLATFORM switches corrupt libhash.a SHAKE output (masked by kat_check) and arm32_neon lacks its .s file
Remediation: Local
Credit: Upstream mqom/mqom-v3 commits 22fd585 and 640f367; Freeman Slaughter, with AI assistance; independent 36-directory source/parameter-header audit and tested-host build/KAT-checker reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

## Defect

Three build-system, portability, and header-documentation defects appear
identically across all 36 submitted C directories (18
`Reference_Implementation` and 18 `Optimized_Implementation`, byte-identical
per variant):

1. **In-place `KECCAK_PLATFORM` switches leave stale members in
    `sha3/libhash.a` and silently corrupt SHAKE output while self-referential
    `kat_check` passes
    (`sha3/Makefile:111-166`,
    `generator/PQCgenKAT_check.c:30-31,115-166`):**
    `sha3/Makefile` introduces a `.build-flags-$(CFLAGS_FINGERPRINT)` stamp
    explicitly to avoid mixed-ABI rebuilds without `make clean` (`lines 115-154`),
    but two omissions defeat that mechanism across `KECCAK_PLATFORM` switches:
    - Line `166` updates `libhash.a` in place via `$(AR) rcs $@ $^` without
      first removing `$@` (`rm -f $@`), and `clean` (`line 183`) only removes the
      *current* `$(SPECIFIC_OBJECTS)`. When `KECCAK_PLATFORM` changes (for
      example `opt64 -> avx2`, or `avx2 -> avx512` when benchmarking backends),
      `ar rcs` replaces `COMMON_OBJECTS` (`KeccakHash.o`, `KeccakSponge.o`,
      `KeccakSpongetimes4.o`, `KeccakHashtimes4.o` — now compiled against the
      *new* platform's `KeccakP-1600*-SnP.h` state layout and macros) while
      **appending** the new platform's permutation objects (`KeccakP-1600-AVX2.o`,
      `KeccakP-1600-times4-SIMD256.o`) **behind** the old platform's objects
      (`KeccakP-1600-opt64.o`, `KeccakP-1600-times4-on1.o`), which remain at the
      front of `libhash.a`. The linker resolves `KeccakP1600*` symbols from the
      first matching archive member, linking `avx2`-compiled sponge callers
      (lane-interleaved 256-bit state, no lane complementing) against
      `opt64`-compiled permutation kernels (sequential 200-byte states with
      6-lane bitwise complementing) — or `avx512`-compiled callers against stale
      `avx2` kernels.
    - In addition, line `129` computes `CFLAGS_FINGERPRINT` over `'$(CC)
      $(CFLAGS)'` without `$(HEADERS_INCLUDE)` or `$(KECCAK_PLATFORM)`, so
      switching between two backends with identical `CFLAGS` (e.g.
      `opt64 <-> plain32` or `opt64 <-> aarch64`) produces the identical stamp
      hash and does not even trigger recompilation of `COMMON_OBJECTS`.
    - The resulting binary executes without crashing and deterministically
      computes a corrupted non-SHAKE hash function: `100%` of produced signatures
      disagree with official `KAT/` vectors and fail bidirectional verification
      (`0%`) against any clean build. Worse, running `./kat_gen` followed by
      `./kat_check` (`generator/PQCgenKAT_check.c:30-31`) writes and re-reads
      `./PQCsignKAT_<SK>.rsp` in the local working directory under the same
      corrupted `libhash.a`, printing `Everything is fine!` (`rc == 0`).
    - Addressed post-submission upstream in `mqom/mqom-v3` commit `22fd585`
      (`rm -f $@` before `$(AR) rcs` and adding `$(HEADERS_INCLUDE)` to
      `CFLAGS_FINGERPRINT`).

2. **Missing ARMv7-A NEON Keccak assembly source breaks `KECCAK_PLATFORM=arm32_neon`
    and `FORCE_PLATFORM_ARM32_NEON=1` across all 36 directories
    (`sha3/Makefile:83-93`,
    `Makefile:681-698`):**
    `sha3/Makefile:87-90` declares
    `SPECIFIC_SOURCES=arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s
    arm32_neon/KeccakP-1600-times4-on1.c`, and top-level `Makefile:695-697`
    selects `KECCAK_PLATFORM = arm32_neon` under `FORCE_PLATFORM_ARM32_NEON=1`
    (and auto-selects it on 32-bit ARMv7-A NEON hosts at `lines 786-789`).
    Across all 36 directories, `sha3/arm32_neon/` ships only four files
    (`KeccakP-1600-SnP.h`, `KeccakP-1600-times4-SnP.h`,
    `KeccakP-1600-times4-on1.c`, and `PlSnP-Fallback.inc`), omitting
    `KeccakP-1600-armv7a-le-neon-gcc.s`, so `make` immediately aborts with
    `No rule to make target 'arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s'`.
    Addressed post-submission upstream in `mqom/mqom-v3` commit `640f367`.

3. **`+1`-bit `w_tot` comment formula typo across all 18 parameter headers
    (`mqom3_parameters_cat1_gf16_fast_ot.h:62-69`):**
    Each `mqom3_parameters_*.h` comment defines `w_tot = -log2(p1*p2)` where `p1`
    is the AES truncation-check acceptance probability and `p2` is the One-Tree
    `T_open` acceptance probability (`p2 = 1` on Correlated-Tree sets). Because
    grinding checks `Truncate_{W-1}(c_0 XOR c_1) == 0` (`p1 = 2^{-(W-1)}`, `2`
    AES calls per trial, specification §4.5 physical p. 70),
    `-log2(p1 * p2) = w_tot - 1` (`w_tot = 1 - log2(p1 * p2)`), off by `+1` bit
    in the header comment formula while the numeric macros
    `MQOM3_PARAM_GRIND_WTOT` and
    `MQOM3_PARAM_GRIND_MEAN_TRIALS = round(2^(MQOM3_PARAM_GRIND_WTOT - 1))` are
    exact across all 18 headers. (Unreachable One-Tree DFS path-budget guards in
    `ggm_tree/ggm_tree_large_dfs.c` are tracked separately at the implementation
    layer in [MQOM-21](/nist/reports/MQOM-21.html).)

## Evidence

The standalone reproducer [`reproduce_mqom_20.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MQOM/reproduce_mqom_20.py) pins
`sha3/Makefile`, `generator/PQCgenKAT_check.c`, and all 18
`mqom3_parameters_*.h` headers across all 36 C directories and PASS-gates every
item:

- **Missing `arm32_neon` assembly (36 directories + `make` check):** confirms
    `sha3/arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s` is listed at
    `sha3/Makefile:87-90` yet absent across all 36 directories, and `make -C sha3
    CC=gcc KECCAK_PLATFORM=arm32_neon` fails (`rc == 2`) with `No rule to make
    target 'arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s'`.
- **Live `sha3/Makefile` stale-archive witnesses on `mqom3_cat1_gf16_fast_ct`:**
    - `opt64 -> avx2` in-place rebuild (without `make clean`): `ar t
      sha3/libhash.a` retains `KeccakP-1600-opt64.o` and
      `KeccakP-1600-times4-on1.o` ahead of `KeccakP-1600-AVX2.o` and
      `KeccakP-1600-times4-SIMD256.o`; `count = 0` KAT `sm` SHA-256 changes from
      official `2a26c1a684b9f9e1...` (matched by clean `opt64` and clean `avx2`)
      to `71950760957a5265...`, bidirectional `crypto_sign_open` cross-verification
      against clean `avx2` fails `0 / 8` in both directions, and self-referential
      `./kat_gen && ./kat_check` prints `Everything is fine!` (`rc == 0`) while
      running `./kat_check` against clean `PQCsignKAT_96.rsp` fails (`rc == 252`,
      `KAT_CRYPTO_FAILURE = -4`).
    - `avx2 -> avx512` in-place rebuild (executed automatically when the host CPU
      supports AVX-512F and AVX-512VL): `libhash.a` retains
      `KeccakP-1600-AVX2.o` and `KeccakP-1600-times4-SIMD256.o` at the front,
      producing `sm` SHA-256 `bd60fd9b21c04bf8...` with `0 / 8` bidirectional
      cross-verification against clean `avx512` while self-referential
      `./kat_gen && ./kat_check` again prints `Everything is fine!` (`rc == 0`).
    - `opt64` vs `plain32` stamp collision check: confirms unmodified
      `sha3/Makefile` computes identical `.build-flags-*` stamps under
      `KECCAK_PLATFORM=opt64` and `KECCAK_PLATFORM=plain32` because
      `CFLAGS_FINGERPRINT` omits `$(HEADERS_INCLUDE)`.
    - **Repaired `sha3/Makefile` control (`rm -f $@` + `$(HEADERS_INCLUDE)` in
      `CFLAGS_FINGERPRINT`):** `opt64 -> avx2` in-place rebuild produces a clean
      6-member `libhash.a`, matches official `count = 0` KAT `sm` SHA-256
      `2a26c1a684b9f9e1...`, cross-verifies `8 / 8` bidirectionally with clean
      `avx2`, and separates `opt64` vs `plain32` `.build-flags-*` stamps.
- **18-header `w_tot` comment and macro verification:** confirms all 18
    `mqom3_parameters_*.h` headers carry the `w_tot = -log2(p1*p2)` comment while
    `MQOM3_PARAM_GRIND_MEAN_TRIALS == round(2^(MQOM3_PARAM_GRIND_WTOT - 1))` holds
    across all 18 sets (and `MQOM3_PARAM_GRIND_WTOT == MQOM3_PARAM_W` across all 9
    CT sets).

## Classification and limits

Informational / Confirmed / Evaluation under the classification policy. The
tested clean x86-64 controls pass, and the public harness's shared-library KAT
harness compiles source units directly without `sha3/Makefile` by source
inspection. AArch64/ARM32 targets and `Reference_Implementation_Python` were not
executed or assessed, so no broad unaffected claim is made. All numeric grinding
parameters are exact, and no attacker-reachable vulnerability on the tested clean
builds follows. Compare build/portability evaluation precedent
[SDitH-13](/nist/reports/SDitH-13.html) and One-Tree DFS implementation note
[MQOM-21](/nist/reports/MQOM-21.html).

## Remediation

1. In `sha3/Makefile`, apply upstream commit `22fd585`: add `rm -f $@` before
    `$(AR) rcs $@ $^` at line `166`, include `$(HEADERS_INCLUDE)` in
    `CFLAGS_FINGERPRINT` at line `129`, and delete all platform `*.o` files in
    `clean`. In `generator/PQCgenKAT_check.c`, accept an explicit reference
    `.rsp` path (or compare against `KAT/`) so developer self-tests cannot pass
    against freshly self-generated corrupted vectors.
2. Add the missing `sha3/arm32_neon/KeccakP-1600-armv7a-le-neon-gcc.s` assembly
    unit (upstream commit `640f367`).
3. Update the grinding comment in `mqom3_parameters_*.h` to
    `w_tot = 1 - log2(p1*p2)` (accounting for the two AES calls per grinding
    trial).

## Reproduction

```sh
python3 MQOM/reproduce_mqom_20.py
```

Requires Python 3, x86-64 GCC with AVX2, OpenSSL `libcrypto`, `make`, and `ar`
(exits `77` / `SKIP` if any prerequisite is absent; automatically runs the
additional `avx2 -> avx512` check when the host CPU advertises AVX-512F and
AVX-512VL). Builds strictly in a temporary directory and leaves `submission/`
untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-20
```
