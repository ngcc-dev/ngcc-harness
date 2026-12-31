# SDitH-9 — Low: C11 strict-aliasing and alignment UB in portable GF(2^128) and GF(2^256) causes GCC LTO signature faults and -Os verifier crashes

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference and Optimized portable GF(2^128) (GCC -flto/-Os, Cat I) and GF(2^256) (x86-64 GCC -Os non-NDEBUG, Cat V)
Discovery: Moderate
Exploitation: Non-default GCC -flto miscompiles Cat I signing (0% verify, leaking 2–3/56 chunks, RSD >= 2^196.6) and x86-64 GCC -Os crashes Cat I and non-NDEBUG Cat V (run on cat5_fast) sdith_verify with SIGSEGV; no key recovery
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); independent root-cause C11 UB confirmation, GCC -flto and -Os witnesses, offline h_piop oracle verification, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; Freeman Slaughter, with AI assistance (Category V GCC -Os non-NDEBUG gf256v_mul crash)
Date: 2026-12-14

## Defect

The portable `GF(2^128)` and `GF(2^256)` arithmetic backends shared across all
24 `Reference_Implementation` and `Optimized_Implementation` directories
declare aligned typedefs in
`sdith_arithmetic.h:8-10`
(`typedef union gf128_t gf128 __attribute((aligned(16)));`,
`typedef union gf192_t gf192 __attribute((aligned(8)));`, and
`typedef union gf256_t gf256 __attribute((aligned(32)));`) while defining the
underlying unions in
`vole_private.h:59-74`
without explicit union alignment attributes and without a `uint64_t` member in
`union gf128_t`:

```c
union gf128_t {
  uint8_t v[16];
  __uint128_t v128;
};
...
union gf256_t {
  uint8_t v[32];
  uint64_t v64[4];
};
```

Unlike `union gf192_t` (`vole_private.h:67-70`) and `union gf256_t`
(`vole_private.h:71-74`), `union gf128_t` exposes only `uint8_t[16]` and
16-byte-aligned `__uint128_t`; conversely, `union gf256_t` has natural alignment
**8** (`uint64_t v64[4]`) even though its `gf256` typedef promises alignment
**32**. Three callers trigger C11 strict-aliasing or alignment undefined
behavior across the four Category I parameter sets (`cat1_fast`, `cat1_short`,
`cat1_fast_cipherpow`, `cat1_short_cipherpow`) and the four Category V
parameter sets (`cat5_fast`, `cat5_short`, `cat5_fast_cipherpow`,
`cat5_short_cipherpow`)
([ngcc-harness#256](https://github.com/ngcc-dev/ngcc-harness/issues/256)):

1. **Strict-aliasing undefined behavior (C11 §6.5p7).**
   `rows_times_chall_ref_generic`
   (`sdith_prng.c:898-922`)
   allocates `flambda_max_t acc = {0, 0, 0, 0};`, `flambda_max_t h = {0, 0, 0, 0};`,
   and `flambda_max_t term;` — where `flambda_max_t` is `uint64_t[4]`
   (`commons.h:29`)
   — and passes them through `flambda_t*` (`void*`) to
   `gf128_flambda_product_ref` and `gf128_flambda_sum_ref`
   (`gf128.c:62-81`),
   which read and write via `union gf128_t::v128` (`__uint128_t`). Because
   `union gf128_t` has no `uint64_t` member, accessing a `uint64_t[4]` object
   through `gf128*` violates C11 §6.5p7. When whole-program optimization
   (`-flto`, e.g., CMake `-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON`) allows GCC
   to inline `gf128_flambda_product_ref` and `gf128_flambda_sum_ref` across
   translation units, GCC treats the `__uint128_t` stores as non-aliasing with
   `uint64_t acc[4]`, drops the accumulated writes, and copies all-zero `acc`
   into all `n - codim = 9,928` regular-block entries of `chall_a_H` (while
   leaving the `432` identity-block entries and `chall_a_y` intact).

   In signing
   (`sdith_signature.c:429-477`),
   the zeroed `H'` block makes the PIOP check-zero constant term equal
   `f0' = <gamma, y + x_A>` instead of `0`, where `x_A` is the subset of secret
   error positions falling in the `432`-column identity block of `H = [I | H']`
   (chunk 0 in `[0, 185)`, chunk 1 in `[185, 370)`, and chunk 2 whenever it
   falls in `[370, 432)`, probability `62/185`). Because `prover_cst_vole_check_zero_gate_ct_ref`
   (`piop_circuit.c:82-100`)
   omits `f0'` and hashes the untransmitted first coefficient `alpha_1` into
   `h_piop`, the verifier's reconstructed `alpha_1` (under the same zeroed `H'`)
   satisfies `alpha_1_verif XOR alpha_1_signer = f0' * delta1`. Consequently,
   every signature from an affected LTO build fails verification (`0%` accept),
   and `h_piop` acts as an offline oracle (analogous to the physical-glitch
   omitted-coefficient test of
   [ePrint 2026/3064](https://eprint.iacr.org/2026/3064)) over the `<= 185 * 185 * 63 ~= 2^21`
   candidates for `x_A`. Additional signatures re-identify the same fixed `2`–`3`
   chunks of `x_A` and expose nothing about the remaining `53`–`54` chunks.

2. **Misaligned `__uint128_t*` cast undefined behavior on Category I (`-Os`).**
   `verifier_cst_vole_packed_secret_input_ref`
   (`piop_circuit.c:62,75`)
   declares `uint8_t buf[32] = {0};` (alignment 1, omitting the alignment
   requirement checked for all other operands at lines 55–57) and passes `buf`
   to `vole_params->flambda_sum`, which casts it to `const gf128*` (16-byte
   alignment). Under GCC `-Os` (including CMake `MinSizeRel` `-Os -DNDEBUG`) on
   x86-64, GCC emits aligned 128-bit SSE memory operands
   (`movaps`/`pxor (%rdx),%xmm0`) inside `gf128_flambda_sum_ref`, causing
   `sdith_verify` to crash deterministically with `SIGSEGV` when `buf` lands on
   an 8-mod-16 stack slot.

3. **Typedef-versus-union alignment mismatch in `gf256v_mul` hidden-return
   temporaries on Category V (`-Os` without `-DNDEBUG`).**
   `sdith_arithmetic.h:10`
   declares `typedef union gf256_t gf256 __attribute((aligned(32)));`, whereas
   `vole_private.h:71-74`
   defines `union gf256_t` with natural alignment **8**. In `gf256_inverse_ref`
   (`gf256.c:236-237`,
   invoked on every portable Category V verification via
   `sdith_signature.c:651` -> `delta2_from_delta1_ref` at
   `vole_to_piop.c:206-208`), the loop invariants
   `CASSERT(gf256v_equals(gf256v_mul(*a, uu), aa), "bug1")` and `"bug2"` call
   `gf256 gf256v_mul(const gf256 a, const gf256 b)`
   (`gf256.c:95-99`)
   by value whenever `NDEBUG` is not defined. Under x86-64 GCC `-Os` without
   `-DNDEBUG` (unlike CMake `MinSizeRel` `-Os -DNDEBUG`, where `CASSERT` is
   compiled out, or `-O2`/`-O3` without `-DNDEBUG`, where `gf256v_mul` is
   inlined), GCC allocates the unnamed `union gf256_t` `sret` return temporaries
   in `gf256_inverse_ref` at 8-byte-aligned stack slots (`8 mod 16`, such as
   `-120(%rbp)` and `-88(%rbp)`) while out-of-line `gf256v_mul` assumes
   `gf256`'s 32-byte alignment and emits `movaps %xmm0, (%rbx)`, crashing
   `sdith_verify` deterministically with `SIGSEGV`. This crash was executed on
   `Reference_Implementation/cat5_fast` only. `gf256.c`, `vole_private.h`, and
   `sdith_arithmetic.h` are byte-identical (SHA-256 pinned by the reproducer)
   across the Reference and Optimized directories of all four Category V sets
   (`cat5_short`, `cat5_fast`, `cat5_short_cipherpow`, `cat5_fast_cipherpow`),
   so the same `gf256_inverse_ref` / `gf256v_mul` code is compiled there, but
   `cat5_short` and both Category V `cipherpow` sets were not built or run
   under this configuration. Category III (`gf192_t`, 24 bytes, `aligned(8)`)
   emits `movups` and does not crash.

Other sites pass `uint64_t`-typed storage to `gf128_*_ref` (such as
`sdith_signature.c:766-778` and `rsd.c:158`); adding `uint64_t v64[2]` to
`union gf128_t` resolves those aliasing sites as well. The original reporter
also noted that the same portable C code is integrated in `liboqs 0.17.0`
(`SDitH3-L1-gf2-*` non-AVX2/AArch64 paths).

## Evidence

`reproduce_sdith_9.py` verifies the pinned SHA-256 digests of `vole_private.h`,
`sdith_arithmetic.h`, `sdith_prng.c`, `gf128.c`, `gf256.c`, and `piop_circuit.c`
across all 24 `Reference_Implementation` and `Optimized_Implementation`
directories, confirms all three UB sites in source, and builds clean-checkout
copies of `Reference_Implementation/cat1_fast`, `cat5_fast`, and `cat3_fast`
with GCC on x86-64:

- **Default Release control (`cat1_fast`, `-O3 -DNDEBUG`):**
  `rsd_public_key_times_challenge_ref` produces `432/432` nonzero identity
  entries and `0/9,928` zeroed regular entries; `8/8` signatures across 4 keys
  self-verify (`sdith_verify == 1`).
- **GCC LTO (`cat1_fast`, `-O3 -DNDEBUG -flto`):**
  `rsd_public_key_times_challenge_ref` produces `432/432` nonzero identity
  entries and `1` nonzero `chall_a_y`, but zeroes **`9,928/9,928`** regular
  entries; **`0/8`** emitted signatures verify.
- **Offline `h_piop` oracle verification (pure Python `GF(2^128)` + `SHAKE128`):**
  using only the public `(pk, msg, sig)` and public verifier intermediates on
  the 8 LTO signatures (`6` keys/sigs with `|x_A| = 2`, `2` with `|x_A| = 3`),
  the offline `h_piop` check matches the true secret `x_A` in **`8/8`**
  signatures and **`0/1,600`** perturbed candidates (`200` per signature); on
  the 8 valid default-Release control signatures, the same oracle yields
  **`0/8`** matches on `x_A`.
- **Category I GCC MinSizeRel (`cat1_fast`, `-Os -DNDEBUG`):** verification
  terminates with **`SIGSEGV`** (`returncode == -11`); `objdump -d` confirms
  aligned 128-bit SSE instructions in `gf128_flambda_sum_ref`.
- **Category V GCC `-Os` without `-DNDEBUG` (Reference `cat5_fast` only; the
  other three Category V sets are covered by the byte-identical source pins):**
  signing completes
  and `sdith_verify` terminates deterministically with **`SIGSEGV`**
  (`returncode == -11`); `objdump -d` confirms `movaps` stores through the
  hidden-return pointer in out-of-line `gf256v_mul`.
- **Controls:**
  - `cat1_fast` under `-O3 -DNDEBUG -flto -fno-strict-aliasing` restores
    `0/9,928` zeroed regular entries and `8/8` self-verifications.
  - `cat3_fast` under both `-O3 -DNDEBUG -flto` and `-Os` (without `-DNDEBUG`)
    produces `0/17,804` zeroed regular entries and `2/2` self-verifications, and
    `cat5_fast` under CMake `MinSizeRel` (`-Os -DNDEBUG`) passes `2/2`
    self-verifications without crashing.
  - Repaired temporary copies (`uint64_t v64[2];` and
    `__attribute__((aligned(16)))` on `union gf128_t`,
    `__attribute__((aligned(32)))` on `union gf256_t`, and aligned
    `flambda_max_t buf` in `piop_circuit.c`) pass `cat1_fast` under both
    `-O3 -DNDEBUG -flto` and `-Os -DNDEBUG` (`8/8` verify) and pass `cat5_fast`
    under `-Os` without `-DNDEBUG` (`2/2` verify, no crash).

## Classification and limits

Low / Confirmed / Implementation under the [security methodology](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md).
Confirmed runtime evidence is limited to the executed Reference builds:
Category I `cat1_fast` and the new Category V `cat5_fast` `-Os` non-`NDEBUG`
case. `cat5_short`, `cat5_fast_cipherpow`, `cat5_short_cipherpow`, and the
Optimized directories are source-pinned but were not built or run for the new
Category V witness; no all-set runtime claim is made. Although the `-flto` miscompilation turns `h_piop` into an offline oracle for
`x_A`, this finding is rated **Low** rather than Medium for three independent
reasons:

1. **Non-default compiler flags required:** the submitted default Release
   (`-O3 -DNDEBUG`) and KAT builds, clang builds (including clang LTO), and
   AVX2 kernels are unaffected. Categories III and V are unaffected under
   `-O3 -DNDEBUG -flto` and CMake `MinSizeRel` (`-Os -DNDEBUG`); this statement
   (made in the earlier version of this report) concerns the Category I
   `GF(2^128)` aliasing/alignment mechanisms and those flag sets only, and is
   distinct from the separate Category V `GF(2^256)` `gf256v_mul` mechanism
   (item 3), which needs `-Os` without `-DNDEBUG`. Accordingly,
   triggering the bugs requires opting into GCC `-flto` or `-Os` on portable
   Category I `GF(2^128)` or x86-64 GCC `-Os` without `-DNDEBUG` on portable
   Category V `GF(2^256)` (while Category III remains unaffected under `-Os`
   even without `-DNDEBUG`; compare compiler-dependent implementation precedents
   `SNOVA-8`, `UOV-6`, and `FAEST-3`).
2. **Fail-loud invalid signatures (`0%` verify) or verifier crash:** every
   signature emitted by an affected Category I `-flto` build is rejected by both
   conforming and LTO verifiers (and the `-Os` defects crash `sdith_verify`
   before returning), so any KAT run, self-test, or verify-before-release check
   catches the build immediately.
3. **Permanently capped partial leakage far above Category I:** even if a
   faulty Category I `-flto` signature is released unverified, exposure is
   strictly limited to the `2`–`3` of `56` chunks in `x_A` (additional
   signatures reveal the same chunks). Removing `2` or `3` chunks leaves an RSD
   instance `(9990, 9558, 54)` or `(9805, 9373, 53)` whose best published
   free-memory SD/RSD cost remains `>= 2^196.6` (`>= 2^204.7` under the
   specification's logarithmic memory model, and `>= 2^248.7` for algebraic
   RSD), more than `53` bits above the Category I `2^143` target. No full key
   recovery or EUF-CMA forgery follows.

**Remediation:** Place `__attribute__((aligned(16)))` and `uint64_t v64[2];`
directly on `union gf128_t` and `__attribute__((aligned(32)))` directly on
`union gf256_t` in `src/vole_private.h` (matching the typedef alignments in
`src/sdith_arithmetic.h`), and declare `buf` as 32-byte-aligned
`flambda_max_t buf __attribute__((aligned(32))) = {0};` in
`verifier_cst_vole_packed_secret_input_ref` (`src/piop_circuit.c:62,74`),
accessing byte 0 via `((uint8_t*)buf)[0]`. Test CI builds under GCC `-flto`,
GCC `-Os` (both with and without `-DNDEBUG`), and `-DPARANOIA_CHECK`.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_9.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-9
```
