# SDitH-9 — Low: C11 strict-aliasing and misalignment UB in reference GF(2^128) causes GCC LTO signature faults and -Os crashes

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All four Category I parameter sets (cat1_fast, cat1_short, cat1_fast_cipherpow, cat1_short_cipherpow) on the portable GF(2^128) path in all 24 Reference_Implementation and Optimized_Implementation directories (byte-identical vole_private.h, sdith_prng.c, gf128.c, and piop_circuit.c) when built with GCC -flto (strict-aliasing miscompilation) or GCC -Os on x86-64 (misaligned 128-bit load SIGSEGV); default Release builds, clang builds, AVX2 kernels, and Categories III/V are not affected
Discovery: Moderate
Exploitation: Under non-default GCC -O3 -DNDEBUG -flto, strict-aliasing UB zeroes all 9,928 regular H' entries on Category I so 0% of emitted signatures verify and h_piop acts as an offline oracle leaking 2 to 3 of 56 secret chunk coordinates per key (leaving residual RSD >= 2^196.6, more than 53 bits above Category I); under GCC -Os -DNDEBUG on x86-64, misaligned 128-bit SSE loads crash sdith_verify with SIGSEGV
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); independent root-cause C11 UB confirmation, GCC -flto and -Os witnesses, offline h_piop oracle verification, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

The portable `GF(2^128)` backend shared across all 24 `Reference_Implementation`
and `Optimized_Implementation` directories represents field elements with
`union gf128_t`
(`vole_private.h:59-62` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_private.h#L59`)):

```c
union gf128_t {
  uint8_t v[16];
  __uint128_t v128;
};
```

Unlike `union gf192_t` (`vole_private.h:67-70`) and `union gf256_t`
(`vole_private.h:71-74`), both of which include a `uint64_t v64[...]` member,
`union gf128_t` exposes only `uint8_t[16]` and 16-byte-aligned `__uint128_t`.
Two callers invoke `gf128_flambda_*_ref` with storage that violates C11 type
aliasing or alignment requirements
([ngcc-harness#256](https://github.com/ngcc-dev/ngcc-harness/issues/256)):

1. **Strict-aliasing undefined behavior (C11 §6.5p7).**
   `rows_times_chall_ref_generic`
   (`sdith_prng.c:898-922` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_prng.c#L898`))
   allocates `flambda_max_t acc = {0, 0, 0, 0};`, `flambda_max_t h = {0, 0, 0, 0};`,
   and `flambda_max_t term;` — where `flambda_max_t` is `uint64_t[4]`
   (`commons.h:29` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/commons.h#L29`))
   — and passes them through `flambda_t*` (`void*`) to
   `gf128_flambda_product_ref` and `gf128_flambda_sum_ref`
   (`gf128.c:62-81` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/gf128.c#L62`)),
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
   (`sdith_signature.c:429-477` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L429`)),
   the zeroed `H'` block makes the PIOP check-zero constant term equal
   `f0' = <gamma, y + x_A>` instead of `0`, where `x_A` is the subset of secret
   error positions falling in the `432`-column identity block of `H = [I | H']`
   (chunk 0 in `0, 185)`, chunk 1 in `[185, 370)`, and chunk 2 whenever it
   falls in `[370, 432)`, probability `62/185`). Because `prover_cst_vole_check_zero_gate_ct_ref`
   ([`piop_circuit.c:82-100` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/piop_circuit.c#L82`))
   omits `f0'` and hashes the untransmitted first coefficient `alpha_1` into
   `h_piop`, the verifier's reconstructed `alpha_1` (under the same zeroed `H'`)
   satisfies `alpha_1_verif XOR alpha_1_signer = f0' * delta1`. Consequently,
   every signature from an affected LTO build fails verification (`0%` accept),
   and `h_piop` acts as an offline oracle (analogous to the physical-glitch
   omitted-coefficient test of
   [ePrint 2026/3064](https://eprint.iacr.org/2026/3064)) over the `<= 185 * 185 * 63 ~= 2^21`
   candidates for `x_A`. Additional signatures re-identify the same fixed `2`–`3`
   chunks of `x_A` and expose nothing about the remaining `53`–`54` chunks.

2. **Misaligned `__uint128_t*` cast undefined behavior.**
   `verifier_cst_vole_packed_secret_input_ref`
   (`piop_circuit.c:62,75` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/piop_circuit.c#L62`))
   declares `uint8_t buf[32] = {0};` (alignment 1, omitting the alignment
   requirement checked for all other operands at lines 55–57) and passes `buf`
   to `vole_params->flambda_sum`, which casts it to `const gf128*` (16-byte
   alignment). Under GCC `-Os` (CMake `MinSizeRel`) on x86-64, GCC emits
   aligned 128-bit SSE memory operands (`movaps`/`pxor (%rdx),%xmm0`) inside
   `gf128_flambda_sum_ref`, causing `sdith_verify` to crash deterministically
   with `SIGSEGV` when `buf` lands on an 8-mod-16 stack slot.

Other sites pass `uint64_t`-typed storage to `gf128_*_ref` (such as
`sdith_signature.c:766-778` and `rsd.c:158`); adding `uint64_t v64[2]` to
`union gf128_t` resolves those aliasing sites as well. The reporter also noted
that the same portable C code is integrated in `liboqs 0.17.0`
(`SDitH3-L1-gf2-*` non-AVX2/AArch64 paths).

## Evidence

`reproduce_sdith_9.py` verifies the pinned SHA-256 digests of `vole_private.h`,
`sdith_prng.c`, `gf128.c`, and `piop_circuit.c` across all 24 `Reference_Implementation`
and `Optimized_Implementation` directories, confirms both UB sites in source,
and builds clean-checkout copies of `Reference_Implementation/cat1_fast` (and
`cat3_fast` as a Category III control) with GCC `15.2.0` on x86-64:

- **Default Release control (`-O3 -DNDEBUG`):** `rsd_public_key_times_challenge_ref`
  produces `432/432` nonzero identity entries and `0/9,928` zeroed regular
  entries; `8/8` signatures across 4 keys self-verify (`sdith_verify == 1`).
- **GCC LTO (`-O3 -DNDEBUG -flto`):** `rsd_public_key_times_challenge_ref`
  produces `432/432` nonzero identity entries and `1` nonzero `chall_a_y`, but
  zeroes **`9,928/9,928`** regular entries; **`0/8`** emitted signatures verify.
- **Offline `h_piop` oracle verification (pure Python `GF(2^128)` + `SHAKE128`):**
  using only the public `(pk, msg, sig)` and public verifier intermediates on
  the 8 LTO signatures (`6` keys/sigs with `|x_A| = 2`, `2` with `|x_A| = 3`),
  the offline `h_piop` check matches the true secret `x_A` in **`8/8`**
  signatures and **`0/1,600`** perturbed candidates (`200` per signature); on
  the 8 valid default-Release control signatures, the same oracle yields
  **`0/8`** matches on `x_A`.
- **GCC MinSizeRel (`-Os -DNDEBUG`):** verification terminates with
  **`SIGSEGV`** (`returncode == -11`); `objdump -d` confirms aligned 128-bit
  SSE instructions in `gf128_flambda_sum_ref`.
- **Controls:**
  - `-O3 -DNDEBUG -flto -fno-strict-aliasing` restores `0/9,928` zeroed regular
    entries and `8/8` self-verifications.
  - `cat3_fast` under `-O3 -DNDEBUG -flto` produces `0/17,804` zeroed regular
    entries and `2/2` self-verifications (`gf192_t` includes `uint64_t v64[3]`).
  - A 2-line repaired temporary copy (`uint64_t v64[2];` in `union gf128_t` and
    `flambda_max_t buf = {0};` with `((uint8_t*)buf)[0]` in `piop_circuit.c`)
    passes **both** `-O3 -DNDEBUG -flto` (`0/9,928` zeroed, `8/8` verify) and
    `-Os -DNDEBUG` (no crash, `0/9,928` zeroed, `8/8` verify).

## Classification and limits

Low / Confirmed / Implementation under [`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md).
Although the `-flto` miscompilation turns `h_piop` into an offline oracle for
`x_A`, this finding is rated **Low** rather than Medium for three independent
reasons:

1. **Non-default compiler flags required:** the submitted default Release
   (`-O3 -DNDEBUG`) and KAT builds, clang builds (including clang LTO), AVX2
   kernels, and Categories III and V are unaffected; triggering the bugs
   requires opting into GCC `-flto` or `-Os` on the portable `GF(2^128)` path
   (matching the compiler-dependent implementation precedents `SNOVA-8`,
   `UOV-6`, and `FAEST-3`).
2. **Fail-loud invalid signatures (`0%` verify):** every signature emitted by
   an affected `-flto` build is rejected by both conforming and LTO verifiers,
   so any KAT run, self-test, or verify-before-release check catches the build
   immediately.
3. **Permanently capped partial leakage far above Category I:** even if a
   faulty signature is released unverified, exposure is strictly limited to the
   `2`–`3` of `56` chunks in `x_A` (additional signatures reveal the same
   chunks). Removing `2` or `3` chunks leaves an RSD instance `(9990, 9558, 54)`
   or `(9805, 9373, 53)` whose best published free-memory SD/RSD cost remains
   `>= 2^196.6` (`>= 2^204.7` under the specification's logarithmic memory
   model, and `>= 2^248.7` for algebraic RSD), more than `53` bits above the
   Category I `2^143` target. No full key recovery or EUF-CMA forgery follows.

**Remediation:** Add `uint64_t v64[2];` to `union gf128_t` in
`src/vole_private.h` (matching `gf192_t` and `gf256_t`) and declare `buf` as
`flambda_max_t buf = {0};` in `verifier_cst_vole_packed_secret_input_ref`
(`src/piop_circuit.c:62,74`), accessing byte 0 via `((uint8_t*)buf)[0]`. Test
CI builds under GCC `-flto`, GCC `-Os`, and `-DPARANOIA_CHECK`.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_9.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-9
```
