# UOV-12 — Informational: Latent wrong-output and out-of-bounds read defects in exported AVX2 and GFNI matrix-vector kernels

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Exported SIMD matrix-vector kernels gf16mat_prod_avx2 (Optimized_Implementation/avx2, GF(16) sets Is, Is_pkc, Is_pkc_skc), gf16mat_prod_gfni (Optimized_Implementation/gfni, GF(16) sets Is, Is_pkc, Is_pkc_skc), and gf256mat_prod_avx2_gfni (Optimized_Implementation/gfni, GF(256) sets Ip, III, V in classic, pkc, and pkc_skc); byte-identical blas_matrix_avx2.c across all 24 avx2/gfni directories and byte-identical blas_matrix_avx2_gfni.c across all 12 gfni directories
Discovery: Moderate
Exploitation: None through the submitted NIST API: direct kernel calls with out-of-range shapes (n_vec > 96 for GF(16), or 16 <= vec_byte <= 31 with n_vec == 1 for GF(256) GFNI) produce wrong outputs and AddressSanitizer-confirmed stack or heap over-reads, but no shipped keygen, sign, or verify path reaches those shapes
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (upstream pqov/pqov#71); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

Bhabani Sankar Das (`@007bsd`) reported on 18 December 2026 (also filed
upstream as `pqov/pqov#71`) that three exported SIMD matrix-vector product
kernels in the On-Ramp Round 3 `Optimized_Implementation/avx2` and
`Optimized_Implementation/gfni` trees compute wrong products and read past
stack or caller heap buffers when invoked with matrix dimensions outside the
shapes reached by UOV's shipped key-generation, signing, and verification
paths. Independent verification here confirms all three defects natively on
x86-64 AVX2 and GFNI hardware (including AddressSanitizer stack and heap
over-reads), verifies minimal repairs in temporary copies, and instruments
unmodified AVX2 and GFNI API builds to confirm zero out-of-range calls in
normal NIST API execution.

## Defects

All 24 `Optimized_Implementation/avx2/*` and `Optimized_Implementation/gfni/*`
directories ship byte-identical
`blas_matrix_avx2.c` (`UOV/submission/UOV-R3/Optimized_Implementation/avx2/Is/blas_matrix_avx2.c#L196-L215`)
(`SHA-256` `c0b7d0dce4617d49e44c711ac23bdf43c20c4f96318fbcc8db9001ace09730ec`),
and all 12 `Optimized_Implementation/gfni/*` directories ship byte-identical
`blas_matrix_avx2_gfni.c` (`UOV/submission/UOV-R3/Optimized_Implementation/gfni/Is/blas_matrix_avx2_gfni.c#L154-L173`)
(`SHA-256` `fca9dd016677342bcefbebf31ead62b0fd35db753d9b5899fe184c6e50de5dc3`).
Three exported kernels that compute `c = sum_{j < n_vec} b[j] * A_j`
(for `n_vec` columns of `vec_byte` bytes) fail on out-of-range shapes:

1. **Wrong chunk-count argument and stack over-read in `gf16mat_prod_avx2`
   (`blas_matrix_avx2.c:196-215` (`UOV/submission/UOV-R3/Optimized_Implementation/avx2/Is/blas_matrix_avx2.c#L196-L215`)).**
   Line 197 allocates `__m256i multabs[_V]` on the stack (`_V = 96` in all
   `GF(16)` `Is` sets). Outside the `32`- and `48`-byte fast paths, the chunk
   loop builds `n_ele = min(matA_n_vec, _V)` multiplication tables and then
   calls at line 209:

   ```c
   gf16mat_madd_multab_avx2(c, matA, matA_vec_byte, matA_n_vec, (const uint8_t *)multabs);
   ```

   passing the total remaining column count `matA_n_vec` instead of the chunk
   size `n_ele`. Whenever `n_vec > _V` (`> 96`), the first chunk reads
   `multabs[_V .. n_vec - 1]` past the end of the `3,072`-byte stack array in
   `gf16mat_blockmat_madd_avx2` (`:137`) or `gf16mat_remaining_madd_avx2`
   (`:120`), accumulates columns `_V .. n_vec - 1` multiplied by out-of-bounds
   stack data, and then accumulates those columns a second time in subsequent
   chunks.
2. **Identical chunk-count bug and stack over-read in `gf16mat_prod_gfni`
   (`blas_matrix_avx2_gfni.c:154-173` (`UOV/submission/UOV-R3/Optimized_Implementation/gfni/Is/blas_matrix_avx2_gfni.c#L154-L173`)).**
   Line 155 allocates `__m256i multabs[_V]` on the stack and line 167 passes
   `matA_n_vec` instead of `n_ele` to `gf16mat_madd_multab_gfni`, causing the
   exact same stack-buffer over-read (in `gf16mat_blockmat_madd_gfni` at
   line 96 or `gf16mat_remaining_madd_gfni` at line 81) and wrong product
   whenever `n_vec > 96`.
3. **Unconditional two-column load and read in `gf256mat_prod_avx2_gfni` /
   `_gf256mat_prod_smaller`
   (`blas_matrix_avx2_gfni.c:206-228,357-367` (`UOV/submission/UOV-R3/Optimized_Implementation/gfni/Ip/blas_matrix_avx2_gfni.c#L206-L228`)).**
   For `16 <= matA_vec_byte <= 31`, `gf256mat_prod_avx2_gfni` dispatches
   (`:366`) to `_gf256mat_prod_smaller`, which unconditionally reads column 0
   with a 32-byte `_mm256_loadu_si256` (`:210`), runs
   `for (unsigned i = 1; i < matA_n_vec - 1; i++)` (`:215`, zero iterations for
   `n_vec == 1` and wrapping to `UINT_MAX` for `n_vec == 0`), and then
   unconditionally multiplies and accumulates column 1 (`b[1]` and
   `matA + matA_vec_byte`, `:222-226`). For any single-column input
   (`n_vec == 1`, `16 <= vec_byte <= 31`), the kernel reads past the caller's
   `vec_byte`-byte `matA` allocation and 1-byte `b` allocation and returns
   `b[0] * A_0 + b[1] * A_1`. By contrast, the AVX2 counterpart
   `gf256mat_prod_multab_1ymm_avx2` (`blas_matrix_avx2.c:302-322`) loops over
   `0 .. n_vec - 2` before handling the final column safely, and the SSE
   counterpart `gf16mat_prod_sse` (`blas_matrix_sse.c:115`) passes `n_ele`.

## Evidence

The standalone reproducer pins `blas_matrix_avx2.c` across all 24 `avx2`/`gfni`
directories, `blas_matrix_avx2_gfni.c` across all 12 `gfni` directories, and
`blas_matrix_sse.c` as a source control, then runs all three kernels natively
on x86-64 AVX2 + GFNI hardware inside a temporary directory against both the
submitted `gf16mat_prod_ref` / `gf256mat_prod_ref` and an independent
bit-serial reference (which agree with `0` mismatches across every tested
shape):

- **`gf16mat_prod_avx2` (`avx2/Is`):**
  - `-O3` sweep (`vec_byte 1..96`, `n_vec 1..192`, `18,432` shapes): `0 / 9,216`
    mismatches for `n_vec <= 96`; `9,216 / 9,216` mismatches for `n_vec > 96`
    (`smallest failing n_vec = 97`).
  - AddressSanitizer (`-O1 -g -fsanitize=address`, exact-size `malloc`):
    shipped shapes `(32, 96)` and `(48, 64)` match `gf16mat_prod_ref` with `0`
    errors; `(32, 97)` aborts with `AddressSanitizer: stack-buffer-overflow`
    `READ of size 32` past `multabs` (`blas_matrix_avx2.c:209` -> `:137`).
  - Repaired temporary copy (`n_ele` at line 209): `0 / 18,432` mismatches
    under `-O3`, and `(32, 97)` / `(48, 97)` pass cleanly under ASan.
- **`gf16mat_prod_gfni` (`gfni/Is`):**
  - `-O3` sweep (`18,432` shapes): `0 / 9,216` mismatches for `n_vec <= 96`;
    `9,216 / 9,216` mismatches for `n_vec > 96` (`smallest failing n_vec = 97`).
  - AddressSanitizer: shipped shapes `(32, 96)` and `(48, 64)` pass cleanly;
    `(32, 97)` aborts with `AddressSanitizer: stack-buffer-overflow`
    `READ of size 32` past `multabs` (`blas_matrix_avx2_gfni.c:167` -> `:96`).
  - Repaired temporary copy (`n_ele` at line 167): `0 / 18,432` mismatches
    under `-O3`, and `(32, 97)` / `(48, 97)` pass cleanly under ASan.
- **`gf256mat_prod_avx2_gfni` (`gfni/Ip`):**
  - `-O3` guarded sweep (`vec_byte 1..64`, `n_vec 1..130`, `8,320` shapes,
    deterministic sentinel bytes after `A` and `b`): exact `16 / 8,320`
    mismatches, all confined to `n_vec == 1` and `16 <= vec_byte <= 31`, with
    `0 / 8,304` mismatches on every other shape.
  - AddressSanitizer (exact-size `malloc`): safe controls `(32, 1)`, `(45, 1)`,
    `(16, 2)`, and `(15, 1)` pass cleanly; `(16, 1)` aborts with
    `AddressSanitizer` `READ of size 32` past the 16-byte heap region in
    `_gf256mat_prod_smaller` (`blas_matrix_avx2_gfni.c:210`, called from
    `:366`).
  - Repaired temporary copy (`0 .. matA_n_vec - 2` loop plus final `_load_ymm`
    and `n_vec == 0` guard): `0 / 8,320` mismatches under `-O3`, and `(16, 1)`
    / `(31, 1)` pass cleanly under ASan.
- **Live NIST API reachability (`-Wl,--wrap` on unmodified full UOV builds):**
  running `crypto_sign_keypair`, `crypto_sign`, and `crypto_sign_open` on
  `avx2/{Is,Is_pkc_skc}` and `gfni/{Is,Is_pkc_skc,Ip,Ip_pkc_skc,III,V}`
  confirms `0` out-of-range calls across all 8 instrumented builds (`Is`
  invokes `gf16mat_prod_*` only with `n_vec in {64, 96} <= _V`; `Ip`, `III`,
  and `V` invoke `gf256mat_prod_avx2_gfni` only with
  `vec_byte in {45, 74, 2025}`, `{72, 121, 5184}`, and `{96, 163, 9216}`,
  never in `[16, 31]`).

## Classification and limits

Informational / Confirmed / Implementation. All three defects are confirmed
wrong-result and out-of-bounds memory-read bugs in exported SIMD kernels, but
they are strictly latent in the pinned Round 3 submission: no shipped parameter
set or NIST `crypto_sign_*` path calls `gf16mat_prod_{avx2,gfni}` with
`n_vec > _V` (`96`) or `gf256mat_prod_avx2_gfni` with `16 <= vec_byte <= 31`,
so no wrong signature, verification failure, crash, or secret disclosure is
reachable through the submitted API. The defects would become live only if
downstream code or a new parameter set invoked these exported symbols with
out-of-range dimensions.

## Remediation

Pass `n_ele` instead of `matA_n_vec` in both `GF(16)` chunk loops
(`blas_matrix_avx2.c:209` and `blas_matrix_avx2_gfni.c:167`), and rewrite
`_gf256mat_prod_smaller` (`blas_matrix_avx2_gfni.c:206-228`) to loop over
`0 .. matA_n_vec - 2` before handling the last column with `_load_ymm` (plus an
early zero-return guard for `matA_n_vec == 0`).

## Reproduction

```sh
python3 UOV/reproduce_uov_12.py
```

Requires Python 3, `gcc` with AddressSanitizer (`-fsanitize=address`), OpenSSL
development headers (`-lcrypto`), and an x86-64 Linux host with native AVX2 and
GFNI support (exits `77` SKIP if prerequisites are absent). Builds strictly in
a temporary directory and modifies no submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py UOV-12
```
