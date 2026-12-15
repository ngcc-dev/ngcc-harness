# SDitH-17 — Informational: Misaligned word-pointer casts in GGM verification, Keccak absorption, and AVX2 consistency checks trip alignment UBSan

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Three C11 alignment-UB sites across all 24 Reference_Implementation and Optimized_Implementation directories: (1) first-party `verif_delta0` mapping in `src/sdith_signature.c` (`src/ggm.c:124`) on all 8 of 12 odd-`tau` parameter sets; (2) upstream XKCP `lib/sha3/opt64/KeccakP-1600-opt64.c` (all 12 sets, Reference) and `lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c` (all 12 sets, Optimized); and (3) first-party AVX2 `Optimized_Implementation/*/src/matrix_vector_products_f2_avx2.c` (all 12 sets, Optimized only; Reference `src/matrix_vector_products_f2.c` is unaffected)
Discovery: Moderate
Exploitation: Alignment undefined behavior under C11 §6.3.2.3p7 and §6.5.3.2p4 tripping `-fsanitize=alignment` on honest signing and verification across Categories I, III, and V: `verif_delta0` at `4 mod 8` (`src/ggm.c:124`), split BAVC Keccak absorption at `7 mod 8` (`KeccakP-1600-opt64.c:150,156,160,535` even under `-DNO_MISALIGNED_ACCESSES`, and `KeccakP-1600-times4-SIMD256.c:117`), and AVX2 consistency-check `B_ptr` casts at `2 mod 8` / `2 mod 4` from row 0 and `A_ptr` casts from row 1 (`matrix_vector_products_f2_avx2.c:145-146,159-160`); ordinary x86-64 Release builds (`-O3 -DNDEBUG` and non-SDitH-9 `-Os -DNDEBUG`) pass cleanly without faults or wrong output
Remediation: Local
Credit: Freeman Slaughter; 24-directory audit, B_ptr row-0 misalignment check, Release-build controls, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

Honest SDitH signing and verification trigger deterministic
C11 pointer-alignment undefined behavior (C11 §6.3.2.3p7 and §6.5.3.2p4) at
three distinct sites — two in first-party SDitH `src/` code and one in upstream
XKCP `lib/sha3/` code — across all 24 `Reference_Implementation` and
`Optimized_Implementation` directories (byte-identical first-party and `opt64`
files across all 24 directories, and byte-identical AVX2 files across all 12
`Optimized_Implementation` directories):

1. **Odd-`tau` `verif_delta0` misalignment (`src/sdith_signature.c:528-529, 585-586` -> `src/ggm.c:124`, first-party):**
   In `sdith_verify_tmp_bytes` and `sdith_verify`
   (`src/sdith_signature.c:528-529` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L528`)
   and
   `src/sdith_signature.c:585-586` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L585`)),
   `verif_hidden_leaves_idx` (`4 * tau` bytes, aligned to 4 after 32-byte-aligned
   `verif_hash_piop` of size `32 / 48 / 64` bytes) immediately precedes
   unaligned `verif_delta0`:
   ```c
   TMP_SPACE_MAP_ALIGNED(uint32_t*, verif_hidden_leaves_idx, 4, par.tau * sizeof(uint32_t));
   TMP_SPACE_MAP(uint8_t*, verif_delta0, par.delta0_capacity);
   ```
   For all **8 of 12** odd-`tau` parameter sets (`cat1_short`, `cat3_short`,
   `cat5_short`, `cat3_fast`, `cat1_short_cipherpow`, `cat3_short_cipherpow`,
   `cat5_short_cipherpow`, and `cat1_fast_cipherpow`; the 4 even-`tau` sets
   `cat1_fast`, `cat5_fast`, `cat3_fast_cipherpow`, and `cat5_fast_cipherpow`
   are unaffected), `verif_delta0` lands at **`4 mod 8`**. Calling
   `hidden_leaves_indexes2(..., verif_delta0)` (`src/sdith_signature.c:636`)
   violates SDitH's own documented 8-byte alignment precondition in
   `src/vole_private.h:155-156` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_private.h#L155`)
   (`"data must be 8-byte aligned and its size must be a multiple of 8"`) and
   dereferences `const uint64_t*` at
   `src/ggm.c:124` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/ggm.c#L124`)
   (`extract_kappabit_uint_inline`) in both Reference and Optimized builds.
   (By contrast, `sdith_sign` places `delta0` after 32-byte-aligned
   `cchk_res_v` and places `hidden_leaves_idx` afterward.)

2. **Split BAVC commitment absorption in Keccak (`src/vole_expansion.c:434, 493, 512` [and prover `:176, 220, 238`] -> `lib/sha3/opt64/KeccakP-1600-opt64.c:150, 156, 160, 535` and `lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c:117`, upstream XKCP):**
   In BAVC leaf hashing and final commitment hashing
   (`src/vole_expansion.c:434,493,512` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_expansion.c#L434`)),
   absorbing the 1-byte `HASH_BAVC_PREFIX` leaves the sponge queue at offset
   `1 mod 8`. Subsequent `32 / 48 / 64`-byte leaf commitments (and the
   `2 * tau * lambda_bytes` `subhashes` buffer following `global_salt`) split
   across the `168`-byte (SHAKE128) or `136`-byte (SHAKE256) rate boundary,
   advancing `curData` to **`7 mod 8`** before entering whole-lane XOR loops:
   - In Reference (`opt64`), `KeccakP1600_AddLanes` casts `data` to `uint64_t*`
     at
     `lib/sha3/opt64/KeccakP-1600-opt64.c:150,156,160` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/lib/sha3/opt64/KeccakP-1600-opt64.c#L150`)
     (`:156` on Category I, `:150` on Category V, and `:160` on Category III
     once `verif_delta0` is aligned).
   - Even compiling Reference with **`-DNO_MISALIGNED_ACCESSES`** — which guards
     `KeccakP1600_AddLanes` — still trips
     `lib/sha3/opt64/KeccakP-1600-opt64.c:535` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/lib/sha3/opt64/KeccakP-1600-opt64.c#L535`)
     (`addInput(A, inDataAsLanes, laneCount)` in `KeccakF1600_FastLoop_Absorb`)
     on `subhashes` because `KeccakF1600_FastLoop_Absorb` is enabled
     unconditionally by
     `lib/sha3/opt64/KeccakP-1600-SnP.h:30` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/lib/sha3/opt64/KeccakP-1600-SnP.h#L30`)
     and omits any `NO_MISALIGNED_ACCESSES` guard.
   - In Optimized (`avx2`), `KeccakP1600times4_AddBytes` copies the initial 7
     bytes with `memcpy`, advances `curData` to `7 mod 8`, and loads
     `*((const uint64_t*)curData)` at
     `lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c:117` (`SDitH/submission/submission_package/Optimized_Implementation/cat1_fast/lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c#L117`).

3. **Optimized consistency-matrix row and tail casts (`Optimized_Implementation/*/src/matrix_vector_products_f2_avx2.c:145-146, 159-160`, first-party AVX2 only):**
   `prover_vole_consistency_check`
   (`src/vole_expansion.c:813` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_expansion.c#L813`))
   calls `matrix_vector_product_f2(cchk_nrows, cchk_ncols, chk_u, chk_matrix, uu + cchk_nrows_bytes)`
   with `cchk` dimensions `144 x 1000` (Category I), `208 x 1456` (Category III),
   and `272 x 1912` (Category V). In
   `matrix_vector_products_f2_avx2.c:145-146,159-160` (`SDitH/submission/submission_package/Optimized_Implementation/cat1_fast/src/matrix_vector_products_f2_avx2.c#L145`),
   the 256-bit and 128-bit loops use unaligned intrinsics (`_mm256_loadu_si256`,
   `_mm_loadu_si128`), but the 64-bit and 32-bit tail loops dereference
   `*(const uint64_t*)A_ptr`, `*(const uint64_t*)B_ptr`,
   `*(const uint32_t*)A_ptr`, and `*(const uint32_t*)B_ptr` directly:
   - Row strides are `125 / 182 / 239` bytes (`5 / 6 / 7 mod 8` and
     `1 / 2 / 3 mod 4`), misaligning `A_ptr` from row `1` onward.
   - Because `uu` is 32-byte aligned and `cchk_nrows_bytes = (lambda + 16) / 8`
     is `18 / 26 / 34` bytes, **`B_ptr = uu + cchk_nrows_bytes + (used_bits >> 3)`**
     is misaligned at **`2 mod 8` and `2 mod 4` on every row starting at row `0`**.
   - Consequently, halting `-fsanitize=alignment` traps immediately on row `0`
     at `:146` (`const uint64_t`, `2 mod 8`) on Categories I and V (`n_64 = 1`)
     and at `:160` (`const uint32_t`, `2 mod 4`) on Category III (`n_64 = 0`),
     while recover mode hits `:145, :146, :159, :160` on Categories I and V and
     `:159, :160` on Category III. The portable Reference implementation
     (`src/matrix_vector_products_f2.c`) reads byte-wise and is unaffected.

## Evidence

`reproduce_sdith_17.py` pins the SHA-256 digests of all 7 shared files across
all 24 directories and both AVX2 files across all 12 `Optimized_Implementation`
directories, parses all 12 parameter sets from
`src/sdith_signature_parameters.c` (confirming `8/12` odd-`tau`, `4/12`
even-`tau`, `cchk` strides `125 / 182 / 239` bytes, `cchk_nrows_bytes`
`18 / 26 / 34` bytes, and `n_64 = 1 / 0 / 1`), compiles clean-checkout Reference
and Optimized builds in a temporary directory with `-fsanitize=alignment`
(halting and recover modes) and Release flags (`-O3 -DNDEBUG`, `-Os -DNDEBUG`),
and confirms:

- **Site 1 (`verif_delta0` -> `src/ggm.c:124`):**
  - Halting `sdith_verify` on honest `cat3_fast` signatures traps immediately at
    `ggm.c:124` (`const uint64_t`, `4 mod 8`) in both Reference and Optimized.
  - Even-`tau` control: `cat1_fast` (`tau = 18`) under recover-mode UBSan has
    **zero** `ggm.c` diagnostics (`verify = 1`).
  - Patched control: changing `verif_delta0` to 8-byte aligned
    (`COMP_SPACE_MAP_ALIGNED` / `TMP_SPACE_MAP_ALIGNED(..., 8, ...)`) clears
    `ggm.c:124` cleanly and advances verification to Site 2
    (`KeccakP-1600-opt64.c:160` in Reference, `KeccakP-1600-times4-SIMD256.c:117`
    in Optimized).
- **Site 2 (Keccak split BAVC absorption):**
  - Reference halting `sdith_verify` traps at `KeccakP-1600-opt64.c:156`
    (Category I), `:150` (Category V), and `:160` (Category III after aligning
    `verif_delta0`), all at `7 mod 8`.
  - Compiling Reference with `-DNO_MISALIGNED_ACCESSES` bypasses
    `:150/:156/:160` yet still traps at `KeccakP-1600-opt64.c:535` (`7 mod 8`)
    on both `cat1_fast` and `cat5_fast`.
  - Optimized halting `sdith_verify` traps at
    `KeccakP-1600-times4-SIMD256.c:117` (`7 mod 8`) on `cat1_fast` and
    `cat5_fast` (and on `cat3_fast` after aligning `verif_delta0`).
  - `memcpy`-repaired Reference control (aligning `verif_delta0` and using
    `NO_MISALIGNED_ACCESSES` plus a `memcpy` lane staging buffer in
    `KeccakF1600_FastLoop_Absorb`) passes halting `-fsanitize=alignment` with
    zero errors across signing (`cat1_fast`, `cat3_fast`, `cat5_fast`) and
    verification (`cat3_fast`, `cat5_fast`, `verify = 1`), also confirming that
    Reference `src/matrix_vector_products_f2.c` is clean.
- **Site 3 (`Optimized` `matrix_vector_products_f2_avx2.c`):**
  - Halting `sdith_sign` (with `KeccakP-1600-times4-SIMD256.c:117` repaired via
    `memcpy` so execution reaches the consistency check) traps on row `0` at
    `matrix_vector_products_f2_avx2.c:146` (`2 mod 8`) on `cat1_fast` and
    `cat5_fast`, and at `:160` (`2 mod 4`) on `cat3_fast`.
  - Recover-mode `sdith_sign` on unmodified Optimized reports all four lines
    `:145, :146, :159, :160` on `cat1_fast` and `cat5_fast`, and `:159, :160`
    on `cat3_fast` (`n_64 == 0`).
  - Patched Optimized control (aligning `verif_delta0` and replacing the cast
    loads in `KeccakP-1600-times4-SIMD256.c` and
    `matrix_vector_products_f2_avx2.c` with `memcpy`) passes full halting
    `sdith_keygen` + `sdith_sign` + `sdith_verify` (`verify = 1`) with zero
    alignment UBSan errors across `cat1_fast`, `cat3_fast`, and `cat5_fast`.
- **Ordinary Release-build controls (`-O3 -DNDEBUG`, `-Os -DNDEBUG`):**
  unmodified x86-64 builds pass full keygen/sign/verify (`verify = 1`) across
  `Reference` `-O3` (`cat1_fast`, `cat3_fast`, `cat5_fast`), `Reference` `-Os`
  (`cat3_fast`, `cat5_fast`), and `Optimized` `-O3` and `-Os` (`cat1_fast`,
  `cat3_fast`, `cat5_fast`). (Under GCC `-Os -DNDEBUG`, `Reference` `cat1_fast`
  crashes separately due to [SDitH-9](/nist/reports/SDitH-9.html)'s portable `GF(2^128)`
  `__uint128_t` alignment bug in `src/piop_circuit.c`.)

## Classification and limits

Informational / Confirmed / Implementation (matching the precedent of
[SQIsign-10](/nist/reports/SQIsign-10.html)):

- All three sites are deterministic C11 alignment UB on honest inputs, but
  ordinary x86-64 Release builds (`-O3 -DNDEBUG`, and `-Os -DNDEBUG` outside the
  separate Category-I `gf128`/`piop_circuit.c` defect tracked in
  [SDitH-9](/nist/reports/SDitH-9.html)) pass cleanly without faults or wrong output.
- Site 3 (`matrix_vector_products_f2_avx2.c`) is compiled only for x86-64 AVX2,
  where hardware permits unaligned scalar 32- and 64-bit loads. Sites 1 and 2
  trap in our tests only under `-fsanitize=alignment`; a hardware `SIGBUS`
  fault would require a strict-alignment target outside tested x86-64 builds.

**Remediation:**

1. Align `verif_delta0` to 8 bytes via `COMP_SPACE_MAP_ALIGNED` and
   `TMP_SPACE_MAP_ALIGNED` at `src/sdith_signature.c:529, 586` (matching
   `src/vole_private.h:155-156`).
2. Replace the four scalar pointer-cast loads at
   `src/matrix_vector_products_f2_avx2.c:145-146, 159-160` with `memcpy` into
   local `uint64_t` / `uint32_t` variables (compilers lower fixed-size `memcpy`
   to single x86-64 loads with zero overhead).
3. In upstream XKCP `lib/sha3/opt64/KeccakP-1600-opt64.c` (both
   `KeccakP1600_AddLanes` and `KeccakF1600_FastLoop_Absorb`) and
   `lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c:117,197`, load unaligned input
   lanes via `memcpy` (or disable `KeccakF1600_FastLoop_supported` when
   `NO_MISALIGNED_ACCESSES` is active).

## Reproduction

```sh
python3 SDitH/reproduce_sdith_17.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-17
```
