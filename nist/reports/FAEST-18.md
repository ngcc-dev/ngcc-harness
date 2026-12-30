# FAEST-18 — Informational: Reference fail-closed unchecked allocations and Keccak FastLoop alignment UB, unguarded empty-message memmove UB, and minor implementation hygiene items

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Reference (NDEBUG OOM, bundled-SHAKE alignment, counter loop), AVX2/AArch64 (dead mask), and all three on empty-message API, all 12 sets
Discovery: Moderate
Exploitation: Fail-closed Reference OOM termination and UBSan witnesses for Reference Keccak alignment and (NULL, 0) memmove UB (plus dead-mask/counter-loop audit); no fail-open, forgery, or key leak
Remediation: Local
Credit: Freeman Slaughter, with AI assistance; independent verification, Reference-only Keccak FastLoop alignment analysis, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

## Findings

This report consolidates four pure implementation-hygiene and C/C++
undefined-behavior observations source-pinned across all 36 submitted directories
(`Reference_Implementation` and `Additional_Implementations/{avx2,aarch64}`),
with runtime witnesses limited to the named FAEST sets below and no forgery,
secret-key recovery, or fail-open behavior:

1. **`Reference_Implementation` `-DNDEBUG` unchecked heap allocations are 100%
    fail-closed (contrast with [FAEST-7](/nist/reports/FAEST-7.html)).**
    All twelve `Reference_Implementation` `Makefile`s compile with `-DNDEBUG`
    (`Makefile:4`),
    stripping `assert(...)` checks across `86` `malloc` / `calloc` /
    `BFSSS_ALLOC` / `alloc_pointer_array` allocation statements in
    `faest_impl.c`, `utils.c`, `vole.c`, `bavc.c`, and
    `faest_aes_{128,192,256}.c`. Unlike `Additional_Implementations/{avx2,aarch64}`
    — where `vole_commit_data::alloc()` catches `NULL` and returns `false`,
    causing `crypto_sign` to return `0` fail-open with unwritten signature bytes
    under `-DNDEBUG` ([FAEST-7](/nist/reports/FAEST-7.html)) — `Reference_Implementation` has a
    single explicit `NULL` check across the entire proof/verification pipeline,
    at
    `vole.c:330-336`
    (`bavc_rec.s = malloc(...); if (!bavc_rec.s || ...) return false;`, which
    propagates `-1` cleanly out of `faest_verify`). Every other site immediately
    dereferences the returned pointer, terminating deterministically with
    `SIGSEGV` and **never** returning `0` fail-open.

2. **`Reference_Implementation`-only C11 alignment UB in
    `sha3/KeccakP-1600-opt64.c` (even under `-DNO_MISALIGNED_ACCESSES`; parallel
    to [SDitH-17](/nist/reports/SDitH-17.html)).**
    All twelve `Reference_Implementation` directories bundle an older XKCP
    `sha3/KeccakP-1600-opt64.c`
    without `sha3/load-store.h` that casts byte pointers directly to `uint64_t*`.
    The executed `faest_128f`
    witness uses 64-byte-aligned `sm` and `mlen = 3`, so `sig = sm + 3`; two
    distinct call paths must be distinguished:
    - **Default build — the first `:156` trap is in `hash_iv -> H4`, not
      `hash_challenge_1`:** `signature_iv_pre(sig, params)` is
      `sig + (5170 - 4 - 16) = sm + 5153`, hence `1 mod 8`
      (`parameters.h:34`,
      `faest_impl.c:77-80`).
      Signing reaches `hash_iv` through `hash_r_iv`
      (`faest_impl.c:167-187`),
      and `H4` first absorbs 16 bytes from this `pre_iv` pointer with
      `byteIOIndex = 0` (`random_oracle.c:117-125`).
      `SnP_AddBytes(..., offset = 0, ...)` therefore calls
      `KeccakP1600_AddLanes`, which dereferences `((uint64_t*)data)[i+0]` at
      `sha3/KeccakP-1600-opt64.c:156`,
      violating C11 §6.3.2.3p7 / §6.5.3.2p4 and trapping
      `-fsanitize=alignment` before `hash_challenge_1` is reached.
    - **`NO_MISALIGNED_ACCESSES` — the later `:535` trap is in
      `hash_challenge_1`:** the byte-wise `KeccakP1600_AddLanes` fallback
      suppresses the earlier `H4` trap. `hash_challenge_1` then absorbs `1,920`
      bytes from `signature_c(sig, 0, params) = sm + 3` (`3 mod 8`) after its
      `mu` / `hcom` prefix leaves `byteIOIndex = 64`
      (`faest_impl.c:190-204`).
      The first `104` bytes fill the rate through the `offset != 0`
      `SnP_AddBytes` path, which uses `KeccakP1600_AddBytesInLane` and `memcpy`,
      not `KeccakP1600_AddLanes` (`SnP-Relaned.h:26-52`).
      After the permutation, the remaining `1,816` bytes enter
      `KeccakF1600_FastLoop_Absorb` with `byteIOIndex = 0` on `c + 104`, still
      `3 mod 8`. Its `uint64_t *inDataAsLanes = (uint64_t*)data` cast at `:530`
      traps at `:535` (`addInput`)
      (`sha3/KeccakP-1600-opt64.c:523-541`).
    - By contrast, all 12 `Additional_Implementations/aarch64` directories ship
      `sha3/load-store.h`
      (`XKCP_load64` via `memcpy`) in
      `sha3/KeccakP-1600-opt64.c`,
      and all 12 `Additional_Implementations/avx2` directories
      use `KeccakP-1600-AVX2.s` and `memcpy` / `_mm256_loadu_si256` in
      `KeccakP-1600-times4-AVX2.c` and pass `-fsanitize=alignment` cleanly.

3. **Unguarded `memmove` on `(NULL, 0)` empty messages
    (`crypto_sign.c:26,44`
    and
    `api.hpp:56,72`,
    all 36 directories).**
    Although `faest_<set>_sign` explicitly permits `(message = NULL,
    message_len = 0)` via `(!message && message_len)` (`faest_128f.c:107`), both
    `crypto_sign` (`memmove(sm, m, mlen)`) and `crypto_sign_open`
    (`memmove(m, sm, m_length)`) invoke `memmove` unconditionally, violating C
    `nonnull` standard-library pointer requirements (C11 §7.24.1p2) and trapping
    `-fsanitize=nonnull-attribute` when `m == NULL` and `mlen == 0`.

4. **Dead `N_MULT % 8` padding mask (`faest_sig.hpp:145-155`) and unreportable
    `uint32_t ctr` grinding wrap (`faest_impl.c:465`):**
    - **(a) Inverted but compile-time dead `N_MULT % 8` padding mask
      (`faest_sig.hpp:145-155`,
      all 24 `avx2`/`aarch64` directories):**
      `check_format()` writes `PADDING_BITS = N_MULT % 8` and
      `MASK = ~((uint8_t{1} << (8 - PADDING_BITS)) - 1)`. For any asymmetric
      nonzero remainder `N_MULT % 8 == r` (`r in {1, 2, 3, 5, 6, 7}`), `r` is
      the number of *used* low bits in the last byte (as in
      `random_oracle.c:144` for `N_MASK % 8`), so `MASK` tests the top `r` bits
      rather than the `8 - r` unused padding bits `~((uint8_t{1} << r) - 1)`.
      Across all twelve Round 3 parameter sets, `N_MULT in {312, 504, 696, 704}`
      is always divisible by `8`, so `if constexpr (PADDING_BITS)` is dead in
      every instantiated set.
    - **(b) Unreportable grinding-counter wrap in `Reference_Implementation`
      (`faest_impl.c:465`):**
      Normative `FAEST-spec.pdf` Figure 8.2 lines 22–23 (p. 65) and Section 10
      game `G_5` (p. 117) abort with `bot` after `2^32` grinding iterations, and
      `Additional_Implementations/{avx2,aarch64}` (`vector_com.inc:1066-1069`)
      exit `do { ... } while (counter != 0)` and return `false` from `faest_sign`
      (discarded at `api.hpp:60` per [FAEST-7](/nist/reports/FAEST-7.html)). In
      `Reference_Implementation`, `void faest_sign` runs `uint32_t ctr = 0;
      for (; true; ++ctr)` with no error return and wraps `ctr` modulo `2^32`.
      Deterministic sampling on the tightest parameter set `faest_192s`
      (`w_grind = 12`, `T_open = 162`) recorded `10,108 / 65,536 ≈ 0.1542`
      `BAVC.Open` successes. The corresponding finite-sample estimate is
      `(1 - p)^(2^32) ≈ 2^-233329`; this is empirical context, not an upper-bound
      proof. No counter-exhaustion witness was observed and no numerical
      probability bound is asserted here.

## Evidence

`FAEST/reproduce_faest_18.py` pins all relevant `Reference_Implementation` (12
dirs), `Additional_Implementations/{avx2,aarch64}` (24 dirs),
`aarch64/*/sha3/KeccakP-1600-opt64.c` (12 dirs), and `FAEST-spec.pdf` SHA-256
digests and executes clean-checkout witnesses in a temporary directory:

- **Item 1 (`Reference_Implementation` per-site OOM sweep):** audits all `86`
    allocation statements confirming `vole.c:330` is the sole explicit `NULL`
    check, and sweeps `-Wl,--wrap=malloc,--wrap=calloc,--wrap=aligned_alloc`
    across every allocation reached in `faest_128f` signing (`65` allocations:
    **`65/65` `SIGSEGV`**, `0` fail-open) and verification (`52` allocations:
    **`1/52` clean `-1`** at site `k = 5` `vole.c:330` and **`51/52` `SIGSEGV`**,
    `0` fail-open).
- **Item 2 (`Reference`-only `KeccakP-1600-opt64.c` alignment UBSan):** on
    64-byte-aligned `sm` with `mlen = 3`, the default build's first `:156` trap
    is in `hash_iv -> H4` on `signature_iv_pre = sm + 5153` (`1 mod 8`, offset
    `0`). With `-DNO_MISALIGNED_ACCESSES`, that earlier lane load takes its
    byte-wise fallback and execution later traps at `:535` in
    `hash_challenge_1`: the first `104` bytes at offset `64` use the
    `AddBytesInLane` `memcpy` path, then `c + 104` (still `3 mod 8`) enters
    `KeccakF1600_FastLoop_Absorb`. UBSan trap lines and address moduli (`1 mod 8`
    for default `H4`, `3 mod 8` for the later fast loop) plus static call-path
    anchors check this distinction, whereas a `memcpy`-staged fast-loop +
    `NO_MISALIGNED_ACCESSES` control and unmodified `avx2` `faest_128f` both
    pass `crypto_sign` and `crypto_sign_open` with `0` errors.
- **Item 3 (`(NULL, 0)` `memmove` nonnull UBSan):** `-fsanitize=nonnull-attribute`
    traps `crypto_sign(..., NULL, 0, sk)` and
    `crypto_sign_open(NULL, ..., sm, CRYPTO_BYTES, pk)` at `crypto_sign.c:26,44`
    and `api.hpp:56,72` in both `Reference` and `avx2`, while guarded
    (`if (mlen > 0)` / `if (m_length > 0)`) controls pass with `0` errors.
- **Item 4 (`N_MULT % 8` mask and `ctr` loop):** confirms
    `N_MULT in {312, 504, 696, 704}` across all 12 sets, verifies `FAEST-spec.pdf`
    pp. 65 and 117 anchors, and records `faest_192s` `BAVC.Open` acceptance across
    `65,536` deterministic challenges (`10,108 / 65,536 ≈ 0.1542`). The resulting
    finite-sample estimate is empirical context only, not a probability
    upper-bound proof.

## Classification and limits

Informational / Confirmed / Implementation under the project classification
policy (matching [SDitH-17](/nist/reports/SDitH-17.html) and
[MAYO-9](/nist/reports/MAYO-9.html)): none of these items yields a forgery, fail-open
acceptance, or secret-key recovery. Injected-OOM crashes fail closed; sanitizer
findings demonstrate C/C++ UB and portability hazards, not exploitation in
normal Release builds on the tested x86-64 host; executed OOM, alignment, and
empty-message `memmove` witnesses cover Reference and AVX2 `faest_128f` (and the
deterministic `BAVC.Open` sample uses Reference `faest_192s`), while AArch64 and
the other parameter sets were source-reviewed only.

## Proposed fixes

- **Item 2 (upstream):** [`faest-sign/faest-ref#22`](https://github.com/faest-sign/faest-ref/issues/22)
    reported the misaligned `uint64_t*` loads in `Reference_Implementation`'s
    bundled `sha3/KeccakP-1600-opt64.c` and was resolved post-submission in
    commit [`2da82cd`](https://github.com/faest-sign/faest-ref/commit/2da82cd)
    (12 September 2026) by refreshing `sha3/` from XKCP with `memcpy`-backed
    `load-store.h` (the same refresh also closed CVE-2022-37454 tracked in
    [FAEST-16](/nist/reports/FAEST-16.html)); the pinned Round 3 package remains at `v3.0.0`.
- **Remaining local remediations:** replace `assert` allocation checks in
    `Reference_Implementation` with explicit `NULL` cleanup returning `-1`; guard
    `memmove` with `if (mlen > 0)` / `if (m_length > 0)` in `crypto_sign.c` and
    `api.hpp`; fix the dormant `faest_sig.hpp:149` mask to
    `~((uint8_t{1} << PADDING_BITS) - 1)` (or `static_assert(N_MULT % 8 == 0)`);
    and bound `ctr` in `faest_impl.c:465` with an `int` error return.

## Reproduction

Requires 64-bit Linux x86-64 with AVX, AVX2, BMI1, BMI2, FMA, MOVBE, ABM,
POPCNT, F16C, RDRAND, FSGSBASE, AES-NI, and PCLMULQDQ; `gcc`, `g++`
(`-std=c++23`), a linker supporting `--wrap`, UBSan
(`-fsanitize=alignment,nonnull-attribute`), OpenSSL `libcrypto` development
headers, and `pdftotext`; exits `77` (`SKIP`) cleanly if any prerequisite is absent. Builds strictly in a temporary directory and
leaves `submission/` untouched.

```sh
python3 FAEST/reproduce_faest_18.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-18
```
