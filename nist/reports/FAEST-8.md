# FAEST-8 — Low: AVX2 and AArch64 signing leaves secret keys, witness, and VOLE heap buffers unwiped

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve parameter sets of the AVX2 tree (faest_128f executed for stack and heap; identical source across all 12 dirs) and the AArch64 tree (identical api.hpp, faest.inc, faest_keys.hpp, faest_keys.inc, vole_commit.hpp, vole_commit.inc, and vector_com.inc across all 12 dirs, checked in source); Reference_Implementation wipes stack unpacked_sk with faest_explicit_bzero (Reference heap and stack round-key residue is tracked in FAEST-10)
Discovery: Moderate
Exploitation: Stack and heap residue witness: after crypto_sign returns, both the dead stack (holding secret_key<P> with the OWF secret key, AES round keys, and extended witness, plus per-signature seeds) and reclaimed heap chunks freed by ~vole_commit_data() (holding the VOLE mask u_, XORed with public sig.d to recover the extended witness and invert AES-128 to the signing key) enable full signing-key recovery and fresh-message forgery; exploitation requires an in-process memory-disclosure primitive
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-16

## Defect

In `Reference_Implementation`, `faest_*_sign_with_randomness` unpacks the caller's
secret key into a local `unpacked_sk` structure and wipes it before returning on
both error and success paths via `faest_*_clear_unpacked_private_key` ->
`faest_explicit_bzero`
(`faest_128f.c:94-103,153-155` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L94`);
reference heap buffers remain unwiped and are tracked in [FAEST-10](/nist/reports/FAEST-10.html),
and `faest_impl.c:376` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L376`)
and `faest_128f.c:111` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L111`)
still leave the stack `rootkey` and `rho` arrays unwiped).

By contrast, `Additional_Implementations/avx2` and
`Additional_Implementations/aarch64` contain **zero** zeroization calls
anywhere in their source trees, leaving both stack and heap secrets unwiped:

- **Stack secrets:** `faest_sign`
  (`faest.inc:33-35` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L33`))
  allocates `secret_key<P> sk;`
  (`faest_keys.hpp:230-243` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest_keys.hpp#L230`),
  containing the `lambda`-bit OWF secret key `sk`, all expanded AES
  `round_keys`, and the `WITNESS_BLOCKS` extended `witness`) and the
  per-signature VOLE root seed `seed` / `seed_iv_pre`
  (`faest.inc:54-57` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L54`))
  on the stack without clearing them before return; `crypto_sign`
  (`api.hpp:58-61` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/api.hpp#L58`))
  leaves `random_seed` (`rho`) on the stack, and `faest_pubkey`
  (`faest_keys.inc:418-435` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest_keys.inc#L418`))
  leaves `aes_key`/`em_key` and `round_keys` on the stack.
- **Heap secrets:** `vole_commit_data<P, VERIFIER>::alloc()` and
  `~vole_commit_data()`
  (`vole_commit.hpp:117-166` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vole_commit.hpp#L117`),
  plus move-assignment at lines 183–189) allocate and `std::free` seven
  `aligned_alloc` buffers — `forest_`, `hashed_leaves_`, `u_` (the VOLE mask
  XORed with `sk.witness` to form public `sig.d` at `faest.inc:148`),
  `vq_columns_`, `vq_`, `u_mask_`, and `vq_mask_` — without wiping. Separate
  `aligned_alloc`/`free` pairs in `vole_commit.inc:95,134,146-154,189-190`
  (`leaves`, `hashed_leaves`) and `vector_com.inc:434,539,868,908,923,977`
  (`verifier_subtrees`, `tree`) likewise free secret-bearing buffers without
  wiping.

## Evidence

`reproduce_faest_8.py` verifies the pinned SHA-256 hashes and absence of
zeroization primitives across all 24 AVX2 and AArch64 directories (`api.hpp`,
`faest.inc`, `faest_keys.hpp`, `faest_keys.inc`, `vole_commit.hpp`,
`vole_commit.inc`, and `vector_com.inc`), compiles unmodified
`Additional_Implementations/avx2/faest_128f` and
`Reference_Implementation/faest_128f` in a temporary directory, and executes
both dead-stack and heap-residue witnesses:

- **AVX2 dead-stack recovery:** signing on a dedicated `pthread` stack
  (`pthread_attr_setstack`, prefilled with `0x5A`), after `crypto_sign`
  finishes, `pthread_join` returns, and the caller's `sk` buffer is explicitly
  zeroed, scanning the dead thread stack locates the intact `secret_key<P>`
  residue (the 16-byte OWF secret key, all 11 AES-128 round keys = 176 bytes,
  and the 120-byte extended witness, plus `random_seed`), reconstructs a
  working 32-byte secret key `sk_recovered = pk[0..16) || recovered_key`, signs
  a fresh message, and verifies it with unmodified `crypto_sign_open`
  (`rc == 0`).
- **AVX2 heap `u_` recovery (64-bit Linux glibc >= 2.26 with tcache enabled):**
  after `crypto_sign` returns on the main thread and the caller zeroes `sk`,
  reclaiming 160-byte heap chunks from the glibc tcache bin freed by
  `~vole_commit_data()` (`vq_mask_`, `u_mask_`, and `u_` are all
  `aligned_alloc(16, 160)`) recovers `u_` at chunk index `2`.
  XORing bytes `16..119` (past the 16-byte glibc tcache header) with public
  `sig.d` recovers `witness[16..55]` (all ten AES-128 key-schedule witness
  words), algebraically inverts `witness[16..31]` (`W[4], W[8], W[12], W[16]`)
  to the exact 16-byte OWF secret key, signs a fresh message, and verifies it
  with unmodified `crypto_sign_open` (`rc == 0`).
- **Controls:**
  1. Scanning the `0x5A`-prefilled stack before `crypto_sign` finds `0` matches.
  2. Running `Reference_Implementation/faest_128f`'s
     `faest_128f_sign_with_randomness` on a `0x5A`-prefilled `pthread` stack
     leaves `0` matches for `unpacked_sk.witness` on the dead stack (wiped by
     `faest_explicit_bzero`). This Reference control covers only
     `unpacked_sk.witness`: `aes_extend_witness_7` (`aes.c:877-1005`) still
     leaves expanded AES round keys on the Reference stack, which is tracked
     alongside Reference heap residue in [FAEST-10](/nist/reports/FAEST-10.html).
  3. A repaired temporary AVX2 copy that wipes `sk`, `seed`, `seed_iv_pre`,
     `random_seed`, and all seven `vole_commit_data` heap buffers in
     `~vole_commit_data()` with `explicit_bzero` leaves `0` dead-stack matches,
     `0` heap `u_` witness matches, and `0` key recoveries while producing
     byte-identical valid signatures.

## Classification and limits

Low / Confirmed / Implementation: secret-key, witness, and VOLE heap-buffer
residue after signing, requiring a separate in-process memory-disclosure bug or
post-return stack/heap read in the caller's address space to exploit. Only
`faest_128f` on AVX2 and Reference was executed; AArch64 and the remaining 11
parameter sets share byte-identical `api.hpp`, `faest.inc`, `faest_keys.hpp`,
`faest_keys.inc`, `vole_commit.hpp`, `vole_commit.inc`, and `vector_com.inc`.
Heap and stack round-key residue in `Reference_Implementation` is tracked
separately in [FAEST-10](/nist/reports/FAEST-10.html).

Wipe `secret_key<P>`, `seed`, `seed_iv_pre`, `random_seed`, key-generation
locals, all seven `vole_commit_data` heap buffers (in both destructor and
move-assignment), and temporary heap buffers in `vole_commit.inc` and
`vector_com.inc` with `explicit_bzero` (or an equivalent non-elidable wipe) on
every exit path.

## Reproduction

Requires **64-bit Linux glibc >= 2.26 with tcache enabled** (plus an x86-64 CPU
with AVX2/AES-NI/PCLMULQDQ, `gcc`, `g++` with `-std=c++23`, and OpenSSL
`libcrypto` development headers); the script exits `77` (`SKIP`) if any
prerequisite is absent (including when `GLIBC_TUNABLES` sets
`glibc.malloc.tcache_count=0`).

```sh
python3 FAEST/reproduce_faest_8.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-8
```
