# FAEST-8 — Low: AVX2 and AArch64 signing leaves the unpacked secret key and witness on the stack

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve parameter sets of the AVX2 tree (run) and the AArch64 tree (identical faest.inc and api.hpp, checked in source); the reference tree wipes unpacked_sk with faest_explicit_bzero
Discovery: Moderate
Exploitation: Residue witness: after crypto_sign returns, the dead stack holds the unpacked secret_key struct (including the OWF secret key, AES round keys, and extended witness) and per-signature seeds, allowing full signing-key recovery; reading the residue requires an in-process memory-disclosure primitive
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Defect

In `Reference_Implementation`, `faest_*_sign_with_randomness` unpacks the caller's
secret key into a local `unpacked_sk` structure and wipes it before returning on
both error and success paths via `faest_*_clear_unpacked_private_key` ->
`faest_explicit_bzero`
(`faest_128f.c:94-103,153-155` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L94`);
note that `faest_impl.c:376` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L376`)
and `faest_128f.c:111` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L111`)
still leave the per-signature `rootkey` and `rho` arrays unwiped).

By contrast, `Additional_Implementations/avx2` and
`Additional_Implementations/aarch64` contain **zero** zeroization calls
anywhere in their source trees:

- `faest_sign`
  (`faest.inc:33-35` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L33`))
  allocates `secret_key<P> sk;`
  (`faest_keys.hpp:230-243` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest_keys.hpp#L230`),
  containing the `lambda`-bit OWF secret key `sk`, all expanded AES
  `round_keys`, and the `WITNESS_BLOCKS` extended `witness`) and the
  per-signature VOLE root seed `seed` / `seed_iv_pre`
  (`faest.inc:54-57` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L54`))
  on the stack without clearing them before return.
- `crypto_sign`
  (`api.hpp:58-61` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/api.hpp#L58`))
  leaves `random_seed` (`rho`) on the stack, `faest_pubkey`
  (`faest_keys.inc:418-435` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest_keys.inc#L418`))
  leaves `aes_key`/`em_key` and `round_keys` on the stack, and
  `~vole_commit_data()`
  (`vole_commit.hpp:157-166` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vole_commit.hpp#L157`))
  frees heap-allocated GGM tree and VOLE buffers via `std::free` without wiping
  secret seeds.

## Evidence

`reproduce_faest_8.py` verifies the pinned SHA-256 hashes and absence of
zeroization primitives across all 24 AVX2 and AArch64 directories (`faest.inc`,
`api.hpp`, `faest_keys.inc`, and `vole_commit.hpp`), compiles unmodified
`Additional_Implementations/avx2/faest_128f` and
`Reference_Implementation/faest_128f` in a temporary directory, and executes
signing on a dedicated `pthread` stack (`pthread_attr_setstack`, prefilled with
`0x5A`):

- **AVX2 dead-stack recovery:** after `crypto_sign` finishes, `pthread_join`
  returns, and the caller's `sk` buffer is explicitly zeroed, scanning the dead
  thread stack locates the intact `secret_key<P>` residue (the 16-byte OWF
  secret key, all 11 AES-128 round keys = 176 bytes, and the 120-byte extended
  witness, plus `random_seed`), reconstructs a working 32-byte secret key
  `sk_recovered = pk[0..16) || recovered_key`, signs a fresh message, and
  verifies it with unmodified `crypto_sign_open` (`rc == 0`).
- **Controls:**
  1. Scanning the `0x5A`-prefilled stack before `crypto_sign` finds `0` matches.
  2. Running `Reference_Implementation/faest_128f`'s
     `faest_128f_sign_with_randomness` on a `0x5A`-prefilled `pthread` stack
     leaves `0` matches for `unpacked_sk.witness` on the dead stack (wiped by
     `faest_explicit_bzero`).
  3. A repaired temporary AVX2 copy that wipes `sk`, `seed`, `seed_iv_pre`, and
     `random_seed` with `explicit_bzero` before returning leaves `0` matches on
     the dead stack while producing byte-identical valid signatures.

## Classification and limits

Low / Confirmed / Implementation: secret-key and witness stack residue after
signing, requiring a separate in-process memory-disclosure bug or post-return
stack read in the caller's address space to exploit. Only `faest_128f` on AVX2
and Reference was run; AArch64 and the remaining 11 parameter sets share
identical `faest.inc`, `api.hpp`, `faest_keys.inc`, and `vole_commit.hpp`
templates.

Wipe `secret_key<P>`, `seed`, `seed_iv_pre`, `random_seed`, key-generation
locals, and secret `vole_commit_data` buffers with `explicit_bzero` (or an
equivalent non-elidable wipe) on every exit path, and zero `rootkey` and `rho`
in the reference tree as well.

## Reproduction

```sh
python3 FAEST/reproduce_faest_8.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-8
```
