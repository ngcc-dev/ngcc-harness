# FAEST-7 — Low: AVX2 and AArch64 crypto_sign ignores signing failure and returns unwritten signature bytes

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve parameter sets of the AVX2 tree (run) and the AArch64 tree (identical api.hpp and faest.inc, checked in source); the reference tree is not affected
Discovery: Trivial
Exploitation: Environment-fault and invalid-key witness: when vole_commit_data::alloc fails or key unpacking rejects an out-of-domain key, faest_sign returns false while crypto_sign discards the return value and returns 0 with unwritten caller memory in the signature suffix
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Defect

In `Additional_Implementations/avx2` and `Additional_Implementations/aarch64`,
`faest_sign` returns `bool` (`false` on failure) without writing the signature
output buffer `signature_p = sm + mlen`:

- `vole_commit_data<P, false>::alloc()`
  (`vole_commit.hpp:104-155` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vole_commit.hpp#L104`))
  checks each of its seven `aligned_alloc` calls for `NULL` and returns
  `std::unexpected(std::monostate{})`, causing `faest_sign` to return `false`
  (`faest.inc:78-81` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L78`);
  in non-`-DNDEBUG` builds line 79 first hits `FAEST_ASSERT`, while separate
  `aligned_alloc` calls in `one_tree_bavc::commit` and `one_tree_bavc::verify`
  at `vector_com.inc:707,868` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vector_com.inc#L868`)
  are unchecked).
- `faest_unpack_sk_and_get_pubkey` is checked at the entry of `faest_sign`
  (`faest.inc:35-36` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L35`))
  to reject invalid secret keys whose first two OWF-key bits are `11`
  (`faest_keys.inc:206-213` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest_keys.inc#L206`)).
  Compounding this path, `secret_key<P>::unpack`
  (`faest_keys.inc:148-151,170-173` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest_keys.inc#L148`))
  writes `return {};` on a `std::expected<secret_key<P>, std::monostate>` return
  type, which in C++23 default-constructs an *expected* value (`has_value() ==
  true`) holding an uninitialized stack `secret_key<P>` rather than
  `std::unexpected(std::monostate{})`.
- `crypto_sign`
  (`api.hpp:52-62` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/api.hpp#L52`))
  sets `*smlen = mlen + FAEST_SIGNATURE_BYTES<P>` beforehand, discards the
  `bool` return value of `faest_sign<P>(...)`, and unconditionally returns `0`,
  violating `doc/NIST-API-notes.pdf` (`doc/NIST-API-notes.pdf`) (p. 1:
  functions must return `0` on success and a negative value such as `-1` on
  error, e.g., out of memory). The reference tree's `crypto_sign` forwards
  `faest_*_sign`'s `int` return code
  (`crypto_sign.c:29` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/crypto_sign.c#L29`)).

## Evidence

`reproduce_faest_7.py` checks pinned SHA-256 hashes across all 24 AVX2 and
AArch64 directories (`api.hpp`, `faest.inc`, `vole_commit.hpp`, and
`faest_keys.inc`), builds unmodified `Additional_Implementations/avx2/faest_128f`
(`g++ -std=c++23 -O2 -march=haswell -maes -mpclmul -DNDEBUG`) with
`-Wl,--wrap=aligned_alloc` and a `0xA5`-prefilled output buffer `sm`, and runs:

1. **Healthy control:** with `aligned_alloc` succeeding on an honest keypair,
   `crypto_sign` returns `0` and `crypto_sign_open` returns `0`.
2. **Forced `NULL` on each of the 7 `vole_commit_data::alloc` calls (`k = 1..7`):**
   `crypto_sign` returns **`0`** with `*smlen == mlen + CRYPTO_BYTES` (`5186`),
   while all `5170` signature bytes at `sm + mlen` remain untouched `0xA5`
   canary bytes (`crypto_sign_open` rejects `-1`).
3. **Out-of-domain secret key (`(sk[16] & 3) == 3`) with healthy allocator:**
   unmodified `crypto_sign` returns **`0`** with `*smlen == 5186` and a
   non-verifying output (`crypto_sign_open` returns `-1`) because `return {};`
   yields `has_value() == true` on an uninitialized `secret_key<P>`; fixing
   `return {};` alone to `return std::unexpected(std::monostate{});` makes
   `faest_sign` return `false` at `faest.inc:36`, where unmodified `api.hpp`
   still returns **`0`** with all `5170` signature bytes untouched `0xA5`.
4. **Repaired temporary copy** (`if (!faest_sign<P>(...)) return -1;` in
   `api.hpp`, plus `std::unexpected` in `faest_keys.inc`): returns **`-1`** on
   all 7 allocation-failure points and on the out-of-domain secret key, and
   returns `0` with a verifying signature on the healthy path.

## Classification and limits

Low / Confirmed / Implementation: ignored signing failure returning `0` with
unwritten caller memory (or uninitialized-key output) in the signature buffer.
The allocation trigger is a local resource fault and the invalid-key trigger
requires a malformed secret key outside honest `crypto_sign_keypair`. Only
`avx2/faest_128f` was executed; `aarch64` and the other 11 parameter sets share
byte-identical `api.hpp`, `faest.inc`, `vole_commit.hpp`, and `faest_keys.inc`.

Check `faest_sign`'s return value in `api.hpp` (setting `*smlen` only on
success and returning `-1` on failure), return `std::unexpected(std::monostate{})`
from `secret_key<P>::unpack`, and check `aligned_alloc` in `vector_com.inc`.

## Reproduction

```sh
python3 FAEST/reproduce_faest_7.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-7
```
