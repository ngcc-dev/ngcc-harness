# FAEST-7 — Low: AVX2 and AArch64 crypto_sign ignores signing failure, unchecked allocations crash verify, and Reference signs out-of-domain keys

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve parameter sets of the AVX2 tree (faest_128f executed) and the AArch64 tree (byte-identical api.hpp, faest.inc, vole_commit.hpp, vole_commit.inc, vector_com.inc, faest_keys.hpp, faest_keys.inc, quicksilver.hpp, util.hpp, and Makefile across all 24 directories, checked in source) for both allocation-failure and out-of-domain-key paths; all twelve parameter sets of Reference_Implementation (faest_128f executed; identical template across all 12 directories) for the out-of-domain secret-key path (upstream faest-sign/faest-ref#41 is closed/fixed upstream and faest-sign/faest-arch-opt#2 tracks AVX2/AArch64, while the pinned Round 3 submission remains affected)
Discovery: Trivial
Exploitation: Environment-fault and invalid-key witness: in AVX2/AArch64, `vole_commit_data::alloc` OOM causes `crypto_sign` to return 0 with unwritten caller memory under `-DNDEBUG` (SIGABRT at `faest.inc:79` in the submitted non-`-DNDEBUG` build), while four unchecked `aligned_alloc` sites crash `crypto_sign` (`k = 8`) and `crypto_sign_open` (`k = 4, 5, 6`) with SIGSEGV; on an out-of-domain secret key, `secret_key<P>::unpack`'s `return {};` value-initializes an all-zero `secret_key<P>`, aborting with SIGABRT at `quicksilver.hpp:531` without `-DNDEBUG` and returning 0 with an all-zero-key non-verifying signature under `-DNDEBUG`; Reference_Implementation likewise returns 0 with a non-verifying signature on an out-of-domain secret key
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; Bhabani Sankar Das (@007bsd), with AI assistance (addendum: value-initialized all-zero unpack, submitted non-NDEBUG SIGABRT, unchecked aligned_alloc verify crashes, and Reference out-of-domain key acceptance; upstream faest-sign/faest-ref#41 and faest-sign/faest-arch-opt#2)
Date: 2026-12-19

## Defect

In `Additional_Implementations/avx2` and `Additional_Implementations/aarch64`,
`faest_sign` returns `bool` (`false` on failure) without writing the signature
output buffer `signature_p = sm + mlen`, while `crypto_sign`
(`api.hpp:52-62` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/api.hpp#L52`))
sets `*smlen = mlen + FAEST_SIGNATURE_BYTES<P>` beforehand, discards the
`bool` return value of `faest_sign<P>(...)`, and unconditionally returns `0`,
violating `doc/NIST-API-notes.pdf` (`doc/NIST-API-notes.pdf`) (p. 1:
functions must return `0` on success and a negative value such as `-1` on
error, e.g., out of memory). Three concrete failure paths and one parallel
reference-tree defect follow:

1. **Ignored `vole_commit_data::alloc()` failure and unchecked `aligned_alloc`
   crashes (`AVX2`/`AArch64`):**
   - `vole_commit_data<P, false>::alloc()`
     (`vole_commit.hpp:104-155` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vole_commit.hpp#L104`))
     checks each of its seven prover `aligned_alloc` calls for `NULL` and
     returns `std::unexpected(std::monostate{})`, causing `faest_sign` to
     return `false`
     (`faest.inc:78-81` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L78`)).
     Under `-DNDEBUG`, `crypto_sign` discards `false` and returns `0` with
     untouched caller bytes in `sm + mlen`. In the submitted AVX2/AArch64
     `Makefile` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/Makefile#L7`)
     (which omits `-DNDEBUG`, making `FAEST_ASSERT` live `assert` at
     `util.hpp:31-35` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/util.hpp#L31`)),
     `faest.inc:79` (`sign`) and `faest.inc:275` (`verify`) instead abort with
     `SIGABRT` before returning `false`.
   - Separate `aligned_alloc` calls outside `vole_commit_data::alloc()` have no
     `NULL` check and crash with `SIGSEGV` regardless of `-DNDEBUG`:
     - `vole_commit.inc:95` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vole_commit.inc#L95`)
       (`leaves` in `vole_commit_impl`, signing allocation `k = 8`),
     - `vole_commit.inc:146` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vole_commit.inc#L146`)
       (`leaves` in `vole_reconstruct_impl`, verification allocation `k = 4`),
     - `vole_commit.inc:148` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vole_commit.inc#L148`)
       (`hashed_leaves` in `vole_reconstruct_impl`, verification allocation `k = 5`),
     - `vector_com.inc:868` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vector_com.inc#L868`)
       (`tree` in `one_tree_bavc::verify`, verification allocation `k = 6`),
       and
     - `vector_com.inc:434` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/vector_com.inc#L434`)
       (`verifier_subtrees` in `ggm_forest_bavc::verify`, the non-one-tree BAVC
       variant, checked in source).

2. **Out-of-domain secret key in `secret_key<P>::unpack` (`AVX2`/`AArch64`):**
   `faest_unpack_sk_and_get_pubkey` is checked at `faest_sign` entry
   (`faest.inc:35-36` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L35`))
   to reject invalid secret keys whose first two OWF-key bits are `11`
   (`faest_keys.inc:206-213` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest_keys.inc#L206`)).
   However, `secret_key<P>::unpack`
   (`faest_keys.inc:148-151,170-173` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest_keys.inc#L148`))
   writes `return {};` on its `std::expected<secret_key<P>, std::monostate>`
   return type. In C++23, `return {};` invokes `std::expected`'s default
   constructor, which **value-initializes** the contained aggregate
   `secret_key<P>`
   (`faest_keys.hpp:228-256` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest_keys.hpp#L228`))
   to **all zero bytes** (`has_value() == true`, rather than returning
   `std::unexpected(std::monostate{})` or leaving uninitialized stack memory).
   `faest_sign` then proceeds with an all-zero AES key, witness, and public
   key:
   - In the submitted non-`-DNDEBUG` build, the prover's self-check
     `FAEST_ASSERT(x_max.value() == poly_secpar<S>::set_zero())` at
     `quicksilver.hpp:531` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/quicksilver.hpp#L531`)
     fails and aborts the process with **`SIGABRT`** before `crypto_sign`
     returns.
   - In `-DNDEBUG` builds, `FAEST_ASSERT` expands to `[[assume(x)]]`
     (`util.hpp:34` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/util.hpp#L34`)),
     so execution continues past line 531 (formally undefined behavior) and
     `crypto_sign` returns **`0`** with a non-verifying signature derived
     entirely from the all-zero `secret_key<P>` and all-zero public key.

3. **Out-of-domain secret key in `Reference_Implementation`:**
   Although `Reference_Implementation`'s `crypto_sign` forwards `faest_<set>_sign`'s
   return code
   (`crypto_sign.c:29` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/crypto_sign.c#L29`)),
   `faest_<set>_unpack_private_key`
   (`faest_128f.c:55-71` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L55`))
   and `faest_<set>_sign_with_randomness`
   (`faest_128f.c:89-104` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L89`))
   never check `(ptr_get_bit(SK_KEY(sk), 0) & ptr_get_bit(SK_KEY(sk), 1)) == 0`,
   even though `faest_<set>_keygen` (`:39-43`) and `faest_<set>_validate_keypair`
   (`:78-80`, returning `1`) enforce it and verification requires the
   QuickSilver constraint `w_0 * w_1 == 0`
   (`faest_aes_128.c:1271-1274` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_aes_128.c#L1271`)).
   Passing an out-of-domain secret key (`(SK_KEY(sk)[0] & 3) == 3`) to
   `Reference_Implementation`'s `crypto_sign` therefore also returns **`0`**
   (writing signature bytes rather than leaving caller memory untouched) with a
   signature that can never verify (`crypto_sign_open == -1`). Upstream issue
   `faest-sign/faest-ref#41` has already been closed and fixed upstream, while
   `faest-sign/faest-arch-opt#2` tracks the AVX2/AArch64 side; the pinned
   Round 3 submission remains affected in both trees.

## Evidence

`reproduce_faest_7.py` checks pinned SHA-256 hashes across all 24 AVX2 and
AArch64 directories (`api.hpp`, `faest.inc`, `vole_commit.hpp`,
`vole_commit.inc`, `vector_com.inc`, `faest_keys.hpp`, `faest_keys.inc`,
`quicksilver.hpp`, `util.hpp`, and `Makefile`, plus `api.cpp`) and source
structure across all 12 `Reference_Implementation` directories, compiles
unmodified `Additional_Implementations/avx2/faest_128f` **both** without
`-DNDEBUG` (matching the submitted AVX2/AArch64 `Makefile`) and with `-DNDEBUG`
using `-Wl,--wrap=aligned_alloc` and a `0xA5`-prefilled output buffer `sm`, and
compiles unmodified `Reference_Implementation/faest_128f`:

1. **Healthy control (`AVX2`):** in both builds, `crypto_sign` returns `0` (`8`
   `aligned_alloc` calls) and `crypto_sign_open` returns `0` (`6`
   `aligned_alloc` calls).
2. **Forced `NULL` on `aligned_alloc` (`AVX2`, forked per `k`):**
   - `crypto_sign` `k = 1..7` (`vole_commit_data<P, false>::alloc`): under
     `-DNDEBUG`, `crypto_sign` returns **`0`** with `*smlen == 5186` while all
     `5170` signature bytes at `sm + mlen` remain untouched `0xA5` canary bytes
     (`crypto_sign_open == -1`); without `-DNDEBUG`, all seven abort with
     **`SIGABRT`** at `faest.inc:79`.
   - `crypto_sign` `k = 8` (`vole_commit.inc:95`, `leaves`): crashes with
     **`SIGSEGV`** in both builds.
   - `crypto_sign_open` `k = 1..3` (`vole_commit_data<P, true>::alloc`):
     returns `-1` under `-DNDEBUG` and aborts with **`SIGABRT`** at
     `faest.inc:275` without `-DNDEBUG`.
   - `crypto_sign_open` `k = 4` (`vole_commit.inc:146`, `leaves`), `k = 5`
     (`vole_commit.inc:148`, `hashed_leaves`), and `k = 6`
     (`vector_com.inc:868`, `tree`): all three crash `crypto_sign_open` with
     **`SIGSEGV`** in both builds.
3. **Out-of-domain secret key (`(sk[16] & 3) == 3`, `AVX2`):**
   - After dirtying 128 KiB of stack with `0xCC`, `secret_key<P>::unpack` on
     two distinct out-of-domain keys `oodA` and `oodB` returns
     `has_value() == true` with **`0 / 352` nonzero bytes** (confirming
     value-initialization to all zeros; honest `skA` yields `16` nonzero key
     bytes matching input).
   - Without `-DNDEBUG`, `crypto_sign(..., oodA)` aborts with **`SIGABRT`**
     citing `quicksilver.hpp:531`.
   - With `-DNDEBUG`, `crypto_sign(..., oodA)` returns **`0`** (`*smlen == 5186`,
     `crypto_sign_open == -1`), and calling `faest_sign` with identical `rho`
     on `oodA` and `oodB` yields **byte-identical** signatures whose `iv_pre`
     equals `H3(0^128 || H2_0(0^256 || msg) || rho)[16:32]` (confirmed in
     Python with `hashlib.shake_128`).
   - Fixing `return {};` alone to `return std::unexpected(std::monostate{});`
     in `faest_keys.inc` makes `faest_sign` return `false` at `faest.inc:36`,
     where unmodified `api.hpp` still returns **`0`** with all `5170` signature
     bytes untouched `0xA5` canary bytes.
4. **Out-of-domain secret key (`(sk[16] & 3) == 3`, `Reference_Implementation`):**
   on `faest_128f` with `pk` recomputed from the mutated key,
   `faest_128f_validate_keypair` returns `1` (invalid), while `crypto_sign`
   returns **`0`** (`*smlen == 5186`, writing all signature bytes) and
   `crypto_sign_open` returns **`-1`** (honest control: `validate == 0`,
   `sign == 0`, `open == 0`).
5. **Repaired temporary controls:**
   - AVX2 copy (checking `faest_sign` in `api.hpp`, returning `std::unexpected`
     in `faest_keys.inc`, and adding `NULL` checks at `vole_commit.inc:95,146,148`
     and `vector_com.inc:868`): returns **`-1`** cleanly on all `sign k = 1..8`,
     all `open k = 1..6`, and out-of-domain secret keys, and `0` on the healthy
     path.
   - Reference copy (checking `(ptr_get_bit(SK_KEY(sk), 0) & ptr_get_bit(SK_KEY(sk), 1)) != 0`
     in `faest_128f_unpack_private_key`): returns **`-1`** on the out-of-domain
     secret key and `0` on the healthy path.

## Classification and limits

Low / Confirmed / Implementation: ignored signing failure returning `0` with
unwritten caller memory (or all-zero-key output / `SIGABRT`) in AVX2/AArch64,
unchecked `aligned_alloc` `SIGSEGV` crashes in AVX2/AArch64 signing and
verification, and silent `0` return with a non-verifying signature on
out-of-domain secret keys in `Reference_Implementation`. The allocation
triggers are local resource faults and the invalid-key trigger requires a
malformed secret key outside honest `crypto_sign_keypair`. Only `faest_128f`
was executed; `aarch64` and the other 11 parameter sets share byte-identical
files in `Additional_Implementations`, and the other 11 `Reference_Implementation`
sets share the identical template.

Check `faest_sign`'s return value in `api.hpp` (setting `*smlen` only on
success and returning `-1` on failure), return `std::unexpected(std::monostate{})`
from both `secret_key<P>::unpack` overloads in `faest_keys.inc`, add `NULL`
checks at `vole_commit.inc:95,146,148` and `vector_com.inc:434,868`, and
enforce `(ptr_get_bit(SK_KEY(sk), 0) & ptr_get_bit(SK_KEY(sk), 1)) == 0` in
`Reference_Implementation`'s `faest_<set>_unpack_private_key` (as addressed
upstream in `faest-sign/faest-ref#41`).

## Reproduction

```sh
python3 FAEST/reproduce_faest_7.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-7
```
