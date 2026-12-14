# SDitH-12 — Informational: NIST API wrapper discards randombytes return status and leaves malloc calls unchecked

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Key generation, signing, and verification wrappers in generator/sign.c (byte-identical across all 24 Reference_Implementation and Optimized_Implementation directories covering all 12 parameter sets) when linked against a fallible external int randombytes provider or under allocation failure; bundled NIST KAT builds (generator/rng.c always returning RNG_SUCCESS) are unaffected
Discovery: Trivial
Exploitation: External-RNG fault hazard: when linked against a fallible int randombytes provider returning -1, unmodified crypto_sign_keypair and crypto_sign ignore the status and return 0 with all-zero sk_seed and root_seed (plus 8 bytes of heap/tcache residue in public salt or pk_seed on recycled glibc chunks under non-writing failure); all five unchecked malloc sites in generator/sign.c fail closed with SIGSEGV on NULL
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); independent verification of ignored randombytes status, heap-residue leakage, and unchecked malloc crashes with clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

The NIST API wrapper
`generator/sign.c` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/generator/sign.c`)
— byte-identical across all 24 `Reference_Implementation` and
`Optimized_Implementation` directories — discards the `int` return value of
`randombytes` in both `crypto_sign_keypair` and `crypto_sign`, and omits `NULL`
checks on all five `malloc` calls
([ngcc-harness#260](https://github.com/ngcc-dev/ngcc-harness/issues/260)):

```c
/* generator/sign.c:22-33 (crypto_sign_keypair) */
uint64_t entropy_bytes = sdith_keygen_entropy_bytes(&SIGNATURE_PARAMS);
uint64_t tmp_bytes = sdith_keygen_tmp_bytes(&SIGNATURE_PARAMS);
uint8_t* entropy = malloc(entropy_bytes);
uint8_t* tmp_space = malloc(tmp_bytes);
randombytes(entropy, entropy_bytes);
sdith_keygen(&SIGNATURE_PARAMS, sk, pk, entropy, tmp_space);
secure_zeroize(tmp_space, tmp_bytes);
secure_zeroize(entropy, entropy_bytes);
free(tmp_space);
free(entropy);
return 0;
```

The identical pattern appears in `crypto_sign`
(`generator/sign.c:38-51` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/generator/sign.c#L38`)),
and `crypto_sign_open` leaves its `malloc(tmp_bytes)` unchecked at
`generator/sign.c:58` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/generator/sign.c#L58`).
Meanwhile,
`generator/rng.h:28,55` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/generator/rng.h#L28`)
declares `#define RNG_SUCCESS 0` and
`int randombytes(unsigned char* x, unsigned long long xlen);`.

1. **Ignored `randombytes` failure (`crypto_sign_keypair` and `crypto_sign`):**
   SDitH partitions the `2 * lambda`-bit `entropy` buffer into
   `(pk_seed || sk_seed)` for key generation
   (`sdith_signature.c:273-274` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L273`))
   and `(global_salt || root_seed)` for signing
   (`sdith_signature.c:349-350` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L349`)).
   If an integrator replaces the bundled KAT `rng.c` with a fallible
   `int randombytes` provider (for example wrapping `getrandom`,
   `BCryptGenRandom`, or an HSM/DRBG health check) and `randombytes` returns
   `-1`:
   - **Zero-filling failure (`memset(x, 0, xlen); return -1;`):**
     `crypto_sign_keypair` returns `0` with `pk_seed = 0^lambda` and
     `sk_seed = 0^lambda` (producing a fixed, public keypair), and `crypto_sign`
     returns `0` with `salt = 0^lambda` and `root_seed = 0^lambda` (exposing
     every GGM leaf of every repetition from a single signature; cf.
     [SDitH-3](/nist/reports/SDitH-3.html)).
   - **Non-writing failure (`return -1;` leaving `x` untouched):**
     Because `generator/sign.c` explicitly zeroes `entropy` with
     `secure_zeroize` before `free(entropy)` (`lines 30, 48`), subsequent
     `malloc(entropy_bytes)` calls under glibc recycle that exact zeroed tcache
     chunk. On `tcache_get`, glibc clears bytes `[8..15]` (`tcache_entry.key`)
     and leaves bytes `[0..7]` holding its 8-byte safe-linking pointer and bytes
     `[16..2*lambda/8 - 1]` holding `0` (or prior freed heap contents if an
     unrelated `entropy_bytes`-sized chunk was freed most recently). Thus
     `crypto_sign_keypair` and `crypto_sign` return `0` with `sk_seed = 0^lambda`
     (making `sk = sdith_keygen(pk_seed || 0^lambda)` publicly computable from
     `pk`) and `root_seed = 0^lambda` (making `sig = sdith_sign(salt || 0^lambda)`
     with all GGM leaves publicly known), while leaking 8 bytes of glibc heap
     pointer residue into the public `salt[0..7]` and `pk_seed[0..7]` fields (or
     consuming unrelated freed heap residue directly as `sk_seed`).
2. **Unchecked `malloc` calls (`5/5` sites):**
   None of the five `malloc` allocations (`sign.c:24, 25, 40, 41, 58`) checks
   for `NULL`. Passing `NULL` into `randombytes`, `sdith_keygen`, `sdith_sign`,
   or `sdith_verify` fails closed with `SIGSEGV` rather than returning `0` with
   unwritten or predictable secrets.

## Evidence

`reproduce_sdith_12.py` pins the SHA-256 digests of `generator/sign.c`,
`generator/rng.h`, and `generator/rng.c` across all 24 `Reference_Implementation`
and `Optimized_Implementation` directories, confirms all source anchors, and
builds unmodified `Reference_Implementation/cat1_fast` (`-O3 -DNDEBUG`) in a
temporary directory linked against a controllable `int randombytes` stub and
`-Wl,--wrap=malloc`:

- **Zero-filling `-1` provider:** `crypto_sign_keypair` returns `0`
  (`fails = 1`) with `pk_seed = 0^16` and exact byte-for-byte match
  `sk == sdith_keygen(0^16 || 0^16)`; `crypto_sign` returns `0` with
  `salt = 0^16`, `sig == sdith_sign(0^16 || 0^16)` (`root_seed = 0^16`), and
  `crypto_sign_open == 0`.
- **Non-writing `-1` provider:**
  - First `crypto_sign_keypair` returns `0` with `pk_seed = 0^16` and
    `sk == sdith_keygen(pk_seed || 0^16)`.
  - Immediate `crypto_sign` recycles the zeroized 32-byte chunk, returns `0`
    (`crypto_sign_open == 0`), emits an 8-byte nonzero glibc safe-linking heap
    residue in `salt[0..7]` followed by 8 zero bytes in `salt[8..15]`, and signs
    with `root_seed = 0^16` (`sig == sdith_sign(salt || 0^16)` exact match).
  - Second `crypto_sign_keypair` returns `0` with the same 8-byte heap residue
    in `pk_seed[0..7]`, zeros in `pk_seed[8..15]`, and
    `sk2 == sdith_keygen(pk2_seed || 0^16)`.
  - Pre-poisoning and freeing a 32-byte `0xA5` chunk immediately before
    `crypto_sign_keypair` returns `0` with `sk == sdith_keygen(pk_seed || 0xA5^16)`
    (consuming the prior heap residue directly as `sk_seed`).
- **Unchecked `malloc` (`-Wl,--wrap=malloc` in isolated forked children):**
  injecting `NULL` at each of the five sites (`keygen_entropy`, `keygen_tmp`,
  `sign_entropy`, `sign_tmp`, `open_tmp`) terminates with **`SIGSEGV`** in
  **`5/5`** cases (`0/5` return `0`).
- **Controls:**
  - Under a healthy deterministic RNG (`return RNG_SUCCESS`), keygen, signing,
    and verification return `0`, and neither `sk` nor `sig` matches an
    all-zero-seed derivation.
  - A temporary repaired `generator/sign.c` checking `malloc(...) != NULL` and
    `randombytes(...) == RNG_SUCCESS` (zeroizing and freeing on failure) fails
    closed with `-1` on both failing RNG modes and on **`5/5`** injected `malloc`
    `NULL` sites without crashing, while passing healthy keygen/sign/open.

## Classification and limits

Informational / Confirmed / Implementation under
[`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md):

- This finding is the exact SDitH counterpart of
  [SNOVA-19](/nist/reports/SNOVA-19.html) (and [SQIsign-11](/nist/reports/SQIsign-11.html)):
  NIST's SUPERCOP-derived API notes write `void randombytes(...)`, and SDitH
  bundles only NIST's infallible KAT DRBG
  (`generator/rng.c:186` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/generator/rng.c#L186`),
  which unconditionally returns `RNG_SUCCESS`), not a fallible OS CSPRNG
  (unlike [FAEST-5](/nist/reports/FAEST-5.html)). Reaching a non-zero `randombytes`
  return requires an integrator to supply an external fallible `int randombytes`
  provider.
- Under our fail-closed OOM rule in
  [`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), unchecked
  fixed-size `malloc` calls that terminate immediately with `SIGSEGV` on
  `NULL` — with no attacker-controlled allocation size, no silent success
  (`ret == 0`), and no memory/context leak — remain Informational (unlike
  fail-open ignored allocation errors in [FAEST-7](/nist/reports/FAEST-7.html) and
  [UOV-9](/nist/reports/UOV-9.html), or per-call context leaks in
  [SNOVA-10](/nist/reports/SNOVA-10.html)). All five unchecked `malloc` sites in
  `generator/sign.c` fail closed with `SIGSEGV`.
- Overlapping-`memcpy` defects in the same `generator/sign.c` file are tracked
  separately in [SDitH-7](/nist/reports/SDitH-7.html).

**Remediation:** Check `if (!entropy || !tmp_space)` on every `malloc` call and
`if (randombytes(entropy, entropy_bytes) != RNG_SUCCESS)` in
`crypto_sign_keypair` and `crypto_sign`, zeroizing and freeing allocated buffers
and returning `-1` on error. Optionally hedge signing by deriving `root_seed`
from both fresh randomness and `(sk, m)` as noted in [SDitH-3](/nist/reports/SDitH-3.html).

## Reproduction

```sh
python3 SDitH/reproduce_sdith_12.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-12
```
