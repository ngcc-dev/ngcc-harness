# UOV-9 — Low: Default OpenSSL backend ignores XOF and RNG failures, crashing or using uninitialized buffers

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 60 directories across Reference_Implementation and Optimized_Implementation in their default _UTILS_OPENSSL_ configuration (config.h, utils_hash.c, utils_randombytes.c, ov.c, and ov_keypair.c)
Discovery: Trivial
Exploitation: Environment-fault witness: EVP_MD_CTX_new returning NULL terminates key generation, signing, or verification with SIGSEGV, while an ignored EVP_DigestInit_ex, EVP_MD_CTX_copy, or RAND_bytes failure makes key generation or signing return 0 using uninitialized stack or caller buffers
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Defect

Unlike optional OpenSSL integrations such as `-DUSE_OPENSSL` in SNOVA, UOV
enables `#define _UTILS_OPENSSL_` **by default** in all 60 implementation
directories
(`config.h:50-56` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/config.h#L50-L56`),
or lines 51–57 in the 12 `gfni` directories). In that default configuration,
neither the SHAKE256 XOF callers nor the `RAND_bytes` wrapper propagate or act
on OpenSSL failure statuses (`utils_hash.c`, `utils_randombytes.c`, `ov.c`, and
`ov_keypair.c` are byte-identical across all 60 directories):

1. **Unchecked `hash_*` return values lead to `NULL` dereference (`SIGSEGV`) or
   silent use of unwritten stack buffers.**
   In `utils_hash.c:15-48` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/utils_hash.c#L15-L48`),
   `hash_init`, `hash_update`, `hash_ctx_copy`, and `hash_final_digest` return
   `0` on success and `-1` on failure. Every caller in
   `ov_keypair.c:40-42,123-125,180-182` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov_keypair.c#L40-L42`)
   and
   `ov.c:115-130,170,203-206` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov.c#L115-L130`)
   discards those return values:
   - When `EVP_MD_CTX_new()` returns `NULL` in `hash_init` or `hash_ctx_copy`,
     `ctx->x` is left `NULL` and the next `hash_update` or `hash_final_digest`
     call passes `NULL` to `EVP_DigestUpdate` or `EVP_DigestFinalXOF`, crashing
     the process with `SIGSEGV` in key generation, signing, or verification
     (additionally, if `EVP_DigestInit_ex` or `EVP_MD_CTX_copy` fails after
     `EVP_MD_CTX_new()` succeeds, `hash_init` / `hash_ctx_copy` does not free
     `ctx->x` before returning `-1`).
   - When `EVP_MD_CTX_new()` succeeds (`ctx->x != NULL`) and
     `EVP_DigestInit_ex` returns `0` (for example under a provider or
     allocation fault), subsequent `EVP_DigestUpdate` and `EVP_DigestFinalXOF`
     calls return `0` without writing to their destination buffers while
     `EVP_MD_CTX_free(ctx->x)` frees the uninitialized context cleanly. Key
     generation returns `0` after expanding `(pk_seed, O)` from unwritten stack
     `buf` (yielding stack-residue-dependent keys in `Ip`, and an inconsistent
     `(pk, sk)` pair in `Ip_pkc_skc` whose signatures `crypto_sign_open`
     rejects), and `crypto_sign` returns `0` with a non-verifying signature
     computed from unwritten stack `y` and `vinegar`.
   - When `EVP_MD_CTX_copy` returns `0` in `ov_sign_core`
     (`ov.c:118,128` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov.c#L118`)),
     `vinegar` is left unwritten on the stack while `ov_sign_core` solves the
     linear system and returns `0` using uninitialized stack vinegar bytes.

2. **Discarded `RAND_bytes` failure status.**
   In `utils_randombytes.c:29-31` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/utils_randombytes.c#L29-L31`),
   `randombytes` calls `RAND_bytes(x, xlen);` and discards its `int` return
   value (`<= 0` on error). When `RAND_bytes` fails, `crypto_sign_keypair`
   (`sign.c:28-29` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/sign.c#L28-L29`))
   returns `0` with keys derived from uninitialized stack `sk_seed[32]`, and
   `crypto_sign` (`ov.c:100-101` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov.c#L100-L101`))
   returns `0` using uninitialized stack `salt[16]`.

## Evidence

The reproducer checks all 60 directories, compiles unmodified
`Reference_Implementation/Ip` and `Reference_Implementation/Ip_pkc_skc` in their
default `_UTILS_OPENSSL_` configuration with linker wrappers
`-Wl,--wrap=EVP_MD_CTX_new -Wl,--wrap=EVP_DigestInit_ex -Wl,--wrap=EVP_MD_CTX_copy -Wl,--wrap=RAND_bytes`,
and runs each test in an isolated child process:

1. **Healthy OpenSSL (control):** `crypto_sign_keypair`, `crypto_sign`, and
   `crypto_sign_open` all return `0`.
2. **Forced `EVP_MD_CTX_new() == NULL`:** in `crypto_sign_keypair`,
   `crypto_sign`, and `crypto_sign_open`, the child process terminates by signal
   (`SIGSEGV`).
3. **Forced `EVP_DigestInit_ex() == 0` and `EVP_MD_CTX_copy() == 0`:**
   - In `crypto_sign_keypair` on `Ip_pkc_skc`, `crypto_sign_keypair` returns `0`
     while `pk` is generated from unwritten stack `buf` and `sk` stores
     `sk_seed`; signing under healthy OpenSSL returns `0`, and unmodified
     `crypto_sign_open` rejects (`-1`) the signature due to the inconsistent
     keypair. On `Ip`, `crypto_sign_keypair` returns `0` with keys determined by
     prior stack residue rather than `SHAKE256(sk_seed)`.
   - In `crypto_sign` on `Ip`, forcing `EVP_DigestInit_ex() == 0` returns `0`
     with a bogus signature that `crypto_sign_open` rejects (`-1`), and forcing
     `EVP_MD_CTX_copy() == 0` returns `0` with `vinegar` taken from
     uninitialized stack residue instead of `sk_seed`.
4. **Forced `RAND_bytes() <= 0`:** `crypto_sign_keypair` returns `0` with keys
   derived from uninitialized stack `sk_seed` (varying with pre-call stack
   bytes).
5. **Controls:** (a) a temporary status-checking copy of `Ip` and `Ip_pkc_skc`
   that propagates `RAND_bytes` and `hash_*` errors returns `-1` cleanly (no
   crash and no `0` return) under every injected failure while producing
   byte-identical outputs when healthy; and (b) disabling `#define _UTILS_OPENSSL_`
   in a temporary copy so `utils_hash.c` uses the bundled `fips202.c` SHAKE256
   backend makes zero `EVP_*` calls, succeeds under injected `EVP_*` faults, and
   produces byte-identical keys and signatures.

## Classification and limits

Low / Confirmed / Implementation: unchecked external-library failures in the
default `_UTILS_OPENSSL_` configuration across all 60 directories, turning an
OpenSSL context allocation failure into a `SIGSEGV` crash and turning XOF
initialization/copy or CSPRNG failures into silent `0` returns over
uninitialized memory.

- All OpenSSL failures are injected via linker wrappers; under healthy OpenSSL
  3.x on a normal host, `EVP_shake256()` and `RAND_bytes` succeed.
- Only `Reference_Implementation/Ip` and `Reference_Implementation/Ip_pkc_skc`
  were compiled; the other 58 directories share identical `utils_hash.c`,
  `utils_randombytes.c`, `ov.c`, `ov_keypair.c`, and `sign.c`, and all 60
  `config.h` files enable `_UTILS_OPENSSL_` by default.

Change `randombytes` (or an internal status-returning wrapper) to check
`RAND_bytes(x, xlen) == 1`, free `ctx->x` inside `hash_init` and `hash_ctx_copy`
when `EVP_DigestInit_ex` or `EVP_MD_CTX_copy` fails, and propagate nonzero
`hash_*` and RNG statuses to return `-1` from key generation, signing, and
verification (or use the bundled `fips202.c` SHAKE256 backend).

## Reproduction

```sh
python3 UOV/reproduce_uov_9.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py UOV-9
```
