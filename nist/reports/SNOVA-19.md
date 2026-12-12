# SNOVA-19 — Informational: NIST API wrappers discard the randombytes return status across all five trees

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Key generation and signing wrappers across all 73 directories in all five submitted trees: sign.c:25,48 in Reference_Implementation (18), Optimized_Implementation (18), and Additional_Implementations/generic (1), plus src/snova_core/snova_rect_api.h:8,19 in Additional_Implementations/AVX2 (18) and GFNI (18)
Discovery: Trivial
Exploitation: External-RNG fault hazard: when linked against a fallible int randombytes provider that returns non-zero on failure, crypto_sign_keypair and crypto_sign ignore the error and return 0, either generating all-zero-seed keys and zero-salt signatures or reading uninitialized stack bytes into pk[0..15], T12, and the public signature salt suffix sm[CRYPTO_BYTES-16..CRYPTO_BYTES-1]
Remediation: Local
Credit: Freeman Slaughter; 15 November 2026 review item SE-SNOVA-4, five-tree AVX2/GFNI snova_rect_api.h extension, non-writing uninitialized-stack witness, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12

Freeman Slaughter reported on 11 December 2026 that `Reference_Implementation`'s
`sign.c` ignores the `int` return value of `randombytes` in
`crypto_sign_keypair` and `crypto_sign`, demonstrating with a zero-filling `-1`
stub that key generation and signing still return `0`. This project's review of
15 November 2026 had recorded the same `sign.c` behaviour as an unnumbered
Informational observation. Extending the check across all five submitted trees
shows that all 36 `Additional_Implementations/AVX2` and `GFNI` directories
repeat the defect in `src/snova_core/snova_rect_api.h` — despite SNOVA's own
`drbg.h` documenting `@return 0 on success` — and that a non-writing failing
`randombytes` provider causes both wrappers to consume and transmit
uninitialized stack memory.

## Defect

1. **Reference, Optimized, and generic trees (37 directories):**
   `rng.h:47` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/rng.h#L47`)
   declares `int randombytes(unsigned char* x, unsigned long long xlen);` with
   `#define RNG_SUCCESS 0`, while
   `sign.c:23-33` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/sign.c#L23`)
   and
   `sign.c:39-63` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/sign.c#L39`)
   allocate uninitialized stack buffers `uint8_t seed[48]` and
   `uint8_t salt[16]`, call `randombytes(...)` without inspecting the return
   value, and proceed into `SNOVA_NAMESPACE(genkeys)` and
   `SNOVA_NAMESPACE(sign)`.
2. **AVX2 and GFNI trees (36 directories):** SNOVA's own header
   `src/snova_core/drbg.h:22-24` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/drbg.h#L22`)
   declares `int randombytes(uint8_t *x, size_t xlen);` with the explicit
   contract `@return 0 on success`. Yet
   `snova_crypto_sign_keypair` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_api.h#L6`)
   and
   `snova_crypto_sign` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_api.h#L15`)
   discard the return status on uninitialized stack buffers `seed[48]` and
   `salt[16]`:

```c
int snova_crypto_sign_keypair(uint8_t *pk, uint8_t *sk) {
    uint8_t seed[SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE];
    randombytes(seed, SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE);
    SNOVA_CT_POISON(seed + SEED_LENGTH_PUBLIC, SEED_LENGTH_PRIVATE);
    int rc = rct_genkeys(pk, sk, seed);
    SNOVA_CLEAR_OBJ(seed);
    return rc;
}
```

When an integrator links a fallible `int randombytes` implementation (for
example wrapping `getrandom`, `BCryptGenRandom`, or an HSM/DRBG health check, as
needed because SNOVA ships no OS CSPRNG; see [SNOVA-18](/nist/reports/SNOVA-18.html)), two
failure modes occur depending on how the failing provider handles its output
buffer:

- **Zero-filling failure (`memset(x, 0, xlen); return -1;`):**
  `crypto_sign_keypair` returns `0` and derives the fixed all-zero-seed keypair;
  `crypto_sign` returns `0` and signs every message with `salt = 0^16` (making
  signing deterministic on a single key, and triggering [SNOVA-17](/nist/reports/SNOVA-17.html)
  across related keys sharing `s_secret` or [SNOVA-9](/nist/reports/SNOVA-9.html) on >64-byte
  internal-API digests).
- **Non-writing failure (`return -1;` leaving `x` untouched):**
  `crypto_sign_keypair` returns `0`, copies 16 uninitialized stack bytes
  (`seed[0..15]`) directly into `pk[0..15]`, and derives `s_secret` (`T12`) from
  32 uninitialized stack bytes (`seed[16..47]`); `crypto_sign` returns `0` and
  copies 16 uninitialized stack bytes (`salt[0..15]`) verbatim into the public
  signature suffix `sm[CRYPTO_BYTES - 16 .. CRYPTO_BYTES - 1]`
  (`snova_ref.c:1136` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L1136`)).

## Evidence

The reproducer checks all 73 directories (`37` byte-identical `sign.c` files and
`36` byte-identical `snova_rect_api.h` and `drbg.h` files), builds unmodified
`SNOVA_I_K` targets from `Reference_Implementation`, `Optimized_Implementation`,
and `Additional_Implementations/AVX2` linked against a controllable
`int randombytes` test provider (without `rng.c` or `drbg.c`), and tests both
failure modes plus controls:

- **Zero-filling `-1` provider (`Reference`, `Optimized`, `AVX2`):**
  `crypto_sign_keypair` returns `0` (`rng_failures=1`) and outputs the identical
  all-zero-seed keypair in all three trees; `crypto_sign` returns `0`
  (`rng_failures=1`) and emits a signature with `0^16` salt accepted (`0`) by
  unmodified `crypto_sign_open`.
- **Non-writing `-1` provider (`Reference`, `Optimized`, `AVX2`):** calling
  `crypto_sign_keypair` and `crypto_sign` after prefilling a prior caller stack
  frame with `0x5A` versus `0xA5` still returns `0`, changes the generated
  keypair (`pk_5A != pk_A5`) from uninitialized stack residue, and emits
  differing uninitialized stack bytes (`salt_5A != salt_A5`) directly in the
  transmitted signature suffix `sm[CRYPTO_BYTES - 16 .. CRYPTO_BYTES - 1]`.
- **Controls:** when the provider returns `0` with deterministic bytes, all
  three trees succeed normally; temporary repaired copies checking
  `if (randombytes(...) != 0) return -1;` in `sign.c` and `snova_rect_api.h`
  fail closed (`-1`) on both `crypto_sign_keypair` and `crypto_sign`.

## Classification and limits

Informational / Confirmed / Implementation:

- NIST's SUPERCOP-derived API note (`NIST-API-notes.pdf` p. 3) writes the
  signature prototype as `void randombytes(...)`, and every bundled
  `randombytes` in SNOVA (`rng.c:194` and `drbg.c:74`) unconditionally returns
  `0`. Unlike [FAEST-5](/nist/reports/FAEST-5.html) — where the submission itself ships
  a fallible `getrandom` backend that ignores OS errors — reaching a non-zero
  `randombytes` return in SNOVA requires an integrator to link an external
  fallible `int randombytes` implementation.
- The reporter proposed Low for `Reference_Implementation`. Under our
  methodology (and consistent with the 15 November 2026 disposition of
  `SE-SNOVA-4` and [SQIsign-16](/nist/reports/SQIsign-16.html)), an unchecked status
  that is unreachable with the bundled provider is rated Informational.

Check `if (randombytes(...) != 0)` in `sign.c:25,48` and
`snova_rect_api.h:8,19`, zeroize `seed`, `salt`, and `skx_d` before returning,
and propagate `-1` to the caller.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_19.py
```

The script requires Python 3 and a C11 compiler, runs in about 3 s, and
modifies no submitted file.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-19
```
