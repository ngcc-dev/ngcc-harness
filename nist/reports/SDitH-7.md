# SDitH-7 — Low: NIST API wrapper uses overlapping memcpy and overwrites the signature before verification

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: crypto_sign and crypto_sign_open in all 24 Reference_Implementation and Optimized_Implementation directories (byte-identical generator/sign.c; reference sdith_cat1_fast run)
Discovery: Trivial
Exploitation: Interoperability and correctness failure on overlapping SUPERCOP/NIST API buffers: partial overlap m = sm + offset (1 <= offset < CRYPTO_BYTES) overwrites signature bytes before sdith_verify runs and makes crypto_sign_open reject every honest signature, while in-place sm == m calls invoke overlapping-memcpy undefined behavior
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Defect

All 24 parameter-set directories across `Reference_Implementation` and
`Optimized_Implementation` ship the same NIST API wrapper
(`generator/sign.c` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/generator/sign.c`)).
Both `crypto_sign` and `crypto_sign_open` copy the message with `memcpy` before
running the cryptographic operation:

- In `crypto_sign`
  (`generator/sign.c:44-45` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/generator/sign.c#L44`)):
  `memcpy(sm, m, mlen);` followed by
  `sdith_sign(&SIGNATURE_PARAMS, sm + mlen, m, mlen, sk, entropy, tmp_space);`.
- In `crypto_sign_open`
  (`generator/sign.c:59-63` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/generator/sign.c#L59`)):
  `*mlen = smlen - CRYPTO_BYTES; memcpy(m, sm, *mlen);` followed by
  `res = sdith_verify(&SIGNATURE_PARAMS, sm + *mlen, m, *mlen, pk, tmp_space); return !res;`.

In the SUPERCOP / eBATS `crypto_sign` convention referenced by
`doc/NIST-API-notes.pdf` (`doc/NIST-API-notes.pdf`) (p. 1), `sm` exposes the
message followed by the `CRYPTO_BYTES` signature trailer (`sm[0 .. mlen)` and
`sm[mlen .. mlen + CRYPTO_BYTES)`), and callers are permitted to pass aliased
or overlapping `m` and `sm` buffers (for example, in-place `sm == m`). This
creates two concrete defects:

1. **Deterministic verification failure on partially overlapping buffers.**
   When a caller opens an attached signed message into `m = sm + offset` for
   `1 <= offset < CRYPTO_BYTES` (with `mlen > offset`), `memcpy(m, sm, *mlen)`
   writes across `sm + *mlen` and clobbers up to `min(offset, CRYPTO_BYTES)`
   leading bytes of the signature *before* `sdith_verify` reads `sm + *mlen`.
   `sdith_verify` then reads the overwritten signature bytes and rejects every
   honest signature (returning `res = 0`, so `crypto_sign_open` returns
   `!res = 1`; note also that `!res` is `+1` rather than `-1`), while leaving
   unauthenticated bytes written to `m` and `*mlen` nonzero. (Similarly,
   `crypto_sign` with `sm = m + offset` for `1 <= offset < mlen` clobbers `m`
   before `sdith_sign` reads `m`.)
2. **Undefined behavior on in-place `sm == m` calls.** Under C11 §7.24.2.1,
   `memcpy(dst, src, n)` with `dst == src` and `n > 0` has undefined behavior
   because the objects overlap.

## Evidence

`reproduce_sdith_7.py` verifies that all 24 `generator/sign.c` files have the
pinned SHA-256 hash, compiles unmodified
`Reference_Implementation/cat1_fast` in a temporary directory, and runs four
checks on 16 honest signed messages (`mlen = 128` bytes):

- **Disjoint control:** with separate `m` and `sm` buffers, unmodified
  `crypto_sign_open` accepts `16/16` (`rc == 0`) and recovers the exact message.
- **Partial overlap (`m = buf + offset`, `offset in {1, 32, 64}`):** on honest
  signed messages in `buf`, unmodified `crypto_sign_open` rejects **`16/16`** at
  every tested offset (`rc == 1 != 0`) because `memcpy(m, sm, 128)` overwrites
  the start of the trailing signature at `buf + 128` before `sdith_verify`
  executes, while leaving `*mlen == 128`.
- **In-place `sm == m` overlap trace (`-Wl,--wrap=memcpy`):** calling
  `crypto_sign(buf, &smlen, buf, 128, sk)` and
  `crypto_sign_open(buf, &mlen, buf, smlen, pk)` invokes `memcpy` with
  `dst == src` and `len == 128` on both calls (`2/2` overlapping-`memcpy` UB
  invocations recorded).
- **Repaired temporary copy:** verifying `(sm, sm + m_len)` in place *before*
  modifying `m` or `*mlen`, copying with `memmove` only when `res != 0` (and
  returning `res ? 0 : -1`), and using `memmove(sm, m, mlen)` before signing
  `sm` in `crypto_sign` accepts `16/16` partial-overlap and in-place honest
  signatures, rejects `16/16` 1-bit-corrupted signatures with `rc == -1`
  without modifying `m` or `*mlen`, and triggers `0` overlapping `memcpy` calls.

## Classification and limits

Low / Confirmed / Implementation: an API-compliance and buffer-aliasing defect
in the NIST wrapper that breaks correctness on overlapping buffers and writes
unauthenticated message bytes before verification, with no forgery or
key-recovery consequence. Only `cat1_fast` from `Reference_Implementation` was
executed; the other 23 directories share a byte-identical `generator/sign.c`.

Replace `memcpy` with `memmove` in `crypto_sign` (and pass `sm` to
`sdith_sign`), and in `crypto_sign_open` run `sdith_verify` on `sm` and
`sm + m_len` first, writing `*mlen` and `memmove(m, sm, m_len)` only after
verification succeeds (and returning `-1` on failure).

## Reproduction

```sh
python3 SDitH/reproduce_sdith_7.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-7
```
