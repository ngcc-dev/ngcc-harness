# SQIsign-11 — Informational: Key generation ignores a randomness failure when serializing outputs, aborting or encoding unwritten state

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Key generation in the reference, broadwell, and arm64 trees for p324_3, p500_27, and p664_17 when built with the operating-system randomness path (shared sqisign.c, keygen.c, prng.c, and encode_public.c; reference builds run)
Discovery: Trivial
Exploitation: Environment-fault witness: when OS randomness fails, Release and RelWithDebInfo builds still return -1 after zeroing pk and sk, while assertion-enabled builds (Debug or unset CMAKE_BUILD_TYPE) abort on assert(!fp2_is_zero(z)) instead of returning -1
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Defect

In `sqisign_keypair`
(`sqisign.c:12-24` (`SQIsign/submission/SQIsign/Reference_Implementation/src/sqisign.c#L12`)),
`public_key_t pkt = { 0 };` leaves the projective denominator `pkt.curve.C`
equal to zero, while `secret_key_init(&skt)` initializes `skt` to zeroed
integers and the base curve $E_0$:

```c
int ret = 0;
secret_key_t skt;
public_key_t pkt = { 0 };
secret_key_init(&skt);

ret = -!protocols_keygen(&pkt, &skt);

secret_key_to_bytes(sk, &skt, &pkt);
public_key_to_bytes(pk, &pkt);
return ret;
```

When the operating-system entropy source (`getrandom` / `/dev/urandom` in
`randombytes_system.c:56-98` (`SQIsign/submission/SQIsign/Reference_Implementation/src/common/generic/randombytes_system.c#L56`))
returns an error, `prng_seed` returns nonzero and `protocols_keygen`
(`keygen.c:25-26` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/keygen.c#L25`))
immediately returns `0` without populating `pkt` or `skt`. Unlike
`sqisign_sign`
(`sqisign.c:66-69` (`SQIsign/submission/SQIsign/Reference_Implementation/src/sqisign.c#L66`)),
which checks `if (ret) return ret;` before writing output buffers,
`sqisign_keypair` unconditionally calls `secret_key_to_bytes` and
`public_key_to_bytes` on the failed state:

- In builds without `-DNDEBUG` (the submission's CMake configuration when
  `CMAKE_BUILD_TYPE` is unset or `Debug`; `Release` and `RelWithDebInfo` both
  define `NDEBUG`, as noted in
  `CMakeLists.txt:17-22` (`SQIsign/submission/SQIsign/Reference_Implementation/CMakeLists.txt#L17`)),
  `proj_to_bytes`
  (`encode_public.c:64` (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/encode_public.c#L64`))
  aborts the process on `assert(!fp2_is_zero(z))` instead of returning `-1`.
- In `-DNDEBUG` builds (`Release` and `RelWithDebInfo`), `fp2_inv` inverts zero
  to zero and `sqisign_keypair` overwrites the caller's `pk` and `sk` buffers
  with all-zero curve and key bytes before returning `-1`.

## Evidence

The reproducer builds the unmodified reference libraries for `p324_3`,
`p500_27`, and `p664_17` with `randombytes_system.c` in both assertion-enabled
and `-DNDEBUG` modes, and runs them in child processes with a preloaded
`getrandom` that fails with `EAGAIN`:

- Assertion-enabled build under failing `getrandom`: `crypto_sign_keypair`
  terminates with `SIGABRT` on `assert(!fp2_is_zero(z))` in `encode_public.c`
  at all three levels.
- `-DNDEBUG` build under failing `getrandom`: `crypto_sign_keypair` returns
  `-1` after overwriting non-zero prefilled `pk` and `sk` buffers with all-zero
  bytes at all three levels.
- Controls: without the preloaded `getrandom` fault, both builds return `0` and
  produce valid, verifying keypairs; under the same `getrandom` fault,
  `crypto_sign` returns `-1` cleanly without aborting even in the
  assertion-enabled build.

## Classification and limits

Informational / Confirmed / Implementation: an unchecked failure path in
`crypto_sign_keypair` (earlier recorded as `SE-SQIsign-3` in the 15 November
2026 review). `Release` and `RelWithDebInfo` builds define `NDEBUG` and still
return `-1` to the caller (unlike `FAEST-5`, which returned success), while the
assertion abort requires both an operating-system entropy failure and an
assertion-enabled (`Debug` or unset `CMAKE_BUILD_TYPE`) build.

- The trigger is an operating-system randomness failure rather than attacker
  input, and `-DNDEBUG` builds still return `-1` to callers that check the
  return code.
- Only the reference tree was built; `broadwell` and `arm64` share identical
  `sqisign.c`, `keygen.c`, `prng.c`, `randombytes_system.c`, and
  `encode_public.c`.

If `ret != 0` in `sqisign_keypair`, clear `skt`, `pk`, and `sk` via
`sqisign_secure_clear` and return `ret` without calling `secret_key_to_bytes`
or `public_key_to_bytes`.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_11.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-11
```
