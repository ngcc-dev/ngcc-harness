# SQIsign-8 — Low: Key generation and signing leave the unpacked secret key on the stack

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Key generation and signing in the reference, broadwell, and arm64 trees for p324_3, p500_27, and p664_17 (shared sqisign.c and sign.c; reference builds run at all three levels)
Discovery: Moderate
Exploitation: Residue witness: after crypto_sign_keypair and crypto_sign return, the dead stack holds all three secret-ideal integers and all four secret basis-change matrix entries of secret_key_t, while PRNG state wiped with sqisign_secure_clear is absent; reading the residue requires an in-process memory-disclosure primitive
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Defect

The package defines an explicit memory-zeroization helper
`sqisign_secure_clear`
(`mem.c:18-35` (`SQIsign/submission/SQIsign/Reference_Implementation/src/common/generic/mem.c#L18`))
and calls it in
`prng.c:54,87` (`SQIsign/submission/SQIsign/Reference_Implementation/src/common/generic/prng.c#L54`)
to erase `prng_root` and domain-separated PRNG contexts before returning.
Nowhere else in the codebase is `sqisign_secure_clear` called.

Both `sqisign_keypair`
(`sqisign.c:12-24` (`SQIsign/submission/SQIsign/Reference_Implementation/src/sqisign.c#L12`))
and `sqisign_sign_signature`
(`sqisign.c:41-52` (`SQIsign/submission/SQIsign/Reference_Implementation/src/sqisign.c#L41`))
allocate `secret_key_t skt` on the stack, populate or decode the full secret
key (`skt.secret_ideal.{norm,x,y}` and `skt.mat_BAcan_to_BA0_two`), and return
without clearing `skt`. Inside `protocols_sign`
(`sign.c:193-375` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L193`)),
secret signing ideals and quaternion elements (`ideal_skchall`, `ideal_commit`,
`resp_quat`, `elem_skchall`) are likewise left on the stack. All three
implementation trees (`Reference_Implementation`, `broadwell`, `arm64`) share
byte-identical `sqisign.c`, `keygen.c`, `sign.c`, `mem.c`, and `prng.c`.

## Evidence

The reproducer builds the unmodified reference libraries for `p324_3`,
`p500_27`, and `p664_17` at `-O2` and runs `crypto_sign_keypair` and
`crypto_sign` on a driver-allocated thread stack (`pthread_attr_setstack`),
then inspects that stack buffer after each call returns:

- At all three levels, all three secret-ideal integers (`norm`, `x`, `y`) and
  all four entries of the secret basis-change matrix `M_sk` are present
  verbatim in the dead stack after `crypto_sign_keypair` and again after
  `crypto_sign`.
- Reassembling a `CRYPTO_SECRETKEYBYTES` buffer from the public key and the
  seven integers recovered from the dead stack reproduces the exact secret key
  and produces valid signatures accepted by `crypto_sign_open` on a fresh
  message.
- By contrast, the 48-byte root PRNG seed cleared via `sqisign_secure_clear` in
  `prng_clear` is absent from the dead stack.
- Controls: scanning the pattern-filled stack before the calls finds zero
  matches; a temporary copy of `sqisign.c` and `sign.c` that clears `skt` and
  secret signing locals with `sqisign_secure_clear` removes the `skt` matches.

## Classification and limits

Low / Confirmed / Implementation: a missing-zeroization defect in a codebase
that provides and uses `sqisign_secure_clear` for PRNG state, leaving the
complete unpacked secret key recoverable from dead stack frames after both key
generation and signing.

- Reading the dead stack requires a separate in-process memory-disclosure bug
  or post-return stack reuse leak, which is not shown.
- The scan locates each limb slice against the known secret key; blind
  extraction from an arbitrary memory dump without field offsets was not
  tested, though `secret_key_t` has a fixed `struct` layout adjacent to the
  public curve in `skt`.
- Only the reference tree was built; `broadwell` and `arm64` share identical
  signing and API wrapper sources.

Clear `skt` with `sqisign_secure_clear(&skt, sizeof(skt))` on all exit paths of
`sqisign_keypair` and `sqisign_sign_signature`, and clear secret-derived ideal
and quaternion locals before returning from `protocols_keygen` and
`protocols_sign`.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_8.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-8
```
