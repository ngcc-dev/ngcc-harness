# SQIsign-10 — Informational: Big-endian secret-key and signature encoders store through misaligned word pointers

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Reference, Broadwell, and ARM64 big-endian secret-key and signature encoding builds for p324_3, p500_27, and p664_17
Discovery: Moderate
Exploitation: Alignment-UBSan witness under forced TARGET_BIG_ENDIAN (misaligned digit_t stores in key and signature encoding); auto-enabled only on s390x, with no fault or wrong output shown
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Defect

Both `encode_digits` helpers
(`encode_secret.c:15-30`
and
`encode_public.c:13-28`)
use `memcpy` on little-endian targets, but under `#ifdef TARGET_BIG_ENDIAN`
cast the byte pointer `enc` directly to `digit_t *` (`uint64_t *` on 64-bit,
`uint32_t *` on 32-bit):

```c
for (size_t i = 0; i < ndigits; i++)
    ((digit_t *)enc)[i] = BSWAP_DIGIT(x[i]);
```

The wire layout guarantees that `enc` is misaligned at every security level,
even when the caller passes a maximally aligned output buffer:

- In `secret_key_to_bytes`
  (`encode_secret.c:90-117`),
  `public_key_to_bytes` advances `enc` by `PUBLICKEY_BYTES`, which is **odd at
  all three levels** (`83`, `129`, and `169` bytes). Every subsequent
  `encode_digits` call (`norm`, `x`, `y`, and all four `M_sk` entries) writes
  `digit_t` words to odd or 2/4/6-mod-8 addresses.
- In `signature_to_bytes`
  (`encode_public.c:129-153`),
  `FP2_ENCODED_BYTES` and `RESPONSE_BYTES` are `(82, 25)`, `(128, 38)`, and
  `(168, 51)`, placing `encode_digits` at misaligned offsets at all three
  levels (`+82, +107, +132, +157, +182` for `p324_3`; `+166, +242, +280` for
  `p500_27`; `+219, +270, +321, +372` for `p664_17`) on both 64-bit and 32-bit
  builds.

Dereferencing a misaligned `digit_t *` violates C11 §6.3.2.3p7 and §6.5.3.2p4.
In the submitted build configuration
(`target.cmake:50-52`),
`TARGET_BIG_ENDIAN` is defined automatically only for `s390x`, which handles
misaligned integer accesses in hardware without faulting; a hardware alignment
trap (`SIGBUS`) would require a strict-alignment big-endian target outside the
configurations `target.cmake` sets up automatically. By contrast,
`decode_digits` in the same two files copies bytes into a local
`digit_t d[ndigits]` buffer via `memcpy` before byte-swapping.

## Evidence

The reproducer checks the pinned source files across all three trees
(`Reference_Implementation`, `broadwell`, and `arm64`), verifies
the misaligned byte offsets for all three parameter sets under both 64-bit and
32-bit `digit_t`, and compiles unmodified `encode_secret.c` and
`encode_public.c` with `-DTARGET_BIG_ENDIAN -fsanitize=alignment -fno-sanitize-recover=alignment`
at all three levels using 64-byte-aligned output buffers:

- Calling `secret_key_to_bytes` aborts immediately with UBSan
  `store to misaligned address ... for type 'digit_t'` at offsets `+83`,
  `+129`, and `+169` for `p324_3`, `p500_27`, and `p664_17`.
- Calling `signature_to_bytes` aborts immediately with UBSan
  `store to misaligned address ... for type 'digit_t'` at offsets `+82`,
  `+166`, and `+219` for `p324_3`, `p500_27`, and `p664_17`.
- Controls: `secret_key_from_bytes` and `signature_from_bytes` (`decode_digits`)
  pass under `-DTARGET_BIG_ENDIAN -fsanitize=alignment`; little-endian builds
  without `TARGET_BIG_ENDIAN` pass both encoding and decoding under
  `-fsanitize=alignment`; and a temporary copy replacing the cast store with
  `digit_t tmp = BSWAP_DIGIT(x[i]); memcpy(enc + i * sizeof(digit_t), &tmp, sizeof(digit_t));`
  passes under `-DTARGET_BIG_ENDIAN -fsanitize=alignment` and produces the exact
  little-endian wire bytes when run on simulated big-endian limbs.

## Classification and limits

Informational / Confirmed / Implementation: deterministic C11 alignment
undefined behavior on every secret-key and signature serialization call in
`TARGET_BIG_ENDIAN` builds at all three levels, without a demonstrated fault or
wrong output in a build configuration the package enables automatically.

- Executed on x86-64 under `-DTARGET_BIG_ENDIAN -fsanitize=alignment`, which
  checks the C11 alignment contract of the `#ifdef TARGET_BIG_ENDIAN` code path
  without big-endian hardware. The submission's `target.cmake` enables
  `TARGET_BIG_ENDIAN` only on `s390x` (where hardware permits misaligned loads
  and stores), and little-endian deployments are unaffected.

Store `BSWAP_DIGIT(x[i])` into a local `digit_t` variable and copy it into
`enc` with `memcpy`.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_10.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-10
```
