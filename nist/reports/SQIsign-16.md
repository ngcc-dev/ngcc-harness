# SQIsign-16 — Informational: out-of-range field encodings decode to zero and the decoder status is discarded

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Public-key and signature parsing in the reference, broadwell, and arm64 trees for p324_3, p500_27, and p664_17 (shared encode_public.c; reference build run)
Discovery: Moderate
Exploitation: None shown: distinct byte strings parse to the same key only when a coefficient part is zero, which honest keys and signatures have with negligible probability (about p^(-1/2)); no accepted alias of an honest key or signature was produced
Remediation: Local
Credit: Freeman Slaughter; independent reproduction and runtime witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

Freeman Slaughter reported this defect on 9 December 2026 by tracing the
validity flag from the base-field decoder to the public parser. This project's
review of 15 November 2026 had recorded the same behaviour as an unnumbered
observation. The runtime witness was added here.

## Defect

[Chapter 6](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical page 98) encodes an Fp element as an
unsigned integer between 0 and `p - 1`, and says nothing about larger values.
The reference decoders handle them as follows:

- The base-field decoder, for example
  `fp_decode` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/ref/p324_3/fp_p324_3_64.inc#L676`),
  stores zero and returns a failure flag when the value is `p` or more.
- `fp2_decode` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/ref/lvlx/fp2.c#L304`)
  combines the flags of the two components.
- `fp2_from_bytes` (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/encode_public.c#L53`)
  discards the result:

```c
fp2_decode(x, enc);
return enc + FP2_ENCODED_BYTES;
```

The public-key curve and the auxiliary curve of a signature are both parsed
through this helper, and the callers in `sqisign.c` have no status to check.
The challenge hash is computed over a
re-encoding of the parsed key (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/common.c#L27`),
not over the received bytes. So two byte strings that parse to the same key
also hash the same.

An out-of-range part is read as zero. It is not reduced modulo `p`. Aliases
therefore exist only for a coefficient whose real or imaginary part is zero.

## Evidence

The reproducer builds the three reference libraries with a small driver that
calls the submitted `fp2_decode`, `public_key_from_bytes`,
`public_key_to_bytes` and `hash_to_challenge`.

- Synthetic key with imaginary part zero: its canonical bytes decode with
  success and re-encode to themselves. Two other byte strings, with imaginary
  part `p` and with all bytes `0xFF`, make the field decoder report failure,
  yet parse to the same key, re-encode to the canonical bytes and give the
  same challenge scalar. A key with imaginary part 1 gives a different scalar
  (control).
- Honest key and signature: the honest signed message is accepted. Adding `p`
  to the real part of the public-key coefficient is not rejected by the
  parser; the part is read as zero, which is a different curve, and
  verification rejects. The same holds for the auxiliary coefficient.

A zero part has about `2^327.7`, `2^512.0` and `2^671.9` encodings at the
three levels.

## Classification and limits

Informational / Confirmed / Implementation. The parser accepts non-canonical
encodings, but no consequence was shown for inputs that honest parties
produce:

- A uniformly random Fp2 element has a zero part with probability about `2/p`,
  whereas supersingular curves defined over Fp ("spine" curves, including
  `E0: A = 0`) have `Im(A) = 0` with density `~O(p^(-1/2))` (`~2^-160` at
  Level I). Even so, honest key generation and signing hit a zero coefficient
  part only with negligible probability `~O(p^(-1/2))`, and no accepted alias of
  an honest key or signature was produced.
- The aliasing key is synthetic, and no signature was verified under it. A
  signer would need a valid key or auxiliary curve with a zero coefficient
  part to give one key, or one signature, several encodings.
- Only the reference tree is built. The broadwell and arm64 trees share the
  parser files but have their own field decoders, which are not run here.

The reporter proposed Low. An accepted signature under two encodings of one
key, or two accepted encodings of one signature, would support that rating.

Return the validity flag from the parsers and reject the key or signature
when either component is out of range. The specification should require the
rejection.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_16.py
```

The script needs a C compiler and `make`, and runs for about 10 s. It checks
the specification line when `pdftotext` is available, pins the seven source
files it reads, and patches no submitted source.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-16
```
