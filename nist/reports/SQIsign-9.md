# SQIsign-9 — Low: Two's-complement wire integer specification rejects most honest NIST-III signatures and overflows secret-key matrices

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification Section 3.1.1, Algorithm 3.24, and Chapter 6 against encode_public.c and encode_secret.c; signature verification interoperability for p500_27 (NIST-III) and secret-key matrix encoding for p324_3, p500_27, and p664_17
Discovery: Moderate
Exploitation: Literal-specification interoperability failure: a verifier decoding M_chl as Chapter 6's 38-byte two's-complement integers rejects about 7/8 of honest p500_27 signatures at Algorithm 3.24 Step 3, and M_sk overflows CHALLENGE_BYTES-byte two's complement for about 7/8 of keys at all three levels; no forgery or key recovery
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Defect

[Section 3.1.1](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical page 16) defines `Int` as a signed
integer and specifies: *"When integers and derived types need to be converted
from / to byte arrays, we always use two's complement little-endian encoding."*
Section 3.1.2 defines `Matrix` as a $2 \times 2$ matrix of `Int` entries, and
[Chapter 6](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical pages 98–99) repeats:

- *"Integers in $\mathbb{Z}$ are encoded in little-endian two's complement
  representation; the number of bytes is fixed on a per-instance basis by the
  specification."*
- Each entry of the signature matrix `M_chl` is encoded as an integer of
  `RESPONSE_BYTES` bytes (`25`, `38`, `51` at NIST Levels I, III, V), and
  Algorithm 3.24 Step 3 (`SQIsign.Verify`, physical page 24) checks that all
  four entries of `M_chl` lie in $0 \mathinner{..} 2^{e_{\text{rsp}} + 2}[$.
- Each entry of the secret-key matrix `M_sk` is encoded in `CHALLENGE_BYTES`
  bytes (`16`, `24`, `32` at Levels I, III, V), with entries in
  $[0 \mathinner{..} 2^\lambda[$.

The submitted C code instead encodes and decodes every wire integer (`M_chl`,
`M_sk`, `I_sk = (N, x, y)`, and `chl`) as an **unsigned** little-endian integer
([`encode_public.c:137-174` (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/encode_public.c#L137`),
`encode_secret.c:47-85` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/encode_secret.c#L47`)).

At **NIST Level III (`p500_27`)**, $e_{\text{rsp}} = 302$, so
$e_{\text{rsp}} + 2 = 304 = 8 \times \text{RESPONSE\_BYTES}$ (`38` bytes),
leaving **zero spare sign bit**. A 38-byte two's-complement integer represents
$[-2^{303}, 2^{303} - 1]$ and cannot represent $[2^{303}, 2^{304} - 1]$.
Because `NormalizeMatrix(M_chl, 304)` constrains only the first nonzero entry
$m_1 < 2^{303}$, the remaining three entries $m_2, m_3, m_4$ are approximately
uniform on $[0, 2^{304})$, so at least one entry has bit 303 set with
probability $\approx 1 - (1/2)^3 = 7/8 = 87.5\%$. A verifier written from
Chapter 6 and Algorithm 3.24 decodes any such entry as negative and rejects the
signature at Step 3.

At **all three levels (`p324_3`, `p500_27`, `p664_17`)**,
$\lambda = 8 \times \text{CHALLENGE\_BYTES}$ (`128`, `192`, `256` bits), also
with zero spare sign bit, so $\approx 7/8$ of honest secret keys have at least
one `M_sk` entry $\ge 2^{\lambda - 1}$ that overflows `CHALLENGE_BYTES`-byte
two's complement.

## Evidence

The reproducer checks the quoted lines on physical pages 16, 24, 98, and 99 of
the pinned specification, verifies the pinned C encoders, and generates 16
deterministic keypairs and signatures at each of the three parameter sets with
the unmodified reference libraries:

- **`p500_27` (`e_rsp + 2 = 304`, `38` bytes = `304` bits):** 12 of 16 honest
  reference signatures have at least one `M_chl` entry $\ge 2^{303}$ and are
  rejected by Algorithm 3.24 Step 3 under Chapter 6's 38-byte two's-complement
  decoding, while all 16 of 16 are accepted by `crypto_sign_open` and by
  unsigned decoding (control).
- **`p324_3` and `p664_17` (`198 < 200` and `402 < 408` bits):** 2 and 6 spare
  bits keep every honest `M_chl` entry below $2^{8\cdot\text{RESPONSE\_BYTES}-1}$,
  so 0 of 16 signatures overflow two's complement (control).
- **Secret-key matrix `M_sk` (`128`, `192`, `256` bits in `16`, `24`, `32`
  bytes):** 14 of 16 (`p324_3`), 14 of 16 (`p500_27`), and 15 of 16 (`p664_17`)
  honest secret keys have at least one `M_sk` entry $\ge 2^{\lambda - 1}$ that
  decodes as negative under Chapter 6's two's-complement rule.

## Classification and limits

Low / Confirmed / Design: a normative wire-format contradiction between the
specification and the reference code/KATs that causes an independent
specification-compliant verifier to reject roughly seven-eighths of honest
NIST-III signatures. No forgery or key-recovery consequence follows, because
the submitted C code and KATs consistently use unsigned little-endian encoding.

Update Section 3.1.1 and Chapter 6 of the specification to state that all
non-negative wire integers (`M_chl`, `M_sk`, `I_sk = (N, x, y)`, and `chl`) are
encoded as unsigned little-endian integers.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_9.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-9
```
