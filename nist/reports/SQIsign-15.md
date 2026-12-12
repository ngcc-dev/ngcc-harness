# SQIsign-15 — Informational: fallback basis hints have different meanings in the specification and the reference code

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Algorithms 4.94 and 4.95 against basis.c in the reference, broadwell, and arm64 trees; p324_3, p500_27, and p664_17
Discovery: Moderate
Exploitation: None for honest use at practical volumes: the bytes differ only when no search index below 128 works, with estimated probability 2^-62 to 2^-67 per square-branch basis; the reference rejects a signature whose hint is replaced by 0x00, which Algorithm 4.95 decodes to the same basis
Remediation: Local
Credit: Freeman Slaughter; independent reproduction, runtime witness and fallback-probability estimate by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

Freeman Slaughter reported this mismatch on 9 December 2026 by comparing the
two fallback bytes in the specification and the C decoder. The runtime
witness and the probability estimate were added here.

## Mismatch

A basis hint is one byte, `2h + hA`: `hA` says whether the Montgomery
coefficient is a square and `h` is the index at which the basis search
succeeded. [Section 3.4.3](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical page 21) says that
compliant implementations must implement hint generation and decoding exactly
as specified. Algorithms 4.94 and 4.95 are on physical page 59.

The two sides agree while `h` is below 128. They differ when it is not:

| | Specification | Reference code (`basis.c` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/basis.c#L321`)) |
|---|---|---|
| Generation, no index below 128 | Algorithm 4.94 lines 27–28: the hint is `0` | the index bits are `0` and the branch bit is kept: `0x00` or `0x01` |
| Decoding `0x00` | Algorithm 4.95 lines 1–3: generate again, recomputing the branch and searching from 1 | non-square branch, search from 128 |
| Decoding `0x01` | lines 4–7: direct formula with `h = 0` | square branch, search from 128 |

Two consequences follow from the text:

- A fallback on the square branch is encoded as `0x01` by the reference
  signer. Algorithm 4.95 then uses `R = (-A : 1)`, so
  `S = (-(X_R + A*Z_R) : Z_R) = (0 : 1)`, a point of order two. A verifier
  that follows the specification cannot rebuild the basis.
- A signer that follows the specification encodes the same fallback as
  `0x00`. The reference decoder then runs the non-square-branch search, which
  is the wrong construction for that curve.

For a fallback on the non-square branch both sides use `0x00` and reach the
same first success.

## Evidence

The reproducer builds the three reference libraries with a small driver that
calls the submitted generation and decoding functions and returns the
normalized basis. At each level it uses 24 public-key curves and 24
auxiliary curves from honest keys and signatures.

- Controls: the driver's generated hint equals the published hint for all
  48 curves, and decoding the published hint returns the generated basis.
- Decoding `0x00` returns a different basis for all 48 curves at each level,
  although Algorithm 4.95 defines the byte `0` as "generate again". `0x00`
  and `0x01` also decode to different bases.
- Through `crypto_sign_open`: all 24 honest signed messages are accepted,
  and replacing either signature hint by `0x00` is rejected every time.

The fallback is more likely than the code comment suggests. On the square
branch an index `b` is usable only if `1 + b^2` is a non-residue in Fp, and
only 67, 64 and 62 of the indices below 128 are (p324_3, p500_27, p664_17).
If each usable index succeeds with probability one half, a square-branch basis
reaches the fallback with probability about `2^-67`, `2^-64` and `2^-62`. The
`2^-128` in the source comment applies to the non-square branch, where it is
`2^-127`. Every square-branch hint observed in the run was one of the usable
indices. The first usable index was the hit for 25 of 45, 17 of 35 and 17 of
37 such hints, and the second for 12, 8 and 10, which fits one half per step.

## Classification and limits

Informational / Confirmed / Implementation. The reference code does not
implement the fallback that Section 3.4.3 makes normative, but no consequence
for honest use was shown:

- No honest fallback hint was produced. That needs a curve on which every
  index below 128 fails.
- The rejected `0x00` signatures are not ones an honest signer emits.
- The specification's decoder is read from the pinned text; it was not
  implemented or run.

The reporter proposed Low. The point in favour is the probability: with
about `2^64` square-branch bases among the signatures NIST allows per key, the
expected number of fallbacks is about four at p664_17, one at p500_27 and one
eighth at p324_3. The estimate assumes independent trials.

Specify one bounded fallback rule, implement it in both directions, and test
both bytes for conformance. [SQIsign-14](/nist/reports/SQIsign-14.html) is the unbounded search
that the code's `0x01` reading reaches. [SQIsign-1](/nist/reports/SQIsign-1.html) covers
signature non-uniqueness from alternative hints that decode to a valid basis.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_15.py
```

The script needs a C compiler, `make` and `pdftotext`, and runs for about
25 s. It pins the specification and `basis.c` and patches no submitted source.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-15
```
