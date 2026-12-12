# SQIsign-14 — Low: verification does not return for a crafted auxiliary curve or public key

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Verification in the reference, broadwell, and arm64 trees for p324_3, p500_27, and p664_17 (shared basis.c and verify.c; reference build run)
Discovery: Non-trivial
Exploitation: Denial of service through the submitted API: one crafted signature under an honest public key, or one crafted public key, makes crypto_sign_open run without end on one CPU core; no forgery, memory corruption, or key disclosure
Remediation: Local
Credit: Freeman Slaughter; independent reproduction and runtime witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

Freeman Slaughter reported this defect on 9 December 2026 from source
inspection and a finite-field argument. The runtime witness and its controls
were added here.

## Defect

The verifier rebuilds three torsion bases from one-byte hints. A hint is
`2h + hA`: `hA` says whether the Montgomery coefficient `A` is a square, and
`h` is a search index. When `h = 0` the decoder
`ec_curve_to_basis_2f_from_hint` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/basis.c#L336`)
does not use a direct formula. It runs the generation search from index 128,
and for `hA = 1` that search is
`find_nqr_factor` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/basis.c#L89`):

```c
do {
    while (qr_b) { /* next b = n - 1 with 1 + b^2 a non-residue in Fp */ }
    /* t0 = A^2 * (i*b) - (1 + i*b)^2 */
    found = !fp2_is_square(&t0);
    qr_b = 1;
} while (!found);
```

The tested value is `(b^2 - b*Im(A^2) - 1) + i*b*(Re(A^2) - 2)`. If the real
part of `A^2` is 2, it lies in Fp for every `b`.
`fp2_is_square` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/ref/lvlx/fp2.c#L154`)
tests the norm, which for an element of Fp is its square, and the base-field
test also returns true for zero. No iteration can succeed. The counter `n` is
a `uint16_t` that wraps, and the loop has no exhaustion check.

Nothing stops such an input from reaching the search:

- The decoder takes `hA` from the hint byte and does not compare it with the
  curve.
- The curve check
  `ec_curve_verify_A` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/ec.c#L175`)
  excludes only `A = 2` and `A = -2`.
- `protocols_verify` (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/verify.c#L169`)
  decodes the public-key hint and then the two signature hints before the
  two-dimensional isogeny and the challenge-hash comparison.

About `p` of the `p^2` possible coefficients have `Re(A^2) = 2`. The simplest
is `A = sqrt(2)` in Fp, which exists at all three levels because
`p = 7 mod 8`. The auxiliary curve coefficient and its hint are fields of the
signature, so a signature alone is enough: the public key can be honest.

## Evidence

The reproducer builds the three unmodified reference libraries, generates a
key and a signature, and calls `crypto_sign_open` in child processes under a
timeout of at least 10 s and 100 times the honest call. One run gave:

| Input | p324_3 | p500_27 | p664_17 |
|---|---|---|---|
| Honest signed message | accepted, 0.08 s | accepted, 0.12 s | accepted, 0.13 s |
| Signature with auxiliary coefficient `sqrt(2)`, hint `0x01` | no return at 10.0 s | no return at 11.5 s | no return at 13.4 s |
| Signature with a second such coefficient (nonzero imaginary part), hint `0x01` | no return | no return | no return |
| Public key with coefficient `sqrt(2)`, hint `0x01` | no return | no return | no return |
| Five controls | rejected in at most 0.2 s | rejected | rejected |

The times include process start. Each call that did not return had used CPU
time equal to the whole timeout. The five controls are the same coefficient
with a direct hint (`0x03`) or the other fallback byte (`0x00`) in the
signature, a coefficient with `Re(A^2) = 3` and hint `0x01`, the honest
auxiliary coefficient with hint `0x01`, and the same public-key coefficient
with hint `0x03`.

For both crafted coefficients at each level the script also evaluates the
tested value for every value the wrapping 16-bit counter can produce. It lies
in Fp every time.

## Classification and limits

Low / Confirmed / Implementation: a hang reachable through the submitted API
with one crafted signature or public key. The call uses one CPU core and no
growing memory. It does not help forge or recover a key.

- "Does not return" is observed up to the timeout. The counter-space check is
  the argument that the call never returns.
- Only the reference tree is built. The broadwell and arm64 trees contain
  byte-identical `basis.c`, `ec.c`, `fp2.c` and `verify.c` and were not run.
- The witness replaces two fields of a valid signature. A signature that
  fails an earlier check, such as the range check on the response matrix,
  is rejected before the search.
- Key generation and signing use the same search on honest curves, where
  `Re(A^2) = 2` has probability about `1/p`. Note that `A = sqrt(2)` in Fp is
  itself a square in Fp2 (`N(A) = 2` is a square in Fp because `p = 7 mod 8`),
  so its true branch bit is `hA = 1`: checking `hA` against `fp2_is_square(&A)`
  alone does not reject `A = sqrt(2)`, and normative Algorithm 4.94
  (`TorsionBasisToHint`) would likewise fail to terminate on any curve with
  `Re(A^2) = 2` and `A` a square in Fp2.

Bound the search and return failure when it is exhausted, and reject a hint
whose branch bit disagrees with the curve. The specification should state the
same bound and the retry rule for key generation and signing.
[SQIsign-15](/nist/reports/SQIsign-15.html) describes how the fallback bytes that select this
search differ between the specification and the code.
[SQIsign-3](/nist/reports/SQIsign-3.html) concerns a different error path in verification.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_14.py
```

The script needs a C compiler and `make`, and runs for about 25 s. It pins
`basis.c`, `ec.c`, `fp2.c`, `verify.c` and the three generated field files,
and patches no submitted source.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-14
```
