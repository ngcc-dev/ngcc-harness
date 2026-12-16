# SQIsign-5 — Low: pinned ROM bound loses every category guarantee before its target

Severity: Low
Status: Proof gap
Layer: Design
Affected: Theorem 8.1.7 guarantee for p324_3, p500_27, and p664_17
Discovery: Moderate
Exploitation: Concrete proof-bound gap for all three levels under both Theorem 8.1.7 and ePrint 2026/1775 Rev. 2; no forgery or key-recovery attack
Remediation: Moderate
Credit: Proof analysis by Maher Mamah and David Jao (ePrint 2026/1775, Rev. 2, 2026-12-14); pinned-theorem and On-Ramp parameter evaluation by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-16

Theorem 8.1.7 in the pinned [specification](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical
p. 106) gives SQIsign's EUF-CMA reduction in the random-oracle model. One of
its nonnegative additive terms is

```text
(q + 1)(s + 1) / 2^(lambda + 1),
```

where `q` bounds random-oracle queries and `s` bounds signing-oracle queries.
At NIST's `s = 2^64` evaluation baseline, the term reaches one around
`q = 2^(lambda - 63)`: approximately `2^65`, `2^129`, and `2^193` queries for
p324_3, p500_27, and p664_17. These thresholds precede the respective 143-,
207-, and 272-gate category targets by 78, 78, and 79 bits.

The separate final min-entropy term printed in Theorem 8.1.7 is

```text
(q + s + 1)s / (sqrt(p) * 2^lambda).
```

At `q = 2^lambda` and `s = 2^64`, its base-2 logarithm is approximately
`-98.79`, `-188.38`, and `-270.04`. It remains small under the On-Ramp primes
and does not repair the earlier statistical-distance loss. At Levels III and V
the printed per-pair collision bound (`2^-444.38` and `2^-590.04` in Theorem
8.1.7; `2^-442.38` and `2^-588.04` in Corollary 1(2) below) is below what the
48-byte signing seed can deliver (`2^-384`). The seed floor alone contributes
at least `2^-128` and `2^-64` at `q = 2^lambda`; those lower bounds are below
one, but do not bound the actual term from above.

Theorem 8.1.7 is stated only in the classical ROM. Remark 8.1.8 obtains a QROM
statement only in the Algebraic Isogeny Model (AIM). Section 8.1 also notes
that the underlying complete proof concerns an earlier SQIsign version with
even-degree responses; the v3 specification adapts that framework to odd-degree
responses while still printing the loose `(q + 1)(s + 1) / 2^(lambda + 1)`
loss.

## Mamah–Jao ePrint 2026/1775 Rev. 2 (2026-12-14) on SQIsign v3.0

Revision 2 of Mamah and Jao's [security-proof note](https://eprint.iacr.org/2026/1775)
(dated 2026-12-14, 13 pp., PDF SHA-256
`2497331505763be8288879eb7c8f6c6c3a3710a40d2951e78bb8d566df3bfaa3`) explicitly
analyzes **both SQIsign v2.0 and SQIsign v3.0**, removing Revision 1's
`Nmix > p^2` premise failure for v3.0 while showing that the proof gap persists
across all three v3.0 parameter sets:

- **Commitment min-entropy (Corollary 1(2), p. 5):** Table 9 of the pinned
  specification (physical p. 92) sets `Dmix = next_prime(p * 2^(2*lambda)) >= p * 2^(2*lambda)`,
  and all three v3.0 primes satisfy `p >= 2^(2*lambda + 9)`
  (`log2 p = 325.58, 504.75, 668.09 >= 265, 393, 521`). Corollary 1(2)
  therefore bounds the v3.0 commitment min-entropy directly by
  `mu <= 4 / (2^lambda * sqrt(p)) = O(2^(-2*lambda))` (`2^-288.79`,
  `2^-442.38`, and `2^-588.04`). The 48-byte signing-seed floor (`2^-384`)
  remains above `mu` at Levels III and V (`2^-442.38` and `2^-588.04`).
- **v3.0 EUF-CMA statistical terms (Proposition 1 & Corollary 2, p. 7;
  Theorem 3 & Corollary 3(2), p. 10; summary in Table 1, p. 11):** Combining
  the `L_infinity` min-entropy bound with the product `chi^2` bound for the
  wHVZK simulator yields the direct v3.0 statistical terms

```text
(q + 1) * (2 * sqrt(s) + 1) / 2^lambda + 4 * (q + s + 1) * s / (2^lambda * sqrt(p)).
```

- **Why the larger v3.0 primes do not close the gap:** The dominant wHVZK
  simulation term is `(q + 1)(2 * sqrt(s) + 1) * sqrt(p / Nmix)`. Because it
  depends only on the ratio `Nmix / p >= 2^(2*lambda)`—which v3.0 leaves at
  approximately `2^(2*lambda)`—the larger v3.0 primes do not tighten it:
  - At NIST's fixed `s = 2^64` baseline, the dominant term reaches `1` at
    `q ≈ 2^(lambda - 33)` = **`2^95`, `2^159`, and `2^223`** random-oracle
    queries for p324_3, p500_27, and p664_17. That improves Theorem 8.1.7's
    `2^65`, `2^129`, and `2^193` thresholds by 30 bits, yet still falls **48,
    48, and 49 bits below** the 143-, 207-, and 272-gate category targets.
  - At `q = s = 2^64`, the dominant term is approximately `2^-31`, `2^-95`,
    and `2^-159` for Levels I, III, and V (matching Mamah and Jao's ~32-bit
    Level-I multi-signature remark up to the factor of `2` in `2 * sqrt(s)`,
    versus `~1/2` in Theorem 8.1.7), while the second min-entropy term
    `4(q + s + 1)s / (2^lambda * sqrt(p))` stays well below `1` at both
    `q = s = 2^64` (`2^-159.79`, `2^-313.38`, `2^-459.04`) and
    `q = 2^lambda, s = 2^64` (`2^-96.79`, `2^-186.38`, `2^-268.04`).
  - For general `s <= q`, `q * sqrt(s) / 2^lambda <= q^(3/2) / 2^lambda`
    crosses `1` at `q^3 >= 2^(2*lambda)`, supporting only **`2*lambda/3` bits
    (`85.33`, `128.00`, and `170.67` bits)** in the classical ROM, and in the
    QROM+AIM (Eq. (2), pp. 11–12) only `q <= 2^(lambda/2)` (`64`, `96`, and
    `128` bits). Restoring full `lambda`-bit statistical security within this
    generic proof framework would require increasing `Nmix` to approximately
    `p * 2^(3*lambda)`.

The pinned specification's Theorem 8.1.7 continues to print the looser
`(q + 1)(s + 1) / 2^(lambda + 1)` bound (`2^65`, `2^129`, `2^193`). Even under
Revision 2's tighter v3.0 Corollary 3(2), every parameter set still loses its
concrete proof guarantee 48–49 bits before its category target at `s = 2^64`.

This remains **Low / Proof gap** across all three levels. Neither bound gives
an attack: no signature is forged, no key is recovered, and these statistical
reduction terms do not estimate SQIsign's actual forgery advantage. Increasing
`Dmix` to approximately `p * 2^(3*lambda)`, developing a tighter non-generic
v3.0 reduction that avoids the full product-distribution simulator loss, or
specifying an accepted per-key query limit would close the gap.

Recompute both Theorem 8.1.7 and ePrint 2026/1775 Rev. 2 Corollary 1(2) and
Corollary 3(2) with:

```sh
python3 SQIsign/reproduce_sqisign_5.py --output SQIsign/results/SQIsign-5.json
```

The script checks the pinned specification, NIST baseline, and the
`security/sources.json` Revision 2 metadata entry (recorded as a versioned
literature citation; this offline script does not fetch or hash the external
ePrint PDF), then verifies exact integer crossing and threshold-minus-one
inequalities for Theorem 8.1.7, ePrint 2026/1775 Rev. 2 Corollary 1(2) and
Corollary 3(2), the `2*lambda/3` ROM and `lambda/2` QROM+AIM query crossings,
and the 48-byte signing-seed floor across all three SQIsign v3.0 parameter
sets.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-5
```
