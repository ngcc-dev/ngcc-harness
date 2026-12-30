# QR-UOV-4 — Low: Zero-guess Hashimoto-PXL and target-quotient composition conditionally fall below up to three targets

Severity: Low
Status: Lead
Layer: Design
Affected: 1q127L10 and 5q127L10 (and 3q127L3 with target-quotient preprocessing) under the omega = 2.37 free-memory PXL model
Discovery: Hard
Exploitation: Conditional public-key direct-forgery cost/model path; structured toy forgeries (direct and target-quotient with canonical sign selection) but no PXL or full-scale attack execution
Remediation: Moderate
Credit: Underdetermined reduction by Yasufumi Hashimoto; geometric formulation and target-quotient reduction by Massimo Ostuzzi; homogeneous-MQ retry and recovery-law analysis by Kosuke Sakata and Tsuyoshi Takagi; Polynomial XL by Hiroki Furue and Momonari Kudo; zero-guess and target-quotient composition and On-Ramp evaluation by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Result

QR-UOV specification §7.2, physical pp. 42–43, estimates Polynomial XL (PXL)
only after Thomae–Wolf reduction, arguing that PXL is difficult to combine with
stronger partition-based underdetermined solvers because both guess variables
before substituting their values. That explanation omits two zero-guess
preprocessing steps that compose cleanly before PXL makes any symbolic variable
guess:

1. **Zero-guess Hashimoto extraction (`k_H = 0`).** In
   [Ostuzzi's geometric formulation](https://eprint.iacr.org/2026/1122) of
   [Hashimoto](https://eprint.iacr.org/2021/1045) (and
   [Asanuma et al.'s restatement](https://eprint.iacr.org/2026/1054)), choosing
   `k_H = 0` and partition parameter `b` satisfying
   `n - (m - b - 1)(b + 2) > b + 1` and `n - m + 1 > b(m - b)` leaves an
   unguessed square `MQ(m - b - 1, m - b - 1)` residual on which PXL chooses its
   own `k` symbolic variables.
2. **Target-quotient preprocessing and odd-characteristic sign canonicalization.**
   Because QR-UOV's verification map `s^T P_i s = t_i` (`i = 1, ..., m`;
   Algorithm 3 line 15, physical p. 20) is purely homogeneous of degree 2,
   Ostuzzi's target-quotient reduction
   ([ePrint 2026/2247](https://eprint.iacr.org/2026/2247) §6) picks a nonzero
   target coordinate `t_r != 0`, forms the `m - 1` homogeneous combinations
   `Q_i(v) = t_r (v^T P_i v) - t_i (v^T P_r v) = 0` (`i != r`), and
   dehomogenizes one projective coordinate, shrinking `(n, m)` to
   `(n - 1, m - 1)` before zero-guess Hashimoto extraction leaves a smaller
   square `MQ(m - b - 2, m - b - 2)` residual (or smaller still when `b`
   increases, as on `5q127L3`). As analyzed by Sakata and Takagi
   ([ePrint 2026/3056](https://eprint.iacr.org/2026/3056)), in odd
   characteristic `q` a nonzero zero `v` of `Q` rescales to `P(s) = t` iff
   `b_0 = (v^T P_r v) / t_r` is a **nonzero quadratic residue in `F_q`**, which
   occurs with probability `p_0(q) = (q - 1) / (2q)` (`63/127` on `F_127`,
   charging `-log2(63/127) = +1.011405` bits; `15/31` on `F_31`, `+1.047306`
   bits; `3/7` on `F_7`, `+1.222392` bits). Crucially, Algorithm 3 line 6
   (physical p. 20) rejects signatures with `-s < s` lexicographically, and this
   imposes **zero extra canonicalization loss**: whenever `lambda^2 = b_0^{-1}`
   in `F_q^\times`, both `+lambda v` and `-lambda v` satisfy
   `(+- lambda v)^T P_i (+- lambda v) = t_i`, and `+lambda v != -lambda v` for
   `v != 0` in odd characteristic, so selecting
   `s = min_lex(+lambda v, -lambda v)` passes Algorithm 3 line 6
   deterministically.

Applying the specification's §7.2 affine Hilbert-series formula, its gate
conversion `(2(log_2 q)^2 + log_2 q)`, and the
[PXL paper's](https://eprint.iacr.org/2021/1609) `omega = 2.37` convention
across all six main `q = 127` parameter sets and the near-boundary Appendix B
`5q31L10` set gives (all 15 submitted sets are checked by the reproducer):

| Parameter set `(n, m)` | Target | TW→PXL (`res`) | Direct `Hashimoto(0)`→PXL (`b → res`) | `TQ → Hashimoto(0)`→PXL (`b → res`, `+retry`) | TQ + `0.66`-bit Poisson | TQ at `ω = 2.81` |
|---|---:|---:|---:|---:|---:|---:|
| `1q127L10` `(600, 60)` | `143` | `148.64` (`51`) | **`141.95`** (`10 → 49`, **`-1.05`**) | **`141.08`** (`10 → 48`, `140.07 + 1.01`, **`-1.92`**) | **`141.74`** (`-1.26`) | `146.91` (`+3.91`) |
| `1q127L3` `(210, 54)` | `143` | `150.44` (`52`) | `148.64` (`2 → 51`, `+5.64`) | `144.67` (`2 → 50`, `143.66 + 1.01`, `+1.67`) | `145.33` (`+2.33`) | `153.22` (`+10.22`) |
| `3q127L3` `(306, 78)` | `207` | `210.58` (`76`) | `208.74` (`2 → 75`, `+1.74`) | **`205.86`** (`2 → 74`, `204.85 + 1.01`, **`-1.14`**) | **`206.52`** (`-0.48`) | `218.77` (`+11.77`) |
| `3q127L10` `(910, 90)` | `207` | `223.51` (`81`) | `220.98` (`9 → 80`, `+13.98`) | `220.25` (`9 → 79`, `219.24 + 1.01`, `+13.25`) | `220.92` (`+13.92`) | `231.71` (`+24.71`) |
| `5q127L3` `(411, 105)` | `272` | `278.92` (`103`) | `278.92` (`1 → 103`, `+6.92`) | `273.99` (`2 → 101`, `272.98 + 1.01`, `+1.99`) | `274.65` (`+2.65`) | `291.46` (`+19.46`) |
| `5q127L10` `(1150, 110)` | `272` | `272.98` (`101`) | **`270.05`** (`9 → 100`, **`-1.95`**) | **`269.39`** (`9 → 99`, `268.38 + 1.01`, **`-2.61`**) | **`270.05`** (`-1.95`) | `286.86` (`+14.86`) |
| `5q31L10` `(1240, 120)` | `272` | `275.45` (`111`) | `273.90` (`9 → 110`, `+1.90`) | `273.30` (`9 → 109`, `272.25 + 1.05`, `+1.30`) | `273.96` (`+1.96`) | `288.76` (`+16.76`) |

Direct zero-guess Hashimoto–PXL already puts `1q127L10` (`141.95`, `-1.05`) and
`5q127L10` (`270.05`, `-1.95`) below target; composing target-quotient
preprocessing widens those margins to **`-1.92` bits (`141.08`)** and
**`-2.61` bits (`269.39`)**, and newly brings **`3q127L3`** below its `207`-bit
Category-3 target at **`205.86` bits (`-1.14`)**. All other 12 submitted sets
remain above target (`1q127L3` at `+1.67`, `5q127L3` at `+1.99` with `b: 1 → 2`,
and `5q31L10` at `+1.30` are closest). Centrifugation and `MQ(b, b)` subproblem
costs stay `< 49` bits and add `< 0.001` bit to every affected total. Because
the reduction operates on the expanded public quadratic map, both AES and SHAKE
public-expansion variants have identical cost estimates.

Those figures price one residual solve (plus the exact `(q - 1)/(2q)` quadratic-residue
rescaling factor on the quotient rows). If each conditioned square residual also
has an independent Poisson random-system solvability probability `1 - e^{-1}`,
repeating over fresh salts/targets adds `-log_2(1 - e^{-1}) = 0.6617` bits,
leaving all three quotient rows (`141.74`, `206.52`, `270.05`) below their
`143 / 207 / 272` targets (and both direct rows `142.61` and `270.71` below
`143 / 272`), though `3q127L3`'s Poisson-adjusted margin is only `0.48` bit.

By contrast, Sakata and Takagi ([ePrint 2026/3056](https://eprint.iacr.org/2026/3056)
Table 6) evaluate target-quotient preprocessing with **Hashimoto → Wiedemann-XL**
rather than PXL on Round-3 QR-UOV; their minimum cost on `1q127L10` is
`2^149.05` gates (`+6.05` bits above `143`, at `(a, c) = (13, 5)`, down from
`2^151.48` direct). The below-target figures here therefore arise specifically
from the submission's `omega = 2.37` free-memory PXL model.

## Why this remains a lead

The figures are conditional estimator outputs, not practical finite-size attack
costs:

1. **Asymptotic matrix exponent `omega = 2.37`.** Replacing `omega = 2.37` by
   Strassen's `omega = 2.81` raises even the target-quotient totals to `146.91`
   (`+3.91`), `218.77` (`+11.77`), and `286.86` (`+14.86`) bits — putting all
   15 parameter sets comfortably above their targets.
2. **Enormous dense PXL storage and omitted memory-access cost.** On the
   `48 x 48`, `74 x 74`, and `99 x 99` target-quotient residuals, modeled PXL
   storage is `2^107.61`, `2^164.08`, and `2^209.61` field elements (`2^110.42`,
   `2^166.88`, and `2^212.42` bits); charging even a logarithmic `log_2(bits)`
   access factor pushes every affected set well above target (`147.87`,
   `213.25`, and `277.12` bits).
3. **Finite-scale validation gap.** Small structured quotient-ring QR-UOV toys
   (`q = 31, ell = 3, f = X^3 - X - 1, V = 3, M = 2 → n = 15, m = 6, b = 1`)
   deterministically confirm both the `4 x 4` direct Hashimoto residual (`[1, 4,
   6, 4, 1, 0]`) and the `3 x 3` projective target-quotient Hashimoto residual
   (`[1, 3, 3, 1, 0]`), nonzero square `b_0` rescaling, and canonical sign
   selection `s = min_lex(+lambda v, -lambda v)` passing `s^T P_i s = t_i` and
   `-s > s` across 20 seeds, but solve the tiny residual directly rather than
   executing PXL or testing semi-regularity at dimensions `48`, `74`, and `99`.

## Other parameter observations

The characteristic-two divided-square row-selection mechanism studied for UOV
does not transfer directly to odd-characteristic QR-UOV, and recent divided-power
and Schur–Macaulay wedge evaluations ([ePrint 2026/2444](https://eprint.iacr.org/2026/2444)
Table 3; [ePrint 2026/2272](https://eprint.iacr.org/2026/2272) Table 5) remain at
least 4 bits above target across Categories 1, 3, and 5.

## Reproduction

```sh
python3 QR-UOV/reproduce_qruov_4.py
```

The dependency-free pure-Python script checks all 15 submitted parameter sets
under both direct `Hashimoto(0) → PXL` and `Target Quotient → Hashimoto(0) → PXL`
(plus `omega = 2.81`, memory charges, Poisson restart sensitivity, and
Sakata–Takagi's `149.05`-bit `1q127L10` WXL point), and runs 20 deterministic
structured quotient-ring target-quotient forgery trials with canonical sign
selection.

Optional auxiliary mechanism scripts:

```sh
python3 QR-UOV/analysis/hashimoto_pxl/structured_toy.py --trials 10
sage QR-UOV/analysis/hashimoto_pxl/toy_hashimoto.sage
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py QR-UOV-4
```
