# UOV-2 — Low: Target-quotient WXL, Polynomial XL, and two-stage F4 place uov-Ip below the free-memory Category-1 target

Severity: Low
Status: Lead
Layer: Design
Affected: uov-Ip in classic, PKC, and PKC+SKC formats
Discovery: Non-trivial
Exploitation: Cost/model check for a public-key-only direct forgery; no attack execution
Remediation: Moderate
Credit: Polynomial XL analysis by Hiroki Furue and Momonari Kudo; two-stage F4 learning-and-replay analysis by Haohai Suo, Guowei Liu, Shiyao Chen, and Meiqin Wang; target-quotient reduction by Massimo Ostuzzi and homogeneous-MQ WXL and recovery-law analysis by Kosuke Sakata and Tsuyoshi Takagi; independent uov-Ip application, composition, and cost-model reassessment by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Result

In On-Ramp Round 3 (`UOV v3.0`), `uov-Ip` uses `(q, n, m) = (256, 119, 45)`
(`v = 74, o = 45`; §3.4 Table 4, physical p. 21, and `params.h:39-44`). Because
`2m <= n < 3m`, direct Thomae–Wolf eliminates one equation without guessing and
reduces direct forgery to a `44 x 44` affine MQ core over `GF(256)`, while direct
Hashimoto–WXL in the specification's RAM gate model (`W_U`, §4.2, physical
pp. 24–25, converting each `GF(2^r)` operation at `G(2^r) = 2r^2 + r = 136`
gates for `r = 8`) achieves `2^146.804` gates at `(a, c) = (2, 5)` (rounded to
`2^146` in Table 5, physical p. 23) against NIST's Category-1 classical gate
reference near `2^143`.

Because UOV's public map `P : F_q^n -> F_q^m` is purely homogeneous of degree 2,
Ostuzzi's **target-quotient reduction** ([ePrint 2026/2247](https://eprint.iacr.org/2026/2247)
§6), analyzed systematically across homogeneous-MQ signatures by Sakata and
Takagi ([ePrint 2026/3056](https://eprint.iacr.org/2026/3056)), picks a nonzero
target entry `t_r != 0`, forms the `m - 1` homogeneous combinations
`Q_i(x) = t_r P_i(x) - t_i P_r(x)`, and dehomogenizes one coordinate to `1`,
reducing `(n, m)` to `(n - 1, m - 1)` before applying an underdetermined solver.
In characteristic 2, squaring is bijective on `F_{2^r}`, so any nonzero zero `v`
of `Q` with `b = P_r(v) / t_r != 0` — occurring with probability
`p_0(q) = (q - 1) / q` (`255/256` on `GF(256)`, `+0.005647` bits; `15/16` on
`GF(16)`, `+0.093109` bits) — rescales via `s = b^{-1/2} v` to satisfy
`P(s) = t`. On `uov-Ip`, `(119, 45)` becomes `(118, 44)`, where `2 * 44 <= 118 < 3 * 44`
still holds so Thomae–Wolf further produces a **`43 x 43` affine MQ core**
(justified on a good transverse slice `E_TW` by Theorems 1–2 of
[ePrint 2026/3056](https://eprint.iacr.org/2026/3056)).

Three RAM-model algebraic analyses place `uov-Ip` below `2^143` gates before
memory-access charges and finite-scale rank losses:

### 1. Specification RAM WXL with target-quotient reduction (Sakata and Takagi, [ePrint 2026/3056](https://eprint.iacr.org/2026/3056))

Evaluating the specification's own §4.2 Hashimoto–Wiedemann-XL formula `W_U`
before and after target-quotient preprocessing (including `-log2((q - 1) / q)`
for nonzero rescaling, matching [ePrint 2026/3056](https://eprint.iacr.org/2026/3056)
Table 2) across all four Round-3 parameter sets gives:

| Parameter set `(q, n, m)` | Target | Direct Hashimoto–WXL (`W_U`) | Target Quotient + Hashimoto–WXL (`W_U`) | Margin vs. target |
|---|---:|---:|---:|---:|
| `uov-Ip` `(256, 119, 45)` | `143` | `2^146.804` (`(a, c) = (2, 5)`, `k = 0, d = 16`) | **`2^142.197`** (`(a, c) = (2, 4)`, `k = 0, d = 17` on `MQ(38, 42)`, `+0.0056` retry) | **`-0.803` bits** |
| `uov-Is` `(16, 160, 64)` | `143` | `2^162.464` (`(a, c) = (2, 10)`, `k = 4, d = 14`) | `2^160.428` (`(a, c) = (2, 9)`, `k = 2, d = 16`, `+0.0931` retry) | `+17.428` bits |
| `uov-III` `(256, 193, 72)` | `207` | `2^216.770` (`(a, c) = (2, 7)`, `k = 0, d = 24`) | `2^212.406` (`(a, c) = (2, 6)`, `k = 0, d = 25`, `+0.0056` retry) | `+5.406` bits |
| `uov-V` `(256, 259, 96)` | `272` | `2^277.864` (`(a, c) = (1, 0)`, `k = 6, d = 36`) | `2^275.417` (`(a, c) = (2, 8)`, `k = 0, d = 32`, `+0.0056` retry) | `+3.417` bits |

On `uov-Ip`, target-quotient preprocessing drops the specification's own RAM WXL
formula to **`2^142.197` gates (`-0.803` bits below `2^143`)** without invoking
Polynomial XL or the Moreno–Socías conjecture, at sparse Macaulay width
`C(38 + 17, 17) = C(55, 17) = 2^45.96` columns (guessing `k = 3` at `d = 13`
shrinks width to `C(48, 13) = 2^37.49` columns at `2^149.036` gates). Sakata and
Takagi print `142.197` in Table 2 without flagging that it falls below `143`.

### 2. Polynomial XL (Furue and Kudo, [ePrint 2021/1609](https://eprint.iacr.org/2021/1609)) on direct `44 x 44` vs. quotient `43 x 43`

Eliminating over a polynomial ring in `k` guessed variables before substituting
assignments (equation (4.8), with the paper's Hilbert-series conventions) on the
direct `44 x 44` TW core and on the `43 x 43` Target-Quotient + TW core
(charging `+0.005647` bits for `p_0(256) = 255/256`) gives:

| Matrix exponent `ω` | Direct TW `44 x 44` spec gates (`×136`) | Direct dense memory | TQ + TW `43 x 43` spec gates (`+0.0056` retry) | TQ + TW dense memory |
|---:|---:|---:|---:|---:|
| `2.37` (asymptotic existence bound) | `2^132.64` (`k = 6, D = 15`) | `2^103.74` bits | **`2^130.80`** (`k = 6, D = 15`) | `2^102.78` bits |
| `2.81` (Strassen) | `2^139.99` (`k = 5, D = 17`) | `2^110.64` bits | **`2^136.03`** (`k = 5, D = 16`) | `2^105.84` bits |
| `3.00` (cubic) | `2^144.32` (`k = 5, D = 17`, `+1.32`) | `2^110.64` bits | **`2^141.57`** (`k = 5, D = 16`, **`-1.43`**) | `2^105.84` bits |

On the `43 x 43` quotient core, optimal `k = 5` drops from solving degree
`D = 17` to `D = 16`, pulling even **cubic (`ω = 3.00`) PXL** below `2^143`
(`2^144.32 -> 2^141.57`, `-1.43` bits) while reducing dense matrix storage by
`4.80` bits to `2^105.84` bits.

### 3. Two-stage F4 learning and replay (Suo, Liu, Chen, and Wang, [ePrint 2026/3150](https://eprint.iacr.org/2026/3150)) on `44 x 44` vs. `43 x 43`

Under Corollary 7.1 of [ePrint 2026/3150](https://eprint.iacr.org/2026/3150)
(and Theorems 1–2 of [ePrint 2026/3056](https://eprint.iacr.org/2026/3056) on
`E_TW`), a transverse Thomae–Wolf slice induces the uniform square quadratic
distribution on the highest-degree parts. Assuming the **Moreno–Socías (MS)**
almost-revlex staircase across variable prefixes (`k = 0` guesses), two-stage
homogeneous learning plus affine replay on `44 x 44` vs. `43 x 43` (with the
`+0.005647`-bit retry) gives:

| Model & matrix exponent `ω` | Direct `44 x 44` spec / circuit gates | Direct peak coeff bits | TQ + TW `43 x 43` spec / circuit gates | TQ + TW peak coeff bits |
|---|---:|---:|---:|---:|
| Two-stage F4 (MS staircase), `ω = 2.37` | `2^123.70` / `2^123.36` | `2^93.25` | `2^121.27` / `2^120.92` | `2^91.26` |
| Two-stage F4 (MS staircase), `ω = 2.81` | `2^136.05` / `2^134.81` | `2^93.25` | **`2^133.14`** / **`2^131.90`** | `2^91.26` |
| Two-stage F4 (MS staircase), `ω = 3.00` | `2^136.14` / `2^134.98` | `2^93.25` | **`2^133.23`** / **`2^132.06`** | `2^91.26` |
| Upper-F4 **without MS**, `ω = 2.81` | `2^168.96` (`k = 4`) / — | `2^100.35` | `2^166.32` (`k = 3`, `+23.32`) / — | — |

Because the MS-staircase F4 sum is dominated by sparse triangular reducer
updates rather than dense Schur elimination, moving from `ω = 2.81` to
`ω = 3.00` adds `< 0.1` bit (`2^133.14` to `2^133.23` spec gates on `43 x 43`).
The other three Round-3 sets remain comfortably above their NIST targets (`143`,
`207`, `272`).

## Evidence and limitations

The standalone dependency-free reproducer independently evaluates Sakata–Takagi's
Table 2 `W_U` RAM WXL costs across all four Round-3 UOV parameter sets,
Furue–Kudo PXL, and Suo–Liu–Chen–Wang's degree-wise two-stage F4 model
(calibrating to nine-digit exactness against Table 24's `m = 10` counts, then
evaluating both `44 x 44` and `43 x 43` with and without Moreno–Socías):

```sh
python3 UOV/reproduce_uov_2.py
```

For the auxiliary PXL calibration and sensitivity sweep, run:

```sh
python3 -I UOV/analysis/pxl_verify.py
python3 -I UOV/analysis/pxl_sensitivity.py
```

Why this remains a **Low / Lead** rather than a confirmed category break:

1. **Thin WXL RAM margin vs. memory-access and single-trial solvability costs.**
   Although Target Quotient + Hashimoto–WXL (`2^142.197`) uses the submission's
   own §4.2 `W_U` model without MS or PXL, its `-0.803`-bit margin below `2^143`
   is erased either by UOV's `+7`-bit `MEM-2D` memory-access penalty (§4.2
   Table 5 and §4.7, over `2^45.96` Macaulay columns) or if single-trial WXL
   solvability falls below `2^(142.1915 - 143) = 57.1%` overall (`< 57.3%`
   conditional on `p_0(256) = 255/256`).
2. **Dependence of two-stage F4 on the Moreno–Socías staircase.** Without MS,
   the unconditional general-support Upper-F4 bound on the `43 x 43` quotient
   core still requires `2^159.23` field operations (`2^166.32` spec gates,
   `k = 3`, `+23.32` bits above `2^143`) at `ω = 2.81`.
3. **Enormous memory and finite-scale validation gap.** Even on `43 x 43`, PXL
   models `2^105.84` bits of dense matrix storage (with omitted polynomial-ring
   constants) and two-stage F4 models `2^91.26` bits of peak coefficient storage
   (excluding trace indices and symbolic preprocessing), with experimental
   validation in [ePrint 2026/3150](https://eprint.iacr.org/2026/3150) reaching
   only `m <= 11`.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py UOV-2
```
