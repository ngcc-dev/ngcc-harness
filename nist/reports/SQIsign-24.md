# SQIsign-24 — Low: KeyGen and Sign quaternion, lattice-reduction, sampling, and parameter-table errata break literal-specification implementations

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification Section 4.1.4 (Algorithm 4.24 SampleFromInterval), Sections 4.3.2–4.3.4 (Algorithms 4.48, 4.68, 4.73, 4.75, 4.77), Section 4.3.3 (Algorithms 4.52, 4.55, 4.59, 4.63), Section 4.6 (Algorithm 4.148 LoopTwo, Algorithm 3.16 / 4.151), Section 4.7 Table 10, Section 5.2 (p_{500.27} hex literal), and Appendix P Table 20 for p324_3, p500_27, and p664_17; all three submitted C trees and NIST KATs use the corrected formulas and constants
Discovery: Moderate
Exploitation: Literal-specification interoperability and KAT-reproducibility failure: live `p324_3` signing KAT switches (8 seeds, vs. `8/8` unmodified control) confirm `0/8` verifying signatures (aborts, `>3 s` hangs, and signing failures) under printed `Alg. 4.68` and `Alg. 4.73`/`4.75` and `5/8` `pk` KAT / `1/8` verify under printed `Alg. 4.148` (`-mu*N`), while Section 5.2's `p_{500.27}` 126-`'f'` hex literal evaluates to a 509-bit composite divisible by `13` (`27*2^504 - 1`); pure-Python sampling and algebraic witnesses additionally show biased `D_mix` sampling (`Alg. 4.24`, TVD `0.06`–`0.17`) and subroutine defects in `Alg. 4.48`, `4.52`, `4.55`, `4.59` (evaluated directly at `t_{01} = 0`), `4.63`, and `4.77` (not run through C signing), while Table 10, Appendix P Table 20, `M_j`, and `Alg. 3.16` prose have no direct interoperability consequence; no forgery, false acceptance, or key recovery against the submitted C implementations
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

## Defect

A systematic line-by-line audit of [SQIsign-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) against
the submitted C implementation (shared byte-for-byte across
`Reference_Implementation`, `Additional_Implementations/broadwell`, and
`Additional_Implementations/arm64`) identified fifteen specification errata
across the KeyGen and Sign paths, lattice-reduction subroutines, interval
sampler, and parameter tables. Every submitted C tree already implements the
corrected formulas and constants, so the NIST KATs are internally consistent;
the live-switched KeyGen/Sign errata (`Alg. 4.68`, `Alg. 4.73`/`4.75`,
`Alg. 4.148`) and Section 5.2's composite `p_{500.27}` hex literal break
independent literal-specification implementations directly, while the
remaining subroutine errata are confirmed by standalone sampling/algebraic
witnesses and the table/prose items carry no direct interoperability
consequence.

### 1. Random interval sampling (§4.1.4)

- **Algorithm 4.24 (`SampleFromInterval`, physical p. 29):** sets
  $n \leftarrow \text{ibz\_bitsize}(m)$ (omitting the $+64$ excess bits stated
  in the prose directly above the box) and loops `until`
  $x < m \cdot \lceil 2^n / m \rceil$. Because
  $m \cdot \lceil 2^n / m \rceil \ge 2^n > x$ holds identically for every
  $n$-bit integer $x \in 0, 2^n)$, the rejection test is a tautology and the
  algorithm returns $a + (x \bmod m)$ directly. For $m = D_{\mathrm{mix}}$,
  this yields exact total variation distances of **$0.1667$** (`p324_3`),
  **$0.1273$** (`p500_27`), and **$0.0551$** (`p664_17`) from uniform, and
  diverges from KAT streams. Submitted
  [`mp.c:1711-1748` (`SQIsign/submission/SQIsign/Reference_Implementation/src/mp/ref/lvlx/mp.c#L1711-L1748`)
  samples `b->bitlen + 64` bits and rejects when `t + bma` exceeds `numbits`
  (bias $\le 2^{-65}$).

### 2. Quaternion and ideal arithmetic (§4.3.2, §4.3.4)

| Algorithm (physical page) | Printed specification | Submitted C implementation | Effect of literal spec |
|---|---|---|---|
| **Alg. 4.48** `GaussGCD` (p. 35) | Lines 8–9: $\kappa, \rho \leftarrow \text{GaussDiv}(\kappa, \rho)$; `return GaussGCD`($\kappa, \rho$) — recurses on `(quotient, remainder)` | `dim2.c:318-323` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/dim2.c#L318-L323`) recurses on `(divisor, remainder)` | Returns non-divisors of wrong norm (`1/200` valid vs `200/200` fixed) |
| **Alg. 4.68** `InertGenToIdealPowTwo` (p. 47) | Line 10: $X \leftarrow t(ys + zy + yz) \bmod 2^e$ | `ideal.c:255-263` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/ideal.c#L255-L263`) computes $s(yt + xz + yz) \bmod 2^e$ | `0/200` valid ideals (`200/200` fixed); breaks `100%` of signatures (`0/8` verifying) |
| **Alg. 4.73** `MulIdealBasis` & **Alg. 4.75** `MulIdealDualReduction` (p. 49) | Writes $(Y_1 - Y_2)/2 \cdot i + (i+j)/2$ and $-(Y_1+Y_2)/2 + \dots + (1+k)/2$, with $B = Y_1 - Y_2 + 1$, $C = 1 - Y_1 - Y_2$ in Alg. 4.75 line 2 | `ideal.c:553-557` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/ideal.c#L553-L557`) puts $Y_2 - Y_1$ and $-(Y_1 + Y_2)$ over denominator 2 (no $+1$ shift) | Since $Y_1, Y_2$ have opposite parity, $B, C$ are even and basis vectors leave $\mathcal{O}_0$ (norm numerator $\equiv 3 \pmod 4$, denominator-4 norms); breaks `100%` of signatures (`0/8` verifying) |
| **Alg. 4.77** `Intersect` (p. 50) | Line 2 reduces `ModO_0(..., N_2)` modulo odd $N_2$ before exact halvings $X_2 / 2$ and $(Y_2 - u^2 - v^2)/2$ (lines 4–5) | `ideal.c:462-484` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/ideal.c#L462-L484`) reduces modulo $2 N_2$ | `747/1000` (`74.7%`) non-integer halvings vs `0/1000` mod $2 N_2$ |

### 3. Lattice-reduction subroutines (§4.3.3)

| Algorithm (physical page) | Printed specification | Submitted C implementation | Effect of literal spec |
|---|---|---|---|
| **Alg. 4.52** `SumOfSquares` (p. 38) | Line 3 returns `|C|, |D|` from `A, B, C, D <- LehmerEEAZ(m, r, 1, M)` | `lehmer_xgcd.c:347-348` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/lll/lehmer_xgcd.c#L347-L348`) returns `|B|, |D|` (`basis.m[0][1]`, `basis.m[1][1]`) | `0/100` primes satisfy $C^2 + D^2 = m$ vs `100/100` for $B^2 + D^2 = m$; breaks `Cornacchia` |
| **Alg. 4.55** `LatReduction2DZ` (p. 39) | Line 4 calls `LehmerSizeReduction(B, D, A, C, 1)` | `lehmer_xgcd.c:292` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/lll/lehmer_xgcd.c#L292`) calls `sizered_lehmer(B, A, D, C, 1)` | Transposes basis coordinates out of the lattice (`0/100` in lattice vs `100/100` fixed) |
| **Alg. 4.59** `LehmerGLZi` (p. 42) | Long-division branch ($\rho \ge 27$): line 10 sets $s_0 \leftarrow \max(s_1 - (\text{Zi\_window} - \text{Zi\_thresh} + 1), 0)$ (`s_1` for $\beta_0$); line 19 updates $B, D$ with $t_{01}$ instead of $t_{10}$ | `gaussian_xgcd.c:124` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/lll/gaussian_xgcd.c#L124`), `:351-360` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/lll/gaussian_xgcd.c#L351-L360`) shifts by `bits_v2` and applies the long-division multiplier to the larger vector | Overshifts $(A, C)$ to $(0, 0)$ when $s_0 \ge \beta_0$; in Alg. 4.58 (`InnerGLZi`, p. 41, lines 2, 11, 20), $t_{01}$ is initialized to $0$ and never modified when `eea = false`, so line 19 becomes a no-op (standalone witness evaluates lines 10 and 19 directly with $t_{01} = 0$ rather than executing full `InnerGLZi`) |
| **Alg. 4.63** `UpdateLDL` (p. 44) | Line 8 sets $U = \begin{pmatrix} t_{11} & -t_{10} \\ -t_{01} & t_{00} \end{pmatrix}$ (transpose of the adjugate) for $d U = [t_{ij}]^{-1}$ | `lll_dim4.c:250-291` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/lll/lll_dim4.c#L250-L291`) uses the true adjugate $\begin{pmatrix} t_{11} & -t_{01} \\ -t_{10} & t_{00} \end{pmatrix}$ | Violates $T'(L'D'L'^t)T'^t = LDL^t$ at block indices $i \in \{0, 1\}$ whenever $t_{01} \ne t_{10}$ |

### 4. Ideal-to-isogeny and kernel-to-ideal (§4.6, §3.4)

- **Algorithm 4.148 (`LoopTwo`, physical p. 89):**
  1. Line 10 sets $d \leftarrow 2^e - 2\mu^2 r_0 - \mu N$ instead of
     $2^e - 2\mu^2 r_0 - \delta N$ (contradicting its own line 11 comment and
     `qlapoty.c:504` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/qlapoty.c#L504`),
     `:540` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/qlapoty.c#L540`)).
     Whenever odd $\mu \not\equiv \delta \pmod 4$ (~50% of odd $\mu$),
     $(k - 1)/2$ flips parity and yields an **even** $d_1$, breaking
     $\text{ModularInverse}(d_1, 2^f)$ in `IdealToIsogeny`.
  2. Line 19 calls `Cornacchia(z)` without an `IsPrime(z)` guard (unlike
     `qlapoty.c:643` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/qlapoty.c#L643`)
     and Algorithm 4.49's precondition `m : Int, prime`).
  3. Line 6 bounds $\mu < \sqrt{2^{e-2}/r_0}$ vs $\sqrt{2^e / r_0}$ at
     `qlapoty.c:524-525` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/qlapoty.c#L524-L525`).
- **Algorithm 3.16 (`KernelDecomposedToIdeal`, p. 21) vs Algorithm 3.23 line 12
  (p. 24) and Algorithm 4.151 (p. 91) (prose/documentation discrepancy):**
  Algorithm 3.16 states $c_1, c_2$ both divisible by $2^{f-e}$, contradicting
  Algorithm 3.23 line 12 (which passes odd-valued
  $(c_1, c_2) = M_{\mathrm{sk}} [1, a_{\mathrm{chl}}]^T$) and Algorithm 4.151
  lines 3–4 (which invert $M = \begin{pmatrix} c_1 & d_1 \\ c_2 & d_2 \end{pmatrix} \bmod 2^e$).
  Algorithm 4.151 line 1 also references $M_j$, which is omitted from the three
  precomputed matrices $M_i, M_{(i+j)/2}, M_{(1+k)/2}$ listed in §4.6.0.1
  (p. 82) and §4.7 (p. 92); C provides `ACTION_J` at
  `id2iso.c:144` (`SQIsign/submission/SQIsign/Reference_Implementation/src/id2iso/ref/lvlx/id2iso.c#L144`)
  (and $M_j = 2 M_{(i+j)/2} - M_i \bmod 2^f$ is uniquely determined, so neither
  item causes an interoperability failure on its own).

### 5. Parameter-table and hex-literal discrepancies (§4.7 Table 10, §5.2, Appendix P Table 20)

- **§5.2 `p_{500.27}` hex literal (physical p. 97):** printed with **126** `'f'`
  hex digits (`0x1afff...fff`), which evaluates to $27 \cdot 2^{504} - 1$ — a
  **509-bit composite divisible by 13** — instead of the 125 `'f'` digits
  defining the true 505-bit prime $27 \cdot 2^{500} - 1$ in
  `p500_27/include/quaternion_constants.h:12` (`SQIsign/submission/SQIsign/Reference_Implementation/src/precomp/ref/p500_27/include/quaternion_constants.h#L12`).
- **§4.7 Table 10 (physical p. 95; documentation/table errata without direct
  interoperability impact):**
  - `BitLenSkChall` prints `463 / 641 / 805` — evaluating $\lambda + \log_2(p) + 2\log_2(\text{EIBox})$
    with $\lambda = 128$ hardcoded at Levels III and V (`64` and `128` bits too
    small; the formula gives `463 / 705 / 933` using Table 10's $L = 326, 504, 668$,
    or `463 / 706 / 934` using $\lceil \log_2 p \rceil$).
  - `BitLenDegMix` prints `582 / 888 / 1180` vs `QUAT_degree_norm_bits` =
    `582 / 889 / 1181`, and `BitLenNormEqInput2DLat` prints `163 / 252 / 334`
    vs `QUAT_SQRT_P_BITS` = `163 / 253 / 335` (mixing $\lceil \log_2 p \rceil$
    at Level I with $\lfloor \log_2 p \rfloor$ at Levels III and V).
  - `TORSION_2POWER_BYTES` prints `83` ($\lceil 664 / 8 \rceil$) at Level V vs
    `84` ($\lceil 665 / 8 \rceil$, the byte width of $2^{664}$) at
    `p664_17/include/torsion_constants.h:2` (`SQIsign/submission/SQIsign/Reference_Implementation/src/precomp/ref/p664_17/include/torsion_constants.h#L2`);
    `TORSION_2POWER_BYTES` is never referenced in any C file, so this table
    discrepancy has no interoperability consequence.
- **Appendix P Table 20 (physical p. 130; non-shipped alternate primes):**
  alternate parameter $p_{448.3} = 3 \cdot 2^{448} - 1$ is a **450-bit
  composite divisible by 131**, yet Table 20 lists $\log p = 460$, `Public key
  = 117`, and `Signature = 286` — matching the 460-bit prime
  $p_{458.3} = 3 \cdot 2^{458} - 1$ (so `p_{448.3}` is almost certainly a typo
  for `p_{458.3}`). In the same table, $p_{607.1} = 2^{607} - 1$ prints an odd
  signature size of `373` bytes (Chapter 6's even formula
  $2\lceil 607/8 \rceil + 4\lceil 371/8 \rceil + 32 + 2$ gives `374` bytes).

## Evidence

The standalone reproducer pins [SQIsign-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) and 14 C
source and constant headers (confirmed byte-identical across
`Reference_Implementation`, `broadwell`, and `arm64`), checks `pdftotext`
anchors for every item above, runs deterministic table/TVD audits and
pure-Python algebraic witnesses for Algorithms 4.24, 4.48, 4.52, 4.55, 4.59,
4.63, 4.68, 4.73/4.75, and 4.77, and builds clean-checkout `p324_3` reference
libraries in a temporary directory to run live NIST KAT switches (8 seeds,
verified against the unmodified verifier and KAT manifest):

| `p324_3` KAT mode (8 seeds) | KeyGen `pk` KAT | Sign ok | Verify (unmodified) | Failure breakdown |
|---|---:|---:|---:|---|
| Unmodified control (`mask=0`) | `8/8` | `8/8` | `8/8` | None (`8/8` `sm` KAT matches) |
| Printed Alg. 4.68 (`X <- t(ys+zy+yz)`) | `8/8` | `0/8` | `0/8` | `3` `SIGABRT`, `1` hang (`>3s`), `4` sign failure |
| Printed Alg. 4.73 (`Y_1 - Y_2 + 1`, `1 - Y_1 - Y_2`) | `8/8` | `0/8` | `0/8` | `5` `SIGABRT`, `1` hang (`>3s`), `2` sign failure |
| Printed Alg. 4.148 (`d <- 2^e - 2*mu^2*r_0 - mu*N`) | `5/8` | `1/8` | `1/8` | Even $d_1$ whenever $\mu \not\equiv \delta \pmod 4$ |

## Classification and limits

Low / Confirmed / Design: normative specification errata across KeyGen, Sign,
and parameter definitions that prevent independent literal-spec
implementations from interoperating or reproducing NIST KATs, matching the
class and precedent of [SQIsign-9](/nist/reports/SQIsign-9.html) and
[SQIsign-18](/nist/reports/SQIsign-18.html) (both Low / Confirmed / Design).

- The Low rating rests specifically on the live-switched KeyGen/Sign failures
  (`Alg. 4.68`, `Alg. 4.73`/`4.75`, and `Alg. 4.148`) and Section 5.2's
  composite `p_{500.27}` hex literal (alongside `Alg. 4.24`'s biased
  `SampleFromInterval` rejection test).
- `Alg. 4.48`, `Alg. 4.52`, `Alg. 4.55`, `Alg. 4.59`, `Alg. 4.63`, and
  `Alg. 4.77` are verified via standalone pure-Python algebraic witnesses
  rather than end-to-end C signing runs (and the `Alg. 4.59` witness evaluates
  lines 10 and 19 directly with $t_{01} = 0$ from `Alg. 4.58`'s `eea = false`
  branch rather than executing full `InnerGLZi`).
- The Table 10 discrepancies (`TORSION_2POWER_BYTES` is unused in C), Appendix
  P Table 20 (`p_{448.3}` likely a typo for `p_{458.3}`, and `p_{607.1}` `373`
  B), unlisted `M_j`, and `Alg. 3.16` divisibility prose have no direct
  interoperability consequence.
- All three submitted C trees (`Reference_Implementation`, `broadwell`, and
  `arm64`) and the NIST KATs already use the corrected formulas and prime
  constants. No forgery, false acceptance, or key-recovery attack against the
  submitted implementations follows.

**Remediation (Local):** align Algorithms 4.24, 4.48, 4.52, 4.55, 4.59, 4.63,
4.68, 4.73, 4.75, 4.77, 4.148, 3.16, and 4.151 with the reference C formulas;
include $M_j$ (or its relation $2 M_{(i+j)/2} - M_i \bmod 2^f$) in §4.6.0.1 /
§4.7; remove the extra `'f'` digit from $p_{500.27}$ in §5.2; correct Table 10's
`BitLenSkChall`, bit-length rounding, and `TORSION_2POWER_BYTES` entries; and
correct `p_{448.3}` to `p_{458.3}` (or remove it) and the `373`-byte entry for
$p_{607.1}$ in Appendix P Table 20.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_24.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-24
```
