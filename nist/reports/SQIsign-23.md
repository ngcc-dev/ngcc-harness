# SQIsign-23 — Low: unverified subexponential quantum EndRing proposal estimates SQIsign below category targets in idealized G-cost

Severity: Low
Status: Lead
Layer: Design
Affected: On-Ramp Round 3 p324_3, p500_27, and p664_17 quantum key-recovery security claims
Discovery: Hard
Exploitation: Unreviewed AI-generated quantum algorithm and non-rigorous concrete gate-count model (`2^73` to `2^91` gates on `2^42` to `2^58` logical qubits in idealized G-cost; depth-`2^64` DW-cost exceeds AES at Category 1 and depth `2^40` is untreated); no human proof verification, no compiled circuit, and no quantum execution
Remediation: Architectural
Credit: Subexponential quantum EndRing algorithm, Theorem F, and SQIsign Round 3 concrete estimate by Anthropic (hexagon:2612.05516v1, AI-generated with no human verification at publication); independent review, SQIsign-spec comparison, Estimate B partial recomputation and sensitivity audit, and Theorem F Section 8 quaternion-lattice consistency check by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22

On 21 December 2026, Anthropic posted a 157-page preprint on Hexagon
([hexagon:2612.05516v1](https://hexagonmath.org/2612.05516v1),
[PDF](https://hexagonmath.org/pdf/2612.05516v1), SHA-256
`4ae38b4a803ad335e2f7d753da94dae0bc70016abf5356bb7f50f14f68de52e9`) proposing
the first subexponential quantum algorithm for the supersingular endomorphism
ring problem (`EndRing`) without QRAM, together with concrete key-recovery
resource estimates (`Estimate B`) targeting all three pinned On-Ramp Round 3
SQIsign primes (`p324_3`, `p500_27`, and `p664_17`).

**Verification status at publication.** Hexagon explicitly marks the preprint
as **`Primarily AI-generated text`** with **`Human understanding: no parts`**
(*"None of this contribution has been checked and understood by any human"*).
Because the 157-page proof has not yet been independently verified by human
mathematicians and `Estimate B` relies on multiple explicitly unproved
circuit, filter, and heuristic inputs (Table 6 of the paper), this report
records the proposal as a **Low / Lead** rather than an established category
break.

## Summary of claims against SQIsign Round 3

SQIsign's pinned [specification](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (§8.2.1, physical
pp. 106–110) selects `p324_3 = 3 * 2^324 - 1` (326 bits, NIST Category 1),
`p500_27 = 27 * 2^500 - 1` (505 bits, Category 3), and
`p664_17 = 17 * 2^664 - 1` (669 bits, Category 5) under the assumption that
quantum `EndRing` requires exponential work: `p^(1/4)` under Biasse–Jao–Sankar
(`[BJS14]`, polynomial qubits), or an optimistic ideal-oracle claw-finding
query bound `O(p^(2/9))` (`2^72.2`, `2^112`, and `2^148.4` queries; Remark
8.2.2).

The preprint makes four main claims relevant to SQIsign and related
isogeny-based schemes:

1. **Asymptotic quantum `EndRing` (Theorems A, D, and E):** Conditional on the
   generalized Riemann hypothesis for Rankin–Selberg `L`-functions
   `L(s, g x gbar')` of weight-2 holomorphic newforms (treating Dirichlet and
   Dedekind GRH as proved via the late-2026 Lean formalizations `[AC26]` and
   `[AAC26]`), Algorithm 6.2 computes a basis of `End(A)` in the quantum
   circuit model without QRAM using `L_p[1/2, sqrt(3/8)]` (`~ L_p[1/2, 0.612]`)
   logical Clifford+T gates and `L_p[1/2, 1/sqrt(6)]` (`~ L_p[1/2, 0.408]`)
   logical qubits, via abelian varieties of dimension at most 8. Theorem D
   specializes the level-2 theta-coordinate variant to primes
   `p = c0 * 2^f - 1` with small odd `c0` that are squares modulo 3 or 7.
   Independent parsing of `QUATALG_PINFTY` and `TORSION_EVEN_POWER` across all
   three submitted C trees (`Reference_Implementation`, `broadwell`, and
   `arm64`) confirms that all three SQIsign Round 3 primes satisfy Theorem D's
   exact hypotheses: all three are probable primes with `p == 7 (mod 8)`
   (`D = 1`, `j(E_0) = 1728`), and `p324_3 == 2 (mod 7)` (`D' = 7`),
   `p500_27 == 2 (mod 7)` (`D' = 7`), and `p664_17 == 1 (mod 3)` (`D' = 3`).
2. **Concrete SQIsign Round 3 estimate (`Estimate B`, §15):** Under the G-cost
   model (all-to-all qubit connectivity, free idle qubits, 1 Toffoli = 22
   Clifford+T gates), the counted circuit estimates `2^73`, `2^83`, and `2^91`
   logical gates (`+-5` in the exponents; roughly `2^69`, `2^79`, `2^87`
   Toffoli gates) on `2^42`, `2^51`, and `2^58` logical qubits (or `2^38`,
   `2^46`, `2^52` qubits at under `2x` gates) at unbounded depth and at
   `MAXDEPTH = 2^96`. At `MAXDEPTH = 2^64` with log-depth adders, the paper
   estimates `2^74`, `2^91`, and `2^108` gates on `2^42`, `2^58`, and `2^74`
   qubits. Extrapolating `Estimate B` to match unbounded AES key search yields
   primes of roughly **510 bits** (Cat 1), **1290 bits** (Cat 3), and
   **over 2048 bits** (Cat 5).
3. **Unconditional classical `EndRing` from one inert endomorphism (Theorem F,
   §8.4):** Given one efficient non-scalar endomorphism `beta` of `A` such
   that `p` is inert in `Q(beta)` (even valuation of `p` in `disc(beta)`), a
   classical probabilistic polynomial-time algorithm recovers `End(A)` (without
   Rankin–Selberg GRH, and for `p != 1 mod 8` without Dirichlet GRH). While
   honest SQIsign public keys do not publish an orientation, Theorem F turns
   **two SQIsign transcripts with a reused commitment and distinct
   challenges** (which yield an efficient non-scalar endomorphism `beta`) into
   classical polynomial-time key recovery whenever `p` is inert in `Q(beta)`.
   (Outside SQIsign, it breaks SCALLOP, PEARL-SCALLOP, and Houben 2025
   classically in polynomial time, while leaving CSIDH unaffected because `p`
   ramifies in `Q(sqrt(-p))`.)
4. **Classical prime-degree isogeny enumeration (Theorem C, §5 and §21):**
   Computes efficient representations of all `ell + 1` degree-`ell` isogenies
   from a maximal curve in classical expected time `ell * poly(log p)` (used
   to build the Step-2 Brandt-operator lists).

## Audit of Estimate B and architectural sensitivity

Evaluating Section 15.1–15.2 Equation (15.1) directly from the paper's Table 4
parameters independently recomputes all nine `G_it` entries, all four dominant
Step-2 component rows (`iterations`, `circuits K`, `lists`, and `searches`,
whose top three account for `84.1%`, `97.6%`, and `98.8%` of total gates vs
the paper's `84%`, `98%`, and `99%`), and the first-run list-width formula
`200 * b_p * y_1` (`41.49`, `50.62`, `57.53` vs `41.5`, `50.6`, `57.5`) within
`0.06` bits. The final expected totals (`73.33`, `83.12`, `91.12` vs `73.3`,
`83.1`, `91.1`) are a **partial recomputation**: they combine those four
recomputed Step-2 rows with the five remaining non-dominant rows
(`eigenvalues/Add`, `Step 3`, `Steps 4 & 6`, `Step 5`, and `Step 7`) and the
`inverse of the probability of success` factor imported directly from Table 5.
Similarly, the `MAXDEPTH = 2^64` gate and DW-cost rows below use the
paper-supplied Section 15.2 re-tuned widths (`42`, `58`, `74`) and gate counts
(`74`, `91`, `108`) rather than an independent depth-bounded circuit
re-optimization.

All values below are base-2 logarithms:

| Metric / cost convention | `p324_3` (326 b) | `p500_27` (505 b) | `p664_17` (669 b) |
|---|---:|---:|---:|
| Leading `L_p[1/2, sqrt(3/8)]` / `L_p[1/2, 1/sqrt(6)]` | 30.90 / 20.60 | 40.00 / 26.66 | 47.10 / 31.40 |
| `Estimate B` G-cost (unbounded & `MAXDEPTH = 2^96`) | **73.33** | **83.12** | **91.12** |
| `Estimate B` logical qubits `W` (`200 * b_p * y_1`) | 41.49 | 50.62 | 57.53 |
| AES key search G-cost (unbounded / `MAXDEPTH = 2^96`) | 83.4 / 83.0 | 115.6 / 126.0 | 148.0 / 190.0 |
| `Estimate B` with restored `2^35` Sobolev factor in `r*` | 73.36 (+0.03) | 83.14 (+0.02) | 91.14 (+0.02) |
| `Estimate B` + Thm 31.6 filter (`+1.3`) + upper `+5` | 79.63 | 89.42 | 97.42 |
| `MAXDEPTH = 2^64` G-cost vs NIST gate threshold | **74** vs 93 | **91** vs 157 | **108** vs 221 |
| `MAXDEPTH = 2^64` DW-cost (`depth * width`) vs AES | **106** vs 97 (+9) | **122** vs 161 | **138** vs 225 |
| `MAXDEPTH = 2^40` | not treated | not treated | not treated |
| Illustrative 2D-mesh `G * sqrt(W)` (unbounded) | 94.08 (+10.7) | 108.43 (-7.2) | 119.89 (-28.1) |
| Biasse–Jao–Sankar `[BJS14]` (polynomial qubits) | 116 | 163 | 205 |

Three structural observations follow from these sensitivity checks:

- **Sobolev `r*` sensitivity is negligible, whereas width and depth are
  decisive at Category 1.** Restoring the omitted `||Delta^2 V||^2 ~ 2^35`
  Sobolev factor in `r*` (§16.1, p. 68) adds only `0.02–0.03` bits to
  `Estimate B`. Even adding both the paper's `+1.3`-bit Theorem 31.6
  modified-filter cost and the full `+5`-bit uncertainty band leaves all three
  unbounded G-cost totals (`79.63`, `89.42`, `97.42`) below AES (`83.4`,
  `115.6`, `148.0`). By contrast, under **DW-cost** (`depth * width`) at
  `MAXDEPTH = 2^64`, Category 1 (`2^106`) is **9 bits above** AES-128
  (`2^97`), while Categories 3 and 5 (`2^122` and `2^138`) remain 39 and 87
  bits below AES (`2^161` and `2^225`).
- **Sharp asymptotic contrast with [SQIsign-4](/nist/reports/SQIsign-4.html).** In
  `SQIsign-4`'s classical `p^(1/3+o(1))` attack, charging `O(m^(1/2))`
  2D-mesh access latency on `m = p^(1/3)` storage pushes time complexity back
  to exponential `p^(1/2+o(1))`. Here, even charging a full `sqrt(W)` 2D-mesh
  factor on every gate gives `L_p[1/2, sqrt(3/8) + 1/(2*sqrt(6))] =
  L_p[1/2, sqrt(2/3)] ~ L_p[1/2, 0.8165]` (and even full unbounded space-time
  `G * W` is `L_p[1/2, 5/(2*sqrt(6))]`), which remains **asymptotically
  subexponential** and still keeps Categories 3 and 5 (`108.4` and `119.9`)
  below AES-192 and AES-256 under `G * sqrt(W)`.
- **Large concrete-to-asymptotic gap.** Comparing `Estimate B` against the
  leading `L_p[1/2, sqrt(3/8)]` term (`30.90`, `40.00`, `47.10`) shows a
  `42.4–44.0`-bit concrete overhead factor (and `20.9–26.1` bits above
  `L_p[1/2, 1/sqrt(6)]` in qubits), reflecting why the counted circuit relies
  heavily on unproved concrete optimizations relative to Theorem D.

## Example-based algebraic consistency check of Theorem F's Section 8 core

Although verifying the full 157-page quantum proof is outside the scope of an
automated check, we ran an example-based quaternion-lattice algebraic
consistency check over `B_{p,infty}` for the classical orientation-descent
formulas of Section 8 (which underlie both Step 7 of Algorithm 6.2 and
Theorem F):

- **Lemmas 8.3 and 8.4 (dimension-8 skew-matrix identities):** For three
  small supersingular primes `p in {23, 47, 71}` (including miniature
  SQIsign-shaped primes `23 = 3 * 2^3 - 1` and `47 = 3 * 2^4 - 1`, `D = 1`),
  solving the Step-2 norm equation `n * b^2 + p * (y . y) = D * N^2` and
  forming the `8 x 8` quaternion matrices `J = J(b * nu, [y])` and
  `J' = J(0, [y'])` satisfies the stated algebraic identities verbatim:
  `J^dag = -J`, `(J')^dag = -J'`, `J^2 = -D * N^2 * I_8`,
  `J*J' + J'*J = -2*p * I_8`, `J'_{11} = 0`, `(J'*J)_{11} = -p`, and scalar
  tangent action `dJ = b * d(nu) * I_8`.
- **Proposition 8.5 (dual-lattice inclusion in a quaternion-lattice model):**
  Proposition 8.5 proves the dual-lattice inclusion
  `(M^+)^# <= (2*D)^(-1) * M^+` and bounded-degree generation (polarized
  degree `<= 4 * g^2 * D^2`), not a universal determinant identity. In an
  example-based `g = 2`, `D = 1` quaternion-lattice model at five small primes
  `p in {11, 19, 23, 47, 71}` (modeling the descended sublattice
  `M_U^+ = {w in O_0^2 : J * w = N * w * J_0}` with scaled Gram form
  `<w_1, w_2>_U = <w_1, w_2> / N`, without geometrically constructing or
  verifying the polarized abelian-surface quotient), the matched-tangent
  lattice (`dJ_U = +dJ_0`) satisfies `(M_U^+)^# <= (1/2) * M_U^+` (`2 * G^(-1)`
  is integral) with observed Gram determinant `16` (`p`-free across all five
  examples). By contrast, flipping the sign (`dJ_U = -dJ_0`) violates the
  `(2*D)^(-1)` inclusion (denominators of `2 * G^(-1)` divisible by `p`,
  determinant `16 * p^4`: `234,256` through `406,586,896`), and the non-scalar
  signature-`(1,1)` control `[[0, -1], [1, 0]]` on `E_0^2` yields determinant
  `16 * p^2` as noted on p. 34 of the paper.

This example-based check tests only the symbolic quaternion-lattice algebra of
Section 8 at small primes; it does **not** construct the polarized geometric
quotient, verify Theorem F's saturation/theta-model steps, verify the 157-page
quantum Brandt-filter or discretization proofs (Sections 7, 11–14, 17–33), or
validate the counted circuits of `Estimate B`.

## Major unresolved gaps and limitations

1. **Zero human proof verification:** The 157-page paper carries Hexagon's
   `"Human understanding: no parts"` tag. Subtle defects anywhere in the
   8-dimensional level-2 theta arithmetic (§§19–23), Rankin–Selberg commutator
   trace (§28), binary-quadratic-form Sobolev discretization (§29), or
   approximate singular-vector amplification error composition (§§12, 30–32)
   could invalidate either the asymptotic bound or its exponent.
2. **Explicitly non-rigorous `Estimate B` (Section 1.4 and Table 6):** The
   paper notes that *"Estimate B is not rigorous and not covered by Theorem E"*
   and differs from Theorem D in every step:
   - Correctness of the counted arithmetic circuits (§§16.3–16.4, including
     the `B_ell` Gauss-sum/Eisenstein-`G_1` list circuit and `G^flat V^flat`
     filter circuit) is **not proved**.
   - Step-2 composite-degree runs (`N` from `p^0.14` to `p^0.99`) lie
     **outside Corollary 30.15's proved range**, taking `mu`, `mu'`, and
     `omega` from Dickman/Buchstab heuristic models.
   - The eigenvalue filter degree `k` lies **outside Theorem 28.12's proved
     range in all runs** (§16.1 drops `log N` and commutator constants using an
     independent-eigenvalue heuristic; the modified Theorem 31.6 filter still
     needs an unproved `(Divisors)` hypothesis in §31.4 and adds `1.2–1.3` bits).
   - Consecutive-step errors are assumed orthogonal without proof, no circuits
     are compiled or simulated, and the stated exponent uncertainty is `+-5`.
3. **Massive logical width and idealized G-cost:** `2^42`–`2^58` logical
   qubits (`2^42`–`2^74` at `MAXDEPTH = 2^64`) under free all-to-all
   connectivity and zero idle-qubit or surface-code routing overhead contrasts
   sharply with AES Grover (`~3,000–6,700` logical qubits). At
   `MAXDEPTH = 2^64`, DW-cost already reverses Category 1 (`2^106` vs `2^97`),
   and NIST's strictest tier **`MAXDEPTH = 2^40` is not analyzed at all**.
4. **Unproved analytic hypothesis:** Theorems A, D, and E remain conditional on
   GRH for Rankin–Selberg `L`-functions of weight-2 holomorphic newforms.

## Classification and reproduction

This is rated **Low / Lead** under the project's classification policy
(matching our concrete-margin `Lead` reports such as [SQIsign-4](/nist/reports/SQIsign-4.html),
where unresolved modeling and verification gaps prevent declaring a category
break). The potential impact is architectural and far stronger than
`SQIsign-4` if the asymptotic theorem holds up, because subexponential
`L_p[1/2, sqrt(3/8)]` scaling would force `log p` to grow as `Omega~(lambda^2)`
even under 2D-mesh latency. **Upgrade criterion:** independent human
verification of Theorem A/D/E and compiled or rigorously substantiated
concrete circuits under NIST's `MAXDEPTH` categories would justify escalating
this finding directly to **High** (with remaining width/depth gaps) or
**Critical** (if below-category key recovery is established under NIST's
evaluation criteria).

Run the offline verification check with:

```sh
python3 SQIsign/reproduce_sqisign_23.py
```

The script verifies the pinned specification and NIST call hashes, §8.2.1
quantum-baseline anchors, three-tree C prime pins and Theorem D hypotheses,
Equation (15.1) recomputation of Table 4's nine `G_it` values and Table 5's
four Step-2 rows (with partial recomputation of the totals combining the five
remaining Table 5 rows and success factor, plus sensitivity comparisons using
Section 15.2's paper-supplied `MAXDEPTH = 2^64` widths), the example-based
quaternion-lattice consistency checks for Section 8 (Lemmas 8.3–8.4 and
Proposition 8.5's `(2*D)^(-1)` dual-lattice inclusion), and the registered
external-source metadata (pass `--paper-pdf PATH` to also SHA-256-verify and
anchor-check a local copy of the 157-page Hexagon PDF).

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-23
```
