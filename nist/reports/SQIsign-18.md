# SQIsign-18 — Low: Section 4.5 HD errata and three-caller DimTwoKaniIsogeny / c_2 inconsistency break literal-specification Verify and block a single-site E4 fix

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification Section 4.5 (Algorithms 4.118, 4.119 lines 14–21, 4.131 line 35, and 4.128 lines 8–9), Section 4.6 (Algorithm 4.150 lines 2–7, 13 and Appendix A.1.2 Eq. 28), and Section 3.4 (Algorithms 3.20, 3.21 line 12, and 3.24 line 12) for p324_3, p500_27, and p664_17; submitted C implementations and KATs use internally consistent formulas
Discovery: Moderate
Exploitation: Literal-specification interoperability failure: implementing any one of the four printed Section 4.5 errata (E1–E4) causes a verifier to reject 100% of honest signatures across all three parameter sets (and by specification reading E1–E3 also affect KeyGen and Sign via shared `DimTwoKaniIsogeny`); under printed Alg. 4.128, Alg. 4.150 (KeyGen) and Alg. 3.21 (Sign) agree and only Alg. 3.24 (Verify) fails, whereas switching Alg. 4.128 alone to C's `splitting.c` order breaks literal Alg. 4.150 and Alg. 3.21 on 100% of hybrid KeyGen/Sign runs (`0/8`, `0/4`, `0/2`) because the two `c_2`-omitting callers conflict with Alg. 3.20's `E_3`-first contract; no false acceptance, forgery, or key recovery
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (four Section 4.5 verification errata, upstream SQISign/the-sqisign#36); independent verification and three-caller DimTwoKaniIsogeny / c_2 inconsistency analysis and all-level hybrid KeyGen/Sign witnesses by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

Bhabani Sankar Das reported the four Section 4.5 verification errata on
18 December 2026 (also filed upstream as
[SQISign/the-sqisign#36](https://github.com/SQISign/the-sqisign/issues/36)).
Follow-up end-to-end protocol review on 23 December 2026 further identified a
three-caller `DimTwoKaniIsogeny` / `c_2` factor-ordering inconsistency
spanning `IdealToIsogeny` (KeyGen/Commit/Sign), `HDResponse` (Sign), and
`SQIsign.Verify` relative to Algorithm 3.20. Independent specification-text
checks, curve-geometry verification, all-level NIST KAT verifier witnesses,
and hybrid single-site E4 KeyGen/Sign witnesses confirm every item below.

## Defect

### Part 1: Four printed Section 4.5 verification errata (E1–E4)

[Section 4.5](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) is the specification's sole description of the
dimension-2 $(2^e, 2^e)$-isogeny chain invoked by `SQIsign.Verify`
(Algorithm 3.24 line 12, physical page 24: `DimTwoKaniIsogeny`, Algorithm 4.133
$\to$ 4.132 $\to$ 4.131 / 4.119 / 4.118 and Algorithm 4.128). Four printed
steps in this chain contradict the reference C implementation (shared verbatim
by the `Reference_Implementation`, `broadwell`, and `arm64` trees):

| Erratum | Specification (physical page) | Printed text | Submitted C implementation |
|---|---|---|---|
| **E1** | Alg. 4.118 `CoSymElem`, all 6 cases (p. 73) | Defines $t_2 \leftarrow i \cdot s_2 = i(x^2 + z^2)$ and $n_2 \leftarrow i \cdot m_2 = i \cdot 2xz$, then puts $\pm t_2$ on the diagonal and $\pm n_2$ off-diagonal in the $i$-scaled matrix | Exposes $r_1 = x^2 + z^2$, $r_2 = 2xz$, and places $\pm i r_2$ on the diagonal (`g3.s00`) and $\pm i r_1$ off-diagonal (`g3.s01`, `g3.s10`) at `gluing.c:280` (`SQIsign/submission/SQIsign/Reference_Implementation/src/hd/ref/lvlx/gluing.c#L280`) |
| **E2** | Alg. 4.119 `ThetaChangeOfCoordinates`, lines 14–21 (p. 74) | Builds rows 2 and 3 of $M$ (`M_{2,j}`, `M_{3,j}`) using $G^2$ (the second matrix returned by `CoSymElem(K'_{1,1}, K'_{2,1})`) | Builds the third and fourth rows (`M->m[2]`, `M->m[3]`) using `Basis_1.g1` ($G^1$) at `gluing.c:353` (`SQIsign/submission/SQIsign/Reference_Implementation/src/hd/ref/lvlx/gluing.c#L353`) |
| **E3** | Alg. 4.131 `FirstIsogeny`, line 35 (p. 80) | Places `orders[k] <- orders[k] - 1` inside the `for m from 1 up to k` loop, decrementing only `orders[k]` $k$ times and leaving `orders[0..k-1]` unchanged | Decrements each entry once (`--todo[0]` and `--todo[j]` for $j = 1 \dots \text{current}-1$) at `gluing.c:697` (`SQIsign/submission/SQIsign/Reference_Implementation/src/hd/ref/lvlx/gluing.c#L697`) and `gluing.c:713` (`SQIsign/submission/SQIsign/Reference_Implementation/src/hd/ref/lvlx/gluing.c#L713`), matching Alg. 4.132 line 23 (p. 81) |
| **E4** | Alg. 4.128 `Dim2StructToECCurves`, lines 8–9 (p. 78), with Alg. 3.24 line 12 (p. 24) | Returns `E1 <- ThetaToMontgomery(a', b')` and `E2 <- ThetaToMontgomery(a', c')`, and Alg. 3.24 line 12 binds the first output curve to $E'_{\mathrm{com}}$ for challenge hashing | Maps $(x : z) = (a' : c')$ to `P1` (`codomain.E1`) and $(x : y) = (a' : b')$ to `P2` (`codomain.E2`) at `splitting.c:35` (`SQIsign/submission/SQIsign/Reference_Implementation/src/hd/ref/lvlx/splitting.c#L35`), then copies `codomain.E1` to `E_com` at `verify.c:163` (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/verify.c#L163`) |

Erratum **E1** is algebraically inconsistent on its own terms, independent of
any SQIsign code: in case 1 ($x_P = z_P$), the product of the translations for
$[2]P$ and $[2]Q$,
$$\begin{pmatrix} 0 & \lambda \\ \lambda & 0 \end{pmatrix} \begin{pmatrix} s_2 & -m_2 \\ m_2 & -s_2 \end{pmatrix} = \lambda \begin{pmatrix} m_2 & -s_2 \\ s_2 & -m_2 \end{pmatrix},$$
requires $m_2 = 2xz$ on the diagonal and $s_2 = x^2 + z^2$ off-diagonal. As
printed, the $i$-scaled matrix is simply proportional to $g_Q$ in cases 1–2.

By specification reading, `DimTwoKaniIsogeny` (and thus errata **E1–E3** in
Algorithms 4.118, 4.119, and 4.131) is also invoked on the keygen and signing
paths by `IdealToIsogeny` (Alg. 4.150, which feeds KeyGen, Commit, and
`HDResponse`) and `HDResponse` (Alg. 3.21 line 12, p. 23), so a key generator
or signer written literally from Section 4.5 is affected by E1–E3 as well (the
E1–E4 runtime switches below test Verify directly).

### Part 2: Three-caller `DimTwoKaniIsogeny` / `c_2` factor-ordering inconsistency

Under the **printed** Algorithm 4.128 (`E1 = (a':b')`, `E2 = (a':c')`),
Algorithm 4.150 (KeyGen/Commit/`HDResponse`) and Algorithm 3.21 (`HDResponse`)
actually agree, and **only Algorithm 3.24 (`SQIsign.Verify`) fails (E4)**.
However, fixing E4 solely by swapping Algorithm 4.128 to match C's
`splitting.c` (`E1 = (a':c')`, `E2 = (a':b')`) creates a hybrid configuration
that breaks literal Algorithm 4.150 and Algorithm 3.21 on 100% of runs,
because the three protocol callers of `DimTwoKaniIsogeny` apply incompatible
kernel scalings and output bindings relative to Algorithm 3.20 (physical p. 22,
which specifies returning `(E_3, E_4)` with $E_3$ the degree-$q$ codomain and
$E_4$ the degree-$(2^e - q)$ codomain):

- **KeyGen / Commit / `HDResponse` ideal translation — Algorithm 4.150
  (`IdealToIsogeny`, physical p. 91, lines 2–7, 13) and Appendix A.1.2 Eq. (28)
  (p. 124):** using un-conjugated $\theta = \beta_2 \overline{\beta_1} / N$
  (Algorithm 4.149 line 19, p. 90), line 5 computes
  $c_2 = \nu_1(1 - \nu_2 \cdot 2^{f-2}) \bmod 2^f$ and line 7 scales $Q_0$ by
  $c_2$ while scaling $P_0$ by $\nu_1$. The extra $2^{f-2}$-torsion shift in
  $c_2$ alters the codomain 4-torsion symplectic basis and places $E_I = E_3$
  on the $(a':b')$ splitting factor, while line 13 reads $E_I$ from the
  **first** output curve `E1` (matching Algorithm 3.20's `E_3`-first contract
  under printed Alg. 4.128).
- **Signing — Algorithm 3.21 (`HDResponse`, physical p. 23, lines 9–12):**
  scales both $P'_{\mathrm{aux}}$ and $Q'_{\mathrm{aux}}$ uniformly by
  $q_{\mathrm{inv}}$ (**omitting $c_2$**), which flips the splitting factors
  and places $E_3 = E_{\mathrm{chl}}$ on $(a':c')$ and $E_4 = E_{\mathrm{aux}}$
  on $(a':b')$. Line 12 then binds the outputs as `E_aux, E_chl` (`E_4` before
  `E_3`, reversed relative to Algorithm 3.20). Under printed Algorithm 4.128,
  these two deviations cancel out so Algorithm 3.21 happens to receive the
  right curves while violating Algorithm 3.20's `E_3`-first order.
- **Verification — Algorithm 3.24 (`SQIsign.Verify`, physical p. 24, line 12):**
  also **omits $c_2$**, placing $E_3 = E'_{\mathrm{com}}$ on $(a':c')$, and
  obeys Algorithm 3.20 by binding `E'_com` to the **first** output curve `E1`.

Consequently, no single `Alg. 4.128` factor assignment satisfies all three
printed callers simultaneously:

| `Alg. 4.128` convention | `Alg. 4.150` (with $c_2$, reads `E1`) | `Alg. 3.21` line 12 (no $c_2$, reads `E_aux, E_chl`) | `Alg. 3.24` line 12 (no $c_2$, reads `E'_com = E1`) |
|---|---|---|---|
| **Printed Alg. 4.128:** `E1=(a':b')`, `E2=(a':c')` | Matches ($E_I$ on $(a':b')$) | Matches ($E_{\mathrm{aux}}$ on $(a':b')$, $E_{\mathrm{chl}}$ on $(a':c')$, canceling reversed order) | **FAILS 100%** ($E'_{\mathrm{com}}$ is on $(a':c') = E_2$; E4) |
| **Hybrid single-site E4 switch (C `splitting.c`):** `E1=(a':c')`, `E2=(a':b')` | **FAILS 100%** ($E_I$ is on $(a':b') = E_2$; removing $c_2$ moves $E_I$ to `E1`) | **FAILS 100%** ($E_{\mathrm{chl}}$ is on `E1` and $E_{\mathrm{aux}}$ is on `E2`) | Matches ($E'_{\mathrm{com}}$ on $(a':c')$) |

Narrowing the specification patch to **only Algorithm 3.24 line 12** (binding
`E, E'_com` so Verify takes the second curve under printed Algorithm 4.128)
would make literal KeyGen, Sign, and Verify agree without modifying Algorithm
4.128, 4.150, or 3.21, but leaves both $c_2$-omitting callers (`Alg. 3.21` and
`Alg. 3.24`) contradicting Algorithm 3.20's documented `(E_3, E_4)` order
($E_3$ = degree-$q$ codomain, $E_4$ = degree-$(2^e - q)$ codomain).

The submitted C implementation (byte-identical across `Reference_Implementation`,
`broadwell`, and `arm64`) avoids the inconsistency by deviating from the printed
pseudocode at all three call sites:
1. `qlapoty.c:825` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/qlapoty.c#L825`)
   conjugates $\theta$, and
   `dim2id2iso.c:50-98` (`SQIsign/submission/SQIsign/Reference_Implementation/src/id2iso/ref/lvlx/dim2id2iso.c#L50-L98`)
   omits $c_2$, swaps the two domain legs (`(&ker, &basis_temp, &BASIS_EVEN)`),
   and reads `theta_codomain.E2` ($(a':b')$).
2. `sign.c:70-118` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L70-L118`)
   omits $c_2$ and swaps the outputs (`codomain->E1 = codomain_product.E2` for
   $E_{\mathrm{aux}}$, `codomain->E2 = codomain_product.E1` for
   $E_{\mathrm{chl}}$).
3. `splitting.c:35-39` (`SQIsign/submission/SQIsign/Reference_Implementation/src/hd/ref/lvlx/splitting.c#L35-L39`)
   and
   `verify.c:163` (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/verify.c#L163`)
   map $(a':c')$ to `E1` and extract `E_com` from `codomain.E1`.

## Evidence

The standalone reproducer pins [SQIsign-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) and all six
C source files (`gluing.c`, `splitting.c`, `verify.c`, `dim2id2iso.c`,
`qlapoty.c`, `sign.c`, confirmed byte-identical across
`Reference_Implementation`, `broadwell`, and `arm64`), and verifies three
independent layers:

1. **Specification-text verification (`pdftotext`):** confirms exact anchors
   for E1 (p. 73, all 6 cases), E2 (p. 74, lines 14–21), E3 (p. 80 line 35 vs
   Alg. 4.132 line 23 on p. 81), E4 (p. 78 lines 8–9 with Alg. 3.24 lines
   12–13 on p. 24), Alg. 4.149 line 19 (p. 90), Alg. 4.150 lines 2–7 and 13
   (p. 91) with Appendix A.1.2 Eq. (28) (p. 124), and Alg. 3.21 lines 9 and 12
   (p. 23).
2. **Independent E1 curve geometry (pure Python, no SQIsign code):** on
   $E_0 : y^2 = x^3 + x$ over $\mathbb{F}_{431^2}$, across all 24 ordered
   4-torsion bases (4 bases per case across all 6 cases of Alg. 4.118), the
   printed $i$-scaled matrix matches the true translation Möbius map in **0/24**
   bases (acting as translation by $[2]Q$ instead of $[2]\,(P+Q)$ in all 8 bases
   of cases 1–2), whereas exchanging $t_2 \leftrightarrow n_2$ matches all three
   translations $(g_P, g_Q, g_{P+Q})$ in **24/24** bases.
3. **Clean-checkout NIST KAT runtime witnesses (`p324_3`, `p500_27`,
   `p664_17`):**
   - *Verifier E1–E4 switches* across 28 honest NIST KAT signatures (28/28 `pk`
     and `sm` SHA-256 manifest matches):

| Parameter set | KAT sigs | Unmodified C | Control (`mask=0`) | E1 printed | E2 printed | E3 printed | E4 printed | All 4 printed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `p324_3` | 16 | 16/16 | 16/16 | 0/16 | 0/16 | 0/16 | 0/16 | 0/16 |
| `p500_27` | 8 | 8/8 | 8/8 | 0/8 | 0/8 | 0/8 | 0/8 | 0/8 |
| `p664_17` | 4 | 4/4 | 4/4 | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 |

   - *Hybrid single-site E4 KeyGen/Sign switches* (switching `Alg. 4.128` to
     C's `splitting.c` convention `E1 = (a':c')`, `E2 = (a':b')` while running
     literal `Alg. 4.150` or `Alg. 3.21` line 12 across 14 KAT seeds, verified
     against the unmodified reference verifier and KAT manifest):

| Parameter set | Seeds | Literal Alg. 4.150 (with $c_2$, read `E1`) | Control: Alg. 4.150 (no $c_2$, read `E1`) | Control: Alg. 4.150 (with $c_2$, read `E2`) | Literal Alg. 3.21 line 12 (swapped `E_aux, E_chl`) |
|---|---:|---|---|---|---|
| `p324_3` | 8 | `0/8` pk KAT, `0/8` verify | `8/8` pk/sm KAT, `8/8` verify | `8/8` pk/sm KAT, `8/8` verify | `8/8` pk KAT, `0/8` sm KAT, `0/8` verify |
| `p500_27` | 4 | `0/4` pk KAT, `0/4` verify | `4/4` pk/sm KAT, `4/4` verify | `4/4` pk/sm KAT, `4/4` verify | `4/4` pk KAT, `0/4` sm KAT, `0/4` verify |
| `p664_17` | 2 | `0/2` pk KAT, `0/2` verify | `2/2` pk/sm KAT, `2/2` verify | `2/2` pk/sm KAT, `2/2` verify | `2/2` pk KAT, `0/2` sm KAT, `0/2` verify |

In addition, the original reporter of E1–E4 tested 100 KAT signatures per level
(300/300 accepted unmodified and 0/100 under each printed Section 4.5 erratum)
and built a standalone specification-transcribed Python verifier that accepted
0/300 as printed and 300/300 with the four corrections applied.

## Classification and limits

Low / Confirmed / Design: normative specification/code mismatches (E1–E4) that
cause a literal-specification verifier to reject 100% of honest signatures
across all three parameter sets (with E1–E3 also reaching KeyGen and Sign via
shared `DimTwoKaniIsogeny` by specification reading), coupled with a
three-caller `c_2` / factor-ordering inconsistency across Algorithms 3.20,
3.21, 3.24, 4.128, and 4.150 that causes a single-site E4 fix in Algorithm
4.128 to break 100% of hybrid KeyGen/Sign runs, matching the class and
precedent of [SQIsign-9](/nist/reports/SQIsign-9.html) (Low / Confirmed / Design).

- All errata fail closed; no false acceptance, forgery, or key-recovery
  consequence occurs, and the submitted C implementations (`Reference_Implementation`,
  `broadwell`, and `arm64`) and NIST KATs already use internally consistent
  formulas.
- Under printed Algorithm 4.128, literal KeyGen (`Alg. 4.150`) and Sign
  (`Alg. 3.21`) agree and only Verify (`Alg. 3.24`) fails E4; the `0/8`, `0/4`,
  `0/2` KeyGen/Sign runtime failures are hybrid witnesses demonstrating that
  switching Algorithm 4.128 alone to C's `splitting.c` order breaks those
  callers.

**Remediation (Local):** in the specification, (1) swap $t_2$ and $n_2$ (define
$t_2 \leftarrow i \cdot m_2$, $n_2 \leftarrow i \cdot s_2$) across all six
cases of Alg. 4.118; (2) replace $G^2$ by $G^1$ in Alg. 4.119 lines 14–21;
(3) move the `orders` decrement out of the `for m` loop in Alg. 4.131 line 35
so every `orders[0..k]` is decremented once as in Alg. 4.132 line 23; and
(4) unify `DimTwoKaniIsogeny` with Alg. 3.20's `E_3`-first contract and the
submitted C code by returning `E1 <- ThetaToMontgomery(a', c')`,
`E2 <- ThetaToMontgomery(a', b')` in Alg. 4.128, removing the unused $c_2$
scaling in Alg. 4.150 (or explicitly documenting C's conjugated $\theta$,
swapped domain legs, and `E2` extraction in Alg. 4.150 and Appendix A.1.2
Eq. 28), and updating Alg. 3.21 line 12 to bind `E_chl, E_aux, [B_chl, B_aux]`
in agreement with Alg. 3.20 and `sign.c`. (Alternatively, changing only
Alg. 3.24 line 12 to read `E, E'_com` would restore Verify agreement with
printed Alg. 4.128, but would leave both `c_2`-omitting callers contradicting
Alg. 3.20's `E_3`-first specification.)

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_18.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-18
```
