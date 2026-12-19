# SQIsign-18 — Low: Section 4.5 verification algorithms as printed reject all honest signatures

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification Section 4.5 (Algorithms 4.118, 4.119 lines 14–21, 4.131 line 35, and 4.128 lines 8–9) reached from Algorithm 3.24 line 12 (DimTwoKaniIsogeny) for p324_3, p500_27, and p664_17; submitted C implementations and KATs use the corrected formulas
Discovery: Moderate
Exploitation: Literal-specification interoperability failure: implementing any one of the four printed Section 4.5 errata causes a verifier to reject 100% of honest signatures across all three parameter sets; no false acceptance, forgery, or key recovery
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (upstream SQISign/the-sqisign#36); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

Bhabani Sankar Das reported these four specification errata on 18 December 2026
(also filed upstream as
[SQISign/the-sqisign#36](https://github.com/SQISign/the-sqisign/issues/36)).
Independent specification-text checks, curve-geometry verification, and
all-level NIST KAT runtime witnesses confirm every item below.

## Defect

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
| **E4** | Alg. 4.128 `Dim2StructToECCurves`, lines 8–9 (p. 78), with Alg. 3.24 line 12 (p. 24) | Returns `E1 <- ThetaToMontgomery(a', b')` and `E2 <- ThetaToMontgomery(a', c')`, and Alg. 3.24 line 12 binds the first output curve to $E'_{\mathrm{com}}$ for challenge hashing | Maps $(x : z) = (a' : c')$ to `P1` (`codomain.E1`) and $(x : y) = (a' : b')$ to `P2` (`codomain.E2`) at `splitting.c:35` (`SQIsign/submission/SQIsign/Reference_Implementation/src/hd/ref/lvlx/splitting.c#L35`), then copies `codomain.E1` to `E_com` at `verify.c:160` (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/verify.c#L160`) |

Erratum **E1** is algebraically inconsistent on its own terms, independent of
any SQIsign code: in case 1 ($x_P = z_P$), the product of the translations for
$[2]P$ and $[2]Q$,
$$\begin{pmatrix} 0 & \lambda \\ \lambda & 0 \end{pmatrix} \begin{pmatrix} s_2 & -m_2 \\ m_2 & -s_2 \end{pmatrix} = \lambda \begin{pmatrix} m_2 & -s_2 \\ s_2 & -m_2 \end{pmatrix},$$
requires $m_2 = 2xz$ on the diagonal and $s_2 = x^2 + z^2$ off-diagonal. As
printed, the $i$-scaled matrix is simply proportional to $g_Q$ in cases 1–2.

By specification reading, `DimTwoKaniIsogeny` is also invoked on the keygen and
signing paths by `HDResponse` (Alg. 3.21 line 12, p. 23) and `IdealToIsogeny`
(Alg. 4.150, which feeds KeyGen, Commit, and `HDResponse`), so a key generator
or signer written literally from Section 4.5 is affected by the same chain and
factor-ordering errata.

## Evidence

The standalone reproducer pins [SQIsign-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) and the
three C source files (`gluing.c`, `splitting.c`, `verify.c`, confirmed
byte-identical across `Reference_Implementation`, `broadwell`, and `arm64`),
and checks three independent layers:

1. **Specification-text verification (`pdftotext`):** confirms exact anchors
   for E1 (p. 73, all 6 cases), E2 (p. 74, lines 14–21), E3 (p. 80 line 35 vs
   Alg. 4.132 line 23 on p. 81), and E4 (p. 78 lines 8–9 with Alg. 3.24 lines
   12–13 on p. 24).
2. **Independent E1 curve geometry (pure Python, no SQIsign code):** on
   $E_0 : y^2 = x^3 + x$ over $\mathbb{F}_{431^2}$, across all 24 ordered
   4-torsion bases (4 bases per case across all 6 cases of Alg. 4.118), the
   printed $i$-scaled matrix matches the true translation Möbius map in **0/24**
   bases (acting as translation by $[2]Q$ instead of $[2]\,(P+Q)$ in all 8 bases
   of cases 1–2), whereas exchanging $t_2 \leftrightarrow n_2$ matches all three
   translations $(g_P, g_Q, g_{P+Q})$ in **24/24** bases.
3. **Clean-checkout NIST KAT runtime witness (`p324_3`, `p500_27`, `p664_17`):**
   generates 28 honest signatures directly from the official NIST KAT seeds
   in `SQIsign/kat/{p324_3,p500_27,p664_17}.tsv` (verifying 28/28 `pk` and `sm`
   SHA-256 digests against the manifest) and verifies each signature with
   unmodified C and with a temporary copy that switches in each printed
   Section 4.5 formula individually or all four together:

| Parameter set | KAT sigs | Unmodified C | Switched-off control | E1 printed | E2 printed | E3 printed | E4 printed | All 4 printed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `p324_3` | 16 | 16/16 | 16/16 | 0/16 | 0/16 | 0/16 | 0/16 | 0/16 |
| `p500_27` | 8 | 8/8 | 8/8 | 0/8 | 0/8 | 0/8 | 0/8 | 0/8 |
| `p664_17` | 4 | 4/4 | 4/4 | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 |

In addition, the reporter tested 100 KAT signatures per level (300/300 accepted
unmodified and 0/100 under each printed erratum) and built a standalone
specification-transcribed Python verifier that accepted 0/300 as printed and
300/300 with the four corrections applied.

## Classification and limits

Low / Confirmed / Design: a normative specification/code mismatch that breaks
interoperability for 100% of honest signatures across all three parameter sets,
matching the class and precedent of [SQIsign-9](/nist/reports/SQIsign-9.html) (Low / Confirmed
/ Design).

- All four errata fail closed; no false acceptance, forgery, or key-recovery
  consequence occurs, and the submitted C implementations and KATs already
  implement the corrected formulas.
- The KeyGen and Sign call sites of `DimTwoKaniIsogeny` were verified by
  specification reading rather than a text-transcribed signer.

**Remediation (Local):** in the specification, (1) swap $t_2$ and $n_2$ (define
$t_2 \leftarrow i \cdot m_2$, $n_2 \leftarrow i \cdot s_2$) across all six
cases of Alg. 4.118; (2) replace $G^2$ by $G^1$ in Alg. 4.119 lines 14–21;
(3) move the `orders` decrement out of the `for m` loop in Alg. 4.131 line 35
so every `orders[0..k]` is decremented once as in Alg. 4.132 line 23; and
(4) return `ThetaToMontgomery(a', c')` as `E1` in Alg. 4.128 (or document the
swapped factor order consistently across Alg. 4.128, 3.24, 3.21, and 4.150).

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_18.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-18
```
