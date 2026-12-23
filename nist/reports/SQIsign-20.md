# SQIsign-20 — Informational: TorsionBasisToHint (Algorithms 3.11 and 4.94) states the wrong hint order in its interface and prose

Severity: Informational
Status: Confirmed
Layer: Design
Affected: Specification Section 3.4.3 Algorithm 3.11 (physical p. 21) and Algorithm 4.94 output declaration (physical p. 59) for eh > 0 across p324_3, p500_27, and p664_17; Algorithm 4.94 body, Algorithm 3.24 call sites, and all C implementations are correct
Discovery: Moderate
Exploitation: None shown: interface and prose typo only; Algorithm 4.94's body and Algorithm 3.24's explicit decode-order call sites are correct, so an implementer following the algorithms still interoperates with no security consequence
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (upstream SQISign/the-sqisign#38); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

Bhabani Sankar Das reported this specification interface/prose discrepancy on
18 December 2026 (also filed upstream as
[SQISign/the-sqisign#38](https://github.com/SQISign/the-sqisign/issues/38)).
Independent specification-text checks, source inspection, and runtime hint
decoding confirm the mismatch and verify why it has no interoperability or
security impact.

## Defect

[Section 3.4.3](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) Algorithm 3.11 (physical page 21) declares:

```text
Algorithm 3.11 TorsionBasisToHint(E : ECCurve, e : Int, eh : Int) : (ECBasis_e, Hint_{e-eh})
  On input a curve E and integers e, eh, generate a basis B = (P, Q) of E[2^e]
  and return a hint that decodes to the basis ([2^eh]P, [2^eh]Q) of E[2^(e-eh)].
```

Algorithm 4.94 (`TorsionBasisToHint`, physical page 59) repeats the same
output type `hint : Hint_{e-eh}`.

For $e_h > 0$, this type and prose are inverted relative to both Algorithm
4.94's own body and every caller in the specification and code, which adapt and
decode the hint at order $2^{e_h}$ as $([2^{e-e_h}]P, [2^{e-e_h}]Q)$:

- **Algorithm 4.94 body (p. 59, lines 21–26):** when $e_h > 0$, multiplies `RS`
  and `RS2` by $2^{e-e_h}$ (`Ladder(..., 2^(e-eh))`) so the deterministic
  `ProjectiveDifference` choice matches decoding at order $2^{e_h}$.
- **Section 4.4.2 prose (p. 58):** explicitly states that $e_h > 0$ *"is used
  to adapt the returned basis of order $2^e$ from `TorsionBasisToHint(A, e, eh)`
  to be compatible with a call of `TorsionBasisFromHint(A, eh)`"*.
- **Section 3.1.3 (p. 17):** types `Signature.hint_aux` and
  `Signature.hint_chl` as `Hint_{e_rsp+2}` ($= \mathrm{Hint}_{e_h}$), not
  `Hint_{f - e_rsp - 2}`.
- **Algorithm 3.9 (p. 20, lines 1–2) and Algorithm 3.23 (p. 24, line 18):**
  the sole $e_h > 0$ call site passes `(E_i, f, e_rsp + 2)`.
- **Algorithm 3.24 (`SQIsign.Verify`, p. 24, lines 9–10):** explicitly decodes
  both signature hints at order $e_{\mathrm{rsp}} + 2$:
  `TorsionBasisFromHint(E_aux, e_rsp + 2, hint_aux)` and
  `TorsionBasisFromHint(E'_chl, e_rsp + 2, hint_chl)`.
- **Submitted C code (byte-identical across Reference, broadwell, and arm64):**
  `ec.h:344-345` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/include/ec.h#L344`)
  documents `e` as matching `ec_curve_to_basis_2f_from_hint(&B, E, e)`,
  `basis.c:299-300` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/basis.c#L299`)
  doubles `f - e` times, `sign.c:146` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L146`)
  passes `f = RESPONSE_BITS + HD_EXTRA_TORSION`, and
  `verify.c:102` (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/verify.c#L102`),
  `:105` decode at `RESPONSE_BITS + HD_EXTRA_TORSION`.

At $e_h = 0$ (KeyGen Algorithm 3.22 line 5,
`keygen.c:45` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/keygen.c#L45`)),
$e - e_h = e$, so the printed type `Hint_{e-eh}` coincides with `Hint_e`.

## Evidence

The reproducer pins [SQIsign-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) and the five C
source files (`ec.h`, `basis.c`, `sign.c`, `verify.c`, `keygen.c`), confirms
all `pdftotext` anchors across physical pages 17, 20, 21, 24, 58, and 59, and
runs the unmodified `p324_3` hint encoder and decoder on 32 deterministic
honest public-key curves ($e = 324$, $e_h = e_{\mathrm{rsp}} + 2 = 198$,
$e - e_h = 126$):

- **Caller / Algorithm 4.94 body reading** (`decode(order 2^198) == 2^126 (`SQIsign/P, Q, P-Q`)`):
  **32/32** curves match.
- **Literal Algorithm 3.11 prose reading** (`decode(order 2^126) == 2^198 (`SQIsign/P, Q, P-Q`)`):
  only **9/32** curves match (matching only when the deterministic sign choice
  at order $2^{126}$ happens to coincide with the adaptation performed at
  order $2^{198}$; the reporter similarly observed 44/100 on the Level-I KAT
  public-key curves).
- **Control (`eh = 0`, KeyGen convention):** `decode(order 2^324) == (P, Q, P-Q)`
  matches **32/32** curves.

## Classification and limits

Informational / Confirmed / Design (assessed below the reporter's proposed
Low). Under the project classification policy, a specification/code mismatch is
Low when an interoperability failure or stronger consequence is shown, whereas
a text defect shown to have no effect stays Informational:

- Unlike [SQIsign-9](/nist/reports/SQIsign-9.html) and [SQIsign-18](/nist/reports/SQIsign-18.html) (both Low),
  where transcribing the normative algorithms as printed rejects honest
  signatures, here **Algorithm 4.94's pseudo-code body and Algorithm 3.24's
  explicit call sites are both correct**. An implementer who transcribes the
  algorithms produces an interoperable signer and verifier without hitting the
  interface typo.
- The misprinted order $2^{e - e_h}$ ($2^{126}$, $2^{196}$, $2^{262}$ at
  Levels I, III, V) is strictly smaller than the required $(2^{e_{\mathrm{rsp}}},
  2^{e_{\mathrm{rsp}}})$ isogeny order, so no silent acceptance or security
  weakening can arise.
- This is distinct from [SQIsign-15](/nist/reports/SQIsign-15.html) (Informational), which
  covers the $h \ge 128$ fallback byte encoding in Algorithms 4.94/4.95.

**Remediation (Local):** update Algorithm 3.11 and Algorithm 4.94's output type
and description to state `Hint_{eh}` (decoding to $([2^{e-e_h}]P, [2^{e-e_h}]Q)$
of $E[2^{e_h}]$) when $e_h > 0$, and `Hint_e` (decoding to $(P, Q)$ of
$E[2^e]$) when $e_h = 0$.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_20.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-20
```
