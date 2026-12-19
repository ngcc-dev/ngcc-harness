# SQIsign-21 — Informational: verifier hint decoding skips on-curve and full-order checks under NDEBUG with no verdict effect

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: ec_curve_to_basis_2f_from_hint (basis.c) and callers in verify.c across Reference_Implementation, broadwell, and arm64 for p324_3, p500_27, and p664_17 in builds that define NDEBUG (p324_3 measured)
Discovery: Moderate
Exploitation: None shown: Release and Debug verifiers return identical accept/reject verdicts across all tested honest and structured-malformed inputs, with no false acceptance, crash, or hang beyond known IDs
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (upstream SQISign/the-sqisign#39); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

Bhabani Sankar Das reported this verifier build-configuration behavior on
18 December 2026 (also filed upstream as
[SQISign/the-sqisign#39](https://github.com/SQISign/the-sqisign/issues/39)).
It is the verifier-side sibling of [SQIsign-17](/nist/reports/SQIsign-17.html) (which records
four `NDEBUG`-removed signing assertions). Independent source verification and
a Release-vs-Debug differential suite confirm both the skipped decode-time
checks and the identical verification verdicts.

## Defect

During verification, `protocols_verify` decodes three torsion bases from
one-byte hints (`hint_pk`, `hint_chall`, `hint_aux`) by calling
`ec_curve_to_basis_2f_from_hint` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/basis.c#L336`)
and testing its return value at
`verify.c:51` (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/verify.c#L51`),
`verify.c:102` (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/verify.c#L102`),
and
`verify.c:105` (`SQIsign/submission/SQIsign/Reference_Implementation/src/verification/ref/lvlx/verify.c#L105`).

Inside `ec_curve_to_basis_2f_from_hint`, the only paths that can return `0`
(failure) are guarded by `#ifndef NDEBUG`:

- `basis.c:397` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/basis.c#L397`)–409:
  `is_on_curve(&x_test, curve)` (rejecting off-curve quadratic-twist points)
  and `!fp2_is_square(&x_test)` (rejecting non-full-order points).
- `basis.c:420` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/basis.c#L420`)–425:
  `test_basis_order_twof(PQ2, curve, f)` (verifying full $2^f$-torsion basis
  order).

Shipped `Release` and KAT builds define `NDEBUG`, removing both blocks. Because
$x$-only Montgomery arithmetic runs identically on a curve and its quadratic
twist, malformed hints are never rejected at decode time in `Release`;
`ec_curve_to_basis_2f_from_hint` always returns `1`, and rejection is deferred
to downstream 1D/2D isogeny checks and the final challenge-hash comparison.

The specification anticipates this deferral: Algorithm 3.12 (physical page 21)
states that *"Optimized implementations may drop the validity check if they
have an indirect mean of checking validity later"*, and Section 4.4.2 (physical
page 59) notes that unverified twist points cause no problem *"as long as the
order of these points is verified whenever they are used"*, citing
`TwoIsogenyChain` and Section 4.5.

## Evidence

The standalone reproducer pins `basis.c`, `verify.c`, and `sqisign.c` (shared
byte-identically by `Reference_Implementation`, `broadwell`, and `arm64`),
verifies the specification text on pages 21 and 59, instruments only the three
hint-decode caller returns in `verify.c` on a temporary copy, and builds and
runs both CMake `Release` (`-DNDEBUG`) and CMake `Debug` for `p324_3` over
**3,260** deterministic `crypto_sign_verify` calls (4 honest signatures across
2 keys, exhaustive single-byte sweeps over all 255 mutated values of `hint_pk`,
`hint_chall`, and `hint_aux`, `SQIsign-1` matrix high-bit aliases as a known
accept control, matrix structural/range mutations, special $A$ values,
challenge flips, and twist-like $E_{\mathrm{aux}}$ mutations):

| `p324_3` build | Runs | Accepts (honest + `SQIsign-1` + other) | Rejects | Verdict FNV-64 | `verify.c:53` fails | `verify.c:103` fails | `verify.c:106` fails |
|---|---:|---|---:|---|---:|---:|---:|
| `Release` (`-DNDEBUG`) | 3,260 | 19 (`4 + 15 + 0`) | 3,241 | `ee16f33109211dac` | **0** | **0** | **0** |
| `Debug` (no `NDEBUG`) | 3,260 | 19 (`4 + 15 + 0`) | 3,241 | `ee16f33109211dac` | **906** | **885** | **761** |

- **Exact verdict identity:** `Release` and `Debug` returned the exact same
  accept/reject decision on all 3,260 inputs (`0` mismatches, `0` crashes, `0`
  hangs). Only honest signatures (`4`) and known [SQIsign-1](/nist/reports/SQIsign-1.html)
  matrix high-bit aliases (`15`) accepted; zero hint mutations or other
  malformed inputs accepted.
- **Reporter's larger 59-site census:** across 18 honest signatures (6 keys
  $\times$ 3 signatures) and **14,670** total runs covering all 59 verifier
  reject sites in `p324_3`, the reporter likewise observed identical verdicts
  (`86` accepts = `18` honest + `68` `SQIsign-1` matrix aliases, `14,584`
  rejects, `0` crashes, `0` timeouts), with `verify.c:53`, `:103`, `:106`
  firing `0 / 0 / 0` in `Release` versus `4,143 / 3,722 / 3,536` in `Debug`,
  and 30 of the 59 reject sites never firing in either build.

## Classification and limits

Informational / Confirmed / Implementation, as the reporter proposed. Under the
project policy, *"a behaviour shown to have no effect"* remains Informational
until a concrete security or interoperability consequence is shown. The known
reachable consequences of feeding unvalidated malformed curve/hint data into
deep isogeny code are already captured separately as [SQIsign-3](/nist/reports/SQIsign-3.html)
(Low, unchecked gluing failure) and [SQIsign-14](/nist/reports/SQIsign-14.html) (Low,
non-terminating fallback search for $\mathrm{Re}(A^2)=2$ with hint `0x01`); no
new crash, hang, or false accept arises here.

- Only `p324_3` was executed; `p500_27`, `p664_17`, `broadwell`, and `arm64`
  compile the same byte-identical `basis.c` and `verify.c` sources.
- The local differential suite tests 3,260 inputs and tracks the three
  hint-decode caller guards rather than instrumenting all 59 reject sites.

**Remediation (Local, optional):** either enable the on-curve and full-order
checks in `ec_curve_to_basis_2f_from_hint` unconditionally (rejecting invalid
hints before entering the isogeny chain), or document clearly that the
`#ifndef NDEBUG` blocks are debug diagnostics and that downstream isogeny
checks and the final hash comparison form the intended validation gate.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_21.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-21
```
