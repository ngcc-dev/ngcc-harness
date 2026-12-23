# SQIsign-12 — Informational: Latent arithmetic, mask, and point-transport defects in mp.c, ec.c, normalize.c, and Algorithm 4.99

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Internal helpers normalise (mp.c), ec_is_equal (ec.c), and ec_normalize_montgomery (normalize.c) in the reference, broadwell, and arm64 trees for p324_3, p500_27, and p664_17, together with Algorithm 4.99 (TwoIsogenyChain) of the specification
Discovery: Moderate
Exploitation: None through the submitted NIST API: all three defects are confirmed on direct helper calls, but top-level keygen, sign, and verify callers leave bitlen headroom, test truthiness rather than full 32-bit masks, and pass no points to TwoIsogenyChain or ec_normalize_montgomery
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Defects

Three confirmed implementation and pseudocode defects affect internal helpers
shared across all three trees and security levels, without changing top-level
`crypto_sign_*` behavior on current call paths:

1. **Dead `-2^(bitlen - 1)` boundary check in `normalise`
   (`mp.c:108-130` (`SQIsign/submission/SQIsign/Reference_Implementation/src/mp/ref/lvlx/mp.c#L108`)).**
   Definition 4.1.1 ([Section 4.1.2](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf), physical page 28)
   requires $|a| < 2^{b - 1}$ for `b = a->bitlen`, and `normalise` documents
   *"if a is equal to `-2^(bitlen-1)`, a is set to zero."* Its scan writes
   `int i = 0; while (i < n - 1 && !a->limbs[i]) ++i; if (i == n) { ... }`.
   Because the loop stops at `n - 1` and never checks `a->limbs[n - 1]`,
   `if (i == n)` is unreachable dead code. Shrinking $-2^{b - 1}$ to bound $b$
   via `ibz_set_bound` leaves $-2^{b - 1}$ intact, on which `ibz_abs` and
   `ibz_neg` overflow back to $-2^{b - 1} < 0$.
2. **Operator typo (`*` for `&`) in `ec_is_equal`
   (`ec.c:120-138` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/ec.c#L120`)).**
   `ec_is_equal` documents `Returns 0xFFFFFFFF (true) if P=Q, 0 (false) otherwise`,
   matching the `0xFFFFFFFF` constant-time mask convention of `fp_is_equal`,
   `fp2_is_equal`, and `ec_is_zero`. Line 137 computes
   `(l_zero & r_zero) | (~l_zero & ~r_zero * lr_equal)` (`*` instead of `&`).
   Because `0xFFFFFFFFu * 0xFFFFFFFFu == 1u` modulo $2^{32}$, `ec_is_equal`
   returns `0x00000001` for every pair of equal finite points and `0xFFFFFFFF`
   only when both points are $\mathcal{O}$.
3. **Untransported / mismatched point normalization in Algorithm 4.99 and
   `ec_normalize_montgomery`
   (`normalize.c:124-137` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/normalize.c#L124`),
   `isog.c:130` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/isog.c#L130`)).**
   In [Algorithm 4.99](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (`TwoIsogenyChain`, physical page 62),
   Line 24 evaluates `pts` onto the un-normalized codomain of the last
   4-isogeny, and Line 26 sets `(A'_{24} : C'_{24}) <- NormalizeMontgomery(Q)`—
   both assigning an `(A_{\max} : 1)` curve to an `(A_{24} : C_{24})` variable
   and returning `pts` without applying the normalizing curve isomorphism. In
   C, `ec_normalize_montgomery(E, four_torsion, B)` passes the Montgomery
   4-torsion point `four_torsion` directly as a 1D theta null-point to
   `ec_theta_to_montgomery(E, &M, four_torsion)`: while the six candidate
   Montgomery coefficients are identical up to permuting indices 0 and 1, `M`
   is a 1D-theta-to-Montgomery transform ($c = \pm \mathrm{th}_z \ne 0$,
   mapping $\mathcal{O} = (1:0)$ to the finite point $(M_a : \pm \mathrm{th}_z)$,
   which equals $(1:\pm 1)$ only when $\max \in \{0, 3\}$) rather than a
   Montgomery curve isomorphism, so the `if (B != NULL)` branch maps `B` off
   $\mathcal{O}$-fixing Montgomery coordinates.

## Evidence

The reproducer checks the pinned specification pages and source lines, builds
the unmodified reference `p324_3` library with a small driver calling the
submitted `ibz_set_bound`, `ibz_abs`, `ec_is_equal`, and
`ec_normalize_montgomery`, and verifies:

- `ibz_set_bound(-2^63, 64)` leaves the value equal to $-2^{63}$ (non-zero,
  negative), and `ibz_abs` of that value remains negative ($-2^{63} < 0$),
  whereas `ibz_set_bound(-(2^63 - 1), 64)` gives a positive `ibz_abs`
  (control).
- `ec_is_equal(&P, &P)` on a finite point returns `0x00000001` rather than
  `0xFFFFFFFF`, whereas `ec_is_equal(&O, &O)` returns `0xFFFFFFFF` and distinct
  points return `0` (controls).
- Passing a non-`NULL` basis `B` whose first point is $\mathcal{O} = (1 : 0)$
  into `ec_normalize_montgomery` maps $\mathcal{O}$ to a finite point with
  $Z \ne 0$ (`ec_is_zero` becomes `0`), whereas `E->A` still matches
  Algorithm 4.96's maximal Montgomery coefficient (control).

## Classification and limits

Informational / Confirmed / Implementation: confirmed bugs in shared internal
helpers and pseudocode that are currently unreached in top-level NIST API calls
(`ibz_set_bound` callers maintain extra bit headroom; `ec_is_equal` callers
test boolean truthiness; `isog.c:130` passes `B = NULL` and Algorithm 3.24
passes an empty `pts` list to `TwoIsogenyChain`). Any future caller using
`ec_is_equal` as a selection mask (`fp2_select`), passing `B != NULL` to
`ec_normalize_montgomery`, or hitting `-2^(bitlen - 1)` in `ibz_set_bound`
would silently miscompute.

Check `i == n - 1 && a->limbs[n - 1] == ((digit_t)1 << (b - 1))` in
`normalise` (and its constant-time counterpart `ibz_set_bound_ct`), replace `*`
with `&` in `ec_is_equal`, and either remove the unused `B` / `pts` parameter
from `ec_normalize_montgomery` and `TwoIsogenyChain` or apply the true
Montgomery curve isomorphism $(X : Z) \mapsto (u X + r Z : Z)$.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_12.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-12
```
