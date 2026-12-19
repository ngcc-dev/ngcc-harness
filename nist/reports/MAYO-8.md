# MAYO-8 — Informational: Windowed back-substitution in sample_solution returns wrong solutions on crafted full-rank systems (Algorithm 2 divergence)

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: sample_solution back-substitution in all five submitted C trees (Reference_Implementation, Optimized_Implementation, and Additional_Implementations/{AVX2,GFNI,NEON}; byte-identical src/arithmetic.c, src/AVX2/echelon_form.h, and src/neon/echelon_form.h) for MAYO_2, MAYO_3, and MAYO_5 (MAYO_1 has square ko = m = 80 and is structurally immune)
Discovery: Moderate
Exploitation: None through the submitted NIST API: direct sample_solution calls on crafted full-rank matrices with a non-diagonal pivot in row r <= m - 33 return 1 with an output x violating Ax = y, whereas honest random systems hit the missed window with negligible probability about 2^-132 per signing attempt and no forgery or secret leakage occurs
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance; independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

Bhabani Sankar Das (`@007bsd`) reported on 18 December 2026 that
`sample_solution` across all five submitted MAYO C implementations restricts
its constant-time back-substitution pivot scan to a bounded column window,
diverging from specification Algorithm 2 (`SampleSolution`, §2.1.2). On crafted
full-rank `MAYO_2`, `MAYO_3`, and `MAYO_5` linear systems whose leading `1` in
any row `r <= m - 33` lies right of the diagonal, `sample_solution` returns `1`
(success) while outputting a vector `x` with `A * x != y`. Independent
verification here confirms the divergence against [MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf)
and across both the generic (`ref`/`opt`) and `AVX2` (`avx2`/`gfni`) back-ends,
confirms `MAYO_1`'s structural immunity, pinpoints the exact row `m - 33` vs.
`m - 32` boundary, and verifies an unbounded-search repair control.

## Defect

In [MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf) (§2.1.2, Algorithm 2 `SampleSolution`,
physical page 10), `SampleSolution(A, y, r)` specifies output `x` satisfying
`A * x = y` whenever `rank(A) = m`, using an unbounded search in lines 13–16:
for `r` from `m - 1` down to `0`, *"Let `c` be the index of the first non-zero
element of `A[r, :]`."* The submitted Sage implementation
(`mayo.sage` (`MAYO/submission/MAYO/Additional_Implementations/sage/mayo.sage#L550-L585`))
follows the unbounded specification (`while A[r,c] == 0: c += 1` in its
spec-faithful loop, and `A.solve_right` with `assert A*x == y - A*r` in its
default path).

By contrast, all five submitted C trees (`Reference_Implementation`,
`Optimized_Implementation`, and `Additional_Implementations/{AVX2,GFNI,NEON}`)
ship byte-identical copies of
`src/arithmetic.c` (`MAYO/submission/MAYO/Reference_Implementation/src/arithmetic.c#L97-L107`)
(`SHA-256` `5823524f2d75d2f7dc29b403547748f2b27d03dc503a9a76d1d1acba716f07b7`),
`src/AVX2/echelon_form.h` (`MAYO/submission/MAYO/Reference_Implementation/src/AVX2/echelon_form.h#L449-L459`)
(`SHA-256` `256c129adf8d18946c94a3c4fb4234e2ae3376baaaec9c86fa71984bf4d57090`),
and
`src/neon/echelon_form.h` (`MAYO/submission/MAYO/Reference_Implementation/src/neon/echelon_form.h#L192-L202`)
(`SHA-256` `3bf7a8905b27dcd77fcd1f344f3c41b5b552ae987869c225cfa9a8735cc8930c`),
every one of which bounds the inner column scan to:

```c
col_upper_bound = MAYO_MIN(row + (32/(m-row)), k*o);
// the first nonzero entry in row r is between r and col_upper_bound with probability at least ~1-q^{-32}
```

For every row `r <= m - 33`, integer division gives `32 / (m - r) == 0`, so the
search window is `[r, r]` (width `0`) and assumes the leading `1` sits on the
diagonal. When `rank(A) = m` (so the last-row check at `src/arithmetic.c:76-88`
passes) yet a pivot in some row `r <= m - 33` lies at column `c > r`, the inner
loop sees `A[r, r] == 0`, skips the update for row `r`, and still returns `1`
with an `x` that fails `A * x = y` (and `mayo_sign_signature` at `src/mayo.c:520`
does not verify the resulting signature). Because `MAYO_1` has square dimensions
`k * o = m = 80`, every full-rank `MAYO_1` system has every leading `1` on the
diagonal and cannot trigger the window miss; `MAYO_2` (`m = 64, ko = 65`),
`MAYO_3` (`m = 108, ko = 110`), and `MAYO_5` (`m = 142, ko = 144`) all satisfy
`ko > m > 32` and are affected.

## Evidence

The standalone reproducer pins `MAYO-spec.pdf` (SHA-256 and `pdftotext`
anchors for Algorithm 2 on physical page 10), pins `src/arithmetic.c`,
`src/AVX2/echelon_form.h`, and `src/neon/echelon_form.h` across all five C
trees plus `mayo.sage`, and compiles unmodified `sample_solution` in a
temporary directory for all four parameter sets across both the generic
(`ref`/`opt`) and `AVX2` (`avx2`/`gfni`) back-ends (200 deterministic trials
per mode, with independent exact `GF(16)` rank and `A * x == y` checks):

- **Honest uniform random control (all four sets, generic and AVX2 identical):**
  `MAYO_1` `192 / 192`, `MAYO_2` `199 / 199`, `MAYO_3` `200 / 200`, and
  `MAYO_5` `200 / 200` full-rank systems return `1` with `0` invalid solutions.
- **`MAYO_1` structural immunity control (`m = 80, ko = 80`):** `0` full-rank
  systems exist with column `0` zeroed or duplicated (`col0_zero`,
  `dup_col_m_minus_33`, `dup_col_m_minus_32`).
- **Crafted full-rank systems with column `0` zeroed (`col0_zero`, every row
  pivot shifted right by `1`; generic and AVX2 identical):**
  `sample_solution` returns `1` on `188 / 188` (`MAYO_2`), `199 / 199`
  (`MAYO_3`), and `199 / 199` (`MAYO_5`) verified full-rank systems while
  **`100%` (`188 / 188`, `199 / 199`, `199 / 199`) satisfy `A * x != y`**.
- **Exact window-boundary confirmation (generic and AVX2 identical):**
  - Copying column `0` into column `m - 33` (shifting row `m - 33`'s pivot into
    column `m - 32`, outside the width-`0` window `[m - 33, m - 33]`):
    `179 / 191` (`MAYO_2`), `192 / 200` (`MAYO_3`), and `192 / 200` (`MAYO_5`)
    full-rank systems return `1` with `A * x != y` (the remaining ~`1/16` have
    zero residual in row `m - 33`).
  - Copying column `0` into column `m - 32` (shifting row `m - 32`'s pivot into
    column `m - 31`, inside the width-`1` window `[m - 32, m - 31]`):
    `0 / 189` (`MAYO_2`), `0 / 199` (`MAYO_3`), and `0 / 200` (`MAYO_5`)
    failures.
- **Repaired unbounded-search control:** setting `col_upper_bound = k * o - 1`
  (generic) and `col_upper_bound = BS_KO - 1` (`AVX2`) in temporary copies
  reduces `A * x != y` on the identical `col0_zero` and `dup_col_m_minus_33`
  systems to **`0`** across all three affected sets (`MAYO_2`, `MAYO_3`,
  `MAYO_5`) on both back-ends.
- **Exact honest-signer probability check:** for uniform random `A` over
  `GF(16)`, the dominant miss event (the first `m - 32` columns being linearly
  dependent) has exact probability
  `1 - prod_{t=33}^{m} (1 - 16^-t) ≈ (16/15) * 2^-132 ≈ 2^-131.91` for
  `m in {64, 108, 142}`; weighting by the `15/16` nonzero-residual rate yields
  an honest-signer `A * x != y` probability of approximately `2^-132` per
  signing attempt.

## Classification and limits

Informational / Confirmed / Implementation. The windowed scan is a deliberate,
code-commented optimization that diverges from Algorithm 2 in the specification
(which does not document the window) and from `mayo.sage`. It remains
Informational because: (i) through the submitted NIST API, `A` is derived from
SHAKE256 output and the secret key rather than attacker-chosen matrix entries,
so an honest signer triggers a miss only with negligible probability `~2^-132`
per attempt; (ii) verification and KAT interoperability are unaffected; and
(iii) even if the `~2^-132` event occurred, the consequence would be a single
non-verifying signature returned with a success code—neither an EUF-CMA forgery
nor secret key leakage.

## Remediation

Either document the bounded back-substitution window and its `~2^-132` failure
bound normatively in Algorithm 2 of the specification, scan all columns up to
`k * o - 1` in constant time to match Algorithm 2 unconditionally, or check
`A * x == y` in constant time after back-substitution and treat any mismatch as
a rank failure (restarting the signing attempt).

## Reproduction

```sh
python3 MAYO/reproduce_mayo_8.py
```

Requires Python 3, a C99 compiler, and `pdftotext` (exits `77` SKIP if either
is unavailable). Tests both generic and AVX2 back-ends when run on an AVX2
x86-64 host, builds strictly in a temporary directory, and modifies no
submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MAYO-8
```
