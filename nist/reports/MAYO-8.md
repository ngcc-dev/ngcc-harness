# MAYO-8 — Informational: Bounded EF row and back-substitution column windows in sample_solution diverge from Algorithms 1–2 on crafted linear systems

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: EF and sample_solution in all five submitted C trees (Reference_Implementation, Optimized_Implementation, and Additional_Implementations/{AVX2,GFNI,NEON}; byte-identical src/arithmetic.c, src/generic/echelon_form.h, src/AVX2/echelon_form.h, src/AVX2/echelon_form_loop.h, src/neon/echelon_form.h, and src/neon/echelon_form_loop.h): back-substitution column window affects MAYO_2, MAYO_3, and MAYO_5 (MAYO_1 has square ko = m = 80 and is structurally immune to the back-substitution window), while EF's +32 row window affects all four sets MAYO_1, MAYO_2, MAYO_3, and MAYO_5
Discovery: Moderate
Exploitation: None through the submitted NIST API: direct sample_solution calls on crafted full-rank matrices return 1 with x violating `A * x = y` on MAYO_2/3/5 via the back-substitution column window (row r <= m - 33) and across all four sets including MAYO_1 via EF's +32 row window (col 0 rows 0..32 zero, row 33 = 1; generic/REF returns 1 with `A * x != y` while AVX2 diverges and returns 0), and return 1 on crafted unsolvable rank-(m - 1) systems across all four sets MAYO_1/2/3/5 on generic/REF and AVX2 (with AVX2 vs generic/REF also diverging when y[m - 1] != 0); honest random systems hit the missed windows with negligible probability (~2^-132 back-substitution; <= `(m - 33) * 2^-132` <= 2^-125 EF row window per signing attempt), with no forgery or secret leakage
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (windowed back-substitution); independent verification and EF +32 row-window divergence by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

Bhabani Sankar Das (`@007bsd`) reported on 18 December 2026 that
`sample_solution` across all five submitted MAYO C implementations restricts
its constant-time back-substitution pivot scan to a bounded column window,
diverging from specification Algorithm 2 (`SampleSolution`, §2.1.2). Extended
verification here confirms both bounded windows shared across all five C trees:
(1) the back-substitution column window affecting `MAYO_2`, `MAYO_3`, and
`MAYO_5` (`MAYO_1` has square `ko = m = 80` and is structurally immune to the
back-substitution window), and (2) the companion `+32` row window in `EF`
(diverging from Algorithm 1, §2.1.2), which affects **all four** parameter sets
including `MAYO_1`—returning `1` with `A * x != y` on crafted full-rank
`MAYO_1/2/3/5` matrices (in generic/`REF` and `GFNI`, while `AVX2` diverges and
returns `0`), returning `1` on crafted **unsolvable rank-`(m - 1)`** systems
across all four sets on both generic/`REF` and `AVX2`, and causing `AVX2` and
generic/`REF` to diverge on missed-pivot matrices.

## Defect

In [MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf) (§2.1.2, physical pages 9–10, displayed
pages 8–9), Algorithm 1 (`EF(B)`) performs an unbounded downward pivot search
over `possible pivots <- {i | pivot_row <= i < m and B[i, pivot_column] != 0}`,
and Algorithm 2 (`SampleSolution(A, y, r)`) specifies output `x` satisfying
`A * x = y` whenever `rank(A) = m` (and `⊥` whenever `rank(A) < m`, even if
solvable), using an unbounded back-substitution scan in lines 13–16: for `r`
from `m - 1` down to `0`, *"Let `c` be the index of the first non-zero element
of `A[r, :]`."* The submitted Sage implementation
(`mayo.sage` (`MAYO/submission/MAYO/Additional_Implementations/sage/mayo.sage#L500-L585`))
follows both unbounded specifications (`while next_pivot_row < self.m and
B[next_pivot_row,pivot_col] == 0:` in `_ef`, `while A[r,c] == 0: c += 1` in its
spec-faithful `_sample_solution` path, and `A.solve_right` with `assert A*x ==
y - A*r` in its default path).

By contrast, all five submitted C trees (`Reference_Implementation`,
`Optimized_Implementation`, and `Additional_Implementations/{AVX2,GFNI,NEON}`)
ship byte-identical copies of six solver files containing two undocumented
bounded windows:

1. **Back-substitution column window** in
   `src/arithmetic.c` (`MAYO/submission/MAYO/Reference_Implementation/src/arithmetic.c#L97-L107`)
   (`SHA-256` `5823524f2d75d2f7dc29b403547748f2b27d03dc503a9a76d1d1acba716f07b7`),
   `src/AVX2/echelon_form.h` (`MAYO/submission/MAYO/Reference_Implementation/src/AVX2/echelon_form.h#L449-L459`)
   (`SHA-256` `256c129adf8d18946c94a3c4fb4234e2ae3376baaaec9c86fa71984bf4d57090`),
   and
   `src/neon/echelon_form.h` (`MAYO/submission/MAYO/Reference_Implementation/src/neon/echelon_form.h#L192-L202`)
   (`SHA-256` `3bf7a8905b27dcd77fcd1f344f3c41b5b552ae987869c225cfa9a8735cc8930c`):

   ```c
   col_upper_bound = MAYO_MIN(row + (32/(m-row)), k*o);
   // the first nonzero entry in row r is between r and col_upper_bound with probability at least ~1-q^{-32}
   ```

   For every row `r <= m - 33`, integer division gives `32 / (m - r) == 0`, so
   the scan window is `[r, r]` (width `0`) and assumes the leading `1` sits on
   the diagonal. When `rank(A) = m` (so the last-row check at
   `src/arithmetic.c:76-88` passes) yet a pivot in some row `r <= m - 33` lies
   at column `c > r`, the inner loop sees `A[r, r] == 0`, skips the update for
   row `r`, and still returns `1` with an `x` violating `A * x = y` (and
   `mayo_sign_signature` at `src/mayo.c:520` does not verify the resulting
   signature). Because `MAYO_1` has square dimensions `k * o = m = 80`, every
   full-rank `MAYO_1` system has every leading `1` on the diagonal and is
   **structurally immune to the back-substitution column window**; `MAYO_2`
   (`m = 64, ko = 65`), `MAYO_3` (`m = 108, ko = 110`), and `MAYO_5`
   (`m = 142, ko = 144`) all satisfy `ko > m > 32` and are affected.

2. **`EF` `+32` row window** in
   `src/generic/echelon_form.h` (`MAYO/submission/MAYO/Reference_Implementation/src/generic/echelon_form.h#L80-L81`)
   (`SHA-256` `98fab8fb6ac03ff1bb530f3d5fb7702912710577e5d7f10d7ebbe3a8d06382b8`),
   `src/AVX2/echelon_form.h` (`MAYO/submission/MAYO/Reference_Implementation/src/AVX2/echelon_form.h#L120`)
   (`GFNI` path),
   `src/AVX2/echelon_form_loop.h` (`MAYO/submission/MAYO/Reference_Implementation/src/AVX2/echelon_form_loop.h#L23`)
   (`SHA-256` `1c955ccc6b862b1815a49e92186bb0db4e9d666a879125392ec5f0f5a86703d1`),
   and
   `src/neon/echelon_form_loop.h` (`MAYO/submission/MAYO/Reference_Implementation/src/neon/echelon_form_loop.h#L23`)
   (`SHA-256` `85b8153401c9aec07c7b347e82b5ba21f609ca151df5a42c7cf294ab5990a2ca`):

   ```c
   row <= MAYO_MIN(nrows - 1, pivot_row_upper_bound + 32)
   ```

   At `pivot_col = 0` (`pivot_row_upper_bound = 0`), `EF` scans only rows
   `0..32`. Any pivot sitting at row `>= 33` in column `0` is missed and left
   uneliminated, affecting **all four parameter sets—including `MAYO_1`**
   (`m = 80 > 33`):
   - On crafted full-rank matrices with `A[0..32, 0] = 0` and `A[33, 0] = 1`
     (e.g., `I_m` with row `0` and row `33` swapped), generic `REF` (and
     `GFNI`, which also updates all columns) propagates the uneliminated
     column-`0` entry into row `m - 1`, passing `full_rank != 0` and returning
     `1` with `A * x != y` across all four sets including `MAYO_1`. By
     contrast, `AVX2` (`src/AVX2/echelon_form_loop.h:3,44,66,71`,
     `pivot_col_rounded = pivot_col / 32`)—and identically `NEON`
     (`src/neon/echelon_form_loop.h:3`, `pivot_col / 16`)—skips earlier vector
     registers once `pivot_col` advances past register `0`, leaving the missed
     pivot stranded in row `33` with `A[m - 1, 0] == 0` so `AVX2` returns `0`
     (a false rank failure that directly diverges from `REF`/`GFNI`).
   - On crafted **unsolvable rank-`(m - 1)`** systems with `A[m - 1, 0] = 1`
     (row `0 = 0`, rows `1..m-2 = e_1..e_{m-2}`, row `m - 1 = e_0`, `y[0] = 1`,
     `y[1..m-1] = 0`; `rank(A) = m - 1`, `rank([A|y]) = m`), `EF` misses the
     sole column-`0` pivot at row `m - 1 > 32` and leaves `A[m - 1, 0] = 1`, so
     `full_rank != 0` passes and `sample_solution` **returns `1` (false
     success) on a mathematically unsolvable system across all four sets
     `MAYO_1/2/3/5`** on both generic/`REF` and `AVX2` (and `GFNI`). Setting
     `y[m - 1] = 7` produces a second `AVX2`-vs-`REF` divergence on an
     unsolvable missed-pivot matrix (`generic`/`REF` returns `0` while `AVX2`
     still returns `1`).

## Evidence

The standalone reproducer pins `MAYO-spec.pdf` (SHA-256 and `pdftotext`
anchors for Algorithms 1–2 on physical pages 9–10), pins all six solver source
files across all five C trees plus `mayo.sage`, and compiles unmodified
`sample_solution` in a temporary directory for all four parameter sets across
both the generic (`ref`/`opt`) and `AVX2` back-ends (with independent exact
`GF(16)` `rank(A)`, `rank([A|y])`, and `A * x == y` checks):

- **Honest uniform random control (200 trials/set, all four sets, generic and
  AVX2 identical):** `MAYO_1` `192 / 192`, `MAYO_2` `199 / 199`, `MAYO_3`
  `200 / 200`, and `MAYO_5` `200 / 200` full-rank systems return `1` with `0`
  invalid solutions.
- **Back-substitution column window (`MAYO_1` immune; `MAYO_2/3/5` affected;
  generic and AVX2 identical):**
  - `MAYO_1` (`m = 80, ko = 80`): `0` full-rank systems exist with column `0`
    zeroed or duplicated (`col0_zero`, `dup_col_m_minus_33`,
    `dup_col_m_minus_32`).
  - `col0_zero` (every row pivot shifted right by `1`): `sample_solution`
    returns `1` on `188 / 188` (`MAYO_2`), `199 / 199` (`MAYO_3`), and
    `199 / 199` (`MAYO_5`) verified full-rank systems while **`100%` fail
    `A * x == y`**.
  - Exact column boundary: `dup_col_m_minus_33` (width-`0` window
    `[m - 33, m - 33]`) fails on `179 / 191` (`MAYO_2`), `192 / 200`
    (`MAYO_3`), and `192 / 200` (`MAYO_5`), while `dup_col_m_minus_32`
    (width-`1` window `[m - 32, m - 31]`) has `0` failures across all sets.
- **`EF` `+32` row window (all four sets `MAYO_1/2/3/5` affected, including
  `MAYO_1`):**
  - Crafted full-rank `ef_row33_fullrank` (`I_m` with row `0` and row `33`
    swapped, verified `rank(A) = m`): generic (`REF`) returns `1` with
    `A * x != y` (`A[m - 1, 0] == 13`) on all four sets **including `MAYO_1`**;
    `AVX2` returns `0` (`A[m - 1, 0] == 0`) on all four sets, confirming direct
    `AVX2`-vs-`REF` divergence on a verified full-rank system.
  - Exact row boundary control `ef_row32_control` (row `0` and row `32`
    swapped, inside `+32`): returns `1` with `A * x == y` on all four sets and
    both back-ends.
  - Crafted unsolvable rank-`(m - 1)` witness `ef_unsolvable_rank_m_minus_1`
    (verified `rank(A) = m - 1`, `rank([A|y]) = m`, `y[m - 1] = 0`): returns
    `1` (`A[m - 1, 0] == 1`, `A * x != y`) on **all four sets `MAYO_1/2/3/5`**
    across both generic (`REF`) and `AVX2` (separate `GFNI` testing matched
    `REF`).
  - Crafted unsolvable divergence witness `ef_unsolvable_y_nonzero_div` (same
    rank-`(m - 1)` matrix with `y[m - 1] = 7`): generic (`REF`) returns `0`
    while `AVX2` returns `1` (`A[m - 1, 0] == 1`) across all four sets.
- **Repaired unbounded-search control:** removing both the `EF` `+32` row cap
  (`nrows - 1`) and the back-substitution column cap (`k * o - 1` /
  `BS_KO - 1`) in temporary copies of the generic and `AVX2` sources yields
  `0` failures across all four sets (`MAYO_1/2/3/5`) on both back-ends:
  `ef_row33_fullrank`, `col0_zero`, and `dup_col_m_minus_33` all return `1`
  with `A * x == y`, and all unsolvable rank-`(m - 1)` witnesses return `0`.
- **Honest-signer probability check (uniform random `A` over `GF(16)`):**
  - Back-substitution miss (`MAYO_2/3/5`): dominant event (first `m - 32`
    columns linearly dependent) has exact probability
    `1 - prod_{t=33}^{m} (1 - 16^-t) ≈ (16/15) * 2^-132 ≈ 2^-131.907`;
    weighting by the `15/16` nonzero-residual rate yields `~2^-132` per signing
    attempt (`0` for `MAYO_1`).
  - `EF` `+32` row-window miss (`MAYO_1/2/3/5`): union bound over the `m - 33`
    capped pivot columns (`47`, `31`, `75`, `109` for `MAYO_1`, `MAYO_2`,
    `MAYO_3`, `MAYO_5`) is `(m - 33) * 16^-33 = (m - 33) * 2^-132`
    (`2^-126.445`, `2^-127.046`, `2^-125.771`, `2^-125.232` per signing
    attempt).

## Classification and limits

Informational / Confirmed / Implementation under the classification policy.
Both bounded scans are deliberate, code-commented constant-time optimizations
that diverge from Algorithms 1–2 in the specification (which do not document
either window) and from `mayo.sage`. The finding remains Informational because:
(i) through the submitted NIST API, `A` is derived from SHAKE256 output and the
secret key rather than attacker-chosen matrix entries, so an honest signer hits
either window only with negligible probability (`~2^-132` back-substitution;
`<= 2^-125` `EF` row window per signing attempt); (ii) verification and KAT
interoperability are unaffected; and (iii) even on a missed window, the worst
consequence would be a single non-verifying signature returned with a success
code (or a harmless extra signing retry)—neither an EUF-CMA forgery nor secret
key leakage.

## Remediation

Either document both `+32` bounded windows and their `<= 2^-125` failure bounds
normatively in Algorithms 1–2 of the specification, or scan all rows up to
`m - 1` in `EF` and all columns up to `k * o - 1` in constant time to match
Algorithms 1–2 unconditionally; checking `A * x == y` in constant time after
back-substitution and treating any mismatch as a rank failure also prevents
returning `1` with an invalid solution or on an unsolvable rank-`(m - 1)`
system.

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
