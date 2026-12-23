# MQOM-17 — Informational: Section 4 alternative folding and low-memory pseudocode omits log2|F|, leaves OT.FromLeafPosition undefined, and relies on implicit 1-indexed bit numbering

Severity: Informational
Status: Confirmed
Layer: Design
Affected: Specification Section 4.1–4.2 alternative descriptions (MQOM-spec.pdf Algorithms 37, 38, 40, 42, and 43, physical pp. 61–66 / printed pp. 57–62) across all 18 On-Ramp Round 3 parameter sets (all 12 GF(16) sets for Algorithms 37–38, all 9 One-Tree sets for Algorithms 42–43, and all 9 Correlated-Tree sets for Algorithm 40); the primary normative Section 2.5 algorithms (Algorithms 11, 12, 22, 28, 29, and OT.LeafPosition) are complete, and all 36 shipped C directories and Reference_Implementation_Python implement the intended formulas and are unaffected
Discovery: Moderate
Exploitation: No interoperability failure against the primary Section 2.5 specification (Algorithms 11, 12, 22, 28, 29, and OT.LeafPosition are complete, and Section 4.1–4.2 explicitly present Algorithms 38–43 as alternative low-memory/incremental descriptions): if implemented literally from Section 4.1, Algorithms 37–38 omit the log2|F| factor and truncate all 12 GF(16) sets to 1/4 width (96/144/192 vs 384/576/768 bits) while Section 4.1 p. 61's invariant prints `sum_{k=0}^i` (failing 255/255 non-trivial steps); in Section 4.2, Algorithms 42–43 call OT.FromLeafPosition(k) without defining the inverse formula (uniquely determined as the inverse of Section 2.5.4's OT.LeafPosition, verified bijective across all 376,576/376,576 OT leaves in C and Python) and Algorithm 42's Output omits `hidden_leaves`; as a clarity note, Algorithm 40 line 8's (log2(N) - j)-th bit test is correct under Section 2.5.7's 1-indexed LSB-first `Bits_l` convention (matching 100% of challenges, though misreading it as 0-based as in Section 3.1's integer decomposition would mismatch 255/256, 2,047/2,048, and 4,095/4,096 challenges, and line 15 writes `path` instead of `path[e]`); shipped C and Python implementations use the intended formulas and are unaffected
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

## Defect

The primary normative BLC and GGM-tree algorithms in Section 2.5 of
[`MQOM-spec.pdf`](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/MQOM_specifications.pdf) (v3.0, August 31, 2026; SHA-256
`489942de99a8001b77f8abc46bf93524aeb4719c46f23f8f6cb139d9eaeaac45`) —
including Algorithms 11 and 12 (`BLC.ConvertToLine` /
`BLC.ConvertToLineEvaluation`), Algorithm 22 (`CT.SmallGGMTree.Open`),
Algorithms 28 and 29 (`OT.BigGGMTree.Open` / `PartiallyExpand`), and
`OT.LeafPosition` (§2.5.4) — are complete. Section 4 explicitly introduces
optimized Gray-code folding (§4.1, Algorithms 37–38, physical pp. 61–62 /
printed pp. 57–58; *"Algorithm 38 presents an alternative description of
`BLC.ConvertToLine`"*) and low-memory GGM-tree routines (§4.2, Algorithms
39–43, physical pp. 63–66 / printed pp. 59–62; *"alternative description"* for
Algorithms 39/40 and 41/42, *"memory-efficient description"* for Algorithm 43).
Three pseudocode defects and clarity issues affect these Section 4.1–4.2
alternative descriptions across all 18 parameter sets:

1. **Algorithms 37–38 omit the `log2(|F|)` factor (1/4 width truncation on all
   12 `GF(16)` sets if implemented literally from §4.1) and §4.1 prints a
   broken loop-invariant sum
   ([`MQOM-spec.pdf`](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/MQOM_specifications.pdf), physical pp. 61–62 / printed pp. 57–58):**
   - Algorithm 37 (`BLC.ComputeFolding`, Input and lines 1–2) and Algorithm 38
     (`BLC.ConvertToLine`, lines 3–4) declare the bit-width of `raw_i`, `acc`,
     and `fd_j` as `{0, 1}^{n + mu * eta}` instead of
     `{0, 1}^{(n + mu * eta) * log2(|F|)} = {0, 1}^{8 * (|x|_8 + |u|_8)}`.
     Indeed, Algorithm 38 line 7 itself computes
     `raw_i <- SeedExpand(salt, e, lseed[e][i], |x|_8 + |u|_8)`, directly
     contradicting its own `{0, 1}^{n + mu * eta}` declarations at lines 3–4
     (and matching the primary Algorithm 11 line 5).
     While the omitted factor `log2(|F|) = 1` is invisible on the six `GF(2)`
     sets (`288 / 432 / 576` bits), on all **12 `GF(16)` sets** (`log2(|F|) = 4`)
     the printed width is **one quarter** of the required length:
     `96` vs `384` bits (`12` vs `48` bytes) at Category 1,
     `144` vs `576` bits (`18` vs `72` bytes) at Category 3, and
     `192` vs `768` bits (`24` vs `96` bytes) at Category 5 — discarding `75%`
     of every expanded leaf tape (the trailing `5/8` of `x` and `100%` of `u`).
   - On physical p. 61 (printed p. 57), the §4.1 loop-invariant identity prints:

     ```text
     sum_{j=0}^{i} (w_j - w_{j+1}) * sum_{k=0}^{i} raw_k
       = sum_{k=0}^{i} w_k * raw_k - w_{i+1} * sum_{k=0}^{i} raw_k
     ```

     The inner sum upper bound on the left-hand side is printed as `i` instead
     of `j` (and writes `w_j` rather than `omega_j`). Because `sum_{k=0}^i
     raw_k` is independent of `j`, the printed left-hand side telescopes to
     `(w_0 - w_{i+1}) * sum_{k=0}^i raw_k = -w_{i+1} * sum_{k=0}^i raw_k`,
     missing the entire `sum_{k=0}^i w_k * raw_k` folding term on every
     non-trivial step `i >= 1`. The intended summation-by-parts identity uses
     inner upper bound `j`: `sum_{j=0}^i (omega_j - omega_{j+1}) * sum_{k=0}^j
     raw_k`.
   - Shipped C
     (`blc/blc_convert.h:14,103-104,260-261` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/blc/blc_convert.h#L103-L104`),
     byte-identical across all 36 directories) and Python
     (`mqom/blc.py:61` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/blc.py#L61`))
     allocate and fold the full `|x|_8 + |u|_8` byte strings and are unaffected.

2. **Algorithms 42 and 43 invoke `OT.FromLeafPosition(k)` without an explicit
   formula definition, and Algorithm 42 omits `hidden_leaves` from `Output:`
   ([`MQOM-spec.pdf`](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/MQOM_specifications.pdf), physical pp. 65–66 / printed pp. 61–62):**
   - Algorithm 42 (`OT.BigGGMTree.OpenWithoutTree`, physical p. 65 line 22)
     writes `hidden_leaves.Append(key = OT.FromLeafPosition(k), value = node)`
     and Algorithm 43 (`OT.BigGGMTree.PartiallyExpand`, physical p. 66 line 23)
     writes `lseed_all[OT.FromLeafPosition(k)] = node`. Searching the entire
     108-page specification confirms `FromLeafPosition` occurs **only at those
     two call sites** (`0` definitions anywhere in the PDF). Section 2.5.4
     (physical p. 37 / printed p. 33) defines `OT.LeafPosition(i)` and
     `OT.LeafDepth(i)` (while also mixing `h`, `h_B`, and §3.1's `h_L` for
     `ceil(log2(tau * N))`), but omits an explicit definition of the inverse
     map `OT.FromLeafPosition(k)`.
   - Because `OT.LeafPosition(i)` is a defined bijection from
     `{0, ..., tau * N - 1}` onto `{tau * N, ..., 2 * tau * N - 1}` (mapping
     deep leaves to `2^{h_B} .. 2 * tau * N - 1` and shallow leaves to
     `tau * N .. 2^{h_B} - 1`, as `tau` is never a power of two in any of the
     nine OT sets: `tau in {10, 12, 17, 19, 22, 25, 26, 36}`), its mathematical
     inverse `OT.FromLeafPosition(k)` is uniquely determined. Shipped C
     (`ggm_tree/ggm_tree_large.h:32-37` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ot/ggm_tree/ggm_tree_large.h#L32-L37`),
     byte-identical across all 36 directories) and Python
     (`mqom/ggm.py:117-123` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/ggm.py#L117-L123`))
     implement this exact piecewise inverse:

     ```text
     OT.FromLeafPosition(k) = k - 2^{h_B}            if k >= 2^{h_B}
                              k - 2^{h_B} + tau * N  if tau * N <= k < 2^{h_B}
     ```

     and are unaffected.
   - In addition, Algorithm 42's header on physical p. 65 declares
     `Output: sibling path path`, omitting `hidden_leaves` even though line 23
     returns `(path, hidden_leaves)` and Algorithm 41 line 3 unpacks
     `(path, hidden_leaves)`.

3. **Clarity note on Algorithm 40 line 8's `(log2(N) - j)`-th bit test and
   line 15's `path` typo ([`MQOM-spec.pdf`](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/MQOM_specifications.pdf), physical p. 64 /
   printed p. 60):**
   - Algorithm 40 (`CT.SmallGGMTree.OpenWithoutTree`) sets
     `lidx <- N + i*[e]` (line 1) and tests at line 8:
     `if the (log2(N) - j)-th bit of lidx is 1 then` for `j = 0 .. log2(N) - 1`.
   - Under the specification's own bit-indexing definition — §2.5.7 (physical
     p. 44 / printed p. 40), which defines `Bits_l(v) = (b_1, ..., b_l)` as
     **1-indexed, LSB-first** (bit `r` has weight `2^{r-1}`) — **Algorithm 40
     line 8 is correct**: bit `log2(N) - j` has weight `2^{log2(N) - 1 - j}`,
     matching Algorithm 22 (`CT.SmallGGMTree.Open`, physical p. 36) and C
     `ggm_tree/ggm_tree_small.c:242` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/ggm_tree/ggm_tree_small.c#L242`)
     (`(num_leaf >> (MQOM3_PARAM_NB_EVALS_LOG - 1 - j)) & 0x01`) for `100%` of
     challenges, while making line 1's `N +` sentinel bit at weight
     `2^{log2(N)}` unused.
   - As a clarity note, however, line 8 does not cite `Bits_l`, §3.1 (physical
     p. 46 / printed p. 42) uses 0-based subscripts
     (`i = sum_{j=0}^{16} i_j * 2^j`), and C/Python shifts `(lidx >> pos) & 1`
     are 0-based. If an implementer misread line 8 as 0-based (especially given
     the unused `N +` offset in line 1), `j = 0` would read the constant `N +`
     sentinel bit (`1`), bit `0` of `i*[e]` would never be inspected, and
     opening would mismatch Algorithm 22 and C on **`N - 1` of `N` challenges**
     (`255 / 256`, `2,047 / 2,048`, and `4,095 / 4,096`, matching only
     `i*[e] = N - 1`).
   - Algorithm 40 line 15 also writes `return (path, hidden)` instead of
     `return (path[e], hidden)`, mismatched against lines 9 and 12 (`path[e][...]`)
     and the `Output:` declaration (`path[e]`).

## Evidence

The standalone reproducer [`reproduce_mqom_17.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MQOM/reproduce_mqom_17.py) pins
`MQOM-spec.pdf`, `blc/blc_convert.h`, `ggm_tree/ggm_tree_large.h`,
`ggm_tree/ggm_tree_small.c`, and all `18` `mqom3_parameters_*.h` headers
across all `36` C directories (verifying all `18` parameter tuples against the
parsed header definitions) plus Python `mqom/blc.py` and `mqom/ggm.py`,
extracts `pdftotext` anchors across physical pp. 36–37, 44, 46, and 61–66
(confirming §4.1–§4.2's *"alternative description"* / *"memory-efficient
description"* labels plus a full 108-page PDF scan), and confirms:

- **Algorithms 37–38 & §4.1 invariant:**
  - `pdftotext` verifies `{0, 1}^{n + mu * eta}` in Alg 37 Input/lines 1–2 and
    Alg 38 lines 3–4 (contrasted with `|x|_8 + |u|_8` at Alg 38 line 7) and the
    four `i` upper limits (`sum_{k=0}^i`) on physical p. 61.
  - Across all `18` parameter sets, all `6` `GF(2)` sets agree (`ratio = 1`),
    whereas all `12` `GF(16)` sets suffer exact `1/4` width truncation (`96` vs
    `384`, `144` vs `576`, `192` vs `768` bits) if implemented literally from
    §4.1's type declarations.
  - On a concrete `mqom3_cat1_gf16_fast` (`N = 256`, `K = GF(2^8)`, Table 6
    `GF(16) -> GF(256)` morphism) folding witness, full `384`-bit (`48`-byte)
    Gray-code folding matches direct `\sum \omega_i (\bar{x}_i, \bar{u}_i)`
    across all `64 + 16` coordinates (`100%`), whereas the printed `96`-bit
    (`12`-byte) width truncates `36 / 48` bytes (zeroing `39` non-zero tail `x`
    coordinates and all `16 / 16` `u` coordinates).
  - Over all `256` steps `i = 0..255` on the full `80`-coordinate vector, the
    printed `sum_{k=0}^i` LHS fails the p. 61 invariant on **`255 / 255`**
    non-trivial steps `i >= 1` (`255 / 256` total), while the corrected
    `sum_{k=0}^j` LHS matches the RHS on **`256 / 256`** steps.
- **Algorithms 42–43 `OT.FromLeafPosition(k)`:**
  - Full 108-page `pdftotext` search finds exactly **`2` occurrences** of
    `FromLeafPosition` (Alg 42 line 22, Alg 43 line 23) and **`0` definitions**
    anywhere in the specification, and confirms Alg 42 `Output: sibling path
    path` omits `hidden_leaves`.
  - Exhaustive check across all `9` OT parameter sets confirms C
    `ggm_tree_large.h:32-37` and Python `mqom/ggm.py:117-123` agree identically
    and form the exact bijection inverse of §2.5.4 `OT.LeafPosition(i)` on all
    **`376,576 / 376,576`** leaves.
- **Algorithm 40 line 8 small-tree bit indexing (clarity note):**
  - Exhaustive tree-expansion tests across all `N` challenges for every CT tree
    size confirm that §2.5.7's 1-indexed `Bits_l` convention / C
    `(lidx >> (log2(N) - 1 - j)) & 1` matches Alg 22 and C
    `ggm_tree_small.c:242` on **`100%`** (`256/256`, `2,048/2,048`,
    `4,096/4,096`) of challenges, whereas a 0-based misreading
    `(lidx >> (log2(N) - j)) & 1` would mismatch **`255 / 256`** (`N = 256`),
    **`2,047 / 2,048`** (`N = 2048`), and **`4,095 / 4,096`** (`N = 4096`)
    challenges (matching only `i*[e] = N - 1`).

## Classification and limits

Informational / Confirmed / Design under the classification policy. Unlike
normative interoperability defects rated `Low` ([FAEST-14](/nist/reports/FAEST-14.html),
[QR-UOV-8](/nist/reports/QR-UOV-8.html), [SDitH-5](/nist/reports/SDitH-5.html), and
[SQIsign-18](/nist/reports/SQIsign-18.html)), here the primary normative Section 2.5
algorithms (Algorithms 11, 12, 22, 28, 29, and `OT.LeafPosition`) are complete,
and Section 4.1–4.2 explicitly label Algorithms 38, 39/40, and 41/42 as
*"alternative descriptions"* (and Algorithm 43 as a *"memory-efficient
description"*), so no interoperability failure against the required
specification is shown. Furthermore, `OT.FromLeafPosition` is uniquely
determined as the inverse of §2.5.4's defined `OT.LeafPosition`, and Algorithm
40 line 8 is correct under §2.5.7's 1-indexed `Bits_l` convention (making
Item 3 a clarity note). This follows the `Informational` specification-clarity
precedent of [SQIsign-20](/nist/reports/SQIsign-20.html). All 36 shipped C
directories and `Reference_Implementation_Python` implement the intended
formulas and are unaffected.

## Remediation

1. In Algorithms 37 (Input, lines 1–2) and 38 (lines 3–4), change
   `{0, 1}^{n + mu * eta}` to `{0, 1}^{(n + mu * eta) * log2(|F|)}` (or
   `{0, 1}^{8 * (|x|_8 + |u|_8)}`); on physical p. 61, change the inner sum
   upper bound from `i` to `j` and replace `w_j` with `omega_j`.
2. In §2.5.4 (physical p. 37), explicitly define `OT.FromLeafPosition(k)` as
   the piecewise inverse of `OT.LeafPosition(i)` (`k - 2^{h_B}` if
   `k >= 2^{h_B}`, else `k - 2^{h_B} + tau * N` for `tau * N <= k < 2^{h_B}`),
   unify `h` / `h_B` / `h_L`, and add `hidden_leaves` to Algorithm 42's
   `Output:` line (physical p. 65).
3. In Algorithm 40 (physical p. 64), state the bit test explicitly via
   `Bits_{log2(N)}(i*[e])[log2(N) - j] = 1` or by weight
   (`floor(i*[e] / 2^{log2(N) - 1 - j}) mod 2 = 1`), drop the unused `N +`
   offset from `lidx`, and fix line 15 to `return (path[e], hidden)`.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_17.py
```

Requires Python 3 and `pdftotext`. Pure read-only verification; leaves
`submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-17
```
