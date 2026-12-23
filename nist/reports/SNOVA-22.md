# SNOVA-22 — Low: Section 1.8 normative pseudocode defects break literal-specification interoperability, KATs, and canonicality

Severity: Low
Status: Confirmed
Layer: Design
Affected: `SNOVA-spec.pdf` §1.8 (Algorithms 1, 2, 3, 5, 11, 12, 14, 15, 19, 20, and 21, physical pages 15–28): Groups 1–4, 6, and 7 affect the nine recommended Table 5 parameter sets and/or Table 6 alternatives, whereas Group 5 (Algorithms 11 and 19 symmetric branch) applies only to the optional odd-characteristic symmetric mode (§1.6, p. 13; all Table 5 and Table 6 sets are asymmetric); the submitted C trees are internally consistent across all nine recommended Table 5 sets and non-`l=2` alternatives (see `SNOVA-7` for `l=2` cross-tree divergence)
Discovery: Moderate
Exploitation: Literal-specification interoperability, KAT-reproducibility, and canonicality failures across all seven §1.8 defect groups — including `+1`-byte `pk`/`sig` length inflation on `9/9` recommended Table 5 sets (Alg 1), `6/6` odd-`q` PK and `5/6` signature out-of-bounds loop iterations plus missed partial-block checks (Alg 2), `1000` vs. `680` packed entries with `180` omitted upper-triangular entries in optional odd-`q` symmetric mode (Algs 11/19, e.g., `q=19, o=4, l=4, m1=5`), and live `0/5` verification against unmodified C `crypto_sign_open` when following Alg 12's "skip line 4" prose on `SNOVA_I_S` and `SNOVA_I_K` or squeezing full `N_b`-byte blocks (`56` vs. `52` B) on `Alt-A`; no forgery or key recovery against the submitted C implementations
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

## Inconsistencies

A line-by-line audit of `SNOVA-spec.pdf` §1.8 (physical pages 15–28, where
printed and physical page numbers coincide) against the byte-identical C
reference implementation (`Reference_Implementation/*/snova_ref.c`, `snova.h`,
and `Additional_Implementations/generic/snova_ref.c`) identifies seven distinct
groups of normative pseudocode defects. Note that page 15 explicitly fixes the
pseudocode conventions: *"The for loops are up to and including"* and *"The set
indices start at 0."* Shorthand labels below refer to the following Table 6
alternative parameter rows (`SNOVA-spec.pdf` p. 30, `(v, o, q, l, r, m1, m2)`):
`Alt-A` = `(27, 4, 19, 4, 6, 5, 96)`, `Alt-B` = `(27, 5, 13, 4, 4, 5, 80)`,
`Alt-C` = `(39, 5, 11, 4, 6, 7, 120)`, `Alt-D` = `(38, 5, 19, 4, 6, 7, 120)`,
`Alt-E` = `(40, 5, 19, 5, 6, 6, 150)`, `Alt-F` = `(47, 6, 19, 4, 6, 9, 144)`,
and `q16-III-l5` = `(27, 4, 16, 5, 5, 4, 100)` (all matching
[`alternative-parameters.csv`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/SNOVA/alternative-parameters.csv)).

1. **§1.8.1 prose `q^i` typo and Algorithm 1 off-by-one + missing truncation (pp. 15–16):**
   - Page 15 prose checks illegal byte encodings via
     `s_b = sum_{i=0}^{N_b - 1} c_{b,i} * q^i >= q^{N_q}` (`q^i` instead of
     `256^i`; Algorithm 2 line 3 writes `(256)^i`). Because
     `sum_{i=0}^{7} 255 * 19^i = 240,600,476,400 < 19^{15} = 15,181,127,029,874,798,299`,
     the printed prose formula never triggers for any 8-byte input on `q = 19`.
   - Algorithm 1 line 2 writes `for j <- 0 to ceil((n - 1) / N_q) do`. Under
     inclusive loops this runs `ceil((n - 1) / N_q) + 1` iterations, emitting
     one extra `N_b`-byte block (and reading `a_{i + j N_q}` past `a_{n-1}`)
     whenever `n mod N_q != 1`. Across **all `9/9` recommended Table 5 sets**
     (`q = 16, N_q = 2, N_b = 1`, where both `NUMGF_PK` and `NUMGF_SIGNATURE`
     are even), literal Algorithm 1 inflates both `pk` and `sig` by **`+1` byte**
     (and inflates `13/13` Table 6 `pk`s and `12/13` `sig`s by `+1..+13` B;
     only `q16-III-l5` `sig` has odd `775` elements).
   - Even if `ceil` is corrected to `floor`, Algorithm 1 unconditionally appends
     all `N_b` bytes per block with no truncation to
     `BYTES_GF(n) = floor((N_b * n + N_q - 1) / N_q)` (unlike C's `compress_gf`
     at `snova_ref.c:285-296` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L285`)),
     still inflating both `pk` and `sig` on Table 6 Alternatives **A, B, D, F**
     (`(+5,+3)`, `(+4,+6)`, `(+2,+1)`, `(+3,+1)` B).

2. **Algorithm 2 out-of-bounds iteration and missed partial-block canonicality check (p. 16):**
   - Line 2 writes `for j <- 0 to ceil((n - 1) / N_b) do` (inclusive), causing
     an extra out-of-bounds iteration reading past `b_{n-1}` whenever `N_b > 1`
     and `n mod N_b != 1` — affecting **all `6/6` odd-`q` Table 6 public keys**
     (Alts A–F) and **`5/6` odd-`q` signatures** (Alts A, C, D, E, F; Alt-B
     `b_sig = 239 = 34 * 7 + 1` is the sole exception).
   - Lines 4–8 unconditionally loop `for k <- 1 to N_q do` without a target
     element count `num` (whereas C's `expand_gf` at
     `snova_ref.c:319-332` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L319`)
     stops at `out_idx < num` and tests `byte_array[num / 2] & 0xF0` for odd
     `q = 16`). Consequently, line 8's `s_b != 0` check misses all `15/15`
     non-zero high-nibble padding values on `q16-III-l5` (`775` signature
     elements) and misses non-canonical partial final blocks on odd-`q`
     Alternatives A, B, D, F (e.g., `+19^9` on Alt-A's 5-byte 9-element final
     signature block leaves `s_b == 0` after 15 divisions).

3. **Algorithm 3 scrambled variables (p. 16):**
   Line 1 initializes `r <- {}` and never references `r` again; line 2 iterates
   `for b in d do`, lines 4/5/7 overwrite the loop variable `b` using the full
   input byte string `d` (`b <- b || (d mod 16)`, `b <- b || (d / 16)`,
   `b <- b || (d mod q)`), and line 10 returns `b`.

4. **Algorithm 5 omitted AES-128-CTR counter format and initial block (p. 18):**
   Line 2 writes `return AES128CTR(s_public, N)` with no specification of the
   initial 16-byte counter block, counter width (64-bit vs. 128-bit), or byte
   order (big-endian vs. little-endian), in sharp contrast to lines 9–10 which
   explicitly specify 8-byte little-endian `b_64` for `SHAKE128`. All submitted
   implementations (`aes.c:1444-1467, 1738-1765`, `aes_ni.c:105-126`,
   `sage/nistrng/__init__.py:7-18`) use `IV = 0^128` with big-endian counter
   increment.

5. **Algorithms 11 and 19 odd-characteristic symmetric packing/unpacking loop defect (pp. 22, 27):**
   Section 1.6 (p. 13) permits symmetric public matrices only when the field
   characteristic is odd (and Tables 5 and 6 specify asymmetric public matrices
   for every recommended and alternative parameter set), so this defect applies
   only to the optional odd-`q` symmetric mode (not to the Table 5 `q = 16`
   sets). In the symmetric `else` branch, Algorithm 11 lines 19–22 and
   Algorithm 19 lines 26–30 write `for nj <- 0 to o - 1 do; for j1 <- i1 to l - 1 do`
   instead of C's `for nj = ni + 1; nj < SNOVA_o; ++nj` and
   `for j1 = 0; j1 < SNOVA_l; j1++`
   (`snova_ref.c:366-370, 412-419` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L366`)).
   This packs `m1 * o * (o + 1) * l * (l + 1) / 2` entries instead of
   `m1 * o * l * (o * l + 1) / 2`, duplicating diagonal blocks, packing
   lower-block entries, and **completely omitting**
   `m1 * o * (o - 1) * l * (l - 1) / 4` distinct upper-triangular entries
   (`(ni*l + i1, nj*l + j1)` with `ni < nj, j1 < i1`). Evaluated in odd-`q`
   symmetric mode at `Alt-A`'s dimensions (`q = 19, o = 4, l = 4, m1 = 5`),
   literal Algorithms 11/19 emit `1000` entries instead of `680` and omit `180`
   distinct upper-triangular entries. In addition, Algorithm 19 line 19 loops
   `for mi <- 0 to m1 - 1 do` while lines 23 and 28 index unbound `P^{22}_i`.

6. **Algorithms 12 and 14 misleading "skip line 4" KAT-compatibility remark and omitted SHAKE256 squeeze byte lengths (pp. 22–23):**
   - Prose on pp. 22–23 mis-cites Algorithm 12's reorder as *"line 4"* (it is
     **line 3**; line 4 is the index-range comment) and frames skipping it as
     preserving correct self-consistent operation while only losing Round 2
     KAT backward compatibility (*"The reordering is not necessary for a
     correct operation of the algorithms; the step on line 4 can be skipped
     when backward compatibility of KATs is not required."*). While a
     self-consistent signer/verifier pair that both skip line 3 verifies
     internally (`5/5`), Algorithm 15 line 13 and Algorithm 21 line 17
     vectorize `r x l` matrices column-major whereas C compares row-major
     matrices directly against `d` (`snova_ref.c:973, 1331-1336`); skipping
     Algorithm 12 line 3 therefore breaks Round 3 KAT compatibility and
     interoperability with **all Round 3 C verifiers** (for both square `r = l`
     and rectangular `r != l`), not merely Round 2 KATs.
   - Neither Algorithm 12 line 2 (`d <- SHAKE256(pkd || md || salt)`) nor
     Algorithm 14 line 2 (`vb <- SHAKE256(s_secret || md || salt || num_sig)`)
     states the SHAKE256 output byte length (`BYTES_GF(m2)` and
     `BYTES_GF(v * l * r)` in C). Squeezing full `N_b`-byte blocks instead of
     `BYTES_GF(...)` populates trailing bytes of the partial final block with
     non-zero SHAKE output on odd-`q` alternatives where `N_q` does not divide
     `m2` (Alts A: `56` vs. `52` B; B: `42` vs. `38` B; C: `56` vs. `53` B;
     F: `80` vs. `77` B) or `v * l * r` (Alts A, B, C, D, F), changing the
     decoded field elements and breaking C verification and KATs.

7. **Algorithms 15, 20, and 21 indexing, list initialization, and omitted length checks (pp. 24, 28):**
   - Algorithm 15 line 1 writes 1-indexed `i' in {1 ... m1}` while line 5
     computes `i' <- (i + alpha) mod m1 in {0 ... m1 - 1}` (missing `i' = 0`
     and indexing out of bounds at `i' = m1`), and line 9 initializes
     `f_{i,VV} <- 0` instead of `{}` so line 13's `||` yields length
     `o * l * r + 1` (`81` vs. `80` on `SNOVA_I_S`, `97` vs. `96` on
     `SNOVA_I_K`).
   - Algorithm 20 line 1 (`sig[0, ..., |sig| - 16]`) and Algorithm 21 line 3
     (`sig[|sig| - 16, ..., |sig|]`): under p. 15's inclusive indexing, these
     slices overlap at index `|sig| - 16` (`|sig| - 15` bytes for the body) and
     read out of bounds at `sig[|sig|]` (`17` bytes for the salt).
   - Algorithms 20 and 21 omit exact length checks `|sig| == BYTES_SIGNATURE`
     and `|pk| == BYTES_PK` — the exact omission inherited by
     `Additional_Implementations/sage/snova.sage` in [SNOVA-21](/nist/reports/SNOVA-21.html).

## Evidence

`SNOVA/reproduce_snova_22.py` pins `SNOVA-spec.pdf` SHA-256 and `pdftotext`
anchors across pages 15–28, pins `snova.h` and `snova_ref.c` across all 18
`Reference_Implementation` directories and `Additional_Implementations/generic`,
and PASS-gates all seven defect groups empirically:

| Defect group | Empirical PASS-gated witness | Control |
|---|---|---|
| 1. §1.8.1 prose & Alg 1 | `q = 19` max `sum_{i=0}^{7} 255 * 19^i = 240,600,476,400` (`~2.41e11`) `< 19^{15} = 15,181,127,029,874,798,299`; Alg 1 emits **`+1` B** on both `pk` and `sig` for **`9/9` Table 5 sets**; `floor` without truncation still breaks **Alts A, B, D, F** (`+1..+6` B) | C `compress_gf` (`BYTES_GF`) matches all `9/9` Table 5 and `13/13` Table 6 byte sizes |
| 2. Alg 2 OOB & partial-block check | OOB iteration on **`6/6` odd-`q` PKs** and **`5/6` odd-`q` sigs**; literal Alg 2 accepts **`15/15`** non-zero high nibbles on `q16-III-l5` and `+19^9` on `Alt-A` (`rem == 0`) | C `expand_gf` rejects **`15/15`** on `q16-III-l5` and `+19^9` on `Alt-A` (`rem == 1`) |
| 3–4. Alg 3 & Alg 5 AES-CTR | Verbatim scrambled `r`/`b`/`d` anchored on p. 16; unmodified `SNOVA_I_K_AES` `snova_pk_expand` matches little-endian IV=0 on only **`1/16`** blocks and IV=1 on **`0/16`** blocks | Big-endian IV=0 AES-128-CTR matches unmodified C on **`16/16`** blocks |
| 5. Alg 11/19 odd-`q` symmetric branch | Optional odd-`q` symmetric mode (§1.6 p. 13; all Table 5/6 sets are asymmetric) at `Alt-A` dimensions (`q = 19, o = 4, l = 4, m1 = 5`): literal Alg 11/19 packs **`1000`** entries (vs. `680` true upper-triangular entries) and omits **`180`** distinct upper-triangular entries; Alg 19 line 19 `mi` vs. unbound `i` anchored on p. 27 | C `compress_pk`/`expand_pk` emits **`680/680`** with `0` omissions |
| 6a. Alg 12 line 3 ("line 4") skip (live C) | Skipping Alg 12 line 3 yields **`0/5`** acceptance against unmodified C `Reference_Implementation` `crypto_sign_open` on **`SNOVA_I_S`** and **`0/5`** on **`SNOVA_I_K`** (while self-verifying `5/5` against a matching skipped-line-3 verifier) | Keeping Alg 12 line 3 yields **`5/5`** acceptance on both `SNOVA_I_S` and `SNOVA_I_K` |
| 6b. Alg 12/14 omitted squeeze length (live C) | Squeezing full `N_b`-byte blocks (`56` B vs. `52` B) for `h_msg` on `Alt-A` yields **`0/5`** acceptance against unmodified C `generic` Alt-A `crypto_sign_open` (while self-verifying `5/5` under a `56`-B verifier) | Squeezing `BYTES_GF(96) = 52` B yields **`5/5`** acceptance against unmodified C `generic` Alt-A |
| 7. Alg 15 & Alg 20/21 bounds | Alg 15 `i' in {1..m1}` and `f_{i,VV} <- 0` (`81` vs. `80` on `SNOVA_I_S`, `97` vs. `96` on `SNOVA_I_K`); Alg 20/21 inclusive slices on `272` B yield `257`-B body and `17`-B salt overlapping at index `256` and OOB at `272`, with no exact length checks | Zero-based `i' in {0..m1-1}`, `{}` init, `sig[0..|sig|-17]` / `sig[|sig|-16..|sig|-1]`, and exact length checks |

## Classification and limits

Low / Confirmed / Design under the classification policy, matching prior
specification-versus-implementation interoperability findings such as
[SDitH-5](/nist/reports/SDitH-5.html), [QR-UOV-8](/nist/reports/QR-UOV-8.html), and
[FAEST-14](/nist/reports/FAEST-14.html). No forgery or key-recovery attack is claimed
against the submitted C implementations (which are internally consistent across
all nine recommended Table 5 sets and non-`l=2` alternatives; see
[SNOVA-7](/nist/reports/SNOVA-7.html) for `l=2` cross-tree divergence); however, implementing
Algorithms 2, 20, and 21 literally without exact length and partial-block
checks reproduces the SUF-CMA malleability confirmed in [SNOVA-21](/nist/reports/SNOVA-21.html).

## Remediation

Correct `SNOVA-spec.pdf` §1.8 across all seven areas:

1. Fix p. 15 prose `q^i` to `256^i`, change Algorithm 1 line 2 to
   `floor((n - 1) / N_q)` with explicit truncation to `BYTES_GF(n)`, and guard
   `i + j * N_q < n`.
2. Change Algorithm 2 line 2 to `floor((n - 1) / N_b)`, pass the target element
   count `num` into Algorithm 2, cap extraction at `num` elements, and require
   `s_b == 0` after extracting the remaining `< N_q` elements of a partial
   final block.
3. Rewrite Algorithm 3 to accumulate into `r` from the loop byte `b` and return `r`.
4. Specify `AES128CTR` in Algorithm 5 as AES-128 with `IV = 0^128` and
   big-endian counter increment.
5. Fix Algorithms 11 and 19 symmetric branches to `nj <- ni + 1 to o - 1`,
   `j1 <- 0 to l - 1`, and unify `mi`/`i` in Algorithm 19.
6. Update pp. 22–23 prose to cite Algorithm 12 line 3 accurately, state that it
   is mandatory for Round 3 interoperability whenever Algorithm 15/21's
   column-major vectorization is used, and specify exact SHAKE256 squeeze byte
   lengths `BYTES_GF(m2)` (Algorithm 12) and `BYTES_GF(v * l * r)` (Algorithm 14).
7. Fix Algorithm 15 line 1 (`i' in {0..m1-1}`) and line 9 (`f_{i,VV} <- {}`),
   fix Algorithm 20/21 slice bounds (`sig[0..|sig|-17]` and
   `sig[|sig|-16..|sig|-1]`), and add normative `|sig| == BYTES_SIGNATURE` and
   `|pk| == BYTES_PK` checks.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_22.py
```

Requires Python 3 (stdlib only), a C11 compiler, and `pdftotext` (no SageMath
required). Builds strictly inside a temporary directory and leaves the
submitted source tree untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-22
```
