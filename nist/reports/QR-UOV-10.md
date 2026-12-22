# QR-UOV-10 — Informational: Exported qruov_sign accepts an unvalidated caller-supplied seed_pk, enabling full S' recovery under fresh randomness

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Exported core signing API `qruov_sign` (`qruov.h:81`) across `Reference_Implementation/ref`, `Optimized_Implementation/opt`, and `Optimized_Implementation/avx2` and all 15 parameter sets (6 main `q = 127` sets and 9 Appendix B `q = 31` / `q = 7` sets, both AES and SHAKE options); the NIST wrapper `crypto_sign` (`sign.c:30`) and `QR-UOV-spec.pdf` Algorithm 2 (p. 18) are unaffected
Discovery: Moderate
Exploitation: End-to-end key recovery and fresh-message forgery demonstrated on `1q127L3-shake` against unmodified `Optimized_Implementation/avx2` via 14,040 fresh-randomness calls to `qruov_sign` across 26 attacker-chosen `seed_pk'` values (zero randomness reuse), recovering 100% of `S'` (`2,808 / 2,808` bytes) and forging a fresh message accepted (`rc == 0`) by unmodified `crypto_sign_open`; requires direct caller access to the lower-level `qruov_sign` C API with attacker-controlled `seed_pk` and is not reachable through NIST `crypto_sign`
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (cross-candidate audit inspired by the mismatched-public-key FAEST analysis in Anthropic crypto-notes 000006-faest)
Date: 2026-12-22

## Defect

Across all three submitted Round 3 C trees (`Reference_Implementation/ref`,
`Optimized_Implementation/opt`, and `Optimized_Implementation/avx2`) and all 15
parameter sets, the public header
`qruov.h:81` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/qruov.h#L81`)
(byte-identical across all three trees) exports the core signing function with
`seed_pk` and `seed_sk` as separate arguments:

```c
int qruov_sign(const SEED_PK seed_pk, const SEED_SK seed_sk,
               const SEED_SK seed_y, const SEED_SK seed_r,
               const SEED_SK seed_sol, const uint8_t msg[],
               size_t msg_len, SALT sig_r, SIG_S sig_s);
```

In both signing implementations —
`qruov_common.c:137-163` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/qruov_common.c#L137`)
(`qruov_common_sign_scalar`, invoked by `ref/qruov.c:79` and `opt/qruov.c:182`)
and
`avx2/qruov.c:216-238` (`QR-UOV/submission/QR_UOV - Round3/Optimized_Implementation/avx2/qruov.c#L216`)
(`avx2` `qruov_sign`) — the function expands `S'` from `seed_sk` via
`prepare_sd_from_seed(sd, seed_sk)` and passes the caller-supplied `seed_pk`
directly into `sign_build_system` and `qruov_common_sign_solve_oil` without
ever verifying that `seed_pk == prepare_seed_pk_from_seed(seed_sk)`.

By contrast, `QR-UOV-spec.pdf` Algorithm 2 (`Sign(M, sk)`, p. 18, lines 1–2)
takes only `(M, sk)` and derives `(S', seed_pk) <- Expand_sk(seed_sk)`
internally, and the NIST API wrapper `crypto_sign` in
`sign.c:21-47` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/sign.c#L21`)
(byte-identical across `ref`, `opt`, and `avx2`) always calls
`prepare_seed_pk_from_seed(seed_pk, seed_sk)` at line 30 before invoking
`qruov_sign`. Neither the specification nor NIST `crypto_sign` is affected.

### Algebraic key recovery under fresh randomness

This is a cross-candidate analogue of the mismatched-public-key signing misuse
attack on FAEST documented in
[`anthropics/crypto-notes` (`000006-faest`)](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000006-faest).
If a downstream caller or wrapper invokes `qruov_sign` with attacker-chosen
`seed_pk'` values while holding the victim's `seed_sk` fixed — **even when
every single call uses fresh, independent randomness `(seed_y, seed_r,
seed_sol)`** — the attacker recovers the entire secret oil matrix `S'` in four
polynomial-time steps without ever observing `seed_sk`:

1. **Linear recovery of alternate public key `P_3'` per wrong `seed_pk'`.**
   On input `(seed_pk', seed_sk)`, `qruov_sign` expands `(P_1'^(eq), P_2'^(eq))`
   from `seed_pk'`, sets `s = +/- (v, o)` with `v = y - S' o`, and solves the
   central equations so that for every `eq in {0, ..., m - 1}`,
   `(v^T P_1'^(eq) v + 2 v^T P_2'^(eq) o + o^T P_3'^(eq) o)[perm(0)] = t'_eq`
   over `F_q`, where
   `P_3'^(eq) = -S'^T P_1'^(eq) S' + S'^T P_2'^(eq) + P_2'^(eq)^T S'`
   is the exact alternate public-key matrix for `(seed_pk', seed_sk)` (sign
   canonicalization `+/- s` leaves every homogeneous degree-2 term unchanged).
   Each `P_3'^(eq)` has `D = L * M * (M + 1) / 2` scalar unknowns over `F_q`.
   Collecting `Q >= D` signatures under one fixed `seed_pk'` produces one
   shared `Q x D` linear system over `F_q` (rows built from `o` alone via
   `sigmap_sym_features`, identical across all `m` equations) with `m`
   right-hand-side columns `t'_eq - (v^T P_1'^(eq) v + 2 v^T P_2'^(eq) o)[perm(0)]`.
   One Gaussian elimination recovers all `m` matrices `P_3'^(eq)` simultaneously.
2. **Stacking diagonal equations across `K` public seeds.**
   Combine the victim's real public key (`k = 0`, zero queries) with `K - 1`
   attacker-chosen wrong `seed_pk'` values, where
   `K = ceil(V(V + 3) / (2m))` so that `K * m >= V(V + 1)/2 + V`. Let
   `A = F_q[x]/(f) ~= F_{q^L}` be the QR-UOV extension field and let
   `s_a in A^V` (`a = 0, ..., M - 1`) denote column `a` of `S'`. Indexing all
   `R = K * m` equations by `r = k * m + eq`, the `(a, a)` diagonal entry of
   each `P_3'^(r)` satisfies
   `(P_3'^(r))_{a, a} = -s_a^T P_1'^(r) s_a + 2 (P_2'^(r))_a^T s_a`
   over `A`.
3. **One-shot quadratic annihilation via a shared left kernel `N`.**
   Expanding `-s_a^T P_1'^(r) s_a` over upper-triangular pairs `0 <= i <= j < V`
   gives a linear combination of the `D_q = V(V + 1) / 2` quadratic monomials
   `(s_{a,i}^2, 2 s_{a,i} s_{a,j})` whose coefficients are literally the public
   upper triangle of `P_1'^(r)`. Stacking all `R = K * m` rows forms a single
   shared `R x D_q` public matrix `M_quad` over `A` (independent of `a` and
   computable solely from the `K` public seeds). Computing a left-kernel basis
   `N` (`N * M_quad = 0`, of dimension `d_ker = K * m - D_q >= V`) **once** over
   `A` annihilates every quadratic term in all `M` columns simultaneously.
4. **Decoupled linear recovery of all `M` columns of `S'` and forgery.**
   Multiplying the diagonal equations on the left by `N` yields, for each
   column `a in {0, ..., M - 1}` independently, a small `d_ker x V` linear
   system over `A`:
   `(N * L_a) s_a = 2^-1 * (N * y_a)`,
   where row `r` of `L_a` is column `a` of `P_2'^(r)` and `y_a[r] = (P_3'^(r))_{a,a}`
   (`2` is invertible in odd characteristic `q in {127, 31, 7}`). Solving these
   `M` independent systems recovers 100% of `S'`. Because QR-UOV signing
   requires only `(seed_pk, S')` (as also witnessed in [QR-UOV-7](/nist/reports/QR-UOV-7.html)),
   the attacker immediately signs arbitrary fresh messages under the victim's
   real `pk` that pass unmodified `crypto_sign_open`.

### Query complexity across submitted parameter sets

Using the decoupled diagonal method (`K = ceil(V(V + 3) / (2m))`, `K - 1` wrong
`seed_pk'` values, minimum `D = L * M * (M + 1) / 2` signatures per wrong
`seed_pk'`), full `S'` recovery across all six main `q = 127` parameter sets
requires between `5,250` (`2^12.36`) and `94,500` (`2^16.53`) mismatched
`qruov_sign` calls:

| Parameter set | Cat | `(V, M, m, L)` | `D = L M(M+1)/2` | `D_q = V(V+1)/2` | `K` (`K - 1` wrong) | `d_ker` | Min queries `(K - 1) D` | `log2` |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `1q127L3` | I | `(52, 18, 54, 3)` | `513` | `1,378` | `27` (`26`) | `80` | `13,338` | `13.70` |
| `1q127L10` | I | `(54, 6, 60, 10)` | `210` | `1,485` | `26` (`25`) | `75` | `5,250` | `12.36` |
| `3q127L3` | III | `(76, 26, 78, 3)` | `1,053` | `2,926` | `39` (`38`) | `116` | `40,014` | `15.29` |
| `3q127L10` | III | `(82, 9, 90, 10)` | `450` | `3,403` | `39` (`38`) | `107` | `17,100` | `14.06` |
| `5q127L3` | V | `(102, 35, 105, 3)` | `1,890` | `5,253` | `51` (`50`) | `102` | `94,500` | `16.53` |
| `5q127L10` | V | `(104, 11, 110, 10)` | `660` | `5,460` | `51` (`50`) | `150` | `33,000` | `15.01` |

The same formula applies to all nine Appendix B parameter sets (`q = 31` and
`q = 7`, tabulated in full by the reproducer JSON), with minimum query counts
ranging from `7,280` (`1q31L10`, `K = 27`, `D = 280`) to `115,596` (`5q31L3`,
`K = 53`, `D = 2,223`) and `15,400`–`112,100` across `1q7L10`–`5q7L10`.
(Remark: because `N` also annihilates the symmetrized quadratic terms in
off-diagonal entries `(P_3'^(r))_{a,b}` for `a < b`, solving a coupled linear
system across all `M` columns can reduce `K` by at most `1` whenever
`D_q < (K - 1) m < D_q + V` — for instance `K = 26` / `12,825` minimum queries
on `1q127L3` — whereas the decoupled diagonal method solves each column
independently in `O(V^3)` ring operations.)

## Evidence

The standalone reproducer pins `QR-UOV-spec.pdf` plus `qruov.h`,
`qruov_common.c`, `qruov_common.h`, `sign.c`, `qrop.c`, `qruov.c`,
`qruov_param.h`, `qruov_tau.h`, and `prg.c` across all three trees (`ref`,
`opt`, `avx2`), verifies all source and specification clauses, and builds all
C witnesses inside a temporary directory (`14 / 14` checks PASS in `6.95 s`
total on a 28-core x86-64 host):

- **Cross-tree parity (`ref`, `opt`, `avx2` on `1q127L3-shake`):** all three
  unmodified trees accept a mismatched `seed_pk' != prepare_seed_pk_from_seed(seed_sk)`
  in `qruov_sign` (`rc == 0`), produce byte-identical signatures (`SHA-256`
  prefix `42a3ca89053ba272`), verify under the alternate `(seed_pk', pk_p3')`
  (`1`), and fail verification under the victim's real `pk` (`0`).
- **Live end-to-end key recovery and fresh-message forgery on `1q127L3-shake`
  (unmodified `Optimized_Implementation/avx2`, `16` threads, `3.01 s` total C
  runtime):**
  - *Fresh-randomness oracle collection (`1.18 s`, combined with Stage 1):*
    `26` attacker-chosen wrong `seed_pk'` values x `540` calls = `14,040` calls
    to unmodified `qruov_sign` (strictly isolated behind an oracle holding
    `victim_sk`; attacker code never reads `victim_sk` or `sd`), with `0`
    duplicate `seed_y`, `0` duplicate `seed_r`, `0` duplicate `seed_sol`, `0`
    duplicate salts `sig_r`, and `0` rank retries.
  - *Stage 1 (`P_3'` linear recovery):* `26 / 26` `540 x 513` systems over
    `F_127` achieve full rank `513` with `0` residual errors across all
    overdetermined rows; post-hoc evaluation confirms `720,252 / 720,252`
    (`100%`) recovered `P_3'` coefficients match `qruov_keygen(seed_pk',
    victim_sk)` bit-for-bit.
  - *Stage 2 (shared left kernel over `F_127[x]/(x^3 - x - 1)`, `1.17 s`):*
    stacking `1` real `pk` + `26` recovered `P_3'` keys (`R = 1,458` rows,
    `D_q = 1,378` columns) gives `rank(M_quad) = 1,378` and left-kernel
    dimension `d_ker = 80`, with `0` errors across all `80 x 1,378` entries of
    `N * M_quad`.
  - *Stage 3 (`S'` column recovery, `0.60 s`):* `18 / 18` decoupled `80 x 52`
    linear systems over `F_127[x]/(x^3 - x - 1)` achieve full rank `52` with
    `0` residual errors across all `504` overdetermined check equations;
    post-hoc evaluation confirms `2,808 / 2,808` bytes (`100%`) of recovered
    `S'` match `prepare_sd_from_seed(victim_sk)`.
  - *Stage 4 (fresh-message forgery and negative control, `0.004 s`):* signing
    a fresh never-queried message using only `(real_pk[0:16], recovered_S')`
    (zero `seed_sk`) succeeds (`rc == 0`) and is accepted (`rc == 0`, exact
    message match) by unmodified `crypto_sign_open(..., real_pk)`. Corrupting
    one coefficient of `recovered_S'` before signing causes `crypto_sign_open`
    to reject (`rc == -1`).
- **Controls:**
  - *Honest NIST `crypto_sign` and Specification Algorithm 2 control:*
    `sign.c:30` (byte-identical across `ref`, `opt`, `avx2`) always executes
    `prepare_seed_pk_from_seed(seed_pk, seed_sk)` before invoking `qruov_sign`;
    `QR-UOV-spec.pdf` Algorithm 2 (p. 18, lines 1–2) derives `seed_pk`
    internally from `seed_sk`; live `crypto_sign` + `crypto_sign_open` passes
    (`rc == 0`) across all three trees.
  - *Repaired `qruov_sign` validation control:* inserting a constant-time
    `prepare_seed_pk_from_seed` equality guard at the entry of `qruov_sign` in
    temporary copies of `ref`, `opt`, and `avx2` preserves honest `(seed_pk,
    seed_sk)` execution (`rc == 0`, byte-identical signatures) while rejecting
    `26 / 26` mismatched `seed_pk'` calls (`rc == -1`, `0` signatures released)
    across all three trees.

## Classification and limits

Informational / Confirmed / Implementation. Under the project classification
policy, a defect that requires inputs an honest party never produces through
the specified NIST API stays Informational: `QR-UOV-spec.pdf` Algorithm 2
derives `seed_pk` internally from `seed_sk`, and `crypto_sign` (`sign.c:30`)
enforces that invariant unconditionally, so neither single-key EUF-CMA nor any
caller of the NIST `crypto_sign_*` API is affected. The issue is confined to
the lower-level exported `qruov_sign` C API, analogous in scope to
[SNOVA-9](/nist/reports/SNOVA-9.html) and [UOV-12](/nist/reports/UOV-12.html). Unlike
[QR-UOV-3](/nist/reports/QR-UOV-3.html), however, exploiting a mismatched-`seed_pk` misuse of
`qruov_sign` requires **no randomness reuse**, so any downstream application,
HSM wrapper, or batch-signing integration that calls `qruov_sign` directly with
an externally supplied `seed_pk` suffers complete `S'` recovery even with a
perfect RNG. (`qruov_keygen` at `qruov.h:80` takes the same separate
`(seed_pk, seed_sk)` arguments, though mismatched seeds there only emit an
alternate public key rather than acting as a signing oracle on an existing key.)

## Remediation

Either remove the separate `seed_pk` argument from `qruov_sign` and derive
`seed_pk` internally from `seed_sk` via `prepare_seed_pk_from_seed` (matching
Algorithm 2 of `QR-UOV-spec.pdf`), or validate the caller-supplied `seed_pk` at
the entry of `qruov_sign` (and `qruov_common_sign_scalar`) against
`prepare_seed_pk_from_seed(expected_seed_pk, seed_sk)` in constant time and
return `-1` immediately on mismatch (wiping `expected_seed_pk`).

## Reproduction

```sh
python3 QR-UOV/reproduce_qruov_10.py
```

Requires Python 3, `gcc`, OpenSSL development headers (`-lcrypto`), and
`pdftotext`. Automatically exercises unmodified `Optimized_Implementation/avx2`
on x86-64 hosts with AVX2/BMI2/AES-NI support and falls back to unmodified
`Reference_Implementation/ref` otherwise. Builds strictly inside a temporary
directory and leaves all submitted source trees untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py QR-UOV-10
```
