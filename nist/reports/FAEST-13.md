# FAEST-13 — Low: Invalid proof steps (I1–I4), single-signature FAEST-EM ROM cap (I9), and restricted key-space PRG gap (I10) in Section 10

Severity: Low
Status: Proof gap
Layer: Design
Affected: Section 10 ROM and QROM security proofs in `FAEST-spec.pdf` across all twelve On-Ramp Round 3 FAEST and FAEST-EM parameter sets (distinct from `FAEST-2`, which covers the `Q_sig = 2^64` hybrid and QROM square-root losses `I7`–`I8`); live witnesses executed on unmodified `Reference_Implementation/faest_128f` and `Reference_Implementation/faest_em_128f`
Discovery: Non-trivial
Exploitation: Invalid proof steps in Section 10 ROM/QROM reductions (`I1`–`I4`), single-signature `Q_sig = 1` FAEST-EM classical ROM shortfall (`t <= 2^84.3 / 2^127.0 / 2^169.7`, `I9`), and vacuous naive PRF-to-PRG reduction for the restricted key space (`I10`); live `G_8`-vs-`G_9` distinguisher witness on unmodified C signatures and `sd = 0` leaf-hash invariance witness; no forgery or key-recovery attack
Remediation: Moderate
Credit: Cloudflare Research (vole-mole PRs #56 and #57 for I1 G_8->G_9); Anthropic crypto-notes (000006-faest for full I1–I4, I9, I10, and I14 analysis and repairs); independent verification against the pinned Round 3 specification and reference implementation by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22

## Scope and relation to FAEST-2

[FAEST-2](/nist/reports/FAEST-2.html) records the multi-signature (`Q_sig = 2^64`) per-signature
hybrid loss and QROM square-root commitment-unpredictability loss (`I7`–`I8`) in
Theorem 10.42 and Corollary 10.54 of `FAEST-spec.pdf`. Independently of those
`Q_sig`-scaling losses, independent formal audits by Cloudflare Research
([vole-mole](https://github.com/cloudflareresearch/vole-mole),
[PR #56](https://github.com/cloudflareresearch/vole-mole/pull/56),
[PR #57](https://github.com/cloudflareresearch/vole-mole/pull/57)) and
Anthropic ([crypto-notes](https://github.com/anthropics/crypto-notes),
`000006-faest`) identified four invalid proof steps (`I1`–`I4`), a
single-signature (`Q_sig = 1`) classical ROM binding cap on all six FAEST-EM
parameter sets (`I9`), and a restricted key-space PRG reduction gap (`I10`) in
Section 10 of `FAEST-spec.pdf`. None of these issues yields a forgery or
key-recovery attack against FAEST or FAEST-EM, and each of `I1`–`I4`, `I9`, and
`I10` has a known proof repair; however, as printed in the pinned Round 3
specification, the corresponding reduction steps do not hold or lose 43–86 bits
even at `Q_sig = 1`.

## Proof gaps

### 1. Hidden gate-label gap (`I1` — Theorem 10.42 `G_8 -> G_9`, `G_11` pp. 118–120; Theorem 10.53 case 3 p. 138)

In Theorem 10.42, game `G_6` reprograms `H_5` at the hidden gate labels
`L_e^{gamma_e XOR 1} = L'_e XOR u[0..lambda)`. Game `G_9` (p. 118) then samples
`d` uniformly at random instead of computing `d := w XOR u`, claiming:

> *"This does not change the distribution of `d` because `u` is uniform since
> `G_6`, hence this game is perfectly indistinguishable from the previous one."*

While the marginal distribution of `d` is uniform, its **joint** distribution
with `H_5` changes because `w[0..lambda) = k`, so `u[0..lambda) = d[0..lambda)
XOR k`. Consequently, games `G_9`–`G_11` admit two readings, and both leave a
broken step:

- **Reading (a) (`d` sampled independently of `u`):** `G_8` and `G_9` are not
  indistinguishable. Given `k`, a distinguisher `D` (Proposition `prop:g9` of
  [crypto-notes](https://github.com/anthropics/crypto-notes) and
  [vole-mole PR #56](https://github.com/cloudflareresearch/vole-mole/pull/56))
  reconstructs the public gate labels `L'_e` from a signature, queries `H_5` at
  both `L'_e` and `L'_e XOR d[0..lambda) XOR k`, forms the 10-mask vectors
  `z_m[e] = c_mult[m, e] XOR H_5(iv, e, L'_e)[m] XOR H_5(iv, e, L'_e XOR
  d[0..lambda) XOR k)[m]`, and tests whether every `z_m` (`m in [0..10)`) lies
  in the column space `col(F)` of the CRT matrix `F in F_2^{n_mult x lambda}`.
  On real signatures and in `G_8`, `z_m = F * u_bar_m in col(F)` for all 10
  masks (`Pr[D = 1] = 1`). Under reading (a) in `G_9`, `u[0..lambda)` is
  independent of `(d, k)`, so `Pr[D = 1] <= 2^-lambda + 2^(-10 * (n_mult -
  lambda)) <= 2^-lambda + 2^-1840` (since `n_mult - lambda >= 184` across all
  twelve parameter sets; on `128f`, `rank(F) = 127`, giving `312 - 127 = 185`
  parity checks per mask). Because Theorem 10.42 uses no one-wayness property
  of the OWF, instantiating it with a leaky OWF directly violates the printed
  inequality on p. 120 for the constructed reduction adversary `A'`.
- **Reading (b) (`d` uniform and `u := d XOR w`):** `G_8` and `G_9` coincide,
  but the programmed `H_5` points `L'_e XOR d[0..lambda) XOR k` depend on `k`.
  Game `G_11`'s `abort_5` check is then not *"verifiable from the queries
  alone"* (p. 120), and the statistical bound `(8(Q_5 + n_mult) + 1) / 2^lambda`
  (p. 119) fails: an adversary holding `k` triggers `abort_5` with probability
  `1`.
- **QROM counterpart (Theorem 10.53 case 3, p. 138; [vole-mole PR #57](https://github.com/cloudflareresearch/vole-mole/pull/57)):**
  case 3 asserts that after reprogramming, the offset `u^j` stays within
  `(3/2) * sqrt((Q_5 + n_mult * Q_sig) / 2^(128 + lambda))` total variation
  distance of uniform. The adaptive reprogramming lemma only bounds queries
  made *before* reprogramming; afterwards, the same `col(F)` predicate
  (substituting candidate `u[0..lambda)` for `d[0..lambda) XOR k`) recognizes
  `u^j` and allows Grover search in `O(n_mult * 2^(lambda/2))` quantum queries.
  Repairing the ROM proof leaves `H_5` unprogrammed and treats any hidden-label
  hit as a key recovery; repairing the QROM proof via reversible key-isolation
  adds a linear factor `~2 * (lambda + 2)` to `Adv^EUFKO` (about 4 bits at
  `Q_sig = 1`).

### 2. Ideal hiding game mismatch (`I2` — Lemma 10.24 pp. 90–91, 95; Lemma 10.51 p. 134)

In Lemma 10.24's ideal game `G_1*` (`b* = 1`, pp. 90–91), the oracle replaces
only `(c_i, u, u_bar_m, c_mult)` with uniform values and still computes `com`
and `decom_I` from the real seed `r`, so distinct AES-CTR blocks under one key
never collide (`Pr[block_0 == block_1] = 0`). In the proof's final game `G_5`,
revealed node keys and hidden leaf commitments are replaced by independent
uniform strings, where two 128-bit blocks under one key collide with exact
probability `2^-128` — directly affecting FAEST-EM hidden leaf commitments (all
six EM parameter sets) and `lambda = 256` revealed node keys. This contradicts
the claim on p. 95 that *"the only difference between the ideal `G_1*` and the
last game is the preimage-boundedness abort condition."* Returning from `G_5`
to `G_1*` cannot use Corollary 10.10 because sampling with replacement has
infinite max-divergence from sampling without replacement (`D_inf(G_5 || G_1*)
= +inf`), while an additive PRP/PRF switching step adds
`~ Q * tau * ceil(log2 L) * beta^2 * 2^-128` (`>= 2^-120.6` even at `Q = 1`),
exceeding `2^-lambda` for every `lambda in {192, 256}` set. Redefining `G_1*`
with uniform revealed keys and uniform hidden leaf commitments repairs both
Lemma 10.24 and Lemma 10.51 with the printed bound.

### 3. QROM witness-completion errors (`I3` — Lemmas 10.48 & 10.49 cases 1, 2, 4, pp. 129–131)

Lemma 10.49 bounds quantum Fiat-Shamir soundness by bounding
`Pr_u[P'(D[x -> u])]` for each random oracle query `x`. Case 1 (p. 131) claims
`Pr_u[P'(D[x -> u])] <= 0` for `H_4` (`H_hat_{-3}`), Case 2 omits witness
completion for `H_0` (`H_hat_{-2}`), and Case 4 omits longer-witness completion
for `H_2^0`. In fact, valid leaf openings depend on both `iv = H_4(iv_pre || mu)`
and `uhash = H_0(iv)`:

- For `H_4` (Case 1), a database `D` holding `H_2^0(pk || msg) = mu`,
  `H_0(iv*)`, an `H_1`-tree of leaf commitments valid under `iv*`, and a bad
  `H_2^1` challenge for that tree is completed to a witness whenever `u = iv*`.
  Packing one such tree per `iv*` gives completion probability at least
  `floor(k / (tau + 3)) * 2^-128 > 0`, contradicting `<= 0`. Simply adding the
  missing term to Lemma 10.49 contributes `~10 * Q^3 / (tau * 2^128)`, which
  reaches `1` around `Q = 2^42.7`–`2^43.2` across all twelve parameter sets.
- For `H_0` (Case 2), Figure 5.3 (p. 27) and
  `bavc.c:46-66` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/bavc.c#L46`) /
  `universal_hashing.c:503-548` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/universal_hashing.c#L503`)
  compute `com = sd * uhash + x_1` in `F_{2^(3*lambda)}`. Any leaf with
  `sd = 0^lambda` produces `com = x_1` independently of `uhash = H_0(iv)`, so a
  tree whose opened leaves have `sd = 0` is valid under *every* `uhash` and
  completes a witness on `H_0(iv)` with probability `1`.

Conditioning on the full tables of `(H_0, H_4, H_2^0, H_5)` and applying
Lemma 10.44 only to `(H_1, H_2^1, H_2^2, H_2^3)` repairs the proof without
exceeding the printed bound.

### 4. QROM Theorem 10.53 reprogrammed-point cases (`I4` — pp. 138–139)

Theorem 10.53's analysis of forgeries hitting reprogrammed points has two
errors:

- **Case 1 (pp. 138–139):** the event that the forgery message produces the
  same `mu = H_2^0(pk || msg)` as a signing query is bounded as a multi-target
  preimage search by `Q_sig * (Q_{2,0} + Q_{2,1} + 3)^2 / 2^(2*lambda)`. Because
  the forger chooses both messages and `H_2^0` is never reprogrammed, this is a
  **collision** event. With `Q_sig = 1` and `Q_{2,0} = 2^(2*lambda/3)` queries,
  quantum collision search succeeds with probability `Omega(1)`, while the
  printed preimage bound evaluates to `~2^(-2*lambda/3)` (`2^-85.3`, `2^-128.0`,
  `2^-170.7` for `lambda = 128, 192, 256`).
- **Omitted `H_2^3` case (p. 138):** the case list enumerates only `H_2^0`,
  `H_2^1`, `H_2^2`, and `H_5`, omitting a fresh `H_2^2` query that outputs an
  earlier simulated `chall_2` (`3*lambda + 64` bits) and sends `FAEST.Verify`
  to a programmed `H_2^3` point.

Adding the collision term `20 * (Q_{2,0} + Q_sig + 3)^3 / 2^(2*lambda)` and the
`H_2^3` preimage term `20 * Q_sig * (Q_{2,2} + 2)^2 / 2^(3*lambda + 64)`
repairs the proof (changing Corollary 10.54 only by a constant factor).

### 5. Single-signature (`Q_sig = 1`) FAEST-EM ROM cap (`I9` — Lemma 10.19 pp. 84, 90; Theorem 10.30 pp. 101–102)

Completely independently of [FAEST-2](/nist/reports/FAEST-2.html)'s `Q_sig = 2^64` hybrid loss,
Lemma 10.19 and Theorem 10.30 charge the almost-injectivity advantage
`Adv^Inj[L]` of `PRG_{2*lambda}` once for *every* commitment attempt `Q_C`:
`Q_C * max_t Adv^Inj_{B_t}[L]`. Under the generic advantage
`t^2 / 2^(2*lambda) + L / 2^lambda` (Remark 10.14), this introduces a cubic
term `(t + 1) * t^2 / 2^(2*lambda)` that caps the printed classical ROM bound
(Theorem 10.42 + Theorem 10.30) at roughly `2*lambda / 3` even when only **one**
signature (`Q_sig = 1`) is issued:

| Parameter set | `lambda` | Printed ROM `log2 t` (`Q_sig = 1`) | Shortfall below `lambda` | Repaired (`1 * Adv^Inj[L]`) `log2 t` |
|---|---:|---:|---:|---:|
| `faest_em_128s` / `faest_em_128f` | 128 | **84.33** / **84.33** | 43.67 bits | 118.88 / 118.70 |
| `faest_em_192s` / `faest_em_192f` | 192 | **127.00** / **127.00** | 65.00 bits | 182.46 / 182.23 |
| `faest_em_256s` / `faest_em_256f` | 256 | **169.67** / **169.67** | 86.33 bits | 246.13 / 245.92 |
| `faest_128s` / `faest_128f` (control) | 128 | 118.43 / 118.13 | 9.57 / 9.87 bits | — |
| `faest_192s` / `faest_192f` (control) | 192 | 182.53 / 182.25 | 9.47 / 9.75 bits | — |
| `faest_256s` / `faest_256f` (control) | 256 | 245.62 / 245.29 | 10.38 / 10.71 bits | — |

Treating ambiguous leaves as unopenable in the extractor replaces
`Q_C * Adv^Inj[L]` by a single `Adv^Inj[L]` (as in QROM Lemma 10.50), restoring
all six FAEST-EM sets to within ~10 bits of `lambda` at `Q_sig = 1`.

### 6. Restricted key-space PRG reduction gap (`I10` — §10.2 p. 73; §10.2.4 p. 77; Theorem 10.30 `G_1` pp. 102–103)

Theorem 10.30 hops from `G_0` to `G_1` via single-sample `Adv^PRG_OWF`, and
§10.2 (p. 73) asserts that AES PRF security *"implies the PRG security we
require."* Two concrete gaps arise:

- **Restricted key space `|K| = (3/4) * 2^lambda`:** standard PRF/PRP security
  is defined for a uniform key `k <- {0, 1}^lambda`, giving the mixture
  `p_unif = (3/4) * p_K + (1/4) * p_{Kbar}`. Bounding `p_K <= (4/3) * p_unif`
  and substituting `Pr[G_1 = 1] <= (|K|/|Y|) * p_K + delta` yields
  `p_K <= (4/3) * ((|K|/|Y|) * p_K + delta + eps)`. Whenever `|Y| = 2^lambda`
  (all `lambda in {128, 256}` sets and all six FAEST-EM sets), `|K|/|Y| = 3/4`
  and `(4/3) * (3/4) = 1`, cancelling `p_K` identically and producing a vacuous
  inequality (`0 <= (4/3) * (delta + eps)`). Only `FAEST-192` (`|K|/|Y| =
  (3/4) * 2^-64`) avoids this cancellation.
- **Two-block PRP collision floor (`beta = 2`):** for `FAEST-192` and
  `FAEST-256`, `y = (AES_k(x), AES_k(x XOR 1))` consists of two AES outputs
  under one key on distinct blocks, so `Pr_real[y_0 == y_1] = 0` whereas
  `Pr_unif[y_0 == y_1] = 2^-128`. A zero-query distinguisher testing `y_0 ==
  y_1` therefore achieves `Adv^PRG >= 2^-128`, flooring Theorem 10.30's
  `EUF-KO` bound at `>= 2^-128` (`FAEST-192`) and `>= 2^-126` (`FAEST-256`),
  and Theorem 10.42's `2 * Adv^EUFKO` `EUF-CMA` bound at `>= 2^-127`
  (`FAEST-192`) and `>= 2^-125` (`FAEST-256`). Sampling `y` conditioned on
  `y_0 != y_1` removes this floor.

### 7. Supporting literature context on OWF reduced-round margins (`I14` — §10.2.5 p. 77)

As literature context (not a break of full-round AES or Rijndael-EM), §10.2.5
(p. 77) cites 4-round single-pair key recovery on AES and states that for
EM-AES there are *"also not shortcut attacks on variants with less rounds."*
Subsequent single-pair cryptanalysis in the FAEST OWF setting
([ePrint 2025/792](https://eprint.iacr.org/2025/792) and
[ePrint 2026/598](https://eprint.iacr.org/2026/598)) reaches `7/10` rounds
(`2^112`, leaving a 3-round margin on FAEST-EM-128), `8/12` rounds (`2^176`),
and `9/14` rounds (`2^248`) of Rijndael-EM, as well as `5/10` (`2^120`), `7/12`
(`2^184`), and `8/14` (`2^248`) rounds of AES.

## Evidence

`FAEST/reproduce_faest_13.py` pins `FAEST-spec.pdf` and core
`Reference_Implementation` sources (`bavc.c`, `vole.c`, `universal_hashing.c`,
`random_oracle.c`, `tables/tables_128f.h` — verified identical across all 12
parameter sets), checks every quoted specification page via `pdftotext`, runs
all exact algebraic and high-precision bound recomputations, and builds live
witnesses against **unmodified** `Reference_Implementation/faest_128f` and
`Reference_Implementation/faest_em_128f` in a temporary directory:

- **Live `I1` witness on unmodified Round 3 C signatures:** reconstructing
  `L'_e` from public `(pk, msg, sig)` only (cross-checking C `H_5` against
  Python `SHAKE128`) and testing membership in `col(F)` using the actual
  shipped `tables/tables_128f.h` (`312 x 128`, exact `rank(F) = 127`,
  identical `inf^3` rows `F[1] == F[3] == 2^127`):
  - Real unmodified signatures + true `k`: **`10/10` masks in `col(F)` on `5/5`
    signatures** (`[10, 10, 10, 10, 10]`) and **`5/5`** passes on the 2-gate
    `inf^3` pair `(1, 3)` for **both** `faest_128f` and `faest_em_128f`.
  - `G_9`-style control (replacing `d[0..128)` with independent uniform
    `d_rand`): **`0/10` masks in `col(F)` on `5/5` signatures**
    (`[0, 0, 0, 0, 0]`) for both `faest_128f` and `faest_em_128f`.
  - Wrong-key controls: **`0/10` masks on `20/20` random wrong keys `k' != k`**
    (both sets); 2-gate `(1, 3)` test on `10,000` random wrong keys passes
    `11/10,000` (`faest_128f`) and `17/10,000` (`faest_em_128f`, expected
    `9.77`), with `0/128` 1-bit neighbors of `k` passing on both sets.
- **Live `I3` algebraic witness on unmodified `leaf_hash_{128,192,256}` and
  `H_0`:** a leaf with `sd = 0^lambda` produces `com == x_1` across
  **`100/100`** distinct `uhash = H_0(iv)` values at all three security levels
  (`128`, `192`, `256`), whereas the `sd != 0` control differs from `x_1` on
  **`100/100`** evaluations and yields `100/100` pairwise distinct commitments.
- **Exact `I2`, `I4`, `I9`, and `I10` checks:** all `31/31` assertions pass in
  pure standard-library Python + `gcc`/`pdftotext` (`< 5` seconds).

## Classification and limits

Low / Proof gap / Design under
[classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md): candidate-specific
invalid proof steps (`I1`–`I4`), a concrete single-signature ROM shortfall
(`I9`), and a vacuous concrete reduction step (`I10`), with no cryptanalytic
break of FAEST or FAEST-EM. As documented in
[crypto-notes](https://github.com/anthropics/crypto-notes) and
[vole-mole](https://github.com/cloudflareresearch/vole-mole), each proof gap
can be closed by updating the Section 10 security proofs without changing the
FAEST wire format or parameters.

## Reproduction

```sh
python3 FAEST/reproduce_faest_13.py
```

Requires Python 3 (stdlib only), `gcc`, OpenSSL development headers
(`-lcrypto`), and `pdftotext`. Builds strictly inside a temporary directory and
leaves the submitted source tree untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-13
```
