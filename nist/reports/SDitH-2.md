# SDitH-2 — Medium: normative verifier omits the witness correction from Hash_lines, breaking both interoperability and batching soundness

Severity: Medium
Status: Confirmed
Layer: Design
Affected: On-Ramp Round 3 specification Algorithm 12 line 26 for all 12 submitted parameter sets across Categories I, III, and V (while Section 5.3 defers the EUF-CMA proof); submitted C implementation (all 24 byte-identical Reference and Optimized copies of `src/sdith_signature.c`) and published KATs are internally consistent and unaffected
Discovery: Moderate
Exploitation: Confirmed interoperability rejection plus weak Fiat-Shamir binding defect in the normative verifier: a literal Algorithm 12 verifier rejects all honest submitted KATs (`crypto_sign_open returned <1>`) and leaves `h_lines` and `(gamma, gamma')` invariant across all `616 / 616` single-bit flips of `Delta_wit`, reducing keyless fresh-message forgery against a literal Algorithm 12 verifier to a single `lambda`-bit `k`-sum (estimated `~2^35` / `~2^51` / `~2^67` via balanced Wagner `k = 8` for Categories I / III / V; full-scale solver not executed, and no submitted C build is affected)
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (initial interoperability report and independent algebraic/root-cause verification); Bhabani Sankar Das (@007bsd), with AI assistance (weak Fiat-Shamir and Wagner k-sum soundness analysis, upstream sdith/sdith#21)
Date: 2026-12-19

## Defect

The normative signing and verification pseudocode in `SDitH-spec.pdf` compute
different `h_lines` digests:

1. **Algorithm 10 (`BLC.Commit`), line 24** (displayed p.28 / PDF p.30) hashes
   the witness correction `Delta_wit = wit - r_wit` along with `h_aux`,
   `alpha'_plain`, and `alpha'_base`:
   `h_lines = Hash_lines(h_aux, alpha'_plain, alpha'_base, Delta_wit)`.
2. **Algorithm 12 (`BLC.RecomputeEvaluation`), line 26** (displayed p.30 / PDF
   p.32) hashes only the first three values —
   `h_lines = Hash_lines(h_aux, alpha'_plain, alpha'_base)` — even though
   line 2 parses `(aux || alpha'_plain || Delta_wit) <- aux'`.
3. **Algorithms 3 and 4 (`Signing` line 7, `Verification` line 10; displayed
   pp.13–14 / PDF pp.15–16)** compute
   `h_piop = Hash_piop(pk, h_lines, alpha_1, ..., alpha_d, msg)`, which does
   not include `Delta_wit` either.
4. **Algorithms 19 and 20 (`PIOP.Prover.Run` and `PIOP.Verifier.Run`, line 2;
   displayed pp.36–37 / PDF pp.38–39)** derive the PIOP batching challenges
   strictly from `h_lines`: `(gamma, gamma') <- ExpandBatchingChallenge(h_lines)`.

This omission causes two distinct failures in the normative specification:

- **Interoperability failure (original 2026-10-18 report):** a verifier
  implemented literally from Algorithm 12 computes a different `h_lines` from
  Algorithm 10 and therefore rejects every honest signature produced by
  Algorithm 10 or the submitted implementation.
- **Soundness-critical weak Fiat-Shamir binding defect (extended 2026-12-19 via
  [ngcc-harness#294](https://github.com/ngcc-dev/ngcc-harness/issues/294) and
  [sdith/sdith#21](https://github.com/sdith/sdith/issues/21)):** under the
  transcript defined by Algorithm 12 (or any spec-only implementation that
  reconciles Algorithms 10 and 12 by omitting `Delta_wit` from `Hash_lines` on
  both sides), `h_lines` depends only on `(h_com, aux, alpha'_plain, alpha'_base)`.
  Nothing hashed before `(gamma, gamma')` commits to the effective witness
  `wit* = r_wit XOR Delta_wit` (whereas `h_piop` occurs only after `(gamma, gamma')`
  is chosen). Because §5.3 (displayed p.44 / PDF p.46) defers a formal EUF-CMA
  proof to a future version of the specification, Algorithms 3, 4, 10, 12, 19,
  and 20 are the sole normative security artifact. Zhao, Cheng, Zhang, and Sun
  ([ePrint 2026/3185](https://eprint.iacr.org/2026/3185), repair E1 and fn. 2)
  similarly note at the proof level that dropping `Delta_wit` from both sides
  would leave the witness correction unbound when batching weights are chosen.

The submitted C implementation behaves consistently and hashes the serialized
witness correction (`sign.circuit_in_pub`) on both sides: the signer at
`sdith_signature.c:416` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L416`)
and the verifier at
`sdith_signature.c:704` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L704`).
All 24 `Reference_Implementation` and `Optimized_Implementation` copies of
`src/sdith_signature.c` and `src/sdith_signature_parameters.c` are
byte-identical, and all repository KATs exercise this consistent code behavior.

## Weak Fiat-Shamir reduction and Wagner k-sum cost estimate

Against a verifier built literally to Algorithm 12 (or a consistent
omitted-`Delta_wit` implementation), a keyless forger targeting a fixed public
key `pk = (seed_pk, y)` and arbitrary message `msg` proceeds as follows:

1. **Fix `(gamma, gamma')` before choosing any witness:** run BLC commitment
   Phase 1 with fresh `(salt, rseed)` (fixing `r_wit`, `h_aux`, `alpha'_plain`,
   `alpha'_base`), compute `h_lines = Hash_lines(h_aux, alpha'_plain, alpha'_base)`
   per Algorithm 12 line 26, expand `(gamma, gamma') = ExpandBatchingChallenge(h_lines)`
   (`chall_a`, `chall_unitary`), and compute the `n` batched columns
   `h_j^{[gamma]} = gamma^T Phi(h_j) in F_{2^lambda}` and batched syndrome
   `y^{[gamma]} = gamma^T Phi(y) in F_{2^lambda}` (Algorithm 21).
2. **Collapse the PIOP check to a single `lambda`-bit `k`-sum:** choose one
   valid in-range position `p_i in {0, ..., b - 1}` (`b = n / w`) per regular
   block `i in {0, ..., w - 1}` and encode `(p_0, ..., p_{w-1})` via the
   standard one-hot mux encoding `wit*`. Every `UnitaryCheck` evaluates to `0`
   at `X = 0` identically (independent of `gamma'`), so the constant term
   `P_alpha(0)` of Algorithm 19's degree-`d` polynomial reduces exactly to the
   single `lambda`-bit XOR-sum
   `P_alpha(0) = y^{[gamma]} XOR XOR_{i=0}^{w-1} h_{i*b + p_i}^{[gamma]} in F_2^lambda`,
   where the `F_2`-linear batching map `Gamma: F_2^r -> F_{2^lambda}` has rank
   at most `min(r, lambda) = lambda` (collapsing `r = 432 / 592 / 800` syndrome
   equations to `128 / 192 / 256` bits).
3. **Solve with Wagner's `k`-tree (`k = 8`) and finish signing:** partition the
   `w` regular blocks into `k = 8` (`a = 3`) sub-lists of `floor(w / 8)` blocks
   each (every sub-list has `b^{floor(w/8)}` valid candidates, strictly
   exceeding the required `2^{lambda / 4}` list size across all three
   categories), find `(p_0, ..., p_{w-1})` with
   `XOR_{i=0}^{w-1} h_{i*b + p_i}^{[gamma]} = y^{[gamma]}`, set
   `Delta_wit = wit* XOR r_wit`, and complete the honest prover (`h_piop`, PoW
   grinding, `BAVC.Open`) for `msg`. Because `P_alpha(0) = 0`, Algorithm 4's
   reconstructed `alpha_1` matches `h_piop` and Algorithm 12 accepts.

All 12 submitted parameter sets (fast/short and SHAKE/cipher PoW) share the
three per-category `(n, w, r)` triples in `src/sdith_signature_parameters.c`:

| Category | `lambda` | `n` | `w` | `b = n/w` | `r` (`codim`) | Blocks/list (`k = 8`) | Avail/list (`b^{floor(w/8)}`) | List / mem (`2^{lambda/4}`) | Est. cost (`k * 2^{lambda/4}`) | Claimed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| I (4 sets) | `128` | `10,360` | `56` | `185` | `432` | `7` | `2^52.72` | `~2^32.0` | **`~2^35.0`** | `2^128` |
| III (4 sets) | `192` | `18,396` | `73` | `252` | `592` | `9` (+1) | `2^71.80` | `~2^48.0` | **`~2^51.0`** | `2^192` |
| V (4 sets) | `256` | `19,864` | `104` | `191` | `800` | `13` | `2^98.51` | `~2^64.0` | **`~2^67.0`** | `2^256` |

These figures are heuristic analytical cost estimates under standard Wagner
`k`-tree independence assumptions (no full-scale keyless `k`-sum solver was
executed; the reproducer checks the cost arithmetic and validates the
post-challenge algebraic reduction on `cat1_fast` using `8 / 8` arbitrary
keyless regular vectors plus an honest-secret-key zero-sum acceptance
control).

## Evidence

`SDitH/reproduce_sdith_2.py` pins `SDitH-spec.pdf` and all 24 copies of
`src/sdith_signature.c` and `src/sdith_signature_parameters.c`, extracts
Algorithms 3, 4, 10, 12, 19, 20, and §5.3 via `pdftotext`, builds
`Reference_Implementation/cat1_fast` strictly inside a temporary directory in
three signature-unit variants (`code` unmodified, `alg12` deleting only
verifier `:704`, and `alg12_consistent` deleting both signer `:416` and
verifier `:704`), and PASS-gates every claim:

- **Unmodified `code` control:** verifies KAT record 0 byte-exact against
  `SDitH/kat/cat1_fast.tsv` (`smlen = 4947`, `open_rc = 0`), verifies its own
  honest signature (`sig_bytes = 4914`, `Delta_wit` = `77` bytes / `616` bits
  at offset `4753`, `h_lines0 = 65fc9f62c8567370...`), rejects
  `alg12_consistent`'s signature (`0`), and changes `h_lines` and
  `(chall_a, chall_unitary)` on **`616 / 616`** single-bit flips of `Delta_wit`
  (`0 / 616` unchanged, `0 / 616` accepted) and on **`144 / 144`** single-bit
  flips of `cchk_u` (`0 / 144` unchanged).
- **Literal Algorithm 12 (`alg12`) control and root-cause witness:**
  `PQCgenKAT_cat1_fast` rejects its first honest KAT signature
  (`crypto_sign_open returned <1>`, `rc = 252`); the own-key `code` signature
  is rejected (`0`); `alg12_consistent`'s signature is accepted (`1`); and
  **`616 / 616`** single-bit flips of `Delta_wit` leave both `h_lines`
  (`0128f97dd2fa128d...`) and `(chall_a, chall_unitary)` bit-for-bit identical,
  while **`0 / 144`** single-bit flips of `cchk_u` leave `h_lines` unchanged
  (confirming live capture).
- **Spec-consistent omitted-`Delta_wit` (`alg12_consistent`) and live algebraic
  PIOP reduction witness:** verifies its own signature (`1`), rejects `code`'s
  signature (`0`), leaves `h_lines` and `(chall_a, chall_unitary)` unchanged on
  `616 / 616` `Delta_wit` flips (`0 / 144` on `cchk_u`), and confirms directly
  inside `cat1_fast`'s PIOP circuit (`prover_cst_mux_circuit_ct_ref` +
  `rsd_encode_solution_ref`):
  - Across `8 / 8` arbitrary keyless regular vectors `e* = (p_0, ..., p_55)`
    chosen strictly after observing `(chall_a, chall_unitary)` from a
    zero-witness commitment, `h_lines` and `(chall_a, chall_unitary)` remain
    bit-for-bit identical (`8 / 8`), the degree-4 polynomial constant term
    `res_f[0..15]` equals `chall_a_y XOR XOR_{i=0}^{55} chall_a_H[i*185 + p_i]`
    bit-for-bit (`8 / 8`), and all `8 / 8` nonzero-sum signatures are rejected
    (`0 / 8`).
  - Supplying a known zero-sum witness (here the honest secret key, which
    satisfies the `128`-bit XOR-sum trivially) strictly after `h_lines` and
    `(chall_a, chall_unitary)` are fixed leaves `(h_lines, chall_a,
    chall_unitary)` identical, produces `res_f[0..15] == 0`, and verifies
    cleanly (`1`) under literal Algorithm 12.
- **Cost check:** verifies exact `compute_rsd_codim` values (`432 / 592 / 800`)
  and balanced Wagner `k = 8` list/memory/time heuristic estimates across
  Categories I, III, and V.

## Classification and limits

Revised from `Low` to **Medium / Confirmed / Design** on 2026-12-19 under
[`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md):

- **Why Medium:** Algorithm 12 is the normative verifier specification (and
  §5.3 defers the formal EUF-CMA proof), and the missing `Delta_wit` hash input
  is now established as a confirmed, soundness-critical weak Fiat-Shamir
  binding defect rather than merely an editorial interoperability typo. Unlike
  [SDitH-14](/nist/reports/SDitH-14.html) (`Informational`, where `pk` enters only at
  `Hash_piop` after `gamma` and fixed-key EUF-CMA remains intact), `Delta_wit`
  is a prover message, so omitting it breaks fixed-key EUF-CMA soundness of the
  specified verifier.
- **Why not High or Critical:** no submitted C implementation or published KAT
  is affected (all 24 copies of `src/sdith_signature.c` already hash
  `circuit_in_pub` on both sides), any literal Algorithm 12 verifier
  immediately fails interoperability on the first published KAT, and the
  `~2^35`–`~2^67` Wagner `k`-sum forgery cost is an analytical estimate rather
  than an executed full-scale attack.

## Remediation

Add `Delta_wit` as the fourth `Hash_lines` input in Algorithm 12, line 26
(displayed p.30 / PDF p.32), matching Algorithm 10 line 24, the submitted C
implementation (`sdith_signature.c:416,704`), and all published KATs. Add an
explicit normative note stating that `Delta_wit` must be bound into `h_lines`
before expanding `(gamma, gamma')` because the soundness of the PIOP batching
check depends on it. No change to the submitted C code or KATs is needed.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_2.py --output SDitH/results/SDitH-2.json
```

Requires Python 3, `cmake`, a C compiler, OpenSSL development headers/library
(`-lcrypto`, used by `generator/rng.c`), and `pdftotext`. Builds strictly in a
temporary directory and leaves `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-2
```
