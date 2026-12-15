# SDitH-14 — Informational: Public key enters the Fiat-Shamir transcript only after the PIOP batching challenge gamma

Severity: Informational
Status: Confirmed
Layer: Design
Affected: On-Ramp Round 3 specification Algorithms 3, 4, 7, 10, 12, and 19 and all 12 parameter sets across all 24 Reference_Implementation and Optimized_Implementation directories (byte-identical src/sdith_signature.c, src/sdith_prng.c, src/rsd.c, src/vole_expansion.c, and src/sdith_signature_parameters.c); fixed-key EUF-CMA and post-gamma Hash_piop key binding remain intact
Discovery: Moderate
Exploitation: Adaptive-pk Proof-of-Possession weakness only: because gamma is derived from h_lines before pk enters Hash_piop, a prover can choose pk' = (seed_pk, y XOR e) with H'-independent e in ker(gamma) satisfying wt(e) > 2w (304 / 400 / 544-bit kernel across Categories I / III / V) after gamma and produce accepted signatures on arbitrary fresh messages (3/3 confirmed live under unmodified sdith_verify for both a full-kernel witness with wt(e) = 194 > 112 and an inversion-free 2-limb witness e = (gamma_1, gamma_0, 0, ...) with wt(e) = 118 > 112) using the original x (which is not a witness for pk', `H*x != y'`) without knowing or computing any witness for pk'; under the ideal/uniform matrix-PRG model for systematic H = [I | H'], the exact union bound ((n/w)^w / 2^codim <= 0.123732%) shows >= 99.876268% of such keys have no regular RSD witness at all (no exhaustive check over all (n/w)^w vectors was run), and no fixed-key EUF-CMA forgery or key substitution follows
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd) and Freeman Slaughter (independent discovery and inversion-free 2-limb kernel construction); independent verification, adaptive-pk Proof-of-Possession witness and union-bound check, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

In both the SDitH v3.0 specification and the submitted C implementations
(byte-identical across all 24 `Reference_Implementation` and
`Optimized_Implementation` directories), the public key `pk = (seed_pk, y)`
enters the Fiat-Shamir transcript **only** at the final hash `Hash_piop`,
**after** the PIOP batching challenge `gamma` (`chall_a`) has already been
derived ([ngcc-harness#262](https://github.com/ngcc-dev/ngcc-harness/issues/262)):

1. `h_com = Hash_bavc(salt, ...)` — Algorithm 7 line 9 (printed p.22 / PDF p.24),
   `vole_expansion.c:236-238` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_expansion.c#L236`); omits `pk`.
2. `h_aux = Hash_aux(h_com, aux)` — Algorithm 10 line 14 (printed p.28 / PDF p.30),
   `sdith_signature.c:371-374` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L371`)
   (verifier `lines 689-692`); omits `pk`.
3. `h_lines = Hash_lines(h_aux, alpha'_plain, alpha'_base, Delta_wit)` — Algorithm 10
   line 24 (printed p.28 / PDF p.30),
   `sdith_signature.c:412-417` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L412`)
   (verifier `lines 700-705`); omits `pk`.
4. `(gamma, gamma') = ExpandBatchingChallenge(h_lines)` — Algorithm 19 line 2
   (printed p.36 / PDF p.38),
   `sdith_signature.c:425-427` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L425`)
   (verifier `lines 735-738`); depends solely on `h_lines`, so `gamma` is
   completely independent of `pk` and `msg`.
5. `h_piop = Hash_piop(pk, h_lines, alpha_1..alpha_d, msg)` — Algorithm 3 line 7
   and Algorithm 4 line 10 (printed pp.13–14 / PDF pp.15–16),
   `sdith_signature.c:471-477` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L471`)
   (verifier `lines 785-791`); first and only absorption of `pk`.

Because `rsd_public_key_times_challenge_ref`
(`src/rsd.c:186-189` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/rsd.c#L186`))
compresses the `rsd_codim`-bit syndrome `y` (`432 / 592 / 800` bits for
Categories I / III / V) to a single `GF(2^lambda)` element
`chall_a_y = <y, gamma>` (`128 / 192 / 256` bits) over `4` field limbs, the
`GF(2)`-linear map `y -> <y, gamma>` has kernel dimension
**`304 / 400 / 544` bits**.

This realizes a "weak" Fiat-Shamir ordering with respect to the statement `pk`.
An adversary who commits a BLC prefix for any regular vector `x` (yielding
`y = H*x` under any chosen `seed_pk`) learns `gamma` before committing to `pk`.
Choosing any `e` in `ker(gamma)` with Hamming weight `wt(e) > 2w` —
concretely, whenever `gamma_0 != 0` (which fails only with probability
`2^-lambda`, in which case one can invert any nonzero `gamma_j` or resample the
commitment prefix), setting the `304` bits of limbs `(e_1, e_2, e_3)`
independently of `seed_pk` and solving
`e_0 = gamma_0^-1 * (e_1 * gamma_1 + e_2 * gamma_2 + e_3 * gamma_3)` in
`GF(2^128)` (checking `wt(e) > 2w`, resampling `(e_1, e_2, e_3)` if not) — and
publishing the adaptive public key `pk' = (seed_pk, y' = y XOR e)` leaves
`<y', gamma> = <y, gamma> XOR <e, gamma> = <H*x, gamma>`, so the PIOP
check-zero constant term remains identically `0`. Because the entire commitment
prefix before `Hash_piop` is also message-independent, the adversary can finish
valid signatures under `pk'` for **multiple arbitrary fresh messages** accepted
by unmodified `sdith_verify` without knowing or computing any RSD witness for
`pk'`. Directly, `H*x XOR y' = e != 0`, so the original `x` is not a witness
for `pk'`. Moreover, the submitted parity-check matrix is systematic,
`H = [I_codim | H']`, where `H'` is expanded from `seed_pk`. For any regular
weight-`w` vector `x'` agreeing with `x` on the `H'` columns
(`(x XOR x')_{H'} = 0`), `H*(x XOR x') = (x XOR x')_I` has Hamming weight at
most `2w`; enforcing `wt(e) > 2w` (`112 / 146 / 208` for Categories I / III / V)
algebraically excludes every such `x'`. Every remaining regular weight-`w`
vector `x'` has `(x XOR x')_{H'} != 0`, so under the ideal/uniform matrix-PRG
model for `H'` (independent of `gamma` and of an `H'`-independent choice of `e`),
`H'*(x XOR x')_{H'}` is uniform over `{0,1}^codim`. By a union bound over all
`(n/w)^w` regular weight-`w` vectors `x'`, the probability over `H'` that *any*
regular RSD witness exists for `pk'` is at most `(n/w)^w / 2^codim`:

- Category I (`n = 10,360, w = 56, codim = 432, ker = 304` bits, `2w = 112`):
  `185^56 / 2^432 = 2^(-10.2426) = 0.082539%` (`>= 99.917461%` have no regular witness).
- Category III (`n = 18,396, w = 73, codim = 592, ker = 400` bits, `2w = 146`):
  `252^73 / 2^592 = 2^(-9.6586) = 0.123732%` (`>= 99.876268%` have no regular witness).
- Category V (`n = 19,864, w = 104, codim = 800, ker = 544` bits, `2w = 208`):
  `191^104 / 2^800 = 2^(-11.9474) = 0.025321%` (`>= 99.974679%` have no regular witness).

An even simpler inversion-free alternative uses only the first two limbs:
because `2*lambda < codim` across all three categories (`256 < 432`, `384 < 592`,
and `512 < 800`), setting `e_2limb = (gamma_1, gamma_0, 0, ...)` fits inside
`y`, is nonzero whenever `(gamma_0, gamma_1) != (0, 0)` (failure probability
`2^(-2*lambda)`), and satisfies
`<e_2limb, gamma> = gamma_1 * gamma_0 + gamma_0 * gamma_1 = 0` over
characteristic-2 `GF(2^lambda)` with no field inversion. Under uniform
`(gamma_0, gamma_1)`, the simple `wt(e_2limb) > 2w` check holds with probability
`97.376416%` at Category I (`2.623584%` need resampling or extra limbs) and
`99.999846%` / `99.998723%` (`> 99.998%`) at Categories III / V. Moreover, for
*regular* weight-`w` vectors `x, x'` agreeing on `H'`, only
`ceil(codim / (n/w))` regular chunks (`3 / 3 / 5` chunks for Categories
I / III / V) intersect `I_codim`, each contributing weight at most `2` to
`(x XOR x')_I`, so `wt(e) > 6 / 6 / 10` already algebraically excludes every
such `x'`.

## Evidence

`reproduce_sdith_14.py` pins `SDitH-spec.pdf` and byte-identical
`src/sdith_signature.c`, `src/sdith_prng.c`, `src/rsd.c`,
`src/vole_expansion.c`, and `src/sdith_signature_parameters.c` across all 24
directories, checks all seven specification anchors in Algorithms 3, 4, 7, 10,
12, 19 and §5.3 via `pdftotext`, parses all 12 parameter sets from
`src/sdith_signature_parameters.c` to verify and PASS-gate the Category I / III / V
kernel dimensions (`304 / 400 / 544` bits), exact rational union bounds
(`0.082539% / 0.123732% / 0.025321%`, hence `>= 99.917461% / 99.876268% /
99.974679%` non-witness probability under the ideal/uniform `H'` model when
`wt(e) > 2w`), and 2-limb metrics (`2*lambda < codim`, `Pr[wt(e_2limb) > 2w] =
97.376416% / 99.999846% / 99.998723%`, and `ceil(codim / (n/w)) = 3 / 3 / 5`
chunks intersecting `I_codim`), compiles unmodified `Reference_Implementation/cat1_fast`
(`-O3 -DNDEBUG`) in a temporary directory (using only a read-only
`--wrap=rsd_public_key_times_challenge_ref` observation hook to read `chall_a`
without modifying execution), and demonstrates:

- **`pk`-independence of `gamma`:** for one signature verified under four public
  keys, unmodified `sdith_verify` computes the byte-identical 64-byte `gamma`
  under (1) genuine `pk` (`verdict = 1`), (2) `pk` with a bit of `seed_pk`
  flipped (`verdict = 0`), (3) `pk` with a bit of `y` flipped (`verdict = 0`),
  and (4) an unrelated key `pk2` (`verdict = 0`). Flipping one byte of `corr_u`
  (bound before `gamma` in `Hash_aux`) changes `gamma` (`verdict = 0`).
- **Adaptive-`pk` Proof-of-Possession witness:** verifying `gamma_0 != 0`,
  fixing 304 nonzero bits in `(e_1, e_2, e_3)` independently of `seed_pk`, and
  solving `e_0 = gamma_0^-1 * (e_1 * gamma_1 + e_2 * gamma_2 + e_3 * gamma_3)`
  over `GF(2^128)` yields a 432-bit kernel vector `e` of Hamming weight
  `wt(e) = 194 > 2w = 112` with `<e, gamma> = 0` and
  `pk' = (seed_pk, y XOR e) != pk` (so directly `H*x != y'`, confirming the
  original `x` is not a witness for `pk'`, while the `>= 99.917461%`
  non-existence of any alternate regular witness follows from the systematic-`H`
  union bound above under the ideal/uniform `H'` model rather than an exhaustive
  search over `185^56` vectors). Completing `sdith_sign` with the fixed
  pre-`gamma` commitment on **3 distinct fresh messages** produces **3 distinct
  signatures**, all **`3/3`** accepted (`sdith_verify == 1`) by unmodified
  `sdith_verify` under `pk'`.
- **Inversion-free 2-limb witness (`e_2limb = (gamma_1, gamma_0, 0, ...)`):**
  setting `e_2limb = (gamma_1, gamma_0, 0, 0)` without field inversion satisfies
  `(gamma_0, gamma_1) != (0, 0)`, `<e_2limb, gamma> = 0`,
  `wt(e_2limb) = 118 > 2w = 112` (and `> 6`), and
  `pk'' = (seed_pk, y XOR e_2limb)` distinct from both `pk` and `pk'`.
  Completing `sdith_sign` with the fixed pre-`gamma` commitment on the same 3
  fresh messages yields 3 distinct signatures, all **`3/3`** accepted
  (`sdith_verify == 1`) by unmodified `sdith_verify` under `pk''`, while
  verifying them under original `pk` rejects **`3/3`** and cross-message
  verification (`sig2_1` on `msg_2` under `pk''`) rejects (`verdict = 0`).
- **Negative controls:**
  - Key-substitution control: verifying the 3 `pk'` signatures under the
    original `pk` rejects **`3/3`** (`verdict = 0`), confirming `Hash_piop`
    still prevents post-signing key substitution.
  - Cross-message control: verifying `sig_1` against `msg_2` under `pk'` rejects
    (`verdict = 0`).
  - Outside-kernel control: flipping 1 bit of `e` (moving `e` out of
    `ker(gamma)` so `<e_bad, gamma> = gamma_0 != 0`) causes unmodified
    `sdith_verify` to reject (`verdict = 0`).

## Classification and limits

Informational / Confirmed / Design under
[`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md):

- **Status is Confirmed (not Proof gap):** specification §5.3 (printed p.44 /
  PDF p.46) explicitly defers a formal EUF-CMA proof to future work and makes no
  formal proof claim about `pk`-binding of `gamma` or adaptive-statement
  soundness.
- **Severity is Informational:** NIST's target security property is fixed-key
  EUF-CMA (where the honest public key is fixed before the adversary acts), and
  even multi-key EUF-CMA with honestly generated keys remains intact because the
  adversary must choose `pk'` *after* observing `gamma`. Furthermore, `Hash_piop`
  still binds `pk` against key-substitution attacks on existing signatures. The
  weakness only affects protocols that repurpose an SDitH signature on an
  adversarially chosen public key as a Proof of Possession (PoP) or
  adaptive-statement ZK-PoK of an RSD witness — a property SDitH does not claim.

**Remediation:** Absorb `pk = (seed_pk, y)` into the first transcript hash
(`h_com` in `Hash_bavc`, or via a FAEST-style upfront `mu = H(pk || msg)`
digest) so `gamma` and all subsequent challenges depend on the statement `pk`
(note that this changes KATs).

## Reproduction

```sh
python3 SDitH/reproduce_sdith_14.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-14
```
