# MQOM-15 — Medium: Section 4.3's mseed-only presignature masking remark permits offline birthday forgery 50–112 bits below target in AES calls

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Specification Section 4.3 prose recommendation on custom presignature masking (physical p.67 / printed p.63) across all 18 On-Ramp Round 3 parameter sets (Categories 1, 3, and 5; correlated-tree and one-tree). Algorithm 44 (physical p.68 / printed p.64) and all 36 shipped C directories (sign_pre.c:199-222) mask presig_id by default and are not vulnerable.
Discovery: Non-trivial
Exploitation: Offline birthday forgery complexity 50 to 112 bits below 2^lambda AES calls (58 to 122 bits below 2^lambda hash calls) from a single honest FinalizeSign query with zero presignature reuse against any custom implementation following Section 4.3's mseed-only masking advice; verified by live reduced-challenge-space (256-state) CT and OT forgery witnesses passing unmodified Verify_default and Verify_memopt, alongside unmodified full-scale CT and OT controls confirming shipped code masks presig_id
Remediation: Local
Credit: Anthropic crypto-notes (000008-threshold-mpc-in-the-head); extension across Categories 3 and 5, 36-directory sign_pre.c audit, and live reduced-challenge birthday-forgery witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22

## Defect

MQOM v3 specification §4.3 (*"Precomputation"*, physical p.67 / printed p.63)
explains how pre-signatures `(presig_id, salt, alpha_1, ckey)` are masked for
storage in untrusted memory and explicitly states that an implementer may
replace Algorithm 44's masking mechanism with one that masks only `mseed`:

> *"In Algorithm 44, we describe one possible masking mechanism, although an
> implementer may securely replace it with another one, since the masking
> procedure does not affect the resulting signature. ... If linkability is not
> a concern, it is sufficient to mask only the master seed `mseed` contained in
> `key`, since all the other components of the pre-signature will eventually be
> revealed as part of the final signature."*

As identified in Anthropic's public analysis
([anthropics/crypto-notes](https://github.com/anthropics/crypto-notes),
`000008-threshold-mpc-in-the-head`, `tex/sec-schemes.tex` §4.1 and
`code/proofs/constants.py`), that security claim is false. Although
`presig_id = Hash_2(pk, com_1, com_2)` is eventually derivable from a finished
signature, in honest signing it is revealed only **after** the message is fixed.
Leaving `presig_id` unmasked in untrusted memory exposes it **before** the
message to be signed under that pre-signature is chosen, enabling an offline
birthday forgery from a **single** honest `FinalizeSign` call (with zero
pre-signature reuse):

1. **Offline birthday search:** reading only the `2 lambda`-bit `presig_id`
   from untrusted storage, the attacker evaluates candidate messages `M`:
   - `msg_hash = Hash_3(M)` (`1` hash call),
   - `sig_id = Hash_4(presig_id, msg_hash)` (`1` hash call),
   - `(i^*, nonce) = SampleChallenge(sig_id)` (`1` `XOF_5` call, expected
     `2^w / s` AES grinding calls, and expected `1 / s` `XOF_6` calls, where
     `s = 1` in CT and `s = p_adm` is the admissible-opening share in OT).

   The attacker repeats until finding two distinct messages `M_1 != M_2` that
   map to the **identical** hidden-leaf index vector `i^*` in `[N]^tau` (their
   digests `sig_id_1 != sig_id_2` and grinding counters `nonce_1 != nonce_2`
   need not match). Standard cycle-finding or parallel collision search
   (distinguished points) performs this search with negligible memory.
2. **Single honest finalization:** the attacker requests **one** honest
   `FinalizeSign(sk, presig, M_1)` call on that pre-signature (which consumes
   and wipes `presig`), receiving
   `sig_1 = (sig_id_1, salt, nonce_1, opening_{i^*})`.
3. **Forgery on `M_2`:** the attacker outputs
   `sig_2 = (sig_id_2, salt, nonce_2, opening_{i^*})`, replacing only the
   `2 lambda`-bit `sig_id` and 4-byte `nonce`. In every MQOM verifier
   (`Verify_default` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L219-L355`),
   `Verify_memopt`, `StreamedVerify`, and `Reference_Implementation_Python`),
   `DeriveChallenge(sig_id_2, nonce_2)` validates the grinding check and
   outputs the exact same `i^*`; `BLC_Eval`, `RecomputePAlpha`, `Hash_1`, and
   `Hash_2` depend solely on `(pk, salt, i^*, opening_{i^*})` and therefore
   reconstruct the identical `(com_1, com_2, presig_id)`; and
   `Hash_4(presig_id, Hash_3(M_2))` equals `sig_id_2`, so verification succeeds
   on the never-signed message `M_2`.

**Scope qualification (shipped implementation is safe):** Algorithm 44
(physical p.68 / printed p.64) masks the full serialized payload
`data = Serialize(presig_id, salt, alpha_1, ckey)` with
`mask = XOF(sk || rnd, 3*lambda + |alpha_1| + |ckey|)`, and all 36 shipped C
directories (`18 Reference_Implementation` and `18 Optimized_Implementation`,
`sign_pre.c:199-222` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c#L199-L222`))
implement Algorithm 44 faithfully, masking all `MQOM3_PRESIG_DATA_SIZE` bytes
past `rnd` including `presig_id`. Shipped MQOM builds are therefore not
vulnerable; the finding is specific to §4.3's false explicit guidance for
custom masking.

## Exact complexity across all 18 parameter sets

Let `s` be the fraction of index vectors `i^*` in `[N]^tau` accepted by
`BLC_IsValidChallenge` (`s = 1` for all nine correlated-tree sets; `s = p_adm`
for the nine one-tree sets subject to sibling-path budget `T_open`). Because
there are `s * N^tau` admissible vectors `i^*`, an offline birthday search
over messages requires:

- Expected messages: `M_exp = sqrt((pi / 2) * N^tau * s)`
- Expected hash calls (`Hash_3`, `Hash_4`, `XOF_5`, and `1 / s` `XOF_6` calls
  per message): `H_exp = M_exp * (3 + 1 / s)`
- Expected AES grinding calls (`2^w / s` per message):
  `A_exp = M_exp * 2^w / s = sqrt((pi / 2) * N^tau / s) * 2^w`

For all three Category 1 OT sets (`tau in {10, 12, 17}`), `reproduce_mqom_15.py`
computes `s` as an exact rational via column-major Ryser inclusion-exclusion
and CRT, matching the exact integer numerators in `anthropics/crypto-notes`
(`000008/code/proofs/openings.out`) verbatim:
`26181663387871275832925740579268354758622 / 256^17` (`cat1_gf16_fast_ot`),
`1743028987260112929251894205276324216832 / 2048^12` (`cat1_gf16_short_ot`),
and `13097976312275595599226242789692694016 / 8192^10` (`cat1_gf2_shorter_ot`).
Across all nine OT sets (Categories 1, 3, and 5, with `tau` up to `36`),
`reproduce_mqom_15.py` cross-checks exact BAVC tree dynamic programming under
the uniform `tau`-subset distribution (`s_dp`, a tight deterministic lower
bound within `0.004`–`0.092` bits on `log2(A_exp)`) against 2,000,000-trial
deterministic column-major `LargeGGMIsValidOpeningSet` (`idx[e] = tau * i*[e] + e`)
Monte Carlo (`s_mc`, standard error `<= 0.013` bits on `log2(M_exp)` and
`log2(A_exp)`); all nine sets agree with each parameter header's
`MQOM3_PARAM_GRIND_WTOT` within `0.15` bits.

| Parameter set | `lambda` | `tau` | `N` | `w` | `T_open` | `s = p_adm` | `log2(M_exp)` | `log2(Hash)` | `log2(AES)` | AES shortfall (`lambda - log2(AES)`) | Hash shortfall (`lambda - log2(Hash)`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `mqom3_cat1_gf16_fast_ct` | 128 | 17 | 256 | 9 | — | `1.000000` | `68.33` | `70.33` | `77.33` | `50.67` | `57.67` |
| `mqom3_cat1_gf16_fast_ot` | 128 | 17 | 256 | 9 | 119 | `0.300551` | `67.46` | `70.12` | `78.19` | `49.81` | `57.88` |
| `mqom3_cat1_gf16_short_ct` | 128 | 12 | 2048 | 8 | — | `1.000000` | `66.33` | `68.33` | `74.33` | `53.67` | `59.67` |
| `mqom3_cat1_gf16_short_ot` | 128 | 12 | 2048 | 8 | 120 | `0.320144` | `65.50` | `68.12` | `75.15` | `52.85` | `59.88` |
| `mqom3_cat1_gf2_shorter_ct` | 128 | 10 | 4096 | 18 | — | `1.000000` | `60.33` | `62.33` | `78.33` | `49.67` | `65.67` |
| `mqom3_cat1_gf2_shorter_ot` | 128 | 10 | 8192 | 8 | 110 | `0.009623` | `61.98` | `68.72` | `76.68` | `51.32` | `59.28` |
| `mqom3_cat3_gf16_fast_ct` | 192 | 26 | 256 | 10 | — | `1.000000` | `104.33` | `106.33` | `114.33` | `77.67` | `85.67` |
| `mqom3_cat3_gf16_fast_ot` | 192 | 26 | 256 | 10 | 186 | `0.513640` | `103.85` | `106.15` | `114.81` | `77.19` | `85.85` |
| `mqom3_cat3_gf16_short_ct` | 192 | 18 | 2048 | 12 | — | `1.000000` | `99.33` | `101.33` | `111.33` | `80.67` | `90.67` |
| `mqom3_cat3_gf16_short_ot` | 192 | 19 | 2048 | 2 | 175 | `0.003938` | `100.83` | `108.84` | `110.82` | `81.18` | `83.16` |
| `mqom3_cat3_gf2_shorter_ct` | 192 | 16 | 4096 | 16 | — | `1.000000` | `96.33` | `98.33` | `112.33` | `79.67` | `93.67` |
| `mqom3_cat3_gf2_shorter_ot` | 192 | 17 | 4096 | 5 | 170 | `0.001498` | `97.63` | `107.02` | `112.02` | `79.98` | `84.98` |
| `mqom3_cat5_gf16_fast_ct` | 256 | 35 | 256 | 11 | — | `1.000000` | `140.33` | `142.33` | `151.33` | `104.67` | `113.67` |
| `mqom3_cat5_gf16_fast_ot` | 256 | 36 | 256 | 4 | 235 | `0.004497` | `140.43` | `148.24` | `152.22` | `103.78` | `107.76` |
| `mqom3_cat5_gf16_short_ct` | 256 | 25 | 2048 | 6 | — | `1.000000` | `137.83` | `139.83` | `143.83` | `112.17` | `116.17` |
| `mqom3_cat5_gf16_short_ot` | 256 | 25 | 2048 | 6 | 238 | `0.016643` | `134.87` | `140.85` | `146.78` | `109.22` | `115.15` |
| `mqom3_cat5_gf2_shorter_ct` | 256 | 22 | 4096 | 14 | — | `1.000000` | `132.33` | `134.33` | `146.33` | `109.67` | `121.67` |
| `mqom3_cat5_gf2_shorter_ot` | 256 | 22 | 4096 | 14 | 241 | `0.249874` | `131.33` | `134.13` | `147.33` | `108.67` | `121.87` |

Summary of shortfalls below each NIST target (`2^lambda` AES calls / hash calls):

- **Category 1 (`lambda = 128`):** `2^60.33`–`2^68.33` messages,
  `2^62.33`–`2^70.33` hash calls (`57.7`–`65.7` bits below `2^128`), and
  `2^74.33`–`2^78.33` AES calls (**`49.7`–`53.7` bits below `2^128`**), matching
  `anthropics/crypto-notes` (`000008`, `constants.py`) to `0.1` bit across all
  six Level-1 sets.
- **Category 3 (`lambda = 192`):** `2^96.33`–`2^104.33` messages,
  `2^98.33`–`2^108.84` hash calls (`83.2`–`93.7` bits below `2^192`), and
  `2^110.82`–`2^114.81` AES calls (**`77.2`–`81.2` bits below `2^192`**).
- **Category 5 (`lambda = 256`):** `2^131.33`–`2^140.43` messages,
  `2^134.13`–`2^148.24` hash calls (`107.8`–`121.9` bits below `2^256`), and
  `2^143.83`–`2^152.22` AES calls (**`103.8`–`112.2` bits below `2^256`**).

## Evidence

The standalone reproducer [`reproduce_mqom_15.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MQOM/reproduce_mqom_15.py) pins
`MQOM-spec.pdf`, five shared C sources (`sign_pre.c`, `sign_pre.h`, `sign.c`,
`sample_challenge_sign.h`, `sample_challenge_verify.h`), and all 18
`mqom3_parameters_*.h` headers across all 36 `Reference_Implementation` and
`Optimized_Implementation` directories; verifies the verbatim §4.3 prose and
Algorithm 44 via `pdftotext`; computes the full 18-set table above; and runs
four live C builds in a temporary directory:

- **Unmodified full-scale CT and OT controls (`mqom3_cat1_gf16_fast_ct` and
  `mqom3_cat1_gf16_fast_ot`, zero source edits):** confirms shipped
  `Sign_Prepare` masks `presig_id` (`presig[32:64] != plaintext presig_id`, and
  unmasking with `XOF(sk || rnd)` recovers the exact `presig_id` verified by
  `Hash_4(presig_id, Hash_3(M_1)) == sig_1[0:32]`), and confirms that splicing
  `(sig_id_2, nonce_2)` from a distinct non-colliding `M_2` into `sig_1` fails
  both unmodified `Verify_default` (`-1`) and `Verify_memopt` (`-1`).
- **Reduced-challenge-space (`256`-state) structural forgery witnesses
  (`mqom3_cat1_gf16_fast_ct` and `mqom3_cat1_gf16_fast_ot`):** temporary copies
  that restrict **only** the `i^*` projection in `sample_challenge_sign.h` and
  `sample_challenge_verify.h` to a `256`-state subset (`i^*[0], i^*[1] in 0..15`,
  `i^*[2..16] = 0`) while keeping `Sign_Prepare`, `Sign_Finalize`,
  `BLC_Commit_compact`, `BLC_Open_compact`, `BLC_Eval`, `Verify_default`,
  `Verify_memopt`, `Hash_1..Hash_4`, `XOF_5`, `XOF_6`, and full `w = 9` AES
  grinding completely unmodified. Given **only** the unmasked 32-byte
  `presig_id` (simulating §4.3's `mseed`-only masking advice):
  - On `mqom3_cat1_gf16_fast_ct`, the offline birthday search finds a collision
    after `14` candidate messages (`mqom15-candidate-3` and
    `mqom15-candidate-13`, `i^*[0..1] = [1, 7]`, distinct `sig_id` and distinct
    grinding nonces `180 != 10`). One honest `crypto_sign_finalize` call on
    `M_1` consumes and wipes `presig`; replacing only `(sig_id, nonce)` with
    `(sig_id_2, nonce_2)` produces a forged signature on never-signed `M_2`
    accepted (`0`) by both `Verify_default` and `Verify_memopt` (rejected on
    `M_1` with `-1`, and a non-colliding splice `M_3 = mqom15-candidate-14`
    rejected by both verifiers with `-1`).
  - On `mqom3_cat1_gf16_fast_ot`, the offline birthday search finds a collision
    after `11` candidate messages (`mqom15-candidate-8` and
    `mqom15-candidate-10`, `i^*[0..1] = [5, 7]`, distinct nonces `396 != 172`).
    One honest `crypto_sign_finalize` call on `M_1` consumes and wipes
    `presig`; splicing only `(sig_id, nonce)` passes both `Verify_default` and
    `Verify_memopt` (`0`) on never-signed `M_2`, while non-colliding
    `M_3 = mqom15-candidate-11` is rejected (`-1`).

These reduced-challenge builds are structural witnesses demonstrating the exact
algebraic splicing mechanism on real MQOM keys and unmodified signing/verifier
code; full-scale forgery costs follow the 18-set table above.

## Classification and limits

Medium / Confirmed / Design under the
[classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md). Section 4.3 explicitly
states that an implementer *"may securely replace"* Algorithm 44's masking
mechanism and that masking `mseed` alone *"is sufficient"* when linkability is
not a concern, yet adopting that guidance drops EUF-CMA security `50`–`112`
bits below `2^lambda` AES calls (`58`–`122` bits below `2^lambda` hash calls)
across all 18 parameter sets from a single signing query with no pre-signature
reuse whenever an attacker reads stored pre-signatures from untrusted memory
before choosing the message to finalize. The rating is `Medium` rather than
`Critical` or `High` because Algorithm 44 and all 36 shipped C directories mask
`presig_id` by default and are unaffected, and no full-scale `2^74`–`2^152`
search was executed (parallel to [SDitH-2](/nist/reports/SDitH-2.html), which is rated
`Medium` for a specification-only forgery defect leaving shipped C code intact,
and below [SNOVA-1](/nist/reports/SNOVA-1.html)'s `High` rating for full-scale key
recovery against shipped alternative code). A `Low` rating would understate a
broken explicit security claim in the specification.

## Remediation

Revise specification §4.3 (physical p.67 / printed p.63) to remove the claim
that masking `mseed` alone suffices when linkability is not a concern, and
state explicitly that any replacement pre-signature masking mechanism must mask
both `mseed` and the `2 lambda`-bit `presig_id` (`32 / 48 / 64` bytes at
Categories 1 / 3 / 5) whenever pre-signatures are stored in untrusted memory
before message selection. Because `presig_id = Hash_2(pk, com_1, com_2)` binds
all leaf commitments and leaf commitments are not persisted in the
pre-signature, masking `(mseed, presig_id)` eliminates the offline birthday
search completely; keeping Algorithm 44's full-payload masking remains the
recommended default.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_15.py
```

Requires Python 3, a C compiler, `make`, and `pdftotext`. Builds strictly in a
temporary directory and leaves `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-15
```
