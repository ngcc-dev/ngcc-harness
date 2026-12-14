# MQOM-11 — Informational: sig_id omits the grinding nonce, contradicting §4.4's unique signature identifier statement

Severity: Informational
Status: Confirmed
Layer: Design
Affected: Specification §4.4 (physical p.70 / printed p.66) and all 18 On-Ramp Round 3 CT and OT parameter sets across all 36 C directories (Reference_Implementation and Optimized_Implementation: byte-identical sign.c, sign_pre.c, sign_memopt.c, sample_challenge_sign.h, sample_challenge_verify.h, verify_stream_ct.c, verify_stream_ot.c) and Reference_Implementation_Python (mqom/mqom.py); runtime witnesses run on mqom3_cat1_gf16_fast_ct and mqom3_cat1_gf16_fast_ot
Discovery: Moderate
Exploitation: Signer-side witness with no SHAKE collision: choosing a second valid grinding nonce on the same (sk, msg, salt, mseed) produces two byte-distinct valid signatures accepted by unmodified crypto_sign_verify, Verify_memopt, and StreamedVerify with identical sig_id and salt; honest signers never emit a second nonce, third parties cannot forge one, publishing both exposes the secret vector x via MQOM-2, and EUF-CMA and honest-signer SUF-CMA remain intact
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); independent verification across CT and OT modes and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

In MQOM v3 specification §4.4 (*"Signature streaming"*, physical pp.69–70 /
printed pp.65–66; reported in
[ngcc-harness#253](https://github.com/ngcc-dev/ngcc-harness/issues/253) and
[mqom-v3#8](https://github.com/mqom/mqom-v3/issues/8)), the discussion of
streamed verification states on physical p.70 (printed p.66):

> *"Let us stress that the `2λ` first bits of the signature, denoted `sig_id`,
> can be used as a signature identifier. Knowing two signatures with the same
> `sig_id` would imply knowing a SHAKE hash collision."*

The second sentence does not hold for the key holder. Across both the
specification (Algorithm 3 lines 8–14, physical p.26 / printed p.22;
Algorithm 4 lines 2–4 and 8–11, physical p.27 / printed p.23; Algorithms 9–10,
physical p.31 / printed p.27; Algorithm 45 lines 6–11, physical p.68 / printed
p.64) and all submitted implementations (byte-identical across all 36
`Reference_Implementation` and `Optimized_Implementation` C directories, plus
`Reference_Implementation_Python`):

1. **`sig_id` omits `nonce` and `opening`:** signing computes
   `presig_id = Hash_2(pk, com_1, com_2)`, `msg_hash = Hash_3(msg)`, and
   `sig_id = Hash_4(presig_id, msg_hash)`
   (`sign.c:159-185` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L159-L185`),
   `sign_pre.c:312-322` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c#L312-L322`),
   `sign_memopt.c:332-356` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_memopt.c#L332-L356`),
   `mqom.py:145-148` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/mqom.py#L145-L148`))
   **before** choosing the 32-bit proof-of-work grinding `nonce` via
   `SampleChallenge(sig_id)`
   (`sign.c:191` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L191`),
   `sign_pre.c:327` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c#L327`),
   `sign_memopt.c:361` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_memopt.c#L361`),
   `mqom.py:149` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/mqom.py#L149`)).
2. **Verifiers accept any valid grinding `nonce`, not only the minimal one:**
   every verifier path (`Verify_default` via `crypto_sign_verify` /
   `crypto_sign_open` at
   `sign.c:283` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L283`),
   `Verify_memopt` at
   `sign_memopt.c:484` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_memopt.c#L484`),
   `CT_StreamedVerify` at
   `verify_stream_ct.c:40` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/verify_stream_ct.c#L40`),
   `OT_StreamedVerify` at
   `verify_stream_ot.c:42` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/verify_stream_ot.c#L42`),
   and Python `MQOM3.verify` at
   `mqom.py:169` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/mqom.py#L169`))
   invokes `DeriveChallenge(sig_id, nonce)`
   (`sample_challenge_verify.h:85-99` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sample_challenge_verify.h#L85-L99`)),
   which accepts any 32-bit `nonce` passing `Truncate_{w-1}(c_0 XOR c_1) = 0`
   and `BLC_IsValidChallenge(i*)`. Checking that `nonce` is minimal would force
   verifiers to repeat the signer's grinding search.

Consequently, a signer holding `(sk, salt, mseed)` (or an unconsumed
pre-signature) who deliberately scans past the first valid grinding counter
`nonce_1` to a second valid `nonce_2 != nonce_1` derives a new challenge vector
`i*_2 != i*_1` and opens the same commitment with `BLC_Open(key, i*_2, alpha_1)`.
The resulting byte-distinct signatures `sig_1` and `sig_2` both verify under
`(pk, msg)` while sharing byte-identical `sig_id` and `salt`, without finding
any SHAKE hash collision.

## Evidence

The standalone reproducer pins `MQOM-spec.pdf`, seven shared C source files
across all 36 `Reference_Implementation` and `Optimized_Implementation`
directories (`sign.c`, `sign_pre.c`, `sign_memopt.c`,
`sample_challenge_sign.h`, `sample_challenge_verify.h`, `verify_stream_ct.c`,
`verify_stream_ot.c`), and
`Reference_Implementation_Python/mqom/mqom.py`; verifies the §4.4 quote and
Algorithm 3/4/9/10/45 anchors in `MQOM-spec.pdf` via `pdftotext`; and compiles
**unmodified** `Reference_Implementation/mqom3_cat1_gf16_fast_ct` and
`Reference_Implementation/mqom3_cat1_gf16_fast_ot` in a temporary directory
(zero patches to any submitted file), confirming:

- **Byte-distinct valid signatures sharing `sig_id` and `salt`:**
  - `mqom3_cat1_gf16_fast_ct`: honest `Sign_default` chooses minimal
    `nonce_1 = 224` (`e0000000`, with all `224` lower counters `0..223`
    explicitly checked and rejected by `DeriveChallenge`), and scanning upward
    with unmodified `DeriveChallenge` finds `nonce_2 = 438` (`b6010000`);
    `sig_1` and `sig_2` differ in `2,472 / 3,316` bytes (and all `17 / 17`
    challenge entries `i*`), share byte-identical 32-byte `sig_id` and 16-byte
    `salt`, and **both** pass unmodified `crypto_sign_verify` (`0`),
    `Verify_memopt` (`0`), and `CT_StreamedVerify` (`0`).
  - `mqom3_cat1_gf16_fast_ot`: honest `Sign_default` chooses minimal
    `nonce_1 = 735` (`df020000`, with all `735` lower counters `0..734`
    explicitly checked and rejected by `DeriveChallenge`), and the next valid
    grinding counter is `nonce_2 = 803` (`23030000`); `sig_1` and `sig_2` differ
    in `2,377 / 3,316` bytes (`17 / 17` entries of `i*`), share byte-identical
    32-byte `sig_id` and 16-byte `salt`, and **both** pass unmodified
    `crypto_sign_verify` (`0`), `Verify_memopt` (`0`), and `OT_StreamedVerify`
    (`0`).
- **Controls (both CT and OT):**
  - *Honest-signer determinism:* calling unmodified `Sign_default` twice on the
    same `(sk, msg, salt, mseed)` outputs byte-identical signatures (`nonce_1`).
  - *1-bit mutation, wrong nonce, and wrong message:* flipping 1 bit in either
    `sig_1` or `sig_2`, splicing `nonce_1` onto `sig_2`'s opening, or verifying
    `sig_2` against another message all fail unmodified `crypto_sign_verify`
    (`-1`).
  - *Distinct-message binding:* signing a different message with the exact same
    `(sk, salt, mseed)` verifies on the new message (`0`), fails on the
    original message (`-1`), keeps the same `salt`, and produces a distinct
    `sig_id`.

## Classification and limits

Informational / Confirmed / Design. Under the project's
[methodology](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), a property requiring inputs that an
honest party never produces stays `Informational` until a security consequence
is demonstrated (matching specification-statement precedents
[SDitH-6](/nist/reports/SDitH-6.html) and [QR-UOV-6](/nist/reports/QR-UOV-6.html)):

- **Honest signers never trigger this:** every submitted grinding path
  (scalar, AES x2, and XOF x4/x8 in
  `sample_challenge_sign.h` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sample_challenge_sign.h`)
  and `_sample_challenge` in
  `mqom.py:119-124` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/mqom.py#L119-L124`))
  deterministically returns the smallest valid `nonce` from `ctr = 0`, so an
  honest signer never chooses a second nonce for the same `(salt, mseed)`.
- **Third parties cannot forge a second signature with the same `sig_id`:**
  producing a second valid opening under `i*_2 != i*_1` requires knowing the
  secret commitment tree (`mseed` / `key` or `sk`); an external party doing so
  from one signature would break EUF-CMA/SUF-CMA.
- **Self-destructive for a misbehaving signer:** publishing two valid
  signatures on the same `(salt, mseed)` with different challenges `i*_1 != i*_2`
  exposes complementary GGM tree openings and reveals the signer's own secret
  vector `x` via the [MQOM-2](/nist/reports/MQOM-2.html) mechanism (in both witnesses above,
  all `17 / 17` repetitions have distinct hidden leaves).
- **Distinct from [MQOM-6](/nist/reports/MQOM-6.html):** `MQOM-6` (`Medium`) is a third-party
  SUF-CMA suffix-malleability defect in the Python reference verifier alone
  (rejected by all C verifiers), whereas here C and Python verifiers behave
  identically and no third-party EUF-CMA or honest-signer SUF-CMA failure
  follows.

## Remediation

Clarify the wording in specification §4.4 (physical p.70 / printed p.66) so it
states accurately that `sig_id` identifies the `(presig_id, msg)` commitment
pair (not unique signature bytes), that a key holder can produce distinct valid
signatures with the same `sig_id` by selecting a different valid grinding
`nonce` (exposing the secret key if both are published), and that protocols
needing a unique signature identifier (such as replay/deduplication caches or
streamed packet reassembly) should hash the full signature or include the full
header `sig_id || salt || nonce`. No C or Python code change is required.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_11.py
```

Requires Python 3, a C compiler, and `make` (optional `pdftotext` verifies the
specification anchors in `MQOM/MQOM-spec.pdf`). Builds strictly in a temporary
directory and leaves `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-11
```
