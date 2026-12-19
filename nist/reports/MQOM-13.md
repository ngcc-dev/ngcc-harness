# MQOM-13 — Informational: Verify_default and Verify_memopt double-fetch sig_id from the caller signature buffer

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: `Verify_default` (`sign.c`) and `Verify_memopt` (`sign_memopt.c`), byte-identical across all 36 `Reference_Implementation` and `Optimized_Implementation` directories covering all 18 On-Ramp Round 3 CT and OT parameter sets, reached via `crypto_sign_verify` and `crypto_sign_open` (`crypto_sign.c`); `CT_StreamedVerify` and `OT_StreamedVerify` copy the header into context once and are unaffected; runtime witnesses run on `mqom3_cat1_gf16_fast_ct` and `mqom3_cat1_gf16_fast_ot`
Discovery: Moderate
Exploitation: Deterministic mid-call buffer-mutation witness under a `--wrap` hook: flipping `sig_id[0]` in the caller signature buffer after `DeriveChallenge` and before final `memcmp` causes unmodified `Verify_default` and `Verify_memopt` to fail closed (`-1`), confirming a live second fetch; requires a hostile concurrent writer on caller-owned memory outside the NIST C API contract, and no forgery, crash, or leak was demonstrated
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (upstream mqom/mqom-v3#12); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

## Defect

Both one-shot C verification routines in the submitted MQOM v3 package keep raw
pointers into the caller-owned `sig` buffer rather than copying the fixed-size
signature header (`sig_id || salt || nonce`) into local storage on entry
([ngcc-harness#285](https://github.com/ngcc-dev/ngcc-harness/issues/285),
[mqom-v3#12](https://github.com/mqom/mqom-v3/issues/12)):

- **`Verify_default`** (byte-identical across all 36 `Reference_Implementation`
  and `Optimized_Implementation` directories):
  1. Sets `const uint8_t *sig_id = &sig[pos];` at
     `sign.c:255` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L255`).
  2. First read: passes `sig_id` into `DeriveChallenge(sig_id, nonce, i_star, ...)`
     at `sign.c:283` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L283`),
     which verifies the grinding proof-of-work and derives the challenge vector
     `i*`.
  3. Evaluates the entire BLC opening (`BLC_Eval` at
     `sign.c:289` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L289`)),
     recomputes the PIOP polynomials, and hashes `com2'`, `presig_id'`, and
     `sig_id' = Hash_4(presig_id', msg_hash)`.
  4. Second read: compares the recomputed `sig_id'` directly against the live
     caller pointer via `memcmp(sig_id, sig_id_, MQOM3_PARAM_DIGEST_SIZE)` at
     `sign.c:343` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L343`).
- **`Verify_memopt`** (selected when `VERIFY_MEMOPT=1`,
  `sign.h:26-29` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.h#L26-L29`),
  also byte-identical across all 36 directories): aliases `sig_id = &sig[pos]`
  at `sign_memopt.c:456` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_memopt.c#L456`),
  calls `DeriveChallenge(sig_id, nonce, i_star, ...)` at
  `sign_memopt.c:484` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_memopt.c#L484`),
  and performs `memcmp(sig_id, sig_id_, MQOM3_PARAM_DIGEST_SIZE) != 0` at
  `sign_memopt.c:665` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_memopt.c#L665`).

Both paths are reached through `crypto_sign_verify`
(`crypto_sign.c:147` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/crypto_sign.c#L147`))
and `crypto_sign_open`
(`crypto_sign.c:179` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/crypto_sign.c#L179`)).
By contrast, the specification's Algorithm 4 (`Verif`, physical p.27 / printed
p.23) parses `(sig_id, salt, nonce, opening) = Parse(sig)` once at line 2 and
uses that value at lines 3 and 11, and the package's own streaming verifiers
copy `sig_id` and `salt` into their internal context before calling
`DeriveChallenge`
(`verify_stream_ct.c:34-35` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/verify_stream_ct.c#L34-L35`),
`verify_stream_ot.c:36-37` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/verify_stream_ot.c#L36-L37`)).

If an untrusted actor can concurrently modify the caller-owned signature buffer
between `DeriveChallenge` and the final `memcmp` (for example, a TEE,
hypervisor, or kernel verifier reading directly from shared or user-mapped
memory without copying first), the verifier derives `i*` from a first value
`v1` and checks `sig_id'` against a second value `v2`. In principle, decoupling
`v1` from `v2` breaks the Fiat-Shamir binding between the challenge `i*` and
the checked transcript hash `sig_id'`, which could allow a concurrent writer to
pre-fix `i*` via `v1`, run an honest-verifier MPCitH opening simulator for that
fixed challenge, and overwrite `sig_id` with the resulting `sig_id'` before
`memcmp` (this forgery direction is noted conceptually, not constructed or
demonstrated). Note separately that for attached `crypto_sign_open`, a
concurrent writer on `sm` already wins generically without any cryptographic
work because `crypto_sign_open` verifies `sm` at line 179 and then copies the
message out of `sm` at line 188 (`memmove(m, message, *mlen)`), a pattern shared
by standard NIST-API wrappers; detached `crypto_sign_verify` hashes `msg` once
up front before `DeriveChallenge`, so `sig_id` is the double-fetched input on
the detached API.

## Evidence

`reproduce_mqom_13.py` pins `MQOM-spec.pdf` (verifying Algorithm 4 lines 2, 3,
and 11 on physical p.27 / printed p.23 via `pdftotext`) and six shared source
files (`sign.c`, `sign_memopt.c`, `sign.h`, `crypto_sign.c`,
`verify_stream_ct.c`, `verify_stream_ot.c`) across all 36 C directories;
verifies every cited line number; and builds unmodified
`Reference_Implementation/mqom3_cat1_gf16_fast_ct` and
`Reference_Implementation/mqom3_cat1_gf16_fast_ot` in a temporary directory
with a single-threaded `--wrap` hook on `CT_BLC_Eval_default` /
`CT_BLC_Eval_memopt_partial` (CT) and `OT_BLC_Eval_default` /
`OT_BLC_Eval_memopt_partial` (OT) that flips 1 bit in the caller's buffer once
after `DeriveChallenge` and before final `memcmp`:

| Verifier (CT and OT identical) | No flip | Pre-call `sig_id[0]` flip | Mid-call `sig_id[0]` flip | Mid-call `nonce[0]` flip | Mid-call `msg[0]` flip |
|---|---:|---:|---:|---:|---:|
| Unmodified `Verify_default` | `0` | `-1` | **`-1`** (double-fetch) | `0` | `0` |
| Unmodified `Verify_memopt` | `0` | `-1` | **`-1`** (double-fetch) | `0` | `0` |
| Unmodified `StreamedVerify` | `0` | `-1` | **`0`** (read-once) | `0` | `-1` (read in `Finalize`) |
| Patched `Verify_default` (stack copy) | `0` | `-1` | **`0`** (read-once) | `0` | `0` |
| Patched `Verify_memopt` (stack copy) | `0` | `-1` | **`0`** (read-once) | `0` | `0` |

- **Unmodified `Verify_default` and `Verify_memopt`:** on both CT and OT, a
  mid-call 1-bit flip to `sig_id[0]` turns the verdict of an honest signature
  from `0` to `-1` (hook fired `1` time), proving the second live fetch at
  `memcmp`, whereas mid-call flips to `nonce[0]` and `msg[0]` leave both
  returning `0` (read once).
- **Unmodified `StreamedVerify` control:** returns `0` under mid-call
  `sig_id[0]` and `nonce[0]` flips (already copied into `ctx->sig_id`), and
  `-1` under mid-call `msg[0]` flip because `StreamedVerify_Finalize` performs
  its single message read after `StreamedVerify_Update`.
- **Patched read-once control (temporary copy only):** copying `sig_id`,
  `salt`, and `nonce` into stack-local arrays at the entry of `Verify_default`
  and `Verify_memopt` eliminates the double-fetch completely (mid-call
  `sig_id[0]` flip now returns `0` on both CT and OT, while pre-call
  `sig_id[0]` flip still returns `-1`).

## Classification and limits

Informational / Confirmed / Implementation under
[`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md). The reporter
proposed `Low` (citing the candidate-specific Fiat-Shamir double-fetch on
detached `crypto_sign_verify` and read-once discrepancy with `StreamedVerify`),
while also articulating the case for `Informational`. This project rates it
`Informational`:

- **Outside the NIST C API and EUF-CMA model:** the NIST C signature API does
  not promise concurrency safety against a caller (or hostile peer) mutating
  the input `sig` buffer during verification; unlike single-threaded buffer
  overlap defects ([SDitH-7](/nist/reports/SDitH-7.html), [UOV-10](/nist/reports/UOV-10.html))
  or library-internal global-state races ([SNOVA-13](/nist/reports/SNOVA-13.html),
  [SQIsign-7](/nist/reports/SQIsign-7.html)), triggering this behavior requires an
  external concurrent writer racing caller-owned memory.
- **Fail-closed witness only:** the live deterministic witness fails closed by
  rejecting an honest signature without producing a forgery, crash, or leak.
  Unless a fail-open or forgery consequence is demonstrated under a claimed
  shared-memory model, the observation stays `Informational` while documenting
  the double-fetch for TEE, hypervisor, and kernel integrators.

## Remediation

At the top of `Verify_default`
(`sign.c:253-261` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L253-L261`))
and `Verify_memopt`
(`sign_memopt.c:454-462` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_memopt.c#L454-L462`)),
copy `sig_id`, `salt`, and `nonce` into fixed-size stack arrays (`uint8_t
sig_id[MQOM3_PARAM_DIGEST_SIZE]`, etc.) and use those copies for
`DeriveChallenge`, `BLC_Eval`, and the final `memcmp`, matching
`StreamedVerify`. Integrators running verifiers over untrusted shared or
user-mapped memory should copy both `msg` and `sig` into private memory before
calling any NIST-API verifier.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_13.py
```

Requires Python 3, GCC (or compatible C compiler with GNU/LLD `--wrap` linker
support), and `make` (optional `pdftotext` verifies Algorithm 4 in
`MQOM/MQOM-spec.pdf`). Builds strictly in a temporary directory and leaves
`submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-13
```
