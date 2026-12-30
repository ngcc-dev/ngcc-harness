# SDitH-7 — Low: `crypto_sign_open` returns `+1` instead of `-1` on failure; overlapping-buffer corruption and a conditional fresh-message witness

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 24 Reference/Optimized NIST wrappers: open failure returns; sign/open overlap only for caller aliasing (shifted permission unestablished)
Discovery: Trivial
Exploitation: Disjoint corrupt signatures return +1 after output writes and documented == -1 callers accept them; separate shifted-overlap model gives 16/16 fresh-message verifications, not counted as EUF-CMA
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (initial crypto_sign_open/in-place overlap report and repair control); Bhabani Sankar Das (@007bsd), with AI assistance (backward-overlap crypto_sign salt-into-message analysis, upstream sdith/sdith#22)
Date: 2026-12-30

## API contract and direct Low defect

The pinned [`NIST api-notes.pdf`](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/example%20file/api-notes-pqc-dig-sig-page.pdf) requires `0`
for success and `-1` for an error condition (with other negative values allowed
for specific failures). It gives the `crypto_sign` / `crypto_sign_open`
prototypes but no explicit permission for aliased or arbitrarily shifted
`sm`/`m` buffers. The linked
[eBATS call-sign page](https://bench.cr.yp.to/call-sign.html) likewise states
the prototypes and return convention without granting that overlap model, and
the local [NIST rules](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/doc/NIST-rules.md) treat attached `sm` as opaque.
Absence of an overlap grant is not proof that every caller model is forbidden;
it means support must not be assumed when assigning severity.

Independent of overlap, all 24 Reference/Optimized directories ship the same
`generator/sign.c`.
On a disjoint but corrupted signed message, `crypto_sign_open` sets `*mlen` and
copies the unauthenticated message with `memcpy` before calling `sdith_verify`,
then returns `!res` (`generator/sign.c:59-63`).
Verification failure therefore returns **`+1`**, not the required `-1`, after
output has been written. A caller rejecting only the documented `-1` failure
value accepts the invalid signature; a caller rejecting every nonzero return is
not affected by this particular fail-open pattern.

This direct submitted-API contract violation is the basis for **Low**. It does
not depend on the conditional overlap analysis below.

## Conditional overlapping-buffer defects

`crypto_sign` copies with `memcpy(sm, m, mlen)` but passes the caller's original
`m`, rather than the copied `sm`, to `sdith_sign` (`generator/sign.c:44-45`).
The signer writes `global_salt` into the signature area at
`sdith_signature.c:349`
and hashes the supplied message only later at line 476. If shifted overlap is
accepted by a caller, the salt can therefore alter the message before hashing.
`crypto_sign_open` also copies across the trailing signature before verification
for partially overlapping output buffers. C11 makes **every nonzero overlapping
`memcpy`** undefined, not only `sm == m`.

These are real source mechanisms, but arbitrary shifted overlap is not
established as NIST-API-permitted. They are consequently reported as conditional
caller-contract robustness evidence, not as an unconditional EUF-CMA break.

## Evidence

[`reproduce_sdith_7.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/SDitH/reproduce_sdith_7.py) pins all 24 wrappers and the NIST
API PDF, extracts its prototype/return anchors, and records that no explicit
overlap grant appears in the extracted text. Runtime is limited to unmodified
Reference `cat1_fast` with custom GCC `-O3 gnu11` flags; the other 23 directories
are source-identical only. Sweep counts are exact-build witnesses using
`mlen = 100`, a period-26 message, deterministic entropy, and `d = -132..132`,
not portable-C constants.

- **Direct disjoint API witness:** all 16 corrupted-signature trials return
  `+1`, not `-1`, after changing output; all 16 are accepted by the driver's
  literal documented-`== -1` rejection logic. The repaired control returns
  `-1`, leaves output untouched, and has zero such acceptances.
- **Partial-open overlap:** at offsets `{1,32,64}`, all 16 trials per offset
  return `+1` and record the pre-verification `*mlen` write. Disjoint honest
  controls accept `16/16`.
- **Sign-overlap sweep:** `crypto_sign` returns `0` with the expected length on
  all 265 offsets. The original-message open check fails on 211, not
  “211 `crypto_sign` failures.” The exact accepted set is `[-132..-116]`,
  `{0,26,52,78}`, and `[100..132]` (54 total). Per-offset sign/open records are
  gated, preventing aggregate false-PASS assignments.
- **Salt mechanism:** the 115 negative rejecting offsets comprise 16
  copy-disjoint salt overlaps (`d = -115..-100`) and 99 copy-overlapping
  offsets. Another 96 positive non-period offsets reject.
- **Conditional fresh-message witness:** for each of the 16 copy-disjoint
  offsets, the driver constructs a distinct message `M'` using only the
  returned prefix and returned salt, then verifies `M' || sig` with disjoint
  output buffers. All `16/16` verify; the original returned message is rejected
  `16/16`, and one-bit tampering of each fresh signature is rejected `16/16`.
  Only the original `M` was sent to the signing oracle. This demonstrates the
  consequence **if** shifted overlap is accepted; it is not counted as EUF-CMA
  under the current unestablished contract.
- **UB trace and repair:** the logging wrapper records two watched in-place
  `memcpy` calls and calls the real `memcpy`; it never substitutes `memmove` and
  does not prove a global zero-overlap census. Functional repair tests run in a
  separate native binary without that wrapper.

## Classification and limits

Low / Confirmed / Implementation for the direct disjoint invalid-signature
return-contract failure and documented-caller fail-open consequence. The
overlap corruption and fresh-message witness are confirmed only under their
stated caller model and do not raise the current rating because arbitrary
shifted-overlap permission is unestablished. If NIST/eBATS or the submission
clarifies that this model is supported, the fresh-message result requires
immediate re-rating under the EUF-CMA recommended/alternative-set rules; no
Critical or High rating is assigned on the present contract evidence.

Only Reference `cat1_fast` was executed. Other parameter sets, compilers,
libc copy directions, message periods, and entropy sequences were not runtime
qualified. No key recovery is claimed, and there is no unqualified “no forgery”
statement.

## Proposed fixes

- Upstream [`sdith/sdith#22`](https://github.com/sdith/sdith/issues/22)
  proposes the **sign-side** repair: use `memmove(sm, m, mlen)` and pass `sm`
  rather than `m` to `sdith_sign`. This does not by itself repair `crypto_sign_open`.
- The **auditor-devised complete variant** additionally verifies `(sm,
  sm + msg_len)` before modifying `m` or `*mlen`, copies with `memmove` only on
  success, and returns `-1` on failure. The separate native control passes the
  functional disjoint, overlap, corrupted-signature, and 265-offset checks.
  This local variant is not an evaluated upstream revision and does not change
  the pinned-submission classification.

## Remediation

Make `crypto_sign_open` return `-1` on every verification failure and verify
before writing output. For callers intended to support overlap, use `memmove`
and pass the stable copied `sm` buffer to `sdith_sign`; otherwise document and
enforce disjoint-buffer preconditions.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_7.py
```

Requires Python 3, GCC, `pdftotext`, and linker `--wrap` support. Builds strictly
in a temporary directory and leaves `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-7
```
