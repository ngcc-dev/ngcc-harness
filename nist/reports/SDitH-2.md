# SDitH-2 — Low: normative Algorithm 12 omits `Delta_wit` from `Hash_lines`, so it rejects honest Algorithm 10 and submitted-C signatures

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification Algorithm 12 verifier across all 12 parameter sets (submitted C implementations unaffected)
Discovery: Moderate
Exploitation: Exact KAT record 0 is accepted by submitted C and rejected with rc = 1 by a verifier-only Delta_wit-omission variant; no submitted-C forgery or key recovery
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (initial interoperability report and independent algebraic/root-cause verification); Bhabani Sankar Das (@007bsd), with AI assistance (external verifier-only construction and vectors, sdith/sdith#21 and #23)
Date: 2026-12-30

## Defect

The normative signing and verification pseudocode in `SDitH-spec.pdf` compute
different `h_lines` digests:

1. **Algorithm 10 (`BLC.Commit`), line 24** (displayed p.28 / PDF p.30) hashes
   the witness correction `Delta_wit = wit - r_wit` along with `h_aux`,
   `alpha'_plain`, and `alpha'_base`:
   `h_lines = Hash_lines(h_aux, alpha'_plain, alpha'_base, Delta_wit)`.
2. **Algorithm 12 (`BLC.RecomputeEvaluation`), line 26** (displayed p.30 / PDF
   p.32) hashes only the first three values:
   `h_lines = Hash_lines(h_aux, alpha'_plain, alpha'_base)`, even though line 2
   parses `(aux || alpha'_plain || Delta_wit) <- aux'`.
3. **Algorithms 3 and 4** (`Signing` line 7 and `Verification` line 10;
   displayed pp.13–14 / PDF pp.15–16) compute
   `h_piop = Hash_piop(pk, h_lines, alpha_1, ..., alpha_d, msg)`.
4. **Algorithms 19 and 20** (`PIOP.Prover.Run` and `PIOP.Verifier.Run`, line 2;
   displayed pp.36–37 / PDF pp.38–39) derive `(gamma, gamma')` strictly from
   `h_lines` using `ExpandBatchingChallenge(h_lines)`.

A verifier following Algorithm 12's `Hash_lines` input list therefore computes
a different value from Algorithm 10 and rejects an honest signature produced by
Algorithm 10. This is a specification/code interoperability defect, not a
submitted-C signing or verification failure.

The submitted C implementation consistently hashes the serialized witness
correction (`sign.circuit_in_pub`) on both sides: the signer at
`sdith_signature.c:416`
and the verifier at
`sdith_signature.c:704`.
All 24 Reference/Optimized copies of `src/sdith_signature.c` and
`src/sdith_signature_parameters.c` are byte-identical.

## Evidence

[`reproduce_sdith_2.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/SDitH/reproduce_sdith_2.py) pins:

- `SDitH-spec.pdf` and the Algorithm 10/12, `Hash_piop`, and batching-challenge
  text anchors;
- all 24 signature and parameter source copies;
- the compact `cat1_fast` KAT TSV; and
- every path and file content in the clean Reference `cat1_fast` build tree
  (85 files), not only the two modified C file types.

It then uses one unmodified CMake build for common objects and compiles two
signature objects with identical flags: unmodified code and a root-cause
variant deleting only the verifier's `Delta_wit` absorption. Side by side on
the same deterministic KAT record 0:

- both variants reproduce the pinned seed, message, public key, secret key,
  signature length, and complete signed-message bytes;
- unmodified `crypto_sign_open` returns `0` and recovers the exact message;
- the verifier-only variant returns `1` and does not recover the message.

This is direct modified-C root-cause evidence, not an independent implementation
of the specification. Runtime coverage is Reference `cat1_fast`; all-12
specification scope and the other directories are source-derived. The script
does not execute external forgery vectors, claim that all 24 builds or all KATs
were run, or gate any solver-cost estimate.

## External verifier-only forgery analysis

Bhabani Sankar Das (`@007bsd`), with AI assistance, supplied the Category-I
keyless construction and vectors in [`sdith/sdith#21`](https://github.com/sdith/sdith/issues/21)
and [`sdith/sdith#23`](https://github.com/sdith/sdith/issues/23), with the
captured cost report in [`ngcc-harness#547`](https://github.com/ngcc-dev/ngcc-harness/issues/547).
A keyless forger never executes Algorithm 10. Deleting `Delta_wit` only from
the verifier therefore already leaves the effective witness unbound before
`(gamma, gamma')`; the separate analysis records acceptance of the external
`(m1, sig1)` and `(m2, sig2)` vectors by that variant, while the same variant
rejects honest Algorithm 10 signatures. The material and its evidence limits
are preserved in [`analysis/README.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/SDitH/analysis/README.md) and
[`analysis/reproduce_algorithm12_omitted_delta_wit.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/SDitH/analysis/reproduce_algorithm12_omitted_delta_wit.py).

An omitted-both variant is needed only to postulate an interoperable modified
deployment in which honest signatures also verify; it is not required for the
verifier-only external vector acceptance. Neither variant is a submitted-C
attack, an independent Algorithm 12 certificate, or a submitter-proposed fix.
They do not change this report's headline severity under
[`classification.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md).

## Classification and limits

Low / Confirmed / Design under the methodology's specification/code mismatch
rule: the normative Algorithms 10 and 12 disagree, and the honest-signature
rejection consequence is reproduced. No stronger consequence is established
for the pinned submission: submitted C includes `Delta_wit` on both sides and
accepts the honest KAT control. External verifier-only vector acceptance and
the separate omitted-both interoperability hypothesis concern auditor-devised
modified verifiers, not the pinned candidate. Medium, High, or Critical would
require a validated stronger consequence against the pinned candidate or a
working supported deployment, which is not claimed here.

## Remediation

Add `Delta_wit` as the fourth `Hash_lines` input in Algorithm 12, line 26
(displayed p.30 / PDF p.32), matching Algorithm 10 line 24, the submitted C
implementation, and the published KATs. No submitted C code or KAT change is
needed.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_2.py
```

Requires Python 3, `cmake`, a C compiler, OpenSSL development headers/library
(`-lcrypto`, used by `generator/rng.c`), and `pdftotext`. Builds strictly in a
temporary directory and leaves `submission/` untouched. The separate
modified-verifier analysis has its own command and evidence warning in
[`analysis/README.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/SDitH/analysis/README.md).

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-2
```
