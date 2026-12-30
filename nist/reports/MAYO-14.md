# MAYO-14 — Low: Public verifier contracts document failure as `1`, but all three APIs return `-1`, causing documented callers to accept invalid signatures

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All five C implementations across MAYO-1/2/3/5: public mayo_verify, mayo_verify_epk, and mayo_open_epk contracts
Discovery: Trivial
Exploitation: A caller using the documented == 1 rejection test accepts bit-flipped and truncated invalid inputs (actual return -1); shipped mayo_open and NIST crypto_sign_open reject them
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance; independent verification, public-caller fail-open witness, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

Bhabani Sankar Das (`@007bsd`,
[`ngcc-dev/ngcc-harness#535`](https://github.com/ngcc-dev/ngcc-harness/issues/535))
reported a return-value documentation mismatch in MAYO's public verification
APIs. Independent verification against the pinned On-Ramp Round 3 package
confirms the mismatch in all five C trees and demonstrates the security-relevant
consequence: an external caller that implements the documented `rc == 1`
rejection test accepts invalid signatures because the implementation returns
`MAYO_ERR = -1`. This was initially bundled as an Informational documentation
item in [MAYO-9](/nist/reports/MAYO-9.html); the demonstrated public-API fail-open consequence
is classified separately here.

## Defect

Across all five byte-identical C trees, the Doxygen contracts in
`include/mayo.h`
state that verification returns `1` on failure:

- `mayo_verify` (`include/mayo.h:232,240`): *"If the signature verification
  succeeded, returns 0, otherwise 1"* and `@return int 0 if verification
  succeeded, 1 otherwise.` Lines 236–237 also mislabel the input message and
  length as `@param[out]`.
- `mayo_verify_epk` (`include/mayo.h:259`) and `mayo_open_epk`
  (`include/mayo.h:278`): `@return int 0 if verification succeeded, 1 otherwise.`

However, `include/mayo.h:65-66`
defines `MAYO_OK = 0` and `MAYO_ERR = -1`, and every failure path in
`src/mayo.c`
returns `MAYO_ERR`, matching [MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf) Algorithm 8
(physical page 16: `0` valid, negative invalid):

- `mayo_verify_epk` returns `-1` for a bad signature at `src/mayo.c:792`;
- `mayo_open_epk` returns `-1` for short input at line 800 and otherwise
  passes through `mayo_verify_epk` at lines 802–808;
- `mayo_verify` returns `-1` if `mayo_expand_pk` fails at lines 816–818 and
  otherwise passes through `mayo_verify_epk` at line 821.

No path in these three functions returns `1`. Thus the literal documented
pattern:

```c
if (mayo_verify(p, m, mlen, sig, pk) == 1) {
    reject();
} else {
    accept();
}
```

takes `accept()` for an invalid signature whose actual return value is `-1`.
The same error exists for the other two documented interfaces.

## Evidence

[`reproduce_mayo_14.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MAYO/reproduce_mayo_14.py) pins `MAYO-spec.pdf`, the
Algorithm 8 return-value text, and `include/mayo.h` plus `src/mayo.c` across all
five submitted C trees. It compiles unmodified Reference_Implementation with
`ENABLE_PARAMS_DYNAMIC` and executes all four main parameter sets:

- valid signatures return `0` from `mayo_verify`, `mayo_verify_epk`,
  `mayo_open_epk`, and `mayo_open`, with exact message recovery;
- bit-flipped signatures return `-1` from all four functions, and truncated
  `mayo_open_epk` input returns `-1`;
- the driver's literal documented `== 1` rejection logic accepts every one of
  those invalid inputs;
- the shipped compact-key `mayo_open` wrapper rejects the bit-flipped signature,
  providing an in-tree negative control.

The runtime witness is limited to Reference dynamic `ref` builds on the host.
Other trees are source-pinned, not executed. The `mayo_verify` expansion-failure
branch is source-derived only; the script does not fault-inject
`mayo_expand_pk`. No downstream integration was surveyed.

## Classification and limits

Low / Confirmed / Implementation under the methodology's live fail-open API
rule: the erroneous supported-header contract causes an external verification
caller to accept invalid signatures, and that consequence is executed against
unmodified submitted code. The shipped `mayo_open` implementation checks
`result == MAYO_OK` and propagates `-1`, so the NIST `crypto_sign_open` path is
not affected by this documentation error. No signature forgery, key recovery,
or memory-safety consequence was demonstrated; the impact is on callers that
follow the incorrect public contract.

## Proposed fixes

Upstream [`PQCMayo/MAYO-C` commit
`ddd28a41fdf3a203eb317b5f3889f5f5b4d3dd67`](https://github.com/PQCMayo/MAYO-C/commit/ddd28a41fdf3a203eb317b5f3889f5f5b4d3dd67)
also changes these docstrings to `MAYO_OK if verification succeeded, MAYO_ERR
otherwise`. That commit contains broader implementation changes; only its
header diff was inspected, and the revised repository was not evaluated as a
submission.

## Remediation

Update `include/mayo.h:232,236-237,240,259,278` to document `MAYO_OK` (`0`) on
success and `MAYO_ERR` (`-1`) on failure, and mark `m` and `mlen` as
`@param[in]`. Changing the implementation to return `1` instead would contradict
Algorithm 8 and the existing `MAYO_ERR` convention, so the documentation is the
appropriate local repair.

## Reproduction

```sh
python3 MAYO/reproduce_mayo_14.py
```

Requires Python 3, GCC, and `pdftotext`; exits `77` SKIP if a prerequisite is
unavailable. Builds strictly in a temporary directory and modifies no submitted
files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MAYO-14
```
