# SQIsign-17 — Informational: signing continues after a helper reports failure when assertions are disabled

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: protocols_sign and quat_response_element in the reference, broadwell, and arm64 trees for p324_3, p500_27, and p664_17, in builds that define NDEBUG
Discovery: Trivial
Exploitation: None shown: no failing helper call was produced; a failed ideal-to-isogeny conversion would leave the signer using a curve and basis that the callee did not write
Remediation: Local
Credit: Freeman Slaughter; independent reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

Freeman Slaughter reported this defect on 9 December 2026 by preprocessing
each level with its release compiler flags.

## Defect

Four helpers on the signing path return a status that is consumed only by
`assert`:

| Operation | Call site | Status |
|---|---|---|
| Commitment generation | `sign.c:247` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L247`) | `ret`, then `assert(ret)` under the comment "should never fail" |
| Equivalent-ideal selection | `protocol.c:32` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/protocol.c#L32`) | `resp`, then `assert(resp)` |
| Lattice sampling | `protocol.c:49` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/protocol.c#L49`) | `ok`, then `assert(ok)` |
| Ideal-to-isogeny conversion | `sign.c:326` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L326`) | `qlapoty`, then `assert(qlapoty)` |

Release and KAT builds define `NDEBUG`, which removes the assertions. Signing
then continues whatever the helper returned. For the conversion, the callee
`dim2id2iso_ideal_to_isogeny_qlapoty` (`SQIsign/submission/SQIsign/Reference_Implementation/src/id2iso/ref/lvlx/dim2id2iso.c#L87`)
has a failure return before it assigns the output curve and basis, and the
caller goes on to use that basis.

The same function shows the intended pattern elsewhere: the status of
`compute_dim2_isogeny_challenge` is asserted and then checked with
`if (!ret)`.

## Evidence

The reproducer checks the four call sites and the callee's early return in
the pinned sources. It then preprocesses `sign.c` and `protocol.c` for each
parameter set with the reviewed compile flags, which include `-DNDEBUG`, and
again with `NDEBUG` undefined.

- With `NDEBUG`, all four calls remain at every parameter set. `qlapoty`,
  `resp` and `ok` each occur once, at their definition, and the statement
  after the commitment call is the empty expansion of `assert`
  (`((void) (0))` on the test host).
- Without `NDEBUG`, each of the three variables occurs three times and the
  statement after the commitment call tests `ret`.

## Classification and limits

Informational / Confirmed / Implementation, as the reporter proposed.

- No failing helper call was produced, so the effect on a signing call is not
  measured. The source comments describe the failures as not expected.
- The check is on preprocessed text, not on generated code.
- Only the reference tree is preprocessed. The broadwell and arm64 trees
  contain byte-identical copies of the three files.

Check each return value before using the outputs and return failure through
the existing signing API. [SQIsign-3](/nist/reports/SQIsign-3.html) concerns a separate
unchecked failure in verification.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_17.py
```

The script needs a C compiler and `make` and runs in about a second. It pins
`sign.c`, `protocol.c` and `dim2id2iso.c` and patches no submitted source.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-17
```
