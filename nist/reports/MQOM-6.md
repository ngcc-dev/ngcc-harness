# MQOM-6 — Medium: Python reference verifier accepts arbitrary trailing signature bytes (SUF-CMA malleability and parser defects)

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Reference_Implementation_Python (mqom/parsing.py and mqom/mqom.py) for all 18 On-Ramp Round 3 CT and OT parameter sets; C Reference_Implementation verifiers are not affected (runtime witnesses run on Cat 1/3/5 gf16_fast CT and OT sets)
Discovery: Moderate
Exploitation: Trivial same-message SUF-CMA forgery in the submitted Python reference verifier: appending any non-empty byte string to a valid signature yields distinct accepted signatures for the same key and message across all 18 parameter sets (all four C verifier paths reject trailing bytes); EUF-CMA remains intact
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12

## Defect

The submitted Python reference implementation
(`submission/submission_package_v3/Reference_Implementation_Python/mqom/`)
defines one shared parser and verifier (`MQOM3.verify`) used by all 18
parameter sets (Categories 1, 3, and 5; GF(2) and GF(16); Correlated-Tree and
One-Tree). Four related parser defects live in
`parsing.py` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/parsing.py`)
and
`mqom.py` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/mqom.py`):

1. **SUF-CMA signature suffix malleability and Python-vs-C verifier divergence
   (`parsing.py:79-85` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/parsing.py#L79-L85`),
   `mqom.py:163-183` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/mqom.py#L163-L183`)):**
   `ArrayFrmt.parse` slices each fixed-size field from the front of `bytestr`
   and discards any unread remainder without checking `len(bytestr) == 0`:

   ```python
   def parse(self, bytestr):
       data = []
       for arg in self.args:
           byte_size = arg.get_bytesize()
           ser_data, bytestr = bytestr[:byte_size], bytestr[byte_size:]
           data.append(arg.parse(ser_data))
       return data
   ```

   `MQOM3.verify` calls `self.sig_format.parse(sig)` without verifying
   `len(sig) == self.get_signature_bytesize()`. Appending any arbitrary non-empty
   byte string `extra` to any valid signature `sig` produces a distinct byte
   string `sig || extra` that `MQOM3.verify(pk, msg, sig || extra)` accepts as
   `True` for the same public key and message. By contrast, all four C
   reference verifier paths (`crypto_sign_verify`, `Verify_default`,
   `Verify_memopt`, and `CT/OT_StreamedVerify`, e.g.,
   `crypto_sign.c:143-145` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/crypto_sign.c#L143-L145`))
   require exact signature length and reject trailing bytes (`-1`).

2. **Unhandled `AssertionError` on truncated signatures
   (`parsing.py:18-20` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/parsing.py#L18-L20`),
   `mqom.py:167` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/mqom.py#L167`)):**
   When `len(sig) < self.get_signature_bytesize()`, `ByteStrFrmt.parse` raises
   an uncaught `AssertionError` instead of `MQOM3.verify` returning `False`.

3. **Trailing bytes ignored by `pk_format.parse`, `MatrixFrmt.parse`, and
   `parsing.parse`
   (`parsing.py:59-65,87-94` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/parsing.py#L59-L65`)):**
   `pk_format.parse(pk + extra)` returns the same parsed tuple as
   `pk_format.parse(pk)`, and `MatrixFrmt.parse` and module-level `parse()`
   likewise discard trailing bytes. `MQOM3.verify(pk + extra, msg, sig)` still
   returns `False` only because
   `mqom.py:178` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/mqom.py#L178`)
   hashes the raw `pk` byte string into `presig_id`.

4. **Bit/byte unit mismatch in `VectorFrmt.parse`
   (`parsing.py:39` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/parsing.py#L39`)):**

   ```python
   assert bitstr[self._length * self._field.bitsize:] == '0'*(self.get_bytesize()-self._length * self._field.bitsize)
   ```

   Subtracting bit count (`self._length * self._field.bitsize`) from byte count
   (`self.get_bytesize()`, missing the factor of `8`) yields a negative repeat
   count whenever the bit count exceeds the byte count, evaluating `'0' * neg`
   to `''`. Any valid zero-padded vector that is not byte-aligned therefore
   unconditionally raises `AssertionError`; current MQOM vectors pass only
   because every MQOM parameter set has byte-aligned vector lengths (`bitstr[8*bytes:] == ''`).

## Evidence

The standalone reproducer checks pinned SHA-256 digests of `parsing.py`,
`mqom.py`, and `params.py`, builds unmodified C `Reference_Implementation`
libraries in a temporary directory to generate genuine `(pk, msg, sig)` tuples
(defaulting to `mqom3_cat1_gf16_fast_ct` and `mqom3_cat1_gf16_fast_ot`; passing
`--all-cats` runs all 6 Cat 1/3/5 `gf16_fast` CT and OT sets), and tests both C
and Python verifiers:

- **Valid baseline:** C `crypto_sign_open == 0`, C `crypto_sign_verify == 0`,
  and Python `MQOM3.verify(pk, msg, sig) is True`.
- **Suffix malleability and Python-vs-C divergence:** Python
  `MQOM3.verify(pk, msg, sig + b"\x00")` and
  `MQOM3.verify(pk, msg, sig + b"\xde\xad\xbe\xef" * 4)` both return **`True`**
  (verified across all 6 Cat 1/3/5 CT and OT sets), while C
  `crypto_sign_verify` and `crypto_sign_open` reject `sig + b"\x00"` with `-1`.
  Tampered-message control (`msg` with 1 bit flipped) returns `False` in Python.
- **Truncated signature:** `MQOM3.verify(pk, msg, sig[:-1])` raises an uncaught
  `AssertionError`.
- **Key/matrix/helper parsers:** `pk_format.parse(pk + extra) == pk_format.parse(pk)`,
  `MatrixFrmt.parse(pk + extra) == MatrixFrmt.parse(pk)`, and
  `parsing.parse(pk + extra, ...)` all ignore trailing bytes, while
  `MQOM3.verify(pk + extra, msg, sig)` returns `False`.
- **`VectorFrmt.parse` bit/byte bug:** valid zero-padded inputs for `GF(2)`
  length 5 (`b"\x1f"`), `GF(2)` length 7 (`b"\x7f"`), and `GF(16)` length 1
  (`b"\x0f"`) all raise `AssertionError`; byte-aligned controls (`GF(2)` length
  8 and `GF(16)` length 2) pass.
- **Repaired-source control:** a temporary copy of `mqom/` enforcing exact
  input lengths in `ArrayFrmt.parse`, `MatrixFrmt.parse`, `parse()`, and
  `MQOM3.verify` (returning `False` on wrong length) and using
  `8 * self.get_bytesize()` in `VectorFrmt.parse` accepts valid signatures,
  rejects `sig + b"\x00"`, `sig + 16B`, and `sig[:-1]` cleanly with `False`,
  and parses valid zero-padded non-byte-aligned vectors while rejecting nonzero
  padding bits.

## Classification and limits

Medium / Confirmed / Implementation. Under the project's
[methodology](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), a demonstrated efficient
transformation of a valid signature into a distinct valid signature on the same
message is Medium even when the submission does not claim SUF-CMA, because it
breaks strong unforgeability end to end while leaving NIST's required EUF-CMA
property intact. Here the defect is confined to the submitted
`Reference_Implementation_Python`; all four C `Reference_Implementation` verifier
paths (`crypto_sign_verify`, `Verify_default`, `Verify_memopt`, and
`CT/OT_StreamedVerify`) enforce exact signature length and are unaffected. No
EUF-CMA fresh-message forgery or secret-key leakage follows.

## Remediation

Check `len(bytestr) == self.get_bytesize()` at entry (or `len(bytestr) == 0` on
exit) in `ArrayFrmt.parse`, `MatrixFrmt.parse`, and `parsing.parse`; check
`len(pk) == self.get_public_key_bytesize()` and
`len(sig) == self.get_signature_bytesize()` at the start of `MQOM3.verify` and
return `False` on mismatch rather than raising `AssertionError`; and fix
`VectorFrmt.parse` line 39 to use
`8 * self.get_bytesize() - self._length * self._field.bitsize`.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_6.py
```

Requires Python 3 (with `numpy` and `pycryptodome`; optional `numba` speeds up
Python verification, and a no-op stub is used automatically if `numba` is not
installed), a C compiler, and OpenSSL development headers (`-lcrypto`). Pass
`--all-cats` to run all six Category 1, 3, and 5 `gf16_fast` CT and OT sets.
Builds strictly in a temporary directory and leaves no bytecode under
`submission/`.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-6
```
