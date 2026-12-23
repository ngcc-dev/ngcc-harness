# MQOM-6 — Medium: Python reference verifier accepts arbitrary trailing signature bytes (SUF-CMA malleability and parser defects)

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Reference_Implementation_Python (mqom/parsing.py, mqom/mqom.py, and kats/pqcgenkat_sign.py) for all 18 On-Ramp Round 3 CT and OT parameter sets; C Reference_Implementation verifiers are not affected (runtime witnesses run on Cat 1/3/5 gf16_fast CT and OT sets)
Discovery: Moderate
Exploitation: Trivial same-message SUF-CMA forgery in the submitted Python reference verifier: appending any non-empty byte string to a valid signature yields distinct accepted signatures for the same key and message across all 18 parameter sets (all four C verifier paths reject trailing bytes), while the KAT wrapper kats/pqcgenkat_sign.py:crypto_sign_open discards MQOM3.verify's boolean return value and accepts all-zero forged signatures without raising (execute_one_kat_sig comments out its crypto_sign_open call, and MQOM3.verify itself returns False); EUF-CMA in MQOM3.verify remains intact
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

## Defect

The submitted Python reference implementation
(`submission/submission_package_v3/Reference_Implementation_Python/`)
defines one shared parser and verifier (`MQOM3.verify`) and one NIST-style
KAT wrapper (`kats/pqcgenkat_sign.py`) used by all 18 parameter sets
(Categories 1, 3, and 5; GF(2) and GF(16); Correlated-Tree and One-Tree).
Five related parser and wrapper verification defects live in
`parsing.py` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/parsing.py`),
`mqom.py` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/mqom/mqom.py`),
and
`pqcgenkat_sign.py` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/kats/pqcgenkat_sign.py`):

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

5. **KAT wrapper `crypto_sign_open` discards `MQOM3.verify`'s return value
   (`kats/pqcgenkat_sign.py:20-26` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/kats/pqcgenkat_sign.py#L20-L26`)):**

   ```python
   def crypto_sign_open(scheme, pk, sm):
       sig_bytesize = scheme.get_signature_bytesize()
       if len(sm) < sig_bytesize:
           raise Exception()
       msg, sig = sm[:-sig_bytesize], sm[-sig_bytesize:]
       scheme.verify(pk, msg, sig)
       return msg
   ```

   Line 25 calls `scheme.verify(pk, msg, sig)` and discards its boolean return
   value, so `crypto_sign_open` unconditionally returns `msg` without raising
   on any forged signature of length `sig_bytesize` — including an all-zero
   signature — even though `MQOM3.verify` itself returns `False`. During KAT
   generation, `execute_one_kat_sig`
   (`kats/pqcgenkat_sign.py:57-61` (`MQOM/submission/submission_package_v3/Reference_Implementation_Python/kats/pqcgenkat_sign.py#L57-L61`))
   comments out its `#msg2 = crypto_sign_open(scheme, pk, sm)` / `#assert msg == msg2`
   check, so this fail-open wrapper is not invoked by `kat.py`, but any caller
   importing `kats.pqcgenkat_sign.crypto_sign_open` as a NIST-style attached
   verifier accepts arbitrary forged signatures.

## Evidence

The standalone reproducer checks pinned SHA-256 digests of `mqom/parsing.py`,
`mqom/mqom.py`, `mqom/params.py`, and `kats/pqcgenkat_sign.py`, builds
unmodified C `Reference_Implementation` libraries in a temporary directory to
generate genuine `(pk, msg, sig)` tuples (defaulting to
`mqom3_cat1_gf16_fast_ct` and `mqom3_cat1_gf16_fast_ot`; passing `--all-cats`
runs all 6 Cat 1/3/5 `gf16_fast` CT and OT sets), and tests both C and Python
verifiers:

- **Valid baseline:** C `crypto_sign_open == 0`, C `crypto_sign_verify == 0`,
  Python `MQOM3.verify(pk, msg, sig) is True`, and
  `kats/pqcgenkat_sign.py:crypto_sign_open(inst, pk, msg + sig) == msg`.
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
- **KAT `crypto_sign_open` fail-open witness:** on both
  `mqom3_cat1_gf16_fast_ct` and `mqom3_cat1_gf16_fast_ot`, an all-zero forged
  signature `zero_sig = bytes(inst.get_signature_bytesize())` on a fresh
  message `forged_msg` is rejected by `MQOM3.verify` (`False`), yet
  `kats/pqcgenkat_sign.py:crypto_sign_open(inst, pk, forged_msg + zero_sig)`
  returns `forged_msg` without raising an exception (while a short input
  `zero_sig[:-1]` raises `Exception`, and `execute_one_kat_sig` at lines 57–61
  is confirmed to comment out its `crypto_sign_open` call).
- **Repaired-source control:** a temporary copy of `mqom/` and `kats/`
  enforcing exact input lengths in `ArrayFrmt.parse`, `MatrixFrmt.parse`,
  `parse()`, and `MQOM3.verify` (returning `False` on wrong length), using
  `8 * self.get_bytesize()` in `VectorFrmt.parse`, and raising from
  `kats/pqcgenkat_sign.py:crypto_sign_open` when `not scheme.verify(...)`
  accepts valid signatures, rejects `sig + b"\x00"`, `sig + 16B`, and
  `sig[:-1]` cleanly with `False`, raises on the all-zero forged signature in
  `crypto_sign_open`, and parses valid zero-padded non-byte-aligned vectors
  while rejecting nonzero padding bits.

## Classification and limits

Medium / Confirmed / Implementation. Under the classification policy, a
demonstrated efficient transformation of a valid signature into a distinct
valid signature on the same message is Medium even when the submission does
not claim SUF-CMA, because it breaks strong unforgeability end to end while
leaving NIST's required EUF-CMA property intact in `MQOM3.verify`. Item 5 (`kats/pqcgenkat_sign.py:crypto_sign_open` discarding `scheme.verify()`'s
return value) is a KAT-generator helper that nothing calls (its call in
`execute_one_kat_sig` is commented out at lines 57–61, while `MQOM3.verify`
itself returns `False` on the all-zero forged signature), so on its own it
would be `Informational`. All four C `Reference_Implementation` verifier paths
(`crypto_sign_verify`, `Verify_default`, `Verify_memopt`, and
`CT/OT_StreamedVerify`) enforce exact signature length and check verification
results, and are unaffected. No EUF-CMA fresh-message forgery against
`MQOM3.verify` or secret-key leakage follows.

## Remediation

Check `len(bytestr) == self.get_bytesize()` at entry (or `len(bytestr) == 0` on
exit) in `ArrayFrmt.parse`, `MatrixFrmt.parse`, and `parsing.parse`; check
`len(pk) == self.get_public_key_bytesize()` and
`len(sig) == self.get_signature_bytesize()` at the start of `MQOM3.verify` and
return `False` on mismatch rather than raising `AssertionError`; fix
`VectorFrmt.parse` line 39 to use
`8 * self.get_bytesize() - self._length * self._field.bitsize`; and check
`if not scheme.verify(pk, msg, sig): raise Exception("Invalid signature")` in
`kats/pqcgenkat_sign.py:25` (and uncomment lines 57–61 if KAT generation is
intended to self-verify).

## Reproduction

```sh
python3 MQOM/reproduce_mqom_6.py
```

Requires Python 3 (with `numpy` and `pycryptodome`; optional `numba` speeds up
Python verification and optional `joblib` is only needed by `generate_kat` —
no-op stubs are used automatically if `numba` or `joblib` is not installed), a
C compiler, and OpenSSL development headers (`-lcrypto`). Pass `--all-cats` to
run all six Category 1, 3, and 5 `gf16_fast` CT and OT sets. Builds strictly
in a temporary directory and leaves no bytecode under `submission/`.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-6
```
