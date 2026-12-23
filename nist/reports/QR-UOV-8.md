# QR-UOV-8 — Low: Specification bit conventions, wire format, and encoding-canonicality rules do not reproduce or determine the submitted code

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification text (`QR-UOV-spec.pdf` §2 p. 10, §4.4 pp. 20–21, §4.8 p. 28, Algorithm 2 line 14, Algorithm 3 line 13, Algorithm 9 line 1, and Appendix B pp. 68–69 / Table 16 p. 68) across all 15 parameter sets and both `PRG_pk` options; the three submitted C trees (`ref`, `opt`, `avx2`) and official KATs agree with one another
Discovery: Moderate
Exploitation: Literal-specification interoperability failure in both directions (keygen/sign output and verify input: `0/30` SHAKE matches and `0%` bidirectional verification acceptance), plus encoding-canonicality rules omitted or stated as optional in the text while required for byte-level SUF-CMA; no forgery or key recovery against the submitted code, whose verifier enforces every missing rule
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance; independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

## Defects

Implementing QR-UOV from `QR-UOV-spec.pdf` matches the submitted C code on all
underlying quotient-ring algebra, but four specification-level contradictions
and omissions prevent literal-specification interoperability, leave byte-level
canonicality underdetermined, and omit algebraic parameters for Appendix B:

1. **SHAKE input bit order (§2 p. 10, §4.8 p. 28, Alg. 2 l. 14, Alg. 3 l. 13, Alg. 9 l. 1).**
   §2 defines `IntegerToBits(x, alpha)` and `BytesToBits(x)` in **big-endian**
   order, and Algorithms 2, 3, 9, and §4.8 feed their outputs directly to
   `SHAKE256` and `SHAKE128` (`seed || IntegerToBits(i - 1, 16)`,
   `seed_pk || BytesToBits(M)`, and `BytesToBits(mu) || rho`). Because
   FIPS 202 Appendix B.1 maps bytes to bits **LSB-first**, a literal reading
   absorbs bit-reversed bytes, whereas the submitted code absorbs plain bytes
   (`qrop.c:66-105,133-156` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/qrop.c#L66`),
   `prg.c:15-31` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/prg.c#L15`)).
   (Unlike FIPS 203/204, which define `IntegerToBits`/`BytesToBits`
   little-endian to match FIPS 202, QR-UOV defines them big-endian; the AES-CTR
   option's `IntegerToBits(i - 1, 64) || IntegerToBits(j - 1, 64)` is
   consistent with FIPS 197 and the C code.)
2. **Undefined wire packing order for `P_{i,3}` and `s` (§4.4 pp. 20–21).**
   §4.4 describes `P_{i,3}` and `s` as byte strings "converted from" bit
   strings of length `ceil(log2 q) * count`, but never defines `BitsToBytes`
   (the symbol does not appear anywhere in the 80-page PDF) or an
   element-to-bit order; the only bit/byte conversions defined in §2 are
   big-endian. All three submitted trees pack **LSB-first** (element `i`
   occupies bits `k*i, k*i + k)` of a little-endian bitstream in
   [`ref/fastop.h:56-87` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/fastop.h#L56`),
   with matching unrolled/BMI2 implementations in `opt/fastop.h` and
   `avx2/fastop.h`), and the 8-equation `P_3` chunks
   (`ref/qruov.c:65,71,102` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/qruov.c#L65`))
   are byte-aligned with padding only in the final chunk across all 15 sets.
   Because the upstream Intermediate Values print `P_3` and `s` unpacked and
   the main submission archive ships `PQCgenKAT_sign.c` without packed `.rsp`
   files, the wire format is currently fixed only by the C implementation.
3. **Optional or missing encoding-canonicality rules (§4.4 p. 21 vs. Changelog p. 4, §4.2 p. 19).**
   Round 3 introduces lexicographic `+-s` canonicalization specifically to
   prevent trivial SUF-CMA forgeries, which at the byte level requires each
   valid `s` to have a unique byte encoding. Yet §4.4 states value-`q`
   rejection only permissively ("invalid signatures **can** be rejected by
   checking whether they contain a `ceil(log2 q)`-bit string representing `q`"),
   says nothing about value `q` in `P_3`, and states no rule for the
   `(-ceil(log2 q) * n) mod 8` unused trailing padding bits in `s` or `P_3`
   (`2` to `7` pad bits in `s` across 10 of 15 sets, e.g. `2` for `1q127L3`
   and `7` for `3q31L3`). A verifier that follows only the text therefore
   accepts `2^pad * 2^z` distinct byte encodings for a single signature (where
   `z` is the number of zero coefficients in `s`, each representable as `q`).
   By contrast, all three submitted C verifiers enforce both rules strictly
   (`qrop.c:54-59` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/qrop.c#L54`)
   `load_fq_checked` and
   `qrop.h:36-43` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/qrop.h#L36`)
   `check_fq_trailing_bits`).
4. **Appendix B omits `f` and `W` (pp. 68–69, extending [QR-UOV-6](/nist/reports/QR-UOV-6.html)).**
   Table 16 lists only `(q, v, m, l)` for the nine `q = 31` and `q = 7`
   parameter sets, and Table 3 (p. 22) covers only `(127, 3)` and `(127, 10)`.
   Besides `Delta` ([QR-UOV-6](/nist/reports/QR-UOV-6.html)), the specification omits the
   defining polynomial `f` and symmetrizing matrix `W` for Appendix B:
   `(31, 10)`'s `x^10 - 5x^3 - 1` and `(7, 10)`'s `x^10 - 2x - 1` and
   `W = diag(J_1, J_9)` never appear anywhere in `QR-UOV-spec.pdf` and exist
   only in `qruov_param.h` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/qruov_param.h`)
   (and the upstream IV headers).

## Evidence

The standalone reproducer pins `QR-UOV-spec.pdf`, core sources across `ref`,
`opt`, and `avx2`, and the official Round 3 KAT digest tables (`kat/*.tsv`),
verifies every quoted passage and omission via `pdftotext -layout`, and builds
and runs unmodified C code in a temporary directory:

- **Item 1 (SHAKE bit order across all 30 compiled variants):** comparing
  unmodified `prepare_seed_pk_from_seed` and `compute_mu_and_hash` across all
  15 parameter sets and both PRG options gives `30/30` matches for
  byte-oriented SHAKE absorption and `0/30` for literal big-endian
  `BytesToBits`/`IntegerToBits` (full big-endian, tag-only, `M`-only, and
  `mu`-only; negative salt-flip control `0/30`). This independently confirms
  `@007bsd`'s `0/30` vs. `30/30` measurement against the upstream Intermediate
  Values archive (`QR-UOV_IVs.zip`).
- **Item 2 (100 KAT records and full bidirectional interoperability):**
  - Generating all 100 official `1q127L3-aes` KAT records (`100/100` public-key
    SHA-256 digests matching `kat/1q127L3-aes.tsv`): reading `P_3` MSB-first
    produces forbidden value `q = 127` in `100/100` public keys (`0/100`
    LSB-first); reading `s` MSB-first passes value-`q` and lexicographic checks
    in only `10/100` signatures (`100/100` LSB-first).
  - *Direction A (submitted C signer -> independent Python Algorithm 3 verifier):*
    across 9 official KAT signatures (`1q127L3-aes`, `1q127L3-shake`,
    `1q31L3-shake`, 3 each), the independent byte-oriented LSB-first verifier
    accepts `9/9` (`100%`, 1-byte message flip `0/9`), whereas literal
    MSB-first decoding accepts `0/9` (`0%`) and literal big-endian SHAKE
    accepts `0/9` (`0%`).
  - *Direction B (independent serializer -> unmodified C `crypto_sign_open`):*
    re-packing the same 9 valid `(pk, sig)` pairs LSB-first passes `9/9`
    (`100%`), whereas re-packing MSB-first (`P_3` and `s`, `s` only, or `P_3`
    only) passes `0/9` (`0%`) in every case.
  - Across all 15 parameter sets, 8-equation `P_3` chunks are byte-aligned with
    padding only in the last chunk (`15/15`).
- **Item 3 (canonicality rules — permissive text vs. submitted verifiers):**
  - On `1q127L3-aes` and `1q7L10-shake`, `ref`, `opt`, and `avx2` emit
    byte-identical keys and signatures.
  - A permissive text-following Python verifier accepts all `3/3` nonzero
    trailing-pad-bit flips of `s` (`1q127L3`, `2` pad bits -> `4` valid byte
    strings), trailing-pad and zero-to-`q` mutations of `P_3`, and zero-to-`q`
    mutations of `s` on `1q7L10` (`117` zero coefficients in the tested
    signature; strict verifier rejects).
  - Unmodified `ref`, `opt`, and `avx2` `crypto_sign_open` accept the original
    signatures and reject all tested mutations (`0/3` `s` pad flips accepted,
    `0/16` `1q7L10` zero-to-`q` mutations of `s` accepted, and `-s`, `P_3` pad
    flips, `P_3` zero-to-`q` mutations, and 1-byte message flips all rejected).
- **Item 4 (Appendix B `f`, `W`, and `tau_*`):**
  all five `(q, L)` header polynomials (`x^3 - x - 1` for `q = 127, 31`;
  `x^10 - 2x^3 - 1` for `q = 127`; `x^10 - 5x^3 - 1` for `q = 31`;
  `x^10 - 2x - 1` for `q = 7`) are verified irreducible over `F_q`, their
  corresponding `W` permutation matrices symmetrize `Phi_f(g)` for all `g`, and
  all `60/60` active-set `qruov_tau.h` constants (across the 15 active sets;
  `qruov_tau.h` also defines one unused `(127, 10, 1110, 120)` entry) match
  §4.7's cumulative binomial formula.

## Classification and limits

Low / Confirmed / Design. This matches prior specification-versus-code
interoperability findings ([SDitH-5](/nist/reports/SDitH-5.html),
[SDitH-2](/nist/reports/SDitH-2.html), [SQIsign-9](/nist/reports/SQIsign-9.html)):
literal-specification reading fails interoperability `0%` in both directions
and leaves byte-level encoding canonicality underdetermined for independent
verifiers (cf. Chalkias, Garillot, and Nikolaenko,
[ePrint 2020/1244](https://eprint.iacr.org/2020/1244)). No SUF-CMA failure or
forgery is claimed against the submitted C implementations, all three of which
are mutually consistent and enforce every missing canonicality rule.

## Remediation

- State explicitly that SHAKE inputs and outputs are byte strings (or redefine
  `BytesToBits`/`IntegerToBits` little-endian as in FIPS 203 and FIPS 204).
- Normatively define LSB-first field-element bit packing and `BitsToBytes` for
  both `P_{i,3}` and `s`.
- Make canonicality checks mandatory in §4.4 and Algorithm 3: verifiers shall
  reject any `ceil(log2 q)`-bit chunk representing `q` in `s` or `P_3`, and
  shall require all trailing padding bits in `s` and `P_3` to be zero.
- Tabulate `f`, `W`, `tau_*`, and `Delta` for every Appendix B parameter set,
  and ship packed KAT `.rsp` test vectors with the specification package.

## Reproduction

```sh
python3 QR-UOV/reproduce_qruov_8.py
```

Requires an x86-64 Linux host with AVX2, BMI2, and AES-NI (otherwise the
reproducer skips), Python 3, `gcc`, OpenSSL development headers (`-lcrypto`),
and `pdftotext`. Builds strictly inside a temporary directory and leaves the
submitted source trees untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py QR-UOV-8
```
