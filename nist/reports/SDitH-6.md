# SDitH-6 — Low: Cipher-grinding pseudocode omits prefixes 5 and 6, uses Enc* on Category III, leaves MapToBits(ctr) undefined, and contradicts its remark and the code

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification cipher-grinding pseudocode (six cipherpow sets) and evaluation-challenge counter encoding (all 12 sets)
Discovery: Moderate
Exploitation: Bidirectional literal-spec vs C interoperability failures run on cat1/3/5_fast_cipherpow and both Cat III cipherpow sets (source-pinned on all six); no forgery
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; Freeman Slaughter, with AI assistance (MapToBits(ctr) and evaluation-challenge counter-encoding gap)
Date: 2026-12-23

## Divergences

In `ExpandEvaluationChallenge` (§3.2.2, printed p.19 / physical p.21; remark on
printed p.20 / physical p.22), the v3.0 specification departs from the submitted
C implementation in the `cipherpow` parameter sets (source/specification facts
pinned across all six; item 3 is Category III only) and leaves 32-bit counter
serialization undefined across all 12 parameter sets, in five distinct ways:

1. **Line 1 counter-dependence versus physical p.22 remark (forgery work
   preserved).** Line 1 prints `xof <- XOF.Init(h_piop, ctr)` and line 2 reads
   `p0, p1, k0, k1` from it, making the cipher keys depend on the counter. The
   remark on physical p.22 (printed p.20) states that *"Lines 1–4 and the key
   schedule of the encryption call can be factorized, as they do not depend on
   the counter."* The submitted code follows the remark:
   `proofow_init_cipher_cat{1,3,5}_{ref,avx}`
   (`sdith_prng.c:323-347,400-424,479-503`,
   `sdith_prng_avx2.c:149-347`)
   absorbs a prefix byte and `h_piop` alone (no `ctr`) and runs the key
   schedule once, after which each counter runs two cipher calls and tests
   `w_pow - 1` bits. Because `tau * kappa + w_pow - log2(d) = lambda` holds
   exactly in all twelve sets, a forger needs `2^(lambda - 1)` counter values,
   and under either reading each counter value costs two cipher calls, so both
   readings require `2^lambda` cipher calls (literal line 1 adds
   `2^(lambda - 1)` XOF calls and `2^lambda` key schedules). No forgery-work
   reduction follows, though the unit of grinding work in a future proof is
   left undetermined. Line 2 also calls `GetBytes(4 * lambda)` although only
   `GetByte()` is defined (and `4 * lambda` bits, not bytes, are meant at
   Categories I and V), and line 10 calls one-index `Extract_{w_pow - 1}`
   although only two-index `Extract_{m -> n}` is defined.
2. **Undocumented domain prefixes `5` and `6` in all six `cipherpow` sets (source).**
   §3.2.2 writes `XOF.Init(h_piop, ctr)` at line 1 and
   `XOF.Init(h_piop, ctr, c0, c1)` at line 11 with no prefix bytes, and §3.2.3
   (printed p.21 / physical p.23) defines only four one-byte prefixes
   (`Hash_bavc = 1`, `Hash_aux = 2`, `Hash_lines = 3`, `Hash_piop = 4`:
   *"where the prefixes 1, 2, 3 and 4 are encoded on one byte"*). Neither
   prefix `5` nor prefix `6` appears anywhere in the specification. By
   contrast, all 24 `Reference_Implementation` and `Optimized_Implementation`
   directories define `PROOFOW_H0_PREFIX = 5` and `PROOFOW_H1_PREFIX = 6`
   (`sdith_signature.c:11-12`)
   and unconditionally prepend byte `5` to the first XOF and byte `6` to the
   second XOF in `sdith_prng.c` and `sdith_prng_avx2.c`. In live isolated
   builds across `cat1_fast_cipherpow`, `cat3_fast_cipherpow`, and
   `cat5_fast_cipherpow`, omitting both prefixes, omitting only prefix `5`, or
   omitting only prefix `6` yields `orig->orig = 8/8`, `orig->spec = 0/8`,
   `spec->orig = 0/8`, and `spec->spec = 8/8` across all 9 combinations. The
   three `*_short_cipherpow` sets share the byte-identical prefix code (pinned
   by hash) but were not executed for this item.
3. **Category III full 256-bit Rijndael versus §3.2.1 `Enc*`.** Lines 8–9 call
   `Enc*(key = k0', ptx = p0')` and `Enc*(key = k1', ptx = p1')`, where §3.2.1
   (printed p.15 / physical p.17) explicitly defines
   `Enc*(key, ptx) := LSB_192(Rijndael-256-256((key || 0^64), (ptx || 0^64)))`
   for Category III (`lambda = 192`), with key, plaintext, and ciphertext sizes
   all equal to `lambda = 192` bits. Following §3.2.1 and §3.2.2 therefore
   draws `4 * 192 / 8 = 96` bytes from the first XOF, sets bit `191` of each
   192-bit plaintext to `1`, zero-pads both 192-bit keys and plaintexts with
   `0^64` for Rijndael-256, and hashes `48` bytes
   `LSB_192(c0) || LSB_192(c1)` into the second XOF. By contrast,
   `proofow_*_cipher_cat3_{ref,avx}`
   (`sdith_prng.c:479-550`,
   `sdith_prng_avx2.c:285-347`)
   reuses the Category V 256-bit path verbatim (differing only in the 48-byte
   `h_piop`): it draws `128` bytes (`4 * 256` bits), sets bit `255` (`v64[3]`
   bit `63`) to `1`, schedules full 256-bit keys on full 256-bit plaintexts,
   and hashes all `64` bytes `c0 || c1` into the second XOF. In live isolated
   builds (keeping prefixes `5` and `6` intact so only `Enc*` versus 256-bit
   differs), both `cat3_fast_cipherpow` and `cat3_short_cipherpow` yield
   `orig->orig = 8/8`, `orig->spec = 0/8`, `spec->orig = 0/8`, and
   `spec->spec = 8/8`.
4. **Inverted physical p.22 skip remark.** Directly after the factorization
   sentence, physical p.22 (printed p.20) states: *"Moreover, Lines 11–12 can
   be omitted when `v_pow` is the all-zero bitstring."* This condition is
   inverted: `v_pow == 0` is the accepting condition in which Lines 11–12 must
   run to derive `{i*[e]}_{e<tau}`, whereas Lines 11–12 are omitted when
   `v_pow != 0` (as implemented by `((c0 ^ c1) & mask_w) == 0` in
   `proofow_grind_w_cipher_cat*_ref` and `!= 0` early return in
   `proofow_verify_w_cipher_cat*_ref`).
5. **Undefined `MapToBits(ctr)` and unstated 4-byte little-endian counter
   encoding across `ExpandEvaluationChallenge` and `pdecom`.** Cipher-based
   `ExpandEvaluationChallenge` line 5 (printed p.19 / physical p.21) writes
   `ctr_bytes <- MapToBits(ctr)` before lines 6–7 form
   `ctr_bytes || Extract_{32->lambda-1}(p_b) || 1`, yet `MapToBits` appears
   nowhere else in the 52-page specification and is never defined (in contrast
   to `LittleEndian_lambda(i)` in Algorithm 6 on printed p.17 / physical p.19).
   Likewise, neither hash-based `XOF.Init(h_piop, ctr)` (line 1), cipher-based
   `XOF.Init(h_piop, ctr, c0, c1)` (line 11), nor `pdecom = (ctr, pi_BAVC)`
   serialization (Algorithms 11–12, printed pp.29–30 / physical pp.31–32; §4.2,
   printed p.40 / physical p.42) states the 4-byte little-endian encoding of the
   32-bit counter `ctr` used on little-endian hosts by `sdith_prng.c` and
   `sdith_signature.c:498,631`
   (see [SDitH-20](/nist/reports/SDitH-20.html) for the resulting host-endian `uint64_t ctr`
   `memcpy`/XOF bug on 64-bit big-endian targets).

## Evidence

The reproducer pins `SDitH-spec.pdf`, all 24 copies of `sdith_prng.c`,
`sdith_prng_private.h`, `sdith_signature.c`, `sdith_signature_parameters.c`,
and `vole_parameters.c`, and all 12 Optimized copies of `sdith_prng_avx2.c`;
verifies every specification quote on its cited physical PDF page with
`pdftotext` (including the single undefined `MapToBits(ctr)` occurrence on
physical p.21 and the absence of any `LittleEndian` rule for `ctr`); checks the
Category I/III/V reference and AVX2 code facts, 4-byte counter serialization
anchors, and grinding accounting against specification Tables 4 and 5; and compiles
unmodified reference C builds plus isolated spec-literal builds in a temporary
directory to PASS-gate all 9 prefix-omission combinations (3 omission variants
on each of `cat1_fast_cipherpow`, `cat3_fast_cipherpow`, and
`cat5_fast_cipherpow`) and the Category III `Enc*` interoperability witnesses
on `cat3_fast_cipherpow` and `cat3_short_cipherpow`. The remaining
`cat1_short_cipherpow` and `cat5_short_cipherpow` sets are covered by the
source hash pins and code-fact checks only, not by runtime execution. Control: for the six hash-grinding sets, the
pseudocode and code agree on using no prefix byte, including the counter in the
XOF input, and requiring `2^lambda` XOF calls (the separate challenge
bit-packing divergence in `ExpandEvaluationChallenge` is tracked in
[SDitH-5](/nist/reports/SDitH-5.html) item 4).

## Classification and limits

Low / Confirmed / Design (upgraded from Informational on 2026-12-23):
specification/code divergences whose source and specification facts are pinned
across all six `cipherpow` parameter sets, with bidirectional interoperability
failures executed at runtime for prefixes `5` and `6` on `cat1_fast_cipherpow`,
`cat3_fast_cipherpow`, and `cat5_fast_cipherpow`, and for `Enc*` versus full
256-bit Rijndael on `cat3_fast_cipherpow` and `cat3_short_cipherpow`
(`cat1_short_cipherpow` and `cat5_short_cipherpow` share byte-identical code
but were not executed), alongside the undefined `MapToBits(ctr)` and `ctr`
byte-order omission. No forgery or key-recovery consequence is shown: an
earlier version of this report compared `2^(lambda - 1)` XOF calls with
`2^lambda` cipher calls and called the difference one bit, whereas in like
units both readings require at least `2^lambda` cipher calls. SDitH has no
formal EUF-CMA proof yet (physical p.46), and gate costs are not compared.
[SDitH-5](/nist/reports/SDitH-5.html) records nineteen further specification/code differences.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_6.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-6
```
