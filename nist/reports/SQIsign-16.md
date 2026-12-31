# SQIsign-16 — Low: Out-of-range field encodings decode to zero, mapping malformed public keys onto E_0 and accepting constructed-key and multi-encoding signatures

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Public-key and signature parsing, all levels and trees
Discovery: Moderate
Exploitation: Constructed all-zero, all-0xFF, and 66%-99% of random pk blobs decode to E_0, giving constructed-key signing and dual-encoding acceptance on all three Reference levels; honest-key EUF-CMA intact
Remediation: Local
Credit: Freeman Slaughter, with AI assistance (field-decoder status discard and E_0 public-key concentration analysis); independent reproduction, all-level E_0 constructed-key signing and dual-encoding acceptance witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-31

Freeman Slaughter originally reported the discarded field-decoder status on 9
December 2026 (extending an unnumbered parser observation from 15 November 2026)
and in a follow-up analysis showed that zeroing out-of-range limbs concentrates
most random malformed public-key blobs onto the public base curve `E_0`. The
all-level constructed-key `E_0` signing witness, dual-encoding signature-acceptance
witness, and repaired verifier controls were added here, upgrading this report
from `Informational` to `Low`.

## Defect

[Chapter 6](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical page 98) encodes an `Fp`
element as a little-endian unsigned integer in `[0, p - 1]` of width
`FP_ENCODED_BYTES` (`41`, `64`, and `84` bytes at Levels I, III, and V) and
does not specify out-of-range rejection. Across all three submitted trees
(`Reference_Implementation`, `broadwell`, and `arm64`), parsing discards the
base-field canonicality mask:

- Both the `ref` field decoders (such as
  `fp_p324_3_64.inc:676-696`)
  and the `sat64` decoder used by `broadwell` and `arm64`
  (`fp_generic.c:213-233`)
  mask every out-of-range limb (`>= p`) to `0` and return `0` instead of
  `0xFFFFFFFF`.
- `fp2_decode` (`fp2.c:304`)
  (and its `sat64` counterpart
  `fp2.c:15-24`)
  returns `re & im`, but
  `fp2_from_bytes` (`encode_public.c:52`)
  ignores the return value:

```c
fp2_decode(x, enc);
return enc + FP2_ENCODED_BYTES;
```

- Both `public_key_from_bytes` and `signature_from_bytes` call `fp2_from_bytes`
  without returning a status, and
  `ec_curve_verify_A` (`ec.c:175`)
  in `protocols_verify` rejects only singular Montgomery coefficients
  `A = +/- 2`.
- When **both** halves of a public key's `A`-coefficient are zero or out of
  range (`>= p`), the parsed public-key curve is therefore `A = 0`: the base
  curve `E_0 : y^2 = x^3 + x`, whose maximal order `O_0`, torsion
  basis, and endomorphism action matrices are public constants compiled into
  every binary.
- On `A = 0`,
  `ec_curve_to_basis_2f_from_hint` (`basis.c:336`)
  short-circuits via `if (a_is_zero) { ec_basis_E0_2f(PQ2, curve, f); return 1; }`
  without inspecting `hint_pk`, while
  `hash_to_challenge` (`common.c:27`)
  hashes `public_key_to_bytes(buf, pk)`, canonicalizing both curve coordinates
  to `0x00..00` while retaining the raw `hint_pk` byte.

Because `p / 2^(8 * FP_ENCODED_BYTES)` is approximately `3/16`,
`27/4096`, and `17/256` at the three levels, exact fractions
`(1 - (p - 1) / 2^(8 * FP_ENCODED_BYTES))^2` equal to **66.02%**
(`p324_3`), **98.69%** (`p500_27`), and **87.16%** (`p664_17`) of uniformly
random `PUBLICKEY_BYTES`-byte blobs — **as well as an uninitialized all-zero
buffer `0x00..00` and an erased-flash all-`0xFF` buffer `0xFF..FF`** — parse to
`E_0`.

## Keyless `E_0` signing and multi-encoding signature acceptance

For any public key that decodes to `E_0` with arbitrary hint byte `hint`, no
key generation or secret trapdoor is needed to sign:

- The public unit ideal `I_sk = O_0 = (1, 0, 0)` represents
  the identity isogeny `phi_sk : E_0 -> E_0`.
- During signing, the challenge kernel is pulled back against the full
  `E_0[2^f]` basis (`TORSION_EVEN_POWER`), whereas verification calls
  `ec_basis_E0_2f` at order `2^(lambda + 2)` (`CHALLENGE_BITS + EC_EXTRA_TORSION`),
  which doubles `(P_0, Q_0)` down `f - lambda - 2` times and normalizes the
  difference point via `difference_point`'s principal square root `fp2_sqrt`.
  That deterministic sign choice matches `+[2^(f - lambda - 2)] Q_0` on `p324_3` and
  `-[2^(f - lambda - 2)] Q_0` on `p500_27` and `p664_17`, giving the public
  change-of-basis matrix `M_sk = diag(1, 1)` at Level I and
  `M_sk = diag(1, 2^lambda - 1)` at Levels III and V.

Passing that public `secret_key_t` into unmodified `crypto_sign` produces valid
signatures on arbitrary messages that unmodified `crypto_sign_open` accepts
(`0`) across all three levels under:

1. an uninitialized all-zero public-key buffer `0x00..00` (`hint = 0x00`),
2. an erased-flash all-`0xFF` public-key buffer `0xFF..FF` (`hint = 0xFF`), and
3. **simultaneous multi-encoding acceptance of one identical signature** under
   canonical `pk_canon = (0, 0) || hint`, all-ones `pk_ff = 0xFF..FF || hint`,
   and boundary `pk_pp = (p, p) || hint` for every tested hint
   (`0x00`, `0x42`, `0xFF`), spanning `(2^(8 * FP_ENCODED_BYTES) - p + 1)^2 ~= 2^655.4`,
   `2^1024.0`, and `2^1343.8` accepted public-key encodings per hint byte.

Flipping `hint` without re-signing (`(0, 0) || (hint ^ 1)`) is rejected (`-1`)
because `hash_to_challenge` absorbs `hint_pk`.

## Evidence

The reproducer checks physical page 98 of the specification (when `pdftotext`
is available) and thirteen pinned source files across all three trees, builds
unmodified `p324_3`, `p500_27`, and `p664_17` reference libraries in a
temporary directory, and verifies at every level:

- exact `E_0` public-key concentration fractions (`66.02%`, `98.69%`, `87.16%`)
  and field-decoder failure status (`0`) on out-of-range components;
- constructed-key trivial-ideal signing via unmodified `crypto_sign` and acceptance
  (`crypto_sign_open == 0`) under all-zero `0x00..00` and all-`0xFF` `0xFF..FF`
  public keys;
- simultaneous acceptance of one identical signed message under `pk_canon`,
  `pk_ff`, and `pk_pp` across `hint in {0x00, 0x42, 0xFF}`, with wrong-hint and
  wrong-message rejection controls;
- honest keypair/signature controls (`crypto_sign_open == 0` unmodified; adding
  `p` to an honest non-zero public-key or auxiliary-curve coordinate zeroes that
  coordinate to a different curve and rejects);
- two temporary-copy repaired `p324_3` controls: propagating the `fp2_decode`
  canonicality mask rejects `0xFF..FF` and `(p, p)` while accepting honest
  signatures, and additionally rejecting `A = 0` in `ec_curve_verify_A` rejects
  `0x00..00` as well while honest keys and signatures still verify.

## Classification and limits

`Low / Confirmed / Implementation`. An earlier revision rated this finding
`Informational` pending an accepted signature under multiple encodings of one
key. The all-level `E_0` constructed-key signing and dual-encoding acceptance witness
satisfies that criterion and demonstrates concrete caller hazards when an
application verifies against an uninitialized (`0x00..00`), erased-flash
(`0xFF..FF`), or unvalidated malformed public-key buffer, or treats public-key
byte strings as unique key identifiers.

- **EUF-CMA for honestly generated keys is unaffected.** Honest
  `crypto_sign_keypair` samples `E_pk` nearly uniformly over the
  supersingular graph (`~p/12` isomorphism classes) and hits `E_0` or any
  zero-component `Fp`-defined curve only with negligible probability
  `~O(p^(-1/2))` (`~2^-160` at Level I).
- Only the reference libraries are executed; `broadwell` and `arm64` share
  `encode_public.c`, `verify.c`, `ec.c`, `basis.c`, and `common.c`
  byte-for-byte and apply the identical zero-masking rule in
  `gf/sat64/lvlx/fp_generic.c`.

Propagate the `fp2_decode` canonicality mask through `fp2_from_bytes`,
`public_key_from_bytes`, and `signature_from_bytes` so any limb `>= p` is
rejected before curve arithmetic (and consider rejecting `A = 0` in
`ec_curve_verify_A`), and mandate canonical `[0, p - 1]` checks in Chapter 6.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_16.py
```

The script needs a C compiler and `make`, runs in about 10 seconds, checks the
specification text when `pdftotext` is available, and modifies no submitted
files in place.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-16
```
