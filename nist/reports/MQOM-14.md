# MQOM-14 — Informational: Pre-signature mask XOF omits domain-separation tag and overlaps Hash_3 for 1/256 of keys

Severity: Informational
Status: Confirmed
Layer: Design
Affected: Specification §2.5.6 (physical p.43 / printed p.39) and §4.3 Algorithms 44–45 (physical p.68 / printed p.64), together with `sign_pre.c`, `sign_pre.h`, `keygen.c`, `sign.c`, and `domain_separation.h` (byte-identical across all 36 `Reference_Implementation` and `Optimized_Implementation` directories covering all 18 On-Ramp Round 3 CT and OT parameter sets); live witness run on `mqom3_cat1_gf16_fast_ct`
Discovery: Moderate
Exploitation: Domain-overlap witness with no security break: for an honest keypair whose public byte `sk[0] == pk[0] == 0x03` (`1/256` of keys), the untagged pre-signature mask `XOF(sk || rnd)` equals `XOF_3(sk[1:] || rnd)` (prefix `Hash_3(sk[1:] || rnd)`) byte-for-byte; exploiting the overlap requires knowing `sk` or getting an honest signer to sign `sk[1:] || rnd`, and the mask never enters a signature
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (upstream mqom/mqom-v3#13); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

## Defect

MQOM v3 specification §2.5.6 (*"Symmetric primitives — Domain separation"*,
physical p.43 / printed p.39) defines per-call domain separation by prepending
a 1-byte call index `i` to every XOF or Hash invocation:

> `XOF_i(in, len) := XOF(Bits_8(i) || in, len)` and `Hash_i(in) = Hash(Bits_8(i) || in)`

and lists nine call indices `0` through `8` (`XOF_0`, `Hash_1`, `Hash_2`,
`Hash_3`, `Hash_4`, `XOF_5`, `XOF_6`, `Hash_7`, `XOF_8`). In §4.3
(*"Precomputation"*, physical p.68 / printed p.64), however, both Algorithm 44
(`PreSign`, line 12) and Algorithm 45 (`FinalizeSign`, line 2) compute the
pre-signature storage mask with an **untagged** call
([ngcc-harness#286](https://github.com/ngcc-dev/ngcc-harness/issues/286),
[mqom-v3#13](https://github.com/mqom/mqom-v3/issues/13)):

```text
mask <- XOF(sk || rnd, 3*lambda + |alpha_1| + |ckey|)
```

The submitted C codebase implements Algorithms 44 and 45 literally and notes
the omission as deliberate:

- `sign_pre.c:207-222` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c#L207-L222`)
  (`Sign_Prepare`) and
  `sign_pre.c:258-272` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c#L258-L272`)
  (`Sign_Finalize`) call `xof_init` followed immediately by
  `xof_update(..., sk, MQOM3_SK_SIZE)` and `xof_update(..., mask_rnd, 32)` with
  no leading domain-separation byte (`sign_pre.c:207-208` and
  `sign_pre.h:84-86` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.h#L84-L86`)
  comment that the specification explicitly uses `XOF`, not `Hash_i/XOF_i`).
  Across all `51` `xof_init` / `xof_init_x4` / `xof_init_x8` sites in the C
  source tree, `sign_pre.c:210` and `sign_pre.c:262` are the **only two**
  untagged invocations (`49 / 51` absorb a 1-byte `DOMAIN_SEP_*` tag first).
- `keygen.c:67-72` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/keygen.c#L67-L72`)
  serializes `pk = mseed_eq || y` and `sk = mseed_eq || y || x`, so the first
  byte of `sk` is `sk[0] == pk[0] == mseed_eq[0]`, a public uniformly random
  byte.
- `sign.c:103-110` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign.c#L103-L110`)
  (and `sign_pre.c:302-310`) computes `Hash_3(msg)` by absorbing
  `DOMAIN_SEP_MSGDIGEST = "\x03"`
  (`domain_separation.h:14` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/domain_separation.h#L14`))
  followed directly by the raw message bytes with no length prefix or other
  framing.

Consequently, for the `1 / 256` of keys whose public leading byte satisfies
`sk[0] == pk[0] == 0x03`, the raw byte string `sk || rnd` equals
`0x03 || sk[1:] || rnd` = `Bits_8(3) || M*` for `M* = sk[1:] || rnd`. The
entire pre-signature mask stream `XOF(sk || rnd)` is therefore byte-for-byte
identical to `XOF_3(M*)`, and its first `2*lambda` bits (`32 / 48 / 64` bytes
in Categories 1 / 3 / 5) equal `Hash_3(M*)`. Across all 18 parameter sets, the
candidate body length `|M*| = SK + 31` (`103`, `127`, `139`, `175`, or `223`
bytes) never equals the fixed input length of any of the other eight tagged
domains (`0`, `1`, `2`, `4`, `5`, `6`, `7`, or `8`), so variable-length
`Hash_3` is the unique domain overlap.

## Evidence

`reproduce_mqom_14.py` pins `MQOM-spec.pdf` (verifying §2.5.6 on physical p.43
/ printed p.39 and Algorithms 44–45 on physical p.68 / printed p.64 via
`pdftotext`) and five shared source files (`sign_pre.c`, `sign_pre.h`,
`keygen.c`, `sign.c`, `domain_separation.h`) across all 36 C directories;
audits all `51` `xof_init*` sites (confirming only `sign_pre.c:210` and
`sign_pre.c:262` lack a 1-byte tag) and all 18 parameter sets' tag body lengths
(`0` fixed-tag overlaps); and builds unmodified
`Reference_Implementation/mqom3_cat1_gf16_fast_ct` (`SK = 96`, `D = 32`,
`salt = 16`, `presig_data_size = 608`) in a temporary directory:

- **Honest `sk[0] == 0x03` key (found on `crypto_sign_keypair` attempt `367`,
  `sk[0] == pk[0] == 0x03`):**
  - Unmodified `Sign_Prepare` + `Sign_Finalize` emits a signature accepted by
    unmodified `crypto_sign_verify` (`0`).
  - Evaluating MQOM's own `Hash_3` / `XOF_3` framing on `M* = sk[1:] || rnd`
    matches `XOF(sk || rnd)` across all `608 / 608` mask bytes
    (`Hash_3(M*)` prefix `b69343ac3473ad91c1794800c5d523ea...`).
  - XORing the first `32` masked payload bytes `presig[32:64]` with
    `Hash_3(sk[1:] || rnd)` recovers the exact `presig_id` (confirmed by
    `Hash_4(presig_id, Hash_3(msg)) == sig_id` from the finalized signature),
    and XORing `presig[64:80]` with `XOF_3(sk[1:] || rnd)[32:48]` recovers the
    exact `16`-byte `salt`, cross-checked independently against Python
    `hashlib.shake_128`.
- **Honest `sk[0] != 0x03` control (`crypto_sign_keypair` attempt `1`,
  `sk[0] == pk[0] == 0x78`):** `Sign_Prepare` + `Sign_Finalize` +
  `crypto_sign_verify` succeeds (`0`) and `XOF(sk || rnd)` unmasks `presig_id`
  and `salt`, whereas `Hash_3(sk[1:] || rnd)` / `XOF_3(sk[1:] || rnd)` does not
  match the mask prefix or recover `presig_id` or `salt`.
- **Tagged-XOF control (temporary copy adding domain byte `0x09` before
  `sk || rnd` in `sign_pre.c`):** on the exact same `sk[0] == 0x03` honest key,
  `Sign_Prepare` + `Sign_Finalize` + `crypto_sign_verify` still succeeds (`0`),
  the observed mask matches `SHAKE-128(0x09 || sk || rnd)`, and `Hash_3` /
  `XOF_3(sk[1:] || rnd)` no longer matches the pre-signature mask.

## Classification and limits

Informational / Confirmed / Design under
[`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md). Both the reporter
and this review classify the observation as `Informational`:

- **No security consequence or attack path:** evaluating `Hash_3(M*)` requires
  `M* = sk[1:] || rnd`, which contains the entire secret witness `x` (so anyone
  able to form `M*` already holds `sk`), while an honest signer never signs
  `sk[1:] || rnd` as a message. Moreover, §4.3 notes that the masking step is
  optional storage protection outside the signature wire format.
- **Specification/proof hygiene:** this is the sole exception to §2.5.6's
  domain-separation rule across all `51` C XOF call sites; a formal random-oracle
  proof modeling the pre-signature mask as an independent oracle must either
  assign it its own tag or explicitly argue why the `Hash_3` overlap on
  secret-bearing inputs is benign.

## Remediation

Either assign the pre-signature mask its own domain-separation tag (for
example, `DOMAIN_SEP_PRESIG_MASK = "\x09"` / `XOF_9(sk || rnd, ...)` added to
§2.5.6, Algorithms 44–45, `domain_separation.h`, and `sign_pre.c`), or document
explicitly in §2.5.6 that the Algorithms 44–45 storage mask is intentionally
untagged and why its overlap with `Hash_3` on `sk[1:] || rnd` does not affect
EUF-CMA security.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_14.py
```

Requires Python 3, a C compiler, and `make` (optional `pdftotext` verifies
§2.5.6 and Algorithms 44–45 in `MQOM/MQOM-spec.pdf`). Builds strictly in a
temporary directory and leaves `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-14
```
