# SQIsign-26 — Informational: Unhedged 48-byte signing seed makes cross-message seed reuse publicly detectable

Severity: Informational
Status: Confirmed
Layer: Design
Affected: p324_3, p500_27, and p664_17 signing under repeated 48-byte RNG output
Discovery: Moderate
Exploitation: Public offline detection of repeated signing randomness via identical reconstructed A(E_com); no key recovery or forgery shown
Remediation: Local
Credit: Freeman Slaughter, with AI assistance; all-level public commitment-collision witness, hedged control, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-31

## Summary

[Algorithm 3.23](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (`SQIsign.Sign`, physical page 24) and its
submitted C implementation `protocols_sign` in
`sign.c:195-266`
(byte-identical across `Reference_Implementation`,
`Additional_Implementations/broadwell`, and
`Additional_Implementations/arm64` for `p324_3`, `p500_27`, and `p664_17`) draw
a single 48-byte root `seed` from `randombytes` and derive the signing streams
`"def"`, `"com"`, and `"res"` as `SHAKE256(seed || domain)` without mixing the
secret key `sk` or the message `msg`. Because the commitment ideal `I_com` and
commitment curve `E_com` are computed from `"com"` and `"def"` before `sk` is
read or `msg` is hashed, signing two distinct messages under a repeated 48-byte
RNG output reuses the same commitment curve `E_com`.

Consequence demonstrated here: during ordinary verification (`protocols_verify`
in
`verify.c:169-216`),
anyone holding the public key `pk` and two valid signatures `sig_1 != sig_2`
reconstructs byte-identical normalized Montgomery coefficients `A(E_com)` from
`(pk, sig_1)` and `(pk, sig_2)` alone, without knowing the signed messages. The
repeat is therefore publicly detectable offline at all three levels.

The specification's [Lemma 8.1.2](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical page 105) states
2-special soundness of the underlying identification protocol for the `OneEnd`
relation: two accepting transcripts with the same commitment and distinct
challenges determine a non-scalar endomorphism of `E_pk`. Such a transcript
pair is exactly what a repeated seed produces. We cite this only as the
specification's stated property. **No public-only extractor was executed for
this report**, and we make no claim about the cost or consequences of turning
such a pair into an endomorphism or into endomorphism-ring recovery; that
remains an open lead.

## Mechanism

In `prng.c:32-48`
and `prng.c:58-77`
(with constants in
`prng.h:20-29`),
`prng_seed` draws `PRNG_SEED_BYTES = 48` bytes into thread-local `prng_root`,
and `prng_domain_seed` absorbs only `prng_root.seed` and a 3-byte ASCII tag:

```c
shake256_inc_init(&ctx->ctx);
shake256_inc_absorb(&ctx->ctx, prng_root.seed, PRNG_SEED_BYTES);
shake256_inc_absorb(&ctx->ctx, (const unsigned char *)domain, PRNG_DOMAIN_SEP_BYTES);
shake256_inc_finalize(&ctx->ctx);
```

In `sign.c:195-260`,
`protocols_sign` follows lines 1–9 of Algorithm 3.23:

```c
if (prng_seed() != 0)
    return 0;
...
prng_domain_ctx_t prng_commit_domain;
prng_domain_seed(&prng_commit_domain, DS_COMMITMENT_DOMAIN);

// computing the commitment
ret = commit(&Ecom_Eaux.E1, &Ecom_Eaux.B1, &ideal_commit, &prng_commit_domain);
prng_domain_clear(&prng_commit_domain);
assert(ret);

hash_to_challenge(&sig->chall_coeff, pk, &Ecom_Eaux.E1, m, l);
```

Neither `sk` nor `(m, l)` enters `prng_root.seed`, `prng_commit_domain`
(`"com"`), or `PRNG_default_domain` (`"def"`). If an external RNG output
repeats across two calls on distinct messages `m_1 != m_2` (for example after a
VM snapshot restore, a process fork with user-space DRBG state, or an entropy
source stall), both calls sample the same `I_com` and `E_com`, while
`hash_to_challenge`
(`common.c:15-45`)
absorbs `"SQI" || pk || A(E_com) || m_i` and produces distinct challenges
`chl_1 != chl_2` except with probability about `2^-lambda`.

## Evidence

The standalone script pins [SQIsign-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (checking
`pdftotext` anchors for Algorithm 3.23 on physical page 24 and Lemma 8.1.2 on
physical page 105) and five shared files (`prng.c`, `prng.h`, `sign.c`,
`verify.c`, and `common.c`) across all three submitted trees (15 digests), then
builds unmodified Reference `p324_3`, `p500_27`, and `p664_17` shared libraries
and a hedged `p324_3` control in a temporary directory:

1. **Public offline commitment-collision detection (Reference `p324_3`,
   `p500_27`, `p664_17`):** at every level, controlled deterministic DRBG seed
   replay through `nist_sig_seed` (not an observed external `randombytes`
   malfunction) signs two distinct messages under one repeated 48-byte seed,
   producing two distinct valid signatures
   (`crypto_sign_open == 0`, `sig_1 != sig_2`, `chl_1 != chl_2`) whose
   public-only verification transcripts reconstruct byte-identical `A(E_com)`
   (`82`, `128`, and `168` bytes), each consistent with
   `SHAKE256("SQI" || pk || A(E_com) || m_i)[:CHALLENGE_BYTES] == chl_i`.
   Fresh-seed controls produce distinct `A(E_com)` at all three levels. The
   script now also makes the same-message fresh-seed comparison explicit and
   adds an unhedged same-seed/same-message deterministic control.
2. **Hedged control (temporary source patch, Reference `p324_3` only):**
   pre-hashing `SHAKE256("SQI-hedge" || seed || sk || m)` into the 48-byte
   root seed before deriving `"def"`, `"com"`, and `"res"` produces signatures
   accepted by the unmodified verifier whose reconstructed `A(E_com)` values
   differ on `m_1 != m_2` even when the external 48-byte RNG output repeats,
   and signing is deterministic for a fixed `(seed, sk, m)`.

Only Reference libraries are executed; `broadwell` and `arm64` share the five
pinned files byte-for-byte. The additional same-message controls and renamed
specification-text check were added during counter-review and were syntax-checked
but not rerun; the retained runtime evidence predates those packaging changes.

## Classification and limits

Informational / Confirmed / Design: the precondition requires an exact repeat
of the external 48-byte signing RNG output across two distinct messages, which
lies outside the standard EUF-CMA game where the signer's internal randomness
is fresh on each query. NIST's call for proposals (§4.B.4, physical page 18)
lists resistance to RNG malfunction and nonce reuse as a desirable property
rather than a requirement, and SQIsign makes no hedged-signing or
nonce-reuse-resistance claim. Consistent with `MQOM-2`, `QR-UOV-3`, and
`SDitH-3`, this design property is rated Informational.

- Confirmed: the unhedged seed derivation (specification and pinned source)
  and live public detection of controlled DRBG seed replay at all three Reference
  levels. This is not evidence that an external RNG actually failed.
- Not shown: any extraction of an endomorphism from `(pk, sig_1, sig_2)`, any
  endomorphism-ring or key recovery, or any forgery. Lemma 8.1.2 indicates that
  a repeated-seed transcript pair is the kind of input special soundness
  applies to, so the leak may be more than detection; quantifying it requires a
  separate, independently reviewed public-only extractor.

**Remediation (Local):** hedge the per-signature root seed inside
`SQIsign.Sign` / `protocols_sign` by deriving it as `SHAKE256` over a dedicated
domain separator, the serialized secret key `sk`, the fresh 48-byte
`randombytes` output (or empty randomness for an explicitly deterministic
mode), and the message `m`, before initializing `"def"`, `"com"`, and `"res"`.
Key sizes, signature sizes, and `SQIsign.Verify` are unchanged, but the change
alters deterministic signing outputs: it needs a distinct domain-separation
label, a specification version bump for Algorithm 3.23, and regenerated KAT
files. The reproducer's hedged build is a control for this design, not a
reviewed drop-in patch.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_26.py
```

The script needs a C compiler, `make`, and `pdftotext`, builds only in a
temporary directory, and modifies no submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-26
```
