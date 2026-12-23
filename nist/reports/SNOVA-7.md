# SNOVA-7 — Low: Submitted l=2 builds omit public-key binding, leave 48 secret-key bytes unwritten in AVX2/GFNI, and break cross-tree interoperability

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: The three On-Ramp Round 3 Table 6 `l=2` alternative parameter sets (`q16-I-l2`, `q16-III-l2`, `q16-V-l2`) across `Additional_Implementations/generic` (`snova.h:40,137`, `snova_ref.c:235-239,852,1324`) and all 36 `Additional_Implementations/{AVX2,GFNI}` directories (`src/api.h:14`, `src/snova_params.h:64`, `src/snova_core/snova_rect.h:30,58,757`, `src/snova_core/snova_rect_keygen.h:370-373`); recommended `l=4` and `l=5` sets are unaffected
Discovery: Moderate
Exploitation: End-to-end public-key-substitution witness against the claimed BUFF property in `generic` (`3/3` `l=2` sets), plus `48/48` unwritten caller-buffer bytes in `sk[48..95]`, zero `Q1`/`Q2` matrices (`(1,0)`, `(0,1)`, `(2,2)`) under Algorithm 7's `"SNOVA_ABQ"` seed (an `l=2` specification gap), and `0/3` cross-tree signature interoperability across all 36 `AVX2`/`GFNI` directories; no EUF-CMA forgery under a challenger-supplied key
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

Extended on 2026-12-23 to fold in the compounding `l=2` secret-key, zero-`Q1`/`Q2`,
and cross-tree interoperability divergences shared across all 36 directories in
`Additional_Implementations/AVX2` and `Additional_Implementations/GFNI`.

## Defect

The specification requires signing to hash the complete public key to a 48-byte
digest `pkd = SHAKE256(pk, 48)`, sign `Hash(pkd || md || salt)`, and store `pkd`
in a 96-byte secret key for every proposed parameter set (including the three
Table 6 `l=2` alternatives `q16-I-l2` `(50,17,16,2,2,17,68)`, `q16-III-l2`
`(76,25,16,2,2,25,100)`, and `q16-V-l2` `(104,33,16,2,2,33,132)`). See
[§1.5.3, physical PDF page 12](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/SNOVA_specifications.pdf), Algorithm 10 on physical page
22, and Table 6 on physical page 30. For fixed `ABQ` generation, Algorithm 7
line 1 (physical page 19) fixes the seed to `"SNOVA_ABQ"`, while the
accompanying prose notes that zero `Q_{i,alpha,1}`/`Q_{i,alpha,2}` matrices
drop whipping terms from the public map and *"can be prevented by only
considering seeds to SHAKE256 in Algorithm 7 that result in all
`Q_{i,alpha,1}` and `Q_{i,alpha,2}` matrices being non-zero,"* confirming
non-zero `Q` only for the *recommended* parameter sets — leaving `l=2` ABQ seed
selection as a specification gap.

Two diverging `l=2` implementation bugs appear across the submitted trees:

1. **Omitted public-key binding and undocumented ABQ seed substitution in `Additional_Implementations/generic`:**
   `snova.h:40` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova.h#L40`)
   defines `HASH_PK` as `(SNOVA_l > 2)`, disabling public-key hashing whenever
   `l=2`. That choice shrinks `BYTES_SK` from 96 to 48 at
   `snova.h:137` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova.h#L137`),
   and both signer
   (`snova_ref.c:852` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_ref.c#L852`))
   and verifier
   (`snova_ref.c:1324` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_ref.c#L1324`))
   hash only the 16-byte public seed `s_public`. Consequently, any signature is
   accepted under a distinct public key constructed to have the same public-map
   evaluation at that signed input, violating SNOVA's claimed BUFF
   non-resignability and exclusive-ownership properties. Because Algorithm 7's
   `"SNOVA_ABQ"` produces zero `Q1`/`Q2` matrices for `l=2`, `generic` deviates
   from Algorithm 7 line 1 by substituting three undocumented ABQ seed strings
   `"SNOVA_ABQ_2"`, `"SNOVA_ABQ_3"`, and `"SNOVA_ABQ_4"` at
   `snova_ref.c:235-239` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_ref.c#L235`)
   (and in `snova_opt_16_2.c`).

2. **48 unwritten secret-key bytes, zero `Q1`/`Q2` matrices under Algorithm 7's `"SNOVA_ABQ"`, and cross-tree failure across all 36 `Additional_Implementations/{AVX2,GFNI}` directories:**
   All 18 `AVX2` and 18 `GFNI` directories ship byte-identical headers with
   three compounding `l=2` issues:
   - **Declared 96-byte secret key with unwritten `sk[48..95]`:**
     `src/snova_params.h:64` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_params.h#L64`)
     likewise defines `#define HASH_PK (SNOVA_l > 2)` (evaluating to `0` once
     `snova_rect.h:30` defines `SNOVA_l` as `SNOVA_L`), yet
     `src/api.h:14` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/api.h#L14`)
     and
     `src/snova_core/snova_rect.h:58` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L58`)
     unconditionally hardcode `CRYPTO_SECRETKEYBYTES = BYTES_SK = 96`
     (`SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE + BYTES_PK_HASH`). Inside
     `rct_genkeys`
     (`src/snova_core/snova_rect_keygen.h:370-373` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_keygen.h#L370`)),
     writing `sk[48..95]` is guarded by `#if HASH_PK`:
     ```c
     memcpy(sk, seed, SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE);
     #if HASH_PK
         shake256(sk + SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE, BYTES_PK_HASH, pk, BYTES_PK);
     #endif
     ```
     Calling `crypto_sign_keypair` on any `l=2` build therefore returns `0`
     while leaving all 48 bytes `sk[48..95]` completely untouched (so
     serializing `sk` across its declared `CRYPTO_SECRETKEYBYTES = 96` length
     may write out uninitialized caller memory), while signing
     (`snova_rect_sign.h:197-201`) and verification (`snova_rect_verify.h:181-185`)
     likewise hash only the 16-byte `pk_seed`.
   - **Algorithm 7's `"SNOVA_ABQ"` yielding zero `Q1`/`Q2` matrices (`l=2` specification gap):**
     `src/snova_core/snova_rect.h:757` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L757`)
     follows Algorithm 7 line 1 verbatim by calling
     `gen_fixed_ABQ("SNOVA_ABQ")` for all `l`, whereas `generic` deviates from
     Algorithm 7 with `"SNOVA_ABQ_{2,3,4}"`. Because page 19 verifies non-zero
     `Q1`/`Q2` only for the recommended parameter sets and specifies no `l=2`
     seed, following Algorithm 7 for `l=2` yields zero `Q1`/`Q2` matrices on
     every `l=2` set (`(1,0)`, `(0,1)`, `(2,2)`), dropping those whipping terms
     from the public map.
   - **Broken cross-tree interoperability:** because key generation (`P22`)
     does not depend on `ABQ` while signing and verification do, `generic`
     (which substitutes `"SNOVA_ABQ_{2,3,4}"`) and `AVX2`/`GFNI` (which follow
     Algorithm 7's `"SNOVA_ABQ"`) derive byte-identical public keys from the
     same seed on all three `l=2` sets yet produce incompatible signatures that
     fail cross-tree verification in both directions.

## Evidence

`SNOVA/reproduce_snova_7.py` pins the submitted `generic` sources and all seven
headers across all 36 `Additional_Implementations/{AVX2,GFNI}` directories,
compiles all three `l=2` parameter sets in `generic` and in a representative
`AVX2` directory (`SNOVA_I_K`, using the portable `ARCH=ref` backend, requiring
no AVX2 CPU; coverage of the other 17 `AVX2` directories and all 18 `GFNI`
directories is established via byte-identical pinned source files) together
with `-DHASH_PK=1` controls in a temporary directory, and PASS-gates every
check:

| Parameter set | `generic` `sk` (sub / `HASH_PK=1`) | `generic` BUFF sub (`3` B delta) | `AVX2` (`ARCH=ref`) `sk` & `0xAA` tail preserved | `AVX2` (`ARCH=ref`) zero `(Q1, Q2)` / pairs (`"SNOVA_ABQ"`) | `generic` vs. `AVX2` `pk` match / sig agree / cross-verify |
|---|---:|---|---|---:|---|
| `q16-I-l2` `(50,17,16,2,2,17)` | `48` / `96` B | Accept (`0`) / Reject (`-1`) | `96` B, **`48/48`** `0xAA` verbatim (`HASH_PK=1`: `0/48`, exact `SHAKE256(pk,48)`) | **`z1=1, z2=0`** / `136` (`SNOVA_ABQ_2`: `0, 0`) | `pk` equal / `sig` differ / `0/2` cross-verify (`-1`, `-1`) |
| `q16-III-l2` `(76,25,16,2,2,25)` | `48` / `96` B | Accept (`0`) / Reject (`-1`) | `96` B, **`48/48`** `0xAA` verbatim (`HASH_PK=1`: `0/48`, exact `SHAKE256(pk,48)`) | **`z1=0, z2=1`** / `200` (`SNOVA_ABQ_3`: `0, 0`) | `pk` equal / `sig` differ / `0/2` cross-verify (`-1`, `-1`) |
| `q16-V-l2` `(104,33,16,2,2,33)` | `48` / `96` B | Accept (`0`) / Reject (`-1`) | `96` B, **`48/48`** `0xAA` verbatim (`HASH_PK=1`: `0/48`, exact `SHAKE256(pk,48)`) | **`z1=2, z2=2`** / `264` (`SNOVA_ABQ_4`: `0, 0`) | `pk` equal / `sig` differ / `0/2` cross-verify (`-1`, `-1`) |

- In `generic`, a temporary instrumentation hook reads the already computed
  public-map evaluation to solve a GF(16) kernel vector; changing 3 serialized
  public-key bytes preserves the public-map value at the signed input, so the
  submitted `HASH_PK=0` build accepts (`0`) under both keys while the
  `-DHASH_PK=1` control rejects (`-1`) the substituted key and changed-message
  controls reject (`-1`).
- In the compiled `AVX2` representative (`SNOVA_I_K`, `ARCH=ref`; all seven
  headers are pinned byte-identical across all 18 `AVX2` and 18 `GFNI`
  directories), `crypto_sign_keypair` returns `0` with
  `CRYPTO_SECRETKEYBYTES == 96` and `HASH_PK == 0`, leaving all `48/48` bytes
  of caller prefill `0xAA` in `sk[48..95]` untouched across `3/3` sets; the
  `-DHASH_PK=1` control populates `sk[48..95]` with the exact 48-byte
  `SHAKE256(pk)` digest.
- Runtime inspection of `rct_fixed_Q1` and `rct_fixed_Q2` after `rct_init()`
  matches independent `SHAKE256("SNOVA_ABQ")` calculation: `z1=1, z2=0`
  (`q16-I-l2`), `z1=0, z2=1` (`q16-III-l2`), and `z1=2, z2=2` (`q16-V-l2`),
  versus `z1=0, z2=0` for `generic`'s `"SNOVA_ABQ_{2,3,4}"`. Both trees
  self-verify their own signatures (`3/3`), agree on `pk` (`3/3`), yet disagree
  on every signature (`0/3`) and reject each other's valid signatures in both
  directions (`0/3`).

## Classification and limits

Low / Confirmed / Implementation under the classification policy:

- All three affected parameter sets are Table 6 alternatives; the nine
  recommended `l=4` and `l=5` parameter sets have `HASH_PK == 1`, write the
  48-byte public-key digest into `sk[48..95]`, and have zero non-invertible
  `Q1`/`Q2` matrices under `"SNOVA_ABQ"`.
- The public-key-substitution witness contradicts SNOVA's claimed BUFF property
  (and serializing `AVX2`/`GFNI`'s unwritten `sk[48..95]` may write out
  uninitialized caller memory, while the `l=2` ABQ seed gap between Algorithm
  7 / `AVX2`/`GFNI` and `generic` breaks cross-tree interoperability), but does
  not forge a fresh message under a challenger-supplied public key in the NIST
  EUF-CMA game.

## Remediation

Define `HASH_PK=1` unconditionally (including `l=2`) in both `generic/snova.h`
and `AVX2`/`GFNI`'s `src/snova_params.h`, write the 48-byte `SHAKE256(pk)`
digest into `sk[48..95]` in every tree so `BYTES_SK == 96` matches
specification Table 6, normatively specify the `l=2` non-zero-`Q1`/`Q2` ABQ
seeds (`"SNOVA_ABQ_{2,3,4}"` or a single verified seed) in `SNOVA-spec.pdf`
and `snova_rect.h:757`, and publish matching `l=2` test vectors. Existing
48-byte `generic` `l=2` secret keys and `"SNOVA_ABQ"` `AVX2`/`GFNI` `l=2`
signatures are format-incompatible with that correction.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_7.py --output SNOVA/results/SNOVA-7.json
```

Requires Python 3 and a C11 compiler (portable `ARCH=ref` is compiled from the
representative `AVX2/SNOVA_I_K` directory, with the remaining 17 `AVX2` and all
18 `GFNI` directories covered by byte-identical source pins, so no AVX2 CPU is
required). Builds strictly inside a temporary directory.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-7
```
