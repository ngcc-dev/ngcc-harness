# QR-UOV-7 — Low: Unlabelled `seed_sk` expansion links all 15 parameter sets and both PRG options under a reused private seed

Severity: Low
Status: Confirmed
Layer: Design
Affected: Private-seed expansion `Expand_sk` (`qrop.c:133-156`, specification §4.6 Algorithm 4 and §4.8 `PRG_sk`), byte-identical across `Reference_Implementation/ref`, `Optimized_Implementation/opt`, and `Optimized_Implementation/avx2`; all 15 parameter sets (6 main `q = 127` sets and 9 Appendix B `q = 31` / `q = 7` sets) and both `PRG_pk` options (AES and SHAKE) when one raw 32-byte `seed_sk` is reused across variants
Discovery: Trivial
Exploitation: Conditional on private-seed reuse across variants: public keys of different parameter sets or PRG options are linkable from `seed_pk` alone; disclosing `S'` of one key yields 100% of `S'` for the opposite PRG option (verified live by signing a fresh `1q127L3-shake` message from `1q127L3-aes`'s `S'` and `seed_pk` without `seed_sk`) and matches ~99.2% / ~97.0% / ~89.3% of common coefficients across same-`q` parameter sets (`q = 127 / 31 / 7`), though no cross-parameter completion attack is built
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance; independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

## Defect

QR-UOV derives both private-key products from a single raw 32-byte seed
`seed_sk` (`QRUOV_SK_LEN = SEED_SK_LEN = 32` across all 15 parameter sets,
`qruov.h:30-31,63` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/qruov.h#L30`))
using `SHAKE256` with two 16-bit big-endian purpose tags (specification §4.6
Algorithm 4, p. 24; §4.8 `PRG_sk`, p. 28;
`qrop.c:133-156` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/qrop.c#L133`),
byte-identical across `ref`, `opt`, and `avx2`):

- `seed_pk = SHAKE256(seed_sk || BE16(1))[0:16]` (`prepare_seed_pk_from_seed`, `qrop.c:133-143`);
- `S' = RejSamp(SHAKE256(seed_sk || BE16(0), tau_n2), n2)` (`prepare_sd_from_seed`, `qrop.c:145-156`).

`sign.c:7-36` stores the raw 32-byte seed verbatim as `sk` and re-derives
`seed_pk` and `S'` from `sk` alone, with no algorithm name, parameter-set
identifier `(q, L, v, m)`, or `PRG_pk` option (`AES` vs `SHAKE`) entering
`PRG_sk`. The only domain-separation requirement in the specification (§4.9,
p. 29) applies to per-signature signing randomness, not key expansion across
parameter sets or PRG options.

**Cross-scheme vs. within-QR-UOV distinction.** In [UOV-11](/nist/reports/UOV-11.html),
[MAYO-7](/nist/reports/MAYO-7.html), and [SNOVA-17](/nist/reports/SNOVA-17.html), QR-UOV's
`BE16` tags serve as a *cross-scheme* negative control because
`SHAKE256(seed_sk || BE16(i))` does not share a prefix with unlabelled
`SHAKE256(seed_sk)`. That separation holds **cross-scheme only**: *within*
QR-UOV, the `BE16(0)` and `BE16(1)` tags are identical across every parameter
set and both `PRG_pk` options, mirroring the within-MAYO (`MAYO1`/`MAYO2`) part
of [MAYO-7](/nist/reports/MAYO-7.html) and the AES/SHAKE overlap in
[SNOVA-17](/nist/reports/SNOVA-17.html).

If one 32-byte `seed_sk` is reused across QR-UOV variants, four consequences
follow:

1. **Public-key linkage.** `seed_pk` (the first 16 bytes of every public key) is
   identical across all 15 parameter sets and both PRG options (30 variants).
   `@007bsd` also noted that the 30 upstream Intermediate Values files reuse a
   single `seed_sk`, yielding the same `seed_pk` across all 30 files.
2. **100% `S'` identity between AES and SHAKE.** Because `PRG_sk` is `SHAKE256`
   in both options, the `AES` and `SHAKE` keys of one parameter set share both
   `seed_pk` and the entire secret oil matrix `S'`; only `P_{i,1}`, `P_{i,2}`,
   and hence `P_{i,3}` differ. Because signing needs only `S'` and the public
   `seed_pk`, disclosing `S'` for one PRG option (for example via
   [QR-UOV-3](/nist/reports/QR-UOV-3.html) or [QR-UOV-5](/nist/reports/QR-UOV-5.html)) gives the full signing
   secret of the opposite PRG option without touching `seed_sk`.
3. **High common-prefix `S'` overlap across same-`q` parameter sets.** For two
   parameter sets sharing `q = 2^k - 1`, `SHAKE256(seed_sk || BE16(0))` is
   prefix-identical; `RejSamp` leaves every masked byte `< q` in place and
   refills value-`q` positions from beyond `n2` (which differs across sets).
   The flat `S'` vectors therefore agree on a theoretical fraction
   `1 - 2^-k (1 - 1/q)` of common positions: `0.99225` (`q = 127`), `0.96976`
   (`q = 31`), and `0.89286` (`q = 7`). By Pébereau
   ([ePrint 2023/1131](https://eprint.iacr.org/2023/1131)), any single exact
   oil vector (checkable publicly via `P(o) = 0`) suffices to recover an
   equivalent UOV key in polynomial time; for `q = 127, L = 3`, a single ring
   column of `S'` (`v` coefficients) survives untouched with probability
   roughly `r^v` (~30% at `v = 156`, ~9% at `v = 306`), whereas no general
   error-tolerant completion is claimed for `q = 31` or `q = 7`.
4. **Cross-`q` masked overlap.** Because `RejSamp` masks the same raw byte
   stream with `& 127`, `& 31`, and `& 7`, `sd_31[j] == sd_127[j] & 31` and
   `sd_7[j] == sd_127[j] & 7` hold wherever neither set refilled position `j`.

## Evidence

The standalone reproducer pins `QR-UOV-spec.pdf` and `qrop.c`, `sign.c`,
`qruov.h`, `qruov_param.h`, `qruov_tau.h`, `prg.c`, `qruov_common.c`, and
`qruov.c` across all three trees (`ref`, `opt`, `avx2`), verifies the quoted
specification clauses, and compiles unmodified `ref` sources in a temporary
directory for all 15 parameter sets (plus both `AES` and `SHAKE` binaries for
`1q127L3`, `1q31L3`, and `1q7L10`):

- **Exact model/C parity and public linkage:** across 20 deterministic seeds,
  compiled C `prepare_seed_pk_from_seed` and `prepare_sd_from_seed` match the
  independent Python model 100% across all 15 parameter sets and both PRGs,
  with `20/20` seeds yielding an identical `seed_pk` across every variant.
- **AES vs. SHAKE `S'` identity and live signing transfer:** `S'` is 100%
  identical between `AES` and `SHAKE` (`60/60` pairs across `1q127L3`,
  `1q31L3`, `1q7L10`). On `1q127L3`, `pk_aes[0:16] == pk_shake[0:16]` while
  `P_3` differs; signing a fresh message for `1q127L3-shake` using only the
  disclosed `S'` from `1q127L3-aes` and the public `seed_pk` (never touching
  `seed_sk`) is accepted (`0`) by unmodified `1q127L3-shake`
  `crypto_sign_open`, while corrupting one coefficient of `S'` or verifying
  against `pk_aes` is rejected.
- **Measured `S'` agreement rates (compiled C, 20 reused seeds):**
  - same-`q`: `q = 127`: `0.99218` (theory `0.99225`), `q = 31`: `0.96918`
    (theory `0.96976`), `q = 7`: `0.89298` (theory `0.89286`);
  - cross-`q` masked: `q = 31 vs 127`: `0.96838`, `q = 7 vs 31`: `0.87923`,
    `q = 7 vs 127`: `0.87600`.
- **Controls:**
  - *Distinct-seed control (compiled C):* `0/20` shared `seed_pk`; same-`q`
    overlaps drop to chance `~1/q` (`0.00765`, `0.03201`, `0.14216`).
  - *Cross-scheme control (`BE16` vs. unlabelled `SHAKE256(seed_sk)`):* `0/20`
    `seed_pk` matches and `0.00782` masked byte overlap (`~1/128`), confirming
    that `BE16` separates QR-UOV cross-scheme from UOV/MAYO/SNOVA.
  - *Domain-separated remediation control:* prepending
    `"QR-UOV|" || param || "|" || prg || "|"` to `PRG_sk` gives `0/20` shared
    `seed_pk` and chance `~1/q` overlap (`0.00777`, `0.03217`, `0.14282`).

## Classification and limits

Low / Confirmed / Design. Single-key honest-RNG EUF-CMA is unaffected:
`crypto_sign_keypair` draws a fresh 32-byte `seed_sk` on each call, so reuse
requires owner or integrator misuse, and unlike [UOV-11](/nist/reports/UOV-11.html) /
[MAYO-7](/nist/reports/MAYO-7.html) / [SNOVA-17](/nist/reports/SNOVA-17.html) there is no
public-key-only secret leak across QR-UOV variants. No cross-parameter
completion or forgery step was built beyond the exact `AES -> SHAKE` `S'`-only
signing transfer. Low aligns with the within-scheme parts of
[MAYO-7](/nist/reports/MAYO-7.html) and [SNOVA-17](/nist/reports/SNOVA-17.html), the absence
of normative key-expansion domain separation, the trivial local fix, and the
precedent of [NIST FIPS 204 (ML-DSA)](https://doi.org/10.6028/NIST.FIPS.204)
Algorithm 6, which absorbs `(k, l)` into `SHAKE256` key expansion.

## Remediation

Bind an unambiguous algorithm, parameter-set, and `PRG_pk`-option domain
separator into `PRG_sk` (for example,
`SHAKE256("QR-UOV" || q || L || v || m || PRG || seed_sk || BE16(i - 1), 8k)`),
regenerate KATs and Intermediate Values accordingly, and prohibit reusing raw
`seed_sk` values across parameter sets or PRG options.

## Reproduction

```sh
python3 QR-UOV/reproduce_qruov_7.py
```

Requires Python 3, `gcc`, OpenSSL development headers (`-lcrypto`), and
`pdftotext`. Builds strictly inside a temporary directory and leaves the
submitted source trees untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py QR-UOV-7
```
