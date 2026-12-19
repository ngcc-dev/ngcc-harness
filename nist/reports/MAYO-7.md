# MAYO-7 — Low: Unlabelled SHAKE256 key expansion links MAYO1/MAYO2 and transfers signing keys across same-seed MAYO3, UOV, and SNOVA keys

Severity: Low
Status: Confirmed
Layer: Design
Affected: Key-generation seed expansion in all five submitted C trees (Reference_Implementation, Optimized_Implementation, and Additional_Implementations/{AVX2,GFNI,NEON}; byte-identical src/mayo.c): MAYO1 and MAYO2 under a shared 24-byte seed, and MAYO3 under a shared 32-byte seed with UOV (Is/Ip/III/V) or recommended q = 16 SNOVA keys
Discovery: Non-trivial
Exploitation: Conditional cross-parameter and cross-scheme signing-key transfer under shared raw private seeds: MAYO1 and MAYO2 share a 24-byte SHAKE256(seed_sk) prefix so MAYO2's oil matrix directly yields 100% of MAYO1's oil matrix and forges fresh MAYO1 signatures; under a shared 32-byte seed, MAYO3's public key alone exposes 128 bits (first 16 bytes) of a same-seed SNOVA key's secret T12, and recovering MAYO3's oil space (from any basis) transfers fresh-message signing across UOV Is/Ip/III/V and all nine recommended SNOVA profiles (and vice versa from UOV to MAYO3)
Remediation: Local
Credit: Freeman Slaughter; arbitrary-basis systematic-form uniqueness, public-key-only 128-bit SNOVA T12 exposure, within-MAYO MAYO2-to-MAYO1 direct oil transfer, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12

Freeman Slaughter reported on 12 December 2026 that `MAYO3`, `UOV`
(`Is/Ip/III/V`), and all nine recommended `q = 16` `SNOVA` parameter sets
expand a raw 32-byte private seed `K` through unlabelled `SHAKE256(K)`,
allowing disclosed original oil material to transfer signing capability across
same-seed schemes (with `QR-UOV` as a cross-scheme negative control; within
`QR-UOV` itself, its fixed `BE16` purpose tags carry no parameter-set or
PRG-option label, see [`QR-UOV-7`](/nist/reports/QR-UOV-7.html)). Earlier design review
in this project ([`analysis/design-review`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MAYO/analysis/design-review/README.md))
had separately noted `MAYO1`/`MAYO2` shared 24-byte seed misuse under repeated
signing randomizers. Here we register MAYO's unlabelled key-expansion defect
alongside [UOV-11](/nist/reports/UOV-11.html) and [SNOVA-17](/nist/reports/SNOVA-17.html), add
a self-contained clean-checkout reproducer covering both the within-MAYO
24-byte `MAYO2 -> MAYO1` oil transfer and the 32-byte `MAYO3 <-> UOV <-> SNOVA`
cascade, document the 128-bit public-key-only `MAYO3 cpk -> SNOVA T12` leak,
and show that systematic basis reduction `B_top * B_bot^-1` uniquely recovers
the exact original `O` bytes from any oil-space basis (such as a
[MAYO-4](/nist/reports/MAYO-4.html) vinegar-fault basis).

## Defect

All five submitted MAYO C trees (`Reference_Implementation`,
`Optimized_Implementation`, and `Additional_Implementations/{AVX2,GFNI,NEON}`)
ship byte-identical
`src/mayo.c` (`MAYO/submission/MAYO/Reference_Implementation/src/mayo.c#L367-L369`)
(`SHA-256` `d57c77dff3bafad3e063e000544eedb4390197e56762cb8b10d5758cede54645`).
Both `expand_sk_internal` (`mayo.c:367-369`) and `mayo_keypair_compact`
(`mayo.c:671-677`) expand `seed_sk` directly through unlabelled `SHAKE256`:

```c
shake256(S, param_pk_seed_bytes + param_O_bytes, seed_sk, param_sk_seed_bytes);
decode(S + param_pk_seed_bytes, O, param_v * param_o);
```

No algorithm name or parameter-set identifier enters `SHAKE256`. By contrast,
[NIST FIPS 204 (ML-DSA)](https://doi.org/10.6028/NIST.FIPS.204) Algorithm 6
(`ML-DSA.KeyGen_internal`) absorbs
`H(xi || IntegerToBytes(k, 1) || IntegerToBytes(l, 1), 128)` with
`(k, l) in {(4, 4), (6, 5), (8, 7)}` to distinguish ML-DSA-44, ML-DSA-65, and
ML-DSA-87 under any shared seed, and `QR-UOV` appends `BE16(1)` and `BE16(0)`
to its 32-byte seed (which separates `QR-UOV` *cross-scheme* from UOV, MAYO,
and SNOVA, though not across `QR-UOV`'s own parameter sets or PRG options; see
[`QR-UOV-7`](/nist/reports/QR-UOV-7.html)).

Because `pk_seed_bytes = 16` across all four MAYO sets while `sk_seed_bytes` is
`24` for `MAYO1` and `MAYO2`, `32` for `MAYO3`, and `40` for `MAYO5`
(`mayo_constants.h:138-238` (`MAYO/submission/MAYO/Reference_Implementation/include/mayo_constants.h#L138-L238`)):

1. **Within-MAYO 24-byte overlap (`MAYO1` and `MAYO2`):** For a shared 24-byte
   seed `K24` (`X24 = SHAKE256(K24)`), `MAYO1` (`O_bytes = 320`) and `MAYO2`
   (`O_bytes = 475`) share the identical `seed_pk = X24[0:16]`, and `MAYO1`'s
   entire 320-byte oil matrix `O` is an exact prefix of `MAYO2`'s 475-byte `O`
   (640 of `MAYO2`'s 949 nibbles = 49 full rows + 3 entries of `MAYO2`'s 73-row
   `O`). Recovering `MAYO2`'s oil space from any basis immediately yields 100%
   of `MAYO1`'s `O` with zero linear completion.
2. **Public-key-only 128-bit leak (`MAYO3 -> SNOVA`, zero oil leak needed):**
   For a shared 32-byte seed `K32` (`X32 = SHAKE256(K32)`), `MAYO3` publishes
   `seed_pk = X32[0:16]` as the first 16 bytes of `cpk`, while `SNOVA`
   `expand_T12` reads `X32[0:L]` from byte `0`. Merely publishing a `MAYO3`
   public key sharing `K32` with a `SNOVA` key therefore reveals the first 16
   bytes (`128` bits = `32` nibbles = `8` complete `4 x 4` blocks of `T12` in
   `SNOVA_I_K` / Cat I–III, or `6` complete `5 x 5` blocks + `2` nibbles in
   Cat V) directly from public keys alone.
3. **Cross-scheme `MAYO3 <-> UOV <-> SNOVA` transfer and basis uniqueness:**
   `MAYO3`'s 540-byte `O = X32[16:556]` matches the prefix of `UOV`'s
   `O = X32[16 : 16 + len(O)]` across all four UOV parameter sets (`Is`, `Ip`,
   `III`, `V`) and (together with `MAYO3 cpk[0:16]`) supplies `X32[0:556]` for
   `SNOVA`. Because the oil subspace `colspan([O; I_o])` is uniquely fixed by
   the public key, reducing any recovered oil-space basis `B = [O; I_o] * M`
   via `B_top * B_bot^-1` uniquely reproduces the exact original `O` bytes
   (bridging oil-space recovery such as [MAYO-4](/nist/reports/MAYO-4.html) directly into the
   cross-scheme cascade). Completing `UOV Ip` from just `103` bytes of `MAYO3`
   `O` extends `X32` from `556` bytes to `3,346` bytes, exceeding `SNOVA_V_S`'s
   `600`-byte requirement and transferring fresh-message signing to all nine
   recommended `SNOVA` profiles; conversely, `UOV Ip O[:540]` directly signs
   fresh `MAYO3` messages.

## Evidence

The standalone reproducer pins `src/mayo.c` across all five MAYO trees (plus
`UOV`, `SNOVA`, and `QR-UOV` sources), builds clean temporary attacker helpers
and **separately compiled unmodified target verifiers** (omitting the victim
seed `K` and target secret key from every attacker stage), and verifies:

- **Within-MAYO (`MAYO2 -> MAYO1`, 24-byte `K24`):** `MAYO1` and `MAYO2` share
  `seed_pk = X24[0:16]` and `MAYO1 O (320 B) == MAYO2 O[:320]`. After
  scrambling `MAYO2`'s `[O; I_13]` by an invertible `13 x 13` `GF(16)` matrix
  and recovering `O` via `B_top * B_bot^-1`, slicing the first 320 bytes signs
  a fresh `MAYO1` message accepted (`0`) by unmodified `mayo_open(&MAYO_1, ...)`;
  flipping 1 byte is rejected (`-1`).
- **Public-key-only 128-bit leak:** `MAYO3 cpk[0:16]` reproduces the exact
  first `8` full `4 x 4` blocks (`128` bits) of same-seed `SNOVA_I_K` `T12`.
- **`MAYO3` basis uniqueness and direct `MAYO3 -> SNOVA_I_K`:** scrambling
  `MAYO3`'s `[O; I_10]` by an invertible `10 x 10` `GF(16)` matrix and reducing
  `B_top * B_bot^-1` recovers the exact 540-byte `O`; combining
  `cpk[0:16] || O[0:158]` (`174` B) signs a fresh `SNOVA_I_K` message (under an
  independent `SNOVA` `pk_seed`) accepted (`0`) by unmodified `SNOVA_I_K`
  `crypto_sign_open` (1-byte flip rejected `-1`).
- **Three-scheme cascade (`MAYO3 -> UOV Ip -> SNOVA_V_S`) and reverse
  (`UOV Ip -> MAYO3`):** `MAYO3 O[:103]` + `UOV Ip pk` linearly completes
  `UOV Ip` (`3,330` B `O`), passes unmodified `UOV Ip` `crypto_sign_open`,
  extends `X32` to `3,346` B, and signs a fresh `SNOVA_V_S` message accepted
  (`0`) by unmodified `SNOVA_V_S` `crypto_sign_open` (1-byte flip rejected
  `-1`). Conversely, `UOV Ip O[:540]` + `MAYO3 cpk` signs a fresh `MAYO3`
  message accepted (`0`) by unmodified `mayo_open(&MAYO_3, ...)` (1-byte flip
  rejected `-1`).
- **Cross-scheme negative and remediation controls:** `QR-UOV`
  `SHAKE256(K || BE16(1))` mismatches `X32[:16]` (cross-scheme separation only;
  within-`QR-UOV` linkage is tracked in [`QR-UOV-7`](/nist/reports/QR-UOV-7.html)),
  and FIPS 204-style domain-separated tags (`K ||
  "MAYO-1"`, `"MAYO-2"`, `"MAYO-3"`, `"UOV-Ip"`) eliminate all prefix overlaps
  and cause cross-set forgery attempts to fail (`-1`).

## Classification and limits

Low / Confirmed / Design. Single-key honest-RNG EUF-CMA is intact: no
independent `crypto_sign_keypair` API produces cross-parameter or cross-scheme
seed reuse, and full signing-key transfer additionally requires disclosing an
original oil matrix (or equivalent oil-space basis) from a same-seed source
key. The Low rating rests on the missing normative domain separation across
MAYO parameter sets (`MAYO1/2`) and across multivariate candidates
(`MAYO3/UOV/SNOVA`), the 128-bit public-key-only `MAYO3 cpk -> SNOVA T12`
exposure, the trivial local domain-separation fix, and the precedent of
[NIST FIPS 204 (ML-DSA)](https://doi.org/10.6028/NIST.FIPS.204) Algorithm 6,
which appends `(k, l)` to distinguish variants during `SHAKE256` seed
expansion.

## Remediation

Append an unambiguous domain-separation tag identifying the algorithm and
parameter set (for example `MAYO || (n, m, o, k)`, analogous to FIPS 204
ML-DSA's `H(xi || IntegerToBytes(k, 1) || IntegerToBytes(l, 1), 128)`—and
unlike `QR-UOV`'s fixed `BE16` purpose tags, which separate schemes without
distinguishing parameter sets or PRG options, see
[`QR-UOV-7`](/nist/reports/QR-UOV-7.html)) to `seed_sk` in `SHAKE256` inside `mayo_keypair_compact`
and `expand_sk_internal`, and explicitly prohibit reusing raw private seeds
across parameter sets or algorithms (updating KATs accordingly).

## Reproduction

```sh
python3 MAYO/reproduce_mayo_7.py
```

Requires Python 3, a C99 compiler, OpenSSL development headers (`-lcrypto`),
and the official Round 3 `MAYO`, `UOV`, `SNOVA`, and `QR-UOV` source trees
(`make -C nist fetch` in the public harness). Builds strictly in a temporary
directory and modifies no submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MAYO-7
```
