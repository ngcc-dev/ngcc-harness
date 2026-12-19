# UOV-11 — Low: Unlabelled SHAKE256 key expansion links all parameter sets and transfers signing keys across same-seed UOV, MAYO3, and SNOVA keys

Severity: Low
Status: Confirmed
Layer: Design
Affected: Key-generation seed expansion across all four On-Ramp Round 3 UOV parameter sets (Is, Ip, III, and V across classic, pkc, and pkc_skc in all 60 Reference_Implementation and Optimized_Implementation directories) when a raw 32-byte private seed is shared across UOV parameter sets or across UOV, MAYO3, and recommended q = 16 SNOVA keys
Discovery: Non-trivial
Exploitation: Conditional cross-parameter and cross-scheme signing-key transfer under shared raw 32-byte private seeds: UOV-pkc public keys directly expose 128 bits (first 16 bytes) of a same-seed SNOVA key's secret T12 from public keys alone, and disclosing 64 to 230 bytes of original oil material (or any equivalent oil-space basis) from one same-seed UOV, MAYO3, or SNOVA key linearly completes the full original UOV oil graph (Is/Ip/III/V) and transfers fresh-message signing capability across UOV, MAYO3, and all nine recommended SNOVA profiles
Remediation: Local
Credit: Freeman Slaughter; 2v - m UOV completion threshold, public-key-only 128-bit SNOVA T12 exposure, arbitrary-basis systematic-form uniqueness, within-UOV cross-parameter transfer, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12

Freeman Slaughter reported on 12 December 2026 that UOV (`Is`, `Ip`, `III`,
`V`), `MAYO3`, and the recommended `q = 16` `SNOVA` parameter sets all expand a
raw 32-byte private seed `K` directly through unlabelled `SHAKE256(K)` with no
algorithm or parameter-set domain separator, allowing disclosed original oil
material to transfer signing capability across same-seed keys (with `QR-UOV`
serving as a cross-scheme negative control because it appends `BE16(0)` and
`BE16(1)`; within `QR-UOV` itself, those fixed purpose tags carry no
parameter-set or PRG-option label, see
[`QR-UOV-7`](/nist/reports/QR-UOV-7.html)).
Here we add a self-contained clean-checkout witness across all four UOV sets
and the cross-scheme transfers, tighten UOV's linear completion threshold from
two full columns (`2v` elements: `96 / 148 / 242 / 326` bytes) to `2v - m`
elements (`64 / 103 / 170 / 230` bytes), note the 128-bit public-key-only leak
from `UOV-pkc` `pk_seed` into `SNOVA`'s secret `T12`, and show that any
recovered oil-space basis uniquely yields the exact original oil bytes via
systematic reduction.

## Defect

All 60 submitted UOV directories (`Reference_Implementation` and
`Optimized_Implementation/{amd64,avx2,gfni,neon}` across `Is`, `Ip`, `III`, and
`V` in `classic`, `pkc`, and `pkc_skc`) ship byte-identical
`ov_keypair.c` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov_keypair.c#L30-L43`)
(`SHA-256` `3dc87864782255a148d60251ea4776c339f66d33772060da40faf8cbb6a4fb46`).
In `generate_keypair`, `derive_sk_from_seed`, and `generate_keypair_pkc`, every
parameter set expands a 32-byte `sk_seed = K` through unlabelled `SHAKE256(K)`
into `pk_seed || O` (`16` bytes followed by `3,072`, `3,330`, `8,712`, or
`15,648` bytes for `Is`, `Ip`, `III`, and `V`) with no algorithm or
parameter-set identifier.

Let `X = SHAKE256(K)` for a shared 32-byte seed `K`:

- **UOV (`Is`, `Ip`, `III`, `V`):** `pk_seed = X[0:16]`; column-major secret
  oil matrix `O = X[16 : 16 + len(O)]` (`3,072 / 3,330 / 8,712 / 15,648` B).
  All four UOV parameter sets therefore share the identical `pk_seed` and
  nested prefixes of `O`.
- **`MAYO3` ([`MAYO-7`](/nist/reports/MAYO-7.html)):** `seed_pk = X[0:16]`; packed
  `GF(16)` oil matrix `O = X[16:556]` (`540` B, low nibble first).
- **`SNOVA` (all 9 recommended `q = 16` profiles, cf. [`SNOVA-17`](/nist/reports/SNOVA-17.html)):**
  `expand_T12` unpacks `X[0:L]` (`L = 174` to `600` B) starting at byte `0`
  into `T12coef`, mapped through the full-rank public `S`-power basis
  `S^0, ..., S^{l-1}` (column rank `4/4` for Cat I/III, `5/5` for Cat V).
  Original `T12` therefore inverts linearly to the exact stream prefix `X[0:L]`.
- **Domain-separated controls:** `QR-UOV` absorbs `K || BE16(1)` for `seed_pk`
  and `K || BE16(0)` for `sd` (separating `QR-UOV` *cross-scheme* from UOV,
  MAYO, and SNOVA, though not across `QR-UOV`'s own parameter sets or PRG
  options; see [`QR-UOV-7`](/nist/reports/QR-UOV-7.html)), while standardized
  [NIST FIPS 204 (ML-DSA)](https://doi.org/10.6028/NIST.FIPS.204) Algorithm 6
  (`ML-DSA.KeyGen_internal`) absorbs
  `H(xi || IntegerToBytes(k, 1) || IntegerToBytes(l, 1), 128)` with matrix
  dimensions `(k, l) in {(4, 4), (6, 5), (8, 7)}` specifically so ML-DSA-44,
  ML-DSA-65, and ML-DSA-87 produce independent expanded key material even if a
  seed is reused across variants.

This missing domain separation creates three concrete consequences under a
shared 32-byte seed `K`:

1. **Public-key-only 128-bit leak into `SNOVA` (zero secret oil bytes needed):**
   Because `UOV-{Is,Ip,III,V}-{pkc,pkc_skc}` publishes `pk_seed = X[0:16]` in
   the public key while `SNOVA` begins its secret `T12` stream at byte `0`,
   publishing a same-seed `UOV-pkc` public key immediately exposes the first
   `16` bytes (`128` bits = `32` nibbles = `8` complete `4 x 4` blocks of `T12`
   in `SNOVA_I_K` / Cat I–III, or `6` full `5 x 5` blocks + `2` nibbles in
   Cat V) of `SNOVA`'s secret trapdoor from public keys alone.
2. **Tightened `2v - m` linear public-key completion in UOV:**
   Writing each public quadratic component in vinegar/oil coordinates as
   `f_i(x, y) = x^T A_i x + x^T B_i y + y^T C_i y` with `x = O y`, every pair
   of oil columns `(O_j, O_k)` obeys `m` linear equations
   `((A_i + A_i^T) O_j + B_i[:, j])^T O_k = C_i[j, k] + O_j^T B_i[:, k]`
   (`i = 0, ..., m - 1`). Two full columns (`2v` elements = `96 / 148 / 242 /
   326` B) yield `2m > v` linear equations per remaining column (`rank v/v`).
   More tightly, because column `O_0` (`v` elements) already supplies `m`
   linear equations on column `O_1` (`v` unknowns), knowing only `O_0` plus the
   first `v - m` entries of `O_1` — **`2v - m` field elements (`64` B for `Is`,
   `103` B for `Ip`, `170` B for `III`, `230` B for `V`)** — determines the
   rest of `O_1` linearly (`rank m/m`) and then all remaining columns
   (`rank v/v`). Thus `SNOVA_I_B` (`200` B of UOV `O`) completes `UOV III`
   directly and `SNOVA_I_S` (`254` B) and all Cat III/V SNOVA sets complete
   **all four UOV sets** in a single hop without an intermediate `Ip` key.
3. **Uniqueness of original oil bytes from any recovered oil-space basis:**
   For a fixed public key, the secret oil subspace `colspan([O; I_o])` is
   unique, so reducing any recovered basis `B = [O; I_o] * M` via
   `B_top * B_bot^-1` uniquely recovers the exact original `O` bytes (and
   similarly for `MAYO` and `SNOVA`). Existing repository witnesses such as
   [SNOVA-17](/nist/reports/SNOVA-17.html) (matched-salt public signatures recovering
   `T12`), [MAYO-4](/nist/reports/MAYO-4.html) (vinegar-fault oil-space recovery on
   `MAYO3`), or partial memory disclosure ([UOV-8](/nist/reports/UOV-8.html),
   [SNOVA-16](/nist/reports/SNOVA-16.html)) therefore supply exact original bytes for
   the cascade without touching `K`.

## Evidence

The standalone reproducer pins `ov_keypair.c` across all 60 UOV directories
(plus `MAYO`, `SNOVA`, and `QR-UOV` sources), builds clean temporary helpers
and **separately compiled unmodified target verifiers** (omitting `K` and the
target secret key from every attacker stage), and verifies fresh-message
forgeries and controls:

- **Within-UOV (`Is`, `Ip`, `III`, `V`) tightened `2v - m` completion:**
  all four sets match `X[0 : 16 + len(O)]` identically; given only
  `64 / 103 / 170 / 230` B of `O` plus target `pk`, linear completion achieves
  full rank (`64/64` & `96/96`, `45/45` & `74/74`, `72/72` & `121/121`,
  `96/96` & `163/163`), recovers 100% exact `O`, and signs fresh messages
  accepted (`0`) by unmodified `crypto_sign_open` on all 4 sets; flipping 1
  source byte causes rejection (`-1`) on all 4 sets.
- **Public-key-only 128-bit leak:** `UOV Ip-pkc` `pk[0:16]` reproduces the
  exact first `8` full `4 x 4` blocks of same-seed `SNOVA_I_K` `T12`.
- **`MAYO3 <-> UOV`:** `MAYO3` `O` (`540` B, verified identical after
  arbitrary invertible `10 x 10` basis scrambling and `B_top * B_bot^-1`
  reduction) directly completes all four `UOV Is/Ip/III/V` keys and passes
  unmodified verification; conversely, `UOV Ip O[:540]` signs fresh `MAYO3`
  messages accepted by unmodified `mayo_open` (1-byte flip rejected `-1`).
- **`SNOVA <-> UOV` and 3-scheme cascade:** inverting `SNOVA_I_K` `T12`
  (`174` B -> `158` B UOV `O`) completes `UOV Ip` and cascades to `UOV V`;
  `SNOVA_I_B` (`200` B) completes `UOV III` directly and `SNOVA_I_S` (`254` B)
  completes `UOV V` directly; `MAYO3` (`556` B) -> `UOV Ip` (`3,346` B) ->
  `SNOVA_V_S` (`600` B) and `UOV Ip-pkc` -> `SNOVA_I_K` (with an independent
  SNOVA `pk_seed`) both forge fresh messages accepted by unmodified `SNOVA`
  `crypto_sign_open` (1-byte flip controls rejected `-1`).
- **Cross-scheme negative and remediation controls:** unmodified `QR-UOV`
  `1q127L3` (`prepare_seed_pk_from_seed`) outputs
  `SHAKE256(K || BE16(1))[:16] != X[0:16]` (cross-scheme separation only;
  within-`QR-UOV` linkage is tracked in [`QR-UOV-7`](/nist/reports/QR-UOV-7.html));
  FIPS 204-style domain-separated tags (`K || "UOV-Ip"`, `K || "MAYO-3"`,
  `K || "SNOVA-I_K"`) break all prefix overlaps and reject transfer signing
  (`-1`).

## Classification and limits

Low / Confirmed / Design. Single-key honest-RNG EUF-CMA is intact: no
independent `crypto_sign_keypair` API creates cross-parameter or cross-scheme
seed reuse, and full signing-key transfer additionally requires disclosing an
original oil graph (or equivalent oil-space basis) from a same-seed source key.
The Low rating rests on the absence of normative key-expansion domain
separation across all four UOV parameter sets and across multivariate
candidates, the 128-bit public-key-only `pk_seed -> SNOVA T12` overlap, the
availability of a trivial local domain-separation fix, and the standardization
precedent of [NIST FIPS 204 (ML-DSA)](https://doi.org/10.6028/NIST.FIPS.204)
Algorithm 6, which explicitly distinguishes ML-DSA variants by appending
parameter dimensions `(k, l)` to the 32-byte seed in `SHAKE256`.

## Remediation

Append an unambiguous domain-separation tag identifying the algorithm and
parameter set (for example `UOV || (q, n, m)` or a fixed domain prefix,
analogous to FIPS 204 ML-DSA's `H(xi || IntegerToBytes(k, 1) ||
IntegerToBytes(l, 1), 128)`—and unlike `QR-UOV`'s fixed `BE16` purpose tags,
which separate schemes without distinguishing parameter sets or PRG options,
see [`QR-UOV-7`](/nist/reports/QR-UOV-7.html)) to `sk_seed` in
`SHAKE256` key expansion (`ov_keypair.c`), and explicitly forbid sharing raw
private seeds across parameter sets or algorithms (updating KATs accordingly).

## Reproduction

```sh
python3 UOV/reproduce_uov_11.py
```

Requires Python 3, a C99 compiler, OpenSSL development headers (`-lcrypto`),
and the official Round 3 `UOV`, `MAYO`, `SNOVA`, and `QR-UOV` source trees
(`make -C nist fetch` in the public harness). Builds strictly in a temporary
directory and modifies no submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py UOV-11
```
