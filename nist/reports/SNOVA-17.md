# SNOVA-17 — Low: unseparated secret-seed and vinegar derivations expose the signing transform under related-key matched-salt signing

Severity: Low
Status: Confirmed
Layer: Design
Affected: Algorithms 4 and 14 across all five submitted trees (Reference_Implementation, Optimized_Implementation, Additional_Implementations/generic, AVX2, and GFNI), covering all nine recommended q = 16 parameter sets (18 SHAKE/AES API variants) and the Table 6 odd-characteristic alternatives when two keys share s_secret and sign the same message with the same salt
Discovery: Non-trivial
Exploitation: Related-key and matched-salt key-transform recovery: one matched-salt signature pair across two keys sharing s_secret (cross-profile, SHAKE/AES, or distinct-s_public same-profile, including all three r < o _S sets via polar oil-space completion and odd-q GF(19) A/D) linearly recovers T12 and signs arbitrary fresh messages without s_secret
Remediation: Local
Credit: Freeman Slaughter; polar oil-space single-pair _S completion, all-category and odd-q extension, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12

Freeman Slaughter reported on 11 December 2026 that because SNOVA derives both
the secret signing transform `T12` and per-signature vinegar variables from
`s_secret` without binding a parameter-set identifier or public-key context, a
matched-salt signature pair on the same message under two keys sharing
`s_secret` cancels the vinegar stream and yields a linear system over `GF(16)`
for the `Q` coefficients of `T12` (solving `SNOVA_I_K / SNOVA_I_B` from one pair
across two keys and `SNOVA_I_S` from two pairs across three keys). This
project's review of 15 November 2026 had noted the `SNOVA_I_K` SHAKE/AES
shared-seed case as an unnumbered observation. Here we add a self-contained
clean-checkout witness, eliminate the third key on all three `r < o` (`_S`)
profiles (`SNOVA_I_S`, `SNOVA_III_S`, `SNOVA_V_S`) via polar oil-space
linearization, and extend the recovery across all three NIST categories and the
Table 6 odd-characteristic alternatives (`GF(19)` `A / D`).

## Defect

In the [SNOVA specification](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/SNOVA_specifications.pdf), a compact secret key consists of
`(s_public, s_secret)` (`16 + 32` bytes, plus `pkd = SHAKE256(pk, 48)` when
`l > 2`; Section 1.5.2, printed p. 12). Two SHAKE256 derivations consume
`s_secret` with no domain tag, parameter-set identifier, `s_public`, or `pkd`:

1. **`T12` expansion (Algorithm 4, printed p. 18):**
   `expand_T12` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L547`)
   (and
   `snova_rect.h:652-685` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L652`)
   in `AVX2`/`GFNI`) absorbs `s_secret` alone into `SHAKE256(s_secret)`,
   extracts `v * o * l` elements `Q = T12coef` of `F_q` (by nibble unpacking for
   `q = 16`, or byte rejection below `floor(256 / q) * q` modulo `q` for odd
   `q`), and sets each `l x l` block
   `T12[idx, mi] = sum_{a=0..l-1} Q[(idx * o + mi) * l + a] * S^a` in `F_q[S]`.
   Any two keys with the same `s_secret` and field size `q` therefore read
   prefixes of the identical `Q` stream.
2. **Vinegar expansion (Algorithm 14, printed p. 23):**
   `SNOVA_NAMESPACE(sign)` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L880`)
   (and
   `snova_rect_sign.h:300-308` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_sign.h#L300`)
   in `AVX2`/`GFNI`) derives the `v * l * r` vinegar coordinates `V` on attempt
   `num_sign` from
   `SHAKE256(s_secret || digest[0..63] || salt[0..15] || uint8(num_sign))`.
   Meanwhile `pkd` enters only the target hash
   `Hash(pkd || digest || salt)`
   (`snova_ref.c:492-505,853` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L492`)).

Section 1.5.3 (printed p. 12, physical p. 13) remarks: *"While there is no
immediate security risk if salts are used more than once, each signature
generated should use a different random value of salt."* In addition, all five
implementation trees export deterministic caller-salted signing functions
(`SNOVA_NAMESPACE(sign)` in
`snova.h:231` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova.h#L231`)
and `snova_sign_digest_skx` in
`snova_rect_api.h:56` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_api.h#L56`)).

Suppose two distinct keys `(pk_1, sk_1)` and `(pk_2, sk_2)` share `s_secret` and
field `q` — either across two parameter profiles (`K`/`B`/`S`, SHAKE vs. `_AES`,
or cross-category), or within one profile with `s_public,1 != s_public,2` — and
sign the same message `m` under the same 16-byte `salt`. Because each key
succeeds on `num_sign = 1` with probability `prod_{j=1}^M (1 - q^-j)` (`~0.9336`
for `q = 16`, giving `~0.872` joint first-attempt coincidence), both signatures
`X^(1) = [U^(1); O^(1)]` and `X^(2) = [U^(2); O^(2)]` share the identical raw
vinegar prefix `V_raw[0 .. L - 1]` of length
`L = min(v_1 * l_1 * r_1, v_2 * l_2 * r_2)` while solving for distinct oil
blocks `O^(1) != O^(2)` against distinct public-key target hashes. Subtracting
the vinegar coordinates over `F_q` cancels `V_raw` and yields `L` homogeneous or
inhomogeneous linear equations in the unknown `Q` elements:

```text
(T12^(1)(Q) * O^(1))_pos - (T12^(2)(Q) * O^(2))_pos = U^(1)_pos - U^(2)_pos   (0 <= pos < L).
```

- **Direct stream recovery (`r >= o`, including cross-profile `K / B` and odd-`q`
  `A / D`):** Whenever `L >= max(v_1 * o_1 * l, v_2 * o_2 * l)` (or
  `L >= v_1 * o_1 * l` when `l_1 = l_2` and `v_1 <= v_2`), one signature pair
  already overdetermines `Q`:
  - `SNOVA_I_K / SNOVA_I_B`: `L = 648 >= 432` nibbles;
  - `SNOVA_III_K / SNOVA_III_B`: `L = 912 >= 760` nibbles;
  - `SNOVA_V_K / SNOVA_V_B`: `L = 1,200 >= 1,000` nibbles;
  - Table 6 odd-`q` `A / D` (`q = 19`): `L = 648 >= 540` elements of `GF(19)`
    (recovering all `432` elements of `A`'s `T12` plus the first `27` rows of
    `D`'s `T12`).
- **Two-key single-pair polar completion for `r < o` (`_S`) profiles:** On
  `SNOVA_I_S` (`v=27, o=5, l=4, r=4`), `SNOVA_III_S` (`v=38, o=6, l=4, r=5`),
  and `SNOVA_V_S` (`v=40, o=6, l=5, r=5`), a matched pair between two keys with
  the same `(v, o, l, r)` (for example `SHAKE` vs. `_AES` from the identical
  48-byte seed, or two `SHAKE` keys with distinct `s_public`) gives only
  `v * l * r < v * o * l` signature-difference equations (`432 / 540`,
  `760 / 912`, and `1,000 / 1,200`), leaving a `(o - r) * l = l`-nibble nullspace
  per vinegar row (`v * l = 108`, `152`, and `200` free nibbles). However, no
  third key is needed: the single signature difference
  `Delta X = X^(1) - X^(2) = [T12 * Delta O; Delta O]` already provides `l * r`
  whipped basis vectors `z_{a,c} = (I_n x S^a) Delta X[:, c]` inside the secret
  `o * l`-dimensional oil space `O = col([T12(Q); I_{ol}])`. Because `P22` is
  constructed so that `[T12^T, I_{ol}] P_k [T12; I_{ol}] = 0` for every public
  matrix `P_k` (`0 <= k < m_1`), both `(P_k^T z_{a,c})^T [T12(Q); I_{ol}] = 0`
  and `(P_k z_{a,c})^T [T12(Q); I_{ol}] = 0` are purely linear equations in `Q`.
  Substituting the per-row affine parameterization from Stage 1 into these
  public-key annihilator equations solves all `v * l` remaining nibbles linearly
  from the single signature pair and `pk_1` alone.

Once `T12` is known, `s_secret` is no longer needed to sign: `expand_public`
depends only on `pk[0..15] = s_public`, `pkd = SHAKE256(pk, 48)` is public, and
the verifier checks only `P*_i(X) = target_i`, never how the signer chose its
vinegar `V`. Sampling any random vinegar `V` and solving the resulting `o * l * r`
linear oil system with `T12` signs arbitrary fresh messages under `pk`.

## Evidence

The reproducer pins `SNOVA-spec.pdf` and the shared `snova_ref.c`, `snova.h`,
`sign.c`, `snova_rect.h`, and `snova_rect_sign.h` files across all five trees,
builds unmodified reference shared libraries in a temporary directory, generates
fresh synthetic test keys, recovers `Q` in pure Python without reading `sk` or
`s_secret`, and verifies fresh-message signatures through unmodified
`crypto_sign_open`:

| Related-key pair | Field | Overlap eqs | Sig-only rank | Polar-completed rank | Exact `Q` match | Fresh-message `crypto_sign_open` |
|---|---|---|---|---|---|---|
| `SNOVA_I_K` + `SNOVA_I_B` (same 48-byte seed) | `GF(16)` | `648` | `432 / 432` | — | Yes (`I_K` `348`, `I_B` `432`) | Accepted (`0`) on both keys |
| `SNOVA_I_K` + `SNOVA_I_K` (`s_public,1 != s_public,2`) | `GF(16)` | `928` | `348 / 348` | — | Yes (`348`) | Accepted (`0`) on both keys |
| `SNOVA_III_K` + `SNOVA_III_B` (same 48-byte seed) | `GF(16)` | `912` | `760 / 760` | — | Yes (`III_K` `608`, `III_B` `760`) | Accepted (`0`) on both keys |
| `SNOVA_V_K` + `SNOVA_V_B` (same 48-byte seed) | `GF(16)` | `1,200` | `1,000 / 1,000` | — | Yes (`V_K` `800`, `V_B` `1,000`) | Accepted (`0`) on both keys |
| `SNOVA_I_S` + `SNOVA_I_S_AES` (1 pair, 2 keys) | `GF(16)` | `432` | `432 / 540` | `540 / 540` | Yes (`540`) | Accepted (`0`) on both keys |
| `SNOVA_I_S` + `SNOVA_I_S` (`s_public,1 != s_public,2`, 1 pair) | `GF(16)` | `432` | `432 / 540` | `540 / 540` | Yes (`540`) | Accepted (`0`) on both keys |
| `SNOVA_III_S` + `SNOVA_III_S_AES` (1 pair, 2 keys) | `GF(16)` | `760` | `760 / 912` | `912 / 912` | Yes (`912`) | Accepted (`0`) on both keys |
| `SNOVA_V_S` + `SNOVA_V_S_AES` (1 pair, 2 keys) | `GF(16)` | `1,000` | `1,000 / 1,200` | `1,200 / 1,200` | Yes (`1,200`) | Accepted (`0`) on both keys |
| Table 6 `A` + `D` (odd-`q`, 1 pair) | `GF(19)` | `648` | `540 / 540` | — | Yes (`A` `432` + `D` rows `0..26`) | Accepted (`0`) on `pk_A` |

Four controls pass on `SNOVA_I_K / SNOVA_I_B` and `SNOVA_I_S / SNOVA_I_S_AES`:

- **Distinct salts (`salt_1 != salt_2`):** vinegar streams do not cancel, the
  recovered vector mismatches `Q`, and fresh-message signing is rejected (`-1`).
- **Independent `s_secret` values:** recovered vector mismatches both keys and
  fresh-message signing is rejected (`-1`).
- **Perturbed `T12` (1 nibble flipped):** fresh-message signature is rejected
  (`-1`) by unmodified `crypto_sign_open`.
- **Domain-separated derivation control:** absorbing `(v, o, q, l, r, pk_expand)`
  and `pkd` (or `s_public`) into `expand_T12` and vinegar `SHAKE256` makes the
  two keys' `T12` and vinegar streams independent even under identical
  `(s_secret, m, salt)`, preventing recovery (`0` match, verifier returns `-1`).

## Classification and limits

Low / Confirmed / Design, matching [FAEST-1](/nist/reports/FAEST-1.html):

- **Outside single-key honest-RNG EUF-CMA:** reaching the vulnerability requires
  both (a) two distinct public keys derived from the same 32-byte `s_secret`
  (cross-profile key provisioning, SHAKE/AES dual provisioning of one 48-byte
  seed, or re-keying `s_public` while retaining `s_secret`) and (b) two
  signatures on the same message with the same 16-byte `salt` and attempt
  counter `num_sign`. Through `crypto_sign` with a healthy CSPRNG, 128-bit salts
  collide only around the `2^64` birthday bound.
- **Why Low rather than Informational:** Algorithms 4 and 14 omit parameter-set
  and public-key domain separation from `s_secret`-keyed XOF calls, every
  submitted tree exports a deterministic caller-salted signing API, and Section
  1.5.3 states without qualification that *"there is no immediate security risk
  if salts are used more than once."* For a single key through `crypto_sign`,
  different messages produce different 64-byte digests and therefore distinct
  vinegar values even under a repeated salt (unlike [SNOVA-9](/nist/reports/SNOVA-9.html), which
  requires >64-byte digests sharing a 64-byte prefix through the internal API);
  however, once two keys share `s_secret`, Section 1.5.3's assurance fails and a
  single same-message salt repeat immediately exposes the secret trapdoor `T12`
  (matching the cross-profile Low precedent of [FAEST-1](/nist/reports/FAEST-1.html)).
- **Cross-category `v_1 < v_2` pairs:** when `v_1 < v_2` (such as
  `SNOVA_I_K` with `v_1 = 29` paired with `SNOVA_III_K` with `v_2 = 38`, or odd-`q`
  `A` with `v_1 = 27` paired with `D` with `v_2 = 38`), vinegar cancellation only
  covers the first `v_1` vinegar blocks; this recovers 100% of the smaller
  key's `T12` (`I_K` or `A`) and the first `v_1` rows of the larger key's `T12`,
  leaving the tail `v_2 - v_1` rows of the larger key unrecovered from a single
  pair.

Bind an explicit domain-separation header encoding `(q, v, o, l, r, m_1,
public_expansion_id)`, a usage tag (`"SNOVA-T12"` vs. `"SNOVA-VINEGAR"`), and
`s_public` / `pkd` into both `expand_T12` (Algorithm 4) and the vinegar XOF
(Algorithm 14) — analogous to
[NIST FIPS 204 (ML-DSA)](https://doi.org/10.6028/NIST.FIPS.204) Algorithm 6,
which appends parameter dimensions `(k, l)` to the 32-byte seed in `SHAKE256`
to distinguish variants — and qualify Section 1.5.3 to forbid reusing
`s_secret` across keys (and reusing `salt` across related keys or >64-byte
internal-API digests). As documented in [UOV-11](/nist/reports/UOV-11.html) and
[MAYO-7](/nist/reports/MAYO-7.html), the same unlabelled `SHAKE256(s_secret)` stream
in `expand_T12` also overlaps byte-for-byte with `UOV` (`Is/Ip/III/V`) and
`MAYO3` under a shared 32-byte private seed: publishing a same-seed `MAYO3` or
`UOV-pkc` public key directly exposes the first 16 bytes (`128` bits) of
SNOVA's `T12`, and `T12` recovered via `SNOVA-17` linearly completes `UOV` and
transfers fresh-message signing across `UOV`, `MAYO3`, and all nine recommended
`SNOVA` profiles.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_17.py
```

The script requires only Python 3 and a C11 compiler (no NumPy or external
libraries), runs in about 8 s, and modifies no submitted file.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-17
```
