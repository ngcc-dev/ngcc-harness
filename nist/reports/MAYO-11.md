# MAYO-11 — Informational: Unhashed public key and Round 3 linear term allow multi-message malicious-key collisions and m/2-byte key substitution; ko < 2m overdetermines direct fixed-vinegar two-message systems

Severity: Informational
Status: Confirmed
Layer: Design
Affected: All 34 Table 2.2 parameter sets, including MAYO-1, MAYO-2, MAYO-3, and MAYO-5
Discovery: Non-trivial
Exploitation: Out-of-claim BUFF witnesses (11/7/13/14-message malicious-key MBS collisions and m/2-byte P_3 key substitution accepted by mayo_open); MAYO claims only EUF-CMA, which is intact
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (2-message Round 3 MBS collision and closed-form m/2-byte P_3[0,0] key substitution); Freeman Slaughter, with AI assistance (full-kn 11/7/13/14-message MBS chaining and honest-key ko < 2m threshold analysis)
Date: 2026-12-30

Earlier design review in this project
([`analysis/design-review`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MAYO/analysis/design-review/README.md)) observed that
On-Ramp Round 3 MAYO omits the public key `cpk` from its target/linear-term hash
and demonstrated a 2-message malicious-key collision (`MBS`) alongside closed-form
`P_3[0,0]` key-substitution witnesses (`S-DEO` and `NR`/`S-CEO`). Freeman
Slaughter independently extended the malicious-key collision over all `kn`
signature variables to chain `N = floor((kn - 1) / m) + 1` chosen messages
(`11`, `7`, `13`, and `14` distinct messages for `MAYO_1`, `MAYO_2`, `MAYO_3`,
and `MAYO_5`) and analyzed the `ko < 2m` parameter threshold for the direct
fixed-vinegar two-message linear system on honestly generated keys. Here we
consolidate and independently reproduce those malicious-key and key-substitution
witnesses against clean-checkout unmodified C verifiers across all four main
parameter sets, and report the limited `ko < 2m` linear-system check across all
34 Table 2.2 sets. This is not a complete honest-key BUFF characterization.

## Design analysis

### 1. Omitted public-key binding and the Round 3 linear term

Both the target vector `t` and the 32-byte AES-128-CTR seed for the Round 3
linear map `Lambda` depend solely on `(M, salt)` and omit the public key `cpk`.
[MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf) Algorithm 7 line 11 (physical page 15, displayed
page 14) and Algorithm 8 line 17 (physical page 16, displayed page
15)—implemented identically across all five submitted C trees
(`Reference_Implementation`, `Optimized_Implementation`, and
`Additional_Implementations/{AVX2,GFNI,NEON}`) in
`src/mayo.c:487-488,779-780`
and in
`mayo.sage:332,456`—compute:

```c
M_digest <- SHAKE256(M, digest_bytes)
hash     <- SHAKE256(M_digest || salt, m/2 + 32)
```

Verification accepts `sig = (Encode_vec(s), salt)` under
`cpk = seed_pk || Encode_P3(P^(3))` iff

```text
P^star(s) + L(Lambda(M, salt), s) = t(M, salt)
```

in `F_16^m`, isomorphic to `K = F_16[z]/(f_m(z))`, where
`L(Lambda, s) = sum_{i=0}^{k-1} E_{i,0} Lambda s_i` was added in Round 3 to
thwart `O(q^(m/2))` claw-finding attacks (Chapter 1, physical pages 3–5).

In Round 2 MAYO (without `L(Lambda, s)`), the verification equation was
`P^star(s) = t(M, salt)`, so no single `(cpk, sig)` could verify for two
messages `M_0 != M_1` unless `t(M_0, salt) = t(M_1, salt)` (a `4m`-bit
SHAKE256 collision). Adding the message-dependent linear term
`L(Lambda(M, salt), s)` without binding `cpk` into `hash` makes the pairwise
difference between `M_r` and `M_0` a pure `F_16`-linear constraint on
`s in F_16^(kn)`:

```text
L(Lambda(M_r, salt) - Lambda(M_0, salt), s)
    = t(M_r, salt) - t(M_0, salt)
```

### 2. Closed-form `m/2`-byte `P_3[0,0]` inversion and full-`kn` `11/7/13/14`-message MBS chaining

Under Algorithm 3 (`EncodeMatrices`, §2.1.4.7, physical pages 11–12),
`Encode_P3` serializes the top-left diagonal vector
`P^(3)[0,0] = (P_0^(3)[0,0], ..., P_(m-1)^(3)[0,0])` in `F_16^m`, isomorphic
to `K`, into the **very first `m/2` bytes** of `P^(3)`, i.e.
`cpk[16 .. 16 + m/2 - 1]`. Because `F_16` has characteristic 2, the
off-diagonal whipped cross-terms
`s_(i,v) * s_(j,v) + s_(j,v) * s_(i,v)` vanish identically on every diagonal
entry `(d,d)` of `P^(3)`, so adding `Delta_(d,d)(z) in K` to `P^(3)[d,d]`
shifts `P^star(s)` by exact field multiplication in `K`:

```text
Delta P^star(s) = Delta_(d,d)(z) * W_(d,d)(s)
W_(d,d)(s) = sum_{i=0}^{k-1} s_(i,v+d)^2 * z^Z_(i,i)   (in K)
```

Since `Z_(0,0), ..., Z_(k-1,k-1)` are `k` distinct exponents in
`{0, ..., k(k+1)/2 - 1}`, strictly below `m = deg(f_m)`, and
`K = F_16[z]/(f_m(z))` is a field, `W_(0,0)(s) = 0` iff
`s_(0,v) = ... = s_(k-1,v) = 0`, and every nonzero `W_(0,0)(s)` is invertible
in `K`:

1. **Full-`kn` multi-message MBS collision (`N = floor((kn - 1) / m) + 1`):**
    Given any `N` distinct chosen messages `M_0, ..., M_(N-1)` with
    `(N - 1) * m <= kn - 1`, pinning the single coordinate `s_(0,v) = 1`
    guarantees `W_(0,0)(s) != 0` deterministically while leaving
    `kn - 1 >= (N - 1) * m` free `F_16` variables (`879 >= 800` for `MAYO_1`,
    `429 >= 384` for `MAYO_2`, `1297 >= 1296` for `MAYO_3`, and `1847 >= 1846`
    for `MAYO_5`) to solve all `N - 1` pairwise difference equations
    `L(Lambda_r - Lambda_0, s) = t_r - t_0`. Choosing any `seed_pk` and setting
    `P^(3)[0,0] = (t_0 + P^star_base(s) + L(Lambda_0, s)) * W_(0,0)(s)^(-1) in K`
    aligns `M_0`—and therefore all `N` messages simultaneously—under one
    `(cpk, sig)` pair (`11` messages for `MAYO_1`, `7` for `MAYO_2`, `13` for
    `MAYO_3`, and `14` for `MAYO_5`).
2. **Closed-form `S-DEO` (`m/2` bytes) and `S-CEO` (`<= m/2 + 1` bytes) on
    honest signatures:** Given an honest `(cpk, sig, M_0)` (where
    `W_(0,0)(s) = 0` has probability `16^(-k) <= 2^(-20)`):
    - **`S-DEO` (`M_1 != M_0`):** XORing
      `Delta_(0,0)(z) = ((t_0 + L_0(s)) + (t_1 + L_1(s))) * W_(0,0)(s)^(-1)`
      into `cpk[16 .. 16 + m/2 - 1]` modifies **at most `m/2` bytes** (`40`,
      `32`, `54`, `71` B), preserves `seed_pk` (`cpk[0..15]`) and all remaining
      `P^(3)` bytes untouched, and makes `sig` verify for `M_1` under `cpk'`.
    - **`S-CEO` / `NR` (`M_1 = M_0`, `cpk' != cpk`):** When `M_1 = M_0`, the
      required shift is `0 in K`. Because `K` is a field, any perturbation
      restricted solely to `P^(3)[0,0]` satisfies
      `Delta_(0,0)(z) * W_(0,0)(s) = 0`, hence `Delta_(0,0)(z) = 0` whenever
      `W_(0,0)(s) != 0`. Flipping a single nibble (`0x01`, i.e.
      `Delta_(1,1)(z) = 1`) in 1 byte of `P^(3)[1,1]` at
      `cpk[16 + o * (m/2)]` and compensating in `P^(3)[0,0]` with
      `Delta_(0,0)(z) = W_(1,1)(s) * W_(0,0)(s)^(-1)` cancels
      `Delta P^star(s) = 0` in `<= m/2 + 1` modified bytes
      (`<= 41, 33, 55, 72` B) without even knowing `M_0`.

### 3. Fixed-vinegar honest-key `ko < 2m` threshold across all 34 parameter sets

If a key holder generates `cpk` honestly from `seed_sk` (or when `cpk` is hashed
into `SHAKE256(M_digest || salt || cpk)` so post-solve `P_3` adjustment is
blocked), fixing a single random vinegar vector `v in F_16^(k(n-o))` and
attempting to solve directly for oil coordinates `x in F_16^ko` so that
`s_i = (v_i + O x_i) || x_i` verifies simultaneously for `M_0 != M_1` imposes
two `m x ko` linear systems on `x`:

```text
A(v, Lambda_0) x = y(v, Lambda_0, t_0)
A(v, Lambda_1) x = y(v, Lambda_1, t_1)
```

Notice that the normative parameter inequalities in §2.1.1 (physical page 7) and
`parameter_check.sage:35-38`
(`n - o >= m`, `k < n - o`, `ko >= m`, `k(k + 1)/2 <= m`) place **no upper
bound** on `ko / m`: if a parameter set had `ko >= 2m`, this stacked
`2m x ko` fixed-vinegar system would be underdetermined or square and solvable
on almost every random vinegar draw **even with `cpk` bound into the challenge
hash**. Across all 34 concrete parameter sets in Table 2.2 (including all four
main Table 2.1 sets), however, **all `34 / 34` sets satisfy `ko < 2m`**, with
maximum ratio `max(ko / m) = 81 / 76 ≈ 1.0658` (Level 1 `(85, 76, 9, 9)`) and
minimum overdetermination margin `min(2m - ko) = 58` `F_16` equations (Level 1
`(146, 58, 58, 1)`). For a full-column-rank draw, consistency additionally
requires the augmented vector to lie in that column space; a random-model
estimate for that event is `16^(-(2m - ko)) <= 16^(-58) = 2^(-232)`, not a proof
for arbitrary vinegar choices.

**Scope of the `ko < 2m` check:** `ko < 2m` rules out only the **direct
fixed-vinegar linear solve** on random vinegar draws. Because
`k(n - o) + ko = kn >= 2m` on every set, jointly varying
`v in F_16^(k(n-o))` and `x in F_16^ko` defines an underdetermined system of
`2m` quadratic (or bilinear/quadratic) equations in `kn` variables, and MAYO has
no security reduction proving honest-key `MBS`, `SUF-CMA`, or `BUFF` security
over arbitrary chosen vinegars.

## Evidence

[`reproduce_mayo_11.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MAYO/reproduce_mayo_11.py) pins `MAYO-spec.pdf` (SHA-256,
Chapter 1/2/5 anchors, Table 2.1, and all 34 rows of Table 2.2), pins
`src/mayo.c`, `src/arithmetic.c`, and `include/mayo_constants.h` across all five
C trees plus `mayo.sage` and `parameter_check.sage`, compiles unmodified
`Reference_Implementation` in a temporary directory (with zero dependency on
prebuilt harness libraries), and PASS-gates every witness against unmodified
`mayo_verify` and `mayo_open`:

| Parameter set | `kn` / `m` / `ko` (`2m`) | Full-`kn` `MBS` (`mayo_verify` & `mayo_open` / controls rej.) | `S-DEO` modified bytes (`cpk[16..16+m/2-1]` / total `cpk`) | `S-CEO` modified bytes (`<= m/2 + 1`) & `P_3[0,0]`-only rej. | Key-bound `cpk` control (`S-DEO` / `S-CEO` / `MBS`) | Honest-key fixed-vinegar `2m x ko` consistent draws |
|---|---|---:|---:|---:|---|---:|
| `MAYO_1` `(88,80,8,10)` | `880` / `80` / `80` (`160`) | **`11 / 11`** & **`11 / 11`** (`16 / 16` rej.) | **`40 / 1456` B** (`0` B outside `P_3[0,0]`) | **`40 / 1456` B** (`<= 41`; `16 / 16` rej.) | Honest `0`; all 3 rejected (`0 / 11`) | **`0 / 32`** (rank `80`, aug `81`) |
| `MAYO_2` `(86,64,13,5)` | `430` / `64` / `65` (`128`) | **`7 / 7`** & **`7 / 7`** (`16 / 16` rej.) | **`32 / 2928` B** (`0` B outside `P_3[0,0]`) | **`33 / 2928` B** (`<= 33`; `16 / 16` rej.) | Honest `0`; all 3 rejected (`0 / 7`) | **`0 / 32`** (rank `65`, aug `66`) |
| `MAYO_3` `(118,108,10,11)` | `1298` / `108` / `110` (`216`) | **`13 / 13`** & **`13 / 13`** (`16 / 16` rej.) | **`54 / 2986` B** (`0` B outside `P_3[0,0]`) | **`55 / 2986` B** (`<= 55`; `16 / 16` rej.) | Honest `0`; all 3 rejected (`0 / 13`) | **`0 / 32`** (rank `110`, aug `111`) |
| `MAYO_5` `(154,142,12,12)` | `1848` / `142` / `144` (`284`) | **`14 / 14`** & **`14 / 14`** (`16 / 16` rej.) | **`71 / 5554` B** (`0` B outside `P_3[0,0]`) | **`72 / 5554` B** (`<= 72`; `16 / 16` rej.) | Honest `0`; all 3 rejected (`0 / 14`) | **`0 / 32`** (rank `144`, aug `145`) |

- **Complete 34-row Table 2.2 parameter check:** all `34 / 34` rows satisfy
    every §2.1.1 inequality and `ko < 2m` (`max ko/m = 81/76`, `min(2m - ko) = 58`).
- **Key-bound toy MAYO fixed-vinegar threshold control (`m = 6`,
    `f_6(z) = z^6 + (x^3 + 1)z^2 + z + 1` verified irreducible over `F_16`,
    MDS `Z_2 = [[z^0, z^2], [z^2, z^1]]`, `k = 2`, `v = 7`, with `cpk` hashed
    into `SHAKE256(M || salt || cpk)`):** at `(n, m, o, k) = (12, 6, 5, 2)`
    (`ko = 10 < 12 = 2m`), column rank caps at `10 < 12` with **`0 / 32`**
    consistent random vinegars; at `(n, m, o, k) = (13, 6, 6, 2)`
    (`ko = 12 == 2m`, satisfying every normative §2.1.1 inequality), the stacked
    `12 x 12` fixed-vinegar system reaches rank `12` and succeeds on **`30 / 32`**
    random vinegars, producing one signature accepted under the fixed honest
    `cpk` for both `M_0` and `M_1` despite `cpk`-bound hashing.

## Classification and limits

Informational / Confirmed / Design under the classification policy:

- NIST's required security target is fixed-key **EUF-CMA** (call for proposals
    §4.B.2, p. 14), and [MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf) Chapter 5 (physical page
    27) claims only EUF-CMA security—making no BUFF, exclusive-ownership
    (`S-CEO`/`S-DEO`), non-resignability (`NR`), malicious-key binding (`MBS`), or
    `SUF-CMA` claim. This parallels [`SDitH-14`](/nist/reports/SDitH-14.html)
    (Informational out-of-claim adaptive-`pk` property) and contrasts directly with
    [`SNOVA-7`](/nist/reports/SNOVA-7.html) (`Low`), where SNOVA §1.5.3 explicitly
    claimed BUFF security yet disabled `HASH_PK` for `l = 2`.
- No fixed-key EUF-CMA forgery follows from these malicious-key or
    key-substitution constructions. Across all `34 / 34` Table 2.2 parameter sets,
    `ko < 2m` (`2m - ko >= 58`) makes the direct fixed-vinegar two-message linear
    system overdetermined on random vinegar draws, without proving honest-key
    `MBS`, `SUF-CMA`, or `BUFF` security over arbitrary chosen vinegars.

## Remediation

For deployments or higher-level protocols that seek Beyond Unforgeability
(`BUFF`) hardening without relying solely on external public-key binding:

1. Absorb a collision-resistant public-key digest `pk_digest = SHAKE256(cpk,
    digest_bytes)` (or `cpk` itself, analogous to FIPS 204 ML-DSA's `tr = H(pk)`
    and SNOVA's `HASH_PK`) into the `(t, Lambda)` derivation
    `SHAKE256(pk_digest || M_digest || salt, m/2 + 32)` in Algorithms 7 and 8
    (note that `esk` must store `pk_digest` or `cpk`, updating KATs).
2. Record `ko < 2m` explicitly alongside `ko >= m` in §2.1.1's parameter rules
    so future parameter sets keep the direct fixed-vinegar two-message linear
    system overdetermined on random vinegar draws once `cpk` is bound into the
    challenge (noting that `ko < 2m` alone does not establish formal honest-key
    `MBS` or `BUFF` security over arbitrary chosen vinegars).

## Reproduction

```sh
python3 MAYO/reproduce_mayo_11.py
```

Requires Python 3, a C99 compiler (`gcc`), and `pdftotext` (exits `77` SKIP if
either is unavailable). Compiles unmodified `Reference_Implementation` sources
directly in a temporary directory (no prebuilt `.so` libraries required) and
modifies no submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MAYO-11
```
