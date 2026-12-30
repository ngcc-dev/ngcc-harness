# UOV-13 — Low: Expand_P and Expand_sk underspecification and broken §5.1.1 Algorithm 1 forward elimination break literal-specification interoperability

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification pseudocode and key-expansion prose across all four parameter sets and three key formats
Discovery: Moderate
Exploitation: Literal-specification interoperability failure: ambiguous Expand_sk/Expand_P choices break C/KAT compatibility and literal Algorithm 1 emits 0% valid signatures; no forgery or key recovery
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

An independent clean-room implementation directly from
[UOV-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf) (Version 3.0, August 30, 2026) cannot interoperate
with the submitted C packages or reproduce official KATs without consulting the
submitted C source. Two specification-level defects cause this breakdown:
(1) normative `Expand_P` and `Expand_sk` byte-stream layouts in §3.2.2 (p. 14)
and §3.3 (pp. 19–20) are underdetermined (while the Round 1→2 Changelog prose
on p. 2 lists `O` before `seed_pk`), and (2) §5.1.1 Algorithm 1 (p. 30, the
specification's concrete linear-solver pseudocode; normative Figure 2 line 10
on p. 16 is unaffected) contains a corrupt forward-elimination loop that
zeroes its own row multiplier at `k = i` before eliminating columns
`k = i + 1 .. m`.

## Defects

### 1. `Expand_P` and `Expand_sk` underspecification and Changelog p. 2 prose drift

[UOV-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf) omits key normative byte-stream choices required
for wire interoperability and KAT reproduction, whereas the submitted C trees
share a single fixed convention across byte-identical
`ov_keypair.c`,
`utils_prng.c`,
and
`aes128_4r_ffs.c`
in all 60 C directories (`Reference_Implementation` and
`Optimized_Implementation/{amd64,avx2,gfni,neon}` across `Ip`, `Is`, `III`, and
`V` in `classic`, `pkc`, and `pkc_skc`), plus byte-identical
`x86aesni.c`
in all 24 `avx2`/`gfni` directories and byte-identical
`aes_neonaes.c`
in all 12 `neon` directories:

- **`Expand_P` AES-128-CTR counter-block layout, endianness, and initial value
  (§3.2.2, p. 14).** Section 3.2.2 specifies `Expand_P` only as *"instantiated
  with `aes128ctr` using the seed as the key and a zero nonce."* It does not
  specify the counter width, counter position, byte order, or starting counter
  value (e.g., `0` vs. RFC 3686's initial counter `1`, or NIST SP 800-38A's
  unspecified counter formatting). All 60 C directories use a 12-byte zero
  nonce followed by a 32-bit big-endian block counter in bytes `12..15`
  starting at `0` (`utils_prng.c:210,236-265`, matching OpenSSL
  `EVP_aes_128_ctr` with an all-zero 16-byte IV).
- **Contiguous unaligned `P1 || P2` streaming (§3.2.2 p. 14, §3.3 pp. 19–20).**
  The specification never states whether `P2` continues immediately in the same
  AES-CTR byte stream after `P1` or begins on a fresh 16-byte AES block
  boundary. In all 60 C directories (`ov_keypair.c:54,137-139,196-198`,
  buffered across calls via `ctx->used` in `utils_prng.c:290-316`), `P1 || P2`
  is streamed contiguously without 16-byte padding. For two of the four
  recommended parameter families, `|P1|` is not a multiple of 16 bytes:
  `uov-Ip` has `|P1| = 124,875 ≡ 11 (mod 16)` and `uov-III` has
  `|P1| = 531,432 ≡ 8 (mod 16)` (whereas `uov-Is` has `148,992 ≡ 0 (mod 16)`
  and `uov-V` has `1,283,136 ≡ 0 (mod 16)`). On `uov-Ip` and `uov-III`,
  starting `P2` at the next AES block (`ctr = ceil(|P1| / 16)`) breaks
  compressed-key verification even when the signer's own `cpk = (seed_pk, P3)`
  is transmitted.
- **Optional 4-round AES final-round `MixColumns` omission (§3.2.2, p. 14;
  clarity note, opt-in only).** Section 3.2.2 proposes optional *"aes128ctr
  with 4, instead of 10, rounds"* without stating explicitly whether round 4
  omits `MixColumns`. `_4ROUND_AES_` is commented out (`//#define _4ROUND_AES_`)
  in all 60 `params.h` files, and omitting `MixColumns` on the final round is
  the natural FIPS 197 reading; all three shipped 4-round C backends implement
  3 full rounds plus 1 final round without `MixColumns`: `aes128_4r_ffs.c:721`
  (`//mixcolumns_3(state);`), `x86aesni.c:237-240` (`_mm_aesenc_si128` for
  rounds 1–3, `_mm_aesenclast_si128` for round 4), and `aes_neonaes.c:106-123`
  (3 `vaesmcq_u8` iterations followed by one final `vaeseq_u8` without
  `vaesmcq_u8`).
- **`Expand_sk` byte-stream layout omitted and Changelog p. 2 prose drift
  (§3.2.2 p. 14, Fig. 2 p. 16, §3.3 pp. 19–20, Changelog p. 2).** Section
  3.2.2 (p. 14) and Figure 2 line 2 (p. 16) write
  `(seed_pk, O) := Expand_sk(seed_sk)` — matching C's `pk_seed || O` order —
  while §3.3 (pp. 19–20) defines the packing of `O` alone without stating a
  normative byte layout for the SHAKE256 output stream. Meanwhile, the Round
  1→2 Changelog (p. 2) prose mentions *"adjusting the procedure
  `UOV.ExpandSK(·)` to output both `O` and `seed_pk`"* (prose rather than a
  byte layout, while also conflating `Expand_sk` with `UOV.ExpandSK`;
  conversely, §5.1.3 p. 31 and §5.5 p. 37 cite `Expand_sk(·)` when describing
  `UOV.ExpandSK`'s computation of `S_i`). All 60 C directories squeeze
  `pk_seed || O` (`ov_keypair.c:33-42`, `116-125`, `173-182`).

### 2. Broken §5.1.1 Algorithm 1 forward elimination (p. 30)

Figure 2 line 10 (`Solve Lx = t - y for x`, p. 16), the normative signing step,
is unaffected. However, in [UOV-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf) §5.1.1 (p. 30), the
sole concrete solver pseudocode — *Algorithm 1: Constant-time linear equation
solving using Gaussian elimination directly* — normalizes the pivot row at
lines 10–11 so `a'_{i,i} = 1`, and then eliminates rows below the pivot at
lines 12–14 as:

```text
12: for j = i + 1 upto m - 1 do
13:   for k = i upto m do
14:     a'_{j,k} := a'_{j,k} + a'_{j,i} · a'_{i,k}
```

Because `a'_{j,i}` is not saved before the `k` loop and `k` starts at `i`, the
first inner iteration (`k = i`) computes
`a'_{j,i} := a'_{j,i} + a'_{j,i} · 1 = 0` in characteristic 2, overwriting the
row multiplier with `0` before `k = i + 1 .. m` execute. Every remaining column
`k > i` of row `j` is then added with `0 · a'_{i,k} = 0` and left uneliminated.
Separately, Algorithm 1 lines 7–8 (`if a'_{i,i} == 0 then return ⊥`) exit
early on the first zero pivot; §5.1.1 prose (p. 29) explicitly notes that
*"leaking that the matrix is not invertible via a timing side-channel is not an
issue as the matrix is discarded if it is not invertible"* (see also
[UOV-1](/nist/reports/UOV-1.html)), whereas all 60 submitted C solvers instead run through all
`m` rows without early return.

All 60 submitted C directories are unaffected:
`blas_matrix_ref.c`
(lines `88–112` for `GF(16)` and `208–234` for `GF(256)`), `blas_matrix_avx2.c`,
`blas_matrix_avx2_gfni.c`, and `blas_matrix_neon.c` all evaluate or pre-extract
the multiplier (`gf16v_get_ele(aj, idx)`, `aj[idx]`, or `pivots[j]`) by value
before mutating row `j`, and accumulate `r8 &= gf*_is_nonzero(pivot)` through
all `m` rows with no early return.

## Evidence

`UOV/reproduce_uov_13.py` pins `UOV-spec.pdf` and its `pdftotext` anchors on
physical pages 2, 14, 19–20, 30, 31, and 37; pins
`ov_keypair.c`, `utils_prng.c`, `blas_matrix_ref.c`, and `aes128_4r_ffs.c`
across all 60 directories plus `x86aesni.c`, `aes_neonaes.c`, and SIMD GE
sources; compiles unmodified `Reference_Implementation/{Ip,Is,Ip_pkc,Is_pkc}`
in a temporary directory; and executes a clean-room Python UOV implementation:

- **Exact KAT count-0 baseline (`Ip` and `Is`):** clean-room Python using C
  conventions (`seed_pk || O`, contiguous `P1 || P2`, 12-byte zero nonce +
  32-bit BE counter starting at `0`, repaired Algorithm 1) reproduces official
  `PQCsignKAT_278087.rsp` (`Ip`) and `PQCsignKAT_348704.rsp` (`Is`) count-0
  hashes (`sha256(pk)`, `sha256(sk)`, `sha256(sm)`) byte-for-byte (`3/3` each),
  matches unmodified C `-D_NIST_KAT_` builds identically, and passes unmodified
  C `crypto_sign_verify` and `crypto_sign_open` (`0`).
- **Spec-compatible `Expand_sk` / `Expand_P` alternatives (`5` messages each):**
  - *`O || seed_pk` (reversed stream order; §3.3 omits an explicit byte layout
    and Changelog p. 2 prose mentions `O` before `seed_pk`):* self-verifies
    `5/5` on both `Ip` and `Is`, matches `0/3` KAT count-0 hashes, and yields
    `0/5` bidirectional cross-verification against unmodified C keys derived
    from the same `sk_seed`.
  - *16-byte-aligned `P2` (`Ip`, `|P1| = 124,875 ≡ 11 mod 16`):* self-verifies
    `5/5`, matches `0/3` KAT count-0 hashes, and fails bidirectional
    compressed-key cross-verification against unmodified `Reference_Implementation/Ip_pkc`
    (`0/5` accepted by C `Ip_pkc` even under the signer's own `cpk = seed_pk || P3`,
    and `0/5` C `Ip_pkc` signatures accepted by the aligned-`P2` verifier). As
    a control, `Is` (`|P1| = 148,992 ≡ 0 mod 16`) produces identical keys.
  - *RFC 3686 initial counter `ctr = 1`:* self-verifies `5/5` on both `Ip` and
    `Is`, matches `0/3` KAT count-0 hashes, and yields `0/5` bidirectional
    `pkc` cross-verification against unmodified `Reference_Implementation/{Ip_pkc,Is_pkc}`.
  - *Optional 4-round AES (`-D_4ROUND_AES_`, commented out in all 60 `params.h`
    files):* unmodified `utils_prng.c` built with `-D_4ROUND_AES_` matches
    FIPS 197-style pure-Python 4-round AES without `MixColumns` on round 4
    (`4/4` blocks, `64/64` bytes) and disagrees with 4-round AES with
    `MixColumns` on round 4 (`0/4` blocks).
- **Broken §5.1.1 Algorithm 1 (p. 30):**
  - *Direct linear-system sweep (50 deterministic random systems each):* literal
    Algorithm 1 solves **`0 / 45`** invertible `uov-Is` (`GF(16)`, `64 × 64`)
    and **`0 / 49`** invertible `uov-Ip` (`GF(256)`, `45 × 45`) systems,
    whereas caching `c := a'_{j,i}` before `k` solves **`45 / 45`** and
    **`49 / 49`**. On the `5` singular `Is` systems, `1` singular `Ip` system,
    and a crafted zero-column-0 matrix, lines 7–8 return `⊥` early (at `i = 0`
    for zero column 0), matching §5.1.1 p. 29's prose while differing from all
    60 C solvers' full `m`-row loop.
  - *End-to-end UOV signing checked by unmodified C `Reference_Implementation/{Ip,Is}`
    verifiers (`20` messages each):* literal Algorithm 1 yields **`0 / 20`**
    valid signatures on `Ip` and **`0 / 20`** on `Is` under both
    `crypto_sign_verify` and `crypto_sign_open`, whereas caching `c := a'_{j,i}`
    yields **`20 / 20`** on `Ip` and **`20 / 20`** on `Is`.

## Classification and limits

Low / Confirmed / Design under classification policy, matching prior
specification-versus-code interoperability findings such as
[FAEST-14](/nist/reports/FAEST-14.html), [SDitH-5](/nist/reports/SDitH-5.html), and
[QR-UOV-8](/nist/reports/QR-UOV-8.html). All 60 submitted C directories are
internally consistent, share identical `Expand_sk`/`Expand_P` conventions, and
implement non-buggy constant-time Gaussian elimination; no forgery or key
recovery is claimed against the submitted C packages.

## Remediation

- In §3.2.2 (p. 14) and §3.3 (pp. 19–20), normatively specify:
  1. `Expand_sk(seed_sk)` squeezes `seed_pk || O` (16 bytes of `seed_pk`
     followed by packed column-major `O`) from a single `SHAKE256(seed_sk)`
     call (and align the Changelog p. 2 prose and `Expand_sk` /
     `UOV.ExpandSK` naming on pp. 2, 31, and 37);
  2. `Expand_P(seed_pk)` uses AES-128-CTR with a 12-byte zero nonce and a
     32-bit big-endian counter in bytes `12..15` starting at `0`, streaming
     `P1 || P2` contiguously with no 16-byte alignment between `P1` and `P2`;
  3. optional 4-round AES-128 explicitly uses 3 full AES rounds plus 1 final
     round omitting `MixColumns` (matching FIPS 197 and all shipped backends).
- In §5.1.1 Algorithm 1 (p. 30), cache `c := a'_{j,i}` before the `k` loop at
  lines 12–14 (or start the loop at `k = i + 1` after zeroing `a'_{j,i}`), and
  align lines 7–8 with the submitted C solvers' full-pass nonzero-flag
  accumulation (or note the pseudocode-vs-C difference alongside p. 29's
  remark).

## Reproduction

```sh
python3 UOV/reproduce_uov_13.py
```

Requires Python 3 (stdlib only), a C compiler, OpenSSL development headers
(`-lcrypto`), and `pdftotext` (exits `77` SKIP if prerequisites are absent).
Builds strictly inside a temporary directory and modifies no submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py UOV-13
```
