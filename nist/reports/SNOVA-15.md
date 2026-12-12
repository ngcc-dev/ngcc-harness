# SNOVA-15 — Informational: Optimized odd-characteristic verifiers overflow 16-bit accumulators on Alternatives E and F

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Verification for Table 6 odd-q Alternatives E (v=40, o=5, q=19, l=5, r=6) and F (v=47, o=6, q=19, l=4, r=6) in Additional_Implementations/generic/snova_opt_q_r.c, and Alternative F in Additional_Implementations/AVX2 and GFNI (rct_verify_oddq.h); recommended q = 16 sets and Alternatives A through D are not affected
Discovery: Moderate
Exploitation: Exported SNOVA_NAMESPACE(verify) and snova_verify_digest_pkx mismatch reference verification on valid high-weight expanded_PK and signature field inputs (uint16_t sums reach 72,900 on E and 68,688 on F, wrapping modulo 65,536 and carrying +1 across 16-bit lanes via 64-bit vpaddq under USE_AVX2); negligible probability (< 2^-200) on random 16-byte pk_seed inputs through crypto_sign_open
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; related 16-bit AVX2 verifier accumulator overflow in NGCC TSUOV by Bhabani Sankar Das (@007bsd), with AI assistance
Date: 2026-12-11

## Defect

All nine recommended Table 5 SNOVA parameter sets work over `GF(16)` using
carryless XOR and cannot overflow integer accumulators. Among the six Table 6
odd-characteristic alternatives ([SNOVA-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/SNOVA_specifications.pdf) physical
p. 30; [alternative-parameters.csv](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/SNOVA/alternative-parameters.csv)), the
unreduced inner-product bound `n * l * (q - 1)^2` before modular reduction `% q`
fits in `uint16_t` (`<= 65,535`) for Alternatives A through D, but exceeds
`65,535` on both Category V odd-`q` sets:

| Table 6 set | `(v, o, n, q, l, r)` | `n * l` terms | Worst-case `n * l * (q - 1)^2` | Fits `uint16_t` (`65,535`)? |
|---|---|---:|---:|---|
| A | `(27, 4, 31, 19, 4, 6)` | 124 | `40,176` | Yes |
| B | `(27, 5, 32, 13, 4, 4)` | 128 | `18,432` | Yes |
| C | `(39, 5, 44, 11, 4, 6)` | 176 | `17,600` | Yes |
| D | `(38, 5, 43, 19, 4, 6)` | 172 | `55,728` | Yes |
| **E** | `(40, 5, 45, 19, 5, 6)` | **225** | **`72,900`** | **No (`+7,365`)** |
| **F** | `(47, 6, 53, 19, 4, 6)` | **212** | **`68,688`** | **No (`+3,153`)** |

Two submitted optimized verifiers accumulate these `n * l` products in 16-bit
unsigned lanes before reducing modulo `19` (`65,536 mod 19 = 7 != 0`):

1. **`Additional_Implementations/generic/snova_opt_q_r.c` (Alternatives E and F):**
   `SNOVA_NAMESPACE(verify)` declares `uint16_t` arrays `hash_in_GF`, `sum_t1`,
   and `sum_t0`
   (`snova_opt_q_r.c:1439-1445` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_q_r.c#L1439`))
   and sums `n * l` products in `[0, 324]` into `sum_t0` (`:1458, 1465`) and
   `sum_t1` (`:1485, 1492`) before reducing `% SNOVA_q` (`:1471, 1500`).
   (Similarly, `uint16_t hash_in_GF` at `:1557` sums `alpha * r` products —
   `252` terms, worst-case `81,648` on E, and `216` terms, worst-case `69,984`
   on F — though `Am` is fixed by `"SNOVA_ABQ"`.) Moreover, under `#if USE_AVX2`
   (`snova_opt_q_r.c:1458,1485` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_q_r.c#L1458`)):
   ```c
   sum0_256[b1] += _mm256_mullo_epi16(q1_256, wip_256[b1]);
   ```
   C's `+=` operator on `__m256i` (`__v4di`, four 64-bit lanes) compiles to
   64-bit `vpaddq` rather than 16-bit `_mm256_add_epi16` (`vpaddw`), so any
   16-bit lane crossing `65,535` also propagates a `+1` carry into the adjacent
   16-bit lane within the same 64-bit quadword.
2. **`Additional_Implementations/AVX2` and `GFNI` (Alternative F):**
   `snova_rect_verify.h:159-163` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_verify.h#L159`)
   contains an explicit compile-time overflow guard, but wraps it in
   `#if (SNOVA_r == SNOVA_l)` with an empty `#else`:
   ```c
   #if (SNOVA_r == SNOVA_l)
       _Static_assert((uint32_t)SNOVA_n * SNOVA_l * (SNOVA_q - 1) * (SNOVA_q - 1) < 65536u,
                      "u16 accumulation overflow guard");
   #else
   #endif
   ```
   Rectangular Alternative F (`l = 4, r = 6`) bypasses that guard and executes
   16-bit `_mm256_add_epi16` / `rct_q_barrett16` accumulation in
   `rct_verify_oddq.h:160-169,271-277,296-297,319-335,359,373` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/platforms/x86_avx2/rct_verify_oddq.h#L160`)
   (and `snova_rect.h:374-376` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L374`)).
   (Alternative E has `l = 5`, where `RCT_Q_SIMD == 0` selects the modular
   scalar path `rct_vf_contract_ref`.)

## Evidence

The reproducer checks pinned SHA-256 digests and static-assertion guards,
compiles `Additional_Implementations/generic` (`snova_ref.c`, scalar
`snova_opt_q_r.c` with `-DUSE_AVX2=0`, AVX2 `snova_opt_q_r.c` with
`-mavx2 -DUSE_AVX2=1`, and a `uint32_t`-widened control) on Alternatives E and
F, plus `Additional_Implementations/AVX2` (`ARCH=ref` and `ARCH=x86_avx2`) on
Alternative F:

- Constructing a valid `(pkx, sig, digest)` tuple with all field entries in
  `{0, ..., 18}` (high-weight `P11, P12, P21 = 18`, `X_vinegar = 18`, and `P22`
  solved linearly over `F_19` so `P*(X) == signed_gf`) produces `sum_t0` lane
  totals up to `72,090..72,900` on E and `67,800..68,688` on F.
- On both E and F, unmodified `snova_ref.c` `SNOVA_NAMESPACE(verify)` returns
  `0` (`Accept`), while unmodified `snova_opt_q_r.c` returns `-1` (`Reject`) in
  both scalar (`-DUSE_AVX2=0`) and AVX2 (`-DUSE_AVX2=1`) builds; inspecting the
  AVX2 output further confirms the `+1` `vpaddq` carry into adjacent 16-bit
  lanes.
- On Alternative F in `Additional_Implementations/AVX2`, unmodified
  `snova_verify_digest_pkx` accepts (`0`) under `ARCH=ref` and rejects (`-1`)
  under `ARCH=x86_avx2`.
- Controls: honest random-seed signatures verify (`0`) across all builds, and
  the `uint32_t`-widened `snova_opt_q_r.c` copy accepts (`0`) the high-weight
  valid tuples on both E and F while still rejecting (`-1`) 1-bit-corrupted
  digests.

## Classification and limits

Informational / Confirmed / Implementation: both `SNOVA_NAMESPACE(verify)`
(`snova.h:234`) and `snova_verify_digest_pkx` (`snova.h:43`) are exported public
functions and deterministically disagree with the reference verifier on valid
`F_19` matrices, and the `vpaddq` lane-carry under `USE_AVX2` is a confirmed
vector-arithmetic bug. However, when `P11`, `P12`, and `P21` are expanded from a
16-byte `pk_seed` via SHAKE128 or AES-128-CTR inside `crypto_sign_open`, the
expected sum of `225` (E) or `212` (F) independent products in `F_19` is
`~18,225` or `~17,172` (more than 40 standard deviations below `65,536`, wrap
probability `< 2^-200`). Under [the classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md),
a defect of negligible probability on `pk_seed`-expanded keys that requires
uncompressed `expanded_PK` inputs an honest party never produces is rated
`Informational`.

Widen `sum_t0`, `sum_t1`, and `hash_in_GF` to `uint32_t` (or reduce periodically
before `65,535`), replace `__m256i` `+=` in `snova_opt_q_r.c` with explicit SIMD
intrinsics (`_mm256_add_epi32` / widened lanes), and remove the
`#if (SNOVA_r == SNOVA_l)` guard around the `_Static_assert` in
`snova_rect_verify.h:159`.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_15.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-15
```
