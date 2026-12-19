# SNOVA-15 — Informational: Optimized odd-characteristic verifiers overflow 16-bit accumulators on Alternatives E and F

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Verification for Table 6 odd-q Alternatives E (`v=40, o=5, q=19, l=5, r=6`) and F (`v=47, o=6, q=19, l=4, r=6`) in `Additional_Implementations/generic/snova_opt_q_r.c`, and Alternative F in `Additional_Implementations/AVX2` and `GFNI` (`rct_verify_oddq.h`); recommended `q = 16` sets and Alternatives A through D are not affected; upstream `SNOVA` `main` (`bad3360841`) dropped the odd-q parameter sets and the AVX2/GFNI `rct` core, while the frozen Round 3 submission remains affected
Discovery: Moderate
Exploitation: Exported `SNOVA_NAMESPACE(verify)` and `snova_verify_digest_pkx` mismatch reference verification on valid high-weight `expanded_PK` and signature field inputs (`uint16_t` sums reach 72,900 on E and 68,688 on F, wrapping modulo 65,536 and carrying +1 across 16-bit lanes via 64-bit `vpaddq` under `USE_AVX2`); moreover, on unmodified honest `pk_seed`-expanded keys, a keyless crafted signature deterministically drives stage-2 `sum_t1` to 72,900 (E) and 68,688 (F), corrupting internal `hash_in_GF` and firing UBSan `implicit-integer-truncation`, though all backends still return Reject (`-1`) so no honest-key verdict split is shown
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; honest-`pk_seed` crafted-signature stage-2 overflow trigger by Bhabani Sankar Das (@007bsd), with AI assistance; related 16-bit AVX2 verifier accumulator overflow in NGCC TSUOV by Bhabani Sankar Das (@007bsd), with AI assistance
Date: 2026-12-19

Extended on 19 December 2026 following Bhabani Sankar Das's report showing that
the 16-bit stage-2 accumulator wrap is deterministically reachable without the
secret key on **honest `pk_seed`-expanded keys** via a crafted signature
(correcting the initial version's statement that overflow requires an
uncompressed `expanded_PK` with `< 2^-200` probability on `pk_seed` keys).
Because the crafted signature is invalid, every verifier still returns Reject
(`-1`), so severity remains `Informational`.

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

### Reachability on honest `pk_seed`-expanded keys

Although random signatures produce stage-1 and stage-2 sums concentrated around
`~17,000–20,000`, the verifier's inputs are chosen by the submitter. For any
honest Alternative E or F public key `pk = pk_seed || P22` expanded through
unmodified `pk_expand` that has at least one invertible `n*l x n*l` public
matrix block `P_{mi}` over `F_19` (a random matrix block over `F_19` is
invertible with probability `prod_{k=1}^{nl} (1 - 19^{-k}) ≈ 0.9445`, so at
least one of the `m1 = 6` or `9` equation blocks is invertible for all but
`~3 × 10^-8` of random E keys and `~5 × 10^-12` of random F keys), pick an
invertible block `P_{mi}`, solve the linear system
`P_{mi} * x = (18, ..., 18)^T` over `F_19` for signature column `b1 = 0`, and
set signature column `b1 = 1` to `18` everywhere. Because `S^0 = I`, stage 1
reduces every entry of `sum_t0[k1][b1=0]` to `18`, so stage-2
`sum_t1[(mi, a1=0), i1=1][b1=0]` accumulates `n * l` identical terms of
`18 * 18 = 324` — crossing `65,535` at the 203rd term
(`203 * 324 = 65,772 -> 236` in `uint16_t`) and reaching the exact theoretical
maximum `72,900` on E (`16` vs wrapped `11` mod `19`) and `68,688` on F (`3` vs
wrapped `17` mod `19`) without needing the secret key or modifying
`expanded_PK`.

## Evidence

The reproducer checks pinned SHA-256 digests and static-assertion guards,
compiles `Additional_Implementations/generic` (`snova_ref.c`, scalar
`snova_opt_q_r.c` with `-DUSE_AVX2=0`, AVX2 `snova_opt_q_r.c` with
`-mavx2 -DUSE_AVX2=1`, clang UBSan `-fsanitize=undefined,implicit-integer-truncation`,
and a `uint32_t`-widened control) on Alternatives E and F, plus
`Additional_Implementations/AVX2` (`ARCH=ref` and `ARCH=x86_avx2`) on
Alternative F:

- **Valid high-weight `expanded_PK` verdict split (E and F):**
  Constructing a valid `(pkx, sig, digest)` tuple with all field entries in
  `{0, ..., 18}` (high-weight `P11, P12, P21 = 18`, `X_vinegar = 18`, and `P22`
  solved linearly over `F_19` so `P*(X) == signed_gf`) produces `sum_t0` lane
  totals up to `72,090..72,900` on E and `67,800..68,688` on F. On both E and
  F, unmodified `snova_ref.c` `SNOVA_NAMESPACE(verify)` returns `0` (`Accept`),
  while unmodified `snova_opt_q_r.c` returns `-1` (`Reject`) in both scalar and
  AVX2 builds (with `vpaddq` confirmed in disassembly and distinct wrapped
  outputs). On Alternative F in `Additional_Implementations/AVX2`, unmodified
  `snova_verify_digest_pkx` accepts (`0`) under `ARCH=ref` and rejects (`-1`)
  under `ARCH=x86_avx2`.
- **Keyless crafted-signature overflow on unmodified honest `pk_seed` keys (E and F):**
  Tested on one sampled honest seed-expanded key per set (finding an invertible
  `P_{mi}` block on the first block `mi = 0`), solving `P_{mi} * x = 18` for
  column 0 and setting column 1 to `18` reaches exact stage-2 sums `72,900` (E)
  and `68,688` (F), versus `~16,000–19,000` on honest and random signatures. Under clang 21
  UBSan `implicit-integer-truncation`, unmodified `snova_opt_q_r.c` fires
  `snova_opt_q_r.c:1492: runtime error: implicit conversion from type 'int' of value 65772 ... to type 'uint16_t' ... changed the value to 236`
  on both E and F (silent on honest/random signatures and on the `uint32_t`
  control). Internal `hash_in_GF` diverges from reference across nearly all
  entries on the crafted signature (`~142/150` on E and `~138–141/144` on F in
  both `generic` scalar/AVX2 and `Additional_Implementations/AVX2`
  `ARCH=x86_avx2`), while matching identically (`0` diffs) on random signatures
  and under the `uint32_t`-widened control. Every backend returns `-1`
  (`Reject`) on the invalid crafted signature.
- **Controls:** honest random-seed signatures verify (`0`) across all builds,
  and the `uint32_t`-widened `snova_opt_q_r.c` copy accepts (`0`) the
  high-weight valid tuples on E and F, matches `snova_ref.c`'s `hash_in_GF` on
  the honest-key crafted signatures (`0` diffs, `0` UBSan reports), and rejects
  (`-1`) 1-bit-corrupted digests.

## Classification and limits

Informational / Confirmed / Implementation:

- Both `SNOVA_NAMESPACE(verify)` (`snova.h:234`) and `snova_verify_digest_pkx`
  (`snova.h:43`) are exported public functions that deterministically disagree
  with reference verification on valid high-weight `expanded_PK` inputs, and
  any party without the secret key can deterministically trigger the 16-bit
  stage-2 accumulator wrap on any honest `pk_seed`-expanded Alternative E or F
  key.
- However, only Table 6 odd-`q` alternatives are affected (not the nine
  recommended `q = 16` sets), and on honest `pk_seed`-expanded keys the
  keyless crafted signature is invalid so every backend still returns Reject
  (`-1`). Producing a keyless Accept/Reject verdict split on an honest
  `pk_seed` key would require solving the SNOVA MQ system under the overflow
  linear constraints, and a key-owner verdict split was not attempted. Under
  [the classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), an internal arithmetic
  wrap with no verdict or interoperability divergence on honest-key API calls
  remains rated `Informational`.
- **Upstream status:** upstream `SNOVA` `main` (`bad3360841`) dropped the
  odd-`q` parameter sets (`src/snova_opt.c` is `GF(16)`-only) and removed the
  Round 3 AVX2/GFNI `rct` core, while the frozen NIST On-Ramp Round 3
  submission archive remains affected.

Widen `sum_t0`, `sum_t1`, and `hash_in_GF` to `uint32_t` (or reduce every
`<= 202` products before `65,535`), replace `__m256i` `+=` in `snova_opt_q_r.c`
with explicit widened SIMD intrinsics, remove the `#if (SNOVA_r == SNOVA_l)`
guard around `_Static_assert` in `snova_rect_verify.h:159`, and add the
honest-key crafted signature (`col1 = q - 1`, `P_0 * col0 = q - 1`) as a
regression vector.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_15.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-15
```
