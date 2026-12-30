# MAYO-13 — Low: Generic signing backend leaves vinegar-determining P1^T V^T and (P1 + P1^T) V^T products unwiped on the stack

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All five C trees with generic ref/opt arithmetic across MAYO-1/2/3/5; default AVX2/GFNI/NEON vector builds excluded
Discovery: Moderate
Exploitation: In-process dead-stack disclosure witness: blind O recovery and fresh-message forgery through compact crypto_sign (rank-dependent minima: 1 MAYO-1 or 3 MAYO-2 signatures)
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance; independent verification, blind dead-stack oil-matrix recovery and fresh-forgery witnesses, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

Bhabani Sankar Das (`@007bsd`) reported that the generic C arithmetic backend
leaves its temporary stack arrays `Pv` and `Pt` unwiped after signing in
`compute_M_and_VPV_implicit` (compact-key signing) and `compute_M_and_VPV`
(expanded-key signing), and noted the post-submission upstream repair in
[`PQCMayo/MAYO-C` commit `ddd28a41fd`](https://github.com/PQCMayo/MAYO-C/commit/ddd28a41fdf3a203eb317b5f3889f5f5b4d3dd67).
Independent verification against the pinned On-Ramp Round 3 MAYO package pins
the relevant sources across all five submitted C trees and confirms the defect
whenever generic `ref`/`opt` arithmetic is selected: this is the default in
`Reference_Implementation` and `Optimized_Implementation`, and a supported
alternative in the additional AVX2/GFNI/NEON trees. Their default vector
backends use a separate wiped path. The witness reproduces dead-stack residue
on `MAYO_1` and `MAYO_2` where the compiler stack layout retains the arrays,
and demonstrates **end-to-end blind dead-stack secret oil-matrix `O` recovery
and fresh-message forgery through compact `crypto_sign`**, with `sk` wiped
before recovery, from full-rank-dependent minima of **1 signature** on `MAYO_1`
and **3 signatures** on `MAYO_2` in both Reference and Optimized builds. This
is a fresh-message forgery under an additional in-process stack-disclosure
model, not a black-box EUF-CMA break. Expanded-key residue is layout-dependent:
Reference `MAYO_2` overwrites the targeted ESK array, so no ESK recovery is
claimed for that configuration.

## Defect

In `src/CMakeLists.txt`
(byte-identical across all five submitted C trees: `Reference_Implementation`,
`Optimized_Implementation`, and `Additional_Implementations/{AVX2,GFNI,NEON}`),
both `MAYO_BUILD_TYPE=ref` (the default in
`Reference_Implementation/.cmake/target.cmake:29`, with
`ENABLE_PARAMS_DYNAMIC=ON`) and `MAYO_BUILD_TYPE=opt` (the default in
`Optimized_Implementation/.cmake/target.cmake:29`, with fixed `MAYO_VARIANT`)
select `src/generic` and take the non-`MAYO_HAVE_MULTAB_SIGN` branch of
`m_calculate_M_and_VPV`. The additional AVX2/GFNI/NEON trees also accept
`MAYO_BUILD_TYPE=ref` or `opt` and then take this same generic path; their
default `avx2`/`gfni`/`neon` selections do not. The generic branch is in
`src/arithmetic.h`,
called on every signing attempt from `sign_signature_internal`
(`src/mayo.c:505`):

**Compact-key signing (`use_l == 0`: `crypto_sign`, `crypto_sign_signature`,
`mayo_sign`, and `mayo_sign_signature`):**
`m_calculate_M_and_VPV` calls `compute_M_and_VPV_implicit` in
`src/generic/generic_arithmetic.h`,
which allocates two large local `m`-vector arrays on the stack, builds
`P1 * V^T` and `P1^T * V^T` in a single pass over upper-triangular `P1`,
folds public `lambda` into column `0` of `Pv`, XORs `Pv ^= Pt` to form
`(P1 + P1^T) * V^T`, and returns without clearing either buffer:

```c
uint64_t Pv[V_MAX * K_MAX * M_VEC_LIMBS_MAX] = {0}; // P1 * V^t
uint64_t Pt[V_MAX * K_MAX * M_VEC_LIMBS_MAX] = {0}; // P1^t * V^t
...
for (int i = 0; i < param_v * param_k * m_vec_limbs; i++) {
    Pv[i] ^= Pt[i];
}

Wt_times_O(p, Pv, O, M);                                                     // M = V * (P1 + P1^t) * O
mul_add_mat_x_m_mat(m_vec_limbs, Vdec, P2, M, param_k, param_v, param_o);    // M += V * P2
```

Each buffer occupies `32,000` B on fixed `MAYO_1`, `11,680` B on fixed
`MAYO_2`, and `122,688` B under `ENABLE_PARAMS_DYNAMIC`.

**Expanded-key signing (`use_l == 1`: `mayo_sign_esk` and
`mayo_sign_signature_esk`):**
`m_calculate_M_and_VPV` calls `compute_M_and_VPV` in
`src/generic/generic_arithmetic.h:251-265`,
which allocates `uint64_t Pv[V_MAX * K_MAX * M_VEC_LIMBS_MAX] = {0};`
(`line 262`), populates `Pv = P1 * V^T`, and returns without clearing `Pv`.

`src/generic/generic_arithmetic.h` contains zero `mayo_secure_clear` calls. By
contrast, the surrounding code explicitly intends post-signing stack zeroization:
`sign_signature_internal`
(`src/mayo.c:549-554`)
wipes `V`, `Vdec`, `A`, `r`, `tmp`, and `Mtmp` (while also omitting `y` at line
`417`, `x` at line `421`, and `compute_rhs`'s `temp` at line `62`),
`mayo_sign_signature` (`src/mayo.c:578`) wipes its temporary `sk_t sk` in a
shallower caller frame that never reaches `sign_signature_internal`'s deeper
stack region, and all three `MAYO_HAVE_MULTAB_SIGN` vector backends (`AVX2`,
`GFNI`, and `NEON`) compute the same intermediate product in `VKtmp` and wipe
`VKtmp`, `O_multabs`, and `V_multabs` at
`src/arithmetic.h:309-311`.

### Blind oil-matrix recovery from dead-stack residue

Because `P1` is publicly expanded via `AES-128-CTR(seed_pk)` from `cpk[0..16)`
and `lambda` is publicly derived from `SHAKE256(M_digest || salt)` and
`AES-128-ECB` (`src/mayo.c:267-299`), every `m`-vector stored in `Pv` and `Pt`
on the final (successful) signing attempt is a **known public `GF(16)` linear
map** applied to the secret vinegar column `v_j in GF(16)^v` (`v = n - o`):

- In `Pv` (`compute_M_and_VPV_implicit`), entry `(r, j)` (`0 <= r < v`,
  `0 <= j < k`) holds
  `Pv[r, j] = sum_{c != r} (P1[min(r, c), max(r, c)]) * v_j[c]` (XORed with
  public `lambda[r]` when `j = 0`). Because `P1 + P1^T` is symmetric with zero
  diagonal, **every** row `r` mixes `v - 1` of the `v` coordinates of `v_j` into
  `m` equations over `GF(16)`. Stacking **any two** surviving rows `(r_1, r_2)`
  gives `2m` linear equations in `v` unknowns (`160` equations in `80` unknowns
  with `80` `GF(16)` = `320`-bit parity checks on `MAYO_1`; `128` equations in
  `73` unknowns with `55` `GF(16)` = `220`-bit parity checks on `MAYO_2`).
- In `Pt` (`compute_M_and_VPV_implicit`), entry `(c, j)` holds
  `Pt[c, j] = sum_{r <= c} P1[r, c] * v_j[r]`, so trailing rows `(v - 2, v - 1)`
  likewise give `2m` equations in all `v` unknowns. (On the expanded-key path,
  `Pv = P1 * V^T` is upper-triangular in `v_j`, so surviving rows
  `[r_0 .. v - 2]` directly determine the trailing `v - r_0` coordinates of each
  `v_j` and the corresponding trailing `v - r_0` rows of `O`.)

An observer who obtains a post-return snapshot of the dead stack alongside the
public tuple `(cpk, M, sig)`—with **no knowledge of compiler stack offsets or
`seed_sk`**—precomputes the row-reduced left inverse and `2m - v` parity-check
rows of the public `2m x v` two-row matrix, scans 8-byte-aligned dead-stack
offsets at row stride `k * (m / 2)` bytes (`400` B on `MAYO_1`, `160` B on
`MAYO_2`), and recovers all `k` vinegar vectors `v_0, ..., v_{k-1}` once the
`320`-bit (`MAYO_1`) or `220`-bit (`MAYO_2`) parity filter matches. By
[MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf) Algorithm 7 (physical page 15, line 49), each
signature block satisfies `s_j = (v_j + O x_j) || x_j`, so subtracting recovered
`v_j` from `s_j[0..v)` yields `O x_j` at the known public oil vector
`x_j = s_j[v..n) in GF(16)^o`:

- On **`MAYO_1`** (`n = 88, m = 80, o = 8, v = 80, k = 10`), **1 signature**
  can yield `k = 10 > o = 8` linear columns, recovering `100%` of the `80 x 8`
  secret oil matrix `O` (`640` `GF(16)` nibbles = `320` B) whenever the public
  `8 x 10` matrix `X = [x_0 | ... | x_9]` has full row rank `8`. Under an
  independent-uniform public-`x` model, that rank probability is approximately
  `99.974%`; more signatures are needed if the matrix is rank-deficient.
- On **`MAYO_2`** (`n = 86, m = 64, o = 13, v = 73, k = 5`), **3 signatures**
  can yield `3 * 5 = 15 > o = 13` columns, recovering `100%` of the `73 x 13`
  secret oil matrix `O` (`949` `GF(16)` nibbles) when the public `13 x 15`
  matrix has full row rank `13` (approximately `99.974%` under the same model).
- On **`MAYO_3`** (`o = 10, k = 11`) and **`MAYO_5`** (`o = 12, k = 12`), one
  signature can suffice only when the public oil-vector matrix has full row
  rank; the corresponding independent-uniform probabilities are approximately
  `99.583%` and `93.359%`. Additional signatures are required otherwise. These
  are source-derived rank conditions, not executed `MAYO_3`/`MAYO_5` recovery
  witnesses.

Combining recovered `O` with public `(P1, P2) = Expand(seed_pk)` materializes
`L = (P1 + P1^T) O + P2` and forms a complete functional signing key `esk`
capable of forging valid signatures on arbitrary messages without `seed_sk`.

## Evidence

[`reproduce_mayo_13.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MAYO/reproduce_mayo_13.py) pins `MAYO-spec.pdf` (SHA-256 and
`pdftotext` anchors on physical pages 15 and 21), pins
`src/generic/generic_arithmetic.h`, `src/arithmetic.h`, `src/mayo.c`,
`src/CMakeLists.txt`, and `.cmake/target.cmake` across all five submitted C
trees, and compiles nine test binaries in a temporary directory with shipped
optimization flags (`-O3 -funroll-loops -fvisibility=hidden
-fno-strict-aliasing`), not the default CMake `-march=native` flags. Each
signing call runs on a dedicated 4 MiB `pthread` stack prefilled with `0xA5`.
For the recovery step, `sk`, `esk`, and the saved seed are wiped with
`mayo_secure_clear`, and the recovery routine receives only public values and
dead-stack snapshots. Ground-truth `O` and vinegar buffers remain live in the
same process solely for post-hoc scoring; therefore this is not a
separate-process attacker demonstration.

| Build configuration (`x86-64` GCC `-O3`) | Compact `Pt` (`min/col`) | Compact `Pv` cols `1..k-1` (`min/col`) | Compact `Pv` col `0` (`^ lambda`) | ESK `P1 * V^T` (full rows) | Blind `O` recovery (`crypto_sign`) | Fresh forgery (`crypto_sign_open`) |
|---|---:|---:|---:|---:|---:|---:|
| `Reference` `MAYO_1` (1 sig) | `224 / 800` (`22/80`) | `705 / 720` (`78/80`) | `78 / 80` | `223 / 799` (`21`) | `640 / 640` nibbles (`100%`) | `0` (PASS) |
| `Optimized` `MAYO_1` (1 sig) | `640 / 800` (`64/80`) | `710 / 720` (`78/80`) | `78 / 80` | `639 / 799` (`63`) | `640 / 640` nibbles (`100%`) | `0` (PASS) |
| `Reference` `MAYO_2` (3 sigs) | `0 / 364` (`0/73`) | `276 / 292` (`69/73`) | `68 / 73` | `0 / 365` (`0`) | `949 / 949` nibbles (`100%`) | `0` (PASS) |
| `Optimized` `MAYO_2` (3 sigs) | `205 / 364` (`41/73`) | `288 / 292` (`72/73`) | `72 / 73` | `205 / 365` (`41`) | `949 / 949` nibbles (`100%`) | `0` (PASS) |
| `AVX2` vector control `MAYO_1` (when host AVX2 is available) | `0 / 800` (`0/80`) | `0 / 720` (`0/80`) | `0 / 80` | `0 / 799` (`0`) | `0` targeted generic-residue matches | n/a |
| Repaired `mayo_secure_clear` (`REF` & `OPT`, `MAYO_1` & `MAYO_2`, 4 builds) | `0` | `0` | `0` | `0` (`0`) | `0` (`0` hits) | n/a |

(On `Reference` `MAYO_2`, `ENABLE_PARAMS_DYNAMIC` sizes `Pt` and ESK `Pv` to
`122,688` B while `MAYO_2` populates only the leading `11,680` B, which
subsequent `compute_A` / `EF` frames overwrite; compact-key `Pv` sits `122,688` B
deeper in the frame and retains `69 / 73` full rows.) Across every build, `1,000`
pseudo-random `m/2`-byte control vectors match `0 / 1,000`, the `0xA5`
prefill-only stack produces `0` blind-scanner hits, and all four repaired builds
produce a SHAKE256 digest identical to their unmodified counterparts over the
public key, every compact-key signature, and the ESK signature (including
lengths). The AVX2 row means zero matches for the targeted generic-residue
witnesses, not a universal clean-stack proof; it is SKIP when AVX2 is unavailable.

## Classification and limits

Low / Confirmed / Implementation under the classification policy. Unwiped
post-return stack residue of vinegar-determining `m`-vectors requires a separate
in-process memory-disclosure primitive or uninitialized stack read in the
signer's address space, matching the `Low` memory-residue precedent of
[UOV-8](/nist/reports/UOV-8.html), [FAEST-8](/nist/reports/FAEST-8.html),
[FAEST-10](/nist/reports/FAEST-10.html), [MQOM-19](/nist/reports/MQOM-19.html),
[QR-UOV-5](/nist/reports/QR-UOV-5.html), [SDitH-10](/nist/reports/SDitH-10.html), and
[SNOVA-16](/nist/reports/SNOVA-16.html) (and contrasting with [MAYO-4](/nist/reports/MAYO-4.html),
which reaches the same algebraic vinegar-to-oil reduction under a simulated
fault model).

All five C trees are source-pinned across all four parameter sets, but runtime
dead-stack census, blind compact-`crypto_sign` `O` recovery, and fresh-forgery
execution were run only on Reference/Optimized `MAYO_1` and `MAYO_2` under
x86-64 host GCC `-O3` with custom flags. `MAYO_3`/`MAYO_5` recovery and all
additional-tree generic `ref`/`opt` builds are source-derived, not executed.
Default `AVX2` was tested only when host AVX2 was available; `GFNI` and `NEON`
default vector backends share the `VKtmp`-clearing
`MAYO_HAVE_MULTAB_SIGN` path in `src/arithmetic.h:309-311` by source inspection.
The same-process ground-truth scoring buffers and layout-dependent ESK residue
limits are stated above; no separate-process or universal ESK recovery claim is
made.

## Proposed fixes

Upstream [`PQCMayo/MAYO-C` commit `ddd28a41fd`](https://github.com/PQCMayo/MAYO-C/commit/ddd28a41fdf3a203eb317b5f3889f5f5b4d3dd67)
adds `mayo_secure_clear` calls at four sites:

1. `src/generic/generic_arithmetic.h` (`compute_M_and_VPV`):
    `mayo_secure_clear(Pv, sizeof(Pv));` before returning.
2. `src/generic/generic_arithmetic.h` (`compute_M_and_VPV_implicit`):
    `mayo_secure_clear(Pv, sizeof(Pv));` and
    `mayo_secure_clear(Pt, sizeof(Pt));` before returning.
3. `src/mayo.c` (`compute_rhs` and `sign_signature_internal`):
    `mayo_secure_clear(temp, sizeof(temp));` at the end of `compute_rhs`, and
    `mayo_secure_clear(y, sizeof(y));` plus `mayo_secure_clear(x, sizeof(x));`
    at `err:` in `sign_signature_internal`.

Applying these `mayo_secure_clear` calls to a temporary copy of the pinned
On-Ramp Round 3 sources in `reproduce_mayo_13.py` reduced all measured `Pt`,
`Pv`, and ESK `P1 * V^T` dead-stack counts and blind recovery hits to `0` across
`Reference_Implementation` and `Optimized_Implementation` (`MAYO_1` and
`MAYO_2`) while preserving the public key, every compact-key signature, and the
ESK signature byte-for-byte; this local wipe control does not evaluate the
revised upstream repository as a whole.

## Reproduction

```sh
python3 MAYO/reproduce_mayo_13.py
```

Requires Python 3, `gcc` with POSIX `pthread_attr_setstack` support, and
`pdftotext` (exits `77` SKIP if any prerequisite is unavailable; exercises
AES-NI in `Optimized_Implementation` and the `AVX2` clean-backend control
automatically when supported by the host CPU). Builds strictly in a temporary
directory and modifies no submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MAYO-13
```
