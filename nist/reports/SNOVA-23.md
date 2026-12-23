# SNOVA-23 — Informational: Non-default -DSYMMETRIC builds over-read the public-key stack buffer in expand_public under FIXED_ABQ=1

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Non-default `-DSYMMETRIC` builds (with Round 3 default `FIXED_ABQ=1`) of `Additional_Implementations/generic/{snova.h,snova_ref.c,snova_opt_q_r.c,snova_opt_q_s.c}` (`snova_opt_q_{r,s}.c:400-402`) across all six odd-`q` Table 6 alternatives where §1.6 permits symmetric mode, and of `Reference_Implementation/*/snova_ref.c:483-485` and `snova.h:153` (all 18 `q = 16` directories, byte-identical; `-DSYMMETRIC` is unsupported for even `q` under §1.6 but still compiles and overflows); default asymmetric builds (all recommended Table 5 and Table 6 parameter sets), `Optimized_Implementation/` (`q=16` only), and `Additional_Implementations/{AVX2,GFNI}` are unaffected
Discovery: Trivial
Exploitation: Deterministic AddressSanitizer `stack-buffer-overflow` (out-of-bounds read past `pk_gf[NUM_GEN_PUB_GF]`) in `expand_public` during key generation, secret-key expansion, and verification whenever compiled with non-default `-DSYMMETRIC` and default `FIXED_ABQ=1` (`4/4` on odd-`q` Alt-A and Alt-B in both `REF` and `OPT`, plus `Reference_Implementation/SNOVA_I_K`, where `q = 16` `-DSYMMETRIC` is unsupported under §1.6 yet compiles and overflows); unreachable in any default or recommended asymmetric build
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

## Defect

In Round 3 SNOVA, specification §1.6 (p. 13) permits symmetric public matrices
only when the field characteristic is odd (`q` odd) and explicitly states they
are not recommended pending additional cryptanalysis; §1.9.1–§1.9.2 (pp.
28–30) specify asymmetric public matrices for all Table 5 and Table 6 sets,
`-DSYMMETRIC` is not enabled by any shipped Makefile target, and `FIXED_ABQ`
defaults to `1`
(`snova.h:38` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova.h#L38`)).
Accordingly, `-DSYMMETRIC` on `Reference_Implementation` (`q = 16` only) is an
unsupported build flag under §1.6, although it still compiles without error and
triggers the identical over-read under AddressSanitizer. When `-DSYMMETRIC` is
supplied alongside default `FIXED_ABQ=1`,
`snova.h:151-159` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova.h#L151`)
rightly omits the ABQ segment from `NUM_GEN_PUB_GF`:

```c
#ifdef SYMMETRIC
#if FIXED_ABQ
#define NUM_GEN_PUB_GF (SNOVA_m1 * (SNOVA_v * (SNOVA_v + 1) / 2 + SNOVA_v * SNOVA_o) * SNOVA_l2)
#else
#define NUM_GEN_PUB_GF                                                         \
    (SNOVA_m1 * (SNOVA_v * (SNOVA_v + 1) / 2 + SNOVA_v * SNOVA_o) * SNOVA_l2 + \
     (SNOVA_o * SNOVA_alpha) * (SNOVA_r2 + SNOVA_lr) + 2 * SNOVA_o * SNOVA_alpha * SNOVA_l)
#endif
```

However, `expand_public` allocates `gf_t pk_gf[NUM_GEN_PUB_GF]` on the stack,
advances `curval` through the symmetric `P11` and `P12` entries, and then
**unconditionally** copies the full ABQ region past the end of `pk_gf` without
a `#if !FIXED_ABQ` guard in three byte-pinned source locations:

- `Reference_Implementation/*/snova_ref.c:483-485` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L483`)
  (byte-identical across all 18 `Reference_Implementation` directories and
  `Additional_Implementations/generic/snova_ref.c`),
- `Additional_Implementations/generic/snova_opt_q_r.c:400-402` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_q_r.c#L400`)
  (odd-`q` `r != l` optimized path, e.g., Alternatives A, C, D, E, F), and
- `Additional_Implementations/generic/snova_opt_q_s.c:400-402` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_q_s.c#L400`)
  (odd-`q` `r == l` optimized path, e.g., Alternative B):

```c
for (int idx = 0; idx < SNOVA_o * SNOVA_alpha * (SNOVA_r2 + SNOVA_lr + 2 * SNOVA_l); idx++) {
    abq[idx] = curval[idx];
}
```

By direct contrast, the symmetric branch of `pk_expand` in
`snova_opt_q_r.c:1266-1271` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_q_r.c#L1266`)
and
`snova_opt_q_s.c:1377-1382` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_q_s.c#L1377`)
already wraps the identical copy loop in `#if !FIXED_ABQ ... #endif`, showing
that the omission in `expand_public` is a straightforward oversight.

After unpacking the `m1` symmetric `P11` and `P12` matrices, `curval` sits at
offset `m1 * (v * l * (l + 1) / 2 + v * (v - 1) / 2 * l^2 + v * o * l^2)`,
leaving only `m1 * v * l * (l - 1) / 2` bytes of diagonal slack inside
`pk_gf[NUM_GEN_PUB_GF]`. Copying `o * alpha * (r^2 + l * r + 2 * l)` bytes
from `curval` over-reads `pk_gf` by:

- `+3,990` to `+13,560` bytes across all six odd-`q` Table 6 alternatives where
  §1.6 allows symmetric mode (`Alt-B`: `+3,990` B, `pk_gf` = `41,040` B,
  `curval` at `40,230`, copies `4,800` B; `Alt-A`: `+8,982` B, `pk_gf` =
  `38,880` B, `curval` at `38,070`, copies `9,792` B; `Alt-C`: `+10,602` B;
  `Alt-D`: `+10,644` B; `Alt-F`: `+12,150` B; `Alt-E`: `+13,560` B),
- `+3,990` (`SNOVA_I_S`) to `+23,136` (`SNOVA_V_K`) bytes across all nine
  recommended Table 5 `q = 16` sets (unsupported under §1.6, e.g., `SNOVA_I_K`:
  `+14,106` B, `pk_gf` = `41,760` B, `curval` at `40,890`, copies `14,976` B),
- and `+500` to `+9,900` bytes across six of the seven `q = 16` Table 6
  alternatives (likewise unsupported under §1.6: `q16-III-l2` `+500` B,
  `q16-I-l2` `+782` B, `q16-I-smallsig` `+5,550` B, `q16-III-l4` `+6,762` B,
  `q16-III-l5` `+7,320` B, `q16-I-smallpk` `+9,900` B), giving a full range of
  `+500` to `+23,136` bytes across 21 of the 22 Table 5/6 parameter sets
  (`q16-V-l2` is the sole parameter set whose `3,432`-byte diagonal slack
  exceeds its `3,168`-byte ABQ size, `-264` B).

The destination buffer `P_matrix[NUM_PUB_GF]` includes space for `abq`, so the
fault is a stack buffer **over-read** of `pk_gf` (writing adjacent stack bytes
into an unused `abq` tail that `FIXED_ABQ=1` subsequently ignores).

## Evidence

`SNOVA/reproduce_snova_23.py` pins `snova.h` and `snova_ref.c` across all 18
`Reference_Implementation` directories and `Additional_Implementations/generic`,
plus `generic/snova_opt_q_r.c`, `generic/snova_opt_q_s.c`, and
`generic/snova_opt.c`, and builds unmodified and control binaries with
`gcc -O1 -g -fsanitize=address` in a temporary directory:

| Target & backend | Over-read past `pk_gf` | Unmodified `-DSYMMETRIC` (`FIXED_ABQ=1`) | Default asymmetric control (no `-DSYMMETRIC`) | Repaired `#if !FIXED_ABQ` control (`-DSYMMETRIC`) |
|---|---:|---|---|---|
| `Alt-A` `REF` (`snova_ref.c`) | `+8,982` B | **`AddressSanitizer: stack-buffer-overflow`** (`READ of size 1` in `expand_public`, `rc=1`) | Clean (`rc=0`, full keygen/sign/verify) | Clean (`rc=0`, full keygen/sign/verify) |
| `Alt-A` `OPT` (`snova_opt_q_r.c`) | `+8,982` B | **`AddressSanitizer: stack-buffer-overflow`** (`READ of size 1` in `expand_public`, `rc=1`) | Clean (`rc=0`, full keygen/sign/verify) | Clean (`rc=0`, full keygen/sign/verify) |
| `Alt-B` `REF` (`snova_ref.c`) | `+3,990` B | **`AddressSanitizer: stack-buffer-overflow`** (`READ of size 1` in `expand_public`, `rc=1`) | Clean (`rc=0`, full keygen/sign/verify) | Clean (`rc=0`, full keygen/sign/verify) |
| `Alt-B` `OPT` (`snova_opt_q_s.c`) | `+3,990` B | **`AddressSanitizer: stack-buffer-overflow`** (`READ of size 1` in `expand_public`, `rc=1`) | Clean (`rc=0`, full keygen/sign/verify) | Clean (`rc=0`, full keygen/sign/verify) |
| `Reference` `SNOVA_I_K` (`snova_ref.c`) | `+14,106` B | **`AddressSanitizer: stack-buffer-overflow`** (`READ of size 1` in `expand_public`, `rc=1`) | Clean (`rc=0`, full keygen/sign/verify) | Clean (`rc=0`, zero ASan errors across keygen/sk_expand/sign/pk_expand) |

## Classification and limits

Informational / Confirmed / Implementation under the classification policy:

- Reaching the defect requires compiling with the non-default, explicitly
  unrecommended `-DSYMMETRIC` macro (which specification §1.6 further restricts
  to odd `q`, making `Reference_Implementation` `q = 16` `-DSYMMETRIC` an
  unsupported build flag, though it still compiles and overflows under ASan;
  all 18 default `Reference_Implementation` builds, all 18
  `Optimized_Implementation` builds, all 36 `AVX2`/`GFNI` builds, and default
  `generic` builds are asymmetric and unaffected).
- Because `FIXED_ABQ=1` ignores the `abq` tail written into `P_matrix`, the
  over-read does not leak stack contents into public keys or signatures; under
  memory-safe builds or AddressSanitizer it deterministically aborts in
  `expand_public`.

## Remediation

Wrap the `abq[idx] = curval[idx]` loop in `#if !FIXED_ABQ ... #endif` in
`snova_ref.c:483-485` (across all 18 `Reference_Implementation` directories and
`Additional_Implementations/generic`), `generic/snova_opt_q_r.c:400-402`, and
`generic/snova_opt_q_s.c:400-402`, matching the existing `#if !FIXED_ABQ` guard
in `pk_expand` (`snova_opt_q_r.c:1266`, `snova_opt_q_s.c:1377`).

## Reproduction

```sh
python3 SNOVA/reproduce_snova_23.py
```

Requires Python 3 and GCC with AddressSanitizer (`-fsanitize=address`). Builds
strictly inside a temporary directory and leaves the submitted source tree
untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-23
```
