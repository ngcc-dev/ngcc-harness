# SQIsign-12 — Informational: Seven latent arithmetic, mask, LLL-unimodularity, matrix-normalization, and point-transport defects in internal helpers and Algorithms 3.10 and 4.99

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Internal helpers and Algorithms 3.10 and 4.99, all levels and trees
Discovery: Moderate
Exploitation: None on terminating honest NIST API paths: all seven defects are confirmed by direct Reference p324_3 calls (with controls) but unreached in normal keygen, sign, and verify
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (Items 1, 3, and +/-16384 Item 5 sharpening); @TheNullumProject (Items 2 and 7, upstream SQISign/the-sqisign#27); Freeman Slaughter, with AI assistance (Items 4, 5, and 6)
Date: 2026-12-31

## Defects

Seven confirmed implementation and pseudocode defects affect internal helpers
shared across all three trees (`Reference_Implementation`, `broadwell`, and
`arm64`) and security levels (`p324_3`, `p500_27`, and `p664_17`), without
altering terminating honest top-level `crypto_sign_*` behavior on current call
paths:

1. **Dead `-2^(bitlen - 1)` boundary check in `normalise`
   (`mp.c:108-130`).**
   Definition 4.1.1 ([Section 4.1.2](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf), physical page 28)
   requires `|a| < 2^(b - 1)` for `b = a->bitlen`, and `normalise` documents
   *"if a is equal to `-2^(bitlen-1)`, a is set to zero."* Its scan writes
   `int i = 0; while (i < n - 1 && !a->limbs[i]) ++i; if (i == n) { ... }`.
   Because the loop stops at `n - 1` and never checks `a->limbs[n - 1]`,
   `if (i == n)` is unreachable dead code. Shrinking `-2^(b - 1)` to bound `b`
   via `ibz_set_bound` leaves `-2^(b - 1)` intact, on which `ibz_abs` and
   `ibz_neg` overflow back to `-2^(b - 1) < 0` (also reached under fault
   injection at [SQIsign-17](/nist/reports/SQIsign-17.html) Site 3, where `deg_odd = 0` turns
   `+2^RESPONSE_BITS` into `-2^RESPONSE_BITS`).
2. **Operator typo (`*` for `&`) in `ec_is_equal`
   (`ec.c:120-138`;
   upstream [`SQISign/the-sqisign#27`](https://github.com/SQISign/the-sqisign/issues/27)).**
   `ec_is_equal` documents `Returns 0xFFFFFFFF (true) if P=Q, 0 (false) otherwise`,
   matching the `0xFFFFFFFF` constant-time mask convention of `fp_is_equal`,
   `fp2_is_equal`, and `ec_is_zero`. Line 137 computes
   `(l_zero & r_zero) | (~l_zero & ~r_zero * lr_equal)` (`*` instead of `&`).
   Because `0xFFFFFFFFu * 0xFFFFFFFFu == 1u` modulo `2^32`, `ec_is_equal`
   returns `0x00000001` for every pair of equal finite points and `0xFFFFFFFF`
   only when both points are the point at infinity `O`.
3. **Untransported / mismatched point normalization in Algorithm 4.99 and
   `ec_normalize_montgomery`
   (`normalize.c:124-137`,
   `isog.c:130`).**
   In [Algorithm 4.99](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (`TwoIsogenyChain`, physical page 62),
   Line 24 evaluates `pts` onto the un-normalized codomain of the last
   4-isogeny, and Line 26 sets `(A'_{24} : C'_{24}) <- NormalizeMontgomery(Q)` —
   assigning an `(A_max : 1)` curve to an `(A_24 : C_24)` variable and
   returning `pts` without applying the normalizing curve isomorphism. In C,
   `ec_normalize_montgomery(E, four_torsion, B)` passes the Montgomery 4-torsion
   point `four_torsion` directly as a 1D theta null-point to
   `ec_theta_to_montgomery(E, &M, four_torsion)`: while the six candidate
   Montgomery coefficients match up to permuting indices 0 and 1, `M` is a
   1D-theta-to-Montgomery transform (`c = +/- th_z != 0`, mapping
   `O = (1:0)` to `(M_a : +/- th_z)`) rather than a
   Montgomery curve isomorphism, so `if (B != NULL)` maps `B` off
   `O`-fixing Montgomery coordinates.
4. **Non-canonical output and sign flip on negative inputs in `ibz_div_2exp`
   (`mp.c:994-1008`,
   `mp.c:65-74`,
   `mp.h:230-232`,
   `mp.h:413`).**
   `mp.h:230-232` documents `ibz_div_2exp` as floor division
   `floor(a / 2^exp)` (*"rounding towards NEGATIVE
   INFINITY, not towards zero"*), contradicting `mp.h:413` (`ibz_ct_shift`:
   *"not ibz_div_2exp, which truncates toward zero"*) and `ec.c:434`. Neither
   contract holds on negative inputs: `mp_shiftr` uses unsigned logical
   `x[nwords - 1] >>= shift`, and `ibz_div_2exp` updates `quotient->bitlen`
   without sign-extending or calling `normalise`. High bits of the top active
   limb are left zero, flipping the sign bit: for `a = -1` at `bitlen = 128`
   and `exp = 9`, `ibz_div_2exp` produces `bitlen = 119` with
   `ibz_cmp(q, 0) == +1`, `ibz_is_positive(q) == -1` (true), and
   `ibz_abs(q) == +2^119 - 1`. Active callers avoid negative operands
   (`ec.c:436-439` wraps modulo `2^kbits`; `ideal.c:577-590` halves
   non-negative `quat_ideal_mul_O0` differences, where four
   `assert(ibz_is_positive(...))` lines at `ideal.c:581,582,589,590` are
   commented out). Appending `normalise` alone is insufficient when
   `exp >= a->bitlen - 1` on `a < 0`, because floor division yields `-1`,
   requiring `quotient->bitlen >= 2` and saving/extending the input sign bit
   before shifting.
5. **Non-unimodular sublattice output (`det(Ainv)` in `{+/-128, +/-16384}`)
   in `quat_lll_dual_reduce_ideal` on 67–70-bit norms at `p324_3`
   (`lll.h:60-61`,
   `lll_dim4.c:647-757`,
   `lll_config.h:52`).**
   `lll.h:60-61` specifies `reduced->basis == hnf->basis * Ainv` with
   `det(Ainv) = +-1`. In `lll_dim4.c`, `fp_ldl_init_dual` shifts the initial
   Gram entries `[(2N)^2, (2N)^2, p, p]` right by `FP_D_SHIFT = 134` at
   `p324_3`, quantizing `(2N)^2 >> 134` to single digits (`1..255`) for
   67–70-bit ideal norms. In `ct_minkowski_reduce`, `select_basis` tests only
   linear independence (`det4 != 0` at line 678 rather than `|det4| == 1`),
   admitting index-2 and index-4 `{-1, 0, +1}^4` combinations
   (`det(T)` in `{+/-2, +/-4}`), and `ct_mk_invert_transpose_int` computes
   `V = cof(T) * det(T)` (with `assert(det_U == 1 || det_U == -1)`
   at line 751 stripped under `-DNDEBUG`), whose determinant is
   `det(T)^4 * det(cof(T)) = det(T)^7` in `{+/-128, +/-16384}`.
   Active signing passes `~340`-bit `prod` lattices (`lll_applications.c:66`),
   staying well above the underflow regime.
6. **Omitted `mod 2^e` reduction on zero entries in `ibz_mat_2x2_normalize`
   (`dim2.c:185-210`
   vs [Algorithm 3.10](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) line 6, physical page 20).**
   Algorithm 3.10 (`NormalizeMatrix`) outputs the lexicographically smaller of
   `M` and `-M mod 2^e` with entries in `[0, 2^e)`. When negating `M`,
   `ibz_mat_2x2_normalize` computes `ibz_sub(&mat->m[k][l], &tmp, &mat->m[k][l])`
   for `tmp = 2^e` without reducing modulo `2^e`, turning any `0` entry into
   `2^e` (`ibz_bitsize == e + 1`). If reached in `Sign` (`~3 * 2^-(e+1) <= 2^-197.4`
   on random matrices), Debug builds trip `assert(ibz_bitsize(...) <= f)` at
   `sign.c:178-181`, Release builds at Levels I and V (`8 * RESPONSE_BYTES = 200, 408 > 198, 402`)
   encode `2^e` and fail closed at `verify.c:21`, and Release builds at Level
   III (`8 * 38 = 304 == e`) truncate the low `304` bits back to `0`.
7. **32-bit `int` cast sign-extension and truncation in `ref` `fp_set_small`
   and `fp_mul_small` vs `sat64`
   (`fp.h:23-24`,
   `fp_p324_3_64.inc:544-556`,
   `fp_generic.c:119-139`;
   upstream [`SQISign/the-sqisign#27`](https://github.com/SQISign/the-sqisign/issues/27)).**
   In `ref`, `fp_set_small(fp_t *x, const digit_t val)` accepts a 64-bit
   `digit_t` (and `fp_mul_small` accepts `uint32_t val`), but both cast `val`
   to signed 32-bit `int` before calling `modint(int x, spint *a)`, which sets
   `a[0] = (spint)x`. On 64-bit `ref` builds, values `2^31 <= val < 2^32`
   sign-extend to `2^64 - 2^32 + val` (computing
   `(2^64 - 2^32 + val) mod p` instead of `val mod p`),
   and values `val >= 2^32` in `fp_set_small` truncate high bits
   (`val = 2^32 -> 0`), diverging from `sat64` (`broadwell`/`arm64`), which
   assigns unsigned `uint32_t x` directly into `t.v[0] = x`. Terminating honest
   callers (`basis.c:108,118,385`, `fp_decode_reduce`) stay well below `2^31`.

## Evidence

The reproducer checks physical pages 20, 28, and 62 of the specification (when
`pdftotext` is available) and fourteen pinned source files across all three
trees, builds the unmodified reference `p324_3` library with a small C driver,
and verifies all seven defects alongside passing controls:

- **Item 1:** `ibz_set_bound(-2^63, 64)` leaves `-2^63` non-zero with
  `ibz_abs(-2^63) < 0`, whereas `-(2^63 - 1)` gives `ibz_abs > 0` (control).
- **Item 2:** `ec_is_equal(&P, &P)` on finite points returns `0x00000001`
  instead of `0xFFFFFFFF`, vs `0xFFFFFFFF` on `(O, O)` and
  `0` on distinct points (controls).
- **Item 3:** `ec_normalize_montgomery` with `B != NULL` maps `O = (1:0)`
  to a finite point (`ec_is_zero == 0`), while `E->A` matches Algorithm 4.96
  (control).
- **Item 4:** `ibz_div_2exp(-1, 9)` at `bitlen = 128` flips positive
  (`ibz_cmp(q, 0) == +1`, `ibz_is_positive(q) == -1`, `ibz_abs(q) == 2^119 - 1`),
  whereas `+512 >> 9 == +1` and a sign-preserving floor-division repair gives
  `-1` at both `(bitlen = 128, exp = 9)` and `(bitlen = 2, exp = 5)` (controls).
- **Item 5:** Direct `quat_lll_dual_reduce_ideal` calls on deterministic
  67-bit, 68-bit, and 69-bit prime-norm inert `O_0`-ideals return
  non-unimodular sublattice transforms with `det(Ainv) = +128`,
  `+128`, and `+16384` (all satisfying `reduced.basis == hnf.basis * Ainv`),
  whereas a 160-bit prime-norm ideal returns `det(Ainv) = +1`
  (control).
- **Item 6:** `ibz_mat_2x2_normalize` at `e = 198` on `[[0, 2^197 + 1], [1, 1]]`
  writes `2^198` (`bitsize == 199 > 198`) into entry `(0, 0)`, whereas
  `[[1, 2^197 + 1], [0, 1]]` stays below `2^198` without negating (control).
- **Item 7:** `fp_set_small(&x, 2^31)` and `fp_mul_small(&y, &ONE, 2^31)` both
  encode to `2^64 - 2^31` (`0xffffffff80000000`) instead of `2^31`, and
  `fp_set_small(&x, 2^32)` encodes to `0`, whereas `val = 42` encodes to `42`
  (control).

## Classification and limits

`Informational / Confirmed / Implementation`. All seven bugs are confirmed in
shared internal helpers or specification pseudocode, and none is triggered on
terminating honest NIST API paths. Runtime confirmation is limited to direct
calls into the Reference `p324_3` library; the `p500_27` and `p664_17`
Reference builds and the `broadwell` and `arm64` trees share the cited source
files but were not executed, so their coverage is source-derived. Any caller reusing `ec_is_equal` as a bit
mask, passing negative operands to `ibz_div_2exp`, passing `<= 70`-bit ideals to
`quat_lll_dual_reduce_ideal` on `p324_3`, hitting a zero entry in a negated
`ibz_mat_2x2_normalize` call, passing values `>= 2^31` to `ref`
`fp_set_small` / `fp_mul_small`, or passing `B != NULL` to
`ec_normalize_montgomery` will miscompute.

Repair each helper locally: test `a->limbs[n - 1] == ((digit_t)1 << (b - 1))`
when `i == n - 1` in `normalise`; replace `*` with `&` in `ec_is_equal`; align
`TwoIsogenyChain` and `ec_normalize_montgomery` on a true Montgomery curve
isomorphism (or drop unused point parameters); reconcile `mp.h`'s
`ibz_div_2exp` contract and perform sign-preserving arithmetic shift with
`bitlen >= 2` on negative floor quotients; require `|det4| == 1` (or fall back
to the post-LLL basis when `|det_U| != 1`) in `lll_dim4.c`; mask negated entries
with `ibz_mod2exp(..., e)` in `ibz_mat_2x2_normalize`; and take unsigned
64-bit/32-bit inputs in `ref` `modint` / `fp_set_small` / `fp_mul_small`.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_12.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-12
```
