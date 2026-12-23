# SQIsign-25 — Informational: DivideMinima in qlapoty.c squares fivevec instead of multiplying by (2 +/- i), aborting on high 5-valuation ideals

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: quat_qlapoty_initialize_bounds in src/quaternion/ref/lvlx/qlapoty.c:267-271 (and sole caller dim2id2iso_ideal_to_isogeny_qlapoty in dim2id2iso.c:34-41), byte-identical across Reference_Implementation, broadwell, and arm64 for p324_3, p500_27, and p664_17
Discovery: Moderate
Exploitation: None against adversarial verifier or chosen-message inputs: direct calls to unmodified `quat_qlapoty` on constructed valid ~152-bit odd inert `O_0`-ideals with `v_5(gcd(s_0, t_0)) = h` compute `(2 +/- i)^(2^(h-1))` instead of `(2 +/- i)^h` — still passing `3/3` at `h in {4, 5, 6}` with inflated norms (`5^8`, `5^16`, `5^32`) and failing `4/4` (`ret = 0`) at the exact threshold `h >= 7` (`h in {7, 8, 9, 10}`, triggering fail-closed `abort()` at `dim2id2iso.c:40`); unreachable from verification, and on honest KeyGen/Sign ideals (~2 calls per signature: commitment and `sign.c:327`) hitting `h >= 7` is an unsteerable random event with heuristic probability `O(5^-2h)` (`~2^-32.5` per call at `h = 7`, unknown constant), with no forgery or key recovery
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

## Defect

[Algorithm 4.147](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (`DivideMinima`, physical page 88) handles
the narrow-interval branch ($b - a \le \log_2(N)^2$) of Qlapoty norm-equation
solving when the shortest vector $(s_0, t_0)$ of the 2D kernel lattice $L_i$
has a common factor $5^h \mid \gcd(s_0, t_0)$ with $5^h < \log_2(N)^4$. Lines
6 and 8 multiply the reduced shortest vector and ideal generator by
$(2 + i)^h$ or $(2 - i)^h$ (Gaussian norm $5^h$) so the adjusted vector retains
norm $\lambda_1 / 5^h$.

In `qlapoty.c:267-271` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/qlapoty.c#L267-L271`)
(byte-identical across `Reference_Implementation`, `broadwell`, and `arm64`,
shared by all three security levels), `quat_qlapoty_initialize_bounds` sets
`fivevec` to $2 \pm i$ and then executes:

```c
for (uint32_t i = 1; i < f_and_big_interval[0]; i++) {
    ibz_vec_2_gaussian_mul((ibz_vec_2_t *)&fivevec.coord.v[0],
                           (ibz_vec_2_t *)&fivevec.coord.v[0],
                           (ibz_vec_2_t *)&fivevec.coord.v[0]);
}
```

Passing `fivevec` as **both** multiplicands squares it on every iteration
instead of multiplying by the fixed base $2 \pm i$, computing
$(2 \pm i)^{2^{h-1}}$ of Gaussian norm $5^{2^{h-1}}$ instead of $(2 \pm i)^h$
of norm $5^h$:

- At $h = 1$ (0 iterations) and $h = 2$ (1 iteration, $2^{2-1} = 2$), squaring
  coincidentally agrees with exponentiation.
- At $h = 3, 4, 5, 6$, `fivevec` becomes $(2 \pm i)^4, (2 \pm i)^8, (2 \pm i)^{16}, (2 \pm i)^{32}$
  of inflated norms $5^4 = 625$, $5^8 = 390{,}625$, $5^{16} = 152{,}587{,}890{,}625$,
  and $5^{32}$ (75 bits) instead of $5^3, 5^4, 5^5, 5^6$, yet unmodified
  `quat_qlapoty` still succeeds because $r = \mathrm{nrd}(\alpha_0)/N$ remains
  below $2^e$ (`e = 322` for `p324_3`).
- For $h \ge 7$ (well below the loop cutoff in
  `qlapoty.c:247-252` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/qlapoty.c#L247-L252`),
  which checks `fivef < log_2(N)^4` ($\approx 5.34 \times 10^8$ at ~152-bit `N`
  for `p324_3`, between $5^{12}$ and $5^{13}$) *before* multiplying `fivef` by
  `5` and incrementing `f_and_big_interval[0]`, matching Algorithm 4.147 line 2
  and therefore permitting **$h \le 13$**), $5^{2^{h-1}}$ grows doubly
  exponentially ($149, 298, 595, 1189$ bits at $h = 7, 8, 9, 10$), multiplying
  `gen` and $\alpha_0$ so that $r = \mathrm{nrd}(\alpha_0)/N$ exceeds $2^e$. In
  `quat_qlapoty_loop_two`, `bound = floor(sqrt(2^e / r))` becomes `0`, the loop
  exits with `found = 0`, `quat_qlapoty` returns `0`, and its sole caller
  `dim2id2iso_ideal_to_isogeny_qlapoty` calls `abort()` at
  `dim2id2iso.c:40` (`SQIsign/submission/SQIsign/Reference_Implementation/src/id2iso/ref/lvlx/dim2id2iso.c#L38-L41`).

## Evidence

The standalone reproducer pins [SQIsign-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (Algorithm
4.147, physical page 88), `qlapoty.c`, and `dim2id2iso.c` across all three
trees, compiles both unmodified `p324_3` and a temporary copy with a saved
`fivebase = 2 +/- i` base-multiplication fix, and constructs valid ~152-bit odd
inert $\mathcal{O}_0$-ideals $I = (N, x, y)$ with $5^h \mid N$,
$v_5(\gcd(s_0, t_0)) = h$, and $b - a \le \log_2(N)^2$ for
$h \in \{2, 3, 4, 5, 6, 7, 8, 9, 10\}$:

| $h$ | Ideal $N$ bits | Unmodified `norm(fivevec)` | Unmodified `quat_qlapoty` | Fixed `norm(fivevec)` | Fixed `quat_qlapoty` |
|---:|---:|---|---:|---|---:|
| `2` (control) | 152 | `25` (`5^2`, 5 bits) | `1` (pass) | `25` (`5^2`, 5 bits) | `1` (pass) |
| `3` | 153 | `625` (`5^4`, 10 bits) | `1` (pass, wrong norm) | `125` (`5^3`, 7 bits) | `1` (pass) |
| `4` | 152 | `390625` (`5^8`, 19 bits) | `1` (pass, wrong norm) | `625` (`5^4`, 10 bits) | `1` (pass) |
| `5` | 152 | `152587890625` (`5^16`, 38 bits) | `1` (pass, wrong norm) | `3125` (`5^5`, 12 bits) | `1` (pass) |
| `6` | 152 | `5^32` (75 bits) | `1` (pass, wrong norm) | `15625` (`5^6`, 14 bits) | `1` (pass) |
| `7` | 152 | `5^64` (149 bits) | `0` (fail) | `78125` (`5^7`, 17 bits) | `1` (pass, norm eq ok) |
| `8` | 153 | `5^128` (298 bits) | `0` (fail) | `390625` (`5^8`, 19 bits) | `1` (pass, norm eq ok) |
| `9` | 153 | `5^256` (595 bits) | `0` (fail) | `1953125` (`5^9`, 21 bits) | `1` (pass, norm eq ok) |
| `10` | 152 | `5^512` (1189 bits) | `0` (fail) | `9765625` (`5^10`, 24 bits) | `1` (pass, norm eq ok) |

Unmodified `quat_qlapoty` passes at $h = 4, 5, 6$ despite inflated norms and
fails at $h = 7, 8, 9, 10$, pinpointing the exact failure threshold at
$h \ge 7$. Calling `dim2id2iso_ideal_to_isogeny_qlapoty` on the $h = 7$ ideal
terminates with `SIGABRT` (`rc = -6`) in the unmodified build and succeeds
cleanly (`rc = 0`, returning `1`) with the base-multiplication fix.

## Classification and limits

Informational / Confirmed / Implementation: a confirmed arithmetic bug in
shared production code that aborts `IdealToIsogeny` on valid high-5-valuation
inert ideals ($h \ge 7$), retained at **Informational** rather than Low for the
following reasons:

- `quat_qlapoty` is never invoked during verification (`crypto_sign_open`);
  only KeyGen (`keygen.c:37` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/keygen.c#L37`))
  and Sign (~2 calls per signature: commitment via
  `sign.c:25` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L25`)
  and auxiliary response ideal at
  `sign.c:327` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L327`))
  call `dim2id2iso_ideal_to_isogeny_qlapoty`.
- For an internally sampled reduced ideal of norm $N$, reaching the failure
  threshold $h \ge 7$ requires both $5^h \mid N$ and the shortest vector of
  $L_i$ to lie in the index-$5^h$ sublattice $L_i \cap (5^h \mathbb{Z})^2$
  (along with the narrow-interval check $b - a \le \log_2(N)^2$). Heuristically
  this occurs with probability $O(5^{-2h})$, which is $\approx 2^{-32.5}$ per
  call at $h = 7$ with an unknown constant (~2 calls per signature).
- Commitment and signing ideals are driven by fresh internal signer randomness
  (`prng_com`, `prng_res`), so a chosen-message attacker cannot steer $N$ or
  $L_i$ to trigger the crash.
- Failure is fail-closed (`abort()` at `dim2id2iso.c:40`) with zero forgery,
  false acceptance, or secret-key disclosure.

**Remediation (Local):** copy the initial base `2 +/- i` into a separate
`ibz_vec_2_t fivebase` before the loop in `qlapoty.c:267-271` and multiply
`fivevec` by `&fivebase` (or use standard binary exponentiation for
$(2 \pm i)^h$).

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_25.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-25
```
