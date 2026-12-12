# SQIsign-13 — Informational: Unmasked quaternion signing arithmetic enables CPA secret-ideal extraction and polynomial-time key reconstruction

Severity: Informational
Status: Confirmed
Layer: Side-channel
Affected: Signing in Reference_Implementation, Additional_Implementations/broadwell, and Additional_Implementations/arm64 for p324_3, p500_27, and p664_17 (shared sign.c, quaternion/ref, and mp/ref; p500_27 isolated arithmetic physically measured by CPA)
Discovery: Non-trivial
Exploitation: Published multi-trace Cortex-M4 CPA extraction of M_sk and I_sk = (N_sk, x_sk, y_sk) on isolated Round-3 p500_27 matrix/CRT routines (~3,136 traces across 1,024 challenges) coupled with classical polynomial-time signing-key reconstruction; local reproduction verifies all five C leakage targets across ref/broadwell/arm64 and executes end-to-end key reconstruction and fresh-message forgery from (pk, I_sk) and from 2-saturated I_sk cap I_chl on unmodified p324_3
Remediation: Architectural
Credit: Power analysis and polynomial-time quaternion ideal-reconstruction algorithms by Won Kim, Jaeho Jeon, JeongHwan Lee, Suseong Lee, Young-Sik Kim, and Changmin Lee (ePrint 2026/2508); three-tree source verification and local ideal-to-key reconstruction reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12

Won Kim, Jaeho Jeon, JeongHwan Lee, Suseong Lee, Young-Sik Kim, and Changmin
Lee (*"Power Analysis on SQIsign via Ideal Reconstruction from Quaternion
Leakages"*, [ePrint 2026/2508](https://eprint.iacr.org/2026/2508)) identify
five unmasked operand-leakage points in the Round-3 SQIsign signing procedure,
prove classical polynomial-time (and partial-MSB meet-in-the-middle) ideal-to-key
reconstruction algorithms for each, and physically extract the complete secret
matrix `M_sk` and secret inert ideal `I_sk = (N_sk, x_sk, y_sk)` of a `p500_27`
key by correlation power analysis (CPA) on an ARM Cortex-M4 target.

## Context and constant-time boundary

[Chapter 7](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical page 100) and [Section 8.5](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf)
(physical pages 111–112) explicitly disclaim an overall constant-time signer:
only `gf`, `ec`, `hd`, and the lattice-reduction routines are designated as
constant-time work, while `mp`, `quaternion`, and `id2iso` are excluded (and
suppressed in
`ct-quaternion.supp:1` (`SQIsign/submission/SQIsign/Reference_Implementation/test/ct-quaternion.supp#L1`),
as documented in
`README.md:100` (`SQIsign/submission/SQIsign/Reference_Implementation/README.md#L100`)
and constant_time.md (`SQIsign/constant_time.md`)), and no power or electromagnetic
masking is claimed. Because the submitted implementation includes no physical
power-analysis countermeasures and makes no claim beyond partial digital
constant-time execution, this finding is rated **Informational** under the
project's [classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md) for non-timing
physical side channels.

All three submitted implementation trees (`Reference_Implementation`,
`Additional_Implementations/broadwell`, and `Additional_Implementations/arm64`)
replace only finite-field backends and ship byte-identical copies of every file
under `src/signature/ref/`, `src/quaternion/ref/`, and `src/mp/ref/` (including
the Cortex-M4 `pqm4` export noted in Section 7.6). Unlike
[SQIsign-2](/nist/reports/SQIsign-2.html) (`Low / Confirmed / Side-channel`), which records an
unmeasured digital control-flow trace through variable-time `ibz_invmod` on the
randomized per-signature response norm `ideal_skchall.norm` at
`sign.c:331` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L331`),
this report covers physical Hamming-weight/value power leakage of long-term and
per-signature quaternion operands together with polynomial-time algebraic
signing-key reconstruction.

## Primary end-to-end recovery path (`Vuln 1`, §§3.1, 5.1)

During signing, two consecutive unmasked steps combine the public challenge
scalar `a_chl` with long-term secret-key components:

1. **Secret basis-change matrix evaluation:**
   `compute_challenge_ideal_signature`
   (`sign.c:46` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L46`))
   calls `ibz_mat_2x2_eval(&vec, &sk->mat_BAcan_to_BA0_two, &vec)`
   (`dim2.c:42-58` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/dim2.c#L42`)),
   multiplying the static secret matrix `M_sk` by `(1, a_chl)^T` via unmasked
   limb additions and schoolbook multiplications in `ibz_add`, `ibz_sub`, and
   `ibz_mul`
   (`mp.c:383-466` (`SQIsign/submission/SQIsign/Reference_Implementation/src/mp/ref/lvlx/mp.c#L383`)).
2. **Secret-ideal CRT recombination:**
   `quat_response_element`
   (`protocol.c:29` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/protocol.c#L29`))
   calls `quat_ideal_intersect_O0`
   (`ideal.c:497-498` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/ideal.c#L497`)),
   which invokes `ibz_crt`
   (`mp.c:2367-2391` (`SQIsign/submission/SQIsign/Reference_Implementation/src/mp/ref/lvlx/mp.c#L2367`))
   to combine the challenge-derived residue `r_chl mod q` (`q = 2^lambda` or
   `2^(lambda-1)`) with `r_sk in {x_sk, y_sk}` modulo `N_sk` from the static
   secret inert ideal `I_sk = (N_sk, x_sk, y_sk)` as
   `r = r_chl + q * ((r_sk - r_chl) * u mod N_sk)` with `u = q^-1 mod N_sk`.

In §5.1 of [ePrint 2026/2508](https://eprint.iacr.org/2026/2508), the unmodified
Round-3 `p500_27` (`lambda = 192`, 32-bit limbs) matrix and CRT routines were
compiled for an STM32F4 Cortex-M4 (`7.3636 MHz` on CW308, ChipWhisperer capture
at `29.4545 MS/s`, 25.09 dB gain), with signing operands streamed from an
honest host into GPIO-triggered execution windows for one target key:

- Non-profiled 32-bit Hamming-weight CPA over `1,024` matrix traces recovered
  every limb of `M_sk` via carry propagation across challenge words.
- Using `M_sk` to predict `r_chl`, CPA over `2,112` CRT traces (`1` per
  coordinate across `1,024` challenges plus `32` disjoint held-out challenges)
  recovered every bit of `x_sk` (256 bits), `y_sk` (256 bits), `u`, and — via
  the inert-ideal norm congruence `x_sk^2 + y_sk^2 + y_sk + (p + 1)/4 = 0 (mod N_sk)`
  — the 257-bit prime norm `N_sk` (sum of `|r| = 116.806` over `136` held-out
  events vs `25.061` shifted-window and `<= 80.895` permutation controls).
- Given `(pk, I_sk)` alone, `Algorithm 3` (`RecoverSecretKey`, §3.1.2) runs
  `IdealToIsogeny(I_sk)` (`dim2id2iso_arbitrary_isogeny_evaluation`), checks
  `E_I == E_pk`, decodes `B_pk = TorsionBasisFromHint(E_pk, lambda + 2, hint_pk)`
  (`ec_curve_to_basis_2f_from_hint`), evaluates
  `ChangeOfBasis(E_pk, lambda + 2, B_I, B_pk)`
  (`id2iso_change_of_basis_matrix_tate`), reduces modulo `2^lambda`, and
  applies `NormalizeMatrix` (`ibz_mat_2x2_normalize`) to reconstruct a complete,
  valid `secret_key_t` in classical polynomial time.

## Supporting quaternion and sublattice surfaces (`Vuln 2`–`5`, §§3.2–5.3)

The paper analyzes four further signing intermediates and evaluates profiled
Cortex-M4 leakage on GPIO-isolated routines (`STM32F303` at `7.37 MHz` for
`Vuln 2`–`3`; `STM32F415` at `7.3846 MHz` with `250 MS/s` PicoScope on `p324_3`
for `Vuln 4`–`5`), none of which achieved physical key recovery:

| Surface | Submitted C target | Algebraic recovery path | Physical Cortex-M4 outcome |
|---|---|---|---|
| `Vuln 2` (§§3.2.1, 4.1, 5.2.1): intersection `I_sk cap I_chl` | `quat_ideal_intersect_O0` (`ideal.c:466-502` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/ideal.c#L466`)) | `Algorithm 4` 2-saturation `Sat_2(I_sk cap I_chl; O_0)` (multiplying by `1 - i` if `v_2(nrd) = lambda - 1`) recovers `I_sk` in classical poly-time; `Algorithm 8` completes partial MSBs | Materialized `(x, y)` showed no value SNR (`z < 1.5`, `GE ~ 128`); bit-linear templates on `setter` Gaussian multiply (`ideal.c:466`) recovered only 1 low byte (8 bits, `GE = 0.5` at `N = 40` for 16-bit `-O0`, `1.3` for 32-bit `-O0`, `6.3` for 16-bit `-Os`); `0` keys |
| `Vuln 3` (§§3.2.2, 5.2.2): prime-norm `J_t ~ I_sk cap I_chl` | `quat_ideal_create_O0_inert_odd` (`ideal.c:115-128` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/ideal.c#L115`)) and `ibz_probab_prime` (`mp.c:2830-2855` (`SQIsign/submission/SQIsign/Reference_Implementation/src/mp/ref/lvlx/mp.c#L2830`)) | `Algorithm 5` composes `phi_{J_t}` with dual public challenge `hat{phi}_chl` (`ker(hat{phi}_chl o phi_{J_t})`) to recover a signing-equivalent ideal `~ I_sk` in classical poly-time | 1-cycle generator-parity shift (`|r| = 0.82-0.83`), `ibz_probab_prime` top-limb bit-length leak (`|r| = 0.60`, low limbs `|r| <= 0.11`), and `~11.0-11.5` of 32 low bits on 40 artificially repeated `J_t` traces (`nrd(J_t)` unrecovered); `0` keys |
| `Vuln 4` (§§3.3.1, 4.2.1, 5.3.1): conjugated witness `alpha_t` | `quat_alg_conj` (`algebra.c:168-175` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/algebra.c#L168`)) -> `ibz_neg` (`mp.c:469-480` (`SQIsign/submission/SQIsign/Reference_Implementation/src/mp/ref/lvlx/mp.c#L469`)) | `Algorithm 6` (`N_sk = odd(nrd(alpha_t)/nrd(J_t))`, `InertGenToIdealOdd`) + `Algorithm 9` partial-MSB completion; additionally requires `nrd(J_t)` or Shor's quantum factoring of `nrd(alpha_t)` | Single-trace `p324_3` TVLA `max |t| = 9.92` (`7.6% > 4.5`); templates/MLPs recovered signs (`100%`) and limb HWs (`26.6-28.6%`), but `0%` MSB prefix (`T = 1..8`) gain over baseline; `0` keys |
| `Vuln 5` (§§3.3.2, 4.2.2, 5.3.2): response quaternion `alpha_rsp` | `quat_lattice_sample_from_ball` (`lattice.c:230` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/lattice.c#L230`)) -> `ibz_mat_4x4_eval` (`dim4.c:344-362` (`SQIsign/submission/SQIsign/Reference_Implementation/src/quaternion/ref/lvlx/dim4.c#L344`)) | `Algorithm 7` (`InertGenToIdealOdd(nrd(J_t), bar{alpha}_rsp)` -> `Algorithm 5`) + `Algorithm 10` completion via public `q_rsp`; requires `nrd(J_t)` or Shor's quantum factoring of `nrd(alpha_rsp)` | Single-trace `p324_3` TVLA `max |t| = 25.62` (`17.9% > 4.5`); templates/MLPs recovered signs (`99.75-99.95%`) and limb HWs (`50-58%` MLP, `~9.0` bits mutual info), but `0%` MSB prefix (`T = 1..8`) gain over baseline; `0` keys |

## Evidence

The local reproducer checks the pinned specification and C sources across all
three implementation trees and compiles the unmodified `p324_3` reference
library with a small C driver calling the submitted quaternion, `id2iso`, and
signing routines:

- **Three-tree source identity:** `sign.c`, `keygen.c`, `dim2.c`, `protocol.c`,
  `ideal.c`, `algebra.c`, `dim4.c`, `lattice.c`, and `mp.c` — and all 91 files
  under `src/signature/ref/`, `src/quaternion/ref/`, and `src/mp/ref/` — are
  byte-for-byte identical across `Reference_Implementation`, `broadwell`, and
  `arm64`, with all five leakage call chains present as analyzed.
- **`Algorithm 3` (`RecoverSecretKey`) from `(pk, I_sk)` alone:** after an
  honest `p324_3` keypair is generated, discarding `M_sk`, `sk.curve`, and all
  basis state while retaining only `pk` and the three integers `(N_sk, x_sk, y_sk)`
  of `I_sk` reconstructs a complete `CRYPTO_SECRETKEYBYTES` secret key under an
  independent PRNG seed whose signature on a fresh message passes unmodified
  `crypto_sign_open` (`== 0`).
- **`Algorithm 4` (2-saturation of `I_sk cap I_chl`):** computing actual
  signing intersections via `quat_ideal_intersect_O0` in both 2-adic branches
  (`v_2(nrd) = lambda` with `chall_split = 1` and `v_2(nrd) = lambda - 1` with
  `chall_split = 1 - i`, right-multiplying by `1 - i` in the latter case) and
  applying 2-saturation (`InertGenToIdealOdd` modulo `N_sk = odd(nrd)`)
  recovers the exact lattice `I_sk`, reconstructs `sk` via `Algorithm 3`, and
  forges a fresh-message signature accepted by `crypto_sign_open` (`== 0`).
- **Negative controls:** `Algorithm 3`'s curve check (`E_I == E_pk`) rejects a
  wrong `I_sk` from a second keypair; forcing that wrong `I_sk` and its basis
  matrix alongside the victim `pk` produces signatures rejected (`!= 0`) by
  `crypto_sign_open`; and flipping 1 bit of the forged message is rejected
  (`!= 0`).

## Scope caveats and remediation

Informational / Confirmed / Side-channel: although [ePrint 2026/2508](https://eprint.iacr.org/2026/2508)
demonstrates physical multi-trace CPA extraction of `M_sk` and `I_sk` on
unmodified Round-3 `p500_27` C arithmetic combined with an unconditionally
polynomial-time classical key-reconstruction map (`Algorithm 3`), the submitted
code is an unmasked reference/software implementation that makes no
power-analysis or physical masking claim. Under the project's
[classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), power attacks against
unhardened implementations without physical resistance claims are rated
**Informational** rather than High or Critical.

- **Physical integration boundary:** all measurements in §5 of
  [ePrint 2026/2508](https://eprint.iacr.org/2026/2508) traced host-streamed,
  GPIO-bracketed isolated arithmetic windows on Cortex-M4 (`1` target key in
  §5.1), not untriggered end-to-end `crypto_sign` calls. In a complete
  untriggered signing run, variable-time commitment generation (`commit` at
  `sign.c:247` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L247`))
  executes before `compute_challenge_ideal_signature` and
  `quat_response_element`, requiring trace resynchronization/window alignment
  (and `p500_27` full signing exceeds typical Cortex-M4 SRAM).
- **Local reproduction scope:** no physical power traces are captured locally;
  the script verifies the C leakage surfaces across all three trees and
  executes the algebraic reconstruction stages (`Algorithms 3` and `4`) end to
  end on `p324_3`.

Mitigating CPA against `Vuln 1`–`2` requires **Architectural** side-channel
countermeasures across `signature`, `quaternion`, and `mp`: masking or
multiplicative/additive blinding of `M_sk * (1, a_chl)^T`, randomized ideal
rerandomization or modulus/residue blinding (`mod r * N_sk`) of
`I_sk = (N_sk, x_sk, y_sk)` prior to `quat_ideal_intersect_O0` and `ibz_crt`,
and constant-time masked multiprecision arithmetic.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_13.py
```

The script requires a C compiler and `make`, patches no submitted source, and
completes in a few seconds.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-13
```
