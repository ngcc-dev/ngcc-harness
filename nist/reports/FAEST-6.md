# FAEST-6 — Low: Third challenge reserves no bits for the degree-7 QuickSilver check

Severity: Low
Status: Confirmed
Layer: Design
Affected: All twelve On-Ramp Round 3 FAEST and FAEST-EM parameter sets (specification, Reference_Implementation, and Additional_Implementations/avx2 and aarch64)
Discovery: Moderate
Exploitation: Root-cause runtime witness and deterministic gate-cost calculation: planting 7 admissible challenges reduces key-free forgery to 2^lambda / 7 = 2^(lambda - 2.81) single-permutation Keccak-f[1600] calls (2^142.42 to 2^142.87, 2^206.42 to 2^206.87, and 2^270.42 to 2^270.87 gates), reversing Section 10.1.3's SHAKE-versus-AES cost argument; no full-scale search
Remediation: Architectural
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; related VOLE-in-the-head third-challenge root-planting observation in NGCC by Bhabani Sankar Das (@007bsd), with AI assistance
Date: 2026-12-11

## Mechanism

1. **Degree-7 QuickSilver constraints.** In FAEST v3.0, the QuickSilver OWF
   constraints have maximum degree `d_zk = 7` across all twelve `faest_*` and
   `faest_em_*` parameter sets ([`FAEST-spec.pdf`](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/FAEST_specifications.pdf) Table 3.1,
   p. 14;
   `instances.h:22` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/instances.h#L22`)
   `#define D_ZK 7`; AVX2/AArch64
   `constants.hpp:202-210,245-253` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/constants.hpp#L202`)
   `QS_DEGREE = 7` via `owf::v3` and `owf::v3_em` in
   `parameters.hpp:60-63,347-368` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/parameters.hpp#L60`)).

2. **Zero challenge bits reserved for `log2(7) = 2.807`.** `ZK.OWFProve`
   produces all seven field elements `a0_tilde` and
   `a1toi_tilde = (a1_tilde, ..., a6_tilde)` in `F_{2^lambda}`, and `H_2^3`
   absorbs `chall_2 || a0_tilde || a1_tilde .. a6_tilde`
   (`(3 * (lambda/8) + 8) + 7 * (lambda/8) = 10 * (lambda/8) + 8` bytes, i.e.,
   `168`, `248`, and `328` bytes for `lambda = 128, 192, 256`) before the
   4-byte counter `ctr`
   (`faest_impl.c:234-262` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L234`),
   `faest.inc:208-218,388-399` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/faest.inc#L208`)).
   The output `chall_3` is `lambda` bits wide: bits `0 .. lambda - w_grind)`
   select the `tau` BAVC hidden leaves
   (`tau1 * k + tau0 * (k - 1) = lambda - w_grind`,
   [`instances.c:55-60` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/instances.c#L55`),
   `constants.hpp:328` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/constants.hpp#L328`))
   and lift injectively via `W_crt` into the `(lambda - w_grind)`-dimensional
   `F_2`-subspace `D_Delta subset F_{2^lambda}`, while bits
   `lambda - w_grind .. lambda)` are zero-checked (`w_grind` bits,
   [`faest_impl.c:264-273,507` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L264`)).
   Together these consume `(lambda - w_grind) + w_grind = lambda` bits and leave
   **zero** checked bits outside `chall_3` for the degree-7 QuickSilver factor
   `log2(7) = 2.807` bits (contrast MQOM, where `tau * log2(N/2) + w = lambda`
   absorbs the degree-2 factor in every repetition, and SDitH, where degree 4
   sets `kappa * tau + w_pow = lambda + 2`).

3. **Key-free 7-root planting.** Given only a victim public key
   `(owf_in, owf_out)`, a forger picks any unrelated valid OWF key `k*`, forms
   its extended witness `w*` on `owf_in`, and commits honestly to VOLE with
   `d = w* XOR u`. Because VOLE commitment and masking are honest, VOLE
   consistency (`compute_D`,
   `faest_impl.c:308-355,554` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L308`))
   holds identically at every admissible `Delta`, fixing `chall_1` and
   `chall_2`. The forger then pre-selects **7 distinct** `chall_3` strings that
   already have `w_grind` trailing zero bits and BAVC opening size `<= T_open`
   (so `T_open` imposes no grinding loss), obtains their distinct CRT lifts
   `z_1, ..., z_7 in D_Delta`, evaluates the verifier's `q_tilde(z_r)`
   (`faest_aes_128.c:1438-1456` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_aes_128.c#L1438`)),
   and Lagrange-interpolates `P(z) = sum_{j=0}^6 a_j_tilde * z^j` of degree
   `<= 6` over `F_{2^lambda}` so `P(z_r) = q_tilde(z_r)` for all `r = 1..7`.
   At every planted `z_r`, the verifier reconstructs
   `b0_tilde(z_r) = q_tilde(z_r) + sum_{j=1}^6 a_j_tilde * z_r^j = a0_tilde`.

4. **Single-permutation `Keccak-f[1600]` grinding cost.** Pre-absorbing the
   `168`, `248`, and `328`-byte `H_2^3` prefix into SHAKE128 (rate `168` at
   `lambda = 128`) or SHAKE256 (rate `136` at `lambda in {192, 256}`) runs
   `1`, `1`, and `2` permutations once and leaves `0`, `112`, and `56` buffered
   bytes. Appending the 4-byte `ctr`, 1-byte domain separator `11`
   (`random_oracle.c:90-96` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/random_oracle.c#L90`)),
   and SHAKE padding (`5 < 168`, `117 < 136`, `61 < 136`) fits inside one rate
   block, and squeezing `lambda / 8` bytes (`16, 24, 32 <= rate`) needs no
   second permutation. Each `ctr` trial therefore costs **1 `Keccak-f[1600]`
   permutation** and succeeds with probability `7 / 2^lambda` (expected
   `2^lambda / 7 = 2^(lambda - 2.807)` permutations: `2^125.19`, `2^189.19`,
   and `2^253.19`; refreshing `iv_pre` every `2^32` counters amortizes setup
   over `2^32` permutations).

## Gate comparison and Section 10.1.3 crossover

Counting `Keccak-f[1600]` at `153,600 = 2^17.229` 2-input AND+XOR gates (`24`
rounds of `3,200 + 1,600` XOR and `1,600` AND), `192,000 = 2^17.551` gates
including `1,600` NOTs per round, or `2^17.674` gates implied by the NIST CFP
p. 17 SHA3-256/384/512 collision figures (`2^146 / 2^210 / 2^274` divided by
`sqrt(pi / 2) * 2^(n / 2)`), and comparing against both NIST CFP p. 17
(`2^143 / 2^207 / 2^272`) and average without-replacement Boyar–Peralta AES key
search (`2^(lambda - 1) * G_AES` with `G_AES = 29,576 / 33,648 / 40,940`
2-input gates using 115-gate S-boxes and 108-XOR MixColumns):

| Category (`lambda`) | `Keccak-f[1600]` calls | Forgery gates (2-input / +NOT / CFP-implied) | vs. NIST CFP p. 17 | vs. `2^(lambda-1)` BP AES | Bounded-work `(W/eps)_AES / (W/eps)_7root` |
|---|---:|---|---:|---:|---:|
| Cat 1 (`128`) | `2^125.19` | `2^142.42` / `2^142.74` / `2^142.87` | `-0.58` to `-0.13` bits | `+0.57` bits | `1.35x` (`G_K/G_AES = 5.19`) |
| Cat 3 (`192`) | `2^189.19` | `2^206.42` / `2^206.74` / `2^206.87` | `-0.58` to `-0.13` bits | `+0.38` bits | `1.53x` (`G_K/G_AES = 4.56`) |
| Cat 5 (`256`) | `2^253.19` | `2^270.42` / `2^270.74` / `2^270.87` | `-1.58` to `-1.13` bits | `+0.10` bits | `1.87x` (`G_K/G_AES = 3.75`) |

[`FAEST-spec.pdf`](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/FAEST_specifications.pdf) §10.1.3 (physical p. 72) still quotes the
stale FAEST v2 (`d_zk = 3`) bound `3 / 2^lambda` (`2^lambda / 3 >= 2^(lambda - 2)`
evaluations) to argue that because SHAKE costs more gates than AES, soundness
grinding is less effective than OWF key search. At `d_zk = 3`,
`3 / (G_Keccak / G_AES)` was `0.58x` to `0.80x` (`< 1`); at `d_zk = 7`,
`7 > G_Keccak / G_AES in [3.75, 5.19]`, so 7-root grinding achieves `1.35x` to
`1.87x` higher bounded-work success probability per gate (`W / epsilon`) than
exhaustive AES-128/192/256 key search.

Accounting for [`FAEST-spec.pdf`](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/FAEST_specifications.pdf) §10.2.4 (physical p. 77), all
twelve `faest_*` and `faest_em_*` parameter sets constrain the first two OWF key
bits `(k_0 & k_1) == 0`
(`faest_128f.c:41,78` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L41`),
`parameters.hpp:60-63` (`FAEST/submission/nist_submission_round3/Additional_Implementations/avx2/faest_128f/parameters.hpp#L60`)
`owf_flag_shrunk_keyspace`), leaving `(3/4) * 2^lambda = 2^(lambda - 0.415)`
valid keys. Discarding the forbidden `11` quadrant reduces without-replacement
average OWF key search by `0.415` bits to `(3/8) * 2^lambda = 2^(lambda - 1.415)`
AES/Rijndael evaluations (`2^141.44`, `2^205.62`, and `2^269.91` Boyar–Peralta
2-input gates, or `2^142.58 / 2^206.58 / 2^271.58` relative to CFP p. 17's
`2^143 / 2^207 / 2^272`, within `-0.98` to `+1.16` bits of 7-root `chall_3`
grinding depending on category and gate convention) and raises bounded-work
per-trial key-search probability to `4 / (3 * 2^lambda)`, over which 7-root
`chall_3` grinding (`7 / 2^lambda` per `Keccak-f[1600]`) still maintains a
`1.01x`, `1.15x`, and `1.40x` (`(21/4) / (G_Keccak / G_AES)`) bounded-work
`(W / epsilon)` advantage across Categories 1, 3, and 5.

## Evidence

`reproduce_faest_6.py` checks the pinned `FAEST-spec.pdf` SHA-256 (and §10.1.3
`3/2` plus §10.2.4 `3/4` reduced-keyspace text when `pdftotext` is present),
verifies `D_ZK = 7` / `QS_DEGREE = 7`, `(k_0 & k_1) == 0` /
`owf_flag_shrunk_keyspace`, and `tau1 * k + tau0 * (k - 1) == lambda - w_grind`
across all 12 Reference, 12 AVX2, and 12 AArch64 directories, verifies the
sponge remainder (`0, 112, 56` buffered bytes) and full/shrunk-keyspace gate
arithmetic, and compiles unmodified `Reference_Implementation/faest_128f` in a
temporary directory:

- Runtime sponge instrumentation (`KeccakP1600_Permute_24rounds` wrapper)
  confirms `byteIOIndex = 0, 112, 56` after `hash_challenge_3_init` and exactly
  `1` `Keccak-f[1600]` permutation per `hash_challenge_3_final` trial across
  `lambda in {128, 192, 256}`.
- Key-free false-witness 7-root Lagrange interpolation on a victim
  `faest_128f` public key: `7/7` planted admissible challenges pass
  `check_challenge_3`, `vole_reconstruct`, VOLE consistency `compute_D`, and
  `aes_128_verifier` (`reconstructed_a0 == a0_tilde`), while `0/33` unplanted
  admissible control challenges pass.
- Controls: degree-5 interpolation (`a6_tilde = 0`) passes `6/6` planted and
  `0/34` unplanted challenges; honest `faest_128f` signing and verification
  pass `1/1`.

## Classification and limits

Low / Confirmed / Design. Under NIST's reference-primitive categories
([`doc/NIST-rules.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/doc/NIST-rules.md)) and
[`classification.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), a `< 2`-bit
model-sensitive gate margin (positive `+0.10` to `+0.57` bits against
`2^(lambda - 1)` average Boyar–Peralta AES key search, `-0.13` to `-1.58` bits
against CFP p. 17's `2^143 / 2^207 / 2^272`) is not a category break, and no
full-scale `2^(lambda - 2.81)` search is run.

Squeeze `ceil(log2(7)) = 3` additional zero-checked bits from `H_2^3` outside
the `lambda - w_grind` BAVC-decoded bits, and update §10.1.3 (p. 72) from
`3 / 2^lambda` to `7 / 2^lambda`.

## Reproduction

```sh
python3 FAEST/reproduce_faest_6.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-6
```
