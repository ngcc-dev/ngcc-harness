# SDitH-16 — Informational: Signer retries all-zero delta0 without incrementing pow_ctr, turning Algorithm 11's retry into an infinite loop

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: All 12 parameter sets across all 24 Reference_Implementation and Optimized_Implementation directories (byte-identical src/sdith_signature.c:492 and inclusive-resume grinders in src/sdith_prng.c and src/sdith_prng_avx2.c); the verifier rejects delta0 == 0 consistently
Discovery: Moderate
Exploitation: Negligible-probability signer hang: sdith_signature.c:492 executes continue without incrementing pow_ctr when delta0 == 0, and every hash/cipher grinder resumes inclusively at `*ctr_in_out`, causing an infinite loop on the same counter; honest probability per passing grinding counter is `2^-(tau * kappa)` ranging from `2^-119` (cat1_fast_cipherpow) to `2^-253` (cat5_short) and is unsteerable because h_piop binds fresh signer randomness
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); independent verification, exact 12-set trigger probability calculation, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

Specification Algorithm 11 (`BLC.OpenRandomEvaluation`, printed p.29 / PDF p.31,
lines 6–8) specifies that when `Delta_inv = 0` (equivalently `delta0 == 0`), the
signer must advance the grinding counter before retrying:

```text
if pi_BAVC = bot or v_pow != 0 or Delta_inv = 0 then
    ctr <- ctr + 1
    goto retry
```

In the submitted C implementation
(`src/sdith_signature.c:489-497` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L489`),
byte-identical across all 24 `Reference_Implementation` and
`Optimized_Implementation` directories), the `topen` rejection advances
`pow_ctr` at line `496`, but the `delta0 == 0` branch at line `492` executes
`continue;` without incrementing `pow_ctr`
([ngcc-harness#264](https://github.com/ngcc-dev/ngcc-harness/issues/264)):

```c
while (1) {
  int r = par.vole_params.proofow_grind_w(pow_ctx, delta0, &pow_ctr);
  if (!r) abort(); // SIGNATURE FAILED: impossible to do the proofow // TODO return code?
  if (bitvec_is_zero_nonct(delta0, par.tau * par.kappa)) continue; // retry
  hidden_leaves_indexes2(par.kappa, par.tau, hidden_leaves_idx, delta0);
  topen = estimate_topen(par.tau, par.kappa, par.target_topen, hidden_leaves_idx, tmp_space);
  if (topen <= par.target_topen) break; // success!
  ++pow_ctr;
}
```

Every grinding function dispatched by `vole_parameters.c` and
`vole_parameters_avx2.c` — all six scalar/reference grinders and the 4-way
SHAKE macro in `src/sdith_prng.c` (`lines 354, 431, 510, 580, 638, 696, 745`)
and all three AVX2 cipher grinders in `src/sdith_prng_avx2.c`
(`lines 179, 247, 315`) — begins its loop inclusively at `uint64_t ctr = *ctr_in_out;`.
Consequently, retrying with unchanged `pow_ctr` immediately evaluates and
returns the exact same counter and the exact same all-zero `delta0`, locking
`sdith_sign` (and `crypto_sign`) in an infinite loop. The verifier already
rejects `delta0 == 0` at
`src/sdith_signature.c:635` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L635`),
so both sides agree on rejecting `delta0 == 0`; only the signer's retry path is
defective.

## Evidence

`reproduce_sdith_16.py` pins `SDitH-spec.pdf`, `src/sdith_signature.c`,
`src/sdith_signature_parameters.c`, and `src/sdith_prng.c` across all 24
directories (plus `src/sdith_prng_avx2.c` across all 12
`Optimized_Implementation` directories), verifies the Algorithm 11 anchor via
`pdftotext` and all 10 inclusive-resume grinder loops in source, computes the
exact per-counter honest trigger probability `2^-(tau * kappa) = 2^-(lambda + 2 - w_pow)`
across all 12 parameter sets, and runs a forced-event witness on
`Reference_Implementation/cat1_fast` (`-O3 -DNDEBUG`) in a temporary directory:

### Exact trigger probabilities across all 12 parameter sets

| Parameter set | `lambda` | `tau` | `kappa` | `w_pow` | `tau * kappa` | `tau * kappa + w_pow` | Honest `Pr[delta0 = 0 \| v_pow = 0]` |
|---|---:|---:|---:|---:|---:|---:|---|
| `cat1_fast_cipherpow` | 128 | 17 | 7 | 11 | **119** | 130 | **`2^-119`** (highest) |
| `cat1_short` / `cat1_short_cipherpow` | 128 | 11 | 11 | 9 | 121 | 130 | `2^-121` |
| `cat1_fast` | 128 | 18 | 7 | 4 | 126 | 130 | `2^-126` |
| `cat3_fast_cipherpow` | 192 | 26 | 7 | 12 | 182 | 194 | `2^-182` |
| `cat3_short` / `cat3_short_cipherpow` | 192 | 17 | 11 | 7 | 187 | 194 | `2^-187` |
| `cat3_fast` | 192 | 27 | 7 | 5 | 189 | 194 | `2^-189` |
| `cat5_fast` / `cat5_fast_cipherpow` | 256 | 36 | 7 | 6 | 252 | 258 | `2^-252` |
| `cat5_short` / `cat5_short_cipherpow` | 256 | 23 | 11 | 5 | **253** | 258 | **`2^-253`** (lowest) |

### Live runtime witness (`Reference_Implementation/cat1_fast`, `-O3 -DNDEBUG`)

- **Direct inclusive-resume check (no wrapper interference):** calling
  `proofow_grind_w_shake_cat1` twice starting from its first passing counter
  `c1 = 23` returns `c2 = 23` with identical `delta0`, whereas starting from
  `c1 + 1 = 24` advances to `c3 = 50`.
- **Unmodified `sdith_signature.c:492` with forced `delta0 = 0` at `ctr_0 = 1`**
  (via `-Wl,--wrap=proofow_grind_w_shake_cat1`, leaving all other counters
  untouched):
  - Bounded run hits `ctr_0 = 1` **`2,000` consecutive times** with **`0`**
    other counters ever examined;
  - Uncapped subprocess hangs and hits the **1.0 s** watchdog timeout.
- **Negative control (unmodified, no zero forced):** signs at `ctr = 1` and
  verifies cleanly (`sdith_verify == 1`).
- **Repaired control (`{ ++pow_ctr; continue; }` at `sdith_signature.c:492`
  under the same forced `delta0 = 0` at `ctr_0 = 1`):** sees `ctr_0 = 1`
  **once**, advances past `ctr_0` (`final_ctr = 16`, `other_ctr_calls = 3`),
  completes signing immediately, and passes unmodified `sdith_verify` (`== 1`).

## Classification and limits

Informational / Confirmed / Implementation under
[`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md). For an honest
signer, `delta0 == 0` conditioned on a passing grinding counter occurs with
negligible probability **`2^-119` to `2^-253`** across the 12 parameter sets.
Because `h_piop` binds fresh `lambda`-bit signer randomness (`salt` and
`root_seed` through `hash_lines` and `cz_pub_full`), a chosen-message attacker
cannot steer `delta0` toward zero. No weak or forged signature can be emitted,
and the verifier already rejects `delta0 == 0`. Under the methodology's
negligible-probability rule, this is rated Informational.

**Remediation:** Increment `pow_ctr` before continuing at
`src/sdith_signature.c:492`, matching Algorithm 11 line 7:

```c
if (bitvec_is_zero_nonct(delta0, par.tau * par.kappa)) { ++pow_ctr; continue; }
```

## Reproduction

```sh
python3 SDitH/reproduce_sdith_16.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-16
```
