# SDitH-15 — Informational: Reference GF(2^192) and GF(2^256) inverses abort on input 1, diverging from AVX2 on delta1 = 1

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: All eight Category III and Category V parameter sets (cat3_fast, cat3_short, cat3_fast_cipherpow, cat3_short_cipherpow, cat5_fast, cat5_short, cat5_fast_cipherpow, cat5_short_cipherpow) on the portable reference arithmetic path (byte-identical src/gf192.c and src/gf256.c across all 24 Reference_Implementation and Optimized_Implementation directories); Category I (gf128_inverse_ref) and AVX2 PCLMUL backends (gf192_inverse_pclmul, gf256_inverse_pclmul) are unaffected
Discovery: Moderate
Exploitation: Negligible-probability verifier abort and Reference-vs-AVX2 divergence: gf192_inverse_ref(1) and gf256_inverse_ref(1) omit the log2a == 0 guard present in gf128_inverse_ref(1) and unconditionally abort via CREQUIRE even in Release (-O3 -DNDEBUG) builds, while AVX2 returns 1 cleanly; reaching delta1 = 1 requires <= 2^-182 honest probability per passing counter and 2^194 (Cat III) or 2^258 (Cat V) adversarial grinding work
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); independent verification, Reference-vs-AVX2 verifier divergence witness, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

The portable reference field-inversion helpers `gf192_inverse_ref`
(`src/gf192.c:223-265` (`SDitH/submission/submission_package/Reference_Implementation/cat3_fast/src/gf192.c#L223`))
and `gf256_inverse_ref`
(`src/gf256.c:222-264` (`SDitH/submission/submission_package/Reference_Implementation/cat5_fast/src/gf256.c#L222`))
— byte-identical across all 24 `Reference_Implementation` and
`Optimized_Implementation` directories — run an extended Euclidean algorithm
whose first step shifts `aa` left by `lambda - log2a`:

```c
/* src/gf192.c:228-235 (and identically src/gf256.c:227-234 with 255 / 256) */
uint64_t log2a = 191;
while (gf192p_bitof(&aa, log2a) == 0) --log2a;
gf192 bb;
gf192p_lsh(&bb, &aa, 192 - log2a);
```

When the input is the multiplicative identity `a = 1`, `log2a == 0`, so the shift
amount is `192` or `256`. Both shift helpers begin with an always-on `CREQUIRE`
guard (`src/gf192.c:32` (`SDitH/submission/submission_package/Reference_Implementation/cat3_fast/src/gf192.c#L32`)
and `src/gf256.c:30` (`SDitH/submission/submission_package/Reference_Implementation/cat5_fast/src/gf256.c#L30`))
that is **not** compiled out under `-DNDEBUG`:

```c
CREQUIRE(amount < 192, "bad left shift amount %" PRIu64, amount);  /* calls abort() */
```

By contrast, `gf128_inverse_ref`
(`src/gf128.c:143-146` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/gf128.c#L143`))
explicitly carries the early return `if (log2a == 0) { res->v128 = 1; return; }`
(`"a == 1: inverse is 1. Early-out also avoids the aa << 128 UB below."`), which
was never ported to `gf192.c` or `gf256.c`
([ngcc-harness#263](https://github.com/ngcc-dev/ngcc-harness/issues/263)).
Likewise, the AVX2/PCLMUL backends
`gf192_inverse_pclmul` (`src/gf192_avx2.c:288-324` (`SDitH/submission/submission_package/Optimized_Implementation/cat3_fast/src/gf192_avx2.c#L288`))
and `gf256_inverse_pclmul` (`src/gf256_avx2.c:334-370` (`SDitH/submission/submission_package/Optimized_Implementation/cat5_fast/src/gf256_avx2.c#L334`))
compute `a^(2^lambda - 2)` via an addition chain and return `1` cleanly for
`a = 1`.

In `sdith_verify`, `delta1` is computed from `delta0` via
`delta1_from_delta0_ref`
(`src/vole_expansion.c:36-48` (`SDitH/submission/submission_package/Reference_Implementation/cat3_fast/src/vole_expansion.c#L36`))
and immediately inverted by `delta2_from_delta1_ref`
(`src/sdith_signature.c:650-651` (`SDitH/submission/submission_package/Reference_Implementation/cat3_fast/src/sdith_signature.c#L650`)
-> `src/vole_to_piop.c:206-208` (`SDitH/submission/submission_package/Reference_Implementation/cat3_fast/src/vole_to_piop.c#L206`)),
before `hash_piop` is checked at line `792`. Because `GrayCode(1) = 1` and
`GrayCode(0) = 0`, `delta0 = 1` maps to `delta1 = 1` and passes all preceding
verifier checks (`v_pow == 0`, `delta0 != 0`, minimal `topen <= target_topen`,
and clean zero tail). On any such challenge, the Reference verifier aborts with
`SIGABRT` while the AVX2 verifier proceeds normally and returns a verdict.

## Evidence

`reproduce_sdith_15.py` pins `src/gf128.c`, `src/gf192.c`, `src/gf256.c`,
`src/vole_to_piop.c`, `src/vole_expansion.c`, `src/vole_parameters.c`,
`src/sdith_signature.c`, and `src/sdith_signature_parameters.c` across all 24
directories (plus `src/gf192_avx2.c`, `src/gf256_avx2.c`, and
`src/vole_parameters_avx2.c` across all 12 `Optimized_Implementation`
directories), checks all eight Category III and V parameter sets for exact
reachability, and executes isolated forked-child tests on unmodified Release
(`-O3 -DNDEBUG`) builds in a temporary directory:

| Backend / Build (`-O3 -DNDEBUG`) | `delta0 = 1 -> delta1 = 1` (`delta2_from_delta1_ref`) | Non-1 inputs (`2`, `3`, 16 random, schoolbook `a*inv==1`) | Forced `delta0 = 1` through `sdith_verify` |
|---|---|---|---|
| `Reference` `cat1_fast` (`GF(2^128)`) | Returns `1` (`EXIT:0`) | `18/18` exact (`EXIT:0`) | No abort, returns verdict `0` (`EXIT:0`) |
| `Reference` `cat3_fast` (`GF(2^192)`) | **`SIGABRT`** (`ERROR!! :bad left shift amount 192`) | `18/18` exact (`EXIT:0`) | **`SIGABRT`** (`ERROR!! :bad left shift amount 192`) |
| `Reference` `cat5_fast` (`GF(2^256)`) | **`SIGABRT`** (`ERROR!! :bad left shift amount 256`) | `18/18` exact (`EXIT:0`) | **`SIGABRT`** (`ERROR!! :bad left shift amount 256`) |
| `Optimized` AVX2 (`GF(2^128/192/256)`) | Returns `1` on all three (`EXIT:0`) | `18/18` exact on all three (`EXIT:0`) | No abort, returns verdict `0` on all three (`EXIT:0`) |
| Repaired `Reference` (`log2a == 0` guard) | Returns `1` on all three (`EXIT:0`) | `18/18` exact on all three (`EXIT:0`) | No abort, returns verdict `0` on all three (`EXIT:0`) |

Reachability verified from `src/sdith_signature_parameters.c` across all eight
Category III and V parameter sets (`tau * kappa + w_pow = lambda + 2` in every
set):

- **Honest probability per passing grinding counter (`2^-(tau * kappa)`):**
  at most **`2^-182`** (`cat3_fast_cipherpow`, `26 * 7 = 182`; `cat3_short` /
  `cat3_short_cipherpow`: `2^-187`; `cat3_fast`: `2^-189`; `cat5_fast` /
  `cat5_fast_cipherpow`: `2^-252`; `cat5_short` / `cat5_short_cipherpow`:
  `2^-253`).
- **Adversarial grinding work (`2^(tau * kappa + w_pow) = 2^(lambda + 2)`):**
  **`2^194`** evaluations on Category III and **`2^258`** on Category V.

## Classification and limits

Informational / Confirmed / Implementation under
[`../security/methodology.md`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md). Under the
methodology's negligible-probability rule, a verifier crash reachable only with
honest probability `<= 2^-182` and adversarial grinding work `2^194`–`2^258`
(beyond any evaluation budget, with no forgery or secret exposure) stays
Informational, while still documenting a genuine always-on `CREQUIRE` defect and
Reference-vs-AVX2 arithmetic divergence on input `1`.

**Remediation:** Port the 1-line `log2a == 0` early return from
`src/gf128.c:143-146` to `gf192_inverse_ref` (`if (log2a == 0) { *res = GF192_ONE; return; }`)
and `gf256_inverse_ref` (`if (log2a == 0) { *res = GF256_ONE; return; }`), or
replace the Euclidean loop with an addition-chain exponentiation `a^(2^lambda - 2)`
matching the PCLMUL backends, and add a unit test for input `1` across all three
field sizes.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_15.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-15
```
