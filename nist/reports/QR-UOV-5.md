# QR-UOV-5 — Low: Optimized key generation leaves `S^T * P1` on the stack, and `gcc -O2` signing leaves the last-row `sd * oil` accumulator

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: (1) `Optimized_Implementation/opt` key generation across all 30 instances by shared source (`1q127L3` SHAKE run; `ref` and `avx2` wipe the corresponding arrays); (2) signing (`qruov_common_sig_s` -> `fql_dot` in `qruov_common.c` and `fql.h`, byte-identical across `ref`, `opt`, and `avx2`) when built with `gcc -O2` (tested on `1q127L3` and `1q127L10`; shipped `gcc -O3` and `clang -O2` are clean)
Discovery: Moderate
Exploitation: Residue witnesses: after `opt` key generation (`-O2` and `-O3`), the dead stack holds `S^T * P1` of the last equation, from which all of `S` was recomputed; after `gcc -O2` signing (`ref`, `opt`, `avx2`), the dead stack holds the folded, unreduced `fql_dot` accumulator of the single last vinegar row `V - 1` of `sd * oil` (`20` B for `L = 3`, `76` B for `L = 10`, bounded to one block row of `sd` rather than the whole key). Reading either residue needs an in-process memory-disclosure primitive, and both residues were located using the known secret key
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (keygen residue); sign-path extension by Bhabani Sankar Das (@007bsd), with AI assistance, independently verified by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

## Defect

1. **Optimized key generation (`opt` tree, `-O2` and `-O3`).**
   Optimized key generation declares four secret-derived arrays
   (`opt/qruov.c:149-152` (`QR-UOV/submission/QR_UOV - Round3/Optimized_Implementation/opt/qruov.c#L149`))
   but wipes only `sdt` and `sdt_eval`
   (`opt/qruov.c:184-185` (`QR-UOV/submission/QR_UOV - Round3/Optimized_Implementation/opt/qruov.c#L184`)).
   The reference tree wipes `sdt`, `sdt_pi1`, and `sdt_pi2`
   (`ref/qruov.c:74-76` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/qruov.c#L74`))
   and the AVX2 tree wipes its corresponding arrays
   (`avx2/qruov.c:212-218` (`QR-UOV/submission/QR_UOV - Round3/Optimized_Implementation/avx2/qruov.c#L212`)).
2. **Sign-path extension (`ref`, `opt`, and `avx2` trees, `gcc -O2` only).**
   Extended on 2026-12-19 to include the sign-path accumulator residue:
   `qruov_common_sig_s` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/qruov_common.c#L75`)
   computes `sd_o = sd * oil` via `fql_mul_VxM_M` -> inline
   `fql_dot` (`QR-UOV/submission/QR_UOV - Round3/Reference_Implementation/ref/fql.h#L74`)
   and calls `secure_zero(sd_o, sizeof(sd_o))` at line 85, but `fql_dot` keeps
   the polynomial coefficients in a local `uint32_t acc[2 * QRUOV_L - 1]`
   (`fql.h:76`) that is never wiped. Both `qruov_common.c` and `fql.h` are
   byte-identical across `ref`, `opt`, and `avx2`, and all three trees call
   `qruov_common_sig_s` (`qruov_common.c:154`, `avx2/qruov.c:234`).

## Evidence

The reproducer runs both key generation and signing on dedicated
`makecontext` stacks that the driver owns, then scans each dead stack after
the call returns:

- **Key generation (`opt`, `1q127L3` SHAKE, `gcc -O2` and `-O3`):**
  - `sdt_pi1_eval` of the last equation (`S^T * P1`, `4,680` bytes) is fully
    present, as are the three other unwiped arrays; the two wiped arrays
    (`sdt`, `sdt_eval`) are absent.
  - From those bytes and the public seed, interpolation and solving
    `P1 * S = X^T` over `F_(127^3)` give all `936` entries of the secret
    matrix `S`.
  - Controls: overwriting the stack first removes every match; the reference
    build shows no match for its corresponding arrays while its scan still
    finds a public array; a temporary copy of `opt/qruov.c` with the four
    missing wipes added shows no match.
- **Signing extension (`ref`, `opt`, and `avx2`; `1q127L3` and `1q127L10`; `3` DRBG seeds each):**
  - At `gcc -O2`, the folded, unreduced `uint32_t acc[2 * L - 1]` of the last
    vinegar row `V - 1` (`row 51`, `20` bytes for `1q127L3`; `row 53`, `76`
    bytes for `1q127L10`) is present in `3/3` runs in every tree (`18/18`
    total), while earlier rows `0 .. V - 2`, `16`-byte chunks of `sd`,
    `seed_sk`, and wrong-key (`sk[0] ^ 1`) controls are absent (`0/V`).
  - Controls: the shipped `GNUmakefile` `gcc -O3` build is clean across all
    three trees (`0/18`), `clang -O2` (`ref`) is clean (`0/6`), and adding
    `secure_zero(acc, sizeof(acc))` at the end of `fql_dot` in a temporary
    copy of `fql.h` removes the residue at `gcc -O2` (`0/6`).

## Classification and limits

Low / Confirmed / Implementation: the Low rating rests on the `opt` keygen
zeroization gap, whose residue determines all of `S` at both shipped `-O3` and
`-O2`. Reading either residue requires a separate in-process memory-disclosure
primitive (not shown), and both scans locate residues by recomputing them from
the known secret key rather than from public data alone.

The sign-path extension has strictly narrower scope than the keygen finding:
it triggers only at `gcc -O2` (the shipped `-O3` build and `clang -O2` are
clean), and because earlier rows' accumulators are overwritten, every
signature exposes only the **single fixed block row `V - 1`** of `sd`
(`L = 3` of `v = 156` rows for `1q127L3`, or `10` of `540` for `1q127L10`,
giving `2L - 1` integer linear equations per signature on that row and `L`
vinegar coordinates `y[V - 1] = s[V - 1] + reduce(acc)`), not the whole secret
key `S`. Published key-recovery transfers (Pébereau, PQCrypto 2024,
[ePrint 2023/1131](https://eprint.iacr.org/2023/1131); Aulbach, Campos, and
Krämer, [ePrint 2024/1818](https://eprint.iacr.org/2024/1818)) require a full
oil or vinegar vector or row-by-row leakage across all rows; no row solver was
built.

## Remediation

Wipe all four arrays (`sdt_pi1_eval`, `sdt_pi1_reval`, `sdt_pi2_eval`,
`pi2t_sd_eval`) before returning from `opt/qruov.c:qruov_keygen` as `ref` and
`avx2` do, and wipe the secret-data `fql_dot` accumulator (either via
`secure_zero(acc, sizeof(acc))` in a dedicated `sd * oil` helper called by
`qruov_common_sig_s` or by scrubbing the stack frame at the end of signing).

## Reproduction

```sh
python3 QR-UOV/reproduce_qruov_5.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py QR-UOV-5
```
