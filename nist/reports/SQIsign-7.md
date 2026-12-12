# SQIsign-7 — Low: Unsynchronized static blinding state in reference field and modular swaps causes a C11 data race

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference field conditional swap for p324_3, p500_27, and p664_17 (64-bit and 32-bit generated field files, which Section 7.3 also designates as the optimized implementation), and shared mp/ref/lvlx/modqx.c in the reference, broadwell, and arm64 trees
Discovery: Moderate
Exploitation: ThreadSanitizer witness through the submitted API: concurrent crypto_sign_keypair, crypto_sign, or pure concurrent crypto_sign_open calls race on unsynchronized static R in modcsw; no single-threaded corruption or key disclosure
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Defect

The submission explicitly supports and tests multi-threaded execution: PRNG
globals are declared `SQISIGN_THREAD_LOCAL`
(`prng.c:28-30` (`SQIsign/submission/SQIsign/Reference_Implementation/src/common/generic/prng.c#L28`)),
and the test suite includes a parallel regression test
(`test_threadsafety.c:1-26` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/test/test_threadsafety.c#L1`)).
However, the sanitizer configuration
(`sanitizers.cmake:1-32` (`SQIsign/submission/SQIsign/Reference_Implementation/.cmake/sanitizers.cmake#L1`))
defines ASan, LSan, MSan, and UBSan builds without ThreadSanitizer.

In the reference finite-field layer—which [Section 7.3](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf)
(physical page 101) also designates as the submission's optimized
implementation—all six generated conditional-swap routines (`modcsw` in
`fp_p324_3_64.inc:427-445` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/ref/p324_3/fp_p324_3_64.inc#L427`),
`fp_p324_3_32.inc:693-711` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/ref/p324_3/fp_p324_3_32.inc#L693`),
`fp_p500_27_64.inc:567-585` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/ref/p500_27/fp_p500_27_64.inc#L567`),
`fp_p500_27_32.inc:1088-1106` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/ref/p500_27/fp_p500_27_32.inc#L1088`),
`fp_p664_17_64.inc:653-671` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/ref/p664_17/fp_p664_17_64.inc#L653`),
and
`fp_p664_17_32.inc:1561-1579` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/ref/p664_17/fp_p664_17_32.inc#L1561`))
declare an unsynchronized, non-thread-local, non-atomic mutable `static spint R = 0;`
and increment it on every call:

```c
static spint R = 0;
spint c0, c1, s, t, w, v, aux;
R += 0x3cc3c33c5aa5a55au;
w = R;
c0 = (~b) & (w + 1);
c1 = b + w;
```

`fp_cswap` calls `modcsw` on every elliptic-curve Montgomery ladder step in
`crypto_sign_keypair`, `crypto_sign`, and `crypto_sign_open`. Under C11
(`-std=c11`, §5.1.2.4p25), concurrent calls on separate threads—even pure
concurrent signature verifications on independent inputs—have undefined
behavior due to a data race on `R`. Moreover, `modcsw` computes
`f[i] = (c0 * t + c1 * s) - w * (t + s)`, relying on exact algebraic
cancellation of `w`; torn reads or compiler reloads of `R` under data-race
undefined behavior break that cancellation.

The same unsynchronized `static spint R` pattern appears in `modcmv` and
`modcsw` of the shared dynamic-modulus Montgomery module
(`modqx.c:465-505` (`SQIsign/submission/SQIsign/Reference_Implementation/src/mp/ref/lvlx/modqx.c#L465`)),
compiled into the reference, broadwell, and arm64 trees and reached through
`ibz_pow_mod`, `modqx_modcipolla`, and `modqx_modxpowe*`. By contrast, the
submitted Cortex-M4 field generator
(`code_p324_3_mont.c:866-893` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/armv7e-m/p324_3/code_p324_3_mont.c#L866`))
uses an automatic local constant `spint r = 0x5aa5a55a;`.

## Evidence

The reproducer checks the pinned source files and builds `p324_3` from
unmodified reference sources under `-fsanitize=thread`:

- Two threads concurrently calling `crypto_sign_open` on a valid signed message
  immediately trigger `ThreadSanitizer: data race` on `R` in `modcsw`
  (`fp_p324_3_64.inc:432`).
- Two threads concurrently calling `ibz_pow_mod` immediately trigger
  `ThreadSanitizer: data race` on `R` in `modqx.c` (`modcsw` / `modcmv`).
- Controls: single-threaded `crypto_sign_keypair`, `crypto_sign`,
  `crypto_sign_open`, and `ibz_pow_mod` under `-fsanitize=thread` report zero
  races; a temporary copy qualifying `static spint R` with `_Thread_local`
  completes both parallel tests under `-fsanitize=thread` with zero races and
  valid verification.

## Classification and limits

Low / Confirmed / Implementation: C11 data-race undefined behavior reachable
through all three submitted NIST API functions in the reference/optimized tree
under multi-threaded use, violating the package's thread-safety design.

- Only `p324_3` (64-bit) is compiled under ThreadSanitizer; `p500_27`,
  `p664_17`, and the 32-bit `.inc` files contain the identical `static spint R`
  update in source.
- The `broadwell` and `arm64` trees replace `gf/ref` with assembly/saturated
  field arithmetic and currently reach `ibz_sqrt_mod_p` via `modxpowe_non_ct`
  rather than `ibz_pow_mod`, leaving the `modqx.c` race latent in their
  top-level NIST API calls.
- No output corruption was observed on 64-bit x86-64 in this run, where 8-byte
  loads and stores happen to be naturally aligned.

Replace `static spint R` in `gf/ref/p*/fp_p*_{64,32}.inc` and
`mp/ref/lvlx/modqx.c` with a fixed local constant (as in `gf/armv7e-m`) or
`SQISIGN_THREAD_LOCAL`.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_7.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-7
```
