# SNOVA-16 — Low: Reference and optimized implementations leave secret seeds and expanded keys on the stack

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Key generation and signing in all 18 Reference_Implementation directories, all 18 Optimized_Implementation directories, and Additional_Implementations/generic (sign.c:23,41); Additional_Implementations/AVX2 and GFNI wipe seed, T12, and skx with snova_secure_clear
Discovery: Trivial
Exploitation: Residue witness: after crypto_sign_keypair and crypto_sign return, the dead stack holds the 48-byte secret keypair seed and the entire expanded_SK struct (sk_seed, T12, F12, and F21), from which fresh-message signatures can be generated; reading the residue requires an in-process memory-disclosure primitive
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independent report of Reference_Implementation compact-key stack residue by Freeman Slaughter
Date: 2026-12-11

Freeman Slaughter independently reported the `Reference_Implementation`
`expanded_SK` compact-key stack residue (`snova_ref.c:765-770`, where dummy
`sk_expand` copies all 96 bytes of `sk` into the head of `skx_d`) on 11 December
2026.

## Defect

All 18 `Reference_Implementation` directories, all 18 `Optimized_Implementation`
directories, and `Additional_Implementations/generic` share a byte-identical
NIST API wrapper
(`sign.c:22-64` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/sign.c#L22`)):

- `crypto_sign_keypair` allocates `uint8_t seed[48]` on the stack
  (`sign.c:23` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/sign.c#L23`)),
  fills it via `randombytes`, passes it to `SNOVA_NAMESPACE(genkeys)`, and
  returns without wiping `seed`.
- `crypto_sign` allocates `expanded_SK skx_d` on the stack
  (`sign.c:41` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/sign.c#L41`);
  `154,752..636,096` bytes across the 18 `Optimized_Implementation` sets and
  `181,536..682,296` bytes across the 18 `Reference_Implementation` sets),
  expands or copies the secret key via `SNOVA_NAMESPACE(sk_expand)` (in
  `snova_ref.c:765-770` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L765`),
  dummy `sk_expand` copies the entire 96-byte compact `sk` contiguously into the
  start of `skx_d`), signs, and returns without wiping `skx_d`.
- Inside the underlying key-generation and signing functions, stack-allocated
  secret trapdoor and vinegar buffers — `T12` and `F12`/`F21` in
  `snova_ref.c:674,783` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L674`),
  `snova_opt_16.c:531,636` (`SNOVA/submission/SNOVA_Round3/Optimized_Implementation/SNOVA_I_K/snova_opt_16.c#L531`),
  and
  `snova_opt_16_5.c:531,636` (`SNOVA/submission/SNOVA_Round3/Optimized_Implementation/SNOVA_V_K/snova_opt_16_5.c#L531`),
  together with `vinegar_in_byte` (`snova_ref.c:877`, `snova_opt_16.c:779`,
  `snova_opt_16_5.c:801`) and `T12coef`/`sk_data` in `expand_T12` — are likewise
  never cleared before return.

By contrast, `Additional_Implementations/AVX2` and `GFNI` define an explicit
compiler-barrier zeroization helper `snova_secure_clear` (`SNOVA_CLEAR_OBJ`) in
`secure_clear.h:10-33` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/secure_clear.h#L10`)
and call it to wipe `seed` in `snova_crypto_sign_keypair`
(`snova_rect_api.h:11` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_api.h#L11`)),
`T12coef` and `sk_data` in `expand_T12`
(`snova_rect.h:683-684` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L683`)),
`T12` and `F12` in `rct_genkeys`
(`snova_rect_keygen.h:374-375` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_keygen.h#L374`)),
and `skx` plus signing intermediates in `rct_sign` / `rct_sign_expanded`
(`snova_rect_sign.h:495-516,532` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_sign.h#L495`)).

## Evidence

The reproducer verifies that all 36 `Reference_Implementation` and
`Optimized_Implementation` directories plus `Additional_Implementations/generic`
share the identical `sign.c`, compiles unmodified `Reference_Implementation/SNOVA_I_K`
and `Optimized_Implementation/SNOVA_I_K` at `-O3`, executes
`crypto_sign_keypair` and `crypto_sign` on driver-allocated `0xA5`-prefilled
`pthread` stacks, zeroes the caller's `sk` buffer immediately after each call,
and inspects the dead thread stacks:

- **Unmodified `Reference_Implementation/SNOVA_I_K` and
  `Optimized_Implementation/SNOVA_I_K`:** the 32-byte secret `sk_seed` (and full
  48-byte `seed`) and the expanded secret trapdoor matrix `T12` (`1,392`
  `GF(16)` elements in `Reference`, `1,392` `uint16_t` expanded elements in
  `Optimized`, plus `F12` and `F21`) remain verbatim in the dead stack frames
  after both `crypto_sign_keypair` and `crypto_sign`.
- **Key reconstruction and fresh-message signing:** reassembling a 96-byte
  secret key `pk[0..16) || recovered_sk_seed || SHAKE256(pk)` from the dead
  stack and the public key alone produces fresh-message signatures accepted
  (`0`) by unmodified `crypto_sign_open`.
- **Controls:** scanning the `0xA5`-prefilled stack before the calls finds `0`
  matches; unmodified `Additional_Implementations/AVX2/SNOVA_I_K` leaves `0`
  copies of `sk_seed` in the dead `crypto_sign_keypair` and `crypto_sign` stacks
  thanks to `SNOVA_CLEAR_OBJ(seed)` and `SNOVA_CLEAR_OBJ(skx)`; and a temporary
  `Optimized_Implementation/SNOVA_I_K` copy adding `snova_secure_clear` wipes on
  `seed`, `skx_d`, `T12`, `T12coef`, `sk_data`, `F12`, and `vinegar_in_byte`
  reduces all secret residue matches to `0`.

## Classification and limits

Low / Confirmed / Implementation: an Asymmetric zeroization omission across the
reference, optimized, and generic trees (already mitigated in the `AVX2` and
`GFNI` trees), matching [QR-UOV-5](/nist/reports/QR-UOV-5.html) and
[SQIsign-8](/nist/reports/SQIsign-8.html).

- Reading the dead stack requires a separate in-process memory-disclosure bug or
  uninitialized stack-reuse path, which is not shown.
- In `sign.c`, `skx_d` sits at a fixed offset in `crypto_sign`'s stack frame
  with `pk_seed` (`pk[0..16)`) and `pk_hash` (`SHAKE256(pk)`) immediately
  flanking `sk_seed` (`snova.h:200-204`), so `sk_seed` is directly identifiable
  from `pk` alone even without prior knowledge of `sk`.

Port `secure_clear.h` (`snova_secure_clear`) from `Additional_Implementations/AVX2`
into `Reference_Implementation`, `Optimized_Implementation`, and
`Additional_Implementations/generic`, and clear `seed`, `skx_d`, `T12`,
`T12coef`, `sk_data`, `F12`, `F21`, `vinegar_in_byte`, `gauss`, and `solution`
on all return paths.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_16.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-16
```
