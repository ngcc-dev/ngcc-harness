# SNOVA-16 — Low: All five trees leave secret seeds, expanded keys, or the SHAKE256 vinegar sponge state on the stack

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Key generation and signing across all 73 directories in all five Round 3 trees — all 18 `Reference_Implementation` directories, all 18 `Optimized_Implementation` directories, and `Additional_Implementations/generic` (`sign.c:23,41`, `snova_ref.c:878-886`, `snova_opt_16.c:780-788`, `snova_opt_16_5.c:802-810`, `snova_opt_16_2.c:1040-1048`, `snova_opt_q_r.c:779-787`, `snova_opt_q_s.c:835-843`, `symmetric.c:89-95`, `symmetric_ref.c:45-50`), plus all 36 `Additional_Implementations/AVX2` and `GFNI` directories (`src/snova_core/snova_rect_sign.h:298-306,469`, `src/snova_core/snova_rect.h:655-685`, `src/third_party/keccak_legacy/keccak.c:59-99`); upstream `SNOVA` `main` (`bad3360841`) clears the signing stack with `clear_stack_sign()` and removed the AVX2/GFNI `rct` core, while the frozen Round 3 submission remains affected
Discovery: Trivial
Exploitation: Residue witness: after `crypto_sign_keypair` and `crypto_sign` return, the dead stack in `Reference_Implementation`, `Optimized_Implementation`, and `generic` holds the 48-byte keypair seed and `expanded_SK` (`sk_seed`, `T12`, `F12`, `F21`), and across all five trees — including `Additional_Implementations/AVX2` and `GFNI` (which wipe raw `seed`, `T12`, `F12`, `vinegar_in_byte`, and `skx`) — `crypto_sign` leaves the unwiped 200-byte SHAKE256 vinegar sponge state `v_instance` that absorbed `sk_seed` in a single rate-136 block; inverting `Keccak-f[1600]` four times recovers `sk_seed` verbatim and generates valid fresh-message signatures, though reading the dead stack requires an in-process memory-disclosure primitive
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independent report of `Reference_Implementation` compact-key stack residue by Freeman Slaughter; five-tree SHAKE256 vinegar sponge residue extension (`AVX2`/`GFNI` coverage and remediation gap) by Bhabani Sankar Das (@007bsd), with AI assistance
Date: 2026-12-19

Freeman Slaughter independently reported the `Reference_Implementation`
`expanded_SK` compact-key stack residue (`snova_ref.c:765-770`, where dummy
`sk_expand` copies all 96 bytes of `sk` into the head of `skx_d`) on 11 December
2026. Extended on 19 December 2026 following Bhabani Sankar Das's report that
the unwiped SHAKE256 vinegar sponge context `v_instance` leaves a
`sk_seed`-equivalent 200-byte Keccak state on the dead stack across all five
trees — including `Additional_Implementations/AVX2` and `GFNI`, which the
initial version of this report had recorded as already mitigated, and including
`Optimized_Implementation` even after applying the initial non-sponge wipe list.

## Defect

Two overlapping zeroization omissions leave key-equivalent material on the dead
stack across all 73 directories in the frozen Round 3 archive:

1. **Unwiped seeds, `expanded_SK`, and signing intermediates (`Reference_Implementation`, `Optimized_Implementation`, `Additional_Implementations/generic` — 37 directories):**
   All 18 `Reference_Implementation` directories, all 18
   `Optimized_Implementation` directories, and
   `Additional_Implementations/generic` share a byte-identical NIST API wrapper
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
     dummy `sk_expand` copies the entire 96-byte compact `sk` contiguously into
     the start of `skx_d`), signs, and returns without wiping `skx_d`.
   - Inside the underlying key-generation and signing functions, stack-allocated
     secret trapdoor and vinegar buffers — `T12` and `F12`/`F21` in
     `snova_ref.c:674,783` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L674`),
     `snova_opt_16.c:531,636` (`SNOVA/submission/SNOVA_Round3/Optimized_Implementation/SNOVA_I_K/snova_opt_16.c#L531`),
     and
     `snova_opt_16_5.c:531,636` (`SNOVA/submission/SNOVA_Round3/Optimized_Implementation/SNOVA_V_K/snova_opt_16_5.c#L531`),
     together with `vinegar_in_byte` (`snova_ref.c:877`, `snova_opt_16.c:779`,
     `snova_opt_16_5.c:801`) and `T12coef`/`sk_data` in `expand_T12` — are
     likewise never cleared before return.

2. **Unwiped SHAKE256 vinegar sponge state across all five trees (all 73 directories, including `Additional_Implementations/AVX2` and `GFNI`):**
   `Additional_Implementations/AVX2` and `GFNI` define an explicit
   compiler-barrier zeroization helper `snova_secure_clear` (`SNOVA_CLEAR_OBJ`)
   in
   `secure_clear.h:10-33` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/secure_clear.h#L10`)
   and call it on `seed` in `snova_crypto_sign_keypair`
   (`snova_rect_api.h:11` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_api.h#L11`)),
   `T12coef` and `sk_data` in `expand_T12`
   (`snova_rect.h:683-684` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L683`)),
   `T12` and `F12` in `rct_genkeys`
   (`snova_rect_keygen.h:374-375` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_keygen.h#L374`)),
   and `vinegar_in_byte`, `skx`, and signing arrays in `rct_sign` /
   `rct_sign_expanded`
   (`snova_rect_sign.h:469,495-516,532` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_sign.h#L469`)).
   However, `rct_sign_expanded` never clears the stack-local `keccak_ctx v_instance`
   (`snova_rect_sign.h:298-306,469` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect_sign.h#L298`)):
   ```c
   uint8_t vinegar_in_byte[NUM_GEN_SEC_BYTES];
   keccak_ctx v_instance;
   shake_init(&v_instance, 256);
   shake_absorb(&v_instance, seed + SEED_LENGTH_PUBLIC, SEED_LENGTH_PRIVATE);
   shake_absorb(&v_instance, digest, BYTES_DIGEST);
   shake_absorb(&v_instance, salt, BYTES_SALT);
   shake_absorb(&v_instance, &num_sign, 1);
   shake_finalize(&v_instance);
   shake_squeeze(&v_instance, vinegar_in_byte, NUM_GEN_SEC_BYTES);
   ...
   SNOVA_CLEAR_OBJ(vinegar_in_byte); /* v_instance is never cleared */
   ```
   Similarly, `expand_T12` in
   `snova_rect.h:655-685` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L655`)
   clears `T12coef` and `sk_data` without clearing `keccak_ctx state`, and the
   vendored SHAKE implementation in
   `keccak.c:59-99` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/third_party/keccak_legacy/keccak.c#L59`)
   performs no zeroization. The same unwiped `shake_t v_instance` appears in
   `snova_ref.c:878-886` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L878`),
   `snova_opt_16.c:780-788` (`SNOVA/submission/SNOVA_Round3/Optimized_Implementation/SNOVA_I_K/snova_opt_16.c#L780`),
   `snova_opt_16_5.c:802-810` (`SNOVA/submission/SNOVA_Round3/Optimized_Implementation/SNOVA_V_K/snova_opt_16_5.c#L802`),
   `snova_opt_16_2.c:1040-1048` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_16_2.c#L1040`),
   `snova_opt_q_r.c:779-787` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_q_r.c#L779`),
   and
   `snova_opt_q_s.c:835-843` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_q_s.c#L835`),
   while `shake_release` is a no-op `(void)instance;` and one-shot `shake256`
   leaves `shake_t instance` unwiped in
   `symmetric.c:86-95` (`SNOVA/submission/SNOVA_Round3/Optimized_Implementation/SNOVA_I_K/symmetric.c#L86`)
   and
   `symmetric_ref.c:42-50` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/symmetric_ref.c#L42`).

   Because the absorbed vinegar input is `32 + 64 + 16 + 1 = 113` bytes —
   strictly less than SHAKE256's 136-byte rate — the sponge performs zero
   absorption permutations before `shake_finalize`, so the final 200-byte state
   after squeezing `NUM_GEN_SEC_BYTES` bytes (`464` bytes = `4` blocks on
   `SNOVA_I_K`) is `Keccak-f[1600]^4(pad(sk_seed || digest || salt || num_sign) || 0^64)`.
   Because `Keccak-f[1600]` is an efficiently invertible bijection, the unwiped
   200-byte sponge state is directly equivalent to `sk_seed`.

## Evidence

The reproducer verifies pinned SHA-256 digests and unwiped source sites across
all 73 directories in all five Round 3 trees, compiles unmodified
`Reference_Implementation/SNOVA_I_K`, `Optimized_Implementation/SNOVA_I_K`,
`Additional_Implementations/AVX2/SNOVA_I_K`, and (on GFNI-capable hosts)
`Additional_Implementations/GFNI/SNOVA_I_K` at `-O3` together with three
remediation/control builds, executes `crypto_sign_keypair` and `crypto_sign` on
driver-owned `0xA5`-prefilled `pthread` stacks, zeroes the caller's `sk`
immediately after each call, and inspects the dead thread stacks:

- **Unmodified `Reference_Implementation/SNOVA_I_K` and
  `Optimized_Implementation/SNOVA_I_K`:** the 32-byte secret `sk_seed` (and
  full 48-byte `seed`), expanded trapdoor `T12` (`1,392` `GF(16)` elements in
  `Reference`, `1,392` `uint16_t` expanded elements in `Optimized`), and the
  exact 200-byte SHAKE256 vinegar sponge state (and its 64-byte capacity) all
  remain verbatim on the dead stack. Reassembling `sk` from either the
  `pk_seed`/`pk_hash` flanks or by inverting `Keccak-f[1600]` four times on the
  dead-stack `v_instance` produces fresh-message signatures accepted (`0`) by
  unmodified `crypto_sign_open`.
- **Unmodified `Additional_Implementations/AVX2/SNOVA_I_K` and
  `Additional_Implementations/GFNI/SNOVA_I_K`:** raw `seed`, `sk_seed`, and
  `T12` leave `0` matches (`SNOVA_CLEAR_OBJ` wipes them), **yet** the full
  200-byte `v_instance` Keccak state and its 64-byte capacity remain verbatim
  (`1` match each) on the dead `crypto_sign` stack. Scanning the dead stack
  blindly using only public `keccak_ctx` metadata (`pos = 56`, `rate = 136`,
  `delim = 0x1F`, `squeezing = 1`), applying `Keccak-f[1600]^{-1}` four times,
  validating the public digest, salt, padding (`0x1F .. 0x80`), and zero
  capacity, and extracting `st_0[0..32)` recovers `sk_seed` verbatim and signs
  a fresh message accepted (`0`) by unmodified `crypto_sign_open` in both
  `AVX2` and `GFNI`.
- **Remediation-gap witness (`opt_wipes_added`):** an `Optimized_Implementation`
  copy patched with only the initial SNOVA-16 non-sponge wipes (`seed`,
  `skx_d`, `T12`, `T12coef`, `sk_data`, `F12`, `vinegar_in_byte`) reduces raw
  `sk_seed` and `T12` matches to `0`, yet still leaves the 200-byte vinegar
  sponge state (`1` match), from which `Keccak-f[1600]^{-1}` still recovers
  `sk_seed` and produces accepted fresh-message signatures.
- **Controls:** scanning the `0xA5`-prefilled stacks before calls finds `0`
  matches for `sk_seed`, `T12`, and sponge capacity; adding
  `SNOVA_CLEAR_OBJ(v_instance)` (`snova_rect_sign.h:469`) and
  `SNOVA_CLEAR_OBJ(state)` (`snova_rect.h:685`) to `AVX2`, and adding wipes of
  `v_instance` and `shake256`'s `instance` to `Optimized`, reduces all raw and
  sponge residue matches to `0` (`blind_sponge_recovered = 0`) while preserving
  byte-identical public keys and signatures.

## Classification and limits

Low / Confirmed / Implementation: key-equivalent stack residue left after
returning from the NIST signing API across all five Round 3 trees, matching
[FAEST-8](/nist/reports/FAEST-8.html), [SDitH-10](/nist/reports/SDitH-10.html),
[QR-UOV-5](/nist/reports/QR-UOV-5.html), and [SQIsign-8](/nist/reports/SQIsign-8.html).

- Reading the dead stack requires a separate in-process memory-disclosure bug or
  uninitialized stack-reuse path, which is not shown.
- **Upstream status:** upstream `SNOVA` `main` (`bad3360841`, 13 December 2026)
  clears the optimized signing stack frame via `clear_stack_sign()` (budgeting
  `2 * sizeof(shake_t)`) and removed the Round 3 AVX2/GFNI `rct` core (archived
  at `9b3455c58f`). The frozen NIST On-Ramp Round 3 submission archive remains
  affected across all five trees.

In `Additional_Implementations/AVX2` and `GFNI`, call
`SNOVA_CLEAR_OBJ(v_instance)` alongside `SNOVA_CLEAR_OBJ(vinegar_in_byte)`
(`snova_rect_sign.h:469`, on all exit paths) and `SNOVA_CLEAR_OBJ(state)` in
`expand_T12` (`snova_rect.h:685`), or zeroize inside `keccak.c`. In
`Reference_Implementation`, `Optimized_Implementation`, and
`Additional_Implementations/generic`, port `snova_secure_clear` and wipe
`seed`, `skx_d`, `T12`, `T12coef`, `sk_data`, `F12`, `F21`, `vinegar_in_byte`,
`v_instance`, `shake256`'s `instance`, `gauss`, and `solution` on all return
paths (or adopt upstream `main`'s whole-frame `clear_stack_sign()` wipe).

## Reproduction

```sh
python3 SNOVA/reproduce_snova_16.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-16
```
