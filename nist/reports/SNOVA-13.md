# SNOVA-13 — Medium: Unsynchronized cold-start table initialization corrupts concurrent calls and produces keyless-forgeable public keys

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Cold-start concurrent calls in all 18 Reference_Implementation sets (snova_ref.c:227-247), all 18 Optimized_Implementation sets (snova_opt_16.c:237-241 and snova_opt_16_5.c:133,237-241, with P22=0 keygen on the six Category V l=5 sets), Additional_Implementations/generic, and Additional_Implementations/AVX2 and GFNI (snova_rect.h:465,761)
Discovery: Moderate
Exploitation: Overlapping first calls race on unsynchronized lazy initialization (clearing first_time before populating field, S-matrix, and ABQ tables); concurrent cold-start key generation in Reference_Implementation and Category V Optimized_Implementation outputs P22 = 0 public keys under which any message can be signed from pk alone without the secret key
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; cold-start and concurrent-keygen race patterns in NGCC by Bhabani Sankar Das (@007bsd), with AI assistance
Date: 2026-12-11

## Defect

Unlike [SNOVA-6](/nist/reports/SNOVA-6.html) (where single-threaded `Reference_Implementation`
`crypto_sign_open` omits `snova_init()` in `pk_expand` and fails closed on the
first verification), every submitted SNOVA implementation tree initializes
process-global field, `S`-power, and `ABQ` tables lazily on first entry without
synchronization:

1. **`Reference_Implementation` (all 18 directories) and
   `Additional_Implementations/generic/snova_ref.c`:** `snova_init`
   (`snova_ref.c:227-247` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L227`))
   clears `first_time = 0` at line 228 *before* populating the zero-initialized
   globals `gf_multtab`, `gf_invtab`, `gf_addtab` (`init_gf_tables`), `gf_S`
   (`gen_S_array`), and `fixed_abq` (`gen_fixed_ABQ`):
   ```c
   static void snova_init(void) {
       first_time = 0;
       init_gf_tables();
       gen_S_array();
       gen_fixed_ABQ("SNOVA_ABQ");
   }
   ```
2. **`Optimized_Implementation` (all 18 directories) and
   `Additional_Implementations/generic/snova_opt_*.c`:** the `SNOVA_INIT` macro
   (`snova_opt_16.c:237-241` (`SNOVA/submission/SNOVA_Round3/Optimized_Implementation/SNOVA_I_K/snova_opt_16.c#L237`)
   and
   `snova_opt_16_5.c:237-241` (`SNOVA/submission/SNOVA_Round3/Optimized_Implementation/SNOVA_V_K/snova_opt_16_5.c#L237`);
   likewise `snova_opt_16_2.c:315,339`, `snova_opt_q_r.c:156,164`, and
   `snova_opt_q_s.c:156,164`) clears `first_time = 0` before calling
   `snova_init()`. On the twelve Category I and III `l = 4` sets
   (`snova_opt_16.c`), `gf_multtab` and `gf_Sx` are compile-time constants while
   `snova_init()` populates `fixed_abq` / `fixedAm` / `fixedBm` / `fixedq1` /
   `fixedq2`; on the six Category V `l = 5` sets (`snova_opt_16_5.c:129-133`),
   `gf_multtab`, `gf_invtab`, `gf_addtab`, `gf_S`, and `gf_Sx` are
   zero-initialized at startup and populated at runtime inside `snova_init()`.
3. **`Additional_Implementations/AVX2` and `GFNI` (all 18 directories each):**
   `rct_init`
   (`snova_rect.h:738-762` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L738`))
   tests `if (rct_inited) return;` without atomic or mutex synchronization,
   rewrites global lookup tables including `memset(rct_S, 0, sizeof(rct_S))` at
   `snova_rect.h:465` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L465`),
   and sets `rct_inited = 1` at line 761.

### Keyless-forgeable `P22 = 0` public keys from cold-start key generation

When two or more threads concurrently make the process's first call to
`crypto_sign_keypair` in any of the 18 `Reference_Implementation` sets or any of
the 6 Category V (`l = 5`) `Optimized_Implementation` sets, Thread A clears
`first_time = 0` on entry and begins computing `gf_multtab`, `gf_S`/`gf_Sx`, and
`fixed_abq` (including `SHAKE256("SNOVA_ABQ")`). Thread B observes
`first_time == 0`, skips initialization, and executes `expand_T12` and the
`F12` / `P22` matrix multiplications while `gf_S`/`gf_Sx` and/or `gf_multtab`
are still zero:

- Every product in `gen_a_FqS` (`expand_T12`) or `P22` evaluates to `0`.
- `crypto_sign_keypair` returns `0` (success) and emits
  `pk = seed_public || 0` (`P22 = 0`) together with
  `sk = seed_public || seed_private || SHAKE256(pk)`.

Because `P22 = -T12^T P11 T12 - T12^T P12 - P21 T12 = 0` is the **exact,
algebraically valid SNOVA public key corresponding to the zero trapdoor
`T12 = 0`**, any party holding `pk` alone can sign arbitrary messages without
`sk` by running the standard SNOVA signing equation with `T12 = 0`
(`F12 = P12`, `F21 = P21`, both expanded from `pk[0..16)`). Conversely, once
`snova_init()` finishes, the legitimate owner's `sk` expands to a nonzero
`T12 != 0` that no longer matches `pk`, so all subsequent signatures generated
by the key owner fail verification.

## Evidence

The reproducer checks pinned SHA-256 digests across all four trees and runs two
independent sets of runtime checks:

- **ThreadSanitizer (`-fsanitize=thread`) cold-start checks:** on both
  unmodified `Reference_Implementation/SNOVA_I_K` and unmodified
  `Optimized_Implementation/SNOVA_V_K` linked with a thread-safe `randombytes`,
  2-thread cold-start `crypto_sign_keypair` and 2-thread cold-start
  `crypto_sign` immediately report `ThreadSanitizer: data race` on `first_time`
  and the global field/`S`/`ABQ` tables. Single-threaded controls and temporary
  copies guarding `snova_init()` with `pthread_once` report zero TSan warnings.
- **Unmodified `-O3` cold-start `P22 = 0` keygen and keyless signing:** in a
  `fork()`-before-init harness on both `Reference_Implementation/SNOVA_I_K` and
  `Optimized_Implementation/SNOVA_V_K`, concurrent cold-start
  `crypto_sign_keypair` calls return `0` with `P22 = 0`. Post-init verification
  confirms that (1) the owner's `crypto_sign(..., sk)` signature is rejected by
  unmodified `crypto_sign_open(..., pk)` (`-1`), and (2) after wiping `sk`,
  signing a fresh ephemeral message from `pk` alone with `T12 = 0` produces a
  signature accepted by unmodified `crypto_sign_open(..., pk)` (`0`), while
  failing under an honest public key (`-1`) and on a 1-bit-altered message
  (`-1`). Serial cold-start runs and `pthread_once`-guarded controls produce
  `0` `P22 = 0` or inconsistent keypairs.

## Classification and limits

Medium / Confirmed / Implementation: NIST's C API does not require thread
safety and single-threaded initialization is unaffected (apart from
[SNOVA-6](/nist/reports/SNOVA-6.html)), but clearing `first_time` before populating global
tables turns a narrow cold-start concurrency window in `crypto_sign_keypair`
into silent generation of `P22 = 0` public keys that are universally signable
from `pk` alone.

Precompute the constant `GF(q)`, `S`, and `SNOVA_ABQ` tables at compile time
(`static const`), or guard one-time initialization with `pthread_once` /
C11 `call_once` so no caller can observe `first_time == 0` (or `rct_inited`)
before every table is initialized and published with release-acquire ordering.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_13.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-13
```
