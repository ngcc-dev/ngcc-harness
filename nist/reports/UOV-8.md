# UOV-8 — Low: Key generation and signing leave secret keys and oil vectors unwiped in heap and stack memory

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 60 directories across Reference_Implementation and Optimized_Implementation (amd64, avx2, gfni, and neon), including unwiped heap sk_t buffers in all 20 _pkc_skc directories (utils_malloc.h:14-17)
Discovery: Trivial
Exploitation: Residue witness: ov_free frees the heap-allocated expanded secret key sk_t (272 KiB to 2.67 MiB, holding sk_seed, O, P1, and S) without clearing it in all _pkc_skc variants, and key generation and signing leave sk_seed, O, vinegar, and x_o1 on the dead stack across all variants; reading the residue requires an in-process memory-disclosure primitive
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

## Defect

The submitted UOV package contains zero secret-zeroization calls across all 60
implementation directories (`Reference_Implementation` and
`Optimized_Implementation/{amd64,avx2,gfni,neon}`, each with 12 parameter/format
directories; byte-identical `utils_malloc.h`, `sign.c`, `ov.c`, and
`ov_keypair.c`):

1. **Unwiped heap secret-key buffers in all 20 `*_pkc_skc` directories.**
   `utils_malloc.h:14-17` (`UOV/submission/UOV-R3/Reference_Implementation/Ip_pkc_skc/utils_malloc.h#L14-L17`)
   defines a length-parameterized deallocator that discards its `len` argument
   and calls `free(ptr)` directly:
   ```c
   static inline void ov_free(void *ptr, size_t len){
       (void) len;
       free(ptr);
   }
   ```
   Both `generate_keypair_pkc_skc`
   (`ov_keypair.c:216-228` (`UOV/submission/UOV-R3/Reference_Implementation/Ip_pkc_skc/ov_keypair.c#L216-L228`))
   and `ov_expand_and_sign`
   (`ov.c:240-255` (`UOV/submission/UOV-R3/Reference_Implementation/Ip_pkc_skc/ov.c#L240-L255`))
   allocate `sk_t *sk = ov_malloc(sizeof(sk_t))` (`278,087` bytes = `271.6 KiB`
   in `Ip_pkc_skc`, `348,704` bytes = `340.5 KiB` in `Is_pkc_skc`, `1,167,440`
   bytes = `1.11 MiB` in `III_pkc_skc`, and `2,801,024` bytes = `2.67 MiB` in
   `V_pkc_skc`), populate `sk->sk_seed`, `sk->O`, `sk->P1`, and `sk->S` (`S` in
   key generation; `P2` in `expand_sk_implicit_s`), and pass the buffer to
   `ov_free(sk, sizeof(sk_t))`, returning the expanded secret material intact to
   the libc heap allocator.

2. **Unwiped stack secrets across all 60 directories (`classic`, `_pkc`, and
   `_pkc_skc`).**
   `crypto_sign_keypair` leaves `sk_seed[32]` on the stack
   (`sign.c:28` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/sign.c#L28`)),
   and `generate_keypair`, `derive_sk_from_seed`, and `generate_keypair_pkc`
   leave `buf[LEN_PKSEED + sizeof(sk->O)]` (`pk_seed || O`, e.g., `16 + 3,330`
   bytes in `Ip`) on the stack
   (`ov_keypair.c:34,117,174` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov_keypair.c#L34`)).
   During signing, `ov_sign_core`
   (`ov.c:97-189` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/ov.c#L97-L189`))
   leaves `vinegar`, `x_o1`, `y` (whose first `_V_BYTE` bytes hold `O * x_o1`),
   and `mat_l1` unwiped on the stack; in `_pkc_skc` signing,
   `derive_sk_from_seed` additionally leaves `pk_seed || O` on the stack.

## Evidence

The reproducer checks all 60 directories, then compiles unmodified
`Reference_Implementation/Ip_pkc_skc` and `Reference_Implementation/Ip` at `-O2`
with `-Wl,--wrap=free` and a driver-owned 8 MiB `pthread` stack prefilled with
`0xA5`:

- **Freed heap block (`Ip_pkc_skc`):** `__wrap_free` snapshots the freed
  `278,087`-byte `sk_t` block immediately before calling `__real_free(ptr)`.
  After both `crypto_sign_keypair` and `crypto_sign`, `sk_seed` (`32` bytes) and
  `O` (`(119 - 45) * 45 = 3,330` bytes) are 100% intact at their exact `sk_t`
  offsets in the freed heap block.
- **Dead thread stack (`Ip` and `Ip_pkc_skc`):** after `crypto_sign_keypair`
  returns and the caller's `sk` buffer is zeroed, `sk_seed` (`32` bytes) and `O`
  (`3,330` bytes) remain intact in the dead stack buffer of `Ip` (and `sk_seed`
  on `Ip_pkc_skc`, where later matrix buffers reuse part of `buf`'s stack
  region while `O` remains intact in the freed heap block). After `crypto_sign`
  returns, `vinegar` (`74` bytes), `x_o1` (`45` bytes), and `O * x_o1` (`74`
  bytes) remain intact on the dead stack in both `Ip` and `Ip_pkc_skc`.
- **Key reconstruction and forgery verification:** reconstructing the `32`-byte
  compressed secret key (or expanding the `278,087`-byte classic secret key via
  `expand_sk`) from the recovered `sk_seed` alone signs a fresh message that
  unmodified `crypto_sign_open` accepts under `pk`.
- **Controls:** the `0xA5`-prefilled stack before the calls has `0` matches, and
  a temporary copy replacing `(void) len;` in `ov_free` with
  `explicit_bzero(ptr, len);` and wiping stack locals with `explicit_bzero`
  leaves `0` matches in both the freed heap block and the dead stack while
  producing byte-identical keys and signatures.

## Classification and limits

Low / Confirmed / Implementation: missing secret zeroization across heap and
stack buffers, despite `ov_free(void *ptr, size_t len)` already accepting the
exact byte length to clear.

- Reading freed heap chunks or dead stack frames requires a separate in-process
  memory-disclosure bug or allocator/stack-reuse leak, which is not shown.
- Only `Reference_Implementation/Ip` and `Reference_Implementation/Ip_pkc_skc`
  were compiled and run; the remaining 58 directories are covered by exact
  source checks (`utils_malloc.h`, `sign.c`, `ov.c`, and `ov_keypair.c` are
  byte-identical across all 60 directories).

Replace `(void) len;` in `ov_free` with a compiler-barrier zeroization such as
`explicit_bzero(ptr, len)` (guarded for `ptr != NULL`), and clear `sk_seed`,
`buf`, `vinegar`, `x_o1`, `r_l1_F1`, `y`, and `mat_l1` before returning from
key-generation and signing functions.

## Reproduction

```sh
python3 UOV/reproduce_uov_8.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py UOV-8
```
