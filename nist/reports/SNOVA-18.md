# SNOVA-18 — Informational: bundled deterministic DRBGs omit initialization guards and OS entropy backends across all five trees

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Bundled randombytes implementations across all 73 directories in all five submitted trees: rng.c in Reference_Implementation (18), Optimized_Implementation (18), and Additional_Implementations/generic (1), plus author-written src/snova_core/drbg.c in Additional_Implementations/AVX2 (18) and GFNI (18)
Discovery: Trivial
Exploitation: Integration hazard outside the seeded KAT harness: calling crypto_sign_keypair without randombytes_init succeeds (0) from zero-initialized static AES-256-CTR state (reseed_counter == 0) and emits the identical deterministic keypair across processes and across trees; no OS CSPRNG backend is shipped
Remediation: Local
Credit: Freeman Slaughter; five-tree AVX2/GFNI snova_core/drbg.c audit and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12

Freeman Slaughter reported on 11 December 2026 that `Reference_Implementation`
ships NIST's KAT `AES256_CTR_DRBG` (`rng.c`) without checking whether
`randombytes_init` has been called, so an unseeded `crypto_sign_keypair` call
generates a fixed predictable keypair from all-zero global state. Surveying all
five submitted trees shows that SNOVA provides no operating-system CSPRNG
backend anywhere in the package and that the SNOVA authors also wrote a separate
custom `src/snova_core/drbg.c` inside `Additional_Implementations/AVX2` and
`GFNI` with the exact same unguarded zero-initialized static state.

## Defect

1. **Reference, Optimized, and generic trees (37 directories):** all 37
   directories compile NIST's deterministic KAT harness file
   `rng.c` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/rng.c#L34`),
   which defines file-scope zero-initialized
   `AES256_CTR_DRBG_struct DRBG_ctx;` (`Key = 0^32`, `V = 0^16`,
   `reseed_counter = 0`). `randombytes_init` sets `DRBG_ctx.reseed_counter = 1`
   (`rng.c:164` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/rng.c#L164`)),
   but `randombytes`
   (`rng.c:167-195` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/rng.c#L167`))
   never checks `DRBG_ctx.reseed_counter == 0`.
2. **Author-written `snova_core/drbg.c` in AVX2 and GFNI trees (36
   directories):** unlike `FAEST`, `MAYO`, `SQIsign`, and `UOV` (which separate
   NIST's KAT `rng.c` from an OS or OpenSSL CSPRNG backend), all 36
   `Additional_Implementations/AVX2` and `GFNI` directories place an
   author-written DRBG directly inside `src/snova_core/`:
   `drbg.c:9-13` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/drbg.c#L9`)
   declares
   `static struct { uint8_t Key[32]; uint8_t V[16]; int reseed_counter; } S;`,
   and even though `drbg.c` was custom-written with `SNOVA_CLEAR_OBJ` zeroization
   (`drbg.c:39-40,54,72-73` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/drbg.c#L39`)),
   `randombytes` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/drbg.c#L57`)
   still omits any `S.reseed_counter == 0` check (and has no synchronization on
   `S`).
3. **No OS entropy backend in any tree:** none of the 73 directories in the
   Round 3 package includes an operating-system entropy source (`getrandom`,
   `/dev/urandom`, `BCryptGenRandom`, `arc4random_buf`, or `RAND_bytes`).

Because both `rng.c` and `drbg.c` run `AES-256-ECB` over `Key = 0^32` and
increment `V` from `0^16` before encrypting (`V = 1, 2, 3`), calling
`crypto_sign_keypair` before `randombytes_init` draws the exact same 48-byte
seed (`AES256_0(1) || AES256_0(2) || AES256_0(3)`) in every tree.

## Evidence

The reproducer checks all 73 directories (`37` byte-identical `rng.c` files and
`36` byte-identical `src/snova_core/drbg.c` files), confirms that no submitted
source references an OS CSPRNG API, builds unmodified `SNOVA_I_K` binaries from
`Reference_Implementation`, `Optimized_Implementation`, and
`Additional_Implementations/AVX2`, and runs each in isolated child processes:

- **Unseeded `crypto_sign_keypair` across processes and across trees:** two
  independent unseeded process runs of `Reference`, `Optimized`, and `AVX2`
  (`snova_core/drbg.c`) all return `0` and emit the **byte-identical** 376-byte
  `pk` and 96-byte `sk` matching `genkeys(AES256_0(1) || AES256_0(2) || AES256_0(3))`.
- **Seeded controls:** calling `randombytes_init` with two distinct 48-byte
  entropy inputs produces distinct keypairs that differ from the uninitialized
  zero-state keypair across all three trees.
- **Initialization-guard control:** a temporary `AVX2` copy adding
  `if (S.reseed_counter == 0) return -1;` in `drbg.c` (together with status
  propagation in `snova_rect_api.h`, see [SNOVA-19](/nist/reports/SNOVA-19.html)) rejects
  unseeded `crypto_sign_keypair` with `-1` and accepts seeded calls (`0`).

## Classification and limits

Informational / Confirmed / Implementation:

- Under the [NIST evaluation baseline](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/doc/NIST-rules.md) (`NIST-API-notes.pdf`
  pp. 2–3), `AES256_CTR_DRBG` (`rng.c`) is NIST's mandatory deterministic KAT
  harness fixture, where `PQCgenKAT_sign` always calls `randombytes_init` first
  (and `MQOM`, `QR-UOV`, and `SDitH` ship the same NIST `rng.c`).
- The reporter proposed Medium for `Reference_Implementation`. Under our
  methodology, missing initialization guards in a deterministic KAT DRBG fixture
  are an integration hazard outside the seeded KAT contract rather than a break
  of the cryptographic scheme under a working CSPRNG, so this is rated
  Informational. The SNOVA-specific sharper point is architectural: placing a
  custom zero-initialized `drbg.c` inside `src/snova_core/` in `AVX2` and `GFNI`
  makes the KAT DRBG look like part of the core library.

Move `rng.c` and `drbg.c` into dedicated `kat/` or `test/` targets outside
`snova_core`, fail closed (`return -1;`) whenever `reseed_counter == 0` (and
check the return value in `crypto_sign_keypair` / `crypto_sign`, see
[SNOVA-19](/nist/reports/SNOVA-19.html)), and supply or require an OS CSPRNG `randombytes` for
non-KAT builds.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_18.py
```

The script requires Python 3 and a C11 compiler (using `AVX2` on capable x86-64
hosts and `snova_core`'s `SNOVA_ARCH_REF=1` fallback elsewhere), runs in about
3 s, and modifies no submitted file.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-18
```
