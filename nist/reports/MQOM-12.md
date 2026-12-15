# MQOM-12 — Low: AVX-512 streaming verifier allocates 64-byte-aligned context via malloc and crashes on a public header

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Streaming verification contexts (`OT_stream_verify_ctx_t` and `CT_stream_verify_ctx_t`) across all 18 parameter sets and all 36 `Reference_Implementation` and `Optimized_Implementation` directories (byte-identical per variant) under default AVX-512 builds (`KECCAK_PLATFORM=avx512`, `_Alignof == 64`); hardware `SIGSEGV` crashes trigger on `mqom3_cat5_gf16_short_ot` (default native AVX-512 on Intel AVX-512 and AMD Zen 4 GCC 15.2) and `mqom3_cat5_gf16_fast_ot` (`-mprefer-vector-width=256` / Intel AVX-512), while UBSan catches the 64-byte alignment UB on both OT and CT AVX-512 builds; non-AVX-512 builds (`avx2`, `opt64`, `aarch64`, `armv7m`, `arm32_neon`, `plain32`, all `_Alignof == 8`) and other `mqom_malloc` sites are unaffected
Discovery: Moderate
Exploitation: Unauthenticated denial-of-service crash on AVX-512 streaming verifiers: a 100-byte publicly crafted header (`sig_id`, zero `salt`, valid grinding `nonce`, zero `pk`, no secret key, no signature body) terminates unmodified `OT_StreamedVerify_Update` with `SIGSEGV` on `mqom3_cat5_gf16_short_ot` even under stock unhooked glibc `malloc` whenever the context lands at `16` or `48 mod 64` (and identically on `mqom3_cat5_gf16_fast_ot` under `-mprefer-vector-width=256`); no memory corruption or key disclosure was shown
Remediation: Local
Credit: Freeman Slaughter; independent AVX-512/AVX2/CT scope audit, natural-allocator and residue-matrix verification, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

Across all 36 submitted C directories (18 `Reference_Implementation` and 18
`Optimized_Implementation`, byte-identical per variant), the default `Makefile`
enables `-march=native`
(`Makefile:35-51` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/Makefile#L35-L51`))
and auto-selects `KECCAK_PLATFORM=avx512` on any x86-64 host advertising
AVX-512F and AVX-512VL
(`Makefile:744-799` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/Makefile#L744-L799`)).
In that backend, XKCP declares 64-byte state alignment at
`sha3/avx512/KeccakP-1600-SnP.h:34` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/sha3/avx512/KeccakP-1600-SnP.h#L34`)
(`#define KeccakP1600_stateAlignment 64`), which propagates upward through the
struct hierarchy:

1. `sha3/KeccakSponge.h:27-33,65` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/sha3/KeccakSponge.h#L27-L33`)
   applies `ALIGN(KeccakP1600_stateAlignment)` (`__attribute__((aligned(64)))`)
   to `KeccakWidth1600_SpongeInstance`.
2. `sha3/KeccakHash.h:36-40` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/sha3/KeccakHash.h#L36-L40`)
   and
   `xof.h:437-440` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/xof.h#L437-L440`)
   embed `KeccakWidth1600_SpongeInstance` inside `Keccak_HashInstance` and
   `xof_context`.
3. `verify_stream_ot.h:55-88` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/verify_stream_ot.h#L55-L88`)
   and
   `verify_stream_ct.h:30-59` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_fast_ct/verify_stream_ct.h#L30-L59`)
   embed `xof_context com2_ctx` and `xof_context presigid_ctx` directly inside
   `OT_stream_verify_ctx_t` and `CT_stream_verify_ctx_t`, giving both structs
   `_Alignof == 64` across all 18 AVX-512 parameter sets.

Both streaming verifier initializers nevertheless allocate their over-aligned
context using `mqom_malloc`, which wraps standard `malloc` (only 16-byte
aligned on x86-64 glibc;
`common.h:123-124,211,222` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/common.h#L123-L124`)),
followed by `memset(ctx, 0, sizeof(*ctx))` (fused to `calloc` by GCC `-O3`):

- `OT_StreamedVerify_Init` at
  `verify_stream_ot.c:148-154` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/verify_stream_ot.c#L148-L154`):
  ```c
  ctx = mqom_malloc(sizeof(OT_stream_verify_ctx_t));
  if (ctx == NULL) {
      return NULL;
  }
  memset(ctx, 0, sizeof(*ctx));
  ```
- `CT_StreamedVerify_Init` at
  `verify_stream_ct.c:129-135` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_fast_ct/verify_stream_ct.c#L129-L135`):
  ```c
  ctx = mqom_malloc(sizeof(CT_stream_verify_ctx_t));
  if (ctx == NULL) {
      return NULL;
  }
  memset(ctx, 0, sizeof(*ctx));
  ```

Whenever `malloc`/`calloc` returns a pointer with `(uintptr_t)ctx % 64` in
`{16, 32, 48}` (three-quarters of possible 16-byte-aligned heap addresses),
every typed dereference of `ctx` violates C11 over-aligned object alignment.

In `mqom3_cat5_gf16_short_ot` (`TAU = 25`) and `mqom3_cat5_gf16_fast_ot`
(`TAU = 36`), the field `i_star` lies at `offsetof(OT_stream_verify_ctx_t,
i_star) == 0x160` (`352` bytes, which is `0 mod 32` and `32 mod 64`). When GCC
auto-vectorizes the header post-processing loop in `process_header` at
`verify_stream_ot.c:48-50` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/verify_stream_ot.c#L48-L50`):

```c
for (e = 0; e < MQOM3_PARAM_TAU; e++) {
    ctx->hidden_leaf_idxs[e] = (uint32_t)(MQOM3_PARAM_TAU * (uint32_t)ctx->i_star[e] + e);
}
```

the compiler trusts `_Alignof(OT_stream_verify_ctx_t) == 64` and concludes that
`&ctx->i_star[0]` (`ctx + 0x160`) is 32-byte aligned, emitting an aligned
256-bit vector load `vmovdqa 0x160(...), %ymm*`:

- On `mqom3_cat5_gf16_short_ot` (`TAU = 25`), default native AVX-512 (`make`)
  emits aligned `vmovdqa 0x160(...), %ymm*` on both Intel AVX-512 and AMD Zen 4
  (GCC 15.2). Because `0x160 % 32 == 0`, any heap placement with `ctx % 64` in
  `{16, 48}` places `ctx + 0x160` at `16 mod 32` and triggers an immediate
  hardware `#GP` / `SIGSEGV` as soon as a 100-byte header passes
  `DeriveChallenge`.
- On `mqom3_cat5_gf16_fast_ot` (`TAU = 36`), `-mprefer-vector-width=256` (the
  default on Intel AVX-512 targets such as `-march=skylake-avx512`) emits the
  same aligned `vmovdqa 0x160(...), %ymm*` and crashes identically with
  `SIGSEGV`. Under AMD Zen 4 `-march=native` (`-mprefer-vector-width=none`),
  GCC 15.2 widens the load to a 512-bit `vmovdqu16 0x160(...), %zmm*` because
  `0x160` is `32 mod 64` rather than `0 mod 64`; that build avoids the hardware
  fault but still exhibits C11 alignment UB (trapped by UBSan).

No other `mqom_malloc`-allocated MQOM struct exceeds 16-byte alignment, and all
six non-AVX-512 Keccak backends
(`sha3/avx2/KeccakP-1600-SnP.h:34` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/sha3/avx2/KeccakP-1600-SnP.h#L34`),
`sha3/opt64/KeccakP-1600-SnP.h:77` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/sha3/opt64/KeccakP-1600-SnP.h#L77`),
`aarch64`, `armv7m`, `arm32_neon`, and `plain32`) define
`KeccakP1600_stateAlignment 8`, giving `_Alignof == 8`.

## Evidence

The standalone reproducer pins 12 shared source/header files by SHA-256 and
pins all 36 `Makefile`s across all 36 `Reference_Implementation` and
`Optimized_Implementation` directories (exact variant line 1 plus SHA-256 of
the shared body from line 2 onward), pins all 12 allocation-bearing files by
SHA-256 across all 36 directories and checks all 32 exact `mqom_malloc` and
`mqom_calloc` call sites in every directory, probes all 18
AVX-512 parameter-set struct layouts, compiles unmodified targets in a
temporary directory via `make` with explicit `CC=gcc`, requires `objdump` and
a 64-bit Linux glibc host, and PASS-gates every claim:

- **18-set layout and complete heap-allocation audit:** all 18 AVX-512
  parameter sets (9 OT and 9 CT) have `_Alignof(stream_verify_ctx_t) == 64`,
  while every other non-byte-buffer type allocated via `mqom_malloc` or
  `mqom_calloc` (`blc_key_t`, `piop_cache`, `field_ext_elt`, and all ten
  `SeedExpand_cache*` variants across `seed_expand.h`) has alignment `<= 16`.
  Both `cat5_gf16_short_ot` (`TAU = 25`) and `cat5_gf16_fast_ot` (`TAU = 36`)
  have `offsetof(OT_stream_verify_ctx_t, i_star) == 0x160` and a `100`-byte
  header (`64`-byte `sig_id` + `32`-byte `salt` + `4`-byte `nonce`). Mandatory
  `objdump` disassembly PASS-gates aligned `vmovdqa 0x160(...), %ymm*` in
  `verify_stream_ot.o` for both default native `cat5_gf16_short_ot` and
  `-mprefer-vector-width=256` `cat5_gf16_fast_ot`.
- **Natural unhooked glibc `malloc` crash (`cat5_gf16_short_ot`, default native
  AVX-512):** feeding a 100-byte publicly crafted header (`sig_id[i] = 0x40 + i`,
  zero `salt`, zero `pk`, grinding `nonce = 2337` = `21 09 00 00`, no secret
  key, no signature body) to unmodified `OT_StreamedVerify_Update` across
  prealloc sizes `[0, 16, 32, 48, 64]` PASS-gates all four mod-64 residues
  `{0, 16, 32, 48}` on 64-bit glibc: crashing with `SIGSEGV` (`rc = -11`) on
  both `16` and `48 mod 64` (`pre = 0` at `16`, `pre = 16` at `48`, and
  `pre = 48` at `16` on the test host) and returning `0` on both `0` and
  `32 mod 64` (`pre = 32` at `0` and `pre = 64` at `32`).
- **Controlled `--wrap=malloc/calloc/free` residue matrix:** on both unmodified
  `cat5_gf16_short_ot` (native AVX-512, `nonce = 2337`) and unmodified
  `cat5_gf16_fast_ot` (`-mprefer-vector-width=256`, `nonce = 1334` =
  `36 05 00 00`), `aligned64 -> 0`, `0 -> 0`, `16 -> SIGSEGV (-11)`, `32 -> 0`,
  and `48 -> SIGSEGV (-11)`.
- **Failing-nonce control (`nonce = 0`):** on `cat5_gf16_short_ot` at `res = 16`
  and `res = 48`, `OT_StreamedVerify_Update` returns `-1` cleanly without
  crashing because `DeriveChallenge` rejects before the vectorized loop.
- **UBSan confirmation on both OT and CT (`-fsanitize=alignment
  -fno-sanitize-recover=alignment`):** AVX-512 `cat5_gf16_short_ot` and
  `cat5_gf16_fast_ct` pass cleanly at `aligned64` and `0` and trap at `16`,
  `32`, and `48` with `requires 64 byte alignment` at
  `verify_stream_ot.c:154` (OT) and `verify_stream_ct.c:135` (CT). CT emits no
  aligned YMM/ZMM loads on `ctx`, so no hardware fault was observed on CT.
- **AVX2 control (`FORCE_PLATFORM_AVX2=1` on `cat5_gf16_short_ot`):**
  `_Alignof == 8`, passing both Release and UBSan cleanly (`ret = 0`) at all 5
  placements (`aligned64`, `0`, `16`, `32`, `48`).
- **Repaired allocator control:** replacing `mqom_malloc` for `ctx` with
  `posix_memalign(&raw_ctx, align, sizeof(*ctx))` in a temporary copy of
  `OT_StreamedVerify_Init` and `CT_StreamedVerify_Init` produces `mod 64 = 0`
  and passes both Release and UBSan cleanly (`ret = 0`) across all prealloc
  sizes `[0, 16, 32, 48, 64]` on `cat5_gf16_short_ot` (`nonce = 2337`) and
  `cat5_gf16_fast_ct` (`nonce = 611`).

## Classification and limits

Low / Confirmed / Implementation. Under the public harness methodology, an
unauthenticated memory-safety crash reachable through the submitted streaming
verification API on default AVX-512 builds with a publicly crafted 100-byte
header is rated `Low` (comparable to [MQOM-9](/nist/reports/MQOM-9.html) for `RIJNDAEL_EXTERNAL`
memory-safety crashes). Only `StreamedVerify` (`OT_StreamedVerify_Init` and
`CT_StreamedVerify_Init`) is affected; one-shot `crypto_sign_verify` /
`crypto_sign_open` and `Verify_memopt` do not heap-allocate a `xof_context`-
bearing struct via `mqom_malloc`. Non-AVX-512 builds (`avx2`, `opt64`, ARM) set
`KeccakP1600_stateAlignment = 8` and are unaffected. No forgery, secret-key
recovery, or heap memory disclosure follows from the misaligned load.

## Remediation

Allocate over-aligned streaming verifier contexts using an alignment-aware
allocator helper (for example, `mqom_aligned_malloc(align, size)` /
`mqom_aligned_free(ptr, size)` backed by `posix_memalign`, C11 `aligned_alloc`,
`_aligned_malloc` on Windows, and `OQS_MEM_aligned_alloc` /
`OQS_MEM_aligned_secure_free` for libOQS, while preserving `MQOM_ALLOC_PROBE_ACTIVE`
bookkeeping when enabled):

```c
void *raw_ctx = NULL;
size_t align = _Alignof(*ctx) < sizeof(void *) ? sizeof(void *) : _Alignof(*ctx);
if (posix_memalign(&raw_ctx, align, sizeof(*ctx)) != 0) {
    return NULL;
}
ctx = raw_ctx;
memset(ctx, 0, sizeof(*ctx));
```

Apply the same aligned allocation in both `OT_StreamedVerify_Init`
(`verify_stream_ot.c:148-152` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/verify_stream_ot.c#L148-L152`))
and `CT_StreamedVerify_Init`
(`verify_stream_ct.c:129-133` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_fast_ct/verify_stream_ct.c#L129-L133`)),
and pair with a matching aligned free in `OT_StreamedVerify_Clean`
(`verify_stream_ot.c:309` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/verify_stream_ot.c#L309`))
and `CT_StreamedVerify_Clean`
(`verify_stream_ct.c:260` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_fast_ct/verify_stream_ct.c#L260`)).

## Reproduction

```sh
python3 MQOM/reproduce_mqom_12.py
```

Requires Python 3, GCC, `make`, `objdump`, linker `--wrap`, alignment UBSan
(`-fsanitize=alignment`), and a 64-bit Linux glibc host with AVX-512F and
AVX-512VL (exits with status `77` / `SKIP` if any host or toolchain prerequisite
is absent). Builds strictly in a temporary directory and leaves `submission/`
untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-12
```
