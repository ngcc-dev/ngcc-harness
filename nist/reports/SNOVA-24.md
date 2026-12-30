# SNOVA-24 — Informational: AVX2 and GFNI void expanded-key API silently zeroes the expanded key on allocation failure in non-default slim-key or streaming-sign builds

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: AVX2/GFNI expanded-key APIs: SKX_SLIM=1 (nine SHAKE/AES tuples); SIGN_STREAM=1 (q=16 x86_avx2 SHAKE/AES only)
Discovery: Trivial
Exploitation: Fail-closed OOM hazard in non-default slim-key or streaming-sign builds: void key expansion zeroes the cached key on malloc failure so later sign calls fail (-1) after 254 retries
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance; independent verification and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

Bhabani Sankar Das (`@007bsd`,
[`ngcc-dev/ngcc-harness#536`](https://github.com/ngcc-dev/ngcc-harness/issues/536))
reported that across all 36 `Additional_Implementations/AVX2` and `GFNI`
directories of the On-Ramp Round 3 SNOVA submission, the expanded-secret-key
API `snova_sk_expand_skx` is declared `void` and silently overwrites the
destination `skx` buffer with zeros when its temporary `P_stream` heap
allocation fails under non-default `SKX_SLIM=1` (accepted by the shipped
AVX2/GFNI directories covering nine tuples in SHAKE and AES variants) or
`SIGN_STREAM=1` (restricted to `q = 16` `ARCH=x86_avx2` SHAKE/AES builds),
causing every
subsequent signing call with that cached key to execute all `254` vinegar
attempts before failing closed with `-1`. The expansion call itself is silent;
the demonstrated NIST signing consequence is fail-closed.

## Defect

SNOVA specification §1.6 (p. 13) notes that an implementation may provide a
function to pre-expand and cache the secret key across multiple signatures. All
36 `Additional_Implementations/{AVX2,GFNI}/SNOVA_*` directories export that
caching API in
`src/snova.h:32`,
`src/snova_core/snova_rect_api.h:52-54`,
and the WebAssembly wrapper
`src/wasmapi.c:35-37`
with a `void` return type (`void snova_sk_expand_skx(uint8_t *skx, const uint8_t *sk)`
and `EM_PORT_API(void) expandSkx(uint8_t *skx, const uint8_t *sk)`), in contrast
to `int snova_pk_expand(uint8_t *pkx, const uint8_t *pk)` (`snova.h:41`).

In the default build (`SKX_SLIM=0`, `SIGN_STREAM=0`), `rct_sk_expand` expands
the public matrix directly into `skx->P_matrix` without heap allocation.
However, when compiled with either non-default Makefile option
`SKX_SLIM=1`
(`makefile:163-165`,
accepted by the shipped nine-tuple SHAKE/AES directories) or `SIGN_STREAM=1`
(`makefile:98-100`,
restricted to `q = 16` sets by
`src/snova_core/snova_rect.h:231-241`
and, for AES, to `ARCH=x86_avx2` with `aes128_ctr_zero_at`),
`src/snova_core/snova_rect_sign.h:87-100`
allocates a temporary workspace `P_stream` of `NUM_GEN_PUB_GF` bytes (`81,200` B
on `SNOVA_I_K`, `312,000` B on `SNOVA_V_S`) and silently zeroes `skx` on
`malloc` failure:

```c
static void rct_sk_expand(const uint8_t *sk, rct_skx_t *skx) {
    ...
    expand_T12(skx->T12, seed + SEED_LENGTH_PUBLIC);
#if RCT_SIGN_STREAM || RCT_SKX_SLIM
    gf_t *P_stream = (gf_t *)malloc((size_t)NUM_GEN_PUB_GF * sizeof(gf_t));
    if (!P_stream) { memset(skx, 0, sizeof(*skx)); return; }
```

The shipped `ARCH=x86_avx2` SHAKE and AES configurations are both in scope;
`portable_opt` and `ref` streaming substitutions fail (SHAKE at link and AES at
the explicit preprocessor guard). The runtime OOM witnesses below use the
shipped SHAKE configurations; AES streaming is source/build-scope evidence here.

Because `snova_sk_expand_skx` returns `void`, the caller receives no failure
indication and retains an all-zero `rct_skx_t` object (`F21 = F12 = Am = Bm =
Q1 = Q2 = abq = 0`). On every subsequent call to `snova_sign_digest_skx` (or
`signWithSkx` in WebAssembly), `rct_sign_expanded` constructs an identically
zero `o*l*r x o*l*r` linearized oil matrix `gauss` on every retry
`num_sign = 1 .. 254`, finds it singular (`flag_redo = 1`), and exits only at
iteration 255
(`snova_rect_sign.h:294`)
with `-1` and an all-zero signature — turning one transient allocation failure
at key-expansion time into a persistent `254`-attempt signing failure for the
lifetime of the cached `skx`. One-shot `crypto_sign` reaches the same path via
`rct_sign`
(`snova_rect_sign.h:523-534`),
likewise wasting all `254` retries before returning `-1` (with `*smlen = 0` in
`api.h:35-38`). By contrast, the sibling `P11` allocation inside
`rct_sign_expanded`
(`snova_rect_sign.h:174-175`)
checks `if (!P11)` and returns `-1` immediately before entering the retry loop.

## Evidence

`SNOVA/reproduce_snova_24.py` pins `snova_rect_sign.h`, `snova_rect_api.h`,
`src/snova.h`, `src/wasmapi.c`, `snova_rect.h`, and `makefile` across all 36
`Additional_Implementations/{AVX2,GFNI}` directories, then compiles unmodified
and repaired builds of `AVX2/SNOVA_I_K`, `AVX2/SNOVA_V_S`, and (on GFNI-capable
hosts) `GFNI/SNOVA_I_K` in a temporary directory linked with
`-Wl,--wrap=malloc -Wl,--wrap=shake_absorb` to count exact heap requests and
per-attempt `num_sign` absorptions (`snova_rect_sign.h:304`). These are runtime
spot checks, not an all-36 execution matrix. Every failing call must emit the
complete `1..254` sequence; healthy first and second vectors have independent
retry baselines. Non-AVX2 hosts do not substitute an invalid portable streaming
build: streaming and unavailable GFNI checks are visible SKIPs:

| Target & build mode | `snova_skx_bytes()` | `P_stream` `malloc` | Healthy expand + sign | Injected `P_stream` `malloc` failure (`snova_sk_expand_skx` + 2x `snova_sign_digest_skx`, and `crypto_sign`) | Re-expansion recovery | Repaired `int` API control |
|---|---:|---:|---|---|---|---|
| `SNOVA_I_K` `DEFAULT` | `130,080` B | `0` calls | `rc=0`, `1` attempt, verify `0` | Immune: `0` `malloc` calls, `skx` non-zero, `rc=0` (`1` attempt), `crypto_sign` `rc=0` (`smlen=536`, `open=0`) | `rc=0`, verify `0` | N/A (`0` `malloc`) |
| `SNOVA_I_K` `SKX_SLIM=1` | `116,192` B | `81,200` B | `rc=0`, `1` attempt, verify `0` | Silent `void` return, `skx` all-zero; sign #1 & #2 `rc=-1` (`254` retries each, `num_sign=1..254`, sig all-zero); `crypto_sign` `rc=-1` (`254` retries, `smlen=0`) | Restores `rc=0`, matching healthy sig | `exp_rc=-1`, `0` retries; `crypto_sign` `rc=-1`, `0` retries |
| `SNOVA_I_K` `SIGN_STREAM=1` | `48,880` B | `81,200` B | `rc=0`, `1` attempt, verify `0` | Silent `void` return, `skx` all-zero; sign #1 & #2 `rc=-1` (`254` retries each, sig all-zero); `crypto_sign` `rc=-1` (`254` retries, `smlen=0`); sibling `P11` (`67,312` B) fails at `0` retries | Restores `rc=0`, matching healthy sig | `exp_rc=-1`, `0` retries; `crypto_sign` `rc=-1`, `0` retries |
| `SNOVA_V_S` `DEFAULT` | `423,760` B | `0` calls | `rc=0`, `1` attempt, verify `0` | Immune: `0` `malloc` calls, `skx` non-zero, `rc=0` (`1`–`2` attempts), `crypto_sign` `rc=0` (`smlen=599`, `open=0`) | `rc=0`, verify `0` | N/A (`0` `malloc`) |
| `SNOVA_V_S` `SKX_SLIM=1` | `351,792` B | `312,000` B | `rc=0`, `1` attempt, verify `0` | Silent `void` return, `skx` all-zero; sign #1 & #2 `rc=-1` (`254` retries each, sig all-zero); `crypto_sign` `rc=-1` (`254` retries, `smlen=0`) | Restores `rc=0`, matching healthy sig | `exp_rc=-1`, `0` retries; `crypto_sign` `rc=-1`, `0` retries |
| `SNOVA_V_S` `SIGN_STREAM=1` | `111,760` B | `312,000` B | `rc=0`, `1` attempt, verify `0` | Silent `void` return, `skx` all-zero; sign #1 & #2 `rc=-1` (`254` retries each, sig all-zero); `crypto_sign` `rc=-1` (`254` retries, `smlen=0`); sibling `P11` (`240,032` B) fails at `0` retries | Restores `rc=0`, matching healthy sig | `exp_rc=-1`, `0` retries; `crypto_sign` `rc=-1`, `0` retries |

## Classification and limits

Informational / Confirmed / Implementation:

- The failure is **fail-closed** with respect to key confidentiality and
  unforgeability: no secret key material is exposed, no malformed or
  fixed-randomness signature is emitted, and both `snova_sign_digest_skx` and
  `crypto_sign` return `-1`.
- Triggering the path requires compiling `Additional_Implementations/AVX2` or
  `GFNI` with a non-default build knob (`SKX_SLIM=1` or `SIGN_STREAM=1`) and
  experiencing an out-of-memory failure on a fixed, non-attacker-controlled
  allocation (`NUM_GEN_PUB_GF` bytes). Default `AVX2`/`GFNI` builds perform zero
  heap allocations on this path. Exact retry sequences and allocation sizes are
  reported only for the executed spot checks; universal latency or all-parameter
  runtime claims are not made. `Reference_Implementation`,
  `Optimized_Implementation` (whose `-DUSE_OPENSSL` allocation crashes are
  tracked separately in [SNOVA-10](/nist/reports/SNOVA-10.html)), and
  `Additional_Implementations/generic` are unaffected. See also
  [SNOVA-19](/nist/reports/SNOVA-19.html) for unchecked `randombytes` return values in the NIST
  API wrappers.

## Proposed fixes

Prefer an additive checked API such as `int snova_sk_expand_skx_checked(...)`,
returning `-1` immediately when `P_stream` allocation fails, while retaining the
existing `void` entry point for ABI compatibility. Internal `rct_sign` must check
the status before entering `rct_sign_expanded`; a WebAssembly checked export can
be added without changing the existing export. Changing the existing `void`
API to `int` is a downstream compatibility decision, not a silent local fix.

The reproducer's temporary `int`-returning control demonstrates the required
status propagation with `0` wasted signing attempts; it is a local analogue, not
an evaluation of an upstream revision. No unverified claim about upstream
`main` or commit `bad3360841` is used for this finding.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_24.py
```

Requires Python 3, GNU `make`, and GCC with `-Wl,--wrap` support. `SIGN_STREAM=1`
runtime tests require x86-64 AVX2; GFNI is optional. Unavailable optional tests
produce `PASS_WITH_SKIP`, not an unqualified PASS. Runs in under 10 s on the
review host inside a temporary directory and modifies no submitted file.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-24
```
