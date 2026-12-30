# FAEST-5 — Low: A getrandom failure is ignored, so key generation returns a predictable key

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Linux getrandom OS backends linked by api_test/consumers: Reference/AVX2/AArch64, all 12 sets
Discovery: Trivial
Exploitation: Ignored EAGAIN yields caller-buffer keys; zeroed Reference faest_128{s,f} give fixed keys
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; Bhabani Sankar Das (@007bsd), with AI assistance (Reference per-run unwritten ranges, declassification-call, and faest_128s fixed-key validation analysis)
Date: 2026-12-30

## Defect

On the Linux `getrandom` path, the submitted `api_test` Makefiles link
`randomness.c` / `randomness_os.c` (the static library itself excludes them), and
custom consumers can link the same backend. There `rand_bytes` calls
`getrandom(dst, len, GRND_NONBLOCK)` and returns `-1` on error or a short read.
On `EAGAIN`, no bytes are written; a short positive read may already have
written a prefix before the wrapper returns `-1`
(`randomness.c:38-44`
across all 12 `Reference_Implementation` sets;
`randomness_os.c:31-37`
across all 24 `Additional_Implementations/{avx2,aarch64}` directories). With
`GRND_NONBLOCK`, `getrandom` fails with `EAGAIN` before the kernel entropy pool
is initialized, for example early in boot. Every caller discards the return
value: key generation and signing in all 12 Reference `<set>.c` files
(`faest_128s.c:40,44,112,123`,
`faest_128f.c:40,44,112,123`)
and in all 24 AVX2/AArch64 directories
(`api.hpp:32,34,46,59`).
This finding does not demonstrate the OQS, arc4random, SecRandom, `/dev/urandom`,
BCrypt, KAT/`randombytes`, or other randomness backends.

Tracing `faest_<set>_keygen` in `Reference_Implementation`
(`faest_128s.c:33-53`,
forwarded directly by
`crypto_sign.c:19-21`):

1. **Key-domain rejection loop and `(SK_KEY(sk)[0] & 3) != 3` exit (`:38-43`):**
   on the demonstrated `EAGAIN` path, `rand_bytes(SK_KEY(sk), lambda / 8)`
   returns `-1` without modifying `SK_KEY(sk)`, and
   `done = (ptr_get_bit(SK_KEY(sk), 0) & ptr_get_bit(SK_KEY(sk), 1)) == 0`
   tests the two low bits of `SK_KEY(sk)[0]` (`sk[16]` on `faest_128s` and the
   other 16-byte-input sets; `sk[24]` / `sk[32]` on EM-192/256). Whenever
   `(SK_KEY(sk)[0] & 3) != 3` (`3/4` of byte values, including `0x00`), the loop
   exits on iteration 1; when `(SK_KEY(sk)[0] & 3) == 3`, key generation loops
   without end.
2. **Byte-exact unwritten ranges (`:44-48`):** on the same `EAGAIN` path,
   `rand_bytes(SK_INPUT(sk), ...)` also fails without writing, leaving **all** secret-key bytes (`sk[0..32)` on
   `faest_128s`) equal to the caller's buffer. `faest_<set>_owf` then writes
   `PK_OUTPUT(pk)` (`pk[16..32)` on `faest_128s`) from those unwritten inputs,
   and `memcpy(PK_INPUT(pk), SK_INPUT(sk), 16)` at `:48` copies the never-filled
   `SK_INPUT(sk)` half into `PK_INPUT(pk)` (`pk[0..16)`). By contrast, AVX2 and
   AArch64 `api.hpp:29`
   call `memset(sk, 0, sk_offset)` first, zeroing the OWF-input half while
   still leaving the secret OWF-key half `sk[sk_offset..)` untouched.
3. **Unconditional declassification call sites and fixed-key validation:**
   `faest_declassify` appears unconditionally on `&done` (`:42`), `SK_INPUT(sk)`
   (`:46`), and `pk` (`:51`) before `return 0` (`:52`). Source maps
   `TIMECOP`/`SUPERCOP` to `crypto_declassify` and `WITH_VALGRIND` to
   `VALGRIND_MAKE_MEM_DEFINED`
   (`macros.h:260-267`);
   the runtime hook proves only the TIMECOP call sequence and SK_INPUT/pk pointer
   identities, not taint/public semantics or Valgrind behavior. Because
   `PK_OUTPUT(pk)` is computed consistently from the caller-buffer inputs, the
   faulted key pair is internally consistent. Runtime `validate_keypair`
   evidence is specific to `faest_128s` below; no equivalent `faest_128f`
   validation call is claimed. On zeroed Reference `faest_128{s,f}` buffers the
   fixed layout is `sk = 0^32`,
   `pk = 0^16 || 66e94bd4ef8a2c3b884cfa59ca342b2e` (`AES-128_0(0)`). Only the
   detailed `faest_128s` BSS witness also completes sign/open while `getrandom`
   keeps failing during signing; this is not a post-keygen self-test with healthy
   signing randomness.

## Evidence

`FAEST/reproduce_faest_5.py` pins the randomness/key-generation sources and
submitted `api_test` backend linkage across all 36 directories. It compiles
**custom API harnesses** linking that same OS backend for Reference `faest_128s`,
`faest_128f`, and `faest_em_256s` and optional AVX2 `faest_128f`; it does not run
the submitted `api_test` Makefile target. Builds stay in a temporary directory,
and each binary runs under an `LD_PRELOAD` `getrandom` shim failing with `EAGAIN`
alongside healthy controls:

- **Byte-exact unwritten ranges (`Reference_Implementation/faest_128s`):**
  across four runs prefilling `pk` (`32` B), `sk` (`32` B), and `sm` (`4,166` B
  for a `100`-byte message) with pairwise-disjoint position-dependent patterns
  `pat(0..3, i)` (`(pat(p, 16) & 3) == 0`, reducing random `4,166`-byte `sm`
  coincidence odds below `10^-6`), `crypto_sign_keypair` and `crypto_sign`
  return `0`; in every per-run mask and their four-run intersection, `pk[0..16)` (`16` of `32` B, copied
  verbatim from unwritten `SK_INPUT(sk)` at `faest_128s.c:48`, also confirmed
  with distinct `pk` vs `sk` canaries) and `sk[0..32)` (all `32` of `32` B)
  retain the prefill patterns, whereas `pk[16..32)` is overwritten with
  `AES-128_{sk[16..32)}(sk[0..16))`. For `sm`, the four-run intersection has
  `0` commonly unwritten bytes (isolated per-run pattern coincidences are
  expected and reported); `crypto_sign_open` returns `0` and recovers the
  `100`-byte message.
- **Fixed zero-buffer keys, validation, and declassification-call sequence
  (`Reference_Implementation/faest_128s`):** on untouched static BSS, `calloc`,
  and fresh anonymous `mmap` buffers, `crypto_sign_keypair` deterministically
  returns `0` with `sk = 0^32` and
  `pk = 0^16 || 66e94bd4ef8a2c3b884cfa59ca342b2e` (`AES-128_0(0)`), and
  `faest_128s_validate_keypair` returns `0` for all three. Only BSS also gets a
  `crypto_sign`/`crypto_sign_open` roundtrip, with `getrandom` still failing
  during signing; calloc/mmap do not get that roundtrip. Compiling unmodified
  `faest_128s.c` with `-DTIMECOP` confirms three `crypto_declassify` calls with
  lengths `1/16/32` and the expected SK_INPUT/pk pointers after `rand_bytes`
  returns `-1`. The `&done` association is source-pinned; no taint/public
  semantics or separate `WITH_VALGRIND` mechanism is runtime-tested.
- **Caller-buffer residue and `(sk[16] & 3) != 3` key-loop boundary
  (`Reference_Implementation/faest_128s`):** uninitialized stack buffers across
  four seeded prior stack frames produce four distinct non-zero key pairs that
  complete sign/open under the same persistent RNG failure, and testing all four
  2-bit residues `sk[16] & 3 in {0, 1, 2, 3}` confirms immediate `0` return and
  persistent-fault sign/open round-trips for `{0, 1, 2}` versus non-termination
  (`SIGALRM` in
  `faest_128s.c:38-43`) for `3`.
- **Cross-set and AVX2 witnesses (`Reference faest_128f`, `faest_em_256s`, and
  `AVX2 faest_128f`):** `rand_bytes` returns `-1` and `crypto_sign_keypair`
  returns `0` with the caller's buffer as the secret OWF key (`0^16 ||
  66e94bd4ef8a2c3b884cfa59ca342b2e` on zeroed `faest_128f` in both trees).
  AVX2's zeroing of the OWF-input/public-input ranges on nonzero prefills is
  source-derived from `api.hpp`, not a per-byte runtime assertion. Repeated
  signatures under the persistent fault (where signing randomness also fails)
  are recorded as measurements, not as healthy-randomness self-tests.
- **Healthy-provider controls:** without `LD_PRELOAD`, the same binaries leave
  `0` commonly surviving prefill bytes in the four-run intersections for `pk`,
  `sk`, and `sm` (isolated per-run `sm` coincidences are reported separately),
  generate fresh distinct non-zero keys across static and heap runs, terminate
  cleanly even
  when `sk` is prefilled with `(sk[16] & 3) == 3`, and pass `crypto_sign_open`.

## Classification and limits

Low / Confirmed / Implementation: an ignored Linux `getrandom` failure through
the submitted `crypto_sign_keypair` API when the submitted `api_test` linkage or
another consumer links this OS backend. It yields caller memory as the secret
key and, on zeroed Reference `faest_128{s,f}` buffers, a fixed publicly
recognizable key layout. Runtime validation is demonstrated only for
`faest_128s`; `faest_128f` has fixed-layout/witness evidence without an
equivalent validation call. The detailed BSS sign/open witness keeps signing
randomness failed and is not represented as a healthy-randomness self-test. The trigger is an operating-system condition (`EAGAIN` under
`GRND_NONBLOCK`), not attacker input. Runtime tests use custom same-backend
harnesses for Reference `faest_128s`, `faest_128f`, and `faest_em_256s` and
optional AVX2 `faest_128f`; AArch64 and the remaining sets are source-pinned.
Other OS/KAT randomness backends are outside this finding's demonstrated scope.

## Proposed fixes

- **Upstream `faest-ref`:** Sebastian Ramacher's commit
  [`8b72df799c8a08ce6388dc289185d9bb07e8ed4a`](https://github.com/faest-sign/faest-ref/commit/8b72df799c8a08ce6388dc289185d9bb07e8ed4a)
  (2026-12-10, *"Check errors from rand_bytes"*) checks and propagates
  `rand_bytes` return values before declassifying or writing the output key pair
  (not evaluated here; the pinned Round 3 submission package remains affected).
- **Complete local remediation:** check and propagate `rand_bytes` failures on
  all key-generation and signing draws in both `Reference_Implementation`
  (`faest_<set>.c:40,44,112,123`) and
  `Additional_Implementations/{avx2,aarch64}` (`api.hpp:32,34,46,59`),
  returning `-1` without running `faest_declassify` or exposing unwritten
  buffers (or use blocking `getrandom` once the entropy pool is initialized
  while still checking return values).

## Reproduction

Requires Linux with `getrandom()` and `LD_PRELOAD`, `gcc`, and OpenSSL
`libcrypto` development headers. It builds custom same-backend API harnesses,
not the submitted `api_test` target. Optional AVX2 runtime evidence additionally
requires `g++` (`-std=c++23`) and Haswell/AES-NI CPU flags; absence is reported
as `PASS_WITH_SKIP`, not an unqualified PASS. Builds stay in a temporary
directory and leave `submission/` untouched.

```sh
python3 FAEST/reproduce_faest_5.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-5
```
