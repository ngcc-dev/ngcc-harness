# UOV-10 — Low: Overlapping m/sm buffers silently corrupt the message in crypto_sign_open and crypto_sign

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: crypto_sign and crypto_sign_open in all 60 Reference_Implementation and Optimized_Implementation directories (byte-identical sign.c; 12 Reference_Implementation and 12 Optimized_Implementation/avx2 builds live-tested)
Discovery: Trivial
Exploitation: API correctness and silent data corruption on overlapping SUPERCOP/NIST buffers: partial forward overlap m = sm + k (1 <= k < mlen) makes crypto_sign_open return 0 (verified) while silently overwriting m with period-k repetition orig_m[i % k], and makes crypto_sign return 0 while overwriting sm[mlen - k .. mlen - 1] with sig[0 .. k - 1]
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12

## Defect

All 60 submitted UOV directories (`Reference_Implementation` and
`Optimized_Implementation/{amd64,avx2,gfni,neon}` across `Ip`, `Is`, `III`, and
`V` in `classic`, `pkc`, and `pkc_skc` formats) ship the byte-identical NIST
API wrapper (`sign.c` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/sign.c`)).
Both `crypto_sign_open` and `crypto_sign` mishandle partially overlapping
message and signed-message buffers:

1. **Silent verified message corruption in `crypto_sign_open`
   (`sign.c:142-150` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/sign.c#L142-L150`)):**

   ```c
   *mlen = smlen - OV_SIGNATUREBYTES;
   if(crypto_sign_verify(sm + *mlen, OV_SIGNATUREBYTES, sm, *mlen, pk)) {
     goto badsig;
   } else {
     /* All good, copy msg, return 0 */
     for(i = 0; i < *mlen; ++i)
       m[i] = sm[i];
     return 0;
   }
   ```

   Because verification succeeds on the intact `sm` buffer and the copy then
   iterates forward without overlap handling, any partial forward overlap
   `sm < m < sm + *mlen` (`m = sm + k`, `1 <= k < *mlen`) overwrites unread
   source bytes `sm[k .. *mlen - 1]` with previously copied bytes. The function
   returns **`0` (signature valid)** with `*mlen` set to the original length,
   while silently replacing the recovered message with the period-`k` repetition
   `m[i] == orig_m[i % k]`.

2. **Silent signed-message corruption in `crypto_sign`
   (`sign.c:88-93` (`UOV/submission/UOV-R3/Reference_Implementation/Ip/sign.c#L88-L93`)):**

   ```c
   int r = crypto_sign_signature(sm + mlen, smlen, m, mlen, sk);

   memmove( sm, m, mlen );
   smlen[0] = mlen + OV_SIGNATUREBYTES;

   return r;
   ```

   `crypto_sign` writes the signature at `sm + mlen` *before* calling
   `memmove(sm, m, mlen)`. Whenever `sm < m < sm + mlen` (`m = sm + k`,
   `1 <= k < mlen`), the signature write overwrites the final `k` bytes of `m`
   (`m[mlen - k .. mlen - 1]`) with `sig[0 .. k - 1]` before `memmove` copies
   `m` into `sm`. `crypto_sign` returns **`0`** with a corrupted signed message
   that `crypto_sign_open` subsequently rejects (`-1`). In addition, line 91
   overwrites `smlen[0] = mlen + OV_SIGNATUREBYTES` unconditionally even when
   `crypto_sign_signature` returns an error.

The SUPERCOP / eBATS `crypto_sign` convention referenced by NIST permits
overlapping `m` and `sm` buffers (cf. [SDitH-7](/nist/reports/SDitH-7.html)). Exact
in-place calls `m == sm` (`k = 0`) happen to succeed in UOV because `m[i] = sm[i]`
is a self-copy and `sm + mlen` lies past `m + mlen`, but partial forward
overlaps fail silently with `0` return codes. (The separate 32-bit `unsigned i`
infinite-loop defect in the same `crypto_sign_open` function is already
registered as [UOV-7](/nist/reports/UOV-7.html).)

## Evidence

The standalone reproducer checks pinned SHA-256 digests across all 60
directories, compiles unmodified `Reference_Implementation` for all 12 parameter
instances (and all 12 `Optimized_Implementation/avx2` instances when AVX2,
AES-NI, and PCLMUL are available — 24 builds total) in a temporary directory,
and runs each build with `mlen = 64` and `k in {1, 3, 7, 16, 31, 63}`:

- **All 60 source directories:** every `sign.c` file matches the pinned SHA-256
  `a17c11cb832d875a050fad444387ce486a5c2b354c54ea7fe687515e0d7ebc5e`.
- **Disjoint control and in-place `m == sm` (`k = 0`) control:** pass (`rc == 0`,
  exact message recovery) across all 24 builds (`12` Reference + `12` AVX2).
- **`crypto_sign_open` partial overlap (`m = sm + k`, `6` offsets per build):**
  returns `rc == 0`, `*mlen == 64`, with `m[0..63]` silently corrupted to the
  exact period-`k` pattern `orig_m[i % k]` across all 24/24 builds (`144/144`
  cases).
- **`crypto_sign` partial overlap (`m = sm + k`, `6` offsets per build):**
  returns `rc == 0` with `sm[64 - k .. 63] == sig[0 .. k - 1]` and fails
  `crypto_sign_open` (`rc == -1`) across all 24/24 builds (`144/144` cases);
  restoring `sm[0..63] = orig_m` makes `crypto_sign_open` accept (`rc == 0`).
- **Repaired-source control:** a temporary copy of `Reference_Implementation/Ip`
  using `memmove(m, sm, *mlen)` in `crypto_sign_open` and calling
  `memmove(sm, m, mlen)` before `crypto_sign_signature(sm + mlen, smlen, sm, mlen, sk)`
  (and only setting `*smlen` when `r == 0`) passes all 6 partial overlaps and
  `k = 0` cleanly for both `crypto_sign` and `crypto_sign_open`, while rejecting
  1-bit-corrupted signatures (`-1`).

## Classification and limits

Low / Confirmed / Implementation. This is an API-layer buffer-overlap defect
analogous to [SDitH-7](/nist/reports/SDitH-7.html) (Low), and is operationally harsher
on verification because `crypto_sign_open` returns `0` (verified) over silently
corrupted plaintext rather than rejecting. It does not break EUF-CMA or SUF-CMA
on disjoint buffers, nor does it leak secret key material. Runtime testing
covered all 12 `Reference_Implementation` and all 12 `Optimized_Implementation/avx2`
builds; `amd64`, `gfni`, and `neon` carry the byte-identical `sign.c` source.

## Remediation

In `crypto_sign_open`, replace the forward byte loop (`sign.c:147-148`) with
`memmove(m, sm, *mlen);` (guarding `mlen > 0` to avoid C11 `memmove(NULL, ..., 0)`
UB). In `crypto_sign`, move `memmove(sm, m, mlen);` before calling
`crypto_sign_signature(sm + mlen, smlen, sm, mlen, sk)`, and set `*smlen` only
when signing succeeds (`r == 0`, setting `*smlen = 0` on error).

## Reproduction

```sh
python3 UOV/reproduce_uov_10.py
```

Requires Python 3, a C99 compiler, and OpenSSL development headers (`-lcrypto`;
also builds and tests all 12 AVX2 libraries on x86-64 CPUs with AVX2/AES-NI/PCLMUL).
Builds strictly in a temporary directory and modifies no submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py UOV-10
```
