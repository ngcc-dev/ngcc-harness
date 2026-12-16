# FAEST-10 — Low: Reference signing leaves the VOLE mask and AES prover key buffer unwiped on the heap

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve Reference_Implementation parameter sets (faest_impl.c:381,456 and faest_aes_128.c / faest_aes_192.c / faest_aes_256.c:1203,1257, plus unwiped bavc_clear and vole.c heap buffers); AVX2 and AArch64 stack/heap residue is tracked in FAEST-8
Discovery: Moderate
Exploitation: Heap-residue witness: after crypto_sign returns, reclaimed heap chunks retain the raw OWF key or w XOR owf_output in the freed AES prover buffer in (no signature required) and the freed VOLE mask u (XORed with public sig.d to recover the extended witness and invert the AES key schedule to the signing key); exploitation requires an in-process heap-disclosure primitive
Remediation: Local
Credit: Freeman Slaughter; independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-16

## Defect

Although `Reference_Implementation` explicitly wipes the stack-allocated
`unpacked_sk` structure via `faest_*_clear_unpacked_private_key` ->
`faest_explicit_bzero`
(`faest_128s.c:102,153-155` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/faest_128s.c#L102`)),
signing allocates multiple heap buffers containing secret key material,
extended-witness masks, and per-signature VOLE/BAVC seeds and releases every
one of them with plain `free` without zeroization. Two independent heap paths
directly expose the long-term signing key after `crypto_sign` returns:

1. **Direct secret-key path — AES prover buffer `in` (all 12 parameter sets, no
   signature bytes required).** Inside `aes_SSS_constraints_prover`
   (`faest_aes_128.c:1203-1258` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/faest_aes_128.c#L1203`),
   identical in `faest_aes_192.c:1203-1258` and `faest_aes_256.c:1203-1258`),
   `in = malloc((beta + FAEST_SSS_R + 2) * blocksize / 8)` is laid out with
   `out = &in[blocksize / 8]` and `rkeys = &in[(beta + 1) * blocksize / 8]`,
   then freed at line 1257 without wiping:
   - **Standard AES parameter sets (`faest_{128,192,256}{s,f}`):** `rkeys` at
     offset `(beta + 1) * blocksize / 8` (`32` bytes for 128-bit, `48` bytes
     for 192/256-bit — safely past the first 16 bytes overwritten by glibc
     tcache metadata) holds the complete expanded AES round keys starting with
     the raw `lambda`-bit OWF secret key `owf_key`.
   - **Even–Mansour parameter sets (`faest_em_{128,192,256}{s,f}`):** line 1226
     copies the secret witness key `w` into `in0..blocksize/8)` and line 1229
     writes `out = w XOR owf_output` into `in[blocksize/8 .. 2*blocksize/8)`
     (offset `16`, `24`, or `32` bytes — again past glibc's 16-byte tcache
     metadata). XORing `out` with the public `owf_output` from `pk` recovers
     the exact secret key `w` with no signature bytes at all.

2. **Independent `d XOR u` witness path — VOLE mask buffer `u` (all 12
   parameter sets).** `faest_sign` allocates `uint8_t* u = malloc(ell_bytes)`
   ([`faest_impl.c:381` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/faest_impl.c#L381`)),
   masks the extended witness into the signature as `sig.d = witness XOR u`
   (`faest_impl.c:443` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/faest_impl.c#L443`)),
   and calls `free(u)` without wiping
   (`faest_impl.c:456` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/faest_impl.c#L456`)).
   Under glibc's tcache allocator, freeing `u` overwrites only bytes `0..15`,
   leaving bytes `16..ell_bytes - 1` intact. XORing those surviving bytes with
   public `sig.d[16..ell_bytes - 1]` recovers the entire extended witness tail
   `witness[16..ell_bytes - 1]`. For AES-128 non-EM sets (`faest_128s`,
   `faest_128f`), `witness[16..31]` consists of the four first words of round
   keys 1–4 (`W[4], W[8], W[12], W[16]`), which invert algebraically in closed
   form to the exact 128-bit OWF secret key `W[0..3]` via `W[7] = g_2^{-1}(W[8] ^ W[4])`,
   `W[11] = g_3^{-1}(W[12] ^ W[8])`, `W[15] = g_4^{-1}(W[16] ^ W[12])`,
   `W[6] = W[15] ^ W[12] ^ W[11]`, `W[5] = W[11] ^ W[8] ^ W[7] ^ W[6]`, and one
   inverse AES-128 key-schedule round.

3. **Auxiliary unwiped heap buffers:** `bavc_clear`
   (`bavc.c:654-659` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/bavc.c#L654`))
   frees `com->sd`, `com->com`, `com->h`, and `com->k` without wiping, and
   `vole_commit`
   (`vole.c:291-295` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/vole.c#L291`))
   frees `ui`, `u_hi_all`, `u_hi`, `u_low`, and `r_tilde` without wiping;
   `faest_impl.c:398,425,455` likewise frees `V`, `uh`, and `V_row` without
   wiping.

## Evidence

`reproduce_faest_10.py` pins the SHA-256 hashes of `faest_impl.c`,
`faest_aes_128.c`, `faest_aes_192.c`, `faest_aes_256.c`, `bavc.c`, and `vole.c`
across all 12 `Reference_Implementation` directories (all byte-identical across
the twelve sets), compiles unmodified `faest_128s`, `faest_em_128s`,
`faest_128f`, and `faest_256s` in a temporary directory, calls `crypto_sign`,
immediately wipes the caller's `sk` with `explicit_bzero`, and reclaims freed
glibc heap chunks of size `in_bytes` and `ell_bytes`:

| Parameter set | `in` size | `in` key recovery (no sig) & fresh forgery | `u` size | Surviving `u` tail (`d XOR u`) | `u` -> AES-128 key inversion & fresh forgery |
|---|---:|---|---:|---:|---|
| `faest_128s` | 208 B | chunk 0: exact 16 B key, `open == 0` | 120 B | `104 / 104` B (chunk 0) | exact 16 B key, `open == 0` |
| `faest_em_128s` | 208 B | chunk 0: exact 16 B `w` via `out XOR pk`, `open == 0` | 80 B | `64 / 64` B (chunk 0) | n/a (EM witness has no key schedule) |
| `faest_128f` | 208 B | chunk 0: exact 16 B key, `open == 0` | 120 B | `104 / 104` B (chunk 0) | exact 16 B key, `open == 0` |
| `faest_256s` | 288 B | chunk 0: exact 32 B key, `open == 0` | 276 B | `260 / 260` B (chunk 0) | tail witness recovered (`260 / 260` B) |

- **Repaired controls (`faest_128s`, `faest_em_128s`):** adding
  `faest_explicit_bzero(u, ell_bytes)` before `free(u)` and
  `faest_explicit_bzero(in, (beta + FAEST_SSS_R + 2) * blocksize / 8)` before
  `free(in)` produces byte-identical valid signatures (`sig_sha256` unchanged,
  `open == 0`) while yielding `0` key matches, `0` recoveries, `0` exact tail
  matches, and all-zero reclaimed bytes past the 16-byte glibc metadata header
  for both `in` and `u`.

## Classification and limits

Low / Confirmed / Implementation: post-return heap residue of secret keys,
extended-witness masks, and per-signature VOLE/BAVC buffers. Exploitation
requires an in-process heap-disclosure or uninitialized-allocation read in the
signer's address space (for example, a caller reusing reclaimed heap memory).
Four parameter sets (`faest_128s`, `faest_em_128s`, `faest_128f`, `faest_256s`)
were executed on 64-bit Linux glibc >= 2.26 with tcache enabled; the remaining
eight `Reference_Implementation` sets share byte-identical `faest_impl.c`,
`faest_aes_{128,192,256}.c`, `bavc.c`, and `vole.c`. Stack and heap residue in
`Additional_Implementations/{avx2,aarch64}` is tracked separately in
[FAEST-8](/nist/reports/FAEST-8.html).

Wipe `in`, `in_tag`, `u`, `V`, `V_row`, `uh`, `bavc` (`sd`, `com`, `h`, `k`),
and the `vole.c` secret buffers (`ui`, `u_hi_all`, `u_hi`, `u_low`, `r_tilde`,
`V_columns`, `gate_inputs`) with `faest_explicit_bzero` before `free` /
`faest_aligned_free`, and zero stack secrets `rootkey` and `rho`.

## Reproduction

Requires **64-bit Linux glibc >= 2.26 with tcache enabled** (plus `gcc` and
OpenSSL `libcrypto` development headers); the script exits `77` (`SKIP`) if any
prerequisite is absent (including when `GLIBC_TUNABLES` sets
`glibc.malloc.tcache_count=0`).

```sh
python3 FAEST/reproduce_faest_10.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-10
```
