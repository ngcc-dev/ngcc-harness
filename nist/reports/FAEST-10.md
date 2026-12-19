# FAEST-10 — Low: Reference signing leaves the VOLE mask, AES prover key buffer, and expanded round keys unwiped in heap and stack memory

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve Reference_Implementation parameter sets (heap: `faest_impl.c:381,456`, `faest_aes_{128,192,256}.c:1203,1257`, `bavc.c:654-659`, and `vole.c:291-295`; stack: `aes_extend_witness_7` local `round_keys` at `aes.c:877-1005` on non-EM AES sets, executed on `faest_128s` and `faest_128f`, while EM sets expand the public OWF input in `round_keys`); AVX2 and AArch64 stack/heap residue is tracked in FAEST-8 (upstream faest-sign/faest-ref#42 for `aes_extend_witness_7` is closed/fixed upstream, while the pinned Round 3 submission remains affected)
Discovery: Moderate
Exploitation: Heap- and dead-stack-residue witness: after `crypto_sign` returns, reclaimed heap chunks retain the raw OWF key or `w XOR owf_output` in the freed AES prover buffer `in` (no signature required) and the freed VOLE mask `u` (XORed with public `sig.d` to recover the extended witness and invert the AES-128 key schedule), while the dead stack retains an expanded AES-128 round key from `aes_extend_witness_7` (observed as `round_key[2]` under GCC 15.2 `-O3 -march=native`; algebraically invertible to the exact signing key with no signature required); exploitation requires an in-process memory-disclosure primitive
Remediation: Local
Credit: Freeman Slaughter (heap residue); Bhabani Sankar Das (@007bsd), with AI assistance (stack AES round-key residue in aes_extend_witness_7, upstream faest-sign/faest-ref#42); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

## Defect

Although `Reference_Implementation` explicitly wipes the caller-frame
`unpacked_sk` structure via `faest_<set>_clear_unpacked_private_key` ->
`faest_explicit_bzero`
(`faest_128s.c:102,153-155` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/faest_128s.c#L102`)),
signing leaves key-equivalent secrets unwiped on both the heap and the dead
callee stack. Three independent paths directly expose the long-term signing key
after `crypto_sign` returns:

1. **Direct heap secret-key path — AES prover buffer `in` (all 12 parameter
   sets, no signature bytes required).** Inside `aes_SSS_constraints_prover`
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

2. **Independent heap `d XOR u` witness path — VOLE mask buffer `u` (all 12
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
   form to the exact 128-bit OWF secret key `W[0..3]` via
   `W[7] = g_2^{-1}(W[8] ^ W[4])`, `W[11] = g_3^{-1}(W[12] ^ W[8])`,
   `W[15] = g_4^{-1}(W[16] ^ W[12])`, `W[6] = W[15] ^ W[12] ^ W[11]`,
   `W[5] = W[11] ^ W[8] ^ W[7] ^ W[6]`, and one inverse AES-128 key-schedule
   round.

3. **Dead-stack AES round-key path — `aes_extend_witness_7` (standard AES
   parameter sets, no signature bytes required).** Called on every signature
   via `crypto_sign` -> `faest_<set>_sign_with_randomness` ->
   `faest_<set>_unpack_private_key`, `aes_extend_witness_7`
   (`aes.c:877-1005` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/aes.c#L877`))
   expands the secret AES key into a stack-local `aes_round_keys_t round_keys`
   (`aes.c:898` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/aes.c#L898`))
   and returns without wiping it (the only `faest_explicit_bzero` in `aes.c` is
   at line `1141`, inside the non-OpenSSL `generic_aes_ecb_free`). The caller's
   `faest_<set>_clear_unpacked_private_key` wipes `unpacked_sk` in the caller's
   frame, not `aes_extend_witness_7`'s dead callee frame. Because the AES-128
   key schedule is bijectively invertible (FIPS 197 §5.2), any surviving
   16-byte round key on the dead stack (here `round_key[2]` under the submitted
   `-O3 -march=native` flags) algebraically determines the exact 128-bit OWF
   secret key directly, with no signature bytes required. (For Even–Mansour
   sets, `aes.c:890-895` swaps `key` and `in`, so `round_keys` expands the
   public OWF input rather than the secret key.) Upstream issue
   `faest-sign/faest-ref#42` has already been closed and fixed upstream; the
   pinned Round 3 submission remains affected.

4. **Auxiliary unwiped buffers:** `bavc_clear`
   (`bavc.c:654-659` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/bavc.c#L654`))
   frees `com->sd`, `com->com`, `com->h`, and `com->k` without wiping, and
   `vole_commit`
   (`vole.c:291-295` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128s/vole.c#L291`))
   frees `ui`, `u_hi_all`, `u_hi`, `u_low`, and `r_tilde` without wiping;
   `faest_impl.c:398,425,455` likewise frees `V`, `uh`, and `V_row` without
   wiping, and stack buffers `rootkey` (`faest_impl.c:376`), `rho`
   (`faest_128s.c:111`), and `aes_block_t state` (`aes.c:949,980`) remain
   unwiped.

## Evidence

`reproduce_faest_10.py` pins the SHA-256 hashes of `faest_impl.c`,
`faest_aes_128.c`, `faest_aes_192.c`, `faest_aes_256.c`, `aes.c`, `bavc.c`, and
`vole.c` across all 12 `Reference_Implementation` directories (all
byte-identical across the twelve sets), compiles unmodified `faest_128s`,
`faest_em_128s`, `faest_128f`, and `faest_256s` in a temporary directory with
the submitted `Makefile` flags (`-O3 -std=gnu11 -march=native -DNDEBUG
-DHAVE_OPENSSL`), calls `crypto_sign`, immediately wipes the caller's `sk` with
`explicit_bzero`, reclaims freed glibc heap chunks of size `in_bytes` and
`ell_bytes`, and (for `faest_128s` and `faest_128f`) signs on a dedicated
`0x5A`-prefilled `pthread` stack and scans the dead stack for AES-128 round
keys after `pthread_join`:

| Parameter set | `in` size | `in` key recovery (no sig) & fresh forgery | `u` size | Surviving `u` tail (`d XOR u`) | `u` -> AES-128 key inversion & fresh forgery | Dead-stack `aes_extend_witness_7` round key & fresh forgery |
|---|---:|---|---:|---:|---|---|
| `faest_128s` | 208 B | chunk 0: exact 16 B key, `open == 0` | 120 B | `104 / 104` B (chunk 0) | exact 16 B key, `open == 0` | expanded AES-128 round key (observed `round_key[2]` at `top - 5376` on GCC 15.2): inverted to exact 16 B key, `open == 0` |
| `faest_em_128s` | 208 B | chunk 0: exact 16 B `w` via `out XOR pk`, `open == 0` | 80 B | `64 / 64` B (chunk 0) | n/a (EM witness has no key schedule) | n/a (EM expands public input) |
| `faest_128f` | 208 B | chunk 0: exact 16 B key, `open == 0` | 120 B | `104 / 104` B (chunk 0) | exact 16 B key, `open == 0` | expanded AES-128 round key (observed `round_key[2]` at `top - 5376` on GCC 15.2): inverted to exact 16 B key, `open == 0` |
| `faest_256s` | 288 B | chunk 0: exact 32 B key, `open == 0` | 276 B | `260 / 260` B (chunk 0) | tail witness recovered (`260 / 260` B) | not required (frame layout dependent) |

- **Pre-call stack control (`faest_128s`, `faest_128f`):** scanning the
  `0x5A`-prefilled `pthread` stack before `crypto_sign` finds `0` round-key
  hits.
- **Repaired controls (`faest_128s`, `faest_128f`, `faest_em_128s`):** adding
  `faest_explicit_bzero(u, ell_bytes)` before `free(u)`,
  `faest_explicit_bzero(in, (beta + FAEST_SSS_R + 2) * blocksize / 8)` before
  `free(in)`, and `faest_explicit_bzero(&round_keys, sizeof(round_keys))` at
  the end of `aes_extend_witness_7` produces byte-identical valid signatures
  (`sig_sha256` unchanged, `open == 0`) while yielding `0` `in` key matches,
  `0` `u` exact tail matches, `0` dead-stack round-key hits, `0` recoveries,
  and all-zero reclaimed bytes past the 16-byte glibc metadata header for both
  `in` and `u`.

## Classification and limits

Low / Confirmed / Implementation: post-return heap and dead-stack residue of
secret keys, expanded AES round keys, extended-witness masks, and per-signature
VOLE/BAVC buffers. Exploitation requires an in-process memory-disclosure or
uninitialized-allocation read in the signer's address space. Four parameter
sets (`faest_128s`, `faest_em_128s`, `faest_128f`, `faest_256s`) were executed
on 64-bit Linux glibc >= 2.26 with tcache enabled (with the dead-stack
round-key witness run on `faest_128s` and `faest_128f`; which specific round
key survives on the stack depends on compiler optimization and frame layout,
while the missing wipe is unconditional in source). The remaining eight
`Reference_Implementation` sets share byte-identical `faest_impl.c`,
`faest_aes_{128,192,256}.c`, `aes.c`, `bavc.c`, and `vole.c`. Stack and heap
residue in `Additional_Implementations/{avx2,aarch64}` is tracked separately in
[FAEST-8](/nist/reports/FAEST-8.html).

Wipe `in`, `in_tag`, `u`, `V`, `V_row`, `uh`, `bavc` (`sd`, `com`, `h`, `k`),
and the `vole.c` secret buffers (`ui`, `u_hi_all`, `u_hi`, `u_low`, `r_tilde`,
`V_columns`, `gate_inputs`) with `faest_explicit_bzero` before `free` /
`faest_aligned_free`, and wipe stack secrets `round_keys` and `state` in
`aes_extend_witness_7` (`aes.c:898,949,980`, as addressed upstream in
`faest-sign/faest-ref#42`), `rootkey` (`faest_impl.c:376`), and `rho`
(`faest_<set>.c:111`).

## Reproduction

Requires **64-bit Linux glibc >= 2.26 with tcache enabled** (plus `gcc`,
`pthread`, and OpenSSL `libcrypto` development headers); the script exits `77`
(`SKIP`) if any prerequisite is absent (including when `GLIBC_TUNABLES` sets
`glibc.malloc.tcache_count=0`).

```sh
python3 FAEST/reproduce_faest_10.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-10
```
