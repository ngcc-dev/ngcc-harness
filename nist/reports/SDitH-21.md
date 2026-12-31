# SDitH-21 — Low: Unvalidated secret keys, buffer aliasing, and PoW-exhaustion abort in sdith_sign and crypto_sign

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference and Optimized signing APIs across all 12 parameter sets
Discovery: Moderate
Exploitation: Six tested malformed/seeded-PRNG secret-key classes and aliased sdith_sign buffers return success with unverifiable signatures; forced PoW failure aborts; honest-key EUF-CMA intact
Remediation: Local
Credit: Freeman Slaughter, with AI assistance; independent Reference/Optimized verification, aliasing and PoW-abort controls, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-31

## Defect

Across all 24 `Reference_Implementation` and `Optimized_Implementation`
directories, SDitH's signing APIs omit secret-key domain validation, buffer
non-overlap checks, and recoverable error propagation:

1. **Zero secret-key validation in `sdith_sign` and unconditional `return 0` in
   `crypto_sign`:**
   `src/sdith_signature.h:102-107`
   declares `sdith_sign` with a `void` return type, and
   `generator/sign.c:35-51`
   invokes `sdith_sign` and unconditionally returns `0`:

```c
int crypto_sign(unsigned char* sm, unsigned long long* smlen, const unsigned char* m, unsigned long long mlen,
                const unsigned char* sk) {
  ...
  *smlen = CRYPTO_BYTES + mlen;
  memcpy(sm, m, mlen);
  sdith_sign(&SIGNATURE_PARAMS, sm + mlen, m, mlen, sk, entropy, tmp_space);
  ...
  return 0;
}
```

   Inside `src/sdith_signature.c:298-478`,
   `map_secret_key` slices the caller's `skey` buffer into
   `(pkey_seed, pkey_y, skey_encoded_solution)` without checking that:
   - the `rsd_w * mux_depth` mux digit fields in `skey_encoded_solution` are
     canonical at-most-one-hot bitfields decoding to chunk coordinates
     `si < rsd_n / rsd_w`,
   - trailing padding bits in `pkey_y` and `skey_encoded_solution` are zero, or
   - the encoded witness `e` satisfies the RSD syndrome equation `H * e == y`
     for `(pkey_seed, pkey_y)`.

   In normal and Release builds (`PARANOIA_CHECK` undefined; even when
   `PARANOIA_CHECK` is manually defined at lines `453-460`, it calls `CREQUIRE`
   -> `abort()` instead of returning an error code), whenever an unvalidated
   `skey` fails the PIOP mux-unitarity or RSD syndrome constraints under the
   sampled batching challenge, `res_f[0..lambda_bytes)` retains a nonzero
   constant term. `prover_cst_vole_check_zero_gate_ct_ref` masks that nonzero
   constant term into `cz_pub_full[0..lambda_bytes)`, which line `468` omits
   from the wire (`memcpy(sign.circuit_cz_pub, cz_pub_full + par.lambda_bytes, ...)`),
   while `Hash_piop` at line `475` absorbs all of `cz_pub_full`. During
   verification
   (`src/sdith_signature.c:775-792`),
   `sdith_verify` reconstructs the constant term of `cz_pub_full` as zero, so
   `verif_hash_piop != sign.hash_piop`. Across the six malformed-key classes
   tested here (`all_zero`, `all_ff`, seeded SplitMix64 pseudorandom bytes,
   `pkey_seed ^ 1`, `pkey_y ^ 1`, and `skey_encoded_solution ^ 1`), `crypto_sign`
   returned `0` (`*smlen = CRYPTO_BYTES + mlen`) with a signature rejected by
   both `sdith_verify` (`0`) and `crypto_sign_open` (`+1`). (Other untested key
   mutations — for instance flipping unused trailing padding bits — were not
   swept and could behave differently.)

2. **Direct library-level `sdith_sign` `signature` / `message` buffer aliasing:**
   `sdith_sign` places no `restrict` qualifier or overlap guard on `signature`
   and `message`. Before `message` is hashed into `Hash_piop` at
   `src/sdith_signature.c:476`,
   `sdith_sign` writes `sign.global_salt` (`line 349`), `sign.corr_u`
   (`line 366`), `sign.cchk_u` (`line 387`), `sign.circuit_in_pub` (`line 412`),
   and `sign.circuit_cz_pub` (`line 468`) into `signature`. When a direct
   library caller aliases `signature` and `message` (for example, in-place
   detached signing into a shared workspace), `sdith_sign` overwrites `message`
   with intermediate signature bytes before `Hash_piop` absorbs `message`, and
   then overwrites trailing signature fields (`hash_piop`, `proofow_ctr_reveal`,
   `ggm_sibling_path`, `ggm_hidden_leaf_cmt`), silently completing and emitting
   a signature that fails `sdith_verify` against both the original message and
   the final buffer contents. (This direct `sdith_sign` detached-API aliasing is
   distinct from the attached `crypto_sign` / `crypto_sign_open` `sm`-vs.-`m`
   wrapper overlap in [SDitH-7](/nist/reports/SDitH-7.html).)

3. **Process termination via `abort()` on PoW exhaustion
   (`src/sdith_signature.c:491`):**
   Inside the `while (1)` proof-of-work loop, if `proofow_grind_w` returns `0`
   after exhausting the `2^32` counter range, `sdith_sign` executes
   `if (!r) abort(); // SIGNATURE FAILED: impossible to do the proofow // TODO return code?`,
   killing the host process with `SIGABRT` instead of returning a negative error
   code per `NIST-API-notes.pdf` (p. 1). Under the 12 fixed official
   `SIGNATURE_PARAMS`, counter exhaustion has negligible honest probability,
   whereas an unsatisfiable custom `signature_parameters` struct (if passed by a
   direct library caller) would spin across all `2^32` counters before hitting
   this `abort()` (that multi-ten-minute custom-parameter spin is source-derived
   and was not executed as a long wait).

## Evidence

`reproduce_sdith_21.py` verifies **120** pinned SHA-256 file digests across all
24 `Reference_Implementation` and `Optimized_Implementation` directories
(`src/sdith_signature.h`, `src/sdith_signature.c`, `src/rsd.c`,
`generator/sign.c`, and `generator/api.h`), checks every line anchor above, and
executes clean-checkout C tests in a temporary directory:

| Test suite | Target libraries executed | Observed result |
|---|---|---|
| Honest keypair baseline (`crypto_sign` / `crypto_sign_open` / `sdith_verify`) | Reference `cat1_fast`, `cat3_fast`, `cat5_fast`, and AVX2 Optimized `cat1_fast` | `crypto_sign == 0`, `crypto_sign_open == 0`, `sdith_verify == 1` across all tested libraries |
| Six malformed secret-key classes (`all_zero`, `all_ff`, `seeded_prng`, `pkey_seed ^ 1`, `pkey_y ^ 1`, `skey_encoded_solution ^ 1`) | Reference `cat1_fast`, `cat3_fast`, `cat5_fast`, and AVX2 Optimized `cat1_fast` | `6 / 6` tested classes per library return `crypto_sign == 0` with `*smlen == mlen + CRYPTO_BYTES`, while `sdith_verify == 0` and `crypto_sign_open == 1` (both against the original `pk` and against the `pk` prefix embedded in the malformed `sk`) |
| Direct `sdith_sign` `signature == message` aliasing (`64`-byte message) | Reference `cat1_fast` | `buf[0..63]` is overwritten before `Hash_piop`; `sdith_verify` returns `0` against both the original `64`-byte message and the mutated buffer, whereas disjoint `sdith_sign` with identical `(sk, entropy, msg)` returns `sdith_verify == 1` |
| Forced PoW-grind `0` return (`sdith_signature.c:491`) and `-DPARANOIA_CHECK` malformed-key call | Reference `cat1_fast` (forked child processes) | Both terminate the caller process with raw `SIGABRT` instead of returning an error status |
| Repaired signing control (pre-sign witness/syndrome + overlap validation and `int` status propagation) | Temporary copy of Reference `cat1_fast` | Honest keypairs sign and open (`0` / `0`); all `6 / 6` tested malformed/seeded-PRNG secret-key classes, aliased `sdith_sign`, and forced PoW-grind failure return `-1` cleanly without `SIGABRT` |

Other parameter sets share byte-identical `src/sdith_signature.h`,
`src/sdith_signature.c`, `src/rsd.c`, and `generator/sign.c` sources (pinned
across all 24 directories) and were not separately compiled. On non-AVX2 hosts,
`reproduce_sdith_21.py` runs all three Reference categories and records
`optimized_avx2_tested = false`.

## Classification and limits

**Low / Confirmed / Implementation**, parallel in class to
[FAEST-7](/nist/reports/FAEST-7.html) and [SQIsign-27](/nist/reports/SQIsign-27.html):

- Through the submitted NIST `crypto_sign` API and exported `sdith_sign` entry
  point, the six tested malformed/seeded-PRNG secret-key classes and aliased
  direct buffers silently return success (`0`) with unverifiable signatures
  across the four executed libraries (without claiming exhaustive coverage of
  every possible key mutation), while PoW failure aborts the caller process
  (`SIGABRT`).
- **Honest-key EUF-CMA is unaffected:** keys produced by `crypto_sign_keypair`
  satisfy all RSD encoding and syndrome invariants, `sk` is caller-supplied
  private input outside the EUF-CMA signing-oracle model, and no forgery on an
  honest public key or exposure of an honest secret key occurs.

## Remediation

1. **Validate `skey` and buffer non-overlap before signing, and return an `int`
   status from `sdith_sign`:**
   - Reject overlapping `[signature, signature + sig_bytes)` and
     `[message, message + message_bytes)` ranges when `message_bytes > 0` (and
     annotate `signature` and `message` with `restrict` in `sdith_signature.h`).
   - Verify zero trailing padding bits in `pkey_y` (beyond `rsd_codim`) and
     `skey_encoded_solution` (beyond `rsd_w * mux_inputs`), verify that each
     `(arj - 1)`-bit mux field has Hamming weight at most `1` and decodes to a
     chunk coordinate `si < rsd_n / rsd_w`, and verify `H * e == y` against
     `(pkey_seed, pkey_y)` using `vole_params.matrix_prg` (plus `res_f` zero
     constant term as defence in depth).
   - Replace `if (!r) abort();` at `sdith_signature.c:491` with clean scratch
     zeroization and `return -1;`.
2. **Propagate `sdith_sign` errors in `generator/sign.c`:** always zeroize and
   free `tmp_space` and `entropy`, and on non-zero status zero `sm`, set
   `*smlen = 0`, and `return -1;`. (Also ensure `crypto_sign_open` returns `-1`
   rather than `+1` on verification failure; see [SDitH-7](/nist/reports/SDitH-7.html).)

## Reproduction

```sh
python3 SDitH/reproduce_sdith_21.py
```

Requires Python 3 on a POSIX host with `fork()` and a C compiler (`gcc` or
`cc`); exits `77` (`SKIP`) if unavailable. Automatically includes the AVX2
`Optimized_Implementation/cat1_fast` suite when the host x86-64 CPU supports
AVX2, AES-NI, PCLMULQDQ, and SSE2. All builds run in a temporary directory and
leave `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-21
```
