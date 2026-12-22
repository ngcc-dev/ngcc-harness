# FAEST-12 — Low: Figure 8.2 and reference unpacked-key signing accept unvalidated public keys (owf_output) and inconsistent structs, enabling fresh-rho key recovery

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification Figure 8.2 (p. 65, `FAEST.Sign(msg, sk, pk)`) and all twelve Reference_Implementation parameter sets (`faest_<set>_unpacked_sign` and `faest_<set>_unpacked_sign_with_randomness`, whose `owf_output` field is explicitly `faest_declassify`-ed public data; live witnesses executed on `faest_128f` and `faest_em_128f`); the NIST `crypto_sign` entry points recompute `owf_output` via `faest_<set>_unpack_private_key` and are unaffected, and `Additional_Implementations/{avx2,aarch64}` expose no unpacked-key API (upstream faest-sign/faest-ref#40 fixed unpacked-struct validation upstream, while the pinned Round 3 specification and reference submission remain affected)
Discovery: Non-trivial
Exploitation: Live process-isolated mismatched-`owf_output` (`y`) full key recovery and fresh-message forgery with fresh random `rho` on every call against unmodified Round 3 Reference_Implementation: exact 16-byte `k` recovered and forged (`verify == 0`, `crypto_sign_open == 0`) in 32 fresh-`rho` calls on `faest_128f` (`2,189` offline `H_2^3` hashes, `<= 127` per call) and in 5 fresh-`rho` calls on `faest_em_128f` (`7,100,146` offline `H_2^3` hashes and `16,777,216` AES-128-ECB candidate keys, `1.54 s`); plus caller-constructed inconsistent-struct witnesses on `faest_128f` (zeroed/swapped `owf_key` valid signatures bound to mismatched `H_3` key, corrupted `witness` and cleared-struct `rc = 0` non-verifying signatures); repaired consistency-check controls reject mutated `owf_output` and all inconsistent structs (`-1`)
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (upstream faest-sign/faest-ref#40); Figure 8.2 analysis and mismatched-y fresh-rho key-recovery attack by Anthropic crypto-notes (000006-faest); independent verification and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22

## Defect

Both the normative signing specification and the shipped
`Reference_Implementation` unpacked-key signing API accept a caller-supplied
public key `pk = (x, y)` (respectively `owf_output`) and private-key struct
fields without verifying that `y = E_k(x)` or that the signing constraints
vanish:

1. **Normative specification gap (`FAEST-spec.pdf`, Figure 8.2, p. 65):**
   Although Section 8.1 (*"Representation of keys"*, p. 64) notes that concrete
   implementations encode `sk = (x || k)` so a signer can recompute `pk` by
   evaluating the OWF, the normative signing algorithm in Figure 8.2 is
   specified as `FAEST.Sign(msg, sk, pk; param, param_OWF, param_VOLE)`. It
   accepts `pk = (x, y)` as a separate input and passes it directly into
   `H_2^0(pk || msg)`, `FAEST.ExtendWitness(sk, pk)`, and
   `ZK.OWFProve(..., pk, chall_2)` without checking `y = E_k(x)` or asserting
   that the top-degree QuickSilver constraint coefficients are zero.
2. **Reference unpacked-key API (`Reference_Implementation`, all 12 parameter
   sets):** Every parameter-set header exposes `faest_<set>_unpacked_private_key_t`
   with four public fields — `owf_input`, `owf_key`, `owf_output`, and
   `witness`
   (`faest_128f.h:35-40` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.h#L35`),
   `faest_em_128f.h:35-40` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_em_128f/faest_em_128f.h#L35`))
   — where `owf_output` (`y`) is explicitly marked public via
   `faest_declassify(unpacked_sk->owf_output, sizeof(unpacked_sk->owf_output))`
   (`faest_128f.c:65` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L65`),
   `faest_em_128f.c:65` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_em_128f/faest_em_128f.c#L65`)).
   `faest_<set>_unpacked_sign` and `faest_<set>_unpacked_sign_with_randomness`
   (`faest_128f.c:116-138` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_128f.c#L116`))
   check only pointer/length bounds, forward all four fields directly to
   `void faest_sign(...)`
   (`faest_impl.c:358-494` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L358`)),
   and unconditionally return `0`.
3. **Why mismatched `y` leaks the signing key even with fresh random `rho`
   ([Anthropic crypto-notes, `000006-faest`](https://github.com/anthropics/crypto-notes)):**
   In the last two-round encryption chunk of `aes_SSS_enc_constraints_prover`
   (`faest_aes_128.c:1070-1091` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_aes_128.c#L1070`)),
   the prover builds the 8-coefficient degree-7 constraint vector `tmp[0..7]`
   against `owf_out` and calls `zk_hash_SSS_7_update(hasher, tmp)`. Inside
   `zk_hash_128_7_update`
   (`universal_hashing.c:218-226` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/universal_hashing.c#L218`)),
   only indices `deg_idx = 0..6` are hashed; the degree-7 constant residual
   `tmp[7]` is silently dropped on the assumption that `y = E_k(x)` makes it
   identically zero. When byte `i` of `y` (`owf_output`) is perturbed by
   `delta != 0`, the degree `0..6` terms still agree with the verifier run on
   `(x, y')`, while the last-round inverse-S-box constraint at
   `place = 4 * (((i / 4) + (i % 4)) % 4) + (i % 4)` acquires the nonzero
   degree-7 residual `e = S^{-1}(a) XOR S^{-1}(a XOR delta) in GF(2^8)`, where
   `a` is byte `i` of the state after the last S-box and ShiftRows layer
   (`a = y[i] XOR rk_10[i]` for `faest_128f`, or
   `a = k[i] XOR y[i] XOR rk_10(x)[i]` for `faest_em_128f`). Because the
   verifier evaluates the full degree-7 polynomial at `Delta`, the prover's
   `a_0` differs from the verifier's `a_0` by
   `Delta^7 * zk_hash(chall_2, [1, 0^{15-place}], 0) * ByteCombine(e)` (or the
   XOR sum across multiple perturbed bytes). Even though the emitted signature
   is invalid, `chall_3 = H_2^3(chall_2 || a_0 || a_1 || ... || a_6 || ctr)`
   provides a public offline oracle that tests candidate values of `e` directly
   from `(pk, msg, sig)`. Fresh per-call randomness `rho` does not prevent this
   attack:
   - **`faest_128f` (32 fresh-`rho` calls):** For each byte `i = 0..15`, two
     calls with `delta in {1, 2}` require at most `127` offline `H_2^3` hashes
     per call (the AES inverse S-box DDT has `127` distinct nonzero differences
     for `delta in {1, 2}`), and intersecting the two preimage sets always
     leaves a unique byte `a` (`max |S_1 ∩ S_2| == 1`). Recovering all 16 bytes
     of `rk_10 = a XOR y` and inverting the AES-128 key schedule yields the
     exact 16-byte signing key `k`.
   - **`faest_em_128f` (5 fresh-`rho` calls):** Flipping 3 bytes per call
     (`(0,1,2)`, `(3,4,5)`, `(6,7,8)`, `(9,10,11)`, `(12,13,14)` with
     `delta = 1`) requires at most `127^3` offline `H_2^3` hashes per call
     (`~2^22` SHAKE-128 evaluations total) and narrows bytes `0..14` of `a` to
     `2` (or rarely `4`) candidates per byte. XORing with public
     `y XOR rk_10(x)` and checking all `256` values of `k[15]` against
     `AES_128_ECB(x, k) XOR k == y` (~`2^23`–`2^24` AES blocks) uniquely
     recovers exact `k`.
4. **Inconsistent `owf_key`, corrupted `witness`, and cleared structs
   ([`faest-sign/faest-ref#40`](https://github.com/faest-sign/faest-ref/issues/40)):**
   Inside `faest_sign`, `owf_key` is consumed solely by `hash_r_iv`
   (`faest_impl.c:172-188` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/faest_impl.c#L172`)),
   which derives `(root_key, iv_pre) = H_3(owf_key || mu || rho)`
   (`random_oracle.c:107-115` (`FAEST/submission/nist_submission_round3/Reference_Implementation/faest_128f/random_oracle.c#L107`)).
   Zeroing or swapping `owf_key` while leaving `witness`, `owf_input`, and
   `owf_output` intact returns `0` with a **valid** signature whose `(r, iv_pre)`
   is bound to the mismatched `owf_key` (publicly computable from `(pk, msg)`
   alone when `owf_key = 0` and `rho = NULL`), while corrupting `witness` or
   signing after `faest_<set>_clear_unpacked_private_key` returns `0` with a
   non-verifying signature.

By contrast, the packed NIST `crypto_sign` / `faest_<set>_sign` entry points
always call `faest_<set>_unpack_private_key(&unpacked_sk, sk)`, which
recomputes `owf_output` via `faest_<set>_owf(SK_KEY(sk), SK_INPUT(sk), ...)`
and is therefore unaffected. Upstream issue
[`faest-sign/faest-ref#40`](https://github.com/faest-sign/faest-ref/issues/40)
has been closed upstream; the pinned Round 3 specification and reference
submission remain affected.

## Evidence

`FAEST/reproduce_faest_12.py` pins SHA-256 digests of `FAEST-spec.pdf`,
`faest_impl.c`, `random_oracle.c`, `universal_hashing.c`, `faest_aes_128.c`
across all 12 `Reference_Implementation` directories, plus `faest_128f.{h,c}`
and `faest_em_128f.{h,c}`; verifies Figure 8.2 (p. 65) and Section 8.1 (p. 64)
via `pdftotext`; audits all 12 `Reference_Implementation` and 24
`Additional_Implementations/{avx2,aarch64}` directories; compiles **unmodified**
`Reference_Implementation/faest_128f` and `Reference_Implementation/faest_em_128f`
in a temporary directory with the submitted `Makefile` flags (`-O3 -std=gnu11
-march=native -DNDEBUG -DHAVE_OPENSSL`); and executes all 17 checks:

### 1. Live mismatched-`owf_output` (`y`) fresh-`rho` key recovery and fresh-message forgery

Both witnesses are strictly process-isolated: the oracle binary runs unmodified
`faest_<set>_unpacked_sign` (drawing fresh nonzero pairwise-distinct 16-byte
`rho` internally on every call, yielding pairwise-distinct `iv_pre`) and writes
only `(pk, msg, invalid sigs)` to disk; the separate attacker binary never
reads `sk`, recovers exact `k`, signs a fresh message using only `(pk, k)` via
unmodified `faest_<set>_sign`, and verifies it under unmodified
`faest_<set>_verify` and `crypto_sign_open`:

| Parameter set | Fresh-`rho` queries | All `rho` & `iv_pre` distinct | All oracle sigs invalid (`wrong_pk` & `pk`) | Offline `H_2^3` hashes | Candidate keys tested | Exact `k` recovered (no `sk`) | Fresh-message forgery (`verify` / `open`) | Attack runtime |
|---|---:|---|---|---:|---:|---|---|---:|
| `faest_128f` | `32` (2/byte, `delta in {1,2}`) | yes (`32 / 32`) | yes (`32 / 32`) | `2,189` (max `127`/call) | n/a (key-schedule inversion) | yes (16 B exact) | `0` / `0` | `2.64 s` |
| `faest_em_128f` | `5` (3 B/call, `delta = 1`) | yes (`5 / 5`) | yes (`5 / 5`) | `7,100,146` (`2^22.76`) | `16,777,216` (`65,536` prefixes x `256`, `1` unique match) | yes (16 B exact) | `0` / `0` | `1.54 s` |

### 2. Retained inconsistent-struct witnesses and controls (`faest_128f` and `faest_em_128f`)

1. **Honest control (`faest_128f`):** `faest_128f_unpack_private_key` produces
   a consistent struct (`owf_key == witness[0..16)`, `owf_input == pk[0..16)`,
   `owf_output == pk[16..32)`). `faest_128f_unpacked_sign_with_randomness`
   with `rho = NULL, 0` returns `0`, matches `faest_128f_sign_with_randomness`
   byte for byte, verifies under both `faest_128f_verify` (`0`) and
   `crypto_sign_open` (`0`), and emits `iv_pre == H_3(sk1_owf_key || mu)[16:32]`.
2. **Unmodified `crypto_sign` control (`faest_128f` and `faest_em_128f`):**
   `crypto_sign` (`faest_<set>_sign`) always calls `faest_<set>_unpack_private_key`
   to recompute `owf_output` from `sk = (x || k)`, returns `0`, and passes
   `crypto_sign_open == 0` with exact message recovery.
3. **Zeroed `owf_key` (`faest_128f`, `rho = NULL, 0`):** returns **`0`** with
   a **valid** signature (`faest_128f_verify == 0`, `crypto_sign_open == 0`)
   whose `iv_pre` at byte offset `5150` equals `H_3(0^128 || mu)[16:32]`.
4. **Swapped `owf_key` (`faest_128f`, unrelated `sk2`'s `owf_key`, 16-byte
   `rho`):** returns **`0`** with a **valid** signature under `pk1`
   (`faest_128f_verify == 0`, `crypto_sign_open == 0`) whose `iv_pre` equals
   `H_3(sk2_owf_key || mu || rho)[16:32]`.
5. **Corrupted `witness` (`faest_128f`, `u.witness[3] ^= 1`, `rho = NULL, 0`):**
   returns **`0`** with a non-verifying signature (`faest_128f_verify == -1`,
   `crypto_sign_open == -1`), first differing at byte `2377` (`d_offset + 3`,
   XOR `0x01`) with unchanged `iv_pre`.
6. **Cleared struct (`faest_128f`) and mutated `owf_output` (`faest_128f`,
   `faest_em_128f`):** return **`0`** with non-verifying signatures
   (`faest_128f_verify == -1`, `crypto_sign_open == -1`).
7. **Repaired consistency-check controls (`faest_128f` and `faest_em_128f`):**
   adding key-domain and full unpacked consistency validation (recomputing
   `owf_output` and `witness` from `(owf_input, owf_key)` and checking with
   `faest_timingsafe_bcmp`) inside `faest_<set>_unpacked_sign_with_randomness`
   preserves the byte-identical valid signature on the honest struct (`0`) and
   returns **`-1`** on mutated `owf_output`, zeroed `owf_key`, swapped
   `owf_key`, corrupted `witness`, and cleared struct (zero signatures
   released, zero key recovery).

## Classification and limits

Low / Confirmed / Design. Revised on 2026-12-22 from `Informational` /
`Implementation` (which previously covered only `faest-sign/faest-ref#40`'s
caller-mutated `owf_key`/`witness` struct checks) to `Low` / `Confirmed` /
`Design` after incorporating Figure 8.2's normative separate-`pk` key-validation
gap and the live fresh-`rho` mismatched-`y` key-recovery witnesses from
[Anthropic crypto-notes (`000006-faest`)](https://github.com/anthropics/crypto-notes).
Under the project classification policy
([classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md)), a live
candidate-specific key-validation gap in the normative specification and
exported signing API with demonstrated key-recovery consequence under fresh
signing randomness is rated `Low` (and `Design` because Figure 8.2 itself
accepts an unvalidated separate `pk` without checking `y = E_k(x)` or
constraint vanishing).

Limits:

- The NIST `crypto_sign` and packed `faest_<set>_sign` /
  `faest_<set>_sign_with_randomness` entry points are **not** affected because
  they take only `sk = (x || k)` and recompute `owf_output` inside
  `faest_<set>_unpack_private_key` on every call.
- `Additional_Implementations/{avx2,aarch64}` expose no unpacked-key signing
  API and are not affected through their C++ API.
- Reaching the attack against `Reference_Implementation` requires either an
  application implementing Figure 8.2 directly with a caller-supplied `pk` or
  a caller using `faest_<set>_unpacked_sign*` whose `owf_output` (marked public
  via `faest_declassify`) can be controlled or corrupted by an attacker.
- Live attacks were executed on `faest_128f` and `faest_em_128f`; the remaining
  10 `Reference_Implementation` sets share the identical unchecked unpacked-key
  template and Figure 8.2 structure (for `faest_192f` and `faest_256f`, the
  single-byte attack directly recovers the last round key `rk_R` in 32–64
  queries, as analyzed in `000006-faest`).

## Remediation

1. **Specification (Figure 8.2, p. 65):** Remove separate untrusted `pk` from
   `FAEST.Sign` (computing `y := E_k(x)` from `sk = (x || k)` as described in
   Section 8.1) or explicitly verify `y = E_k(x)` (and/or assert that all
   degree-`d_zk` constraint residuals vanish inside `ZK.OWFProve`) and abort
   before emitting a signature if validation fails.
2. **Reference implementation (all 12 sets):** Make
   `faest_<set>_unpacked_private_key_t` opaque (or validate its fields,
   including `owf_output == OWF(owf_key, owf_input)` and `owf_key ==
   witness[0..lambda/8)`, on entry to
   `faest_<set>_unpacked_sign_with_randomness`), derive the `H_3` key input
   directly from `witness[0..lambda/8)`, and propagate error codes from
   `faest_sign` (as addressed for unpacked-struct validation upstream in
   [`faest-sign/faest-ref#40`](https://github.com/faest-sign/faest-ref/issues/40)).

## Reproduction

Requires Python 3, `gcc`, `pthread`, OpenSSL `libcrypto` development headers,
and `pdftotext`. Builds strictly in a temporary directory and leaves
`submission/` untouched.

```sh
python3 FAEST/reproduce_faest_12.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py FAEST-12
```
