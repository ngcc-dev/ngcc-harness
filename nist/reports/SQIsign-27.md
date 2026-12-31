# SQIsign-27 — Low: Unvalidated secret-key decoding lets malformed keys crash, time out, abort, or emit invalid signatures in crypto_sign

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Secret-key parsing and signing, all levels and trees
Discovery: Moderate
Exploitation: Reference x86-64 malformed-key runs give SIGFPE (all levels), SIGABRT (p324_3 only), observed timeouts (all levels), or 0 return with invalid signature; other trees source-derived; no forgery or honest-key leak
Remediation: Local
Credit: Freeman Slaughter, with AI assistance; independent Reference all-level Mode 1/2/4 verification, p324_3 Mode 3/sweep and M_sk silent-invalid-signature witnesses, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-31

## Defect

In `sqisign.c:26-53`
and `encode_secret.c:118-139`
(byte-identical across `Reference_Implementation`,
`Additional_Implementations/broadwell`, and
`Additional_Implementations/arm64` for `p324_3`, `p500_27`, and `p664_17`),
`secret_key_from_bytes` returns `void` and unpacks a caller-supplied
`SECRETKEY_BYTES` buffer (`270`, `417`, or `549` bytes) into
`(pk, N_sk, x_sk, y_sk, M_sk)` without checking any domain invariant:

```c
void
secret_key_from_bytes(secret_key_t *sk, public_key_t *pk, const byte_t *enc)
{
    enc = public_key_from_bytes(pk, enc);
    enc = sig_ibz_from_bytes(&sk->secret_ideal.norm, enc, FP_ENCODED_BYTES);
    enc = sig_ibz_from_bytes(&sk->secret_ideal.x, enc, FP_ENCODED_BYTES);
    enc = sig_ibz_from_bytes(&sk->secret_ideal.y, enc, FP_ENCODED_BYTES);

    enc = sig_ibz_from_bytes(&sk->mat_BAcan_to_BA0_two.m[0][0], enc, CHALLENGE_BYTES);
    enc = sig_ibz_from_bytes(&sk->mat_BAcan_to_BA0_two.m[0][1], enc, CHALLENGE_BYTES);
    enc = sig_ibz_from_bytes(&sk->mat_BAcan_to_BA0_two.m[1][0], enc, CHALLENGE_BYTES);
    enc = sig_ibz_from_bytes(&sk->mat_BAcan_to_BA0_two.m[1][1], enc, CHALLENGE_BYTES);
    ...
    sk->curve = pk->curve;
}
```

Downstream quaternion, multiprecision, and ideal-to-isogeny routines (such as
`quat_xyn_to_inert_ideal` at
`ideal.c:26-34`)
assume that `I_sk = (N_sk, x_sk, y_sk)` is a valid odd-norm primitive inert
left `O_0`-ideal with `N_sk > 1` odd, `0 <= x_sk, y_sk < N_sk`, and
`(2 * x_sk)^2 + (2 * y_sk + 1)^2 + p == 0 (mod 4 * N_sk)`, and that `M_sk` in
`GL_2(Z / 2^lambda Z)` is consistent with `(pk, I_sk)`. Inside the arithmetic
routines these preconditions are guarded only by `assert(...)`, which
`-DNDEBUG` / Release builds remove.

### Relation to other reports

- [SQIsign-25](/nist/reports/SQIsign-25.html) already covers the `abort()` at
  `dim2id2iso.c:40`
  (reached on honest high 5-valuation ideals), and
  [SQIsign-17](/nist/reports/SQIsign-17.html) covers unchecked helper statuses and the
  unbounded ball sampler under injected helper failures.
  [SQIsign-16](/nist/reports/SQIsign-16.html) covers public-key decoding.
- This report claims only what is new: **a malformed secret key passed through
  the public `crypto_sign` API reaches these sites**, with no fault injection
  or source change, because `secret_key_from_bytes` validates nothing.

## Runtime outcomes

Passing a fixed-size corrupted, zero-filled, or otherwise malformed secret-key
buffer to `crypto_sign` produced four classes of outcome instead of a negative error
code per `NIST-API-notes.pdf` (p. 1):

1. **Hardware divide-by-zero (`SIGFPE` on x86-64).** With `N_sk == 0`,
   `protocols_sign` calls `quat_response_element`
   (`protocol.c:29`)
   and then `quat_ideal_intersect_O0`
   (`ideal.c:462-468`),
   which sets `t = 2 * b->norm = 0` and calls `ibz_mod(&tmp.v[0], &tmp.v[0], &t)`.
   With `assert(!ibz_is_zero(b))` at
   `mp.c:1167`
   and `assert(v[vlen - 1] != 0)` at
   `mp.c:574`
   removed by `-DNDEBUG`, `mp_divmod_schoolbook` executes
   `q[i] = (digit_t)(num / d)` with `d = 0` at
   `mp.c:581`.
   On AArch64, `udiv` by zero returns `0` without trapping, so the same input
   would instead propagate a zero quotient into later code; that behaviour is
   **derived from the source and the architecture definition only and was not
   executed**.
2. **Observed timeouts in `quat_response_element`.** Flipping one byte of
   `x_sk` or `y_sk` so that `N_sk > 1` stays odd but the norm congruence fails
   leads into rejection loops with no iteration cap:
   `quat_ideal_small_equivalent_coprime_enumeration`
   (`protocol.c:32`,
   `while (!found)` at
   `ideal.c:792`)
   and `quat_lattice_sample_from_ball`
   (`protocol.c:48`,
   `do { ... } while` at
   `lattice.c:224`).
   `crypto_sign` had not returned when the child process was killed at 20 times
   the honest signing time for that level (table below). We report these as
   observed timeouts, **not proven non-terminating loops**, and do not claim
   which loop each run was in when it was killed.
3. **`abort()` (`SIGABRT`), executed on `p324_3` only.** Flipping an interior
   byte of an odd `N_sk` can produce a non-ideal `ideal_skchall_aux` (the
   divisibility `assert(ibz_is_zero(&d))` at `ideal.c:813` is removed) that
   reaches
   `sign.c:327`,
   where `quat_qlapoty` returns `0` and `dim2id2iso_ideal_to_isogeny_qlapoty`
   calls `fprintf` and `abort()` at the SQIsign-25 site. No `p500_27` or
   `p664_17` corruption reaching this site was searched for or executed.
4. **Fail-open `crypto_sign == 0` with an unverifiable signature.** Corrupting
   `M_sk` while keeping `det(M_sk)` odd (for example flipping bit 1 of
   `M_sk[0][0]`, all three levels), or corrupting the `pk` embedded in `sk`
   (a non-canonical coordinate, `A = 2`, or hint byte `0xff`; `p324_3` sweep
   only), completes `protocols_sign` and returns `0` from `crypto_sign` with a
   signature that `crypto_sign_open` rejects (`-1`).

## Evidence

The script pins eight shared C files (`sqisign.c`, `encode_secret.c`,
`sign.c`, `ideal.c`, `lattice.c`, `protocol.c`, `mp.c`, and `dim2id2iso.c`)
across `Reference_Implementation`, `broadwell`, and `arm64` (24 digests), builds
unmodified **Reference** `p324_3`, `p500_27`, and `p664_17` shared libraries
plus a repaired Reference `p324_3` control in a temporary directory, and runs
every malformed-key call in a forked child process. `broadwell` and `arm64`
share the pinned files byte-for-byte but were not built or run.

For each level the script times three honest `crypto_sign` calls in-process,
verifies every baseline signature outside the timed region, and uses the
slowest call as `baseline`; Mode 2 kills its child at
`max(0.75 s, 20 x baseline)` and requires actual `elapsed_s >= 20 x baseline`.
Three local x86-64 runs (including the live run with per-baseline verification
and `elapsed_s` gates) gave these ranges:

| Level | Honest sign baseline (latest run) | Mode 2 kill deadline / observed elapsed (3-run range) |
|---|---|---|
| `p324_3` | `74.0–74.2` ms (`74.2` ms) | `1.484` s / `1.489` s (`1.479–1.489` s) |
| `p500_27` | `249.9–255.5` ms (`249.9` ms) | `4.998` s / `5.003` s (`4.998–5.110` s) |
| `p664_17` | `332.0–335.5` ms (`332.5` ms) | `6.650` s / `6.654` s (`6.639–6.709` s) |

| Test family | Reference `p324_3` | Reference `p500_27` | Reference `p664_17` | Repaired `p324_3` control |
|---|---|---|---|---|
| Honest keypair (`sign` / `open`, plus domain invariants) | `0` / `0` | `0` / `0` | `0` / `0` | `0` / `0` (`4/4` seeds) |
| Mode 1 (`N_sk = 0`) | raw `SIGFPE` | raw `SIGFPE` | raw `SIGFPE` | `sign == -1` |
| Mode 2 (`x_sk` / `y_sk` byte flip) | timeout (`>= 20x` baseline) | timeout (`>= 20x` baseline) | timeout (`>= 20x` baseline) | `sign == -1` |
| Mode 3 (`N_sk` interior byte flip) | raw `SIGABRT` | not run | not run | `sign == -1` |
| Mode 4 (`M_sk[0][0] ^= 2`, valid `I_sk`, odd det) | `sign == 0`, `open == -1` | `sign == 0`, `open == -1` | `sign == 0`, `open == -1` | `sign == -1` |
| 28-case corruption sweep (`pk`, `N_sk`, `x_sk`, `y_sk`, `M_sk`, all-`0x00`/`0xff`) | `4` `SIGFPE`, `8` `SIGABRT`, `9` invalid `0`-returns, `2` timeouts, `5` clean rejects | not run | not run | `28/28` return `-1` |

Mode 1, Mode 3, and Mode 4 are deterministic witnesses (raw signal or fixed
return codes). The Mode 1 check is gated on a trapping x86 host: on any other
architecture the script records it as `SKIP` (overall `PASS_WITH_SKIP`) and
never counts a timeout or clean reject as a pass. The script scales all
raw-case timeouts from the honest baseline (`max(2.5 s, 20 x baseline)` for
non-Mode-2 raw children) and records actual elapsed time for fork/wait cases;
Mode 2 must both time out and meet the `20x` elapsed-time gate. The sweep uses
a kill time of `max(550 ms, 20 x p324_3 baseline)` (`1,484` ms in the latest
run) and runs eight children concurrently.

## Classification and limits

Low / Confirmed / Implementation: missing secret-key validation in
`crypto_sign`. A malformed secret key crashes the signer (`SIGFPE`,
`SIGABRT`), keeps it busy far beyond honest signing time, or returns success
with a signature that does not verify. This is parallel in class to `FAEST-7`.

- **Confirmed** covers only the exact narrowed behavior: missing validation
  (source), deterministic x86-64 Reference witnesses (Mode 1 at all three
  levels, Mode 3 on `p324_3`, and Mode 4 at all three levels), and Mode 2 as an
  observed timeout at all three Reference levels. It does not establish
  non-termination, an AArch64 spin, or execution on `broadwell` / `arm64`; those
  remain source-derived or untested.
- Rated **Low** rather than higher because `sk` is private caller input outside
  the EUF-CMA signing-oracle model: keys from `crypto_sign_keypair` satisfy the
  structural invariants, and the defect yields no forgery on honest public keys
  and exposes no honest secret key.

**Remediation (Local):** make `secret_key_from_bytes` return an `int` status,
check it at the start of `sqisign_sign_signature`, and on failure return `-1`
with `*siglen = 0`. Two kinds of check do different jobs:

- **Pre-sign structural and runtime guards** prevent crashes and timeouts and
  must run before `protocols_sign`:
  1. canonical `fp2_decode` (`== 0xFFFFFFFF`), `ec_curve_verify_A`, and valid
     `hint_pk` basis decoding for the embedded public key `pk`;
  2. `N_sk > 1` and `N_sk` odd;
  3. `0 <= x_sk < N_sk` and `0 <= y_sk < N_sk`;
  4. `(2 * x_sk)^2 + (2 * y_sk + 1)^2 + p == 0 (mod 4 * N_sk)`;
  5. canonical normalized `M_sk` entries in `[0, 2^lambda)` with odd
     determinant;
  6. as defence in depth, iteration caps on the rejection loops (as
     SQIsign-17 recommends) so that a key passing checks 1–5 but still
     inconsistent cannot cause unbounded work.
- **A post-sign `protocols_verify(&sigt, &pkt, m, mlen)` self-check** before
  emitting the signature only catches an invalid *successful* signature
  (Mode 4 and cross-field inconsistencies between `pk`, `I_sk`, and `M_sk`). It
  cannot stop a crash or timeout that happens before signing returns, and it
  adds one verification per signature.

The repaired control implements checks 1–5 plus the post-sign self-check and
rejects all 28 sweep keys while accepting honest keys. That shows the checks
cover this corpus; **it does not prove that structural validation is complete
for every cross-field malformed key**.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_27.py
```

The script needs a C compiler, `make`, and POSIX `fork`. It builds only in a
temporary directory and modifies no submitted files. Timeout outcomes are
observed kills at baseline-scaled deadlines, not proofs of infinite loops.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-27
```
