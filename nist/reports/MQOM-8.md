# MQOM-8 — Low: crypto_sign_finalize accepts consumed pre-signatures and reopens a fixed key-wide commitment

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Pre-signature API (sign_pre.c and sign_pre.h, byte-identical across all 36 Reference_Implementation and Optimized_Implementation directories) for all 18 parameter sets: all 18 sets return 0 with an identical key-wide salt on consumed or all-zero buffers, and the 9 correlated-tree (-ct) sets expose the lambda-bit DeriveDelta(x) (128/192/256 bits across Categories 1, 3, and 5) from two independent-message consumed calls with probability 1 - 2^-tau (runtime witnesses run on Category 1 sets mqom3_cat1_gf16_fast_ct, mqom3_cat1_gf2_shorter_ct, and mqom3_cat1_gf16_fast_ot)
Discovery: Moderate
Exploitation: Caller-misuse API witness contradicting sign_pre.h's documented one-use wipe guard (no RNG failure needed): re-calling crypto_sign_finalize on a consumed (zeroed) or never-prepared zero pre-signature returns 0 with a non-verifying signature under one permanent key-wide commitment, and XORing top tree nodes from two independent-message consumed pre-signatures recovers the exact lambda-bit DeriveDelta(x) (128/192/256 bits across Categories 1, 3, and 5; live witness covers Category 1) on correlated-tree sets with probability 1 - 2^-tau
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd); independent verification, live Category 1 128-bit DeriveDelta(x) recovery across consumed presignatures, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-14

## Defect

In MQOM v3's pre-signature API (`sign_pre.h` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.h`),
`sign_pre.c` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c`),
byte-identical across all 36 `Reference_Implementation` and
`Optimized_Implementation` directories; reported in
[ngcc-harness#251](https://github.com/ngcc-dev/ngcc-harness/issues/251) and
[mqom-v3#6](https://github.com/mqom/mqom-v3/issues/6)),
`crypto_sign_finalize()` wipes `presig` to all zeros after use
(`sign_pre.c:409,422` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c#L409-L422`)).
The API documentation at
`sign_pre.h:128-137` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.h#L128-L137`)
and the inline comment at
`sign_pre.c:421` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c#L421`)
(`/* NOTE: cleanse the presig to enforce one-use only */`) describe this wipe as
defense-in-depth against accidentally re-finalizing a consumed buffer so that a
second call `"processes zeroed-out data instead of silently reopening the
commitment"`.

However, neither `crypto_sign_finalize()` nor `Sign_Finalize()` rejects an
all-zero pre-signature buffer:

1. `Sign_Finalize()` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c#L260-L274`)
   demasks the zero payload with `mask = XOF(sk || 0^256)`, deterministically
   producing one permanent, key-wide `(presig_id, salt, alpha1, mseed, ckey)`
   for every consumed buffer (and every never-prepared zero buffer, including
   buffers zeroed on a failed `Sign_Prepare` at
   `sign_pre.c:241-243` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c#L241-L243`)).
2. For all nine correlated-tree (`-ct`) parameter sets, `parse_ckey()`
   (`sign_pre.c:75-82` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c#L75-L82`))
   recomputes the genuine secret offset `delta = DeriveDelta(x)` (the first
   `lambda` bits of the witness `x`,
   `blc_ct_common.h:17-25` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/blc/blc_ct_common.h#L17-L25`))
   directly from `sk`.
3. `SmallGGMTree_ExpandPath()`
   (`ggm_tree_small.c:60,222,240` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/ggm_tree/ggm_tree_small.c#L206-L245`))
   expands the correlated tree for that fixed `(salt, mseed)` and genuine
   `delta`, whose two level-0 children satisfy `node[3] = node[2] XOR delta`,
   and places the level-0 sibling of `i*[e]` in `path[log2(N) - 1]`.
4. `crypto_sign_finalize()` returns `0` with `*siglen = MQOM3_SIG_SIZE`.
   Because `presig_id` is XOF mask output rather than a matching commitment
   hash, the emitted signature fails verification (`-1`).

Across two independent-message consumed-buffer calls under the same key — even
from two unrelated pre-signatures `A` and `B` finalized in separate incidents,
or from a caller retrying `crypto_sign_finalize` after a verification failure —
every repetition `e` whose challenges `i*[e]` fall in opposite halves
(occurring in at least one repetition with probability `1 - 2^(-tau)` for
independent challenges) publishes both `node[2]` and `node[3]`, so their XOR
directly reveals `DeriveDelta(x)` (all `lambda` bits of `x[0..lambda/8 - 1]`,
i.e., `128 / 192 / 256` bits across Categories 1 / 3 / 5). For
`gf2_shorter_ct`, only `32 / 48 / 64` unknown witness bits remain at Categories
1 / 3 / 5 (specification §5.3.1, physical p.90, notes that `hpXbred` solves the
Category 1 32-bit Boolean residual in `0.1s` on one CPU core, `2^37`
operations; `2^60` on Category 1 GF(16)). For the nine one-tree (`-ot`)
parameter sets, `parse_ckey()`
(`sign_pre.c:85-90` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/sign_pre.c#L85-L90`))
does not read `sk`, so no key material is exposed, though
`crypto_sign_finalize()` still returns `0` with a fixed key-wide salt and an
invalid signature.

## Evidence

The standalone reproducer pins `sign_pre.c`, `sign_pre.h`,
`ggm_tree/ggm_tree_small.c`, and `blc/blc_ct_common.h` across all 36 C
directories, builds unmodified `Reference_Implementation` binaries for
`mqom3_cat1_gf16_fast_ct`, `mqom3_cat1_gf2_shorter_ct`, and
`mqom3_cat1_gf16_fast_ot` in a temporary directory, and verifies:

- **Consumed and zero buffers fail open under one fixed key-wide commitment:**
  on all three parameter sets, re-calling `crypto_sign_finalize` on consumed
  buffer `A`, consumed buffer `B`, or a never-prepared all-zero buffer returns
  `0` with full `*siglen == MQOM3_SIG_SIZE`, identical key-wide `salt` across
  all three calls (distinct under a second key), and `crypto_sign_verify == -1`.
- **Live 128-bit `DeriveDelta(x)` recovery across independent consumed
  pre-signatures:** in `-ct` mode, the level-0 sibling `path[log2(N) - 1]`
  matches between consumed `A` and consumed `B` if and only if the top bit of
  the public `i*[e]` matches, and XORing `TOP(s_A, e) ^ TOP(s_B, e)` across
  every opposite-half repetition recovers all 16 bytes (128 bits) of
  `DeriveDelta(x) = x[0..15]` byte-exact (`7/7` opposite-half repetitions on
  `mqom3_cat1_gf16_fast_ct` and `5/5` on `mqom3_cat1_gf2_shorter_ct`).
- **Healthy one-use control:** fresh first finalizations of buffers `A` and `B`
  return `0`, verify (`0`), produce distinct salts, and yield `0 / tau`
  top-node collisions and `0` `DeriveDelta(x)` matches.
- **Repaired all-zero guard control:** adding a constant-time all-zero presig
  check at entry to `crypto_sign_finalize()` rejects consumed `A`, consumed `B`,
  and never-prepared zero buffers with `ret == -1` and `*siglen == 0` while
  healthy one-use signing continues to verify (`0`).

## Classification and limits

Low / Confirmed / Implementation. Under the project's
[methodology](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md), this finding is distinct from
[MQOM-2](/nist/reports/MQOM-2.html) (Informational / Design): `MQOM-2` requires an external
signing-RNG repeat outside EUF-CMA where MQOM makes no hedged-signing claim,
whereas `MQOM-8` requires no RNG failure, lives in the exported pre-signature C
API, and directly contradicts the implementation's explicit one-use wipe claim
at `sign_pre.h:128-137` and `sign_pre.c:421` (parallel to `FAEST-1` at `Low`).
It remains `Low` rather than `Medium` because callers obeying the single-use
contract (specification §4.3, physical pp.67–68; `sign_pre.h:102-110`) never
pass a consumed or zero buffer to `crypto_sign_finalize()`, and the emitted
signatures fail verification.

## Remediation

Fail closed on consumed or zeroed pre-signatures: reject an all-zero `presig`
buffer (or all-zero `mask_rnd` prefix, or an explicit `"consumed"` sentinel) in
`crypto_sign_finalize()` and `Sign_Finalize()`, returning `-1` with
`*siglen = 0` before calling `xof_init` or `parse_ckey`. Update the comment at
`sign_pre.h:128-137` to describe the exact failure mode.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_8.py
```

Requires Python 3, a C compiler, and `make`. Builds strictly in a temporary
directory and leaves `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-8
```
