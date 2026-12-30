# MQOM-21 — Informational: One-Tree DFS path-budget guards in `ggm_tree_large_dfs.c` omit `ret = -1` and are algebraically unreachable across all valid challenges

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Reference and Optimized C internal one-tree DFS helpers (unreachable via public APIs), nine one-tree (OT) parameter sets
Discovery: Moderate
Exploitation: None through the submitted MQOM API: fail-open goto err guards in ggm_tree_large_dfs.c are algebraically unreachable on valid challenges and fire only on direct duplicate-leaf unit calls
Remediation: Local
Credit: Freeman Slaughter, with AI assistance; independent 36-directory source pin, exact 9-set copath reachability proof, and cat1 direct unit reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

## Defect

In `ggm_tree/ggm_tree_large_dfs.c`,
both on-the-fly One-Tree (`-ot`) DFS co-path helpers —
`LargeGGMTree_ExpandPath_dfs`
(`ggm_tree/ggm_tree_large_dfs.c:70-153`)
and `LargeGGMTree_PartiallyExpand_dfs`
(`ggm_tree/ggm_tree_large_dfs.c:155-257`),
used in One-Tree signing without `BLC_KEEP_ALL_TREES_IN_MEMORY` and
non-incremental verification when `LARGE_TREE_BFS` is unset (such as
`NO_LARGE_TREE_BFS=1`) — omit `ret = -1;` before `goto err;` in their inner
path-budget overflow guards, pairing a latent fail-open return (`0`) with a
condition that is algebraically unreachable across all valid MQOM challenges:

1. **Exact co-path cardinality identity and API unreachability across all 9
   One-Tree parameter sets:**
   In MQOM v3, every One-Tree caller constructs
   `hidden_leaf_idxs[e] = tau * i_star[e] + e` for `0 <= e < tau` (`0 <=
   i_star[e] < N`), so the `tau` hidden leaves are **pairwise distinct**
   (`hidden_leaf_idxs[e] equiv e mod tau`) inside the `tau * N`-leaf binary tree
   (`ggm_tree/ggm_tree_large.h:9-50`).
   The root-to-leaf ancestor union `S` of `tau` distinct leaves in a full binary
   tree (where every internal node `1 <= k < tau * N` has two children `2k` and
   `2k + 1`) is a rooted binary subtree with `tau` leaves, `tau - 1` internal
   nodes of out-degree `2` in `S`, and `c_1` internal nodes of out-degree `1` in
   `S` (each having exactly one child outside `S`, i.e., on the minimal co-path
   frontier). Summing vertices of `S` gives:
   `nb_hidden_nodes = |S| = tau + (tau - 1) + c_1 = 2 * tau - 1 + c_1`, so the
   initial budget variable
   `size = nb_hidden_nodes - 2 * tau + 1`
   (`ggm_tree/ggm_tree_large_common_impl.c:76-78`,
   `ggm_tree_large_dfs.c:86-89,176-179`) equals `c_1` **identically**.
   Whenever `c_1 <= T_open` (enforced up front before traversal), the DFS starts
   with a frontier of `c_1` non-hidden subtrees, and each split of a non-hidden
   internal node increments both `size` and the revealed-frontier count by `+1`,
   stopping splits as soon as `size == T_open` or all `tau * (N - 1)` non-hidden
   leaves are reached. Every valid challenge therefore reveals exactly
   `nb_path_nodes = min(T_open, tau * (N - 1))` nodes:

   | One-Tree parameter set | `tau` | `N` | `tau * (N - 1)` | `T_open` | Ratio `tau * (N - 1) / T_open` |
   |---|---:|---:|---:|---:|---:|
   | `cat1_gf16_fast_ot` | `17` | `256` | `4,335` | `119` | `36.4x` |
   | `cat1_gf16_short_ot` | `12` | `2,048` | `24,564` | `120` | `204.7x` |
   | `cat1_gf2_shorter_ot` | `10` | `8,192` | `81,910` | `110` | `744.6x` |
   | `cat3_gf16_fast_ot` | `26` | `256` | `6,630` | `186` | `35.6x` |
   | `cat3_gf16_short_ot` | `19` | `2,048` | `38,893` | `175` | `222.2x` |
   | `cat3_gf2_shorter_ot` | `17` | `4,096` | `69,615` | `170` | `409.5x` |
   | `cat5_gf16_fast_ot` | `36` | `256` | `9,180` | `235` | `39.1x` |
   | `cat5_gf16_short_ot` | `25` | `2,048` | `51,175` | `238` | `215.0x` |
   | `cat5_gf2_shorter_ot` | `22` | `4,096` | `90,090` | `241` | `373.8x` |

   Because `tau * (N - 1) >= 4,335 >> 241 >= T_open` across all nine One-Tree
   sets, `nb_path_nodes == T_open` holds identically on **100% of valid
   challenges**, making the inner-loop overflow guards
   `if (path_len >= MQOM3_PARAM_LARGE_GGM_T_OPEN) { goto err; }` (`line 111`)
   and `if (path_idx >= MQOM3_PARAM_LARGE_GGM_T_OPEN) { goto err; }` (`line 209`)
   — as well as the post-loop `!= T_OPEN` checks in `ggm_tree_large_dfs.c:140`,
   `ggm_tree_large_bfs.c:426`, and `ggm_tree_large_common_impl.c:147` —
   algebraically unreachable through `Sign` or `Verify`.

2. **Latent fail-open `goto err;` (`ret == 0`) in `ggm_tree_large_dfs.c` versus
   fail-closed `-1` in BFS and incremental siblings:**
   Both `LargeGGMTree_ExpandPath_dfs` (`line 83`) and
   `LargeGGMTree_PartiallyExpand_dfs` (`line 173`) initialize `int ret = -1;`,
   which makes the pre-loop `if (size > T_OPEN) goto err;` return `-1`. Inside
   the `while (sp > 0)` loop, however, `enc_key_sched` / `SeedDerive` (at root
   `k = 1`, `lines 123-125`) and `enc_key_sched_pub` / `SeedDerive_pub` (on the
   first revealed internal node, `lines 222-224`) overwrite `ret = 0` long
   before `path_len` or `path_idx` can reach `T_open` (`>= 110`). Consequently,
   if either DFS helper is called directly in a unit test or downstream caller
   with non-distinct `hidden_leaf_idxs` (`tau_eff < tau` distinct leaves, so
   `nb_hidden_nodes = 2 * tau_eff - 1 + c_1` undercounts `c_1` by
   `2 * (tau - tau_eff)`), the guard at line `111` or line `209` executes
   `goto err;` without resetting `ret = -1` (and `PartiallyExpand_dfs` also
   omits a post-loop `path_idx != T_OPEN` check), **returning `0` (success) on
   a truncated/incomplete expansion**. By contrast, `GetNodeIndexesInPath`
   (`ggm_tree_large_common_impl.c:105-107`, called by `LargeGGMTree_Open`,
   `LargeGGMTree_ExpandPath_bfs`, and `LargeGGMTree_PartiallyExpand_bfs`),
   `LargeGGMTree_GetNextLeafPartial` (`ggm_tree_large_incr.c:145-147,199`), and
   `LargeGGMTree_GetNextLeafPartial_batch`
   (`ggm_tree_large_incr_batch.c:291-293`) all explicitly return `-1`.

## Evidence

The standalone reproducer [`reproduce_mqom_21.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MQOM/reproduce_mqom_21.py) pins
`ggm_tree/ggm_tree_large_dfs.c`, `ggm_tree/ggm_tree_large_bfs.c`,
`ggm_tree/ggm_tree_large_common_impl.c`, `ggm_tree/ggm_tree_large.h`,
`ggm_tree/ggm_tree_large_incr.c`, `ggm_tree/ggm_tree_large_incr_batch.c`, and
all 18 `mqom3_parameters_*.h` headers by SHA-256 across all 36
`Reference_Implementation` and `Optimized_Implementation` directories and
PASS-gates every claim:

- **9-set algebraic bound check + 1,000-challenge runtime verification:**
  verifies `tau * (N - 1) in [4,335, 90,090] >> T_open in [110, 241]` across all
  nine One-Tree parameter sets, and tests `1,000` sampled valid challenges plus
  extremal valid patterns (`i_star = 0`, `i_star = N - 1`, alternating
  `0 / (N - 1)`) on unmodified `mqom3_cat1_gf16_fast_ot` (`T_open = 119`),
  confirming `nb_path_nodes == 119` identically and exact leaf agreement between
  DFS, BFS, and incremental partial expansion.
- **Direct non-distinct index unit witness on unmodified
  `mqom3_cat1_gf16_fast_ot` (`T_open = 119`):** with one duplicate leaf
  (`hidden_leaf_idxs = {0, 1, ..., 15, 15}`, `tau_eff = 16`,
  `nb_hidden_nodes = 40`, `size = 40 - 34 + 1 = 7 <= 119`, which attempts to
  reveal `119 + 2 = 121 > 119` frontier nodes):
  - `GetNodeIndexesInPath`, `LargeGGMTree_ExpandPath_bfs`,
    `LargeGGMTree_PartiallyExpand_bfs`, and `LargeGGMTree_GetNextLeafPartial`
    all fail closed with `-1`;
  - Unmodified `LargeGGMTree_ExpandPath_dfs` and
    `LargeGGMTree_PartiallyExpand_dfs` hit `path_len >= T_OPEN` (`line 111`) and
    `path_idx >= T_OPEN` (`line 209`) after `ret = 0` and return **`0`
    (fail-open)** (leaving trailing non-hidden leaves in `lseed` unwritten).
- **Repaired `ggm_tree_large_dfs.c` control:** adding `ret = -1;` before
  `goto err;` at lines `112` and `210` in a temporary copy makes both
  `LargeGGMTree_ExpandPath_dfs` and `LargeGGMTree_PartiallyExpand_dfs` return
  `-1` while preserving `100%` of valid-challenge expansions.

## Classification and limits

Informational / Confirmed / Implementation under the classification policy.
Because every valid MQOM One-Tree challenge constructs `tau` pairwise distinct
leaves `tau * i_star[e] + e` and `tau * (N - 1) >> T_open` across all nine
One-Tree parameter sets, the faulty `goto err;` branches in
`ggm_tree_large_dfs.c` cannot be reached through `crypto_sign`,
`crypto_sign_verify`, `crypto_sign_open`, `crypto_sign_prepare` /
`crypto_sign_finalize`, or `OT_StreamedVerify`, and no security break or
interoperability divergence occurs on valid inputs. The 18 Correlated-Tree (`-ct`) directories do not expose these One-Tree helpers by source inspection, and runtime unit execution was performed on `mqom3_cat1_gf16_fast_ot` (`Reference_Implementation_Python` and runtime behavior on the remaining eight One-Tree sets were not assessed). Compare unreachable/bounded
internal-helper implementation precedent [MAYO-8](/nist/reports/MAYO-8.html) and
fail-open `goto err;` defects [MQOM-7](/nist/reports/MQOM-7.html) and [MQOM-16](/nist/reports/MQOM-16.html)
(and build/evaluation report [MQOM-20](/nist/reports/MQOM-20.html)).

## Remediation

In `ggm_tree/ggm_tree_large_dfs.c`, set `ret = -1;` immediately before
`goto err;` in both inner-loop bounds checks (`lines 111-113` and `209-211`),
add a post-loop `if (path_idx != MQOM3_PARAM_LARGE_GGM_T_OPEN) { ret = -1; goto
err; }` check in `LargeGGMTree_PartiallyExpand_dfs` mirroring
`LargeGGMTree_ExpandPath_dfs:140-143`, and optionally validate pairwise
distinctness of `hidden_leaf_idxs` at helper entry.

## Reproduction

```sh
python3 MQOM/reproduce_mqom_21.py
```

Requires Python 3 and GCC (exits `77` / `SKIP` if `gcc` is absent). Compiles
strictly in a temporary directory and leaves `submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-21
```
