#!/usr/bin/env sh
# Witness for sign-03-10 (CEDRUS+C): Hypertree layers serialize ctr_OTS after
# WOTS || AUTH instead of leading (ctr_OTS || WOTS || AUTH) as specified in
# Figures 1.10-1.12, Algorithms 5, 6, 8, 9, and Construction 1.
#
# 1. Verifies byte-identity and cited lines of counters.c, sign.c, fors.c across
#    all 16 trees and merkle.c across all 8 Ref and all 8 Opt trees.
# 2. Compiles unmodified Reference and Optimized CEDRUSC-160f and CEDRUSC-256f
#    (plus 512f Ref/Opt and 512s Ref when NGCC_LONG=1) directly from
#    sign-03/Implementations/... in $tmp.
# 3. Signs 3 messages per set (1 under NGCC_LONG extra sets), confirms Ref == Opt
#    byte-identical pk and signatures, verifies ctr_FTS control at offset n,
#    cryptographically checks H_Root zero-bits + WANTED_CHECKSUM + Merkle root
#    at every layer (impl trailing offset d/d vs spec leading offset 0/d), and
#    asserts sig_verify == -1 when all layers, layer 0, or the top layer are
#    reordered to spec ctr_OTS || WOTS || AUTH (and == 0 on round-trip back).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-$(command -v gcc 2>/dev/null || command -v cc 2>/dev/null || true)}
[ -n "$CC" ] || { echo "ERROR: C compiler (gcc/cc) not found" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 not found" >&2; exit 1; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign03-ctr-ots.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

cat >"$tmp/harness.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "SIG_AlgorithmInstance.h"
#include "address.h"
#include "api.h"
#include "context.h"
#include "counters.h"
#include "drng.h"
#include "fors.h"
#include "hash.h"
#include "params.h"
#include "thash.h"
#include "utils.h"
#include "wots.h"

DRNG_ctx drng_algorithm;

static void reorder_layer_to_spec(unsigned char *dst_layer,
                                  const unsigned char *src_layer,
                                  uint32_t h_i)
{
    size_t body = (size_t)SPX_WOTS_BYTES + (size_t)h_i * (size_t)SPX_N;
    memcpy(dst_layer, src_layer + body, COUNTER_SIZE);
    memcpy(dst_layer + COUNTER_SIZE, src_layer, body);
}

static void reorder_layer_to_impl(unsigned char *dst_layer,
                                  const unsigned char *src_layer,
                                  uint32_t h_i)
{
    size_t body = (size_t)SPX_WOTS_BYTES + (size_t)h_i * (size_t)SPX_N;
    memcpy(dst_layer, src_layer + COUNTER_SIZE, body);
    memcpy(dst_layer + body, src_layer, COUNTER_SIZE);
}

int main(int argc, char **argv)
{
    int n_msgs = (argc > 1) ? atoi(argv[1]) : 3;
    const char *dump_prefix = (argc > 2) ? argv[2] : NULL;

    unsigned char seed[64];
    for (int i = 0; i < 64; i++) {
        seed[i] = (unsigned char)(0x31 + i);
    }
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) {
        fprintf(stderr, "DRNG init failed\n");
        return 1;
    }

    unsigned char pk[SPX_PK_BYTES];
    unsigned char sk[SPX_SK_BYTES];
    unsigned long long pk_len = 0, sk_len = 0;
    if (sig_keygen(pk, &pk_len, sk, &sk_len) != 0) {
        fprintf(stderr, "sig_keygen failed\n");
        return 2;
    }
    if (pk_len != SPX_PK_BYTES || sk_len != SPX_SK_BYTES) {
        fprintf(stderr, "key len mismatch\n");
        return 3;
    }
    if (dump_prefix) {
        char path[512];
        snprintf(path, sizeof(path), "%s.pk", dump_prefix);
        FILE *fp = fopen(path, "wb");
        if (!fp || fwrite(pk, 1, SPX_PK_BYTES, fp) != SPX_PK_BYTES) {
            return 4;
        }
        fclose(fp);
    }

    uint32_t heights[SPX_D];
    size_t layer_off[SPX_D];
    uint32_t num_k = SPX_FULL_HEIGHT - SPX_TREE_HEIGHT * SPX_D;
    size_t cur_off = (size_t)SPX_N + COUNTER_SIZE + (size_t)SPX_FORS_BYTES;
    for (uint32_t i = 0; i < SPX_D; i++) {
        heights[i] = (i < num_k) ? (SPX_TREE_HEIGHT + 1) : SPX_TREE_HEIGHT;
        layer_off[i] = cur_off;
        cur_off += (size_t)SPX_WOTS_BYTES + (size_t)heights[i] * (size_t)SPX_N + COUNTER_SIZE;
    }
    if (cur_off != SPX_BYTES) {
        fprintf(stderr, "layout size mismatch: %zu != %u\n", cur_off, (unsigned)SPX_BYTES);
        return 5;
    }

    unsigned char *sig = (unsigned char *)malloc(SPX_BYTES);
    unsigned char *alt = (unsigned char *)malloc(SPX_BYTES);
    unsigned char *restored = (unsigned char *)malloc(SPX_BYTES);
    if (!sig || !alt || !restored) {
        return 6;
    }

    spx_ctx ctx;
    memcpy(ctx.pub_seed, pk, SPX_N);
    memset(ctx.sk_seed, 0, SPX_N);
    initialize_hash_function(&ctx);
    uint32_t mask = (~0U << (8 - WOTS_ZERO_BITS));

    for (int m_idx = 0; m_idx < n_msgs; m_idx++) {
        unsigned char msg[64];
        int mlen = snprintf((char *)msg, sizeof(msg), "CEDRUS+C-ctr_OTS-layout-msg-%d", m_idx);
        unsigned long long sig_len = 0;
        if (sig_sign(sk, sk_len, msg, (unsigned long long)mlen, sig, &sig_len) != 0 ||
            sig_len != SPX_BYTES) {
            fprintf(stderr, "sig_sign failed on msg %d\n", m_idx);
            return 7;
        }
        if (dump_prefix) {
            char path[512];
            snprintf(path, sizeof(path), "%s.sig%d", dump_prefix, m_idx);
            FILE *fp = fopen(path, "wb");
            if (!fp || fwrite(sig, 1, SPX_BYTES, fp) != SPX_BYTES) {
                return 8;
            }
            fclose(fp);
        }
        int ver_orig = sig_verify(pk, pk_len, sig, sig_len, msg, (unsigned long long)mlen);
        if (ver_orig != 0) {
            fprintf(stderr, "orig sig_verify failed on msg %d: %d\n", m_idx, ver_orig);
            return 9;
        }

        /* Control: FORS+C ctr_FTS at offset SPX_N (Figures 1.13-1.14) */
        uint32_t ctr_fts = (uint32_t)bytes_to_ull(sig + SPX_N, COUNTER_SIZE);
        if (ctr_fts == 0 || ctr_fts != get_fors_counter(sig)) {
            fprintf(stderr, "ctr_FTS offset control failed\n");
            return 10;
        }
        unsigned char mhash[SPX_FORS_MSG_BYTES];
        uint64_t tree = 0;
        uint32_t idx_leaf = 0;
        uint32_t ctr_check = ctr_fts;
        if (hash_message(mhash, &tree, &idx_leaf, sig, pk, msg, (size_t)mlen, &ctx, &ctr_check) != 0) {
            fprintf(stderr, "ctr_FTS hash_message verify failed\n");
            return 11;
        }

        unsigned char root[SPX_N];
        uint32_t wots_addr[8] = {0};
        uint32_t tree_addr[8] = {0};
        uint32_t wots_pk_addr[8] = {0};
        set_type(wots_addr, SPX_ADDR_TYPE_WOTS);
        set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);
        set_type(wots_pk_addr, SPX_ADDR_TYPE_WOTSPK);
        set_tree_addr(wots_addr, tree);
        set_keypair_addr(wots_addr, idx_leaf);
        fors_pk_from_sig(root, sig + SPX_N + COUNTER_SIZE, mhash, &ctx, wots_addr);

        int impl_valid = 0;
        int spec_valid = 0;
        for (uint32_t i = 0; i < SPX_D; i++) {
            const unsigned char *lp = sig + layer_off[i];
            size_t body = (size_t)SPX_WOTS_BYTES + (size_t)heights[i] * (size_t)SPX_N;

            set_layer_addr(tree_addr, i);
            set_tree_addr(tree_addr, tree);
            copy_subtree_addr(wots_addr, tree_addr);
            set_keypair_addr(wots_addr, idx_leaf);
            copy_keypair_addr(wots_pk_addr, wots_addr);

            uint32_t ctr_impl = (uint32_t)bytes_to_ull(lp + body, COUNTER_SIZE);
            uint32_t ctr_spec = (uint32_t)bytes_to_ull(lp, COUNTER_SIZE);
            if (ctr_impl != get_wots_counter(lp, heights[i])) {
                fprintf(stderr, "get_wots_counter mismatch at layer %u\n", i);
                return 12;
            }

            /* Check impl trailing offset: H_Root zero-bits + WANTED_CHECKSUM */
            uint32_t raddr[8] = {0};
            unsigned char digest[SPX_N];
            unsigned int steps[SPX_WOTS_LEN];
            set_type(raddr, SPX_ADDR_TYPE_COMPRESS_WOTS);
            copy_keypair_addr(raddr, wots_addr);
            ull_to_bytes(((unsigned char *)raddr) + SPX_OFFSET_COUNTER, COUNTER_SIZE, ctr_impl);
            thash(digest, root, 1, &ctx, raddr);
            if (ctr_impl != 0 && ((digest[SPX_N - 1] & mask) == 0) &&
                chain_lengths(steps, digest) == WANTED_CHECKSUM) {
                impl_valid++;
            }

            /* Check spec leading offset (0): H_Root zero-bits + WANTED_CHECKSUM */
            ull_to_bytes(((unsigned char *)raddr) + SPX_OFFSET_COUNTER, COUNTER_SIZE, ctr_spec);
            thash(digest, root, 1, &ctx, raddr);
            if (ctr_spec != 0 && ((digest[SPX_N - 1] & mask) == 0) &&
                chain_lengths(steps, digest) == WANTED_CHECKSUM) {
                spec_valid++;
            }

            /* Recompute layer root via WOTS + AUTH */
            unsigned char wots_pk[SPX_WOTS_BYTES];
            unsigned char leaf[SPX_N];
            wots_pk_from_sig(wots_pk, lp, root, &ctx, wots_addr, ctr_impl);
            thash(leaf, wots_pk, SPX_WOTS_LEN, &ctx, wots_pk_addr);
            compute_root(root, leaf, idx_leaf, 0, lp + SPX_WOTS_BYTES, heights[i], &ctx, tree_addr);

            if (i + 1 < SPX_D) {
                idx_leaf = (uint32_t)(tree & ((1ULL << heights[i + 1]) - 1ULL));
                tree >>= heights[i + 1];
            }
        }
        int root_ok = (memcmp(root, pk + SPX_N, SPX_N) == 0);
        if (!root_ok || impl_valid != SPX_D || spec_valid != 0) {
            fprintf(stderr, "layer check failed: root_ok=%d impl=%d/%u spec=%d/%u\n",
                    root_ok, impl_valid, (unsigned)SPX_D, spec_valid, (unsigned)SPX_D);
            return 13;
        }

        /* Reorder all layers to Fig. 1.10/1.11 spec order: ctr_OTS || WOTS || AUTH */
        memcpy(alt, sig, SPX_BYTES);
        for (uint32_t i = 0; i < SPX_D; i++) {
            reorder_layer_to_spec(alt + layer_off[i], sig + layer_off[i], heights[i]);
        }
        int ver_all = sig_verify(pk, pk_len, alt, SPX_BYTES, msg, (unsigned long long)mlen);

        /* Control: round-trip spec -> impl restores exact sig and verifies */
        memcpy(restored, alt, SPX_BYTES);
        for (uint32_t i = 0; i < SPX_D; i++) {
            reorder_layer_to_impl(restored + layer_off[i], alt + layer_off[i], heights[i]);
        }
        int rt_ok = (memcmp(restored, sig, SPX_BYTES) == 0) &&
                    (sig_verify(pk, pk_len, restored, SPX_BYTES, msg, (unsigned long long)mlen) == 0);

        /* Reorder layer 0 only */
        memcpy(alt, sig, SPX_BYTES);
        reorder_layer_to_spec(alt + layer_off[0], sig + layer_off[0], heights[0]);
        int ver_l0 = sig_verify(pk, pk_len, alt, SPX_BYTES, msg, (unsigned long long)mlen);

        /* Reorder top layer only */
        memcpy(alt, sig, SPX_BYTES);
        reorder_layer_to_spec(alt + layer_off[SPX_D - 1], sig + layer_off[SPX_D - 1], heights[SPX_D - 1]);
        int ver_top = sig_verify(pk, pk_len, alt, SPX_BYTES, msg, (unsigned long long)mlen);

        if (ver_all != -1 || ver_l0 != -1 || ver_top != -1 || !rt_ok) {
            fprintf(stderr, "reorder assertion failed: all=%d l0=%d top=%d rt_ok=%d\n",
                    ver_all, ver_l0, ver_top, rt_ok);
            return 14;
        }

        printf("MSG %d d=%u n=%u ctr_fts=%u impl=%d/%u spec=%d/%u root_ok=%d "
               "ver_orig=%d ver_all=%d ver_l0=%d ver_top=%d rt_ok=%d\n",
               m_idx, (unsigned)SPX_D, (unsigned)SPX_N, ctr_fts,
               impl_valid, (unsigned)SPX_D, spec_valid, (unsigned)SPX_D,
               root_ok, ver_orig, ver_all, ver_l0, ver_top, rt_ok);
    }

    free(sig);
    free(alt);
    free(restored);
    return 0;
}
EOF

python3 -B - "$ROOT" "$tmp" "$CC" "${NGCC_LONG:-0}" <<'PY'
import concurrent.futures
import hashlib
import os
import pathlib
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
tmp = pathlib.Path(sys.argv[2])
cc = sys.argv[3]
long_mode = sys.argv[4] == "1"
impl_root = root / "sign-03" / "Implementations"

PARAMS = ["160s", "160f", "256s", "256f", "384s", "384f", "512s", "512f"]
IMPLS = ["Reference", "Optimized"]

# ---- Source & byte-identity checks across all 16 trees ----
trees = []
for impl in IMPLS:
    for p in PARAMS:
        d = impl_root / f"{impl}_Implementation" / f"CEDRUSC-{p}"
        assert d.is_dir(), f"missing tree: {d}"
        trees.append((impl, p, d))
assert len(trees) == 16

for fname in ["counters.c", "sign.c", "fors.c"]:
    digests = {hashlib.sha256((d / fname).read_bytes()).hexdigest() for _, _, d in trees}
    assert len(digests) == 1, f"{fname} differs across 16 trees"

ref_trees = [d for impl, _, d in trees if impl == "Reference"]
opt_trees = [d for impl, _, d in trees if impl == "Optimized"]
assert len({hashlib.sha256((d / "merkle.c").read_bytes()).hexdigest() for d in ref_trees}) == 1
assert len({hashlib.sha256((d / "merkle.c").read_bytes()).hexdigest() for d in opt_trees}) == 1

counters = (ref_trees[0] / "counters.c").read_text(encoding="utf-8").splitlines()
sign_c = (ref_trees[0] / "sign.c").read_text(encoding="utf-8").splitlines()
merkle_ref = (ref_trees[0] / "merkle.c").read_text(encoding="utf-8").splitlines()
merkle_opt = (opt_trees[0] / "merkle.c").read_text(encoding="utf-8").splitlines()

assert "#define FORS_COUNTER_OFFSET (SPX_N)" in counters[10]
assert "sig + (SPX_WOTS_BYTES + merkle_tree_height * SPX_N)" in counters[17]
assert "sig + (SPX_WOTS_BYTES + merkle_tree_height * SPX_N)" in counters[25]
assert "sig + FORS_COUNTER_OFFSET" in counters[36]
assert "sig + FORS_COUNTER_OFFSET" in counters[45]
assert "unsigned char *auth_path = sig + SPX_WOTS_BYTES;" in merkle_ref[24]
assert "unsigned char *auth_path = sig + SPX_WOTS_BYTES;" in merkle_opt[26]
assert "save_fors_counter(counter,sig);" in sign_c[133]
assert "sig += SPX_N + COUNTER_SIZE;" in sign_c[134]
assert "save_wots_counter(counter, sig,merkle_tree_heights[i]);" in sign_c[163]
assert "sig += SPX_WOTS_BYTES + merkle_tree_heights[i] * SPX_N + COUNTER_SIZE;" in sign_c[164]
assert "counter = get_fors_counter(sig);" in sign_c[213]
assert "counter = get_wots_counter(sig,merkle_tree_heights[i]);" in sign_c[248]
assert "sig += SPX_WOTS_BYTES;" in sign_c[252]
assert "sig += merkle_tree_heights[i] * SPX_N  + COUNTER_SIZE;" in sign_c[259]

print(
    "source_check: 16/16 trees byte-identical for counters.c, sign.c, fors.c "
    "(and 8/8 Ref + 8/8 Opt for merkle.c); merkle.c places WOTS at +0 and AUTH at "
    "+SPX_WOTS_BYTES; counters.c places ctr_OTS at +(SPX_WOTS_BYTES + h_i*SPX_N) "
    "and ctr_FTS at +SPX_N"
)

# ---- Runtime builds & cryptographic offset/reordering checks ----
REF_SRCS = [
    "address.c", "auxfunc.c", "counters.c", "drng.c", "fors.c",
    "hash_sm3.c", "merkle.c", "randombytes.c", "SIG_AlgorithmInstance.c",
    "sign.c", "thash_sm3_simple.c", "utils.c", "utilsx1.c", "wots.c", "wotsx1.c",
]
OPT_SRCS = REF_SRCS + [
    "hash_sm3x8.c", "sm3x8.c", "thash_sm3_simplex8.c", "utils_avx2.c",
]

targets = [
    ("Reference", "160f", 3),
    ("Optimized", "160f", 3),
    ("Reference", "256f", 3),
    ("Optimized", "256f", 3),
]
pair_checks = ["160f", "256f"]
if long_mode:
    targets.extend([
        ("Reference", "512f", 1),
        ("Optimized", "512f", 1),
        ("Reference", "512s", 1),
    ])
    pair_checks.append("512f")

def build_and_run(target):
    impl, p, n_msgs = target
    d = impl_root / f"{impl}_Implementation" / f"CEDRUSC-{p}"
    exe = tmp / f"h_{impl}_{p}"
    srcs = OPT_SRCS if impl == "Optimized" else REF_SRCS
    cmd = [cc, "-O3", "-std=gnu11", "-w", f"-I{d}"]
    if impl == "Optimized":
        cmd.append("-DSPX_ENABLE_X8_WOTS")
    cmd.extend(["-o", str(exe), str(tmp / "harness.c")])
    cmd.extend(str(d / s) for s in srcs)
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"compile failed for {impl} CEDRUSC-{p}:\n{res.stderr}")
    prefix = str(tmp / f"dump_{impl}_{p}")
    run = subprocess.run([str(exe), str(n_msgs), prefix], capture_output=True, text=True)
    if run.returncode != 0:
        raise RuntimeError(f"harness failed for {impl} CEDRUSC-{p} (rc={run.returncode}):\n{run.stderr}")
    return (impl, p, n_msgs, run.stdout.strip(), prefix)

max_workers = min(4, os.cpu_count() or 2)
with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
    results = list(pool.map(build_and_run, targets))

dumps = {}
total_sigs = 0
total_reordered = 0
for impl, p, n_msgs, stdout, prefix in results:
    lines = stdout.splitlines()
    assert len(lines) == n_msgs, f"{impl} {p}: expected {n_msgs} output lines, got {len(lines)}"
    for line in lines:
        print(f"{impl:9s} CEDRUSC-{p}: {line}")
        total_sigs += 1
        total_reordered += 3
    dumps[(impl, p)] = (n_msgs, prefix)

for p in pair_checks:
    n_msgs, pre_r = dumps[("Reference", p)]
    _, pre_o = dumps[("Optimized", p)]
    assert pathlib.Path(f"{pre_r}.pk").read_bytes() == pathlib.Path(f"{pre_o}.pk").read_bytes(), (
        f"pk mismatch Ref vs Opt on CEDRUSC-{p}"
    )
    for i in range(n_msgs):
        assert pathlib.Path(f"{pre_r}.sig{i}").read_bytes() == pathlib.Path(f"{pre_o}.sig{i}").read_bytes(), (
            f"sig{i} mismatch Ref vs Opt on CEDRUSC-{p}"
        )
    print(f"equivalence: Ref == Opt CEDRUSC-{p} (pk and {n_msgs}/{n_msgs} signatures byte-identical)")

print(
    f"CONFIRMED sign-03-10: {total_sigs}/{total_sigs} submitted signatures verified (0), "
    f"ctr_FTS valid at offset n, every hypertree layer valid at trailing impl offset "
    f"(d/d) and invalid at leading spec offset (0/d), and {total_reordered}/{total_reordered} "
    f"spec-reordered signatures (all-layers, layer-0, top-layer) rejected (-1) by sig_verify"
)
PY
