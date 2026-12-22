#!/usr/bin/env sh
# Witness for sign-03-9 (CEDRUS+C): SM3 tweakable hash and PRF in CEDRUS+C-160
# and -256 omit Table 1.2's 64-byte PK.seed padding and 22-byte compressed
# ADRS_c, hashing unpadded PK.seed || ADRS_32 || M instead.
#
# 1. Verifies byte-identity of hash_sm3.c, thash_sm3_simple.c, address.c,
#    address.h, sm3_offsets.h across all 16 trees, and hash_sm3x8.c,
#    thash_sm3_simplex8.c across all 8 Optimized trees, plus source checks.
# 2. Self-checks an independent pure-Python GM/T 0004-2012 SM3 implementation
#    against official Appendix A vectors ("abc" and "abcd"*16).
# 3. Compiles lightweight C probes directly from sign-03/Implementations/...
#    for all 16 trees (8 affected 160/256 trees + 8 control 384/512 trees),
#    invokes prf_addr, thash (F, H_Root, H, T_l), prf_addrx8 (8 lanes),
#    thashx8 (8 lanes), gen_message_random (PRF_MSG), and hash_message (H_MSG).
# 4. Asserts:
#    - 160/256 (8 trees): 0/5 (Ref) and 0/21 (Opt) match Table 1.2;
#      5/5 (Ref) and 21/21 (Opt) match unpadded PK.seed || ADRS_32 || M.
#    - 384/512 (8 control trees): 5/5 (Ref) and 21/21 (Opt) match Table 1.3.
#    - PRF_MSG and H_MSG controls pass on all 16 trees.
#    - Reference == Optimized byte-identical on all 8 parameter sets.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-$(command -v gcc 2>/dev/null || command -v cc 2>/dev/null || true)}
[ -n "$CC" ] || { echo "ERROR: C compiler (gcc/cc) not found" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 not found" >&2; exit 1; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign03-sm3-pad.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

cat >"$tmp/probe.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "address.h"
#include "context.h"
#include "hash.h"
#include "params.h"
#include "thash.h"
#include "utils.h"
#ifdef TEST_OPT_X8
#include "hashx8.h"
#include "thashx8.h"
#endif

static void print_hex(const unsigned char *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        printf("%02x", buf[i]);
    }
}

static void emit_tweak(const char *name, const uint32_t addr[8],
                       const unsigned char *in, size_t inlen,
                       const unsigned char *out)
{
    printf("TWEAK %s ", name);
    print_hex((const unsigned char *)addr, SPX_ADDR_BYTES);
    putchar(' ');
    print_hex(in, inlen);
    putchar(' ');
    print_hex(out, SPX_N);
    putchar('\n');
}

int main(void)
{
    spx_ctx ctx;
    unsigned char sk_prf[SPX_N];
    unsigned char optrand[SPX_N];
    unsigned char pk[SPX_PK_BYTES];
    const unsigned char msg[] = "CEDRUS+C-SM3-Table1.2-conformance-probe";
    const size_t mlen = sizeof(msg) - 1;

    for (unsigned int i = 0; i < SPX_N; i++) {
        ctx.pub_seed[i] = (unsigned char)(0x10u + i);
        ctx.sk_seed[i]  = (unsigned char)(0x80u + i);
        sk_prf[i]       = (unsigned char)(0xa0u + i);
        optrand[i]      = (unsigned char)(0x50u + i);
        pk[i]           = ctx.pub_seed[i];
        pk[SPX_N + i]   = (unsigned char)(0xc0u + i);
    }

    initialize_hash_function(&ctx);

    printf("META %u %u %u %u %u %u %u\n",
           (unsigned int)SPX_N,
           (unsigned int)SPX_WOTS_LEN,
           (unsigned int)SPX_FORS_ZERO_LAST_BITS,
           (unsigned int)SPX_FORS_MSG_BYTES,
           (unsigned int)SPX_FULL_HEIGHT,
           (unsigned int)SPX_TREE_HEIGHT,
           (unsigned int)SPX_BOTTOM_TREE_HEIGHT);
    printf("SEEDS ");
    print_hex(ctx.pub_seed, SPX_N);
    putchar(' ');
    print_hex(ctx.sk_seed, SPX_N);
    putchar(' ');
    print_hex(sk_prf, SPX_N);
    putchar(' ');
    print_hex(optrand, SPX_N);
    putchar(' ');
    print_hex(pk, SPX_PK_BYTES);
    putchar(' ');
    print_hex(msg, mlen);
    putchar('\n');

    unsigned char out[SPX_N];
    uint32_t addr[8];

    /* 1. PRF */
    memset(addr, 0, sizeof(addr));
    set_layer_addr(addr, 3);
    set_tree_addr(addr, 0x0123456789abcdefULL);
    set_type(addr, SPX_ADDR_TYPE_WOTSPRF);
    set_keypair_addr(addr, 7);
    set_chain_addr(addr, 17);
    prf_addr(out, &ctx, addr);
    emit_tweak("PRF", addr, ctx.sk_seed, SPX_N, out);

    /* 2. F (inblocks = 1, OTS_HASH) */
    unsigned char m1[SPX_N];
    for (unsigned int i = 0; i < SPX_N; i++) m1[i] = (unsigned char)(0x20u + i);
    memset(addr, 0, sizeof(addr));
    set_layer_addr(addr, 2);
    set_tree_addr(addr, 0x0011223344556677ULL);
    set_type(addr, SPX_ADDR_TYPE_WOTS);
    set_keypair_addr(addr, 5);
    set_chain_addr(addr, 9);
    set_hash_addr(addr, 3);
    thash(out, m1, 1, &ctx, addr);
    emit_tweak("F", addr, m1, SPX_N, out);

    /* 3. H_Root (inblocks = 1, ROOT_HASH with counter) */
    unsigned char mroot[SPX_N];
    for (unsigned int i = 0; i < SPX_N; i++) mroot[i] = (unsigned char)(0x30u + i);
    memset(addr, 0, sizeof(addr));
    set_layer_addr(addr, 4);
    set_tree_addr(addr, 0x1122334455667788ULL);
    set_type(addr, SPX_ADDR_TYPE_COMPRESS_WOTS);
    set_keypair_addr(addr, 6);
    ull_to_bytes(((unsigned char *)addr) + SPX_OFFSET_COUNTER, COUNTER_SIZE, 0x00001234u);
    thash(out, mroot, 1, &ctx, addr);
    emit_tweak("H_Root", addr, mroot, SPX_N, out);

    /* 4. H (inblocks = 2, XMSS_TREE) */
    unsigned char m2[2 * SPX_N];
    for (unsigned int i = 0; i < 2 * SPX_N; i++) m2[i] = (unsigned char)(0x40u + i);
    memset(addr, 0, sizeof(addr));
    set_layer_addr(addr, 1);
    set_tree_addr(addr, 0x0fedcba987654321ULL);
    set_type(addr, SPX_ADDR_TYPE_HASHTREE);
    set_tree_height(addr, 3);
    set_tree_index(addr, 42);
    thash(out, m2, 2, &ctx, addr);
    emit_tweak("H", addr, m2, 2 * SPX_N, out);

    /* 5. T_l (inblocks = SPX_WOTS_LEN, OTS_PK) */
    unsigned char ml[SPX_WOTS_LEN * SPX_N];
    for (unsigned int i = 0; i < SPX_WOTS_LEN * SPX_N; i++) {
        ml[i] = (unsigned char)((0x60u + i) & 0xffu);
    }
    memset(addr, 0, sizeof(addr));
    set_layer_addr(addr, 0);
    set_tree_addr(addr, 0x5566778899aabbccULL);
    set_type(addr, SPX_ADDR_TYPE_WOTSPK);
    set_keypair_addr(addr, 11);
    thash(out, ml, SPX_WOTS_LEN, &ctx, addr);
    emit_tweak("T_l", addr, ml, SPX_WOTS_LEN * SPX_N, out);

#ifdef TEST_OPT_X8
    /* 6..13. prf_addrx8 across 8 distinct lanes */
    uint32_t paddrx8[8 * 8];
    unsigned char poutx8[8][SPX_N];
    memset(paddrx8, 0, sizeof(paddrx8));
    for (unsigned int lane = 0; lane < 8; lane++) {
        uint32_t *a = paddrx8 + 8 * lane;
        set_layer_addr(a, lane);
        set_tree_addr(a, 0x0102030405060700ULL + lane);
        set_type(a, (lane & 1u) ? SPX_ADDR_TYPE_FORSPRF : SPX_ADDR_TYPE_WOTSPRF);
        set_keypair_addr(a, lane + 1u);
        if (lane & 1u) {
            set_tree_index(a, 100u + lane);
        } else {
            set_chain_addr(a, lane + 2u);
        }
    }
    prf_addrx8(poutx8[0], poutx8[1], poutx8[2], poutx8[3],
               poutx8[4], poutx8[5], poutx8[6], poutx8[7],
               &ctx, paddrx8);
    for (unsigned int lane = 0; lane < 8; lane++) {
        unsigned char scalar_out[SPX_N];
        prf_addr(scalar_out, &ctx, paddrx8 + 8 * lane);
        if (memcmp(scalar_out, poutx8[lane], SPX_N) != 0) {
            fprintf(stderr, "prf_addrx8 lane %u != prf_addr\n", lane);
            return 2;
        }
        char label[32];
        snprintf(label, sizeof(label), "PRF_x8_L%u", lane);
        emit_tweak(label, paddrx8 + 8 * lane, ctx.sk_seed, SPX_N, poutx8[lane]);
    }

    /* 14..21. thashx8 across 8 distinct lanes */
    uint32_t taddrx8[8 * 8];
    unsigned char tinx8[8][SPX_N];
    unsigned char toutx8[8][SPX_N];
    memset(taddrx8, 0, sizeof(taddrx8));
    for (unsigned int lane = 0; lane < 8; lane++) {
        uint32_t *a = taddrx8 + 8 * lane;
        set_layer_addr(a, lane);
        set_tree_addr(a, 0x1020304050607000ULL + lane);
        if (lane % 3u == 0u) {
            set_type(a, SPX_ADDR_TYPE_WOTS);
            set_keypair_addr(a, lane + 3u);
            set_chain_addr(a, lane + 5u);
            set_hash_addr(a, lane);
        } else if (lane % 3u == 1u) {
            set_type(a, SPX_ADDR_TYPE_COMPRESS_WOTS);
            set_keypair_addr(a, lane + 3u);
            ull_to_bytes(((unsigned char *)a) + SPX_OFFSET_COUNTER, COUNTER_SIZE, 0x100u + lane);
        } else {
            set_type(a, SPX_ADDR_TYPE_FORSTREE);
            set_keypair_addr(a, lane + 3u);
            set_tree_height(a, 0);
            set_tree_index(a, 200u + lane);
        }
        for (unsigned int j = 0; j < SPX_N; j++) {
            tinx8[lane][j] = (unsigned char)((0x70u + lane * 17u + j) & 0xffu);
        }
    }
    thashx8(toutx8[0], toutx8[1], toutx8[2], toutx8[3],
            toutx8[4], toutx8[5], toutx8[6], toutx8[7],
            tinx8[0], tinx8[1], tinx8[2], tinx8[3],
            tinx8[4], tinx8[5], tinx8[6], tinx8[7],
            1, &ctx, taddrx8);
    for (unsigned int lane = 0; lane < 8; lane++) {
        unsigned char scalar_out[SPX_N];
        thash(scalar_out, tinx8[lane], 1, &ctx, taddrx8 + 8 * lane);
        if (memcmp(scalar_out, toutx8[lane], SPX_N) != 0) {
            fprintf(stderr, "thashx8 lane %u != thash\n", lane);
            return 3;
        }
        char label[32];
        snprintf(label, sizeof(label), "THASH_x8_L%u", lane);
        emit_tweak(label, taddrx8 + 8 * lane, tinx8[lane], SPX_N, toutx8[lane]);
    }
#endif

    /* Control 1: PRF_MSG */
    unsigned char R[SPX_N];
    gen_message_random(R, sk_prf, optrand, msg, mlen, &ctx);
    printf("PRF_MSG ");
    print_hex(R, SPX_N);
    putchar('\n');

    /* Control 2: H_MSG (sign search + verify round-trip) */
    unsigned char mhash_sign[SPX_FORS_MSG_BYTES];
    unsigned char mhash_ver[SPX_FORS_MSG_BYTES];
    uint64_t tree_s = 0, tree_v = 0;
    uint32_t leaf_s = 0, leaf_v = 0;
    uint32_t ctr = 0;
    if (hash_message(mhash_sign, &tree_s, &leaf_s, R, pk, msg, mlen, &ctx, &ctr) != 0) {
        fprintf(stderr, "hash_message sign failed\n");
        return 4;
    }
    uint32_t ctr_v = ctr;
    if (hash_message(mhash_ver, &tree_v, &leaf_v, R, pk, msg, mlen, &ctx, &ctr_v) != 0) {
        fprintf(stderr, "hash_message verify failed\n");
        return 5;
    }
    if (memcmp(mhash_sign, mhash_ver, SPX_FORS_MSG_BYTES) != 0 ||
        tree_s != tree_v || leaf_s != leaf_v) {
        fprintf(stderr, "hash_message sign/verify mismatch\n");
        return 6;
    }
    printf("H_MSG %u ", ctr);
    print_hex(mhash_sign, SPX_FORS_MSG_BYTES);
    putchar('\n');

    return 0;
}
EOF

python3 -B - "$ROOT" "$tmp" "$CC" <<'PY'
import concurrent.futures
import hashlib
import os
import pathlib
import struct
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
tmp = pathlib.Path(sys.argv[2])
cc = sys.argv[3]
impl_root = root / "sign-03" / "Implementations"

PARAMS = ["160s", "160f", "256s", "256f", "384s", "384f", "512s", "512f"]
IMPLS = ["Reference", "Optimized"]

# ---- Pure-Python GM/T 0004-2012 SM3 ----
SM3_IV = (
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
)

def _rotl(x: int, n: int) -> int:
    n &= 31
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

def sm3(data: bytes) -> bytes:
    bitlen = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0)
    padded.extend(struct.pack(">Q", bitlen))

    V = list(SM3_IV)
    for off in range(0, len(padded), 64):
        W = list(struct.unpack(">16I", padded[off : off + 64]))
        for j in range(16, 68):
            x = W[j - 16] ^ W[j - 9] ^ _rotl(W[j - 3], 15)
            p1 = x ^ _rotl(x, 15) ^ _rotl(x, 23)
            W.append((p1 ^ _rotl(W[j - 13], 7) ^ W[j - 6]) & 0xFFFFFFFF)
        W1 = [(W[j] ^ W[j + 4]) & 0xFFFFFFFF for j in range(64)]

        A, B, C, D, E, F, G, H = V
        for j in range(64):
            t_j = 0x79CC4519 if j < 16 else 0x7A879D8A
            ss1 = _rotl((_rotl(A, 12) + E + _rotl(t_j, j)) & 0xFFFFFFFF, 7)
            ss2 = ss1 ^ _rotl(A, 12)
            if j < 16:
                ff = A ^ B ^ C
                gg = E ^ F ^ G
            else:
                ff = (A & B) | (A & C) | (B & C)
                gg = (E & F) | ((~E & 0xFFFFFFFF) & G)
            tt1 = (ff + D + ss2 + W1[j]) & 0xFFFFFFFF
            tt2 = (gg + H + ss1 + W[j]) & 0xFFFFFFFF
            D = C
            C = _rotl(B, 9)
            B = A
            A = tt1
            H = G
            G = _rotl(F, 19)
            F = E
            E = tt2 ^ _rotl(tt2, 9) ^ _rotl(tt2, 17)
        V = [
            V[0] ^ A, V[1] ^ B, V[2] ^ C, V[3] ^ D,
            V[4] ^ E, V[5] ^ F, V[6] ^ G, V[7] ^ H,
        ]
    return struct.pack(">8I", *V)

def xof_sm3(msg: bytes, out_bytes: int) -> bytes:
    # GB/T 32918.4-2016 Section 5.4.3 KDF / pseudoXOF
    out = bytearray()
    ct = 1
    while len(out) < out_bytes:
        out.extend(sm3(msg + struct.pack(">I", ct)))
        ct += 1
    return bytes(out[:out_bytes])

def compress_adrs(adrs32: bytes) -> bytes:
    assert len(adrs32) == 32
    adrs_c = adrs32[3:4] + adrs32[8:16] + adrs32[19:20] + adrs32[20:32]
    assert len(adrs_c) == 22
    return adrs_c

# Official GM/T 0004-2012 Appendix A self-test
v1 = sm3(b"abc").hex()
v2 = sm3(b"abcd" * 16).hex()
assert v1 == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0", f"SM3('abc') mismatch: {v1}"
assert v2 == "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732", f"SM3('abcd'*16) mismatch: {v2}"
print("sm3_selftest: GM/T 0004-2012 Appendix A vectors ('abc', 'abcd'*16) PASS")

# ---- Source & byte-identity checks across all 16 trees ----
trees = []
for impl in IMPLS:
    for p in PARAMS:
        d = impl_root / f"{impl}_Implementation" / f"CEDRUSC-{p}"
        assert d.is_dir(), f"missing tree: {d}"
        trees.append((impl, p, d))
assert len(trees) == 16

shared16 = ["hash_sm3.c", "thash_sm3_simple.c", "address.c", "address.h", "sm3_offsets.h"]
for fname in shared16:
    digests = {hashlib.sha256((d / fname).read_bytes()).hexdigest() for _, _, d in trees}
    assert len(digests) == 1, f"{fname} differs across 16 trees: {digests}"

opt_trees = [(impl, p, d) for impl, p, d in trees if impl == "Optimized"]
for fname in ["hash_sm3x8.c", "thash_sm3_simplex8.c"]:
    digests = {hashlib.sha256((d / fname).read_bytes()).hexdigest() for _, _, d in opt_trees}
    assert len(digests) == 1, f"{fname} differs across 8 Optimized trees: {digests}"

ref0 = trees[0][2]
opt0 = opt_trees[0][2]
hash_lines = (ref0 / "hash_sm3.c").read_text(encoding="utf-8").splitlines()
thash_lines = (ref0 / "thash_sm3_simple.c").read_text(encoding="utf-8").splitlines()
hx8_lines = (opt0 / "hash_sm3x8.c").read_text(encoding="utf-8").splitlines()
tx8_lines = (opt0 / "thash_sm3_simplex8.c").read_text(encoding="utf-8").splitlines()

addr_h = (ref0 / "address.h").read_text(encoding="utf-8")
off_h = (ref0 / "sm3_offsets.h").read_text(encoding="utf-8")
assert "void initialize_hash_function" in hash_lines[12] and "(void)ctx;" in hash_lines[14]
assert "memcpy(buf + SPX_N, addr, SPX_ADDR_BYTES);" in hash_lines[23]
assert "memcpy(buf + SPX_N, addr, SPX_ADDR_BYTES);" in thash_lines[18]
assert "memcpy(buf + SPX_N, addr, SPX_ADDR_BYTES);" in hx8_lines[20]
assert "memcpy(buf + SPX_N, addr, SPX_ADDR_BYTES);" in tx8_lines[24]
assert "#define SPX_OFFSET_TYPE      19" in off_h
for t_idx in range(8):
    assert f" {t_idx}" in addr_h, f"missing addrType {t_idx} in address.h"
print(
    "source_check: 16/16 trees byte-identical for hash_sm3.c, thash_sm3_simple.c, "
    "address.c, address.h, sm3_offsets.h; 8/8 Opt trees byte-identical for "
    "hash_sm3x8.c, thash_sm3_simplex8.c; initialize_hash_function is a no-op and "
    "all tweakable/PRF functions hash PK.seed || ADRS_32 || M without 64-byte padding or ADRS_c "
    "(PK.seed block-0 prefix and ADRS[19] 8-type domain separation remain intact)"
)

# ---- Compile and execute probes for all 16 trees ----
def build_and_run(item):
    impl, p, d = item
    exe = tmp / f"probe_{impl}_{p}"
    srcs = [
        tmp / "probe.c",
        d / "address.c",
        d / "auxfunc.c",
        d / "hash_sm3.c",
        d / "thash_sm3_simple.c",
        d / "utils.c",
    ]
    cmd = [cc, "-O2", "-std=gnu11", "-w", f"-I{d}"]
    if impl == "Optimized":
        cmd.append("-DTEST_OPT_X8")
        srcs.extend([d / "hash_sm3x8.c", d / "thash_sm3_simplex8.c"])
    cmd.extend(["-o", str(exe)])
    cmd.extend(str(s) for s in srcs)
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"compile failed for {impl} CEDRUSC-{p}:\n{res.stderr}")
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    if run.returncode != 0:
        raise RuntimeError(f"probe failed for {impl} CEDRUSC-{p} (rc={run.returncode}):\n{run.stderr}")
    return (impl, p, run.stdout)

max_workers = min(8, os.cpu_count() or 2)
with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
    results = list(pool.map(build_and_run, trees))

scalar_outputs = {}  # (impl, p) -> dict of label -> hex
affected_trees = 0
control_trees = 0

for impl, p, stdout in results:
    lines = stdout.strip().splitlines()
    meta = [int(x) for x in lines[0].split()[1:]]
    spx_n, wots_len, fors_zbits, fors_msg_bytes, full_h, tree_h, bot_h = meta
    seed_parts = [bytes.fromhex(x) for x in lines[1].split()[1:]]
    pub_seed, sk_seed, sk_prf, optrand, pk, msg = seed_parts

    tweaks = []
    prf_msg_out = None
    h_msg_ctr = None
    h_msg_out = None
    for line in lines[2:]:
        parts = line.split()
        tag = parts[0]
        if tag == "TWEAK":
            tweaks.append((parts[1], bytes.fromhex(parts[2]), bytes.fromhex(parts[3]), bytes.fromhex(parts[4])))
        elif tag == "PRF_MSG":
            prf_msg_out = bytes.fromhex(parts[1])
        elif tag == "H_MSG":
            h_msg_ctr = int(parts[1])
            h_msg_out = bytes.fromhex(parts[2])

    expected_n = 21 if impl == "Optimized" else 5
    assert len(tweaks) == expected_n, f"{impl} {p}: expected {expected_n} tweak calls, got {len(tweaks)}"

    spec_match = 0
    unpadded_match = 0
    rec = {}
    for label, adrs32, m_in, got in tweaks:
        if not label.startswith(("PRF_x8_", "THASH_x8_")):
            rec[label] = got.hex()
        if spx_n <= 32:
            # Table 1.2: Trunc_n(SM3(PK.seed || toByte(0, 64-n) || ADRS^c || M))
            spec_in = pub_seed + bytes(64 - spx_n) + compress_adrs(adrs32) + m_in
            exp_spec = sm3(spec_in)[:spx_n]
            # Observed unpadded: Trunc_n(SM3(PK.seed || ADRS_32 || M))
            exp_unpad = sm3(pub_seed + adrs32 + m_in)[:spx_n]
            if got == exp_spec:
                spec_match += 1
            if got == exp_unpad:
                unpadded_match += 1
        else:
            # Table 1.3: XOF_SM3(PK.seed || ADRS_32 || M, 8n)
            exp_spec = xof_sm3(pub_seed + adrs32 + m_in, spx_n)
            if got == exp_spec:
                spec_match += 1
                unpadded_match += 1

    # Control 1: PRF_MSG
    if spx_n <= 32:
        exp_prf_msg = sm3(sk_prf + optrand + msg)[:spx_n]
    else:
        exp_prf_msg = xof_sm3(sk_prf + optrand + msg, spx_n)
    assert prf_msg_out == exp_prf_msg, f"{impl} {p}: PRF_MSG mismatch"
    rec["PRF_MSG"] = prf_msg_out.hex()

    # Control 2: H_MSG
    zero_bytes = (fors_zbits + 7) // 8
    exp_dgst = xof_sm3(prf_msg_out + pk + msg + struct.pack(">I", h_msg_ctr), zero_bytes + fors_msg_bytes)
    mask = (1 << fors_zbits) - 1
    zval = int.from_bytes(exp_dgst[:zero_bytes], "big")
    assert (zval & mask) == 0, f"{impl} {p}: H_MSG zero bits failed"
    assert h_msg_out == exp_dgst[zero_bytes : zero_bytes + fors_msg_bytes], f"{impl} {p}: H_MSG digest mismatch"
    rec["H_MSG"] = f"{h_msg_ctr}:{h_msg_out.hex()}"

    scalar_outputs[(impl, p)] = rec

    if spx_n <= 32:
        assert spec_match == 0, f"{impl} {p}: unexpected Table 1.2 match ({spec_match}/{expected_n})"
        assert unpadded_match == expected_n, f"{impl} {p}: unpadded mismatch ({unpadded_match}/{expected_n})"
        affected_trees += 1
        print(
            f"AFFECTED {impl:9s} CEDRUSC-{p}: n={spx_n} table1.2={spec_match}/{expected_n} "
            f"unpadded_ADRS32={unpadded_match}/{expected_n} PRF_MSG=ok H_MSG=ok"
        )
    else:
        assert spec_match == expected_n, f"{impl} {p}: Table 1.3 control mismatch ({spec_match}/{expected_n})"
        control_trees += 1
        print(
            f"CONTROL  {impl:9s} CEDRUSC-{p}: n={spx_n} table1.3={spec_match}/{expected_n} "
            f"PRF_MSG=ok H_MSG=ok"
        )

# Verify Reference == Optimized byte-identical across all 8 parameter sets
for p in PARAMS:
    assert scalar_outputs[("Reference", p)] == scalar_outputs[("Optimized", p)], (
        f"Ref != Opt mismatch on CEDRUSC-{p}"
    )

assert affected_trees == 8 and control_trees == 8
print(
    f"CONFIRMED sign-03-9: 8/8 160/256 trees mismatch Table 1.2 (0/5 Ref, 0/21 Opt) "
    f"and match unpadded PK.seed||ADRS_32||M (5/5 Ref, 21/21 Opt); "
    f"8/8 384/512 control trees match Table 1.3 (5/5 Ref, 21/21 Opt); "
    f"PRF_MSG and H_MSG controls pass on 16/16 trees; Ref==Opt byte-identical on 8/8 sets"
)
PY
