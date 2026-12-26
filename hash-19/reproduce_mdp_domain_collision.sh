#!/bin/sh
# hash-19-10: MoFang-512 (domain 0110) and MoFang-256-XOF (domain 0111) differ
# in exactly the bit flipped by the hash_MDP final-block permutation (^ 1),
# violating spec §2.6 (Table 7, p. 16; Algorithm 5, p. 17).
#
# For every single-block message M (0 <= |M| <= 1151 bits), across both
# Reference_Implementation and Optimized_Implementation:
#   1. MoFang-256-XOF(M, 256) == MSB_256(MoFang-512 block-1 CV on pad(M))
#   2. MoFang-512(M)          == MSB_512(MoFang-256-XOF block-1 CV on pad(M))
#   3. Cross-profile length extension: public MoFang-512(M) (512 of 576 bits)
#      plus only the single 64-bit word state[2][2] reproduces clean
#      MoFang-256-XOF(pad(M) || "XYZ", 256) bit-for-bit.
#   4. Combined with hash-19-8 (shipped unmodified CryptHash, pure public API):
#      MoFang-256-XOF(M, 512)[32..63] == MoFang-512(pad(M) || M)[0..31].
# Controls: MoFang-256 (0101 ^ 1 = 0100) is disjoint; multi-block messages
# (1152 and 1200 bits) do not collide; Reference and Optimized agree.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}" || exit 2

ID=hash-19-10
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc_hash19_10.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

BASE="hash-19/MoFang/Implementations"
for tree in Reference_Implementation Optimized_Implementation; do
    f512="$BASE/$tree/MoFang-512/CryptHash_AlgorithmInstance.c"
    fxof="$BASE/$tree/MoFang-256-XOF/CryptHash_AlgorithmInstance.c"
    f256="$BASE/$tree/MoFang-256/CryptHash_AlgorithmInstance.c"
    grep -Fq 'state[2][2] = 6;' "$f512" && grep -Fq 'state[2][2] ^= 1;' "$f512" ||
        { echo "NOT CONFIRMED $ID: $f512 differs from archive"; exit 1; }
    grep -Fq 'state[2][2] = 7;' "$fxof" && grep -Fq 'state[2][2] ^= 1;' "$fxof" ||
        { echo "NOT CONFIRMED $ID: $fxof differs from archive"; exit 1; }
    grep -Fq 'state[2][2] = 5;' "$f256" && grep -Fq 'state[2][2] ^= 1;' "$f256" ||
        { echo "NOT CONFIRMED $ID: $f256 differs from archive"; exit 1; }
done

CFLAGS="-O2 -std=gnu11 -fwrapv -fno-strict-aliasing -shared -fPIC -w"
for tree_tag in Reference_Implementation:ref Optimized_Implementation:opt; do
    tree="${tree_tag%%:*}"
    tag="${tree_tag#*:}"
    "$CC" $CFLAGS -I"$BASE/$tree/MoFang-512" \
        "$BASE/$tree/MoFang-512/CryptHash_AlgorithmInstance.c" -o "$WORK/${tag}_512.so"
    "$CC" $CFLAGS -I"$BASE/$tree/MoFang-256-XOF" \
        "$BASE/$tree/MoFang-256-XOF/CryptHash_AlgorithmInstance.c" -o "$WORK/${tag}_xof.so"
    "$CC" $CFLAGS -I"$BASE/$tree/MoFang-256" \
        "$BASE/$tree/MoFang-256/CryptHash_AlgorithmInstance.c" -o "$WORK/${tag}_256.so"
done
# Separate probe library exposing static MoFang_BC_1_DM in Reference_Implementation
"$CC" $CFLAGS -Dstatic= -I"$BASE/Reference_Implementation/MoFang-512" \
    "$BASE/Reference_Implementation/MoFang-512/CryptHash_AlgorithmInstance.c" -o "$WORK/ref_dm.so"

cat <<'EOF' > "$WORK/driver.c"
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int (*hash_fn)(int, const unsigned char *, unsigned long long, unsigned char *);
typedef void (*dm_ref_fn)(uint64_t state[3][3], uint64_t key[2][3][3]);
typedef void (*dm_opt_fn)(unsigned long long state[3][3], unsigned long long key[2][3][3], int roundNum);

static void *must_open(const char *path) {
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", path, dlerror());
        exit(2);
    }
    return h;
}

static void *must_sym(void *h, const char *name) {
    void *s = dlsym(h, name);
    if (!s) {
        fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
        exit(2);
    }
    return s;
}

static void pad_one_block(const unsigned char *in, uint64_t bits, unsigned char out[144]) {
    memset(out, 0, 144);
    uint64_t full = bits / 8;
    int rem = (int)(bits % 8);
    if (full > 0) memcpy(out, in, (size_t)full);
    if (rem > 0) {
        unsigned char mask = (unsigned char)(0xFFu << (8 - rem));
        out[full] = (unsigned char)((in[full] & mask) | (0x80u >> rem));
    } else {
        out[full] = 0x80u;
    }
}

static void load_key(const unsigned char blk[144], uint64_t K[2][3][3]) {
    memset(K, 0, sizeof(uint64_t) * 18);
    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 3; j++) {
            for (int k = 7; k >= 0; k--) {
                K[0][i][j] = (K[0][i][j] << 8) | blk[(i * 3 + j) * 8 + k];
                K[1][i][j] = (K[1][i][j] << 8) | blk[72 + (i * 3 + j) * 8 + k];
            }
        }
    }
}

static void state_to_bytes(const uint64_t state[3][3], unsigned char *out, int nwords) {
    for (int i = 0; i < nwords; i++) {
        for (int k = 0; k < 8; k++) {
            out[i * 8 + k] = (unsigned char)((state[i / 3][i % 3] >> (8 * k)) & 0xFFu);
        }
    }
}

static void bytes_to_state8(const unsigned char in[64], uint64_t state[3][3]) {
    memset(state, 0, sizeof(uint64_t) * 9);
    for (int i = 0; i < 8; i++) {
        uint64_t w = 0;
        for (int k = 7; k >= 0; k--) {
            w = (w << 8) | in[i * 8 + k];
        }
        state[i / 3][i % 3] = w;
    }
}

static void call_dm(int is_opt, dm_ref_fn dm_ref, dm_opt_fn dm_opt,
                    uint64_t state[3][3], uint64_t K[2][3][3]) {
    if (!is_opt) {
        dm_ref(state, K);
    } else {
        unsigned long long s[3][3], kk[2][3][3];
        memcpy(s, state, sizeof(s));
        memcpy(kk, K, sizeof(kk));
        dm_opt(s, kk, 16);
        memcpy(state, s, sizeof(s));
    }
}

static void print_hex(const unsigned char *b, int n) {
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
}

typedef struct {
    const char *label;
    unsigned char buf[160];
    uint64_t bits;
} msg_case;

static int run_tree(const char *name, int is_opt,
                    const char *p512, const char *pxof, const char *p256, const char *pdm,
                    unsigned char saved_512[5][64], unsigned char saved_xof[5][32]) {
    void *h512 = must_open(p512);
    void *hxof = must_open(pxof);
    void *h256 = must_open(p256);
    void *hdm = must_open(pdm);

    hash_fn h_512 = (hash_fn)must_sym(h512, "CryptHash");
    hash_fn h_xof = (hash_fn)must_sym(hxof, "CryptHash");
    hash_fn h_256 = (hash_fn)must_sym(h256, "CryptHash");
    hash_fn h_probe = is_opt ? h_512 : (hash_fn)must_sym(hdm, "CryptHash");
    dm_ref_fn dm_ref = is_opt ? NULL : (dm_ref_fn)must_sym(hdm, "MoFang_BC_1_DM");
    dm_opt_fn dm_opt = is_opt ? (dm_opt_fn)must_sym(hdm, "MoFang_BC_1_DM") : NULL;

    msg_case single[5];
    memset(single, 0, sizeof(single));
    single[0].label = "empty(0b)";
    single[0].bits = 0;

    single[1].label = "1bit(0x80)";
    single[1].buf[0] = 0x80;
    single[1].bits = 1;

    single[2].label = "abc(24b)";
    memcpy(single[2].buf, "abc", 3);
    single[2].bits = 24;

    single[3].label = "576b";
    for (int i = 0; i < 72; i++) single[3].buf[i] = (unsigned char)(0x11 + 7 * i);
    single[3].bits = 576;

    single[4].label = "1151b";
    for (int i = 0; i < 144; i++) single[4].buf[i] = (unsigned char)(0xA5 ^ (3 * i));
    single[4].bits = 1151;

    const unsigned char suffix[3] = {'X', 'Y', 'Z'};
    unsigned char pad_xyz[144];
    uint64_t K_xyz[2][3][3];
    pad_one_block(suffix, 24, pad_xyz);
    load_key(pad_xyz, K_xyz);

    int clean_eq_probe = 0, dir1_ok = 0, dir2_ok = 0, lext_ok = 0, pub_ok = 0, ctrl256_disjoint = 0;
    unsigned char abc_d1[16], abc_d2[16], abc_pub[16];

    for (int c = 0; c < 5; c++) {
        unsigned char d512[64], d512_probe[64], dxof256[32], dxof512[64], d256[32];
        if (h_512(512, single[c].buf, single[c].bits, d512) != 0 ||
            h_probe(512, single[c].buf, single[c].bits, d512_probe) != 0 ||
            h_xof(256, single[c].buf, single[c].bits, dxof256) != 0 ||
            h_xof(512, single[c].buf, single[c].bits, dxof512) != 0 ||
            h_256(256, single[c].buf, single[c].bits, d256) != 0) {
            fprintf(stderr, "CryptHash failed on %s case %d\n", name, c);
            return 1;
        }
        if (memcmp(d512, d512_probe, 64) == 0) clean_eq_probe++;
        memcpy(saved_512[c], d512, 64);
        memcpy(saved_xof[c], dxof256, 32);

        unsigned char pad_m[144];
        uint64_t K_m[2][3][3];
        pad_one_block(single[c].buf, single[c].bits, pad_m);
        load_key(pad_m, K_m);

        uint64_t cv512[3][3] = {{0}}, cvxof[3][3] = {{0}}, cv256[3][3] = {{0}};
        cv512[2][2] = 6;
        cvxof[2][2] = 7;
        cv256[2][2] = 5;
        call_dm(is_opt, dm_ref, dm_opt, cv512, K_m);
        call_dm(is_opt, dm_ref, dm_opt, cvxof, K_m);
        call_dm(is_opt, dm_ref, dm_opt, cv256, K_m);

        unsigned char cv512_b[32], cvxof_b[64], cv256_b[32];
        state_to_bytes(cv512, cv512_b, 4);
        state_to_bytes(cvxof, cvxof_b, 8);
        state_to_bytes(cv256, cv256_b, 4);

        if (memcmp(dxof256, cv512_b, 32) == 0) dir1_ok++;
        if (memcmp(d512, cvxof_b, 64) == 0) dir2_ok++;

        /* Cross-profile length extension: 512 public bits from MoFang-512(M) + 64-bit word state[2][2] */
        unsigned char ext_msg[147];
        memcpy(ext_msg, pad_m, 144);
        memcpy(ext_msg + 144, suffix, 3);
        unsigned char actual_xof_ext[32], pred_xof_ext[32];
        if (h_xof(256, ext_msg, 1152ULL + 24ULL, actual_xof_ext) != 0) return 1;

        uint64_t forged[3][3];
        bytes_to_state8(d512, forged);
        forged[2][2] = cvxof[2][2] ^ 1ULL;
        call_dm(is_opt, dm_ref, dm_opt, forged, K_xyz);
        state_to_bytes(forged, pred_xof_ext, 4);
        if (memcmp(actual_xof_ext, pred_xof_ext, 32) == 0) lext_ok++;

        /* Pure-public-API output equality (combining hash-19-10 with hash-19-8) */
        unsigned char dbl_msg[304];
        memset(dbl_msg, 0, sizeof(dbl_msg));
        memcpy(dbl_msg, pad_m, 144);
        size_t mbytes = (size_t)((single[c].bits + 7) / 8);
        if (mbytes > 0) memcpy(dbl_msg + 144, single[c].buf, mbytes);
        unsigned char d512_dbl[64];
        if (h_512(512, dbl_msg, 1152ULL + single[c].bits, d512_dbl) != 0) return 1;
        if (memcmp(dxof512 + 32, d512_dbl, 32) == 0) pub_ok++;

        /* Control: MoFang-256 (0101 ^ 1 = 0100) disjoint */
        if (memcmp(d256, cv512_b, 32) != 0 &&
            memcmp(d256, cvxof_b, 32) != 0 &&
            memcmp(d256, dxof256, 32) != 0 &&
            memcmp(d256, d512, 32) != 0 &&
            memcmp(cv256_b, dxof256, 32) != 0 &&
            memcmp(cv256_b, d512, 32) != 0) {
            ctrl256_disjoint++;
        }

        if (c == 2) {
            memcpy(abc_d1, dxof256, 16);
            memcpy(abc_d2, d512, 16);
            memcpy(abc_pub, dxof512 + 32, 16);
        }
    }

    /* Multi-block controls: 1152 bits and 1200 bits */
    int multiblock_disjoint = 0;
    const uint64_t mb_bits[2] = {1152ULL, 1200ULL};
    for (int m = 0; m < 2; m++) {
        unsigned char mb[160];
        for (int i = 0; i < 160; i++) mb[i] = (unsigned char)(0x30 + i + m * 17);
        unsigned char d512[64], dxof[32];
        if (h_512(512, mb, mb_bits[m], d512) != 0 ||
            h_xof(256, mb, mb_bits[m], dxof) != 0) return 1;
        uint64_t K0[2][3][3];
        load_key(mb, K0);
        uint64_t cv512[3][3] = {{0}}, cvxof[3][3] = {{0}};
        cv512[2][2] = 6;
        cvxof[2][2] = 7;
        call_dm(is_opt, dm_ref, dm_opt, cv512, K0);
        call_dm(is_opt, dm_ref, dm_opt, cvxof, K0);
        unsigned char cv512_b[32], cvxof_b[64];
        state_to_bytes(cv512, cv512_b, 4);
        state_to_bytes(cvxof, cvxof_b, 8);
        if (memcmp(dxof, cv512_b, 32) != 0 &&
            memcmp(d512, cvxof_b, 64) != 0 &&
            memcmp(dxof, d512, 32) != 0) {
            multiblock_disjoint++;
        }
    }

    dlclose(h512);
    dlclose(hxof);
    dlclose(h256);
    dlclose(hdm);

    printf("%s: clean_eq_probe=%d/5 dir1(xof==cv512)=%d/5 dir2(512==cvxof)=%d/5 "
           "len_ext=%d/5 pub_xof512_eq_512=%d/5 ctrl_256_disjoint=%d/5 ctrl_multiblock_disjoint=%d/2\n",
           name, clean_eq_probe, dir1_ok, dir2_ok, lext_ok, pub_ok, ctrl256_disjoint, multiblock_disjoint);
    printf("  abc prefixes: dir1=");
    print_hex(abc_d1, 16);
    printf(" dir2=");
    print_hex(abc_d2, 16);
    printf(" pub_comb=");
    print_hex(abc_pub, 16);
    printf("\n");

    return (clean_eq_probe == 5 && dir1_ok == 5 && dir2_ok == 5 &&
            lext_ok == 5 && pub_ok == 5 && ctrl256_disjoint == 5 &&
            multiblock_disjoint == 2) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    char p512[512], pxof[512], p256[512], pdm[512];
    unsigned char ref512[5][64], refxof[5][32], opt512[5][64], optxof[5][32];

    snprintf(p512, sizeof(p512), "%s/ref_512.so", argv[1]);
    snprintf(pxof, sizeof(pxof), "%s/ref_xof.so", argv[1]);
    snprintf(p256, sizeof(p256), "%s/ref_256.so", argv[1]);
    snprintf(pdm,  sizeof(pdm),  "%s/ref_dm.so",  argv[1]);
    if (run_tree("Reference_Implementation", 0, p512, pxof, p256, pdm, ref512, refxof) != 0)
        return 1;

    snprintf(p512, sizeof(p512), "%s/opt_512.so", argv[1]);
    snprintf(pxof, sizeof(pxof), "%s/opt_xof.so", argv[1]);
    snprintf(p256, sizeof(p256), "%s/opt_256.so", argv[1]);
    snprintf(pdm,  sizeof(pdm),  "%s/opt_512.so", argv[1]);
    if (run_tree("Optimized_Implementation", 1, p512, pxof, p256, pdm, opt512, optxof) != 0)
        return 1;

    int agree = 0;
    for (int c = 0; c < 5; c++) {
        if (memcmp(ref512[c], opt512[c], 64) == 0 &&
            memcmp(refxof[c], optxof[c], 32) == 0) agree++;
    }
    printf("Ref_vs_Opt_agreement=%d/5\n", agree);
    return (agree == 5) ? 0 : 1;
}
EOF

"$CC" -O2 -std=gnu11 -w -o "$WORK/driver" "$WORK/driver.c" -ldl
"$WORK/driver" "$WORK" || { echo "NOT CONFIRMED $ID"; exit 1; }
echo "ATTACK $ID CONFIRMED: MoFang-512 (0110) and MoFang-256-XOF (0111) collide under MDP ^ 1 across 5/5 single-block messages in Reference and Optimized builds; cross-profile state exposure and public-API relation verified; MoFang-256 and multi-block controls disjoint"
exit 0
