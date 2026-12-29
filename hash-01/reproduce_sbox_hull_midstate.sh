#!/bin/sh
# hash-01-4: Verify fixed-constant differential carry correlation (exceeding
# 2^-10 and §2.2.4's <= 10^-5 constant-insensitivity claim with Bonferroni-
# significant z >= +4.0 sigma across g_6 constants) and fixed-constant linear
# mask correlation (exceeding 2^-6 with z >= +4.0 sigma across g_6 constants)
# in AFS64_t5_k2, plus live full-1600-bit-output 9/12-round (g_3 + h_6,
# official fixed IV_512 valid 832-bit 1-block) and 10/12-round (g_4 + h_6,
# free-start) mid-state compression-function tests against unmodified
# Reference AFS-TrEDM-512.  Differential trail observations are finite-run
# observations, and the 10/12-round lane-pair check covers only five registered
# pairs (50 samples each), not all 625 pairs or a universal probability-1 proof.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

ID="hash-01-4"
SRC="hash-01/AFS-TrEDM/Implementations/Reference_Implementation/AFS-TrEDM-512"

CC="${CC:-cc}"
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "SKIP $ID: C compiler '$CC' not found"
    exit 77
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "SKIP $ID: python3 not found"
    exit 77
fi

for f in "$SRC/afs_sbox64.c" "$SRC/afs_lmds1600_s6.c" "$SRC/afs_p1600.c" "$SRC/afs_tredm.c"; do
    [ -f "$f" ] || { echo "FAIL $ID: missing $f"; exit 1; }
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

cat > "$tmp/dump_l01.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "afs_lmds1600_s6.h"

int main(int argc, char **argv) {
    FILE *fp = fopen(argv[1], "wb");
    if (!fp) return 1;
    for (unsigned r = 0; r < 2; r++) {
        for (unsigned col = 0; col < 1600; col++) {
            uint64_t A[25];
            memset(A, 0, sizeof(A));
            A[col / 64] = 1ULL << (col % 64);
            afs_lmds1600_s6(A, r);
            if (fwrite(A, sizeof(uint64_t), 25, fp) != 25) return 1;
        }
    }
    fclose(fp);
    return 0;
}
EOF

"$CC" -std=c99 -O2 -I"$SRC" "$tmp/dump_l01.c" "$SRC/afs_lmds1600_s6.c" -o "$tmp/dump_l01"
"$tmp/dump_l01" "$tmp/l01.bin"

python3 -B - "$tmp/l01.bin" "$tmp/db0_9r.bin" <<'PY'
import struct
import sys

data = open(sys.argv[1], "rb").read()
assert len(data) == 2 * 1600 * 200
L = []
off = 0
for _ in range(2):
    rows = [0] * 1600
    for col in range(1600):
        lanes = struct.unpack_from("<25Q", data, off)
        off += 200
        cbit = 1 << col
        for l in range(25):
            w = lanes[l]
            while w:
                lsb = w & -w
                rows[l * 64 + (lsb.bit_length() - 1)] |= cbit
                w ^= lsb
    L.append(rows)

zero_a2 = {1, 6, 13, 14, 20, 22, 24}
allowed_a1 = []
for l in range(25):
    mask = ((1 << 64) - 1) << (64 * l)
    hit = any(L[1][zl * 64 + b] & mask for zl in zero_a2 for b in range(64))
    if not hit:
        allowed_a1.append(l)
forbidden_a1 = [l for l in range(25) if l not in allowed_a1]

var_idx = [l * 64 + b for l in range(13) for b in range(64)]
pivots = {}
for l in forbidden_a1:
    for b in range(64):
        eq = L[0][l * 64 + b]
        c = 0
        for j, v in enumerate(var_idx):
            if (eq >> v) & 1:
                c |= 1 << j
        for pcol, prow in pivots.items():
            if (c >> pcol) & 1:
                c ^= prow
        if c:
            lsb = (c & -c).bit_length() - 1
            for pcol in list(pivots.keys()):
                if (pivots[pcol] >> lsb) & 1:
                    pivots[pcol] ^= c
            pivots[lsb] = c

free_j = [j for j in range(len(var_idx)) if j not in pivots]
basis = []
for f in free_j:
    vm = 1 << f
    for pcol, prow in pivots.items():
        if (prow >> f) & 1:
            vm |= 1 << pcol
    v1600 = 0
    for j, v in enumerate(var_idx):
        if (vm >> j) & 1:
            v1600 |= 1 << v
    basis.append(v1600)

supp = sorted({l for v in basis for l in range(25) if (v >> (64 * l)) & ((1 << 64) - 1)})
assert len(basis) == 64 and supp == [2, 3, 4, 9, 11, 12], (len(basis), supp)
w_db0 = basis[0] ^ basis[-1]
with open(sys.argv[2], "wb") as fp:
    for l in range(25):
        fp.write(struct.pack("<Q", (w_db0 >> (64 * l)) & ((1 << 64) - 1)))
print(f"[GF2] 9/12r message-lane dB_0 subspace: dim={len(basis)}, active_lanes={supp}, allowed_A1={allowed_a1}")
PY

cat > "$tmp/witness.c" <<'EOF'
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "afs_lmds1600_s6.h"
#include "afs_p1600.h"
#include "afs_sbox64.h"
#include "afs_tredm.h"

static const uint64_t IV_512_REF[25] = {
    0x53994199EC2747FFULL, 0xBFD3CD9EBA914A21ULL, 0xE23244DDD302409BULL, 0xB82F2C0D67F11A56ULL, 0x2D61D2E164DC0C64ULL,
    0xF604258A090B4F87ULL, 0xE583B2DE7BCC0934ULL, 0x9C1960759D1FD367ULL, 0xCDE041B956651F19ULL, 0x32D52A1048F20B3FULL,
    0xDA10FA3BE09F1AEEULL, 0xC22C74696B68742DULL, 0x81A2E4EC00649D7FULL, 0x0057434538916AEAULL, 0x4FEA9520E57D8E11ULL,
    0x3121586C1336D4CBULL, 0xD652524E1FB3F916ULL, 0x27804CBD8F09D5F2ULL, 0x9F7DC67670C3DF84ULL, 0xEB9CDC94C6B7B81BULL,
    0x1388619624CA2963ULL, 0x09B71D9B01191FEDULL, 0x14CFDB61E20D4FDCULL, 0x3DFA768C46B23134ULL, 0xE50AEFF14CB6DA44ULL
};

static uint64_t splitmix64_val(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

static uint32_t rc32(unsigned round, unsigned lane) {
    const uint64_t seed = 0xB4C5F1D62E1738A9ULL;
    uint64_t idx = (uint64_t)round * 25ULL + (uint64_t)lane;
    uint64_t z = splitmix64_val(seed + idx * 0x9E3779B97F4A7C15ULL);
    return (uint32_t)(z ^ (z >> 32));
}

static inline uint32_t rotr32_u(uint32_t x, unsigned n) {
    n &= 31U;
    return (uint32_t)((x >> n) | (x << ((32U - n) & 31U)));
}
static inline uint64_t rotl64_u(uint64_t x, unsigned n) {
    n &= 63U;
    return (uint64_t)((x << n) | (x >> ((64U - n) & 63U)));
}
static inline uint64_t rotr64_u(uint64_t x, unsigned n) {
    n &= 63U;
    return (uint64_t)((x >> n) | (x << ((64U - n) & 63U)));
}

static unsigned parity64(uint64_t x) {
    x ^= x >> 32;
    x ^= x >> 16;
    x ^= x >> 8;
    x ^= x >> 4;
    return (unsigned)((0x6996U >> (x & 0xFU)) & 1U);
}

static unsigned popcnt64(uint64_t x) {
    unsigned c = 0;
    while (x) {
        x &= x - 1ULL;
        c++;
    }
    return c;
}

static uint64_t rng_s[4];
static void rng_seed(uint64_t seed) {
    for (int i = 0; i < 4; i++) {
        seed += 0x9E3779B97F4A7C15ULL;
        rng_s[i] = splitmix64_val(seed);
    }
}
static inline uint64_t rng_next(void) {
    const uint64_t result = rotl64_u(rng_s[1] * 5ULL, 7U) * 9ULL;
    const uint64_t t = rng_s[1] << 17;
    rng_s[2] ^= rng_s[0];
    rng_s[3] ^= rng_s[1];
    rng_s[1] ^= rng_s[2];
    rng_s[0] ^= rng_s[3];
    rng_s[2] ^= t;
    rng_s[3] = rotl64_u(rng_s[3], 45U);
    return result;
}

static void afs64_internal_diff4(uint64_t in1, uint64_t in2, uint32_t c, uint32_t d[4]) {
    uint32_t x1 = (uint32_t)(in1 >> 32), y1 = (uint32_t)in1;
    uint32_t x2 = (uint32_t)(in2 >> 32), y2 = (uint32_t)in2;
    x1 = (uint32_t)(x1 + rotr32_u(y1, 17U)) ^ c;
    x2 = (uint32_t)(x2 + rotr32_u(y2, 17U)) ^ c;
    d[0] = x1 ^ x2;
    y1 = (uint32_t)(y1 + rotr32_u(x1, 24U)) ^ c;
    y2 = (uint32_t)(y2 + rotr32_u(x2, 24U)) ^ c;
    d[1] = y1 ^ y2;
    x1 ^= rotr32_u(y1, 1U);  x2 ^= rotr32_u(y2, 1U);
    y1 ^= rotr32_u(x1, 1U);  y2 ^= rotr32_u(x2, 1U);
    x1 ^= rotr32_u(y1, 16U); x2 ^= rotr32_u(y2, 16U);
    y1 ^= rotr32_u(x1, 31U); y2 ^= rotr32_u(x2, 31U);
    x1 = (uint32_t)(x1 + rotr32_u(y1, 24U)) ^ c;
    x2 = (uint32_t)(x2 + rotr32_u(y2, 24U)) ^ c;
    d[2] = x1 ^ x2;
    y1 = (uint32_t)(y1 + rotr32_u(x1, 0U)) ^ c;
    y2 = (uint32_t)(y2 + rotr32_u(x2, 0U)) ^ c;
    d[3] = y1 ^ y2;
}

static uint64_t afs64_t5_k2_inv(uint64_t out, uint32_t c) {
    uint32_t x = (uint32_t)(out >> 32);
    uint32_t y = (uint32_t)out;
    y ^= c; y = (uint32_t)(y - rotr32_u(x, 0U));
    x ^= c; x = (uint32_t)(x - rotr32_u(y, 24U));
    y ^= rotr32_u(x, 31U);
    x ^= rotr32_u(y, 16U);
    y ^= rotr32_u(x, 1U);
    x ^= rotr32_u(y, 1U);
    y ^= c; y = (uint32_t)(y - rotr32_u(x, 24U));
    x ^= c; x = (uint32_t)(x - rotr32_u(y, 17U));
    return (((uint64_t)x) << 32) | (uint64_t)y;
}

static uint64_t mu_afs_inv(uint64_t x) {
    return rotr64_u(x, 30U) ^ rotr64_u(x, 47U) ^ rotr64_u(x, 62U);
}

static const unsigned char AFS_RHO_TBL[5][5] = {
    { 0U,  1U,  3U,  7U, 19U},
    { 5U,  9U, 23U, 11U, 24U},
    {14U,  6U, 25U,  8U, 21U},
    {10U, 15U, 29U, 37U, 34U},
    {28U, 33U, 39U, 43U, 27U}
};

static unsigned char GF32_MUL[32][32];
static unsigned char GF32_INV[32];
static unsigned char AFS_GF32_C_INV[5][5];
static const unsigned char AFS_GF32_C_FWD[5][5] = {
    {0x11U, 0x13U, 0x02U, 0x01U, 0x05U},
    {0x10U, 0x06U, 0x01U, 0x02U, 0x09U},
    {0x13U, 0x11U, 0x05U, 0x09U, 0x02U},
    {0x06U, 0x10U, 0x09U, 0x05U, 0x01U},
    {0x01U, 0x09U, 0x10U, 0x11U, 0x06U}
};

static unsigned char gf32_xtime_u8(unsigned char v) {
    unsigned char t0 = (v >> 4) & 1U;
    unsigned char t1 = (v >> 0) & 1U;
    unsigned char t2 = ((v >> 1) & 1U) ^ ((v >> 4) & 1U);
    unsigned char t3 = (v >> 2) & 1U;
    unsigned char t4 = (v >> 3) & 1U;
    return (unsigned char)(t0 | (t1 << 1) | (t2 << 2) | (t3 << 3) | (t4 << 4));
}

static void init_gf32_inv(void) {
    for (unsigned a = 0; a < 32; a++) {
        for (unsigned b = 0; b < 32; b++) {
            unsigned char out = 0, p = (unsigned char)a;
            for (unsigned i = 0; i < 5; i++) {
                if ((b >> i) & 1U) out ^= p;
                p = gf32_xtime_u8(p);
            }
            GF32_MUL[a][b] = out;
        }
    }
    for (unsigned a = 1; a < 32; a++)
        for (unsigned b = 1; b < 32; b++)
            if (GF32_MUL[a][b] == 1U) GF32_INV[a] = (unsigned char)b;
    unsigned char M[5][10];
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 5; j++) {
            M[i][j] = AFS_GF32_C_FWD[i][j];
            M[i][5 + j] = (i == j) ? 1U : 0U;
        }
    for (int col = 0; col < 5; col++) {
        int piv = col;
        while (M[piv][col] == 0) piv++;
        if (piv != col)
            for (int k = 0; k < 10; k++) { unsigned char t = M[col][k]; M[col][k] = M[piv][k]; M[piv][k] = t; }
        unsigned char inv_p = GF32_INV[M[col][col]];
        for (int k = 0; k < 10; k++) M[col][k] = GF32_MUL[M[col][k]][inv_p];
        for (int r = 0; r < 5; r++)
            if (r != col && M[r][col] != 0) {
                unsigned char f = M[r][col];
                for (int k = 0; k < 10; k++) M[r][k] ^= GF32_MUL[f][M[col][k]];
            }
    }
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 5; j++) AFS_GF32_C_INV[i][j] = M[i][5 + j];
}

static void gf32_mul_lanes(uint64_t out[5], const uint64_t in[5], unsigned c) {
    uint64_t p[5];
    for (unsigned k = 0; k < 5; k++) { out[k] = 0; p[k] = in[k]; }
    for (unsigned i = 0; i < 5; i++) {
        if ((c >> i) & 1U)
            for (unsigned k = 0; k < 5; k++) out[k] ^= p[k];
        uint64_t t0 = p[4], t1 = p[0], t2 = p[1] ^ p[4], t3 = p[2], t4 = p[3];
        p[0] = t0; p[1] = t1; p[2] = t2; p[3] = t3; p[4] = t4;
    }
}

static void tau_perm(uint64_t A[25], int d, int inverse) {
    if (d == -1) return;
    uint64_t B[25];
    unsigned dx = (unsigned)d;
    for (unsigned x = 0; x < 5; x++) {
        for (unsigned y = 0; y < 5; y++) {
            unsigned dstx = !inverse ? (y + 5U - ((dx * x) % 5U)) % 5U : y;
            unsigned dsty = !inverse ? x : (x + (dx * y)) % 5U;
            B[dstx + 5U * dsty] = A[x + 5U * y];
        }
    }
    memcpy(A, B, sizeof(B));
}

static void afs_lmds1600_s6_inv(uint64_t A[25], unsigned round) {
    static const signed char S6_DIR[6] = {-1, 0, 1, 2, 3, 4};
    int d = (int)S6_DIR[round % 6U];
    tau_perm(A, d, 0);
    for (unsigned i = 0; i < 25; i++) A[i] = mu_afs_inv(A[i]);
    uint64_t B[25];
    for (unsigned x = 0; x < 5; x++)
        for (unsigned y = 0; y < 5; y++)
            B[x + 5U * y] = A[((x + y) % 5U) + 5U * ((3U * x) % 5U)];
    memcpy(A, B, sizeof(B));
    for (unsigned x = 0; x < 5; x++)
        for (unsigned y = 0; y < 5; y++)
            A[x + 5U * y] = rotl64_u(A[x + 5U * y], AFS_RHO_TBL[x][y]);
    uint64_t U[5][5], V[5][5], prod[5];
    for (unsigned x = 0; x < 5; x++)
        for (unsigned y = 0; y < 5; y++) { U[x][y] = A[x + 5U * y]; V[x][y] = 0; }
    for (unsigned i = 0; i < 5; i++)
        for (unsigned j = 0; j < 5; j++) {
            gf32_mul_lanes(prod, U[j], AFS_GF32_C_INV[i][j]);
            for (unsigned k = 0; k < 5; k++) V[i][k] ^= prod[k];
        }
    for (unsigned x = 0; x < 5; x++)
        for (unsigned y = 0; y < 5; y++) A[x + 5U * y] = V[x][y];
    tau_perm(A, d, 1);
}

static void afs_p1600_inv_permute(uint64_t A[25], unsigned first_round, unsigned nr) {
    for (int idx = (int)nr - 1; idx >= 0; idx--) {
        unsigned r = first_round + (unsigned)idx;
        afs_lmds1600_s6_inv(A, r);
        for (unsigned i = 0; i < 25; i++) A[i] = afs64_t5_k2_inv(A[i], rc32(r, i));
    }
}

static uint64_t load_be64_local(const unsigned char *p) {
    uint64_t x = 0;
    for (int i = 0; i < 8; i++) x = (x << 8) | p[i];
    return x;
}
static void store_be64_local(unsigned char *p, uint64_t x) {
    for (int i = 7; i >= 0; i--) { p[i] = (unsigned char)(x & 0xFFU); x >>= 8; }
}
static void store_be16_local(unsigned char *p, unsigned x) {
    p[0] = (unsigned char)(x >> 8);
    p[1] = (unsigned char)x;
}

static void frame_832bit_msg_512(uint64_t block[16], const unsigned char msg104[104]) {
    unsigned char fb[128];
    memset(fb, 0, sizeof(fb));
    memcpy(fb, msg104, 104);
    fb[104] = 0x80U;
    store_be64_local(fb + 112, 832ULL);
    store_be16_local(fb + 120, 512U);
    store_be16_local(fb + 122, 1024U);
    store_be16_local(fb + 124, 576U);
    store_be16_local(fb + 126, 2U);
    for (int j = 0; j < 16; j++) block[j] = load_be64_local(fb + 8 * j);
}

static void eval_Fk(uint64_t out[25], const uint64_t in[25], unsigned g_rounds) {
    uint64_t A[25], cap[9];
    memcpy(A, in, sizeof(A));
    for (int i = 0; i < 9; i++) cap[i] = A[16 + i];
    afs_p1600_permute(A, 0U, g_rounds);
    for (int i = 0; i < 9; i++) A[16 + i] ^= cap[i];
    afs_p1600_h(A);
    memcpy(out, A, sizeof(A));
}

typedef struct {
    unsigned r, l;
    uint32_t c;
    uint64_t hits;
    double val, z;
} box_stat_t;

int main(int argc, char **argv) {
    int long_mode = (argc > 2 && strcmp(argv[2], "1") == 0);
    init_gf32_inv();

    /* 0. Sanity-check 1-round equivalence, inverses, and 832-bit framing == afs_tredm_hash(512) */
    rng_seed(0x123456789ABCDEF0ULL);
    if (rc32(0U, 0U) != 0x1273A74AU) return 1;
    for (unsigned r = 0; r < 12; r++) {
        uint64_t A1[25], A2[25];
        for (int i = 0; i < 25; i++) A1[i] = A2[i] = rng_next();
        afs_p1600_permute(A1, r, 1U);
        for (unsigned i = 0; i < 25; i++) A2[i] = afs64_t5_k2(A2[i], rc32(r, i));
        afs_lmds1600_s6(A2, r);
        if (memcmp(A1, A2, sizeof(A1)) != 0) return 1;
        afs_p1600_inv_permute(A1, r, 1U);
        for (int i = 0; i < 25; i++) A2[i] = A1[i];
        afs_p1600_permute(A2, r, 1U);
        afs_p1600_inv_permute(A2, r, 1U);
        if (memcmp(A1, A2, sizeof(A1)) != 0) return 1;
    }
    {
        unsigned char msg[104], d1[64], d2[64];
        for (int i = 0; i < 104; i++) msg[i] = (unsigned char)rng_next();
        if (afs_tredm_hash(512, msg, 832ULL, d1) != 0) return 1;
        uint64_t blk[16], X[25], F[25];
        frame_832bit_msg_512(blk, msg);
        memcpy(X, IV_512_REF, sizeof(X));
        for (int i = 0; i < 16; i++) X[i] ^= blk[i];
        eval_Fk(F, X, 6U);
        for (int i = 0; i < 8; i++) store_be64_local(d2 + 8 * i, F[16 + i]);
        if (memcmp(d1, d2, 64) != 0) return 1;
    }
    printf("[1] 1-round/inverse equivalence (r=0..11) and 832-bit 1-block framing == afs_tredm_hash(512): PASS\n");

    /* 1. Fixed-constant differential carry correlation on AFS64_t5_k2 */
    const uint64_t d_in  = 0xa0502000400000a0ULL;
    const uint64_t d_out = 0x8000010080000101ULL;
    const double p0 = ldexp(1.0, -10);
    const uint64_t N_rc00 = long_mode ? (1ULL << 26) : (1ULL << 22);
    rng_seed(0xCAFEBABE12345678ULL);
    uint64_t hits = 0;
    uint32_t first_d[4] = {0, 0, 0, 0};
    /* Finite-run observation only: zero means every observed hit matches
       the first recorded four-addition trail; this is not exhaustive proof. */
    int trail_mismatch = 0;
    for (uint64_t i = 0; i < N_rc00; i++) {
        uint64_t x = rng_next();
        if ((afs64_t5_k2(x, 0x1273A74AU) ^ afs64_t5_k2(x ^ d_in, 0x1273A74AU)) == d_out) {
            uint32_t d4[4];
            afs64_internal_diff4(x, x ^ d_in, 0x1273A74AU, d4);
            if (hits == 0) {
                for (int k = 0; k < 4; k++) first_d[k] = d4[k];
                trail_mismatch = 0;
            } else if (d4[0] != first_d[0] || d4[1] != first_d[1] || d4[2] != first_d[2] || d4[3] != first_d[3]) {
                trail_mismatch = 1;
            }
            hits++;
        }
    }
    double dp = (double)hits / (double)N_rc00;
    double se_null_rc00 = sqrt(p0 * (1.0 - p0) / (double)N_rc00);
    double se_hat_rc00 = sqrt(dp * (1.0 - dp) / (double)N_rc00);
    double z_dp = (dp - p0) / se_null_rc00;
    if (!(z_dp > 20.0 && !trail_mismatch && (dp - 4.0 * se_hat_rc00 - p0) > 1e-5)) return 1;

    const uint64_t N_150d = long_mode ? (1ULL << 22) : (1ULL << 20);
    const double se_null_150d = sqrt(p0 * (1.0 - p0) / (double)N_150d);
    int diff_bonf_hi = 0, diff_bonf_lo = 0, diff_raw_hi = 0;
    double diff_sum = 0.0;
    box_stat_t dstats[150];
    rng_seed(0x3141592653589793ULL);
    for (unsigned r = 0; r < 6; r++) {
        for (unsigned l = 0; l < 25; l++) {
            unsigned idx = r * 25U + l;
            uint32_t c = rc32(r, l);
            uint64_t h = 0;
            for (uint64_t i = 0; i < N_150d; i++) {
                uint64_t x = rng_next();
                if ((afs64_t5_k2(x, c) ^ afs64_t5_k2(x ^ d_in, c)) == d_out) {
                    uint32_t d4[4];
                    afs64_internal_diff4(x, x ^ d_in, c, d4);
                    if (d4[0] != first_d[0] || d4[1] != first_d[1] || d4[2] != first_d[2] || d4[3] != first_d[3]) {
                        trail_mismatch = 1;
                    }
                    h++;
                }
            }
            double dpi = (double)h / (double)N_150d;
            double zi = (dpi - p0) / se_null_150d;
            diff_sum += dpi;
            if (dpi > p0) diff_raw_hi++;
            if (zi >= 4.0) diff_bonf_hi++;
            if (zi <= -4.0) diff_bonf_lo++;
            dstats[idx].r = r; dstats[idx].l = l; dstats[idx].c = c;
            dstats[idx].hits = h; dstats[idx].val = dpi; dstats[idx].z = zi;
        }
    }
    for (int i = 0; i < 150; i++)
        for (int j = i + 1; j < 150; j++)
            if (dstats[j].val > dstats[i].val) {
                box_stat_t t = dstats[i]; dstats[i] = dstats[j]; dstats[j] = t;
            }
    if (diff_bonf_hi < 25 || trail_mismatch) return 1;
    double se_hat_d0 = sqrt(dstats[0].val * (1.0 - dstats[0].val) / (double)N_150d);
    double se_hat_d1 = sqrt(dstats[1].val * (1.0 - dstats[1].val) / (double)N_150d);
    double se_hat_d2 = sqrt(dstats[2].val * (1.0 - dstats[2].val) / (double)N_150d);
    printf("[2] S-box diff (N_rc00=%llu, N_150=%llu): RC(0,0) hits=%llu/%llu = 2^(%.4f) (null_z=+%.2f sigma, dev=+%.4e, approximate Wald sample_4s_CI=[2^(%.4f), 2^(%.4f)]), all observed hits in the registered finite runs share 4-add trail (0x%08x,0x%08x,0x%08x,0x%08x) across all 150 boxes; "
           "across 150 g_6 constants: mean=2^(%.4f), Bonferroni null_z>=+4.0 above 2^-10 on %d/150 (null_z<=-4.0 on %d/150; raw sample >2^-10 on %d/150)\n"
           "    top-3 diff boxes (hits/%llu, sample_4s_CI, null_z): RC(%u,%u)=%llu [2^(%.4f),2^(%.4f)] (+%.2fs); RC(%u,%u)=%llu [2^(%.4f),2^(%.4f)] (+%.2fs); RC(%u,%u)=%llu [2^(%.4f),2^(%.4f)] (+%.2fs)\n",
           (unsigned long long)N_rc00, (unsigned long long)N_150d,
           (unsigned long long)hits, (unsigned long long)N_rc00, log2(dp), z_dp, dp - p0,
           log2(dp - 4.0 * se_hat_rc00), log2(dp + 4.0 * se_hat_rc00),
           first_d[0], first_d[1], first_d[2], first_d[3],
           log2(diff_sum / 150.0), diff_bonf_hi, diff_bonf_lo, diff_raw_hi,
           (unsigned long long)N_150d,
           dstats[0].r, dstats[0].l, (unsigned long long)dstats[0].hits, log2(dstats[0].val - 4.0 * se_hat_d0), log2(dstats[0].val + 4.0 * se_hat_d0), dstats[0].z,
           dstats[1].r, dstats[1].l, (unsigned long long)dstats[1].hits, log2(dstats[1].val - 4.0 * se_hat_d1), log2(dstats[1].val + 4.0 * se_hat_d1), dstats[1].z,
           dstats[2].r, dstats[2].l, (unsigned long long)dstats[2].hits, log2(dstats[2].val - 4.0 * se_hat_d2), log2(dstats[2].val + 4.0 * se_hat_d2), dstats[2].z);
    if (getenv("AFS_DUMP_ALL_BOXES")) {
        for (int i = 0; i < 150; i++) {
            double seh = sqrt(dstats[i].val * (1.0 - dstats[i].val) / (double)N_150d);
            double lo = dstats[i].val - 4.0 * seh;
            printf("    diff_box[%03d] RC(%u,%02u)=0x%08X hits=%llu/%llu dp=2^(%.4f) sample_4s_CI=[%s%.4f, 2^(%.4f)] null_z=%+.2f\n",
                   i, dstats[i].r, dstats[i].l, dstats[i].c, (unsigned long long)dstats[i].hits,
                   (unsigned long long)N_150d, log2(dstats[i].val), lo > 0.0 ? "2^" : "", lo > 0.0 ? log2(lo) : 0.0,
                   log2(dstats[i].val + 4.0 * seh), dstats[i].z);
        }
    }

    /* 2. Fixed-constant linear mask correlation across all 150 g_6 constants */
    const uint64_t m_in  = 0x810000c001014301ULL;
    const uint64_t m_out = 0x0001810100000181ULL;
    const uint64_t N_150l = long_mode ? (1ULL << 22) : (1ULL << 20);
    const double se_150l = 1.0 / sqrt((double)N_150l);
    int lin_bonf_hi = 0, lin_raw_hi = 0;
    double lin_sum = 0.0, lin_sq_sum = 0.0;
    box_stat_t lstats[150];
    rng_seed(0x2718281828459045ULL);
    for (unsigned r = 0; r < 6; r++) {
        for (unsigned l = 0; l < 25; l++) {
            unsigned idx = r * 25U + l;
            uint32_t c = rc32(r, l);
            uint64_t eq = 0;
            for (uint64_t i = 0; i < N_150l; i++) {
                uint64_t x = rng_next();
                uint64_t y = afs64_t5_k2(x, c);
                if ((parity64(x & m_in) ^ parity64(y & m_out)) == 0U) eq++;
            }
            double ac = fabs((2.0 * (double)eq - (double)N_150l) / (double)N_150l);
            double zi = (ac - ldexp(1.0, -6)) / se_150l;
            lin_sum += ac;
            lin_sq_sum += ac * ac;
            if (ac > ldexp(1.0, -6)) lin_raw_hi++;
            if (zi >= 4.0) lin_bonf_hi++;
            lstats[idx].r = r; lstats[idx].l = l; lstats[idx].c = c;
            lstats[idx].hits = eq; lstats[idx].val = ac; lstats[idx].z = zi;
        }
    }
    for (int i = 0; i < 150; i++)
        for (int j = i + 1; j < 150; j++)
            if (lstats[j].val > lstats[i].val) {
                box_stat_t t = lstats[i]; lstats[i] = lstats[j]; lstats[j] = t;
            }
    double rms_cor = sqrt(lin_sq_sum / 150.0);
    if (!(lin_bonf_hi >= 50 && rms_cor > ldexp(1.0, -6))) return 1;
    double se_hat_l0 = sqrt((1.0 - lstats[0].val * lstats[0].val) / (double)N_150l);
    double se_hat_l1 = sqrt((1.0 - lstats[1].val * lstats[1].val) / (double)N_150l);
    double se_hat_l2 = sqrt((1.0 - lstats[2].val * lstats[2].val) / (double)N_150l);
    printf("[3] S-box lin (N_150=%llu): Bonferroni null_z>=+4.0 above 2^-6 on %d/150 g_6 boxes (raw >2^-6 on %d/150); "
           "mean |cor|=2^(%.4f), RMS sqrt(mean(cor^2))=2^(%.4f)\n"
           "    top-3 lin boxes (eq/%llu, |cor| sample_4s_CI, null_z): RC(%u,%u)=%llu [2^(%.4f),2^(%.4f)] (+%.2fs); RC(%u,%u)=%llu [2^(%.4f),2^(%.4f)] (+%.2fs); RC(%u,%u)=%llu [2^(%.4f),2^(%.4f)] (+%.2fs)\n",
           (unsigned long long)N_150l, lin_bonf_hi, lin_raw_hi,
           log2(lin_sum / 150.0), log2(rms_cor),
           (unsigned long long)N_150l,
           lstats[0].r, lstats[0].l, (unsigned long long)lstats[0].hits, log2(lstats[0].val - 4.0 * se_hat_l0), log2(lstats[0].val + 4.0 * se_hat_l0), lstats[0].z,
           lstats[1].r, lstats[1].l, (unsigned long long)lstats[1].hits, log2(lstats[1].val - 4.0 * se_hat_l1), log2(lstats[1].val + 4.0 * se_hat_l1), lstats[1].z,
           lstats[2].r, lstats[2].l, (unsigned long long)lstats[2].hits, log2(lstats[2].val - 4.0 * se_hat_l2), log2(lstats[2].val + 4.0 * se_hat_l2), lstats[2].z);
    if (getenv("AFS_DUMP_ALL_BOXES")) {
        for (int i = 0; i < 150; i++) {
            /* Approximate Wald/sample-SE intervals, not exact confidence
               guarantees; use the same estimated SE at both endpoints. */
            double seh = sqrt((1.0 - lstats[i].val * lstats[i].val) / (double)N_150l);
            double lo = lstats[i].val - 4.0 * seh;
            printf("    lin_box[%03d] RC(%u,%02u)=0x%08X eq=%llu/%llu |cor|=2^(%.4f) sample_4s_CI=[%s%.4f, 2^(%.4f)] null_z=%+.2f\n",
                   i, lstats[i].r, lstats[i].l, lstats[i].c, (unsigned long long)lstats[i].hits,
                   (unsigned long long)N_150l, log2(lstats[i].val), lo > 0.0 ? "2^" : "", lo > 0.0 ? log2(lo) : 0.0,
                   log2(lstats[i].val + 4.0 * seh), lstats[i].z);
        }
    }

    /* 3. Live 9/12-round (g_3 + h_6) fixed IV_512 valid 832-bit 1-block full-1600b-output distinguisher */
    uint64_t dB0[25];
    FILE *fp = fopen(argv[1], "rb");
    if (!fp || fread(dB0, sizeof(uint64_t), 25, fp) != 25) return 1;
    fclose(fp);
    const int active_msg[6] = {2, 3, 4, 9, 11, 12};
    const int free_msg[7]   = {0, 1, 5, 6, 7, 8, 10};
    const int zero_out[7]   = {1, 6, 13, 14, 20, 22, 24};
    uint64_t fixed_M[13], fixed_Mp[13];
    memset(fixed_M, 0, sizeof(fixed_M));
    memset(fixed_Mp, 0, sizeof(fixed_Mp));
    for (int k = 0; k < 6; k++) {
        int l = active_msg[k];
        uint64_t ml = rng_next();
        uint64_t b0 = afs64_t5_k2(IV_512_REF[l] ^ ml, rc32(0U, (unsigned)l));
        fixed_M[l] = ml;
        fixed_Mp[l] = IV_512_REF[l] ^ afs64_t5_k2_inv(b0 ^ dB0[l], rc32(0U, (unsigned)l));
    }
    int pass_9r = 0, ctrl_9r = 0;
    uint64_t ctrl_hw9 = 0;
    for (int t = 0; t < 100; t++) {
        unsigned char m1[104], m2[104], mc[104];
        uint64_t L1[13], L2[13], Lc[13];
        for (int k = 0; k < 6; k++) {
            int l = active_msg[k];
            L1[l] = fixed_M[l];
            L2[l] = fixed_Mp[l];
            Lc[l] = fixed_Mp[l] ^ (k == 0 ? 1ULL : 0ULL);
        }
        for (int k = 0; k < 7; k++) {
            int l = free_msg[k];
            uint64_t v = rng_next();
            L1[l] = L2[l] = Lc[l] = v;
        }
        for (int l = 0; l < 13; l++) {
            store_be64_local(m1 + 8 * l, L1[l]);
            store_be64_local(m2 + 8 * l, L2[l]);
            store_be64_local(mc + 8 * l, Lc[l]);
        }
        uint64_t b1[16], b2[16], bc[16], X1[25], X2[25], Xc[25], F1[25], F2[25], Fc[25];
        frame_832bit_msg_512(b1, m1);
        frame_832bit_msg_512(b2, m2);
        frame_832bit_msg_512(bc, mc);
        memcpy(X1, IV_512_REF, sizeof(X1));
        memcpy(X2, IV_512_REF, sizeof(X2));
        memcpy(Xc, IV_512_REF, sizeof(Xc));
        for (int i = 0; i < 16; i++) { X1[i] ^= b1[i]; X2[i] ^= b2[i]; Xc[i] ^= bc[i]; }
        eval_Fk(F1, X1, 3U);
        eval_Fk(F2, X2, 3U);
        eval_Fk(Fc, Xc, 3U);
        afs_p1600_inv_permute(F1, 6U, 6U);
        afs_p1600_inv_permute(F2, 6U, 6U);
        afs_p1600_inv_permute(Fc, 6U, 6U);
        uint64_t D[25], Dc[25];
        for (int i = 0; i < 25; i++) { D[i] = F1[i] ^ F2[i]; Dc[i] = F1[i] ^ Fc[i]; }
        afs_lmds1600_s6_inv(D, 2U);
        afs_lmds1600_s6_inv(Dc, 2U);
        int ok = 1, okc = 1, nz = 0;
        for (int k = 0; k < 7; k++) {
            int zl = zero_out[k];
            if (D[zl] != 0ULL) ok = 0;
            if (Dc[zl] != 0ULL) okc = 0;
            ctrl_hw9 += popcnt64(Dc[zl]);
        }
        for (int i = 0; i < 25; i++) if (D[i] != 0ULL) nz = 1;
        if (ok && nz) pass_9r++;
        if (okc) ctrl_9r++;
    }
    if (!(pass_9r == 100 && ctrl_9r == 0)) return 1;
    printf("[4] 9/12r (g_3 + h_6, full 1600-bit F_9 output) fixed IV_512 valid 832-bit 1-block 448-zero-bit distinguisher: %d/100 PASS (ctrl %d/100, mean HW %.1f/448)\n",
           pass_9r, ctrl_9r, (double)ctrl_hw9 / 100.0);

    /* 4. Live 10/12-round (g_4 + h_6, free-start, full 1600-bit F_10 output)
       finite screen of five registered (j_1, j_3) pairs, 50 samples each,
       plus the F_10 DL test.  This is not an all-625-pair enumeration or a
       universal probability-1 proof. */
    const int j1s[5] = {2, 10, 19, 21, 23};
    const int j3s[5] = {13, 23, 16, 18, 9};
    int pass_10r = 0, ctrl_10r = 0;
    uint64_t ctrl_hw10 = 0;
    for (int p = 0; p < 5; p++) {
        for (int t = 0; t < 50; t++) {
            uint64_t X1[25], X2[25], F1[25], F2[25], Dg4[25];
            for (int i = 0; i < 25; i++) X1[i] = X2[i] = rng_next();
            X2[j1s[p]] ^= (rng_next() | 1ULL);
            afs_p1600_inv_permute(X1, 0U, 1U);
            afs_p1600_inv_permute(X2, 0U, 1U);
            eval_Fk(F1, X1, 4U);
            eval_Fk(F2, X2, 4U);
            afs_p1600_inv_permute(F1, 6U, 6U);
            afs_p1600_inv_permute(F2, 6U, 6U);
            for (int i = 0; i < 16; i++) Dg4[i] = F1[i] ^ F2[i];
            for (int i = 16; i < 25; i++) Dg4[i] = (F1[i] ^ X1[i]) ^ (F2[i] ^ X2[i]);
            afs_lmds1600_s6_inv(Dg4, 3U);
            if (Dg4[j3s[p]] == 0ULL) pass_10r++;
            int jc = (j3s[p] + 1) % 25;
            if (Dg4[jc] == 0ULL) ctrl_10r++;
            ctrl_hw10 += popcnt64(Dg4[jc]);
        }
    }
    if (!(pass_10r == 250 && ctrl_10r == 0)) return 1;

    const uint64_t N_dl = long_mode ? (1ULL << 19) : (1ULL << 18);
    const uint64_t dB2_0 = 0x0002000000020001ULL;
    uint64_t eq_dl = 0, eq_dl_ctrl = 0;
    for (uint64_t i = 0; i < N_dl; i++) {
        uint64_t B2[25], B2p[25], X1[25], X2[25], F1[25], F2[25], Dg4[25];
        for (int k = 0; k < 25; k++) B2[k] = B2p[k] = rng_next();
        B2p[0] ^= dB2_0;
        for (int k = 0; k < 25; k++) {
            X1[k] = afs64_t5_k2_inv(B2[k], rc32(2U, (unsigned)k));
            X2[k] = afs64_t5_k2_inv(B2p[k], rc32(2U, (unsigned)k));
        }
        afs_p1600_inv_permute(X1, 0U, 2U);
        afs_p1600_inv_permute(X2, 0U, 2U);
        eval_Fk(F1, X1, 4U);
        eval_Fk(F2, X2, 4U);
        afs_p1600_inv_permute(F1, 6U, 6U);
        afs_p1600_inv_permute(F2, 6U, 6U);
        for (int k = 0; k < 16; k++) Dg4[k] = F1[k] ^ F2[k];
        for (int k = 16; k < 25; k++) Dg4[k] = (F1[k] ^ X1[k]) ^ (F2[k] ^ X2[k]);
        afs_lmds1600_s6_inv(Dg4, 3U);
        if (parity64(Dg4[21] & m_out) == 0U) eq_dl++;
        if (parity64(Dg4[21] & 0x1ULL) == 0U) eq_dl_ctrl++;
    }
    double cor_dl = fabs((2.0 * (double)eq_dl - (double)N_dl) / (double)N_dl);
    double z_dl = cor_dl * sqrt((double)N_dl);
    double z_ctrl = fabs((2.0 * (double)eq_dl_ctrl - (double)N_dl) / (double)N_dl) * sqrt((double)N_dl);
    if (!(z_dl > 300.0 && z_ctrl < 6.0)) return 1;
    printf("[5] 10/12r (g_4 + h_6, free-start, full 1600-bit F_10 output): %d/250 samples on five registered lane pairs PASS (finite screen, not all 625 pairs; ctrl %d/250, mean HW %.1f/64); "
           "end-to-end F_10 DL (N=%llu) |cor|=%.4f=2^(%.3f) (+%.1f sigma vs ctrl %.1f sigma)\n",
           pass_10r, ctrl_10r, (double)ctrl_hw10 / 250.0,
           (unsigned long long)N_dl, cor_dl, log2(cor_dl), z_dl, z_ctrl);

    return 0;
}
EOF

"$CC" -std=c99 -O3 -I"$SRC" \
    "$tmp/witness.c" \
    "$SRC/afs_sbox64.c" "$SRC/afs_lmds1600_s6.c" "$SRC/afs_p1600.c" "$SRC/afs_tredm.c" \
    -lm -o "$tmp/witness"

"$tmp/witness" "$tmp/db0_9r.bin" "${NGCC_LONG:-0}"

echo "CONFIRMED $ID: registered finite runs report Bonferroni-significant fixed-constant 2^-10 / <=10^-5 insensitivity and 2^-6 linear per-box sample exceedances; full-output 9/12r and five-pair 10/12r tests pass (no exhaustive trail/DDT/LAT or all-625-pair claim)"
exit 0
