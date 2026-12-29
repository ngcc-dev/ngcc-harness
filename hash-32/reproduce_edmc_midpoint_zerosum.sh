#!/bin/sh
# hash-32-6: Verify live full 12/12-round ZC-EDMC compression-function zero-sums
# on h_6^-1(F_12(X)) across all six frozen Round-1 instances
# (ZC-EDMC-1536-{512,768,1024} and ZC-EDMC-1280-{512,768,1024}) under all three
# Round-1 schedules:
#   1. Shipped implementation: h_6(h_6(X) xor (0^r || X_c)) with code RC order.
#   2. Hybrid Algorithm 3 + code RC: h_6(g_6(X) xor (0^r || X_c)) with code RC.
#   3. Literal frozen spec Algorithm 3 + Table 1.1 RC: h_6(g_6(X) xor (0^r || X_c))
#      with Table 1.1 round-constant order (hash-32-4).
# Covers:
#   - Free-start: 2^5 = 32 calls (ZC-1536) and 2^9 = 512 calls (ZC-1280).
#   - Official fixed-IV (C_0 = 0^c) valid framed 1-block messages (0x61 at
#     rateBytes-1) and reachable Block-1 chaining capacity (C_1 != 0^c obtained
#     by absorbing a genuine Block-0 rate block from C_0 = 0^c, with 2-block
#     framing verified byte-for-byte against all six shipped Reference
#     CryptHash() implementations): exhaustive cube sums over heuristic greedy
#     pairwise R_1:chi-screened bases pass in 2^16 = 65,536 calls on C_0 = 0^c
#     (and 2^17 = 131,072 calls on reachable C_1 != 0^c, with 8/9 also vanishing
#     at 2^16) for ZC-1536-{512,768,1024}, and in 2^17 = 131,072 calls for
#     ZC-1280-{512,768,1024}, with lower-dimensional nonzero controls.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

ID="hash-32-6"
BASE="hash-32/ZC-EDMC/Implementations"
LIB="$BASE/lib"
REF_DIR="$BASE/Implementations/Reference_Implementation"

CC="${CC:-cc}"
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "SKIP $ID: C compiler '$CC' not found"
    exit 77
fi

P1536="$LIB/low/ZuD-1536/plain/ZuD1536-plain.c"
P1280="$LIB/low/ZuD-1280/plain/ZuD1280-plain.c"

for f in "$P1536" "$P1280" "$LIB/common/brg_endian.h"; do
    [ -f "$f" ] || { echo "FAIL $ID: missing $f"; exit 1; }
done
for w in 1536 1280; do
    for d in 512 768 1024; do
        f="$REF_DIR/ZC-EDMC-${w}-${d}/CryptHash_AlgorithmInstance.c"
        [ -f "$f" ] || { echo "FAIL $ID: missing $f"; exit 1; }
    done
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

"$CC" -std=c99 -O3 -I"$LIB/common" -I"$LIB/low/ZuD-1536" -I"$LIB/low/ZuD-1536/plain" \
    -c "$P1536" -o "$tmp/p1536.o"
"$CC" -std=c99 -O3 -I"$LIB/common" -I"$LIB/low/ZuD-1280" -I"$LIB/low/ZuD-1280/plain" \
    -c "$P1280" -o "$tmp/p1280.o"
for d in 512 768 1024; do
    "$CC" -std=c99 -O3 -I"$REF_DIR/ZC-EDMC-1536-${d}" -I"$LIB/common" -I"$LIB/low/ZuD-1536" -I"$LIB/low/ZuD-1536/plain" \
        -DCryptHash="CryptHash_1536_${d}_ref" -c "$REF_DIR/ZC-EDMC-1536-${d}/CryptHash_AlgorithmInstance.c" -o "$tmp/ch1536_${d}.o"
    "$CC" -std=c99 -O3 -I"$REF_DIR/ZC-EDMC-1280-${d}" -I"$LIB/common" -I"$LIB/low/ZuD-1280" -I"$LIB/low/ZuD-1280/plain" \
        -DCryptHash="CryptHash_1280_${d}_ref" -c "$REF_DIR/ZC-EDMC-1280-${d}/CryptHash_AlgorithmInstance.c" -o "$tmp/ch1280_${d}.o"
done

cat > "$tmp/witness.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ZuD1536.h"
#include "ZuD1536-plain.h"
#ifndef READ64_UNALIGNED
#define READ64_UNALIGNED READ64_UNALIGNED
#endif
#ifndef WRITE64_UNALIGNED
#define WRITE64_UNALIGNED WRITE64_UNALIGNED
#endif
#include "ZuD1280.h"
#include "ZuD1280-plain.h"

extern int CryptHash_1536_512_ref(int, const unsigned char *, unsigned long long, unsigned char *);
extern int CryptHash_1536_768_ref(int, const unsigned char *, unsigned long long, unsigned char *);
extern int CryptHash_1536_1024_ref(int, const unsigned char *, unsigned long long, unsigned char *);
extern int CryptHash_1280_512_ref(int, const unsigned char *, unsigned long long, unsigned char *);
extern int CryptHash_1280_768_ref(int, const unsigned char *, unsigned long long, unsigned char *);
extern int CryptHash_1280_1024_ref(int, const unsigned char *, unsigned long long, unsigned char *);

#ifndef ROTL64
#define ROTL64(a, o) ((((o) & 63) != 0) ? ((((uint64_t)(a)) << ((o) & 63)) ^ (((uint64_t)(a)) >> (64 - ((o) & 63)))) : ((uint64_t)(a)))
#endif
#ifndef ROTR64
#define ROTR64(a, o) ROTL64((a), (64 - ((o) & 63)) & 63)
#endif

/* Implemented RC order (ZuD1280.h / ZuD1536.h) vs literal Table 1.1 order (hash-32-4) */
static const uint64_t RC_CODE[12] = {
    0x58ULL, 0x38ULL, 0x3C0ULL, 0xD0ULL, 0x120ULL, 0x14ULL,
    0x60ULL, 0x2CULL, 0x380ULL, 0xF0ULL, 0x1A0ULL, 0x12ULL
};
static const uint64_t RC_TABLE11[12] = {
    0x58ULL, 0x38ULL, 0x3C0ULL, 0xD0ULL, 0x60ULL, 0x120ULL,
    0x14ULL, 0x2CULL, 0xF0ULL, 0x1A0ULL, 0x380ULL, 0x12ULL
};

static unsigned popcnt64(uint64_t x) {
    unsigned c = 0;
    while (x) { x &= x - 1ULL; c++; }
    return c;
}

static unsigned hw_arr(const uint64_t *a, int n) {
    unsigned s = 0;
    for (int i = 0; i < n; i++) s += popcnt64(a[i]);
    return s;
}

static uint64_t rng_s = 0x20261229CAFEBABEULL;
static uint64_t next64(void) {
    uint64_t x = (rng_s += 0x9E3779B97F4A7C15ULL);
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

static void chi3(uint64_t A[24]) {
    for (int x = 0; x < 8; x++) {
        uint64_t b0 = A[x], b1 = A[8 + x], b2 = A[16 + x];
        A[x]      = b0 ^ ((~b1) & b2);
        A[8 + x]  = b1 ^ ((~b2) & b0);
        A[16 + x] = b2 ^ ((~b0) & b1);
    }
}

static void rho1536(uint64_t A[24]) {
    uint64_t t[8];
    memcpy(t, A + 8, 64);
    for (int x = 0; x < 8; x++) A[8 + x] = ROTL64(t[(x + 5) & 7], 3);
    memcpy(t, A + 16, 64);
    for (int x = 0; x < 8; x++) A[16 + x] = t[(x + 3) & 7];
}

static void rho1536_inv(uint64_t A[24]) {
    uint64_t t[8];
    memcpy(t, A + 8, 64);
    for (int x = 0; x < 8; x++) A[8 + x] = ROTR64(t[(x + 3) & 7], 3);
    memcpy(t, A + 16, 64);
    for (int x = 0; x < 8; x++) A[16 + x] = t[(x + 5) & 7];
}

static void theta1536(uint64_t A[24]) {
    uint64_t P[8], E[8];
    for (int x = 0; x < 8; x++) P[x] = A[x] ^ A[8 + x] ^ A[16 + x];
    for (int x = 0; x < 8; x++) {
        uint64_t pm = P[(x + 7) & 7];
        E[x] = ROTL64(pm, 20) ^ ROTL64(pm, 56);
    }
    for (int y = 0; y < 3; y++)
        for (int x = 0; x < 8; x++) A[8 * y + x] ^= E[x];
}

static void theta1536_inv(uint64_t A[24]) {
    uint64_t P[8], acc[8], cur[8], nxt[8];
    for (int x = 0; x < 8; x++) { P[x] = A[x] ^ A[8 + x] ^ A[16 + x]; acc[x] = cur[x] = P[x]; }
    for (int k = 1; k < 512; k++) {
        for (int x = 0; x < 8; x++) {
            uint64_t pm = cur[(x + 7) & 7];
            nxt[x] = ROTL64(pm, 20) ^ ROTL64(pm, 56);
        }
        for (int x = 0; x < 8; x++) { cur[x] = nxt[x]; acc[x] ^= cur[x]; }
    }
    for (int y = 0; y < 3; y++)
        for (int x = 0; x < 8; x++) A[8 * y + x] ^= (P[x] ^ acc[x]);
}

static void zud1536_range(uint64_t A[24], int r0, int r1, const uint64_t rc[12]) {
    for (int r = r0; r < r1; r++) {
        A[0] ^= rc[r];
        chi3(A);
        rho1536(A);
        theta1536(A);
        rho1536(A);
    }
}

static void zud1536_range_inv(uint64_t A[24], int r0, int r1, const uint64_t rc[12]) {
    for (int r = r1 - 1; r >= r0; r--) {
        rho1536_inv(A);
        theta1536_inv(A);
        rho1536_inv(A);
        chi3(A);
        A[0] ^= rc[r];
    }
}

static uint8_t chi5_inv_lut[32];
static void init_chi5_inv(void) {
    for (int v = 0; v < 32; v++) {
        int b0 = v & 1, b1 = (v >> 1) & 1, b2 = (v >> 2) & 1, b3 = (v >> 3) & 1, b4 = (v >> 4) & 1;
        int y = (b0 ^ ((1 ^ b1) & b2))
              | ((b1 ^ ((1 ^ b2) & b3)) << 1)
              | ((b2 ^ ((1 ^ b3) & b4)) << 2)
              | ((b3 ^ ((1 ^ b4) & b0)) << 3)
              | ((b4 ^ ((1 ^ b0) & b1)) << 4);
        chi5_inv_lut[y] = (uint8_t)v;
    }
}

static void chi5(uint64_t A[20]) {
    for (int x = 0; x < 4; x++) {
        uint64_t b0 = A[x], b1 = A[4 + x], b2 = A[8 + x], b3 = A[12 + x], b4 = A[16 + x];
        A[x]      = b0 ^ ((~b1) & b2);
        A[4 + x]  = b1 ^ ((~b2) & b3);
        A[8 + x]  = b2 ^ ((~b3) & b4);
        A[12 + x] = b3 ^ ((~b4) & b0);
        A[16 + x] = b4 ^ ((~b0) & b1);
    }
}

static void chi5_inv(uint64_t A[20]) {
    for (int x = 0; x < 4; x++) {
        uint64_t y0 = A[x], y1 = A[4 + x], y2 = A[8 + x], y3 = A[12 + x], y4 = A[16 + x];
        uint64_t x0 = 0, x1 = 0, x2 = 0, x3 = 0, x4 = 0;
        for (int m = 0; m < 32; m++) {
            uint64_t mask = ((m & 1) ? y0 : ~y0) & ((m & 2) ? y1 : ~y1)
                          & ((m & 4) ? y2 : ~y2) & ((m & 8) ? y3 : ~y3)
                          & ((m & 16) ? y4 : ~y4);
            uint8_t v = chi5_inv_lut[m];
            if (v & 1)  x0 |= mask;
            if (v & 2)  x1 |= mask;
            if (v & 4)  x2 |= mask;
            if (v & 8)  x3 |= mask;
            if (v & 16) x4 |= mask;
        }
        A[x] = x0; A[4 + x] = x1; A[8 + x] = x2; A[12 + x] = x3; A[16 + x] = x4;
    }
}

static void rho1280(uint64_t A[20]) {
    uint64_t t0 = A[4], t1 = A[5], t2 = A[6], t3 = A[7];
    A[4] = ROTL64(t3, 5); A[5] = ROTL64(t0, 5); A[6] = ROTL64(t1, 5); A[7] = ROTL64(t2, 5);
    t0 = A[8]; t1 = A[9]; t2 = A[10]; t3 = A[11];
    A[8] = ROTL64(t1, 24); A[9] = ROTL64(t2, 24); A[10] = ROTL64(t3, 24); A[11] = ROTL64(t0, 24);
    A[12] = ROTL64(A[12], 1); A[13] = ROTL64(A[13], 1); A[14] = ROTL64(A[14], 1); A[15] = ROTL64(A[15], 1);
    t0 = A[16]; t1 = A[17]; t2 = A[18]; t3 = A[19];
    A[16] = ROTL64(t2, 3); A[17] = ROTL64(t3, 3); A[18] = ROTL64(t0, 3); A[19] = ROTL64(t1, 3);
}

static void rho1280_inv(uint64_t A[20]) {
    uint64_t t0 = A[4], t1 = A[5], t2 = A[6], t3 = A[7];
    A[4] = ROTR64(t1, 5); A[5] = ROTR64(t2, 5); A[6] = ROTR64(t3, 5); A[7] = ROTR64(t0, 5);
    t0 = A[8]; t1 = A[9]; t2 = A[10]; t3 = A[11];
    A[8] = ROTR64(t3, 24); A[9] = ROTR64(t0, 24); A[10] = ROTR64(t1, 24); A[11] = ROTR64(t2, 24);
    A[12] = ROTR64(A[12], 1); A[13] = ROTR64(A[13], 1); A[14] = ROTR64(A[14], 1); A[15] = ROTR64(A[15], 1);
    t0 = A[16]; t1 = A[17]; t2 = A[18]; t3 = A[19];
    A[16] = ROTR64(t2, 3); A[17] = ROTR64(t3, 3); A[18] = ROTR64(t0, 3); A[19] = ROTR64(t1, 3);
}

static void theta1280(uint64_t A[20]) {
    uint64_t p0 = A[0] ^ A[4] ^ A[8] ^ A[12] ^ A[16];
    uint64_t p1 = A[1] ^ A[5] ^ A[9] ^ A[13] ^ A[17];
    uint64_t p2 = A[2] ^ A[6] ^ A[10] ^ A[14] ^ A[18];
    uint64_t p3 = A[3] ^ A[7] ^ A[11] ^ A[15] ^ A[19];
    uint64_t e0 = ROTL64(p3, 5) ^ ROTL64(p3, 14);
    uint64_t e1 = ROTL64(p0, 5) ^ ROTL64(p0, 14);
    uint64_t e2 = ROTL64(p1, 5) ^ ROTL64(p1, 14);
    uint64_t e3 = ROTL64(p2, 5) ^ ROTL64(p2, 14);
    for (int y = 0; y < 5; y++) {
        A[4 * y + 0] ^= e0; A[4 * y + 1] ^= e1; A[4 * y + 2] ^= e2; A[4 * y + 3] ^= e3;
    }
}

static void theta1280_inv(uint64_t A[20]) {
    uint64_t P[4] = {
        A[0] ^ A[4] ^ A[8] ^ A[12] ^ A[16], A[1] ^ A[5] ^ A[9] ^ A[13] ^ A[17],
        A[2] ^ A[6] ^ A[10] ^ A[14] ^ A[18], A[3] ^ A[7] ^ A[11] ^ A[15] ^ A[19]
    };
    uint64_t acc[4] = {P[0], P[1], P[2], P[3]};
    uint64_t cur[4] = {P[0], P[1], P[2], P[3]};
    for (int k = 1; k < 256; k++) {
        uint64_t nxt[4] = {
            ROTL64(cur[3], 5) ^ ROTL64(cur[3], 14), ROTL64(cur[0], 5) ^ ROTL64(cur[0], 14),
            ROTL64(cur[1], 5) ^ ROTL64(cur[1], 14), ROTL64(cur[2], 5) ^ ROTL64(cur[2], 14)
        };
        for (int x = 0; x < 4; x++) { cur[x] = nxt[x]; acc[x] ^= cur[x]; }
    }
    for (int y = 0; y < 5; y++)
        for (int x = 0; x < 4; x++) A[4 * y + x] ^= (P[x] ^ acc[x]);
}

static void zud1280_range(uint64_t A[20], int r0, int r1, const uint64_t rc[12]) {
    for (int r = r0; r < r1; r++) {
        A[0] ^= rc[r];
        chi5(A);
        rho1280(A);
        theta1280(A);
        rho1280(A);
    }
}

static void zud1280_range_inv(uint64_t A[20], int r0, int r1, const uint64_t rc[12]) {
    for (int r = r1 - 1; r >= r0; r--) {
        rho1280_inv(A);
        theta1280_inv(A);
        rho1280_inv(A);
        chi5_inv(A);
        A[0] ^= rc[r];
    }
}

/* Mode 0: shipped h_6+h_6 (code RC, calls unmodified ZuD*_plain_Permute_6rounds twice)
 * Mode 1: hybrid Algorithm 3 g_6+h_6 (code RC, outer calls ZuD*_plain_Permute_6rounds)
 * Mode 2: literal frozen spec Algorithm 3 g_6+h_6 (Table 1.1 RC) */
static void F12_1536(uint64_t out[24], const uint64_t X[24], int rbytes, int mode) {
    ZuD1536_plain64_state st;
    memcpy(st.A, X, 192);
    if (mode == 0)      ZuD1536_plain_Permute_6rounds(&st);
    else if (mode == 1) zud1536_range(st.A, 0, 6, RC_CODE);
    else                zud1536_range(st.A, 0, 6, RC_TABLE11);
    uint8_t *sb = (uint8_t *)st.A;
    const uint8_t *xb = (const uint8_t *)X;
    for (int i = rbytes; i < 192; i++) sb[i] ^= xb[i];
    if (mode <= 1) ZuD1536_plain_Permute_6rounds(&st);
    else           zud1536_range(st.A, 6, 12, RC_TABLE11);
    memcpy(out, st.A, 192);
}

static void F12_1280(uint64_t out[20], const uint64_t X[20], int rbytes, int mode) {
    ZuD1280_plain64_state st;
    memcpy(st.A, X, 160);
    if (mode == 0)      ZuD1280_plain_Permute_6rounds(&st);
    else if (mode == 1) zud1280_range(st.A, 0, 6, RC_CODE);
    else                zud1280_range(st.A, 0, 6, RC_TABLE11);
    uint8_t *sb = (uint8_t *)st.A;
    const uint8_t *xb = (const uint8_t *)X;
    for (int i = rbytes; i < 160; i++) sb[i] ^= xb[i];
    if (mode <= 1) ZuD1280_plain_Permute_6rounds(&st);
    else           zud1280_range(st.A, 6, 12, RC_TABLE11);
    memcpy(out, st.A, 160);
}

static void zud1536_to_r1_chi(uint64_t A[24], int r0, const uint64_t rc[12]) {
    A[0] ^= rc[r0];
    chi3(A);
    rho1536(A);
    theta1536(A);
    rho1536(A);
    A[0] ^= rc[r0 + 1];
    chi3(A);
}

static void zud1280_to_r1_chi(uint64_t A[20], int r0, const uint64_t rc[12]) {
    A[0] ^= rc[r0];
    chi5(A);
    rho1280(A);
    theta1280(A);
    rho1280(A);
    A[0] ^= rc[r0 + 1];
    chi5(A);
}

static int find_basis_1536(const uint64_t base[24], int max_bits, int r0, const uint64_t rc[12], int target_dim, int *out_bits) {
    uint64_t z0[24], d1[440][24];
    memcpy(z0, base, 192);
    zud1536_to_r1_chi(z0, r0, rc);
    for (int b = 0; b < max_bits; b++) {
        uint64_t s[24];
        memcpy(s, base, 192);
        s[b >> 6] ^= 1ULL << (b & 63);
        zud1536_to_r1_chi(s, r0, rc);
        for (int k = 0; k < 24; k++) d1[b][k] = s[k] ^ z0[k];
    }
    int n = 0;
    for (int b = 0; b < max_bits && n < target_dim; b++) {
        int ok = 1;
        for (int ci = 0; ci < n; ci++) {
            int c = out_bits[ci];
            uint64_t s[24];
            memcpy(s, base, 192);
            s[b >> 6] ^= 1ULL << (b & 63);
            s[c >> 6] ^= 1ULL << (c & 63);
            zud1536_to_r1_chi(s, r0, rc);
            for (int k = 0; k < 24; k++) {
                if ((s[k] ^ z0[k] ^ d1[b][k] ^ d1[c][k]) != 0ULL) { ok = 0; break; }
            }
            if (!ok) break;
        }
        if (ok) out_bits[n++] = b;
    }
    return n;
}

static int find_basis_1280(const uint64_t base[20], int max_bits, int r0, const uint64_t rc[12], int out_bits[17]) {
    uint64_t z0[20], d1[256][20];
    memcpy(z0, base, 160);
    zud1280_to_r1_chi(z0, r0, rc);
    for (int b = 0; b < max_bits; b++) {
        uint64_t s[20];
        memcpy(s, base, 160);
        s[b >> 6] ^= 1ULL << (b & 63);
        zud1280_to_r1_chi(s, r0, rc);
        for (int k = 0; k < 20; k++) d1[b][k] = s[k] ^ z0[k];
    }
    int n = 0;
    for (int b = 0; b < max_bits && n < 17; b++) {
        int ok = 1;
        for (int ci = 0; ci < n; ci++) {
            int c = out_bits[ci];
            uint64_t s[20];
            memcpy(s, base, 160);
            s[b >> 6] ^= 1ULL << (b & 63);
            s[c >> 6] ^= 1ULL << (c & 63);
            zud1280_to_r1_chi(s, r0, rc);
            for (int k = 0; k < 20; k++) {
                if ((s[k] ^ z0[k] ^ d1[b][k] ^ d1[c][k]) != 0ULL) { ok = 0; break; }
            }
            if (!ok) break;
        }
        if (ok) out_bits[n++] = b;
    }
    return n;
}

int main(void) {
    init_chi5_inv();

    /* 1. Verify step helpers + inverses against unmodified ZuD1536/1280_plain_Permute_6/12rounds
     *    and verify 1-block & 2-block 0x61 framing against unmodified CryptHash_1536/1280_ref! */
    for (int t = 0; t < 256; t++) {
        ZuD1536_plain64_state s15;
        uint64_t c15[24], orig15[24];
        for (int i = 0; i < 24; i++) s15.A[i] = c15[i] = orig15[i] = next64();
        ZuD1536_plain_Permute_6rounds(&s15);
        zud1536_range(c15, 6, 12, RC_CODE);
        if (memcmp(s15.A, c15, 192) != 0) return 1;
        zud1536_range_inv(c15, 6, 12, RC_CODE);
        if (memcmp(orig15, c15, 192) != 0) return 1;

        ZuD1280_plain64_state s12;
        uint64_t c12[20], orig12[20];
        for (int i = 0; i < 20; i++) s12.A[i] = c12[i] = orig12[i] = next64();
        ZuD1280_plain_Permute_6rounds(&s12);
        zud1280_range(c12, 6, 12, RC_CODE);
        if (memcmp(s12.A, c12, 160) != 0) return 1;
        zud1280_range_inv(c12, 6, 12, RC_CODE);
        if (memcmp(orig12, c12, 160) != 0) return 1;
    }
    {
        /* Verify 2-block CryptHash (rateBytes Block-0 + (rateBytes-1) Block-1) matches our reachable C_1
         * model across ALL SIX shipped Reference instances (1536/1280 x 512/768/1024, including multi-block squeeze)! */
        int (*fn15[3])(int, const unsigned char *, unsigned long long, unsigned char *) = {
            CryptHash_1536_512_ref, CryptHash_1536_768_ref, CryptHash_1536_1024_ref
        };
        int (*fn12[3])(int, const unsigned char *, unsigned long long, unsigned char *) = {
            CryptHash_1280_512_ref, CryptHash_1280_768_ref, CryptHash_1280_1024_ref
        };
        const int r15[3] = {120, 88, 56}, r12[3] = {88, 56, 24}, dbits[3] = {512, 768, 1024};
        for (int ti = 0; ti < 3; ti++) {
            int rb = r15[ti], db = dbits[ti] / 8;
            unsigned char m15[240], d1[128], d2[128];
            for (int i = 0; i < 2 * rb - 1; i++) m15[i] = (unsigned char)next64();
            if (fn15[ti](dbits[ti], m15, (unsigned long long)(2 * rb - 1) * 8ULL, d1) != 0) return 1;
            uint64_t B0[24] = {0}, S1[24], F[24];
            memcpy(B0, m15, (size_t)rb);
            F12_1536(S1, B0, rb, 0);
            for (int i = 0; i < rb - 1; i++) ((uint8_t *)S1)[i] ^= m15[rb + i];
            ((uint8_t *)S1)[rb - 1] ^= 0x61U;
            F12_1536(F, S1, rb, 0);
            ZuD1536_plain64_state sq;
            memcpy(sq.A, F, 192);
            int prod = 0;
            while (prod < db) {
                int take = (db - prod < rb) ? (db - prod) : rb;
                memcpy(d2 + prod, sq.A, (size_t)take);
                prod += take;
                if (prod < db) ZuD1536_plain_Permute_12rounds(&sq);
            }
            if (memcmp(d1, d2, (size_t)db) != 0) return 1;

            rb = r12[ti];
            unsigned char m12[180];
            for (int i = 0; i < 2 * rb - 1; i++) m12[i] = (unsigned char)next64();
            if (fn12[ti](dbits[ti], m12, (unsigned long long)(2 * rb - 1) * 8ULL, d1) != 0) return 1;
            uint64_t B0_12[20] = {0}, S1_12[20], F_12[20];
            memcpy(B0_12, m12, (size_t)rb);
            F12_1280(S1_12, B0_12, rb, 0);
            for (int i = 0; i < rb - 1; i++) ((uint8_t *)S1_12)[i] ^= m12[rb + i];
            ((uint8_t *)S1_12)[rb - 1] ^= 0x61U;
            F12_1280(F_12, S1_12, rb, 0);
            ZuD1280_plain64_state sq12;
            memcpy(sq12.A, F_12, 160);
            prod = 0;
            while (prod < db) {
                int take = (db - prod < rb) ? (db - prod) : rb;
                memcpy(d2 + prod, sq12.A, (size_t)take);
                prod += take;
                if (prod < db) ZuD1280_plain_Permute_12rounds(&sq12);
            }
            if (memcmp(d1, d2, (size_t)db) != 0) return 1;
        }
    }
    printf("[1] 256/256 6r forward+inverse checks and 2-block reachable-C_1 0x61 framing == CryptHash() across all 6 shipped Reference instances: PASS\n");

    const char *mtags[3] = {
        "shipped h_6+h_6 (code RC)",
        "hybrid g_6+h_6 (code RC)",
        "literal spec g_6+h_6 (Table 1.1 RC)"
    };
    const int rbs15[3] = {120, 88, 56};
    const int rbs12[3] = {88, 56, 24};

    for (int mode = 0; mode < 3; mode++) {
        int r0 = (mode == 0) ? 6 : 0;
        const uint64_t *rc = (mode == 2) ? RC_TABLE11 : RC_CODE;

        /* 2. Free-start full 12/12r zero-sums */
        uint64_t mid15[24];
        for (int i = 0; i < 24; i++) mid15[i] = next64();
        for (int ti = 0; ti < 3; ti++) {
            uint64_t xx5[24] = {0}, xs5[24] = {0}, xs4[24] = {0};
            for (int m = 0; m < 32; m++) {
                uint64_t X[24], F[24];
                memcpy(X, mid15, 192);
                X[8] ^= (uint64_t)m;
                chi3(X);
                X[0] ^= rc[r0 + 2];
                zud1536_range_inv(X, r0, r0 + 2, rc);
                F12_1536(F, X, rbs15[ti], mode);
                zud1536_range_inv(F, 6, 12, rc);
                for (int i = 0; i < 24; i++) {
                    xx5[i] ^= X[i];
                    xs5[i] ^= F[i];
                    if (m < 16) xs4[i] ^= F[i];
                }
            }
            if (hw_arr(xx5, 24) != 0 || hw_arr(xs5, 24) != 0 || hw_arr(xs4, 24) == 0) return 1;
        }

        uint64_t mid12[20];
        for (int i = 0; i < 20; i++) mid12[i] = next64();
        for (int ti = 0; ti < 3; ti++) {
            uint64_t xx9[20] = {0}, xs9[20] = {0}, xs8[20] = {0};
            for (int m = 0; m < 512; m++) {
                uint64_t X[20], F[20];
                memcpy(X, mid12, 160);
                X[4] ^= (uint64_t)m;
                chi5_inv(X);
                X[0] ^= rc[r0 + 1];
                zud1280_range_inv(X, r0, r0 + 1, rc);
                F12_1280(F, X, rbs12[ti], mode);
                zud1280_range_inv(F, 6, 12, rc);
                for (int i = 0; i < 20; i++) {
                    xx9[i] ^= X[i];
                    xs9[i] ^= F[i];
                    if (m < 256) xs8[i] ^= F[i];
                }
            }
            if (hw_arr(xx9, 20) != 0 || hw_arr(xs9, 20) != 0 || hw_arr(xs8, 20) == 0) return 1;
        }
        printf("[2] Free-start 12/12r h_6^-1(F_12) zero-sums (%s): 1536-* 2^5=32 PASS (2^4!=0); 1280-* 2^9=512 PASS (2^8!=0)\n",
               mtags[mode]);

        /* 3. Official Block-0 fixed-IV (C_0 = 0^c) and reachable Block-1 (C_1 != 0^c from 1-block prefix M_0) */
        for (int c1_mode = 0; c1_mode <= 1; c1_mode++) {
            int van16_count = 0;
            for (int ti = 0; ti < 3; ti++) {
                int rb = rbs15[ti];
                uint64_t base[24] = {0};
                if (c1_mode) {
                    uint64_t blk0[24] = {0};
                    for (int bi = 0; bi < rb; bi++) ((uint8_t *)blk0)[bi] = (uint8_t)(0xA5U ^ (unsigned)bi);
                    F12_1536(base, blk0, rb, mode);
                    int cap_nz = 0;
                    for (int bi = rb; bi < 192; bi++) if (((uint8_t *)base)[bi] != 0) cap_nz = 1;
                    if (!cap_nz) return 1;
                }
                ((uint8_t *)base)[rb - 1] ^= 0x61U;
                int b1536[17];
                int maxb = (rb - 1) * 8;
                if (maxb > 440) maxb = 440;
                int tdim = c1_mode ? 17 : 16;
                if (find_basis_1536(base, maxb, r0, rc, tdim, b1536) != tdim) return 1;
                uint64_t acc17[24] = {0}, acc16[24] = {0}, acc15[24] = {0};
                uint32_t lim = 1U << tdim;
                for (uint32_t m = 0; m < lim; m++) {
                    uint64_t X[24], F[24];
                    memcpy(X, base, 192);
                    uint32_t mm = m;
                    while (mm) {
                        int k = 0;
                        uint32_t lsb = mm & (0U - mm);
                        while ((lsb >> k) > 1U) k++;
                        int bit = b1536[k];
                        X[bit >> 6] ^= 1ULL << (bit & 63);
                        mm ^= lsb;
                    }
                    F12_1536(F, X, rb, mode);
                    zud1536_range_inv(F, 6, 12, rc);
                    for (int i = 0; i < 24; i++) {
                        acc17[i] ^= F[i];
                        if (m < (1U << 16)) acc16[i] ^= F[i];
                        if (m < (1U << 15)) acc15[i] ^= F[i];
                    }
                }
                if (hw_arr(acc16, 24) == 0) van16_count++;
                if (!c1_mode) {
                    if (hw_arr(acc16, 24) != 0 || hw_arr(acc15, 24) == 0) return 1;
                } else {
                    if (hw_arr(acc17, 24) != 0 || hw_arr(acc15, 24) == 0) return 1;
                }
            }

            for (int ti = 0; ti < 3; ti++) {
                int rb = rbs12[ti];
                uint64_t base[20] = {0};
                if (c1_mode) {
                    uint64_t blk0[20] = {0};
                    for (int bi = 0; bi < rb; bi++) ((uint8_t *)blk0)[bi] = (uint8_t)(0x5AU ^ (unsigned)bi);
                    F12_1280(base, blk0, rb, mode);
                    int cap_nz = 0;
                    for (int bi = rb; bi < 160; bi++) if (((uint8_t *)base)[bi] != 0) cap_nz = 1;
                    if (!cap_nz) return 1;
                }
                ((uint8_t *)base)[rb - 1] ^= 0x61U;
                int bb[17];
                int maxb = (rb - 1) * 8;
                if (maxb > 256) maxb = 256;
                if (find_basis_1280(base, maxb, r0, rc, bb) != 17) return 1;
                uint64_t acc17[20] = {0}, acc16[20] = {0};
                for (uint32_t m = 0; m < (1U << 17); m++) {
                    uint64_t X[20], F[20];
                    memcpy(X, base, 160);
                    uint32_t mm = m;
                    while (mm) {
                        int k = 0;
                        uint32_t lsb = mm & (0U - mm);
                        while ((lsb >> k) > 1U) k++;
                        int bit = bb[k];
                        X[bit >> 6] ^= 1ULL << (bit & 63);
                        mm ^= lsb;
                    }
                    F12_1280(F, X, rb, mode);
                    zud1280_range_inv(F, 6, 12, rc);
                    for (int i = 0; i < 20; i++) {
                        acc17[i] ^= F[i];
                        if (m < (1U << 16)) acc16[i] ^= F[i];
                    }
                }
                if (hw_arr(acc17, 20) != 0 || hw_arr(acc16, 20) == 0) return 1;
            }
            if (!c1_mode) {
                printf("[3] Fixed-IV 1-block (C_0 = 0^c) 12/12r valid-block h_6^-1(F_12) zero-sums (%s): "
                       "1536-* 2^16=65,536 PASS (3/3 exhaustive cube sum, 2^15!=0); 1280-* 2^17=131,072 PASS (2^16!=0)\n",
                       mtags[mode]);
            } else {
                printf("[3] Reachable 2-block (C_1 != 0^c) 12/12r valid-block h_6^-1(F_12) zero-sums (%s): "
                       "1536-* 2^17=131,072 PASS (%d/3 also vanish at 2^16, 2^15!=0); 1280-* 2^17=131,072 PASS (2^16!=0)\n",
                       mtags[mode], van16_count);
            }
        }
    }
    return 0;
}
EOF

"$CC" -std=c99 -O3 \
    -I"$LIB/common" -I"$LIB/low/ZuD-1536" -I"$LIB/low/ZuD-1536/plain" \
    -I"$LIB/low/ZuD-1280" -I"$LIB/low/ZuD-1280/plain" \
    "$tmp/witness.c" "$tmp/p1536.o" "$tmp/p1280.o" \
    "$tmp/ch1536_512.o" "$tmp/ch1536_768.o" "$tmp/ch1536_1024.o" \
    "$tmp/ch1280_512.o" "$tmp/ch1280_768.o" "$tmp/ch1280_1024.o" \
    -o "$tmp/witness"

"$tmp/witness"

echo "CONFIRMED $ID: Full 12/12-round h_6^-1(F_12) zero-sums verified across all 6 Round-1 ZC-EDMC instances and all 3 schedules (shipped h_6+h_6, hybrid g_6+h_6, and literal Table 1.1 spec g_6+h_6), including reachable 2-block C_1 != 0^c"
exit 0
