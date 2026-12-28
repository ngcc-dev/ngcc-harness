#!/bin/sh
# hash-32-5: Section 3.5.2 (p. 25) of hash-32-spec.pdf claims ZC-1280's 5-round
# inverse algebraic degree 3^5 = 243 and 2^242.74 backward-only normalized
# full-round zero-sum complexity apply identically to ZC-1536 (which ZC-EDMC
# uses in full 12-round form during squeezing per §1.3 p. 13).
#
# In fact ZC-1536 uses 3-bit chi_3 (Fig. 1.3 Alg. 2 p. 10; ZuD1536-plain.c:
# 219-243, core :227-229), which is a quadratic involution (fwd_deg = inv_deg =
# 2), unlike ZC-1280's 5-bit chi_5 (ZuD1280-plain.c:207-228, core :217-221,
# inv_deg = 3). Consequently:
#   - Keeping a 5b+7f split gives dim = 129 (2^129 full / 2^127.74 bwd-only).
#   - A naive balanced 6b+6f split gives dim = 65 (2^65 full / 2^64 bwd-only).
#   - A CP-kernel linear-middle 6b+6f split gives dim = 33 (2^33 full / 2^32
#     bwd-only), and the analogous ZC-1280 5b+7f CP-kernel gives dim = 82
#     (2^82 full / 2^80.74 bwd-only).
#
# This standalone witness compiles the unmodified candidate permutation sources
# in a temporary directory and verifies:
#   1. Exhaustive chi_3 and chi_5 LUTs, sequential==parallel and involution
#      properties, and ANF degrees extracted directly from unmodified 1-round
#      Permute_Nrounds.
#   2. 256/256 full 12-round inverse consistency and backend equivalence
#      (plain vs 32bit, plus AVX2 C and AVX2 .S when supported by the host).
#   3. Live 8r (4b+4f) ZC-1536 zero-sum at dim=17 vs tight dim=16 and
#      ZC-1280 dim=17 controls.
#   4. Live 10r (5b+5f) ZC-1536 CP-kernel linear-middle zero-sum at dim=17
#      across 3 seeds vs tight dim=16 controls.
#   5. Live 8r (3b+5f) ZC-1280 CP-kernel linear-middle zero-sum at dim=17
#      vs tight dim=16 control.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

ID="hash-32-5"
CAND="hash-32"
TREE="ZC-EDMC"
LIB="$CAND/$TREE/Implementations/lib"

CC="${CC:-cc}"
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "SKIP $ID: C compiler '$CC' not found"
    exit 77
fi

P1536="$LIB/low/ZuD-1536/plain/ZuD1536-plain.c"
P1280="$LIB/low/ZuD-1280/plain/ZuD1280-plain.c"
B1536="$LIB/low/ZuD-1536/32bit/ZuD1536-32bit.c"
B1280="$LIB/low/ZuD-1280/32bit/ZuD1280-32bit.c"
A1536C="$LIB/low/ZuD-1536/AVX2/ZuD1536-AVX2.c"
A1280C="$LIB/low/ZuD-1280/AVX2/ZuD1280-AVX2.c"
A1536S="$LIB/low/ZuD-1536/AVX2/ZuD1536-AVX2.S"
A1280S="$LIB/low/ZuD-1280/AVX2/ZuD1280-AVX2.S"

for f in "$P1536" "$P1280" "$B1536" "$B1280" "$LIB/common/brg_endian.h"; do
    [ -f "$f" ] || { echo "FAIL $ID: missing $f"; exit 1; }
done

# Static sanity check on the submitted chi_3 / chi_5 core formulas
grep -Fq 'a0 ^= (~a1) & a2;' "$P1536" &&
    grep -Fq 'a1 ^= (~a2) & a0;' "$P1536" &&
    grep -Fq 'a2 ^= (~a0) & a1;' "$P1536" ||
    { echo "FAIL $ID: unexpected chi_3 implementation in $P1536"; exit 1; }
grep -Fq 'b0 ^ ((~b1) & b2)' "$P1280" &&
    grep -Fq 'b4 ^ ((~b0) & b1)' "$P1280" ||
    { echo "FAIL $ID: unexpected chi_5 implementation in $P1280"; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

cat > "$tmp/witness.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ZuD1536.h"
#include "ZuD1536-plain.h"
#include "ZuD1536-32bit.h"
#ifndef READ64_UNALIGNED
#define READ64_UNALIGNED READ64_UNALIGNED
#endif
#ifndef WRITE64_UNALIGNED
#define WRITE64_UNALIGNED WRITE64_UNALIGNED
#endif
#include "ZuD1280.h"
#include "ZuD1280-plain.h"
#include "ZuD1280-32bit.h"

static const uint64_t RC1536[12] = {
    ZUD1536_rc12, ZUD1536_rc11, ZUD1536_rc10, ZUD1536_rc9,
    ZUD1536_rc8,  ZUD1536_rc7,  ZUD1536_rc6,  ZUD1536_rc5,
    ZUD1536_rc4,  ZUD1536_rc3,  ZUD1536_rc2,  ZUD1536_rc1
};

static const uint64_t RC1280[12] = {
    ZUD1280_rc12, ZUD1280_rc11, ZUD1280_rc10, ZUD1280_rc9,
    ZUD1280_rc8,  ZUD1280_rc7,  ZUD1280_rc6,  ZUD1280_rc5,
    ZUD1280_rc4,  ZUD1280_rc3,  ZUD1280_rc2,  ZUD1280_rc1
};

static uint64_t rng_state = 0x202612285a433135ULL;

static uint64_t splitmix64(void)
{
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline uint64_t rol64(uint64_t x, unsigned int r)
{
    r &= 63u;
    return r ? ((x << r) | (x >> (64u - r))) : x;
}

/* ---- Exact inverse steps for ZC-1536 ---- */

static inline void inv_rho_1536(ZuD1536_plain64_state *s)
{
    uint64_t t1[8], t2[8];
    for (unsigned int x = 0; x < 8; x++) {
        t1[x] = rol64(s->A[8 + ((x + 3u) & 7u)], 61u);
        t2[x] = s->A[16 + ((x + 5u) & 7u)];
    }
    for (unsigned int x = 0; x < 8; x++) {
        s->A[8 + x] = t1[x];
        s->A[16 + x] = t2[x];
    }
}

/* L(P)[x] = ROTL64(P[x-1], 20) ^ ROTL64(P[x-1], 56); L^16 = 0 over GF(2) */
static inline void inv_theta_1536(ZuD1536_plain64_state *s)
{
    uint64_t p_out[8], q[8], t[8];
    for (unsigned int x = 0; x < 8; x++)
        p_out[x] = q[x] = s->A[x] ^ s->A[8 + x] ^ s->A[16 + x];

    for (unsigned int x = 0; x < 8; x++) {
        uint64_t v = q[(x + 7u) & 7u];
        t[x] = q[x] ^ rol64(v, 20u) ^ rol64(v, 56u);
    }
    for (unsigned int x = 0; x < 8; x++) {
        uint64_t v = t[(x + 6u) & 7u];
        q[x] = t[x] ^ rol64(v, 40u) ^ rol64(v, 48u);
    }
    for (unsigned int x = 0; x < 8; x++) {
        uint64_t v = q[(x + 4u) & 7u];
        t[x] = q[x] ^ rol64(v, 16u) ^ rol64(v, 32u);
    }
    for (unsigned int x = 0; x < 8; x++) {
        uint64_t p_in = rol64(t[x], 32u);
        uint64_t e = p_out[x] ^ p_in;
        s->A[x] ^= e;
        s->A[8 + x] ^= e;
        s->A[16 + x] ^= e;
    }
}

/* chi_3 is an involution: chi_3^{-1} == chi_3 */
static inline void inv_chi_1536(ZuD1536_plain64_state *s)
{
    for (unsigned int x = 0; x < 8; x++) {
        uint64_t a0 = s->A[x];
        uint64_t a1 = s->A[8 + x];
        uint64_t a2 = s->A[16 + x];
        s->A[x]      = a0 ^ ((~a1) & a2);
        s->A[8 + x]  = a1 ^ ((~a2) & a0);
        s->A[16 + x] = a2 ^ ((~a0) & a1);
    }
}

static inline void inv_round_1536(ZuD1536_plain64_state *s, uint64_t rc)
{
    inv_rho_1536(s);
    inv_theta_1536(s);
    inv_rho_1536(s);
    inv_chi_1536(s);
    s->A[0] ^= rc;
}

static void inv_range_1536(ZuD1536_plain64_state *s, unsigned int first_r, unsigned int last_r_incl)
{
    for (int r = (int)last_r_incl; r >= (int)first_r; r--)
        inv_round_1536(s, RC1536[r]);
}

/* ---- Exact inverse steps for ZC-1280 ---- */

static inline void inv_rho_1280(ZuD1280_plain64_state *s)
{
    uint64_t t1[4], t2[4], t3[4], t4[4];
    for (unsigned int x = 0; x < 4; x++) {
        t1[x] = rol64(s->A[4 + ((x + 1u) & 3u)], 59u);
        t2[x] = rol64(s->A[8 + ((x + 3u) & 3u)], 40u);
        t3[x] = rol64(s->A[12 + x], 63u);
        t4[x] = rol64(s->A[16 + ((x + 2u) & 3u)], 61u);
    }
    for (unsigned int x = 0; x < 4; x++) {
        s->A[4 + x] = t1[x];
        s->A[8 + x] = t2[x];
        s->A[12 + x] = t3[x];
        s->A[16 + x] = t4[x];
    }
}

/* L(P)[x] = ROTL64(P[x-1], 5) ^ ROTL64(P[x-1], 14); L^64 = 0 over GF(2) */
static inline void inv_theta_1280(ZuD1280_plain64_state *s)
{
    uint64_t p_out[4], q[4], t[4];
    for (unsigned int x = 0; x < 4; x++)
        p_out[x] = q[x] = s->A[x] ^ s->A[4 + x] ^ s->A[8 + x] ^ s->A[12 + x] ^ s->A[16 + x];

    for (unsigned int x = 0; x < 4; x++) {
        uint64_t v = q[(x + 3u) & 3u];
        t[x] = q[x] ^ rol64(v, 5u) ^ rol64(v, 14u);
    }
    for (unsigned int x = 0; x < 4; x++) {
        uint64_t v = t[(x + 2u) & 3u];
        q[x] = t[x] ^ rol64(v, 10u) ^ rol64(v, 28u);
    }
    for (unsigned int x = 0; x < 4; x++)
        t[x] = q[x] ^ rol64(q[x], 20u) ^ rol64(q[x], 56u);
    for (unsigned int x = 0; x < 4; x++)
        q[x] = t[x] ^ rol64(t[x], 40u) ^ rol64(t[x], 48u);
    for (unsigned int x = 0; x < 4; x++)
        t[x] = q[x] ^ rol64(q[x], 16u) ^ rol64(q[x], 32u);
    for (unsigned int x = 0; x < 4; x++) {
        uint64_t p_in = rol64(t[x], 32u);
        uint64_t e = p_out[x] ^ p_in;
        s->A[x] ^= e;
        s->A[4 + x] ^= e;
        s->A[8 + x] ^= e;
        s->A[12 + x] ^= e;
        s->A[16 + x] ^= e;
    }
}

/* Exact bitsliced degree-3 inverse of 5-bit chi_5 */
static inline void inv_chi_1280(ZuD1280_plain64_state *s)
{
    for (unsigned int x = 0; x < 4; x++) {
        uint64_t y[5];
        for (unsigned int r = 0; r < 5; r++)
            y[r] = s->A[r * 4u + x];
        for (unsigned int r = 0; r < 5; r++) {
            uint64_t y1 = y[(r + 1u) % 5u];
            uint64_t y2 = y[(r + 2u) % 5u];
            uint64_t y3 = y[(r + 3u) % 5u];
            uint64_t y4 = y[(r + 4u) % 5u];
            s->A[r * 4u + x] = y[r] ^ ((~y1) & (y2 ^ ((~y3) & y4)));
        }
    }
}

static inline void inv_round_1280(ZuD1280_plain64_state *s, uint64_t rc)
{
    inv_rho_1280(s);
    inv_theta_1280(s);
    inv_rho_1280(s);
    inv_chi_1280(s);
    s->A[0] ^= rc;
}

static void inv_range_1280(ZuD1280_plain64_state *s, unsigned int first_r, unsigned int last_r_incl)
{
    for (int r = (int)last_r_incl; r >= (int)first_r; r--)
        inv_round_1280(s, RC1280[r]);
}

/* ---- ANF degree computation via Mobius transform ---- */

static unsigned int popcnt_u32(unsigned int x)
{
    unsigned int c = 0;
    while (x) { c += x & 1u; x >>= 1; }
    return c;
}

static void compute_anf_degrees(const unsigned int *lut, unsigned int nbits, unsigned int *degs)
{
    unsigned int N = 1u << nbits;
    unsigned int f[32];
    for (unsigned int b = 0; b < nbits; b++) {
        for (unsigned int v = 0; v < N; v++)
            f[v] = (lut[v] >> b) & 1u;
        for (unsigned int i = 0; i < nbits; i++) {
            unsigned int step = 1u << i;
            for (unsigned int j = 0; j < N; j += 2u * step)
                for (unsigned int k = 0; k < step; k++)
                    f[j + step + k] ^= f[j + k];
        }
        unsigned int maxd = 0;
        for (unsigned int m = 0; m < N; m++) {
            if (f[m]) {
                unsigned int w = popcnt_u32(m);
                if (w > maxd) maxd = w;
            }
        }
        degs[b] = maxd;
    }
}

static int count_nonzero_lanes(const uint64_t *a, unsigned int n)
{
    int nz = 0;
    for (unsigned int i = 0; i < n; i++)
        if (a[i] != 0ULL) nz++;
    return nz;
}

/* ---- Check 1: chi_3 and chi_5 ANF degrees from unmodified 1-round code ---- */

static int check_chi_anf(void)
{
    static const unsigned int expected_chi3[8] = {0, 3, 6, 1, 5, 4, 2, 7};
    unsigned int chi3[8], inv3[8], fwd3[3], invd3[3];
    unsigned int chi5[32], inv5[32], fwd5[5], invd5[5];

    for (unsigned int v = 0; v < 8; v++) {
        ZuD1536_plain64_state s;
        memset(&s, 0, sizeof(s));
        s.A[0]  = ZUD1536_rc1 ^ (uint64_t)(v & 1u);
        s.A[8]  = (uint64_t)((v >> 1) & 1u);
        s.A[16] = (uint64_t)((v >> 2) & 1u);
        ZuD1536_plain_Permute_Nrounds(&s, 1);
        inv_rho_1536(&s);
        inv_theta_1536(&s);
        inv_rho_1536(&s);
        unsigned int y = (unsigned int)((s.A[0] & 1ULL) | ((s.A[8] & 1ULL) << 1) | ((s.A[16] & 1ULL) << 2));
        s.A[0] &= ~1ULL; s.A[8] &= ~1ULL; s.A[16] &= ~1ULL;
        if (count_nonzero_lanes(s.A, 24) != 0) {
            fprintf(stderr, "FAIL: ZC-1536 1-round chi extraction leaked outside column 0\n");
            return 1;
        }
        chi3[v] = y;
        unsigned int a0 = v & 1u, a1 = (v >> 1) & 1u, a2 = (v >> 2) & 1u;
        unsigned int par = (a0 ^ ((1u ^ a1) & a2)) |
                           ((a1 ^ ((1u ^ a2) & a0)) << 1) |
                           ((a2 ^ ((1u ^ a0) & a1)) << 2);
        if (y != expected_chi3[v] || y != par) {
            fprintf(stderr, "FAIL: chi_3(%u)=%u != expected %u / parallel %u\n",
                    v, y, expected_chi3[v], par);
            return 1;
        }
    }
    for (unsigned int v = 0; v < 8; v++) {
        if (chi3[chi3[v]] != v) {
            fprintf(stderr, "FAIL: chi_3 is not an involution at %u\n", v);
            return 1;
        }
        inv3[chi3[v]] = v;
    }
    compute_anf_degrees(chi3, 3, fwd3);
    compute_anf_degrees(inv3, 3, invd3);
    if (fwd3[0] != 2 || fwd3[1] != 2 || fwd3[2] != 2 ||
        invd3[0] != 2 || invd3[1] != 2 || invd3[2] != 2) {
        fprintf(stderr, "FAIL: unexpected chi_3 ANF degrees\n");
        return 1;
    }

    int seen5[32] = {0};
    int inv5_is_involution = 1;
    for (unsigned int v = 0; v < 32; v++) {
        ZuD1280_plain64_state s;
        memset(&s, 0, sizeof(s));
        s.A[0] = ZUD1280_rc1 ^ (uint64_t)(v & 1u);
        for (unsigned int r = 1; r < 5; r++)
            s.A[r * 4u] = (uint64_t)((v >> r) & 1u);
        ZuD1280_plain_Permute_Nrounds(&s, 1);
        inv_rho_1280(&s);
        inv_theta_1280(&s);
        inv_rho_1280(&s);
        unsigned int y = 0;
        for (unsigned int r = 0; r < 5; r++) {
            y |= (unsigned int)((s.A[r * 4u] & 1ULL) << r);
            s.A[r * 4u] &= ~1ULL;
        }
        if (count_nonzero_lanes(s.A, 20) != 0) {
            fprintf(stderr, "FAIL: ZC-1280 1-round chi extraction leaked outside column 0\n");
            return 1;
        }
        chi5[v] = y;
        seen5[y]++;
        inv5[y] = v;
    }
    for (unsigned int v = 0; v < 32; v++) {
        if (seen5[v] != 1) {
            fprintf(stderr, "FAIL: chi_5 not bijective\n");
            return 1;
        }
        if (chi5[chi5[v]] != v) inv5_is_involution = 0;
    }
    if (inv5_is_involution) {
        fprintf(stderr, "FAIL: chi_5 unexpectedly involutive\n");
        return 1;
    }
    compute_anf_degrees(chi5, 5, fwd5);
    compute_anf_degrees(inv5, 5, invd5);
    for (unsigned int r = 0; r < 5; r++) {
        if (fwd5[r] != 2 || invd5[r] != 3) {
            fprintf(stderr, "FAIL: unexpected chi_5 ANF degree at bit %u\n", r);
            return 1;
        }
    }

    printf("chi_3 (ZC-1536): LUT=[0,3,6,1,5,4,2,7] seq==par=yes involution=yes fwd_deg=[%u,%u,%u] inv_deg=[%u,%u,%u]\n",
           fwd3[0], fwd3[1], fwd3[2], invd3[0], invd3[1], invd3[2]);
    printf("chi_5 (ZC-1280): bijective=yes involution=no fwd_deg=[%u,%u,%u,%u,%u] inv_deg=[%u,%u,%u,%u,%u]\n",
           fwd5[0], fwd5[1], fwd5[2], fwd5[3], fwd5[4],
           invd5[0], invd5[1], invd5[2], invd5[3], invd5[4]);
    return 0;
}

/* ---- Check 2: 256/256 12-round inverse consistency and 32bit equivalence ---- */

static int check_inverse_and_backends(void)
{
    for (int t = 0; t < 256; t++) {
        ZuD1536_plain64_state s0, sf, sb;
        ZuD1536_32_state s32;
        for (unsigned int i = 0; i < 24; i++) s0.A[i] = splitmix64();
        sf = s0;
        memcpy(&s32, &s0, sizeof(s0));
        ZuD1536_plain_Permute_12rounds(&sf);
        ZuD1536_32_Permute_12rounds(&s32);
        if (memcmp(&sf, &s32, sizeof(sf)) != 0) {
            fprintf(stderr, "FAIL: ZC-1536 plain vs 32bit mismatch at trial %d\n", t);
            return 1;
        }
        sb = sf;
        inv_range_1536(&sb, 0, 11);
        if (memcmp(&sb, &s0, sizeof(s0)) != 0) {
            fprintf(stderr, "FAIL: ZC-1536 inv(fwd(s)) mismatch at trial %d\n", t);
            return 1;
        }
        sb = s0;
        inv_range_1536(&sb, 0, 11);
        ZuD1536_plain_Permute_12rounds(&sb);
        if (memcmp(&sb, &s0, sizeof(s0)) != 0) {
            fprintf(stderr, "FAIL: ZC-1536 fwd(inv(s)) mismatch at trial %d\n", t);
            return 1;
        }
    }

    for (int t = 0; t < 256; t++) {
        ZuD1280_plain64_state s0, sf, sb;
        ZuD1280_32_state s32;
        for (unsigned int i = 0; i < 20; i++) s0.A[i] = splitmix64();
        sf = s0;
        memcpy(&s32, &s0, sizeof(s0));
        ZuD1280_plain_Permute_12rounds(&sf);
        ZuD1280_32_Permute_12rounds(&s32);
        if (memcmp(&sf, &s32, sizeof(sf)) != 0) {
            fprintf(stderr, "FAIL: ZC-1280 plain vs 32bit mismatch at trial %d\n", t);
            return 1;
        }
        sb = sf;
        inv_range_1280(&sb, 0, 11);
        if (memcmp(&sb, &s0, sizeof(s0)) != 0) {
            fprintf(stderr, "FAIL: ZC-1280 inv(fwd(s)) mismatch at trial %d\n", t);
            return 1;
        }
        sb = s0;
        inv_range_1280(&sb, 0, 11);
        ZuD1280_plain_Permute_12rounds(&sb);
        if (memcmp(&sb, &s0, sizeof(s0)) != 0) {
            fprintf(stderr, "FAIL: ZC-1280 fwd(inv(s)) mismatch at trial %d\n", t);
            return 1;
        }
    }

    printf("12-round inverse & plain-vs-32bit checks: ZC-1536 256/256 PASS, ZC-1280 256/256 PASS\n");
    return 0;
}

/* ---- Check 3: Live 8r (4b+4f) naive zero-sum vs dim=16 & ZC-1280 controls ---- */

static void run_8r_naive_1536(const ZuD1536_plain64_state *mid, unsigned int dim,
                              int *nz_in_out, int *nz_out_out)
{
    uint64_t sum_in[24] = {0}, sum_out[24] = {0};
    uint64_t n = 1ULL << dim;
    for (uint64_t v = 0; v < n; v++) {
        ZuD1536_plain64_state x = *mid;
        x.A[0] ^= v;
        /* Backward 4 rounds of last-8 slice (RC[4..7]) */
        inv_range_1536(&x, 4, 7);
        ZuD1536_plain64_state y = x;
        /* Forward all 8 rounds via unmodified candidate function (RC[4..11]) */
        ZuD1536_plain_Permute_Nrounds(&y, 8);
        for (unsigned int i = 0; i < 24; i++) {
            sum_in[i]  ^= x.A[i];
            sum_out[i] ^= y.A[i];
        }
    }
    *nz_in_out  = count_nonzero_lanes(sum_in, 24);
    *nz_out_out = count_nonzero_lanes(sum_out, 24);
}

static void run_8r_naive_1280(const ZuD1280_plain64_state *mid, unsigned int dim,
                              int *nz_in_out, int *nz_out_out)
{
    uint64_t sum_in[20] = {0}, sum_out[20] = {0};
    uint64_t n = 1ULL << dim;
    for (uint64_t v = 0; v < n; v++) {
        ZuD1280_plain64_state x = *mid;
        x.A[0] ^= v;
        inv_range_1280(&x, 4, 7);
        ZuD1280_plain64_state y = x;
        ZuD1280_plain_Permute_Nrounds(&y, 8);
        for (unsigned int i = 0; i < 20; i++) {
            sum_in[i]  ^= x.A[i];
            sum_out[i] ^= y.A[i];
        }
    }
    *nz_in_out  = count_nonzero_lanes(sum_in, 20);
    *nz_out_out = count_nonzero_lanes(sum_out, 20);
}

/* ---- Check 4: Live 10r (5b+5f) ZC-1536 CP-kernel linear-middle zero-sum ---- */

static void run_10r_cpkernel_1536(const ZuD1536_plain64_state *w_base, unsigned int dim,
                                  int *nz_in_out, int *nz_out_out)
{
    uint64_t sum_in[24] = {0}, sum_out[24] = {0};
    uint64_t n = 1ULL << dim;
    for (uint64_t v = 0; v < n; v++) {
        /* W sits between rho_1 and theta of round index 6 (5th round of last-10 slice RC[2..11]).
         * Varying W_0[0] == W_2[0] on even lane x=0 keeps theta parity constant and puts active
         * bits in disjoint columns at both chi_6^-1 (x=0 vs x=3) and chi_7 (x=0 vs x=5).
         */
        ZuD1536_plain64_state x = *w_base;
        x.A[0]  ^= v;
        x.A[16] ^= v;
        inv_rho_1536(&x);
        inv_chi_1536(&x);
        x.A[0] ^= RC1536[6];
        inv_range_1536(&x, 2, 5);

        ZuD1536_plain64_state y = x;
        ZuD1536_plain_Permute_Nrounds(&y, 10);
        for (unsigned int i = 0; i < 24; i++) {
            sum_in[i]  ^= x.A[i];
            sum_out[i] ^= y.A[i];
        }
    }
    *nz_in_out  = count_nonzero_lanes(sum_in, 24);
    *nz_out_out = count_nonzero_lanes(sum_out, 24);
}

/* ---- Check 5: Live 8r (3b+5f) ZC-1280 CP-kernel linear-middle zero-sum ---- */

static void run_8r_cpkernel_1280(const ZuD1280_plain64_state *w_base, unsigned int dim,
                                 int *nz_in_out, int *nz_out_out)
{
    uint64_t sum_in[20] = {0}, sum_out[20] = {0};
    uint64_t n = 1ULL << dim;
    for (uint64_t v = 0; v < n; v++) {
        /* W sits between rho_1 and theta of round index 6 (3rd round of last-8 slice RC[4..11]).
         * Varying W_0[0] == W_1[0] on even lane x=0 keeps theta parity constant and puts active
         * bits in disjoint columns at chi_6^-1 (x=0 vs x=3) and chi_7 (x=0 vs x=1).
         */
        ZuD1280_plain64_state x = *w_base;
        x.A[0] ^= v;
        x.A[4] ^= v;
        inv_rho_1280(&x);
        inv_chi_1280(&x);
        x.A[0] ^= RC1280[6];
        inv_range_1280(&x, 4, 5);

        ZuD1280_plain64_state y = x;
        ZuD1280_plain_Permute_Nrounds(&y, 8);
        for (unsigned int i = 0; i < 20; i++) {
            sum_in[i]  ^= x.A[i];
            sum_out[i] ^= y.A[i];
        }
    }
    *nz_in_out  = count_nonzero_lanes(sum_in, 20);
    *nz_out_out = count_nonzero_lanes(sum_out, 20);
}

int main(void)
{
    if (check_chi_anf() != 0) return 1;
    if (check_inverse_and_backends() != 0) return 1;

    /* Check 3: 8r (4b+4f) naive zero-sum */
    ZuD1536_plain64_state m1536;
    ZuD1280_plain64_state m1280;
    for (unsigned int i = 0; i < 24; i++) m1536.A[i] = splitmix64();
    for (unsigned int i = 0; i < 20; i++) m1280.A[i] = splitmix64();

    int nz_in, nz_out;
    run_8r_naive_1536(&m1536, 17, &nz_in, &nz_out);
    printf("8r (4b+4f) naive ZC-1536 dim=17: nz_in=%d/24 nz_out=%d/24\n", nz_in, nz_out);
    if (nz_in != 0 || nz_out != 0) {
        fprintf(stderr, "FAIL: 8r ZC-1536 dim=17 did not zero-sum\n");
        return 1;
    }

    run_8r_naive_1536(&m1536, 16, &nz_in, &nz_out);
    printf("8r (4b+4f) naive ZC-1536 dim=16 (tight ctrl): nz_in=%d/24 nz_out=%d/24\n", nz_in, nz_out);
    if (nz_in == 0) {
        fprintf(stderr, "FAIL: 8r ZC-1536 dim=16 control unexpectedly zero-summed\n");
        return 1;
    }

    run_8r_naive_1280(&m1280, 17, &nz_in, &nz_out);
    printf("8r (4b+4f) naive ZC-1280 dim=17 (inv_deg=3 ctrl): nz_in=%d/20 nz_out=%d/20\n", nz_in, nz_out);
    if (nz_in == 0 || nz_out != 0) {
        fprintf(stderr, "FAIL: 8r ZC-1280 dim=17 control did not show inv_deg>16, fwd_deg<=16\n");
        return 1;
    }

    /* Check 4: 10r (5b+5f) CP-kernel linear-middle on ZC-1536 across 3 seeds */
    for (int seed = 0; seed < 3; seed++) {
        ZuD1536_plain64_state w;
        for (unsigned int i = 0; i < 24; i++) w.A[i] = splitmix64();

        run_10r_cpkernel_1536(&w, 17, &nz_in, &nz_out);
        printf("10r (5b+5f) CP-kernel ZC-1536 seed=%d dim=17: nz_in=%d/24 nz_out=%d/24\n",
               seed, nz_in, nz_out);
        if (nz_in != 0 || nz_out != 0) {
            fprintf(stderr, "FAIL: 10r CP-kernel ZC-1536 seed=%d dim=17 failed\n", seed);
            return 1;
        }

        run_10r_cpkernel_1536(&w, 16, &nz_in, &nz_out);
        printf("10r (5b+5f) CP-kernel ZC-1536 seed=%d dim=16 (tight ctrl): nz_in=%d/24 nz_out=%d/24\n",
               seed, nz_in, nz_out);
        if (nz_in == 0) {
            fprintf(stderr, "FAIL: 10r CP-kernel ZC-1536 seed=%d dim=16 control unexpectedly zero-summed\n", seed);
            return 1;
        }
    }

    /* Check 5: 8r (3b+5f) CP-kernel linear-middle on ZC-1280 */
    ZuD1280_plain64_state w1280;
    for (unsigned int i = 0; i < 20; i++) w1280.A[i] = splitmix64();

    run_8r_cpkernel_1280(&w1280, 17, &nz_in, &nz_out);
    printf("8r (3b+5f) CP-kernel ZC-1280 dim=17: nz_in=%d/20 nz_out=%d/20\n", nz_in, nz_out);
    if (nz_in != 0 || nz_out != 0) {
        fprintf(stderr, "FAIL: 8r CP-kernel ZC-1280 dim=17 failed\n");
        return 1;
    }

    run_8r_cpkernel_1280(&w1280, 16, &nz_in, &nz_out);
    printf("8r (3b+5f) CP-kernel ZC-1280 dim=16 (tight ctrl): nz_in=%d/20 nz_out=%d/20\n", nz_in, nz_out);
    if (nz_in != 0 || nz_out == 0) {
        fprintf(stderr, "FAIL: 8r CP-kernel ZC-1280 dim=16 control unexpected\n");
        return 1;
    }

    return 0;
}
EOF

"$CC" -O2 -w -I"$LIB/common" -c "$P1536" -o "$tmp/p1536.o"
"$CC" -O2 -w -I"$LIB/common" -c "$P1280" -o "$tmp/p1280.o"
"$CC" -O2 -w -I"$LIB/common" -c "$B1536" -o "$tmp/b1536.o"
"$CC" -O2 -w -I"$LIB/common" -c "$B1280" -o "$tmp/b1280.o"
"$CC" -O2 -std=c99 -Wall -Wextra \
    -I"$LIB/common" \
    -I"$LIB/low/ZuD-1536" -I"$LIB/low/ZuD-1536/plain" -I"$LIB/low/ZuD-1536/32bit" \
    -I"$LIB/low/ZuD-1280" -I"$LIB/low/ZuD-1280/plain" -I"$LIB/low/ZuD-1280/32bit" \
    "$tmp/witness.c" "$tmp/p1536.o" "$tmp/p1280.o" "$tmp/b1536.o" "$tmp/b1280.o" \
    -o "$tmp/witness"

"$tmp/witness"

# Optional host-gated AVX2 C and AVX2 .S backend equivalence check (256/256)
if [ -f "$A1536C" ] && [ -f "$A1280C" ] && [ -f "$A1536S" ] && [ -f "$A1280S" ]; then
    cat > "$tmp/avx2_probe.c" <<'EOF'
#include <immintrin.h>
int main(void) {
    __m256i v = _mm256_set1_epi64x(1);
    return (int)_mm256_extract_epi64(v, 0) != 1;
}
EOF
    if "$CC" -O2 -mavx2 "$tmp/avx2_probe.c" -o "$tmp/avx2_probe" 2>/dev/null &&
       "$tmp/avx2_probe" 2>/dev/null; then
        cat > "$tmp/avx2_eq.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "ZuD1536.h"
#include "ZuD1536-plain.h"
#include "ZuD1536-AVX2.h"
#ifndef READ64_UNALIGNED
#define READ64_UNALIGNED READ64_UNALIGNED
#endif
#ifndef WRITE64_UNALIGNED
#define WRITE64_UNALIGNED WRITE64_UNALIGNED
#endif
#include "ZuD1280.h"
#include "ZuD1280-plain.h"
#include "ZuD1280-AVX2.h"

static uint64_t rng = 0x5a43415658323236ULL;
static uint64_t next64(void) {
    uint64_t z = (rng += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

int main(int argc, char **argv) {
    const char *tag = (argc > 1) ? argv[1] : "AVX2";
    for (int t = 0; t < 256; t++) {
        ZuD1536_plain64_state p;
        ZuD1536_avx2_state a __attribute__((aligned(32)));
        for (unsigned int i = 0; i < 24; i++) p.A[i] = a.A[i] = next64();
        ZuD1536_plain_Permute_12rounds(&p);
        ZuD1536_avx2_Permute_12rounds(&a);
        if (memcmp(p.A, a.A, sizeof(p.A)) != 0) {
            fprintf(stderr, "FAIL: ZC-1536 plain vs %s mismatch at trial %d\n", tag, t);
            return 1;
        }
    }
    for (int t = 0; t < 256; t++) {
        ZuD1280_plain64_state p;
        ZuD1280_avx2_state a __attribute__((aligned(32)));
        for (unsigned int i = 0; i < 20; i++) p.A[i] = a.A[i] = next64();
        ZuD1280_plain_Permute_12rounds(&p);
        ZuD1280_avx2_Permute_12rounds(&a);
        if (memcmp(p.A, a.A, sizeof(p.A)) != 0) {
            fprintf(stderr, "FAIL: ZC-1280 plain vs %s mismatch at trial %d\n", tag, t);
            return 1;
        }
    }
    printf("12-round plain-vs-%s equivalence: ZC-1536 256/256 PASS, ZC-1280 256/256 PASS\n", tag);
    return 0;
}
EOF
        "$CC" -O2 -mavx2 -w -I"$LIB/common" -c "$A1536C" -o "$tmp/a1536c.o"
        "$CC" -O2 -mavx2 -w -I"$LIB/common" -c "$A1280C" -o "$tmp/a1280c.o"
        "$CC" -O2 -mavx2 -std=c99 -Wall -Wextra \
            -I"$LIB/common" \
            -I"$LIB/low/ZuD-1536" -I"$LIB/low/ZuD-1536/plain" -I"$LIB/low/ZuD-1536/AVX2" \
            -I"$LIB/low/ZuD-1280" -I"$LIB/low/ZuD-1280/plain" -I"$LIB/low/ZuD-1280/AVX2" \
            "$tmp/avx2_eq.c" "$tmp/p1536.o" "$tmp/p1280.o" "$tmp/a1536c.o" "$tmp/a1280c.o" \
            -o "$tmp/avx2_c"
        "$tmp/avx2_c" "AVX2.c"

        "$CC" -O2 -mavx2 -c "$A1536S" -o "$tmp/a1536s.o"
        "$CC" -O2 -mavx2 -c "$A1280S" -o "$tmp/a1280s.o"
        "$CC" -O2 -mavx2 -std=c99 -Wall -Wextra \
            -I"$LIB/common" \
            -I"$LIB/low/ZuD-1536" -I"$LIB/low/ZuD-1536/plain" -I"$LIB/low/ZuD-1536/AVX2" \
            -I"$LIB/low/ZuD-1280" -I"$LIB/low/ZuD-1280/plain" -I"$LIB/low/ZuD-1280/AVX2" \
            "$tmp/avx2_eq.c" "$tmp/p1536.o" "$tmp/p1280.o" "$tmp/a1536s.o" "$tmp/a1280s.o" \
            -o "$tmp/avx2_s"
        "$tmp/avx2_s" "AVX2.S"
    fi
fi

echo "CONFIRMED $ID: ZC-1536 chi_3 is a quadratic involution (fwd_deg=2, inv_deg=2 vs ZC-1280 chi_5 inv_deg=3); live 8r naive and 10r/8r CP-kernel zero-sum tests and 256/256 12r inverse/backend checks pass, supporting analytical 12r ZC-1536 bounds of 2^65 full / 2^64 bwd-only (naive 6b+6f) and 2^33 full / 2^32 bwd-only (CP-kernel 6b+6f) vs spec 2^242.74"
exit 0
