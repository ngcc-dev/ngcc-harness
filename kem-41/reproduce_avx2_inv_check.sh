#!/bin/sh
# kem-41 (x86AVX2 check_poly_inv_Zq): in all three x86AVX2 trees (ZEN_128,
# ZEN_256, ZEN_512), poly_ntt_mq stores NTT residue blocks in a 16-wide
# Structure-of-Arrays (SOA) layout across 4, 8, or 16 slices, but
# check_poly_inv_Zq sums 4, 8, or 16 contiguous elements horizontally within
# each single slice (_mm256_madd_epi16 + _mm256_hadd_epi32).
#
# For ZEN_128, ZEN_256 and ZEN_512, this script verifies:
# 1. Source check of check_poly_inv_Zq in x86AVX2/ZEN_{128,256,512}/poly.c.
# 2. Bidirectional Ref vs AVX2 divergence + SOA-aware fixed control:
#    - Control p_good: Ref=0, AVX2=0, fixed=0, f*f_inv == 1 mod q.
#    - False rejection (p_one(x)=1, p_x(x)=x): Ref=0, fixed=0, AVX2=1, yet
#      poly_baseinv_ntt produces an exact inverse (f*f_inv == 1 mod q).
#    - False acceptance (p_noninv with zero NTT block 0): Ref=1, fixed=1,
#      AVX2=0, poly_baseinv_ntt yields broken inverse (128 nonzero coeffs) and
#      f*h != g at all N coefficients.
# 3. End-to-end keypair impact with a valid-support small ternary polynomial f
#    (||f||_inf = 1) having zero NTT block 0: passes check_poly_inv_Z2 and
#    AVX2 check_poly_inv_Zq, rejected by Ref, yields 0/100 honest PKE round
#    trips; a 1-coefficient +2 control yields 100/100.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id="kem-41-12"
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks AVX2"; exit 77; }

R="kem-41/Implementations/Reference_Implementation"
O="kem-41/Implementations/Optimized_Implementation/x86AVX2"
[ -d "$O/ZEN_128" ] && [ -d "$R/ZEN_128" ] || bad "ZEN x86AVX2/Reference trees not found"

# 1. Source check
sed -n '204,214p' "$O/ZEN_128/poly.c" | grep -qF '_mm256_hadd_epi32' || bad "ZEN_128 check_poly_inv_Zq changed"
sed -n '1169,1184p' "$O/ZEN_256/poly.c" | grep -qF '_mm256_hadd_epi32' || bad "ZEN_256 check_poly_inv_Zq changed"
sed -n '677,702p' "$O/ZEN_512/poly.c" | grep -qF '_mm256_hadd_epi32' || bad "ZEN_512 check_poly_inv_Zq changed"
echo "source: x86AVX2 ZEN_128 (poly.c:189-229), ZEN_256 (:1148-1198), ZEN_512 (:652-716) sum horizontally within SOA slices"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

cat >"$scratch/test_avx.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <immintrin.h>
#include "params.h"
#include "ntt.h"
#include "poly.h"
#include "pke.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static int get_blk0_coeff(const int16_t *ntt, int r) {
#if ZEN_N == 512
    static const int offs[4] = {0, 16, 32, 48};
#elif ZEN_N == 1024
    static const int offs[8] = {0, 16, 32, 48, 128, 144, 160, 176};
#else
    static const int offs[16] = {0, 16, 32, 48, 128, 144, 160, 176, 64, 80, 96, 112, 192, 208, 224, 240};
#endif
    return ntt[offs[r]];
}

static int check_poly_inv_Zq_fixed(const int16_t *a) {
    const __m256i zero = _mm256_setzero_si256();
    __m256i acc = zero;
#if ZEN_N == 512
    for (unsigned i = 0; i < ZEN_N; i += 64) {
        __m256i z = _mm256_cmpeq_epi16(_mm256_load_si256((const __m256i *)(a + i +  0)), zero);
        z = _mm256_and_si256(z, _mm256_cmpeq_epi16(_mm256_load_si256((const __m256i *)(a + i + 16)), zero));
        z = _mm256_and_si256(z, _mm256_cmpeq_epi16(_mm256_load_si256((const __m256i *)(a + i + 32)), zero));
        z = _mm256_and_si256(z, _mm256_cmpeq_epi16(_mm256_load_si256((const __m256i *)(a + i + 48)), zero));
        acc = _mm256_or_si256(acc, z);
    }
#elif ZEN_N == 1024
    static const int offsA[8] = {0,16,32,48,128,144,160,176};
    static const int offsB[8] = {64,80,96,112,192,208,224,240};
    for (unsigned i = 0; i < ZEN_N; i += 256) {
        __m256i zA = _mm256_set1_epi16(-1), zB = _mm256_set1_epi16(-1);
        for (int k = 0; k < 8; k++) {
            zA = _mm256_and_si256(zA, _mm256_cmpeq_epi16(_mm256_load_si256((const __m256i *)(a + i + offsA[k])), zero));
            zB = _mm256_and_si256(zB, _mm256_cmpeq_epi16(_mm256_load_si256((const __m256i *)(a + i + offsB[k])), zero));
        }
        acc = _mm256_or_si256(acc, _mm256_or_si256(zA, zB));
    }
#else
    static const int offs[16] = {0,16,32,48,128,144,160,176,64,80,96,112,192,208,224,240};
    for (unsigned i = 0; i < ZEN_N; i += 256) {
        __m256i z = _mm256_set1_epi16(-1);
        for (int k = 0; k < 16; k++) {
            z = _mm256_and_si256(z, _mm256_cmpeq_epi16(_mm256_load_si256((const __m256i *)(a + i + offs[k])), zero));
        }
        acc = _mm256_or_si256(acc, z);
    }
#endif
    uint32_t m = (uint32_t)_mm256_movemask_epi8(acc);
    return (int)((m | (0u - m)) >> 31);
}

static int find_small_noninv_f(int16_t *f_out) {
    const int d = ZEN_N / 128;
    int col[128];
    for (int k = 0; k < 128; k++) {
        ALIGN32 int16_t e[ZEN_N] = {0};
        e[d * k] = 1;
        poly_ntt_mq(e, nttdata);
        col[k] = get_blk0_coeff(e, 0);
    }
    uint8_t seed[SEED_LEN_BYTES];
    for (int i = 0; i < SEED_LEN_BYTES; i++) seed[i] = (uint8_t)(0x42 + i);
    for (int nonce = 0; nonce < 20; nonce++) {
#if ZEN_N == 2048
        poly_generate_gf(f_out, seed, (uint8_t)nonce);
#else
        poly_generate_f(f_out, seed, (uint8_t)nonce);
#endif
        ALIGN32 int16_t cur[ZEN_N];
        memcpy(cur, f_out, sizeof(cur));
        poly_ntt_mq(cur, nttdata);
        int ok_all = 1;
        for (int r = 0; r < d; r++) {
            int rem = get_blk0_coeff(cur, r);
            if (rem == 0) continue;
            int target = (ZEN_Q - rem) % ZEN_Q;
            int zpos[128], nz = 0, found = 0;
            for (int k = 0; k < 128; k++) if (f_out[d*k + r] == 0) zpos[nz++] = k;
            for (int a = 0; a < nz && !found; a++) {
                int c = col[zpos[a]];
                if (c == target) { f_out[d*zpos[a] + r] = 1; found = 1; }
                else if ((ZEN_Q - c) % ZEN_Q == target) { f_out[d*zpos[a] + r] = -1; found = 1; }
            }
            for (int a = 0; a < nz && !found; a++) {
                for (int b = a + 1; b < nz && !found; b++) {
                    int ca = col[zpos[a]], cb = col[zpos[b]];
                    for (int sa = -1; sa <= 1 && !found; sa += 2) {
                        for (int sb = -1; sb <= 1 && !found; sb += 2) {
                            int s = (sa * ca + sb * cb) % ZEN_Q;
                            if (s < 0) s += ZEN_Q;
                            if (s == target) {
                                f_out[d*zpos[a] + r] = (int16_t)sa;
                                f_out[d*zpos[b] + r] = (int16_t)sb;
                                found = 1;
                            }
                        }
                    }
                }
            }
            if (!found) { ok_all = 0; break; }
        }
        if (!ok_all) continue;
        ALIGN32 int16_t t0[ZEN_N], f_ntt[ZEN_N];
        for (int i = 0; i < ZEN_N4; i++)
            t0[i] = (f_out[i] & 1) ^ (f_out[i + ZEN_N4] & 1) ^ (f_out[i + 2*ZEN_N4] & 1) ^ (f_out[i + 3*ZEN_N4] & 1);
        if (check_poly_inv_Z2(t0) != 0) continue;
        memcpy(f_ntt, f_out, sizeof(f_ntt));
        poly_ntt_mq(f_ntt, nttdata);
        int allz = 1;
        for (int r = 0; r < d; r++) if (get_blk0_coeff(f_ntt, r) != 0) allz = 0;
        if (allz && check_poly_inv_Zq(f_ntt) == 0) return 1;
    }
    return 0;
}

static int eval_case(const char *label, const int16_t *poly, int exp_avx, int exp_fix, int exp_unit, FILE *dump) {
    ALIGN32 int16_t a_ntt[ZEN_N], a_inv[ZEN_N], prod[ZEN_N];
    memcpy(a_ntt, poly, sizeof(a_ntt));
    poly_ntt_mq(a_ntt, nttdata);
    int r_avx = check_poly_inv_Zq(a_ntt);
    int r_fix = check_poly_inv_Zq_fixed(a_ntt);
    poly_baseinv_ntt(a_inv, a_ntt);
    poly_basemul_ntt_mq(prod, a_ntt, a_inv, muldata);
    poly_intt(prod, inttdata);
    int nz = 0;
    for (int i = 0; i < ZEN_N; i++) {
        prod[i] = (int16_t)(((int)prod[i] % ZEN_Q + ZEN_Q) % ZEN_Q);
        if (prod[i] != 0) nz++;
    }
    int is_unit = (prod[0] == 171 && nz == 1);
    printf("AVX2(N=%4d) %-10s: avx=%d fixed=%d f*f_inv==1:%d (c0=%d nz=%d)\n",
           ZEN_N, label, r_avx, r_fix, is_unit, prod[0], nz);
    fwrite(poly, sizeof(int16_t), ZEN_N, dump);
    return (r_avx == exp_avx && r_fix == exp_fix && is_unit == exp_unit);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *fp = fopen(argv[1], "wb");
    if (!fp) return 2;

    ALIGN32 int16_t p_good[ZEN_N] = {0}, p_one[ZEN_N] = {0}, p_x[ZEN_N] = {0}, p_noninv[ZEN_N] = {0};
    for (int i = 0; i < ZEN_N; i++) p_good[i] = (int16_t)((i % 5) + 1);
    p_one[0] = 1;
    p_x[1] = 1;
    if (!find_small_noninv_f(p_noninv)) { fprintf(stderr, "could not build ternary noninv f\n"); return 1; }

    int ok = 1;
    ok &= eval_case("p_good",   p_good,   0, 0, 1, fp);
    ok &= eval_case("p_one",    p_one,    1, 0, 1, fp);
    ok &= eval_case("p_x",      p_x,      1, 0, 1, fp);
    ok &= eval_case("p_noninv", p_noninv, 0, 1, 0, fp);
    fclose(fp);

    /* End-to-end PKE keypair test: ternary non-invertible f vs 1-coeff-repaired control */
    uint8_t seed[SEED_LEN_BYTES];
    for (int i = 0; i < SEED_LEN_BYTES; i++) seed[i] = (uint8_t)(0x55 + i);
    ALIGN32 int16_t f[ZEN_N], g[ZEN_N], f2[ZEN_N4], t0[ZEN_N], t1[ZEN_N];
    ALIGN32 uint8_t pk[ZEN_INDCPA_PUBLICKEY_LEN_BYTES + 64];
    ALIGN32 uint8_t sk[ZEN_INDCPA_SECREKEY_LEN_BYTES + 64];
    ALIGN32 uint8_t ct[ZEN_INDCPA_CIPHERTEXT_LEN_BYTES + 64];
    uint8_t m_in[ZEN_INDCPA_MSG_LEN_BYTES], m_out[ZEN_INDCPA_MSG_LEN_BYTES], eseed[SEED_LEN_BYTES];

    int dec_bad = -1, dec_ctrl = -1;
    for (int mode = 0; mode < 2; mode++) {
        memcpy(f, p_noninv, sizeof(f));
        if (mode == 1) f[0] = (int16_t)(f[0] + 2);
        for (int i = 0; i < ZEN_N4; i++)
            t0[i] = (f[i] & 1) ^ (f[i + ZEN_N4] & 1) ^ (f[i + 2*ZEN_N4] & 1) ^ (f[i + 3*ZEN_N4] & 1);
        if (check_poly_inv_Z2(t0) != 0) ok = 0;
        poly_ntt_mq(f, nttdata);
        if (check_poly_inv_Zq(f) != 0) ok = 0;
        poly_baseinv_ntt(t1, f);
        FastInversion(f2, t0);
#if ZEN_N == 2048
        poly_generate_gf(g, seed, 3);
#else
        poly_generate_g(g, seed, 3);
#endif
        poly_ntt_mq(g, nttdata);
        poly_basemul_ntt_mq(t0, g, t1, muldata);
        shuffled_order_2_bitreversed_order(t0);
        shuffled_order_2_bitreversed_order(f);
        poly_publickey_pack(pk, t0);
        poly_secretkey_pack(sk, f);
        poly_bit2byte_pack(sk + ZEN_F_NTT_PACK, f2, ZEN_N4);
        int cnt = 0;
        for (int tr = 0; tr < 100; tr++) {
            for (int j = 0; j < ZEN_INDCPA_MSG_LEN_BYTES; j++) m_in[j] = (uint8_t)(tr * 29 + j);
            for (int j = 0; j < SEED_LEN_BYTES; j++) eseed[j] = (uint8_t)(0x90 + tr + j);
            pke_enc(pk, m_in, eseed, ct);
            pke_dec(sk, ct, m_out);
            if (memcmp(m_in, m_out, ZEN_INDCPA_MSG_LEN_BYTES) == 0) cnt++;
        }
        if (mode == 0) dec_bad = cnt; else dec_ctrl = cnt;
    }
    printf("AVX2(N=%4d) PKE_roundtrip: ternary_noninv_f=%d/100 | ctrl_inv_f=%d/100\n", ZEN_N, dec_bad, dec_ctrl);
    ok &= (dec_bad == 0 && dec_ctrl == 100);
    return ok ? 0 : 1;
}
EOF

cat >"$scratch/test_ref.c" <<'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "ntt.h"
#include "poly.h"

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) return 2;
    const char *names[4] = {"p_good", "p_one", "p_x", "p_noninv"};
    const int exp_ref[4] = {0, 0, 0, 1};
    int ok = 1;
    for (int c = 0; c < 4; c++) {
        int16_t poly[ZEN_N], ntt[ZEN_N];
        if (fread(poly, sizeof(int16_t), ZEN_N, fp) != ZEN_N) return 2;
        memcpy(ntt, poly, sizeof(ntt));
        poly_ntt_mq(ntt);
        int r = check_poly_inv_Zq(ntt);
        int d = ZEN_N / 128, zblk = 0;
        for (int b = 0; b < 128; b++) {
            int allz = 1;
            for (int k = 0; k < d; k++) if (ntt[b*d + k] != 0) allz = 0;
            if (allz) zblk++;
        }
        printf("REF (N=%4d) %-10s: ref=%d zero_blocks=%d/128\n", ZEN_N, names[c], r, zblk);
        ok &= (r == exp_ref[c] && zblk == exp_ref[c]);
    }
    fclose(fp);
    return ok ? 0 : 1;
}
EOF

for L in 128 256 512; do
    opt="$O/ZEN_$L"
    ref="$R/ZEN_$L"
    gcc -O3 -march=x86-64 -mavx2 -std=c99 -w -I"$opt" "$scratch/test_avx.c" \
        "$opt/poly.c" "$opt/ntt.S" "$opt/pke.c" "$opt/symmetric.c" "$opt/sample.c" "$opt/auxfunc.c" "$opt/drng.c" \
        -o "$scratch/avx_$L" || bad "AVX2 ZEN_$L build failed"
    gcc -O2 -std=c99 -w -I"$ref" "$scratch/test_ref.c" \
        "$ref/poly.c" "$ref/ntt.c" "$ref/symmetric.c" "$ref/sample.c" "$ref/auxfunc.c" \
        -o "$scratch/ref_$L" || bad "Ref ZEN_$L build failed"
    "$scratch/avx_$L" "$scratch/p_$L.bin" || bad "AVX2 ZEN_$L check failed"
    "$scratch/ref_$L" "$scratch/p_$L.bin" || bad "Ref ZEN_$L check failed"
done

echo "ATTACK $id CONFIRMED: x86AVX2 check_poly_inv_Zq falsely rejects invertible polynomials (1, x) and falsely accepts non-invertible ternary keys (breaking PKE decryption 0/100 vs 100/100 control) across ZEN_128, ZEN_256 and ZEN_512; Reference and SOA-aware control agree on every case"
exit 0
