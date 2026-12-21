#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "symmetric.h"
#include "sample.h"
#include "poly.h"
#include "polyvec.h"
#include "packing.h"
#include "sign.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

#ifdef TEST_BIT256
void poly_sample_triangular_13bit(int32_t *out, const uint8_t *seed, uint16_t *nonce);

static void clean_unpack_13bit(int32_t *out, const uint8_t *buf) {
    const int half = 13 * BIT_N / 8;
    for (int i = 0; i < BIT_N / 8; i++) {
        const uint8_t *lo = buf + 13 * i;
        const uint8_t *hi = buf + half + 13 * i;
        for (int k = 0; k < 8; k++) {
            int bitpos = 13 * k, bp = bitpos / 8, sh = bitpos % 8;
            uint32_t wl = (uint32_t)lo[bp] | ((uint32_t)lo[bp + 1] << 8);
            uint32_t wh = (uint32_t)hi[bp] | ((uint32_t)hi[bp + 1] << 8);
            if (bp + 2 < 13) {
                wl |= (uint32_t)lo[bp + 2] << 16;
                wh |= (uint32_t)hi[bp + 2] << 16;
            }
            out[8 * i + k] = (int32_t)((wl >> sh) & 0x1FFFU) - (int32_t)((wh >> sh) & 0x1FFFU);
        }
    }
}

static void scalar_buggy_unpack_13bit(int32_t *out, const uint8_t *buf) {
    const int half = 13 * BIT_N / 8;
    for (int i = 0; i < BIT_N / 8; i++) {
        const uint8_t *lo = buf + 13 * i;
        const uint8_t *hi = buf + half + 13 * i;
        uint32_t a0 = ((uint32_t)lo[0] | ((uint32_t)lo[1] << 8) | ((uint32_t)lo[2] << 16)) & 0x1FFFU;
        uint32_t a1 = (((uint32_t)lo[2] >> 5) | ((uint32_t)lo[3] << 3) | ((uint32_t)lo[4] << 11)) & 0x1FFFU;
        uint32_t a2 = (((uint32_t)lo[4] >> 2) | ((uint32_t)lo[5] << 6)) & 0x1FFFU;
        uint32_t a3 = (((uint32_t)lo[5] >> 7) | ((uint32_t)lo[6] << 1) | ((uint32_t)lo[7] << 9)) & 0x1FFFU;
        uint32_t a4 = (((uint32_t)lo[7] >> 4) | ((uint32_t)lo[8] << 4)) & 0x1FFFU;
        uint32_t a5 = (((uint32_t)lo[8] >> 1) | ((uint32_t)lo[9] << 7)) & 0x1FFFU;
        uint32_t a6 = (((uint32_t)lo[9] >> 6) | ((uint32_t)lo[10] << 2) | ((uint32_t)lo[11] << 10)) & 0x1FFFU;
        uint32_t a7 = (((uint32_t)lo[11] >> 3) | ((uint32_t)lo[12] << 5)) & 0x1FFFU;
        uint32_t b0 = ((uint32_t)hi[0] | ((uint32_t)hi[1] << 8) | ((uint32_t)hi[2] << 16)) & 0x1FFFU;
        uint32_t b1 = (((uint32_t)hi[2] >> 5) | ((uint32_t)hi[3] << 3) | ((uint32_t)hi[4] << 11)) & 0x1FFFU;
        uint32_t b2 = (((uint32_t)hi[4] >> 2) | ((uint32_t)hi[5] << 6)) & 0x1FFFU;
        uint32_t b3 = (((uint32_t)hi[5] >> 7) | ((uint32_t)hi[6] << 1) | ((uint32_t)hi[7] << 9)) & 0x1FFFU;
        uint32_t b4 = (((uint32_t)hi[7] >> 4) | ((uint32_t)hi[8] << 4)) & 0x1FFFU;
        uint32_t b5 = (((uint32_t)hi[8] >> 1) | ((uint32_t)hi[9] << 7)) & 0x1FFFU;
        uint32_t b6 = (((uint32_t)hi[9] >> 6) | ((uint32_t)hi[10] << 2) | ((uint32_t)hi[11] << 10)) & 0x1FFFU;
        uint32_t b7 = (((uint32_t)hi[11] >> 3) | ((uint32_t)hi[12] << 5)) & 0x1FFFU;
        out[8*i+0] = (int32_t)a0 - (int32_t)b0; out[8*i+1] = (int32_t)a1 - (int32_t)b1;
        out[8*i+2] = (int32_t)a2 - (int32_t)b2; out[8*i+3] = (int32_t)a3 - (int32_t)b3;
        out[8*i+4] = (int32_t)a4 - (int32_t)b4; out[8*i+5] = (int32_t)a5 - (int32_t)b5;
        out[8*i+6] = (int32_t)a6 - (int32_t)b6; out[8*i+7] = (int32_t)a7 - (int32_t)b7;
    }
}
#endif

int main(void) {
#ifdef TEST_BIT256
    uint8_t seed[BIT_SEEDBYTES];
    for (int i = 0; i < BIT_SEEDBYTES; i++) seed[i] = (uint8_t)(0xA5 ^ (i * 7));

    int32_t coeffs[BIT_N];
    int32_t max_abs[8] = {0};
    long ge4096[8] = {0}, total_blk = 0, ov45 = 0, ov23 = 0;
    uint32_t fnv = 2166136261u;

    for (uint16_t k = 0; k < 500; k++) {
        uint16_t nonce = k;
        poly_sample_triangular_13bit(coeffs, seed, &nonce);
        for (int i = 0; i < BIT_N / 8; i++) {
            for (int l = 0; l < 8; l++) {
                int32_t v = coeffs[8*i+l];
                fnv = (fnv ^ (uint32_t)v) * 16777619u;
                int32_t av = v < 0 ? -v : v;
                if (av > max_abs[l]) max_abs[l] = av;
                if (av >= 4096) ge4096[l]++;
            }
            int32_t r45 = ((coeffs[8*i+4] - 32 * coeffs[8*i+5]) % 4096 + 4096) % 4096;
            if (r45 <= 31 || r45 >= 4065) ov45++;
            int32_t r23 = ((coeffs[8*i+2] - 32 * coeffs[8*i+3]) % 4096 + 4096) % 4096;
            if (r23 <= 31 || r23 >= 4065) ov23++;
            total_blk++;
        }
    }
    if (max_abs[4] > 4095 || ge4096[4] != 0 || ov45 != total_blk || ov23 > total_blk / 20) return 10;
    for (int l = 0; l < 8; l++) {
        if (l == 4) continue;
        if (max_abs[l] < 7500 || ge4096[l] < 7000) return 11;
    }

    /* Clean contiguous control + skipped bits [13..20] invariance test */
    uint8_t raw[2 * 13 * BIT_N / 8], raw2[2 * 13 * BIT_N / 8];
    int32_t clean_c[BIT_N], clean_f[BIT_N], bug_c[BIT_N], bug_f[BIT_N];
    long c_ge4096_4 = 0, c_ov45 = 0;
    int32_t c_max4 = 0;
    int skip_inv = 1, clean_sens = 0;
    for (int k = 0; k < 500; k++) {
        bit_xof256_nonce(raw, sizeof(raw), seed, BIT_SEEDBYTES, (uint16_t)k);
        clean_unpack_13bit(clean_c, raw);
        if (k == 0) {
            scalar_buggy_unpack_13bit(bug_c, raw);
            memcpy(raw2, raw, sizeof(raw));
            for (int i = 0; i < 2 * (BIT_N / 8); i++) {
                raw2[13 * i + 1] ^= 0xE0;
                raw2[13 * i + 2] ^= 0x1F;
            }
            scalar_buggy_unpack_13bit(bug_f, raw2);
            clean_unpack_13bit(clean_f, raw2);
            if (memcmp(bug_c, bug_f, sizeof(bug_c)) != 0) skip_inv = 0;
            if (memcmp(clean_c, clean_f, sizeof(clean_c)) != 0) clean_sens = 1;
        }
        for (int i = 0; i < BIT_N / 8; i++) {
            int32_t av = clean_c[8*i+4] < 0 ? -clean_c[8*i+4] : clean_c[8*i+4];
            if (av > c_max4) c_max4 = av;
            if (av >= 4096) c_ge4096_4++;
            int32_t r45 = ((clean_c[8*i+4] - 32 * clean_c[8*i+5]) % 4096 + 4096) % 4096;
            if (r45 <= 31 || r45 >= 4065) c_ov45++;
        }
    }
    if (!skip_inv || !clean_sens || c_max4 < 7500 || c_ge4096_4 < 7000 || c_ov45 > total_blk / 20) return 12;

    printf("SAMPLER %-12s hash=%08x ov45=%ld/%ld ctrl23=%ld/%ld L4(max=%d,ge4096=%ld) L5(max=%d,ge4096=%ld) cleanL4(max=%d,ge4096=%ld,ov45=%ld) skip13_20_inv=%d\n",
           TAG, fnv, ov45, total_blk, ov23, total_blk, max_abs[4], ge4096[4],
           max_abs[5], ge4096[5], c_max4, c_ge4096_4, c_ov45, skip_inv);
#endif

    /* Public signature hint distribution check (BiT-256 affected vs BiT-128/BiT-512 controls) */
    uint8_t drng_seed[64];
    for (int i = 0; i < 64; i++) drng_seed[i] = (uint8_t)(0x11 + i);
    init_random_number(&drng_algorithm, drng_seed, sizeof(drng_seed));

    uint8_t pk[BIT_PUBLICKEYBYTES], sk[BIT_SECRETKEYBYTES], sig[BIT_SIGNBYTES];
    unsigned long long pklen = 0, sklen = 0, siglen = 0;
    if (bit_sig_keygen(pk, &pklen, sk, &sklen) != 0) return 20;

    long h_nz[8] = {0}, h_ge2[8] = {0}, h_tot[8] = {0};
    double h_sq[8] = {0};
    uint32_t sig0_fnv = 2166136261u;
    for (int s = 0; s < NSIGS; s++) {
        uint8_t msg[32] = {0};
        msg[0] = (uint8_t)(s & 0xFF);
        msg[1] = (uint8_t)((s >> 8) & 0xFF);
        if (bit_sig_sign(sk, BIT_SECRETKEYBYTES, msg, sizeof(msg), sig, &siglen) != 0) return 21;
        if (s == 0) {
            for (unsigned long long b = 0; b < siglen; b++) sig0_fnv = (sig0_fnv ^ sig[b]) * 16777619u;
        }
        if (s < 3 && bit_sig_verify(sig, siglen, msg, sizeof(msg), pk, BIT_PUBLICKEYBYTES) != 0) return 22;
        polyvecm1 z1; polyveck h; uint8_t ch[BIT_CHALLENGEBYTES];
        if (unpack_sig(&z1, &h, ch, sig) != 0) return 23;
        for (int p = 0; p < BIT_K; p++) {
            for (int j = 0; j < BIT_N; j++) {
                int l = j & 7;
                int32_t hv = h.vec[p].coeffs[j];
                int32_t ah = hv < 0 ? -hv : hv;
                h_tot[l]++;
                if (ah >= 1) h_nz[l]++;
                if (ah >= 2) h_ge2[l]++;
                h_sq[l] += (double)hv * (double)hv;
            }
        }
    }
    long onz = 0, oge2 = 0, otot = 0; double osq = 0;
    for (int l = 0; l < 8; l++) {
        if (l == 4) continue;
        onz += h_nz[l]; oge2 += h_ge2[l]; otot += h_tot[l]; osq += h_sq[l];
    }
    double l4_nz = (double)h_nz[4] / h_tot[4], ot_nz = (double)onz / otot;
    double l4_g2 = (double)h_ge2[4] / h_tot[4], ot_g2 = (double)oge2 / otot;
    double l4_sq = h_sq[4] / h_tot[4], ot_sq = osq / otot;
    printf("PUBSIG  %-12s sig0=%08x nsigs=%d L4(nz=%.4f,ge2=%.5f,E[h^2]=%.4f) OTHERS(nz=%.4f,ge2=%.5f,E[h^2]=%.4f)\n",
           TAG, sig0_fnv, NSIGS, l4_nz, l4_g2, l4_sq, ot_nz, ot_g2, ot_sq);
#ifdef TEST_BIT256
    if (!(l4_nz < 0.30 && ot_nz > 0.45 && l4_g2 < 0.012 && ot_g2 > 0.030)) return 24;
#else
    double diff_nz = l4_nz - ot_nz; if (diff_nz < 0) diff_nz = -diff_nz;
    if (diff_nz > 0.02) return 25;
#endif
    return 0;
}
