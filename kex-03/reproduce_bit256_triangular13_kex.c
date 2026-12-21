#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "cretake_params.h"
#include "drng.h"
#include "params.h"
#include "polyvec.h"
#include "packing.h"

DRNG_ctx drng_algorithm;

int main(void) {
    uint8_t seed[64];
    for (int i = 0; i < 64; i++) seed[i] = (uint8_t)(0x33 + i);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned long long pka_len = 0, ska_len = 0, sta_len = 0;
    unsigned long long pkb_len = 0, skb_len = 0, stb_len = 0;
    uint8_t pka[PKI_LEN], ska[SKI_LEN], pkb[PKR_LEN], skb[SKR_LEN];
    uint8_t sta[4096], stb[256], m1[4096], m2[8192], ssa[K_LEN], ssb[K_LEN];
    unsigned long long m1_len, m2_len, ssa_len, ssb_len;

    if (kex_init_a(pka, &pka_len, ska, &ska_len, sta, &sta_len) != 0) return 2;
    if (kex_init_b(pkb, &pkb_len, skb, &skb_len, stb, &stb_len) != 0) return 2;

    long h_nz[8] = {0}, h_ge2[8] = {0}, h_tot[8] = {0};
    double h_sq[8] = {0};
    int nsess = 500, agreed = 0;

    for (int s = 0; s < nsess; s++) {
        sta_len = sizeof(sta); stb_len = sizeof(stb);
        m1_len = sizeof(m1); m2_len = sizeof(m2);
        ssa_len = sizeof(ssa); ssb_len = sizeof(ssb);
        if (kex_generate_pass1_msg_a(ska, ska_len, pkb, pkb_len, sta, &sta_len, m1, &m1_len) < 0) return 3;
        if (kex_generate_pass2_msg_b(skb, skb_len, pka, pka_len, m1, m1_len, stb, &stb_len, m2, &m2_len) < 0) return 4;
        if (kex_derive_ss_a(ska, ska_len, pkb, pkb_len, m2, m2_len, sta, sta_len, ssa, &ssa_len) != 0) return 5;
        if (kex_derive_ss_b(skb, skb_len, pka, pka_len, m1, m1_len, stb, stb_len, ssb, &ssb_len) != 0) return 6;
        if (ssa_len == ssb_len && memcmp(ssa, ssb, ssa_len) == 0) agreed++;

        const uint8_t *wire_sig = m2 + C_TILDE_LEN + C_I_LEN;
        if (m2_len != (unsigned long long)(C_TILDE_LEN + C_I_LEN + BIT_SIGNBYTES)) return 7;
        polyvecm1 z1; polyveck h; uint8_t ch[BIT_CHALLENGEBYTES];
        if (unpack_sig(&z1, &h, ch, wire_sig) != 0) return 8;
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
    printf("KEX-WIRE CreTAKE-K2S-PLAC256-BiT256 nsess=%d agreed=%d/%d L4(nz=%.4f,ge2=%.5f,E[h^2]=%.4f) OTHERS(nz=%.4f,ge2=%.5f,E[h^2]=%.4f)\n",
           nsess, agreed, nsess, l4_nz, l4_g2, l4_sq, ot_nz, ot_g2, ot_sq);
    if (agreed != nsess || !(l4_nz < 0.30 && ot_nz > 0.45 && l4_g2 < 0.012 && ot_g2 > 0.030)) return 9;
    return 0;
}
