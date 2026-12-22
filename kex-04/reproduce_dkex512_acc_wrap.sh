#!/bin/sh
# kex-04-9 (GH #351): DKEX-512 DKE_polyvec_basemul_acc_montgomery signed 16-bit
# accumulation overflow in both Reference_Implementation/DKEX-512 (scalar) and
# Optimized_Implementation/DKEX-512 (official -DDKE_NTT512_PACKED packed-assembly
# AVX2 build and intrinsic fallback).
#
# Checks:
# 1. Source verification of cited lines in Reference and Optimized DKEX-512
#    (including ML-DSA-87 long-term keys, ephemeral DKE_CPA_*, pass-3 signature
#    gate, and immediate memset erasure of sk_e).
# 2. Exact deterministic wrap witnesses (7633, +/-3834) and (8149, +/-3834) on
#    Ref DKEX-512 and official Opt (-DDKE_NTT512_PACKED) DKEX-512, vs clean
#    (1, 1) and Ref DKEX-256 (q=3329) negative controls.
# 3. Exact discrete-convolution wrap probabilities (2^-65.73/call, 2^-62.41 per
#    10-call ephemeral handshake, 2^-44.78 unvalidated a=8149).
# 4. Pass-3 signature gate check: 1-bit flipped sigma_B returns rc=-1 with 0
#    accumulator calls (and valid pass-3 erases sk_e via memset).
# 5. Uninjected natural 1-slot wraps on 10 real Opt DKEX-512 ephemeral keys.
# 6. 500 honest Opt DKEX-512 sessions verifying [0,7680] x [-3840,3840] ranges,
#    10 accumulator calls per handshake, and 0 natural wraps.
# 7. Silent session-key disagreements across all 10 raw call indices and
#    exhaustive 512/512 (256 odd slots x 2 signs) single-slot wraps at all 4
#    distinct call sites (recording reconciled 512-bit flips and rc=0) vs
#    0/50 clean controls.
set -eu
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-04-9
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 CPU required"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: x86-64 only"; exit 77 ;; esac

REF=kex-04/Implementations/Reference_Implementation
OPT=kex-04/Implementations/Optimized_Implementation
for d in "$REF/DKEX-512" "$OPT/DKEX-512" "$REF/DKEX-256"; do
    [ -d "$d" ] || bad "$d not found"
done

grep -qF 'DKE_poly_add(res, res, &temp);' "$REF/DKEX-512/polyvec.c" &&
grep -qF 'DKE_poly_reduce(res);' "$REF/DKEX-512/polyvec.c" &&
grep -qF 'r->coeffs[i] = a->coeffs[i] + b->coeffs[i];' "$REF/DKEX-512/poly.c" &&
grep -qF 'DKE_poly_add(res, res, &temp);' "$OPT/DKEX-512/polyvec.c" &&
grep -qF '_mm256_add_epi16(va, vb)' "$OPT/DKEX-512/avx2/poly_avx2.c" &&
grep -qF 'vpaddw' "$OPT/DKEX-512/avx2-512p/basemul.S" &&
grep -qF 'DKE_polyvec_basemul_acc_montgomery(&pA.vec[i], &mat[i], &sA);' "$OPT/DKEX-512/dkecpa.c" &&
grep -qF 'DKE_polyvec_basemul_acc_montgomery(&pB.vec[i], &matt[i], &sB);' "$OPT/DKEX-512/dkecpa.c" &&
grep -qF 'DKE_polyvec_basemul_acc_montgomery(&kB, &pA, &sB);' "$OPT/DKEX-512/dkecpa.c" &&
grep -qF 'DKE_polyvec_basemul_acc_montgomery(&kA, &sA, &pB);' "$OPT/DKEX-512/dkecpa.c" &&
grep -qF 'adkex_sig_keygen(pk_A, sk_A, coins);' "$OPT/DKEX-512/adkex_derand.c" &&
grep -qF 'DKE_CPA_keygen_derand(m1, sk_e, coins);' "$OPT/DKEX-512/adkex_derand.c" &&
grep -qF 'DKE_CPA_enc_derand(M_2, ss_out, M_1, coins);' "$OPT/DKEX-512/adkex_derand.c" &&
grep -qF 'if (!adkex_sig_verify(pk_B, sigma_B, T, ADKEX_SSBITS))' "$OPT/DKEX-512/adkex_derand.c" &&
grep -qF 'DKE_CPA_dec(ss, sk_e, M_2);' "$OPT/DKEX-512/adkex_derand.c" &&
grep -qF 'memset(sta, 0, ADKEX_STA_MAX_BITS / 8);' "$OPT/DKEX-512/adkex_derand.c" ||
    bad "cited DKEX-512 source lines differ"
echo "source: verified DKEX-512 Ref and Opt (-DDKE_NTT512_PACKED) accumulator, ephemeral CPA calls, signature gate, and sk_e erasure"

s=$(mktemp -d) || exit 2
trap 'rm -rf -- "$s"' EXIT HUP INT TERM

cat >"$s/drv.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include "parameters.h"
#include "ADKEX_parameters.h"
#include "poly.h"
#include "polyvec.h"
#include "reduce.h"
#include "packing.h"
#include "dke_utils.h"
#include "dkecpa.h"
#include "drng.h"
#include "KEX_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

static int16_t fqmul_ref(int16_t a, int16_t b) { return DKE_montgomery_reduce((int32_t)a * b); }
static int16_t modq(int32_t x) { int32_t r = x % DKE_Q; return (int16_t)(r < 0 ? r + DKE_Q : r); }

static int check_const(const char *tag, int16_t av, int16_t bv, int expect_mism) {
    polyvec a, b; poly r, rn;
    for (int k = 0; k < DKE_K; k++)
        for (int i = 0; i < DKE_N; i++) { a.vec[k].coeffs[i] = av; b.vec[k].coeffs[i] = bv; }
    DKE_polyvec_basemul_acc_montgomery(&r, &a, &b);
    rn = r; DKE_poly_nttpack(&rn);
    int32_t t = fqmul_ref(av, bv), exact = 2 * DKE_K * t;
    int16_t em = modq(exact), wm = modq((int16_t)exact);
    int mism = 0, match_w = 0;
    for (int i = 1; i < DKE_N; i += 2) {
        int16_t m = modq(rn.coeffs[i]);
        if (m != em) mism++;
        if (m == wm) match_w++;
    }
    printf("  %-12s a=%d b=%5d fqmul=%5d sum=%6d exact=%4d wrap=%4d got=%4d mism=%d/%d\n",
           tag, av, bv, (int)t, (int)exact, (int)em, (int)wm, (int)modq(rn.coeffs[1]), mism, DKE_N / 2);
    return (mism == expect_mism && match_w == DKE_N / 2) ? 0 : 1;
}

#if DKE_MODE == 512
extern void __real_DKE_polyvec_basemul_acc_montgomery(poly *res, const polyvec *a, const polyvec *b);
static int g_measure = 0, g_call = 0, g_inj_call = -1, g_inj_slot = 1, g_inj_sign = -1;
static int g_amin = 32767, g_amax = -32768, g_bmin = 32767, g_bmax = -32768;
static int g_max_abs_s = 0, g_nat_wraps = 0;

void __wrap_DKE_polyvec_basemul_acc_montgomery(poly *res, const polyvec *a, const polyvec *b) {
    int c = g_call++;
    if (g_measure) {
        polyvec an, bn;
        for (int k = 0; k < DKE_K; k++) {
            an.vec[k] = a->vec[k]; DKE_poly_nttpack(&an.vec[k]);
            bn.vec[k] = b->vec[k]; DKE_poly_nttpack(&bn.vec[k]);
            for (int i = 0; i < DKE_N; i++) {
                int va = an.vec[k].coeffs[i], vb = bn.vec[k].coeffs[i];
                if (va < g_amin) g_amin = va;
                if (va > g_amax) g_amax = va;
                if (vb < g_bmin) g_bmin = vb;
                if (vb > g_bmax) g_bmax = vb;
            }
        }
        for (int i = 0; i < DKE_N / 2; i++) {
            int32_t acc = 0;
            for (int k = 0; k < DKE_K; k++) {
                acc += fqmul_ref(an.vec[k].coeffs[2*i],     bn.vec[k].coeffs[2*i + 1]);
                acc += fqmul_ref(an.vec[k].coeffs[2*i + 1], bn.vec[k].coeffs[2*i]);
            }
            int av = acc < 0 ? -acc : acc;
            if (av > g_max_abs_s) g_max_abs_s = av;
            if (acc > 32767 || acc < -32768) g_nat_wraps++;
        }
    }
    __real_DKE_polyvec_basemul_acc_montgomery(res, a, b);
    if (g_inj_call >= 0 && c == g_inj_call) {
        poly tmp = *res;
        DKE_poly_nttpack(&tmp);
        tmp.coeffs[g_inj_slot] = DKE_barrett_reduce((int16_t)(tmp.coeffs[g_inj_slot] + g_inj_sign * (65536 % DKE_Q)));
        DKE_poly_nttunpack(&tmp);
        *res = tmp;
    }
}

static long double *convolve_ld(const long double *a, int na, const long double *b, int nb, int *nout) {
    int n = na + nb - 1;
    long double *c = calloc((size_t)n, sizeof(long double));
    if (!c) exit(2);
    for (int i = 0; i < na; i++) {
        long double ai = a[i];
        if (ai == 0.0L) continue;
        for (int j = 0; j < nb; j++) c[i + j] += ai * b[j];
    }
    *nout = n;
    return c;
}

static long double wrap_prob_8_fast(const long double *p1, int maxv) {
    int n1 = 2 * maxv + 1, n2 = 0, n4 = 0;
    long double *p2 = convolve_ld(p1, n1, p1, n1, &n2);
    long double *p4 = convolve_ld(p2, n2, p2, n2, &n4);
    long double *pref = calloc((size_t)n4, sizeof(long double));
    long double *suff = calloc((size_t)n4, sizeof(long double));
    if (!pref || !suff) exit(2);
    pref[0] = p4[0];
    for (int i = 1; i < n4; i++) pref[i] = pref[i - 1] + p4[i];
    suff[n4 - 1] = p4[n4 - 1];
    for (int i = n4 - 2; i >= 0; i--) suff[i] = suff[i + 1] + p4[i];
    int off8 = 8 * maxv;
    long double w = 0.0L;
    for (int i = 0; i < n4; i++) {
        long double pi = p4[i];
        if (pi == 0.0L) continue;
        int hi = 32768 + off8 - i;
        if (hi < n4) w += pi * suff[hi < 0 ? 0 : hi];
        int lo = -32769 + off8 - i;
        if (lo >= 0) w += pi * pref[lo >= n4 ? n4 - 1 : lo];
    }
    free(p2); free(p4); free(pref); free(suff);
    return w;
}

static int check_exact_conv(void) {
    const int M = 4320;
    long double *ph = calloc((size_t)(2 * M + 1), sizeof(long double));
    long double *pu = calloc((size_t)(2 * M + 1), sizeof(long double));
    if (!ph || !pu) return 1;
    int maxh = 0, minh = 0, maxu = 0;
    for (int a = 0; a < 8192; a++) {
        for (int b = -3840; b <= 3840; b++) {
            int16_t v = fqmul_ref((int16_t)a, (int16_t)b);
            if (a < DKE_Q) {
                ph[v + M] += 1.0L;
                if (v > maxh) maxh = v;
                if (v < minh) minh = v;
            }
            if (v > maxu) maxu = v;
            if (a == 8149) pu[v + M] += 1.0L;
        }
    }
    long double th = (long double)DKE_Q * (long double)DKE_Q;
    for (int i = 0; i <= 2 * M; i++) { ph[i] /= th; pu[i] /= (long double)DKE_Q; }
    long double w_odd = wrap_prob_8_fast(ph, M);
    long double w_u8149 = wrap_prob_8_fast(pu, M);
    free(ph); free(pu);

    double l1 = (double)log2l(256.0L * w_odd);
    double l10 = (double)log2l(10.0L * 256.0L * w_odd);
    double lu = (double)log2l(256.0L * w_u8149);
    printf("  exact-conv: max_honest=[%d,%d] (8x=%d) max_unval=%d (8x=%d)\n",
           minh, maxh, 8 * maxh, maxu, 8 * maxu);
    printf("  exact-conv: odd_slot=2^%.2Lf 1call=2^%.2f handshake(10)=2^%.2f unval(8149)=2^%.2f\n",
           log2l(w_odd), l1, l10, lu);
    if (maxh != 4284 || minh != -4284 || maxu != 4317) return 1;
    if (fabs(l1 - (-65.73)) > 0.02 || fabs(l10 - (-62.41)) > 0.02 || fabs(lu - (-44.78)) > 0.02)
        return 1;
    return 0;
}

static int popcount_diff(const uint8_t *a, const uint8_t *b, int n) {
    int c = 0;
    for (int i = 0; i < n; i++) c += __builtin_popcount((unsigned)(a[i] ^ b[i]));
    return c;
}

typedef struct {
    uint8_t pka[ADKEX_PKBITS / 8], ska[ADKEX_SKBITS / 8];
    uint8_t pkb[ADKEX_PKBITS / 8], skb[ADKEX_SKBITS / 8];
    unsigned long long pkal, skal, pkbl, skbl;
} sig_keys;

static int init_sig_keys(sig_keys *K) {
    uint8_t sta[ADKEX_STA_MAX_BITS / 8], stb[ADKEX_STB_MAX_BITS / 8], seed[48];
    unsigned long long stal = sizeof sta, stbl = sizeof stb;
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x42 + i * 7);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    K->pkal = sizeof K->pka; K->skal = sizeof K->ska;
    K->pkbl = sizeof K->pkb; K->skbl = sizeof K->skb;
    g_inj_call = -1; g_call = 0;
    if (kex_init_a(K->pka, &K->pkal, K->ska, &K->skal, sta, &stal) != 0) return 1;
    if (kex_init_b(K->pkb, &K->pkbl, K->skb, &K->skbl, stb, &stbl) != 0) return 1;
    if (g_call != 0) return 1;
    return 0;
}

static int check_sig_gate(const sig_keys *K) {
    uint8_t sta[ADKEX_STA_MAX_BITS / 8], stb[ADKEX_STB_MAX_BITS / 8];
    uint8_t m1[ADKEX_M1_BITS / 8], m2[ADKEX_M2_BITS / 8], m3[ADKEX_M3_BITS / 8], seed[48];
    unsigned long long stal = K->pkal, stbl = K->pkbl, m1l = sizeof m1, m2l = sizeof m2, m3l = sizeof m3;
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x21 + i * 13);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    memcpy(sta, K->pka, K->pkal);
    memcpy(stb, K->pkb, K->pkbl);
    g_inj_call = -1; g_call = 0;
    if (kex_generate_pass1_msg_a((uint8_t *)K->ska, K->skal, (uint8_t *)K->pkb, K->pkbl, sta, &stal, m1, &m1l) != 0) return 1;
    if (kex_generate_pass2_msg_b((uint8_t *)K->skb, K->skbl, (uint8_t *)K->pka, K->pkal, m1, m1l, stb, &stbl, m2, &m2l) != 0) return 1;

    uint8_t m2_bad[ADKEX_M2_BITS / 8], sta_copy[ADKEX_STA_MAX_BITS / 8];
    memcpy(m2_bad, m2, sizeof m2);
    memcpy(sta_copy, sta, sizeof sta);
    m2_bad[ADKEX_M2_OFF_SIGMA_BITS / 8] ^= 0x01;
    unsigned long long stal_bad = stal;
    g_call = 0;
    int rc_bad = kex_generate_pass3_msg_a((uint8_t *)K->ska, K->skal, (uint8_t *)K->pkb, K->pkbl, m2_bad, m2l, sta_copy, &stal_bad, m3, &m3l);
    int calls_bad = g_call;

    g_call = 0;
    int rc_ok = kex_generate_pass3_msg_a((uint8_t *)K->ska, K->skal, (uint8_t *)K->pkb, K->pkbl, m2, m2l, sta, &stal, m3, &m3l);
    int calls_ok = g_call;
    int nonzero_tail = 0;
    for (size_t i = (2 * ADKEX_SSBITS) / 8; i < sizeof sta; i++)
        if (sta[i] != 0) nonzero_tail++;
    printf("  sig-gate: flipped_sigmaB rc=%d acc_calls=%d; valid_pass3 rc=%d acc_calls=%d sta_tail_nz=%d\n",
           rc_bad, calls_bad, rc_ok, calls_ok, nonzero_tail);
    return (rc_bad == -1 && calls_bad == 0 && rc_ok == 1 && calls_ok == 1 && nonzero_tail == 0) ? 0 : 1;
}

static int check_natural_1slot(const sig_keys *K, int nkeys) {
    int nat_total = 0, nat_ss_fail = 0, min_flips = 999, max_flips = 0;
    long long sum_flips = 0;
    for (int kid = 0; kid < nkeys; kid++) {
        uint8_t sta[ADKEX_STA_MAX_BITS / 8], stb[ADKEX_STB_MAX_BITS / 8];
        uint8_t m1[ADKEX_M1_BITS / 8], m2[ADKEX_M2_BITS / 8], seed[48];
        unsigned long long stal = K->pkal, stbl = K->pkbl, m1l = sizeof m1, m2l = sizeof m2;
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(kid * 53 + i * 7 + 1);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        memcpy(sta, K->pka, K->pkal);
        memcpy(stb, K->pkb, K->pkbl);
        g_inj_call = -1; g_call = 0;
        if (kex_generate_pass1_msg_a((uint8_t *)K->ska, K->skal, (uint8_t *)K->pkb, K->pkbl, sta, &stal, m1, &m1l) != 0) return 1;
        if (kex_generate_pass2_msg_b((uint8_t *)K->skb, K->skbl, (uint8_t *)K->pka, K->pkal, m1, m1l, stb, &stbl, m2, &m2l) != 0) return 1;

        polyvec sA, sA_n, pB_base, pB_base_n;
        uint8_t sig[DKE_SIGNALBYTES];
        DKE_CPA_unpacksk(&sA, sta + ADKEX_STA_OFF_SK_E_BITS / 8);
        DKE_CPA_unpackciphertext(&pB_base, sig, m2 + ADKEX_M2_OFF_M2_BITS / 8);
        DKE_polyvec_ntt(&pB_base);
        for (int k = 0; k < DKE_K; k++) {
            sA_n.vec[k] = sA.vec[k]; DKE_poly_nttpack(&sA_n.vec[k]);
            pB_base_n.vec[k] = pB_base.vec[k]; DKE_poly_nttpack(&pB_base_n.vec[k]);
        }
        for (int i = 0; i < DKE_N / 2; i++) {
            int32_t sp = 0; int16_t bb[4][2];
            for (int k = 0; k < DKE_K; k++) for (int h = 0; h < 2; h++) {
                int16_t av = sA_n.vec[k].coeffs[2*i + h], bm = -32768, bbest = 0;
                for (int b = -3840; b <= 3840; b++) {
                    int16_t t = fqmul_ref(av, (int16_t)b);
                    if (t > bm) { bm = t; bbest = (int16_t)b; }
                }
                sp += bm; bb[k][1 - h] = bbest;
            }
            if (sp <= 32767) continue;

            polyvec pB_n = pB_base_n, pB;
            for (int k = 0; k < DKE_K; k++) {
                pB_n.vec[k].coeffs[2*i]     = bb[k][0];
                pB_n.vec[k].coeffs[2*i + 1] = bb[k][1];
                pB.vec[k] = pB_n.vec[k];
                DKE_poly_nttunpack(&pB.vec[k]);
            }
            poly r_ship, r_ship_n;
            __real_DKE_polyvec_basemul_acc_montgomery(&r_ship, &sA, &pB);
            r_ship_n = r_ship; DKE_poly_nttpack(&r_ship_n);

            poly r_ex_n = r_ship_n;
            int exact_diff_slots = 0;
            for (int j = 0; j < DKE_N / 2; j++) {
                int32_t ex = 0;
                for (int k = 0; k < DKE_K; k++) {
                    ex += fqmul_ref(sA_n.vec[k].coeffs[2*j],     pB_n.vec[k].coeffs[2*j + 1]);
                    ex += fqmul_ref(sA_n.vec[k].coeffs[2*j + 1], pB_n.vec[k].coeffs[2*j]);
                }
                int16_t exm = modq(ex);
                if (modq(r_ship_n.coeffs[2*j + 1]) != exm) {
                    exact_diff_slots++;
                    r_ex_n.coeffs[2*j + 1] = DKE_barrett_reduce(exm);
                }
            }
            if (exact_diff_slots != 1) return 1;
            poly r_ex = r_ex_n; DKE_poly_nttunpack(&r_ex);

            poly k_ship = r_ship, k_ex = r_ex;
            DKE_poly_invntt_tomont(&k_ship); DKE_poly_scale2(&k_ship); DKE_poly_reduce(&k_ship);
            DKE_poly_invntt_tomont(&k_ex);   DKE_poly_scale2(&k_ex);   DKE_poly_reduce(&k_ex);
            uint8_t m_ship[DKE_SSBYTES], m_ex[DKE_SSBYTES];
            DKE_derive_ss(m_ship, &k_ship, sig);
            DKE_derive_ss(m_ex, &k_ex, sig);

            int flips = popcount_diff(m_ship, m_ex, DKE_SSBYTES);
            nat_total++;
            if (flips > 0) nat_ss_fail++;
            if (flips < min_flips) min_flips = flips;
            if (flips > max_flips) max_flips = flips;
            sum_flips += flips;
        }
    }
    printf("  natural-1slot (%d real ephemeral keys, zero injection): cpa_ss_fail=%d/%d bit_flips=%d..%d (mean %.1f/%d)\n",
           nkeys, nat_ss_fail, nat_total, min_flips, max_flips,
           nat_total ? (double)sum_flips / nat_total : 0.0, DKE_SSBYTES * 8);
    return (nat_total > 0 && nat_ss_fail == nat_total) ? 0 : 1;
}

static int run_dkex_session(const sig_keys *K, uint8_t *ssa, uint8_t *ssb, int *raw_flips_out) {
    uint8_t sta[ADKEX_STA_MAX_BITS / 8], stb[ADKEX_STB_MAX_BITS / 8];
    uint8_t m1[ADKEX_M1_BITS / 8], m2[ADKEX_M2_BITS / 8], m3[ADKEX_M3_BITS / 8];
    unsigned long long stal = K->pkal, stbl = K->pkbl;
    unsigned long long m1l = sizeof m1, m2l = sizeof m2, m3l = sizeof m3;
    unsigned long long ssal = ADKEX_SSBITS / 8, ssbl = ADKEX_SSBITS / 8;
    memcpy(sta, K->pka, K->pkal);
    memcpy(stb, K->pkb, K->pkbl);
    int r1 = kex_generate_pass1_msg_a((uint8_t *)K->ska, K->skal, (uint8_t *)K->pkb, K->pkbl, sta, &stal, m1, &m1l);
    int r2 = kex_generate_pass2_msg_b((uint8_t *)K->skb, K->skbl, (uint8_t *)K->pka, K->pkal, m1, m1l, stb, &stbl, m2, &m2l);
    int r3 = kex_generate_pass3_msg_a((uint8_t *)K->ska, K->skal, (uint8_t *)K->pkb, K->pkbl, m2, m2l, sta, &stal, m3, &m3l);
    if (raw_flips_out)
        *raw_flips_out = popcount_diff(sta + ADKEX_STA_OFF_SS_BITS / 8,
                                       stb + ADKEX_STB_OFF_SS_BITS / 8, DKE_SSBYTES);
    int ra = kex_derive_ss_a((uint8_t *)K->ska, K->skal, (uint8_t *)K->pkb, K->pkbl, m2, m2l, sta, stal, ssa, &ssal);
    int rb = kex_derive_ss_b((uint8_t *)K->skb, K->skbl, (uint8_t *)K->pka, K->pkal, m3, m3l, stb, stbl, ssb, &ssbl);
    return (r1 == 0 && r2 == 0 && r3 == 1 && ra == 0 && rb == 0) ? 0 : 1;
}

static int check_honest_500(const sig_keys *K) {
    uint8_t ssa[ADKEX_SSBITS / 8], ssb[ADKEX_SSBITS / 8], seed[48];
    g_amin = 32767; g_amax = -32768; g_bmin = 32767; g_bmax = -32768;
    g_max_abs_s = 0; g_nat_wraps = 0; g_inj_call = -1; g_measure = 1;
    int fails = 0, call_err = 0;
    for (int t = 0; t < 500; t++) {
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(t * 37 + i * 11 + (t >> 8));
        init_random_number(&drng_algorithm, seed, sizeof seed);
        g_call = 0;
        if (run_dkex_session(K, ssa, ssb, NULL) != 0) return 1;
        if (g_call != 10) call_err++;
        if (memcmp(ssa, ssb, sizeof ssa) != 0) fails++;
    }
    g_measure = 0;
    printf("  honest-500: fails=%d/500 nat_wraps=%d calls_per_run=10 (err=%d) range=[%d,%d]x[%d,%d] max|S|=%d\n",
           fails, g_nat_wraps, call_err, g_amin, g_amax, g_bmin, g_bmax, g_max_abs_s);
    if (fails != 0 || g_nat_wraps != 0 || call_err != 0) return 1;
    if (g_amin != 0 || g_amax != 7680 || g_bmin != -3840 || g_bmax != 3840) return 1;
    return 0;
}

static int check_all10(const sig_keys *K) {
    uint8_t ssa[ADKEX_SSBITS / 8], ssb[ADKEX_SSBITS / 8], seed[48];
    int rc_err = 0, mism = 0;
    for (int c = 0; c < 10; c++) {
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x19 + c * 29 + i * 5);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        g_inj_call = c; g_inj_slot = 1; g_inj_sign = -1; g_call = 0;
        if (run_dkex_session(K, ssa, ssb, NULL) != 0) rc_err++;
        if (memcmp(ssa, ssb, sizeof ssa) != 0) mism++;
    }
    g_inj_call = -1;
    printf("  all-10-call-indices: api_err=%d silent_ss_disagree=%d/10\n", rc_err, mism);
    return (rc_err == 0 && mism == 10) ? 0 : 1;
}

static int check_site(const sig_keys *K, int m, int do_full) {
    static const int targets[5] = {-1, 0, 4, 8, 9};
    static const char *names[5] = {"clean", "pass1:A*se", "pass2:AT*sB", "pass2:pA*sB", "pass3:sA*pB"};
    if (m < 0 || m >= 5) return 1;
    uint8_t ssa[ADKEX_SSBITS / 8], ssb[ADKEX_SSBITS / 8], seed[48];
    g_inj_call = targets[m];
    int ntrials = (m == 0) ? (do_full ? 50 : 20) : (do_full ? 512 : 20);
    int rc_err = 0, mism = 0, min_f = 999, max_f = 0;
    long long sum_f = 0;
    for (int t = 0; t < ntrials; t++) {
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x31 + m * 7 + t * 13 + i * 5 + (t >> 8));
        init_random_number(&drng_algorithm, seed, sizeof seed);
        g_inj_slot = 2 * (t % (DKE_N / 2)) + 1;
        g_inj_sign = (t < DKE_N / 2) ? -1 : +1;
        g_call = 0;
        int fl = 0;
        if (run_dkex_session(K, ssa, ssb, &fl) != 0) rc_err++;
        if (memcmp(ssa, ssb, sizeof ssa) != 0) mism++;
        if (fl < min_f) min_f = fl;
        if (fl > max_f) max_f = fl;
        sum_f += fl;
    }
    g_inj_call = -1;
    printf("  single-wrap %-12s: api_err=%d silent_ss_disagree=%d/%d raw_flips=%d..%d (mean %.1f/512)\n",
           names[m], rc_err, mism, ntrials, min_f, max_f, (double)sum_f / ntrials);
    int exp = (m == 0) ? 0 : ntrials;
    return (rc_err == 0 && mism == exp) ? 0 : 1;
}
#endif

int main(int argc, char **argv) {
#if DKE_MODE == 512
    sig_keys K;
    if (argc >= 3 && strcmp(argv[1], "site") == 0) {
        if (init_sig_keys(&K)) return 1;
        return check_site(&K, atoi(argv[2]), 1);
    }
    if (argc >= 2 && strcmp(argv[1], "honest") == 0) {
        if (init_sig_keys(&K)) return 1;
        return check_honest_500(&K);
    }
    if (argc >= 2 && strcmp(argv[1], "base") == 0) {
        if (check_const("max-honest+", 7633,  3834, 256)) return 1;
        if (check_const("max-honest-", 7633, -3834, 256)) return 1;
        if (check_const("unval-M1+",   8149,  3834, 256)) return 1;
        if (check_const("unval-M1-",   8149, -3834, 256)) return 1;
        if (check_const("small-ctrl",     1,     1,   0)) return 1;
        if (check_exact_conv()) return 1;
        if (init_sig_keys(&K)) return 1;
        if (check_sig_gate(&K)) return 1;
        if (check_natural_1slot(&K, 10)) return 1;
        if (check_all10(&K)) return 1;
        return 0;
    }
    if (check_const("max-honest+", 7633,  3834, 256)) return 1;
    if (check_const("max-honest-", 7633, -3834, 256)) return 1;
    if (check_const("unval-M1+",   8149,  3834, 256)) return 1;
    if (check_const("unval-M1-",   8149, -3834, 256)) return 1;
    if (check_const("small-ctrl",     1,     1,   0)) return 1;
    if (init_sig_keys(&K)) return 1;
    if (check_sig_gate(&K)) return 1;
    if (check_natural_1slot(&K, 2)) return 1;
    for (int m = 0; m < 5; m++) if (check_site(&K, m, 0)) return 1;
#else
    (void)argc; (void)argv;
    if (check_const("q3329-ctrl+", 3328,  1664, 0)) return 1;
    if (check_const("q3329-ctrl-", 3328, -1664, 0)) return 1;
#endif
    return 0;
}
C

CORE_C='sm3 dke_sm3 dke_hash reduce ntt poly polyvec random_sampling dke_utils packing verify dkecpa drng auxfunc'
DIL_C='fips202 ntt packing poly polyvec reduce rounding sign symmetric-shake'
LAY_C='adkex_derand adkex_sig_mldsa KEX_AlgorithmInstance randombytes'
OPT_EXTRA='avx2/ntt_avx2.c avx2/poly_avx2.c avx2/consts_avx2.c avx2/consts512_avx2.c avx2/verify_avx2.c avx2/rejsample_avx2.c avx2-512p/consts.c avx2-dkek/consts.c'
ASM_OPT='avx2-linux/ntt256_avx2.S avx2-linux/ntt_dkek_avx2.S avx2-linux/ntt_tobytes_avx2.S avx2-linux/invntt256_avx2.S avx2-linux/invntt_dkek_avx2.S avx2-linux/ntt512_avx2.S avx2-linux/invntt512_avx2.S avx2-linux/basemul_avx2.S avx2-linux/basemul_dkek_avx2.S avx2-linux/basemul512_avx2.S avx2-512/ntt512.S avx2-512p/ntt.S avx2-512p/invntt.S avx2-512p/basemul.S avx2-512p/shuffle.S avx2-512p/fq.S avx2-linux/poly_ops_avx2.S avx2-linux/ntt_large_avx2.S avx2-linux/ntt_large512_avx2.S avx2-linux/ntt_unrolled_avx2.S avx2-dkek/ntt.S avx2-dkek/invntt.S avx2-dkek/basemul.S avx2-dkek/shuffle.S avx2-dkek/fq.S'

build_ref() {
    mode=$1 out=$2 wrap=$3
    dir="$REF/DKEX-$mode" o="$s/o_r$mode"; mkdir -p "$o"
    cf="-std=gnu99 -O2 -fcommon -DDKE_FORCE_SCALAR -DADKEX_MODE=$mode -DDKE_MODE=$mode -DDKE_HASH=0 -DDKE_RANDOM=0 -DADKEX_SIG_BACKEND_MLDSA -DADKEX_SIG_MLDSA_LEVEL=5 -DDILITHIUM_MODE=5 -w"
    for f in $CORE_C; do gcc $cf -I"$dir" -c "$dir/$f.c" -o "$o/core_$f.o"; done
    for f in $DIL_C;  do gcc $cf -I"$dir/dilithium" -c "$dir/dilithium/$f.c" -o "$o/dil_$f.o"; done
    for f in $LAY_C;  do gcc $cf -I"$dir" -I"$dir/dilithium" -c "$dir/$f.c" -o "$o/lay_$f.o"; done
    gcc $cf -I"$dir" -c "$s/drv.c" -o "$o/drv.o"
    gcc -O2 $wrap "$o"/*.o -o "$out" -lm
}

build_opt512() {
    dir="$OPT/DKEX-512" o="$s/o_opt"; mkdir -p "$o"; i=0
    cf="-std=gnu99 -O3 -mavx2 -fcommon -DDKM_LINUX -DDKE_AVX2_NTT256_ASM -DDKE_NTT512_PACKED -DADKEX_MODE=512 -DDKE_MODE=512 -DDKE_HASH=0 -DDKE_RANDOM=0 -DADKEX_SIG_BACKEND_MLDSA -DADKEX_SIG_MLDSA_LEVEL=5 -DDILITHIUM_MODE=5 -w"
    aif="-I$dir -I$dir/avx2-linux -I$dir/avx2 -I$dir/avx2-dkek -I$dir/avx2-512p -DDKEK_K=3"
    for f in $CORE_C;    do gcc $cf -I"$dir" -c "$dir/$f.c" -o "$o/c$i.o"; i=$((i+1)); done
    for f in $OPT_EXTRA; do gcc $cf -I"$dir" -c "$dir/$f" -o "$o/c$i.o"; i=$((i+1)); done
    for f in $ASM_OPT;   do gcc $cf $aif -c "$dir/$f" -o "$o/a$i.o"; i=$((i+1)); done
    for f in $DIL_C;     do gcc $cf -I"$dir/dilithium" -c "$dir/dilithium/$f.c" -o "$o/d$i.o"; i=$((i+1)); done
    for f in $LAY_C;     do gcc $cf -I"$dir" -I"$dir/dilithium" -c "$dir/$f.c" -o "$o/l$i.o"; i=$((i+1)); done
    gcc $cf -I"$dir" -c "$s/drv.c" -o "$o/drv.o"
    gcc -O3 -Wl,--wrap=DKE_polyvec_basemul_acc_montgomery "$o"/*.o -o "$s/opt512" -lm
}

build_ref 256 "$s/ref256" "" >"$s/b_r256.log" 2>&1 &
p1=$!
build_ref 512 "$s/ref512" "-Wl,--wrap=DKE_polyvec_basemul_acc_montgomery" >"$s/b_r512.log" 2>&1 &
p2=$!
build_opt512 >"$s/b_opt.log" 2>&1 &
p3=$!
wait "$p1" || { cat "$s/b_r256.log"; bad "DKEX-256 Reference build failed"; }
wait "$p2" || { cat "$s/b_r512.log"; bad "DKEX-512 Reference build failed"; }
wait "$p3" || { cat "$s/b_opt.log"; bad "DKEX-512 Optimized build failed"; }

"$s/ref256" >"$s/out_r256" & pr256=$!
"$s/ref512" >"$s/out_r512" & pr512=$!
"$s/opt512" base >"$s/out_ob" & pob=$!
"$s/opt512" honest >"$s/out_oh" & poh=$!
pids=""
for m in 0 1 2 3 4; do
    "$s/opt512" site "$m" >"$s/out_os$m" &
    pids="$pids $!"
done

wait "$pr256" || { cat "$s/out_r256"; bad "DKEX-256 control failed"; }
wait "$pr512" || { cat "$s/out_r512"; bad "DKEX-512 Reference check failed"; }
wait "$pob"   || { cat "$s/out_ob";   bad "DKEX-512 Optimized base check failed"; }
wait "$poh"   || { cat "$s/out_oh";   bad "DKEX-512 Optimized honest-500 check failed"; }
m=0
for pid in $pids; do
    wait "$pid" || { cat "$s/out_os$m"; bad "DKEX-512 Optimized site $m check failed"; }
    m=$((m + 1))
done

echo "DKEX-256 Reference (control):"
cat "$s/out_r256"
echo "DKEX-512 Reference (scalar):"
cat "$s/out_r512"
echo "DKEX-512 Optimized (official -DDKE_NTT512_PACKED):"
cat "$s/out_ob" "$s/out_oh"
for m in 0 1 2 3 4; do cat "$s/out_os$m"; done

echo "ATTACK $id DKEX-512 CONFIRMED: DKE_polyvec_basemul_acc_montgomery overflows int16_t on in-range [0,7680]x[-3840,3840] inputs in Reference and official Optimized (-DDKE_NTT512_PACKED) builds; honest 10-call ephemeral handshakes wrap at modelled rate 2^-62.41 with silent session-key disagreements (API status 0), while ML-DSA-87 pass-3 signature gating and sk_e erasure limit impact to rare ephemeral correctness failures"
exit 0
