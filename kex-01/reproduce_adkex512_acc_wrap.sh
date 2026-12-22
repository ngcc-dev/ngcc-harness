#!/bin/sh
# kex-01-8 (GH #351): ADKEX-512 DKE_polyvec_basemul_acc_montgomery signed 16-bit
# accumulation overflow in both Reference_Implementation/ADKEX-512 (scalar) and
# Optimized_Implementation/ADKEX-512 (official -DDKE_NTT512_PACKED packed-assembly
# AVX2 build and intrinsic fallback).
#
# Checks:
# 1. Source verification of cited lines in Reference and Optimized ADKEX-512.
# 2. Exact deterministic wrap witnesses (7633, +/-3834) and (8149, +/-3834) on
#    Ref ADKEX-512 and official Opt (-DDKE_NTT512_PACKED) ADKEX-512, vs clean
#    (1, 1) and Ref ADKEX-256 (q=3329) negative controls.
# 3. Exact discrete-convolution wrap probabilities over [0,7680] x [-3840,3840]
#    and unvalidated peer M_1 (a=8149).
# 4. Uninjected natural 1-slot wraps on 10 real Opt ADKEX-512 static keys.
# 5. 500 honest Opt ADKEX-512 sessions verifying [0,7680] x [-3840,3840] ranges,
#    30 raw calls (16 distinct session + 4 init_b), and 0 natural wraps.
# 6. Durable kex_init_b single-slot wrap causing 20/20 (Opt) and 10/10 (Ref)
#    silent session-key disagreements (API status 0) against the broken pk_B.
# 7. Silent session-key disagreements across all 30 raw call indices and
#    exhaustive 512/512 (256 odd slots x 2 signs) single-slot wraps at all 8
#    distinct call sites vs 0/50 clean controls.
set -eu
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-01-8
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 CPU required"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: x86-64 only"; exit 77 ;; esac

REF=kex-01/Implementations/Reference_Implementation
OPT=kex-01/Implementations/Optimized_Implementation
for d in "$REF/ADKEX-512" "$OPT/ADKEX-512" "$REF/ADKEX-256"; do
    [ -d "$d" ] || bad "$d not found"
done

grep -qF 'DKE_poly_add(res, res, &temp);' "$REF/ADKEX-512/polyvec.c" &&
grep -qF 'DKE_poly_reduce(res);' "$REF/ADKEX-512/polyvec.c" &&
grep -qF 'r->coeffs[i] = a->coeffs[i] + b->coeffs[i];' "$REF/ADKEX-512/poly.c" &&
grep -qF 'DKE_poly_add(res, res, &temp);' "$OPT/ADKEX-512/polyvec.c" &&
grep -qF '_mm256_add_epi16(va, vb)' "$OPT/ADKEX-512/avx2/poly_avx2.c" &&
grep -qF 'vpaddw' "$OPT/ADKEX-512/avx2-512p/basemul.S" &&
grep -qF 'DKE_polyvec_basemul_acc_montgomery(&pA.vec[i], &mat[i], &sA);' "$OPT/ADKEX-512/dkecpa.c" &&
grep -qF 'DKE_polyvec_basemul_acc_montgomery(&pB.vec[i], &matt[i], &sB);' "$OPT/ADKEX-512/dkecpa.c" &&
grep -qF 'DKE_polyvec_basemul_acc_montgomery(&kB, &pA, &sB);' "$OPT/ADKEX-512/dkecpa.c" &&
grep -qF 'DKE_polyvec_basemul_acc_montgomery(&kA, &sA, &pB);' "$OPT/ADKEX-512/dkecpa.c" &&
grep -qF 'DKE_CCA_keygen_derand(pk_B, sk_B, coins);' "$OPT/ADKEX-512/adkex_derand.c" &&
grep -qF 'DKE_CCA_enc_derand(m2, ss_e, M_1, coins);' "$OPT/ADKEX-512/adkex_derand.c" &&
grep -qF 'DKE_CCA_dec(ss_s, sk_B, ct_S);' "$OPT/ADKEX-512/adkex_derand.c" &&
grep -qF 'DKE_CCA_dec(kdf_in, sk_e, m2);' "$OPT/ADKEX-512/adkex_derand.c" ||
    bad "cited ADKEX-512 source lines differ"
echo "source: verified ADKEX-512 Ref and Opt (-DDKE_NTT512_PACKED) accumulator and KEX call sites"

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
#include "dkecca.h"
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
    double l4 = (double)log2l(4.0L * 256.0L * w_odd);
    double l16 = (double)log2l(16.0L * 256.0L * w_odd);
    double l20 = (double)log2l(20.0L * 256.0L * w_odd);
    double lu = (double)log2l(256.0L * w_u8149);
    printf("  exact-conv: max_honest=[%d,%d] (8x=%d) max_unval=%d (8x=%d)\n",
           minh, maxh, 8 * maxh, maxu, 8 * maxu);
    printf("  exact-conv: odd_slot=2^%.2Lf 1call/static_dec=2^%.2f init_b(4)=2^%.2f sess(16)=2^%.2f sess+init(20)=2^%.2f unval_M1(8149)=2^%.2f\n",
           log2l(w_odd), l1, l4, l16, l20, lu);
    if (maxh != 4284 || minh != -4284 || maxu != 4317) return 1;
    if (fabs(l1 - (-65.73)) > 0.02 || fabs(l4 - (-63.73)) > 0.02 ||
        fabs(l16 - (-61.73)) > 0.02 || fabs(l20 - (-61.41)) > 0.02 ||
        fabs(lu - (-44.78)) > 0.02) return 1;
    return 0;
}

static int popcount_diff(const uint8_t *a, const uint8_t *b, int n) {
    int c = 0;
    for (int i = 0; i < n; i++) c += __builtin_popcount((unsigned)(a[i] ^ b[i]));
    return c;
}

static int check_natural_1slot(int nkeys) {
    int nat_total = 0, nat_ss_fail = 0, min_flips = 999, max_flips = 0;
    long long sum_flips = 0;
    for (int kid = 0; kid < nkeys; kid++) {
        uint8_t pkb[ADKEX_PKBITS / 8], skb[ADKEX_SKBITS / 8];
        uint8_t sta[ADKEX_STA_MAX_BITS / 8], stb[ADKEX_STB_MAX_BITS / 8];
        uint8_t m1[ADKEX_M1_BITS / 8], seed[48];
        unsigned long long pkbl = sizeof pkb, skbl = sizeof skb, stal = sizeof sta, stbl = sizeof stb, m1l = sizeof m1;
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(kid * 53 + i * 7 + 1);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        g_inj_call = -1; g_call = 0;
        if (kex_init_b(pkb, &pkbl, skb, &skbl, stb, &stbl) != 0) return 1;
        if (kex_generate_pass1_msg_a(NULL, 0, pkb, pkbl, sta, &stal, m1, &m1l) != 0) return 1;

        polyvec sB, sB_n, pB_base, pB_base_n;
        uint8_t sig[DKE_SIGNALBYTES];
        const uint8_t *ct_S = m1 + ADKEX_PKBITS / 8;
        DKE_CPA_unpacksk(&sB, skb);
        DKE_CPA_unpackciphertext(&pB_base, sig, ct_S);
        DKE_polyvec_ntt(&pB_base);
        for (int k = 0; k < DKE_K; k++) {
            sB_n.vec[k] = sB.vec[k]; DKE_poly_nttpack(&sB_n.vec[k]);
            pB_base_n.vec[k] = pB_base.vec[k]; DKE_poly_nttpack(&pB_base_n.vec[k]);
        }
        for (int i = 0; i < DKE_N / 2; i++) {
            int32_t sp = 0; int16_t bb[4][2];
            for (int k = 0; k < DKE_K; k++) for (int h = 0; h < 2; h++) {
                int16_t av = sB_n.vec[k].coeffs[2*i + h], bm = -32768, bbest = 0;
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
            __real_DKE_polyvec_basemul_acc_montgomery(&r_ship, &sB, &pB);
            r_ship_n = r_ship; DKE_poly_nttpack(&r_ship_n);

            poly r_ex_n = r_ship_n;
            int exact_diff_slots = 0;
            for (int j = 0; j < DKE_N / 2; j++) {
                int32_t ex = 0;
                for (int k = 0; k < DKE_K; k++) {
                    ex += fqmul_ref(sB_n.vec[k].coeffs[2*j],     pB_n.vec[k].coeffs[2*j + 1]);
                    ex += fqmul_ref(sB_n.vec[k].coeffs[2*j + 1], pB_n.vec[k].coeffs[2*j]);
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
    printf("  natural-1slot (%d real static keys, zero injection): cpa_ss_fail=%d/%d bit_flips=%d..%d (mean %.1f/%d)\n",
           nkeys, nat_ss_fail, nat_total, min_flips, max_flips,
           nat_total ? (double)sum_flips / nat_total : 0.0, DKE_SSBYTES * 8);
    return (nat_total > 0 && nat_ss_fail == nat_total) ? 0 : 1;
}

static int run_session_existing_key(uint8_t *pkb, unsigned long long pkbl,
                                    uint8_t *skb, unsigned long long skbl,
                                    uint8_t *ssa, uint8_t *ssb) {
    uint8_t sta[ADKEX_STA_MAX_BITS / 8], stb[ADKEX_STB_MAX_BITS / 8];
    uint8_t m1[ADKEX_M1_BITS / 8], m2[ADKEX_M2_BITS / 8];
    unsigned long long stal = sizeof sta, stbl = sizeof stb, m1l = sizeof m1, m2l = sizeof m2;
    unsigned long long ssal = ADKEX_SSBITS / 8, ssbl = ADKEX_SSBITS / 8;
    int r1 = kex_generate_pass1_msg_a(NULL, 0, pkb, pkbl, sta, &stal, m1, &m1l);
    int r2 = kex_generate_pass2_msg_b(skb, skbl, NULL, 0, m1, m1l, stb, &stbl, m2, &m2l);
    int ra = kex_derive_ss_a(NULL, 0, pkb, pkbl, m2, m2l, sta, stal, ssa, &ssal);
    int rb = kex_derive_ss_b(skb, skbl, NULL, 0, m1, m1l, stb, stbl, ssb, &ssbl);
    return (r1 == 0 && r2 == 1 && ra == 0 && rb == 0) ? 0 : 1;
}

static int run_full_with_init(uint8_t *ssa, uint8_t *ssb) {
    uint8_t pkb[ADKEX_PKBITS / 8], skb[ADKEX_SKBITS / 8], stb[ADKEX_STB_MAX_BITS / 8];
    unsigned long long pkbl = sizeof pkb, skbl = sizeof skb, stbl = sizeof stb;
    if (kex_init_b(pkb, &pkbl, skb, &skbl, stb, &stbl) != 0) return 1;
    return run_session_existing_key(pkb, pkbl, skb, skbl, ssa, ssb);
}

static int check_honest_500(void) {
    uint8_t ssa[ADKEX_SSBITS / 8], ssb[ADKEX_SSBITS / 8], seed[48];
    g_amin = 32767; g_amax = -32768; g_bmin = 32767; g_bmax = -32768;
    g_max_abs_s = 0; g_nat_wraps = 0; g_inj_call = -1; g_measure = 1;
    int fails = 0, call_err = 0;
    for (int t = 0; t < 500; t++) {
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(t * 37 + i * 11 + (t >> 8));
        init_random_number(&drng_algorithm, seed, sizeof seed);
        g_call = 0;
        if (run_full_with_init(ssa, ssb) != 0) return 1;
        if (g_call != 30) call_err++;
        if (memcmp(ssa, ssb, sizeof ssa) != 0) fails++;
    }
    g_measure = 0;
    printf("  honest-500: fails=%d/500 nat_wraps=%d calls_per_run=30 (err=%d) range=[%d,%d]x[%d,%d] max|S|=%d\n",
           fails, g_nat_wraps, call_err, g_amin, g_amax, g_bmin, g_bmax, g_max_abs_s);
    if (fails != 0 || g_nat_wraps != 0 || call_err != 0) return 1;
    if (g_amin != 0 || g_amax != 7680 || g_bmin != -3840 || g_bmax != 3840) return 1;
    return 0;
}

static int check_durable_and_all30(int do_full) {
    uint8_t pkb[ADKEX_PKBITS / 8], skb[ADKEX_SKBITS / 8], stb[ADKEX_STB_MAX_BITS / 8];
    uint8_t ssa[ADKEX_SSBITS / 8], ssb[ADKEX_SSBITS / 8], seed[48];
    unsigned long long pkbl = sizeof pkb, skbl = sizeof skb, stbl = sizeof stb;
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x71 + i * 9);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    g_inj_call = 0; g_inj_slot = 1; g_inj_sign = -1; g_call = 0;
    if (kex_init_b(pkb, &pkbl, skb, &skbl, stb, &stbl) != 0) return 1;
    g_inj_call = -1;
    int ndur = do_full ? 20 : 10, mism = 0, rc_err = 0;
    for (int t = 0; t < ndur; t++) {
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0xA3 + t * 17 + i * 3);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        if (run_session_existing_key(pkb, pkbl, skb, skbl, ssa, ssb) != 0) rc_err++;
        if (memcmp(ssa, ssb, sizeof ssa) != 0) mism++;
    }
    printf("  durable-init_b-wrap: api_err=%d silent_ss_disagree=%d/%d\n", rc_err, mism, ndur);
    if (rc_err != 0 || mism != ndur) return 1;

    if (do_full) {
        int rc30 = 0, m30 = 0;
        for (int c = 0; c < 30; c++) {
            for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x19 + c * 29 + i * 5);
            init_random_number(&drng_algorithm, seed, sizeof seed);
            g_inj_call = c; g_inj_slot = 1; g_inj_sign = -1; g_call = 0;
            if (run_full_with_init(ssa, ssb) != 0) rc30++;
            if (memcmp(ssa, ssb, sizeof ssa) != 0) m30++;
        }
        g_inj_call = -1;
        printf("  all-30-call-indices: api_err=%d silent_ss_disagree=%d/30\n", rc30, m30);
        if (rc30 != 0 || m30 != 30) return 1;
    }
    return 0;
}

static int check_site(int m, int do_full) {
    static const int targets[9] = {-1, 0, 4, 8, 12, 13, 17, 18, 24};
    static const char *names[9] = {
        "clean", "init_b:A*sB", "pass1:A*se", "pass1:AT*rS",
        "pass1:pkB*rS", "pass2:AT*rE", "pass2:pA*sB", "pass2:sB*ctS", "derA:se*m2"
    };
    if (m < 0 || m >= 9) return 1;
    uint8_t pkb[ADKEX_PKBITS / 8], skb[ADKEX_SKBITS / 8], stb[ADKEX_STB_MAX_BITS / 8];
    uint8_t ssa[ADKEX_SSBITS / 8], ssb[ADKEX_SSBITS / 8], seed[48];
    unsigned long long pkbl = sizeof pkb, skbl = sizeof skb, stbl = sizeof stb;
    int reuse_static = (m >= 2);
    if (reuse_static) {
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x55 + m * 11 + i * 3);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        g_inj_call = -1; g_call = 0;
        if (kex_init_b(pkb, &pkbl, skb, &skbl, stb, &stbl) != 0) return 1;
    }
    g_inj_call = targets[m];
    int ntrials = (m == 0) ? (do_full ? 50 : 20) : (do_full ? 512 : 20);
    int rc_err = 0, mism = 0;
    for (int t = 0; t < ntrials; t++) {
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x31 + m * 7 + t * 13 + i * 5 + (t >> 8));
        init_random_number(&drng_algorithm, seed, sizeof seed);
        g_inj_slot = 2 * (t % (DKE_N / 2)) + 1;
        g_inj_sign = (t < DKE_N / 2) ? -1 : +1;
        if (reuse_static) {
            g_call = 4;
            if (run_session_existing_key(pkb, pkbl, skb, skbl, ssa, ssb) != 0) rc_err++;
        } else {
            g_call = 0;
            if (run_full_with_init(ssa, ssb) != 0) rc_err++;
        }
        if (memcmp(ssa, ssb, sizeof ssa) != 0) mism++;
    }
    g_inj_call = -1;
    printf("  single-wrap %-13s: api_err=%d silent_ss_disagree=%d/%d\n", names[m], rc_err, mism, ntrials);
    int exp = (m == 0) ? 0 : ntrials;
    return (rc_err == 0 && mism == exp) ? 0 : 1;
}
#endif

int main(int argc, char **argv) {
#if DKE_MODE == 512
    if (argc >= 3 && strcmp(argv[1], "site") == 0)
        return check_site(atoi(argv[2]), 1);
    if (argc >= 2 && strcmp(argv[1], "honest") == 0)
        return check_honest_500();
    if (argc >= 2 && strcmp(argv[1], "base") == 0) {
        if (check_const("max-honest+", 7633,  3834, 256)) return 1;
        if (check_const("max-honest-", 7633, -3834, 256)) return 1;
        if (check_const("unval-M1+",   8149,  3834, 256)) return 1;
        if (check_const("unval-M1-",   8149, -3834, 256)) return 1;
        if (check_const("small-ctrl",     1,     1,   0)) return 1;
        if (check_exact_conv()) return 1;
        if (check_natural_1slot(10)) return 1;
        if (check_durable_and_all30(1)) return 1;
        return 0;
    }
    if (check_const("max-honest+", 7633,  3834, 256)) return 1;
    if (check_const("max-honest-", 7633, -3834, 256)) return 1;
    if (check_const("unval-M1+",   8149,  3834, 256)) return 1;
    if (check_const("unval-M1-",   8149, -3834, 256)) return 1;
    if (check_const("small-ctrl",     1,     1,   0)) return 1;
    if (check_natural_1slot(2)) return 1;
    if (check_durable_and_all30(0)) return 1;
    for (int m = 0; m < 9; m++) if (check_site(m, 0)) return 1;
#else
    (void)argc; (void)argv;
    if (check_const("q3329-ctrl+", 3328,  1664, 0)) return 1;
    if (check_const("q3329-ctrl-", 3328, -1664, 0)) return 1;
#endif
    return 0;
}
C

CORE_REF='sm3.c dke_sm3.c dke_hash.c reduce.c ntt.c poly.c polyvec.c random_sampling.c dke_utils.c packing.c verify.c dkecpa.c dkecca.c randombytes.c drng.c auxfunc.c adkex_derand.c KEX_AlgorithmInstance.c'
CORE_OPT="$CORE_REF avx2/ntt_avx2.c avx2/poly_avx2.c avx2/consts_avx2.c avx2/consts512_avx2.c avx2/verify_avx2.c avx2/rejsample_avx2.c avx2-512p/consts.c avx2-dkek/consts.c"
ASM_OPT='avx2-linux/ntt256_avx2.S avx2-linux/ntt_dkek_avx2.S avx2-linux/ntt_tobytes_avx2.S avx2-linux/invntt256_avx2.S avx2-linux/invntt_dkek_avx2.S avx2-linux/ntt512_avx2.S avx2-linux/invntt512_avx2.S avx2-linux/basemul_avx2.S avx2-linux/basemul_dkek_avx2.S avx2-linux/basemul512_avx2.S avx2-512/ntt512.S avx2-512p/ntt.S avx2-512p/invntt.S avx2-512p/basemul.S avx2-512p/shuffle.S avx2-512p/fq.S avx2-linux/poly_ops_avx2.S avx2-linux/ntt_large_avx2.S avx2-linux/ntt_large512_avx2.S avx2-linux/ntt_unrolled_avx2.S avx2-dkek/ntt.S avx2-dkek/invntt.S avx2-dkek/basemul.S avx2-dkek/shuffle.S avx2-dkek/fq.S'

build_ref() {
    mode=$1 out=$2 wrap=$3
    dir="$REF/ADKEX-$mode" o="$s/o_r$mode"; mkdir -p "$o"; i=0
    cf="-std=gnu99 -O2 -fcommon -DDKE_FORCE_SCALAR -DADKEX_MODE=$mode -DDKE_MODE=$mode -DDKE_HASH=0 -DDKE_RANDOM=0 -I$dir -w"
    for f in $CORE_REF; do gcc $cf -c "$dir/$f" -o "$o/c$i.o"; i=$((i+1)); done
    gcc $cf -c "$s/drv.c" -o "$o/drv.o"
    gcc -O2 $wrap "$o"/*.o -o "$out" -lm
}

build_opt512() {
    dir="$OPT/ADKEX-512" o="$s/o_opt"; mkdir -p "$o"; i=0
    cf="-std=gnu99 -O3 -fcommon -I$dir -mavx2 -DDKM_LINUX -DDKE_AVX2_NTT256_ASM -DDKE_NTT512_PACKED -DADKEX_MODE=512 -DDKE_MODE=512 -DDKE_HASH=0 -DDKE_RANDOM=0 -w"
    aif="-I$dir/avx2-linux -I$dir/avx2 -I$dir/avx2-dkek -I$dir/avx2-512p -DDKEK_K=3"
    for f in $CORE_OPT; do gcc $cf -c "$dir/$f" -o "$o/c$i.o"; i=$((i+1)); done
    for f in $ASM_OPT; do gcc $cf $aif -c "$dir/$f" -o "$o/a$i.o"; i=$((i+1)); done
    gcc $cf -c "$s/drv.c" -o "$o/drv.o"
    gcc -O3 -Wl,--wrap=DKE_polyvec_basemul_acc_montgomery "$o"/*.o -o "$s/opt512" -lm
}

build_ref 256 "$s/ref256" "" >"$s/b_r256.log" 2>&1 &
p1=$!
build_ref 512 "$s/ref512" "-Wl,--wrap=DKE_polyvec_basemul_acc_montgomery" >"$s/b_r512.log" 2>&1 &
p2=$!
build_opt512 >"$s/b_opt.log" 2>&1 &
p3=$!
wait "$p1" || { cat "$s/b_r256.log"; bad "ADKEX-256 Reference build failed"; }
wait "$p2" || { cat "$s/b_r512.log"; bad "ADKEX-512 Reference build failed"; }
wait "$p3" || { cat "$s/b_opt.log"; bad "ADKEX-512 Optimized build failed"; }

"$s/ref256" >"$s/out_r256" & pr256=$!
"$s/ref512" >"$s/out_r512" & pr512=$!
"$s/opt512" base >"$s/out_ob" & pob=$!
"$s/opt512" honest >"$s/out_oh" & poh=$!
pids=""
for m in 0 1 2 3 4 5 6 7 8; do
    "$s/opt512" site "$m" >"$s/out_os$m" &
    pids="$pids $!"
done

wait "$pr256" || { cat "$s/out_r256"; bad "ADKEX-256 control failed"; }
wait "$pr512" || { cat "$s/out_r512"; bad "ADKEX-512 Reference check failed"; }
wait "$pob"   || { cat "$s/out_ob";   bad "ADKEX-512 Optimized base check failed"; }
wait "$poh"   || { cat "$s/out_oh";   bad "ADKEX-512 Optimized honest-500 check failed"; }
m=0
for pid in $pids; do
    wait "$pid" || { cat "$s/out_os$m"; bad "ADKEX-512 Optimized site $m check failed"; }
    m=$((m + 1))
done

echo "ADKEX-256 Reference (control):"
cat "$s/out_r256"
echo "ADKEX-512 Reference (scalar):"
cat "$s/out_r512"
echo "ADKEX-512 Optimized (official -DDKE_NTT512_PACKED):"
cat "$s/out_ob" "$s/out_oh"
for m in 0 1 2 3 4 5 6 7 8; do cat "$s/out_os$m"; done

echo "ATTACK $id ADKEX-512 PROOF GAP: DKE_polyvec_basemul_acc_montgomery overflows int16_t on in-range [0,7680]x[-3840,3840] inputs in Reference and official Optimized (-DDKE_NTT512_PACKED) builds; static decapsulation wraps at modelled rate 2^-65.73 (2^-61.73 per 16-call honest session, 2^-63.73 durable broken static pk_B, 2^-44.78 unvalidated peer M_1=8149), natural 1-slot wraps fail 100% of CPA reconciliations, and exhaustive 512/512 single-slot wraps silently disagree on session keys with API status 0"
exit 0
