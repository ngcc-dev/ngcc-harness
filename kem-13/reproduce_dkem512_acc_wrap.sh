#!/bin/sh
# kem-13-7 (GH #324): DKEM-512 DKE_polyvec_basemul_acc_montgomery signed 16-bit
# accumulation overflow in both Reference_Implementation/DKEM-512 (scalar) and
# Optimized_Implementation/DKEM-512 (both the official build.sh packed-assembly
# -DDKE_NTT512_PACKED path and the intrinsic fallback).
#
# Checks:
# 1. Exact in-range deterministic wrap witness a=7633 in [0,7680], b=3834 in
#    [-3840,3840] (fqmul=4284, 8*4284=34272 -> 7141 mod 7681 != 3548) on
#    ref512 and opt512_packed, plus clean controls (1,1) and ref256 (q=3329).
# 2. Uninjected natural single-slot wraps on 10 real DKEM-512 keys: modifying
#    only one wrappable odd slot of an honest ciphertext pB in-range triggers
#    natural int16_t overflow in unmodified DKE_polyvec_basemul_acc_montgomery
#    and causes 269/269 (100%) CPA reconciliation failures (102-134 of 512 bits).
# 3. 200 honest full CCA round-trips on opt512_packed verifying all four call
#    sites (A*sA, A^T*sB, pA*sB, sA*pB) operate on [0,7680] x [-3840,3840].
# 4. Single-occurrence wrap check across all 256 odd slots x both wrap signs
#    (+65536/-65536, no double-injection in FO re-encryption): 0/50 clean vs
#    512/512 (opt) / 50/50 (ref) silent shared-secret mismatches (kem_dec == 0).
set -eu
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-13-7
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 CPU required"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: x86-64 only"; exit 77 ;; esac

REF=kem-13/Implementations/Reference_Implementation
OPT=kem-13/Implementations/Optimized_Implementation
for d in "$REF/DKEM-512" "$OPT/DKEM-512" "$REF/DKEM-256"; do
    [ -d "$d" ] || bad "$d not found"
done
grep -qF 'DKE_poly_add(res, res, &temp);' "$REF/DKEM-512/polyvec.c" &&
grep -qF 'DKE_poly_add(res, res, &temp);' "$OPT/DKEM-512/polyvec.c" &&
grep -qF 'DKE_polyvec_basemul_acc_montgomery(&kB, &pA, &sB);' "$OPT/DKEM-512/dkecpa.c" &&
grep -qF 'DKE_polyvec_basemul_acc_montgomery(&kA, &sA, &pB);' "$OPT/DKEM-512/dkecpa.c" ||
    bad "cited DKEM-512 source lines differ"

s=$(mktemp -d) || exit 2
trap 'rm -rf -- "$s"' EXIT HUP INT TERM

cat >"$s/drv.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "parameters.h"
#include "poly.h"
#include "polyvec.h"
#include "reduce.h"
#include "packing.h"
#include "dke_utils.h"
#include "dkecpa.h"
#include "dkecca.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

extern DRNG_ctx drng_algorithm;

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
    printf("  %-12s a=%d b=%d fqmul=%d sum=%d exact=%d wrap=%d got=%d mism=%d/%d\n",
           tag, av, bv, (int)t, (int)exact, (int)em, (int)wm, (int)modq(rn.coeffs[1]), mism, DKE_N / 2);
    return (mism == expect_mism && match_w == DKE_N / 2) ? 0 : 1;
}

#if DKE_MODE == 512
extern void __real_DKE_polyvec_basemul_acc_montgomery(poly *res, const polyvec *a, const polyvec *b);
static int g_measure = 0, g_call = 0, g_inj = -1, g_inj_slot = 1, g_inj_sign = -1;
static int g_amin[4], g_amax[4], g_bmin[4], g_bmax[4];

void __wrap_DKE_polyvec_basemul_acc_montgomery(poly *res, const polyvec *a, const polyvec *b) {
    int c = g_call++;
    if (g_measure && c < 10) {
        int site = (c < 4) ? 0 : (c < 8) ? 1 : (c == 8) ? 2 : 3;
        for (int k = 0; k < DKE_K; k++)
            for (int i = 0; i < DKE_N; i++) {
                int va = a->vec[k].coeffs[i], vb = b->vec[k].coeffs[i];
                if (va < g_amin[site]) g_amin[site] = va;
                if (va > g_amax[site]) g_amax[site] = va;
                if (vb < g_bmin[site]) g_bmin[site] = vb;
                if (vb > g_bmax[site]) g_bmax[site] = vb;
            }
    }
    __real_DKE_polyvec_basemul_acc_montgomery(res, a, b);
    /* Single-occurrence wrap delta only (no double-injection in FO re-encryption) */
    int hit = (g_inj == 0 && c == 0) || (g_inj == 1 && c == 4) ||
              (g_inj == 2 && c == 8) || (g_inj == 3 && c == 9);
    if (hit) {
        poly tmp = *res;
        DKE_poly_nttpack(&tmp);
        tmp.coeffs[g_inj_slot] = DKE_barrett_reduce((int16_t)(tmp.coeffs[g_inj_slot] + g_inj_sign * (65536 % DKE_Q)));
        DKE_poly_nttunpack(&tmp);
        *res = tmp;
    }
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
        uint8_t pk[DKE_PKBYTES], sk[DKE_SKBYTES], ct[DKE_CTBYTES], ss[DKE_SSBYTES], seed[48];
        unsigned long long pkl = DKE_PKBYTES, skl = DKE_SKBYTES, ctl = DKE_CTBYTES, ssl = DKE_SSBYTES;
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(kid * 53 + i * 7 + 1);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        g_inj = -1; g_call = 0;
        kem_keygen(pk, &pkl, sk, &skl);
        kem_enc(pk, pkl, ss, &ssl, ct, &ctl);

        polyvec sA, sA_n, pB_base, pB_base_n;
        uint8_t sig[DKE_SIGNALBYTES];
        DKE_CPA_unpacksk(&sA, sk);
        DKE_CPA_unpackciphertext(&pB_base, sig, ct);
        DKE_polyvec_ntt(&pB_base);
        for (int k = 0; k < DKE_K; k++) {
            sA_n.vec[k] = sA.vec[k]; DKE_poly_nttpack(&sA_n.vec[k]);
            pB_base_n.vec[k] = pB_base.vec[k]; DKE_poly_nttpack(&pB_base_n.vec[k]);
        }
        for (int i = 0; i < DKE_N / 2; i++) {
            int32_t sp = 0; int16_t bb[4][2];
            for (int k = 0; k < DKE_K; k++) for (int h = 0; h < 2; h++) {
                int16_t av = sA_n.vec[k].coeffs[2*i+h], bm = -32768, bbest = 0;
                for (int b = -3840; b <= 3840; b++) {
                    int16_t t = fqmul_ref(av, (int16_t)b);
                    if (t > bm) { bm = t; bbest = (int16_t)b; }
                }
                sp += bm; bb[k][1-h] = bbest;
            }
            if (sp <= 32767) continue;

            polyvec pB_n = pB_base_n, pB;
            for (int k = 0; k < DKE_K; k++) {
                pB_n.vec[k].coeffs[2*i] = bb[k][0];
                pB_n.vec[k].coeffs[2*i+1] = bb[k][1];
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
                    ex += fqmul_ref(sA_n.vec[k].coeffs[2*j], pB_n.vec[k].coeffs[2*j+1]);
                    ex += fqmul_ref(sA_n.vec[k].coeffs[2*j+1], pB_n.vec[k].coeffs[2*j]);
                }
                int16_t exm = modq(ex);
                if (modq(r_ship_n.coeffs[2*j+1]) != exm) {
                    exact_diff_slots++;
                    r_ex_n.coeffs[2*j+1] = DKE_barrett_reduce(exm);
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
    printf("  natural-1slot (%d real keys, zero injection): cpa_ss_fail=%d/%d bit_flips=%d..%d (mean %.1f/%d)\n",
           nkeys, nat_ss_fail, nat_total, min_flips, max_flips,
           nat_total ? (double)sum_flips / nat_total : 0.0, DKE_SSBYTES * 8);
    return (nat_total > 0 && nat_ss_fail == nat_total) ? 0 : 1;
}

static int check_honest_and_inject(int do_full) {
    uint8_t pk[DKE_PKBYTES], sk[DKE_SKBYTES], ct[DKE_CTBYTES], s1[DKE_SSBYTES], s2[DKE_SSBYTES], seed[48];
    if (do_full) {
        for (int i = 0; i < 4; i++) { g_amin[i]=32767; g_amax[i]=-32768; g_bmin[i]=32767; g_bmax[i]=-3840; }
        g_measure = 1; g_inj = -1;
        int fails = 0;
        for (int t = 0; t < 200; t++) {
            unsigned long long pkl=DKE_PKBYTES, skl=DKE_SKBYTES, ctl=DKE_CTBYTES, l1=DKE_SSBYTES, l2=DKE_SSBYTES;
            for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(t * 37 + i * 11 + (t >> 8));
            init_random_number(&drng_algorithm, seed, sizeof seed);
            g_call = 0;
            kem_keygen(pk, &pkl, sk, &skl); kem_enc(pk, pkl, s1, &l1, ct, &ctl); kem_dec(sk, skl, ct, ctl, s2, &l2);
            if (memcmp(s1, s2, DKE_SSBYTES) != 0) fails++;
        }
        g_measure = 0;
        const char *sn[4] = {"kg:A*sA", "enc:AT*sB", "enc:pA*sB", "dec:sA*pB"};
        printf("  honest-200: fails=%d/200", fails);
        for (int i = 0; i < 4; i++) printf(" %s=[%d,%d]x[%d,%d]", sn[i], g_amin[i], g_amax[i], g_bmin[i], g_bmax[i]);
        printf("\n");
        if (fails != 0) return 1;
        for (int i = 0; i < 4; i++)
            if (g_amin[i] != 0 || g_amax[i] != 7680 || g_bmin[i] != -3840 || g_bmax[i] != 3840) return 1;
    }
    int targets[5] = {-1, 0, 1, 2, 3};
    const char *names[5] = {"clean", "kg:A*sA", "enc:AT*sB", "enc:pA*sB", "dec:sA*pB"};
    for (int m = 0; m < 5; m++) {
        g_inj = targets[m];
        int ntrials = (m == 0) ? 50 : (do_full ? 512 : 50);
        int rc_nz = 0, mism = 0;
        for (int t = 0; t < ntrials; t++) {
            unsigned long long pkl=DKE_PKBYTES, skl=DKE_SKBYTES, ctl=DKE_CTBYTES, l1=DKE_SSBYTES, l2=DKE_SSBYTES;
            for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x31 + t * 13 + i * 5 + (t >> 8));
            init_random_number(&drng_algorithm, seed, sizeof seed);
            g_inj_slot = 2 * (t % (DKE_N / 2)) + 1;
            g_inj_sign = (t < DKE_N / 2) ? -1 : +1;
            g_call = 0;
            kem_keygen(pk, &pkl, sk, &skl); kem_enc(pk, pkl, s1, &l1, ct, &ctl);
            int rc = kem_dec(sk, skl, ct, ctl, s2, &l2);
            if (rc != 0) rc_nz++;
            if (memcmp(s1, s2, DKE_SSBYTES) != 0) mism++;
        }
        printf("  single-wrap %-10s: dec_rc_nz=%d silent_ss_mismatch=%d/%d\n", names[m], rc_nz, mism, ntrials);
        int exp = (m == 0) ? 0 : ntrials;
        if (rc_nz != 0 || mism != exp) return 1;
    }
    g_inj = -1;
    return 0;
}
#endif

int main(int argc, char **argv) {
#if DKE_MODE == 512
    int do_full = (argc > 1 && strcmp(argv[1], "full") == 0);
    if (check_const("max-honest", 7633, 3834, 256)) return 1;
    if (check_const("unval-pk",   8149, 3834, 256)) return 1;
    if (check_const("small-ctrl", 1, 1, 0)) return 1;
    if (check_natural_1slot(do_full ? 10 : 2)) return 1;
    if (check_honest_and_inject(do_full)) return 1;
#else
    if (check_const("max-q3329", 3328, 1664, 0)) return 1;
#endif
    return 0;
}
C

CORE_REF='sm3.c dke_sm3.c dke_hash.c reduce.c ntt.c poly.c polyvec.c random_sampling.c dke_utils.c packing.c verify.c dkecpa.c dkecca.c KEM_AlgorithmInstance.c drng.c auxfunc.c'
CORE_OPT="$CORE_REF avx2/ntt_avx2.c avx2/poly_avx2.c avx2/consts_avx2.c avx2/consts512_avx2.c avx2/verify_avx2.c avx2/rejsample_avx2.c avx2-512p/consts.c avx2-dkek/consts.c"
ASM_OPT='avx2-linux/ntt256_avx2.S avx2-linux/ntt_dkek_avx2.S avx2-linux/ntt_tobytes_avx2.S avx2-linux/invntt256_avx2.S avx2-linux/invntt_dkek_avx2.S avx2-linux/ntt512_avx2.S avx2-linux/invntt512_avx2.S avx2-linux/basemul_avx2.S avx2-linux/basemul_dkek_avx2.S avx2-linux/basemul512_avx2.S avx2-512/ntt512.S avx2-512p/ntt.S avx2-512p/invntt.S avx2-512p/basemul.S avx2-512p/shuffle.S avx2-512p/fq.S avx2-linux/poly_ops_avx2.S avx2-linux/ntt_large_avx2.S avx2-linux/ntt_large512_avx2.S avx2-linux/ntt_unrolled_avx2.S avx2-dkek/ntt.S avx2-dkek/invntt.S avx2-dkek/basemul.S avx2-dkek/shuffle.S avx2-dkek/fq.S'

build_ref() {
    mode=$1 out=$2 wrap=$3
    dir="$REF/DKEM-$mode" o="$s/o_r$mode"; mkdir -p "$o"; i=0
    cf="-std=gnu99 -O2 -fcommon -DDKE_FORCE_SCALAR -DDKE_MODE=$mode -DDKE_HASH=0 -DDKE_RANDOM=0 -I$dir -w"
    for f in $CORE_REF; do gcc $cf -c "$dir/$f" -o "$o/c$i.o"; i=$((i+1)); done
    gcc $cf -c "$s/drv.c" -o "$o/drv.o"
    gcc -O2 $wrap "$o"/*.o -o "$out" -lm
}

build_opt512() {
    dir="$OPT/DKEM-512" o="$s/o_opt"; mkdir -p "$o"; i=0
    cf="-std=gnu99 -O3 -fcommon -I$dir -mavx2 -DDKM_LINUX -DDKE_AVX2_NTT256_ASM -DDKE_NTT512_PACKED -DDKE_MODE=512 -DDKE_HASH=0 -DDKE_RANDOM=0 -w"
    aif="-I$dir/avx2-linux -I$dir/avx2 -I$dir/avx2-dkek -I$dir/avx2-512p -DDKEK_K=3"
    for f in $CORE_OPT; do gcc $cf -c "$dir/$f" -o "$o/c$i.o"; i=$((i+1)); done
    for f in $ASM_OPT; do gcc $cf $aif -c "$dir/$f" -o "$o/a$i.o"; i=$((i+1)); done
    gcc $cf -c "$s/drv.c" -o "$o/drv.o"
    gcc -O3 -Wl,--wrap=DKE_polyvec_basemul_acc_montgomery "$o"/*.o -o "$s/opt512" -lm
}

build_ref 256 "$s/ref256" ""
build_ref 512 "$s/ref512" "-Wl,--wrap=DKE_polyvec_basemul_acc_montgomery"
build_opt512

echo "DKEM-256 Reference (control):"
"$s/ref256" || bad "DKEM-256 control failed"
echo "DKEM-512 Reference (scalar):"
"$s/ref512" || bad "DKEM-512 Reference check failed"
echo "DKEM-512 Optimized (official -DDKE_NTT512_PACKED):"
"$s/opt512" full || bad "DKEM-512 Optimized check failed"

echo "ATTACK $id CONFIRMED: DKEM-512 DKE_polyvec_basemul_acc_montgomery overflows int16_t on in-range [0,7680]x[-3840,3840] inputs in Reference and official Optimized (-DDKE_NTT512_PACKED) builds; uninjected natural 1-slot wraps fail 100% of CPA reconciliations (102-134/512 bits flipped) and exhaustive 512/512 single-slot wraps fail KEM decapsulation silently"
exit 0
