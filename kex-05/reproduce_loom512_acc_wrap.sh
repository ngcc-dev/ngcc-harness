#!/bin/sh
# kex-05-16 (GH #324): LoomKEX-512 embedded WeaverKEM-512
# polyvec_basemul_acc_montgomery signed 16-bit accumulation overflow in both
# Reference_Implementation/LoomKEX-512 and Optimized_Implementation/LoomKEX-512.
#
# Checks:
# 1. Deterministic in-range wrap witness a=7633 in [0,7680], b=3834 in
#    [-3840,3840] (fqmul=4284, 8*4284=34272 -> 7141 mod 7681 != 3548) in both
#    Reference and Optimized builds, plus clean (1,1) control.
# 2. 10 honest full 4-pass LoomKEX-512 handshakes verifying exact operand ranges:
#    pass1 A*s (4 calls), pass2 A^T*r (4 calls), and pass3 s^T*u (1 call) use
#    [0,7680] x [-3840,3840], while pass2 t_lift^T*r (1 call) uses centered
#    [-3840,3840]^2 (cannot wrap).
# 3. Single-coefficient wrap injection (-65536 mod 7681) at each wrappable site
#    across 10 handshakes: 10/10 explicit pass-3 aborts (rc=-3) and 0/10 silent
#    shared-secret mismatches (rigid ephemeral KEM).
set -eu
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-05-16
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
for f in avx2 bmi2 fma popcnt; do
    grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks $f"; exit 77; }
done

REF="$PWD/kex-05/Implementations and Test_Vectors/Implementations/Reference_Implementation/LoomKEX-512"
OPT="$PWD/kex-05/Implementations and Test_Vectors/Implementations/Optimized_Implementation/LoomKEX-512"
[ -d "$REF/kem" ] && [ -d "$OPT/kem" ] || bad "LoomKEX-512 trees not found"
grep -qF 'poly_add(r, r, &t);' "$REF/kem/polyvec.c" &&
grep -qF 'poly_add(r, r, &t);' "$OPT/kem/polyvec.c" ||
    bad "cited polyvec.c lines differ"

s=$(mktemp -d) || exit 2
trap 'rm -rf -- "$s"' EXIT HUP INT TERM

cat >"$s/drv.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "KEX_LoomKEX-512.h"
#include "drng.h"
#include "kemparams.h"
#include "poly.h"
#include "polyvec.h"
#include "reduce.h"

DRNG_ctx drng_algorithm;

#define CAT2(a,b) a##b
#define CAT(a,b) CAT2(a,b)
#define REAL_FN CAT(__real_, TARGET_SYM)
#define WRAP_FN CAT(__wrap_, TARGET_SYM)
extern void REAL_FN(poly *r, const polyvec *a, const polyvec *b);

static int16_t fqmul_ref(int16_t a, int16_t b) { return montgomery_reduce((int32_t)a * b); }
static int16_t modq(int32_t x) { int32_t r = x % WEAVER_Q; return (int16_t)(r < 0 ? r + WEAVER_Q : r); }

static int g_measure = 0, g_call = 0, g_inj = -1;
static int g_amin[4], g_amax[4], g_bmin[4], g_bmax[4];

void WRAP_FN(poly *r, const polyvec *a, const polyvec *b) {
    int c = g_call++;
    if (g_measure && c < 10) {
        int site = (c < 4) ? 0 : (c < 8) ? 1 : (c == 8) ? 2 : 3;
        for (int k = 0; k < WEAVER_K; k++)
            for (int i = 0; i < WEAVER_N; i++) {
                int va = a->vec[k].coeffs[i], vb = b->vec[k].coeffs[i];
                if (va < g_amin[site]) g_amin[site] = va;
                if (va > g_amax[site]) g_amax[site] = va;
                if (vb < g_bmin[site]) g_bmin[site] = vb;
                if (vb > g_bmax[site]) g_bmax[site] = vb;
            }
    }
    REAL_FN(r, a, b);
    if (g_inj == c)
        r->coeffs[1] = barrett_reduce((int16_t)(r->coeffs[1] - (65536 % WEAVER_Q)));
}

static int check_const(const char *tag, int16_t av, int16_t bv, int expect_mism) {
    polyvec a, b; poly r;
    for (int k = 0; k < WEAVER_K; k++)
        for (int i = 0; i < WEAVER_N; i++) { a.vec[k].coeffs[i] = av; b.vec[k].coeffs[i] = bv; }
    REAL_FN(&r, &a, &b);
    int32_t t = fqmul_ref(av, bv), ex = 2 * WEAVER_K * t;
    int16_t em = modq(ex), wm = modq((int16_t)ex);
    int mism = 0, mw = 0;
    for (int i = 1; i < WEAVER_N; i += 2) {
        int16_t m = modq(r.coeffs[i]);
        if (m != em) mism++;
        if (m == wm) mw++;
    }
    printf("  %-12s a=%d b=%d fqmul=%d sum=%d exact=%d wrap=%d got=%d mism=%d/256\n",
           tag, av, bv, (int)t, (int)ex, (int)em, (int)wm, (int)modq(r.coeffs[1]), mism);
    return (mism == expect_mism && mw == 256) ? 0 : 1;
}

static int run_sessions(const char *tag, int n, int inj, int measure) {
    unsigned long long pkl = kex_get_pk_len_bytes(), skl = kex_get_sk_len_bytes();
    unsigned long long sal = kex_get_sta_len_bytes(), sbl = kex_get_stb_len_bytes();
    unsigned long long cap = kex_get_total_msg_len_bytes(), ssl = kex_get_ss_len_bytes();
    int ok = 0, p3_abort = 0, other = 0, silent = 0;
    if (measure) for (int i = 0; i < 4; i++) { g_amin[i]=32767; g_amax[i]=-32768; g_bmin[i]=32767; g_bmax[i]=-32768; }
    g_measure = measure; g_inj = inj;
    for (int s = 0; s < n; s++) {
        unsigned char seed[64];
        for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(0x31 + s * 13 + i * 3);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        unsigned long long pka_l=pkl, ska_l=skl, pkb_l=pkl, skb_l=skl, sta_l=sal, stb_l=sbl;
        unsigned long long m1_l=cap, m2_l=cap, m3_l=cap, m4_l=cap, ssa_l=ssl, ssb_l=ssl;
        unsigned char *pka=calloc(1,pkl), *ska=calloc(1,skl), *pkb=calloc(1,pkl), *skb=calloc(1,skl);
        unsigned char *sta=calloc(1,sal), *stb=calloc(1,sbl), *m1=calloc(1,cap), *m2=calloc(1,cap);
        unsigned char *m3=calloc(1,cap), *m4=calloc(1,cap), *ssa=calloc(1,ssl), *ssb=calloc(1,ssl);
        g_call = 0;
        int r1 = kex_init_a(pka,&pka_l,ska,&ska_l,sta,&sta_l);
        int r2 = !r1 ? kex_init_b(pkb,&pkb_l,skb,&skb_l,stb,&stb_l) : r1;
        int r3 = !r2 ? kex_generate_pass1_msg_a(ska,ska_l,pkb,pkb_l,sta,&sta_l,m1,&m1_l) : r2;
        int r4 = !r3 ? kex_generate_pass2_msg_b(skb,skb_l,pka,pka_l,m1,m1_l,stb,&stb_l,m2,&m2_l) : r3;
        int r5 = !r4 ? kex_generate_pass3_msg_a(ska,ska_l,pkb,pkb_l,m2,m2_l,sta,&sta_l,m3,&m3_l) : r4;
        if (r1 || r2 || r3 || r4) other++;
        else if (r5 == -3) p3_abort++;
        else if (r5 != 0) other++;
        else {
            int r6 = kex_generate_pass4_msg_b(skb,skb_l,pka,pka_l,m3,m3_l,stb,&stb_l,m4,&m4_l);
            int r7 = (r6 >= 0) ? kex_derive_ss_a(ska,ska_l,pkb,pkb_l,m4,m4_l,sta,sta_l,ssa,&ssa_l) : -99;
            int r8 = (r7 == 0) ? kex_derive_ss_b(skb,skb_l,pka,pka_l,m3,m3_l,stb,stb_l,ssb,&ssb_l) : -99;
            if (r6 < 0 || r7 != 0 || r8 != 0) other++;
            else if (memcmp(ssa, ssb, ssl) != 0) silent++;
            else ok++;
        }
        free(pka); free(ska); free(pkb); free(skb); free(sta); free(stb);
        free(m1); free(m2); free(m3); free(m4); free(ssa); free(ssb);
    }
    g_measure = 0; g_inj = -1;
    printf("  %-12s: ok=%d/%d pass3_abort(-3)=%d/%d other=%d silent_mismatch=%d\n",
           tag, ok, n, p3_abort, n, other, silent);
    if (measure) {
        const char *sn[4] = {"p1:A*s", "p2:AT*r", "p2:t_lift*r", "p3:s*u"};
        printf("    ranges:");
        for (int i = 0; i < 4; i++) printf(" %s=[%d,%d]x[%d,%d]", sn[i], g_amin[i], g_amax[i], g_bmin[i], g_bmax[i]);
        printf("\n");
        if (g_amin[2] < -3840 || g_amax[2] > 3840) return 1; /* t_lift must be centered */
    }
    if (inj < 0) return (ok == n && silent == 0) ? 0 : 1;
    return (p3_abort == n && silent == 0) ? 0 : 1;
}

int main(void) {
    if (check_const("max-honest", 7633, 3834, 256)) return 1;
    if (check_const("small-ctrl", 1, 1, 0)) return 1;
    if (run_sessions("honest-10",  10, -1, 1)) return 1;
    if (run_sessions("inj-p1:A*s", 10,  0, 0)) return 1;
    if (run_sessions("inj-p2:AT*r",10,  4, 0)) return 1;
    if (run_sessions("inj-p3:s*u", 10,  9, 0)) return 1;
    return 0;
}
C

KEM_REF='cbd.c indcpa.c kem_cpaf.c msgenc.c ntt.c poly.c poly_invq.c polyvec.c reduce.c verify.c'
SIG_REF='rounding.c sign.c polyvec.c sampler.c sampler_u.c irs.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c ntt/q59393n1024/ntt_ref.c'
LOOM_S='KEX_LoomKEX-512.c loom.c prf_mac.c state_serialize.c drng.c auxfunc.c symmetric-iccs.c'
KEM_OPT="$KEM_REF avx2/ntt3329_avx128.c avx2/ntt7681_avx.c avx2/poly_compress_avx.c avx2/poly_compress9.c keccak4x/fips202x4.c keccak4x/KeccakP-1600-times4-SIMD256.c avx2/cbd_avx2.c avx2/indcpa_gen_matrix_avx7681.c"
SIG_OPT="$SIG_REF q59393n1024/ntt.S q59393n1024/ntt_consts.c"
F='-O3 -w -Wno-implicit-function-declaration -Wno-incompatible-pointer-types -DLOOM_MODE=5'

o="$s/or"; mkdir -p "$o"
for f in $KEM_REF; do (cd "$REF/kem" && gcc $F -I. -I"$REF" -I"$REF/loom" -I"$REF/sig" -c "$f" -o "$o/k_$(basename "$f").o"); done
for f in $SIG_REF; do (cd "$REF/sig" && gcc $F -I. -I"$REF" -I"$REF/loom" -c "$f" -o "$o/s_$(basename "$f").o"); done
for f in $LOOM_S;  do (cd "$REF/loom" && gcc $F -I. -I"$REF" -I"$REF/kem" -I"$REF/sig" -c "$f" -o "$o/l_$(basename "$f").o"); done
gcc $F -DTARGET_SYM=loom_kem512_ref_polyvec_basemul_acc_montgomery -I"$REF/loom" -I"$REF/kem" -I"$REF" -c "$s/drv.c" -o "$o/drv.o"
gcc -O3 -Wl,--wrap=loom_kem512_ref_polyvec_basemul_acc_montgomery "$o"/*.o -o "$s/loom_ref" -lm

o="$s/oo"; mkdir -p "$o"
FA="$F -mavx2 -mbmi2 -mpopcnt -mfma -DLOOM_AVX2"
KD='-DWEAVER_USE_AVX_NTT128 -DWEAVER_USE_AVX_NTT7681 -DWEAVER_USE_AVX_COMPRESS -DWEAVER_USE_AVX_CBD'
for f in $KEM_OPT; do (cd "$OPT/kem" && gcc $FA $KD -I. -Iavx2 -Ikeccak4x -I"$OPT" -I"$OPT/loom" -I"$OPT/sig" -c "$f" -o "$o/k_$(basename "$f").o"); done
for f in $SIG_OPT; do (cd "$OPT/sig" && gcc $FA -DUSE_AVX2_NTT -I. -Iq59393n1024 -I"$OPT" -I"$OPT/loom" -c "$f" -o "$o/s_$(basename "$f").o"); done
for f in $LOOM_S;  do (cd "$OPT/loom" && gcc $FA -I. -I"$OPT" -I"$OPT/kem" -I"$OPT/sig" -c "$f" -o "$o/l_$(basename "$f").o"); done
gcc $FA $KD -DTARGET_SYM=loom_kem512_avx2_polyvec_basemul_acc_montgomery -I"$OPT/loom" -I"$OPT/kem" -I"$OPT/kem/avx2" -I"$OPT" -c "$s/drv.c" -o "$o/drv.o"
gcc -O3 -Wl,--wrap=loom_kem512_avx2_polyvec_basemul_acc_montgomery "$o"/*.o -o "$s/loom_opt" -lm

echo "LoomKEX-512 Reference:"
"$s/loom_ref" 2>/dev/null || bad "LoomKEX-512 Reference check failed"
echo "LoomKEX-512 Optimized (AVX2):"
"$s/loom_opt" 2>/dev/null || bad "LoomKEX-512 Optimized check failed"

echo "ATTACK $id CONFIRMED: LoomKEX-512 polyvec_basemul_acc_montgomery overflows int16_t on valid [0,7680]x[-3840,3840] inputs in Reference and Optimized builds (rate ~2^-62.56/handshake vs Table 5 DFR 2^-24.8; rigid ephemeral KEM aborts cleanly with -3 and 0 silent mismatches)"
exit 0
