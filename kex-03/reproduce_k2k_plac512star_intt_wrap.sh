#!/usr/bin/env sh
# kex-03-29 (CreTAKE): Reference POLARLAC-512-Star mq_poly_intt (ntt.c:107-133,
# called via pke.c:82 and twopke.c:41) sums 128 canonical [0, 768] coefficients
# in unreduced int16_t across 7 butterfly stages, wrapping indices 0..7 by
# +114 mod 769 (+228 on all-768; +228 mod 769 total in twopke_enc/twopke_dec).
# This causes 0/20 silent cross-implementation agreement (rc_ok=20/20) between
# Reference CreTAKE-K2K-PLAC512Star and an exact-INTT peer, while self-interop
# cancels 20/20 and injecting +/-114 or +/-228 on all 8 indices causes 0/1,000
# twopke_dec failures (no self-session failure or DFR break).
#
# Checks:
#  1. Source lines in kex-03 Reference POLARLAC-512-Star/ntt.c, K2K-PLAC512Star
#     twopke.c, and Optimized POLARLAC-512-Star/ntt.c.
#  2. Boundary unit tests + 200 random canonical vectors for mq_poly_intt
#     (1600/1600 +114 mod 769 bias on indices 0..7, 0 diffs on 8..1023).
#  3. 20-trial CreTAKE-K2K-PLAC512Star handshake matrix via --wrap=mq_poly_intt:
#     ref<->ref 20/20, exact<->exact 20/20, ref<->exact 0/20 (rc_ok=20/20),
#     exact<->ref 0/20 (rc_ok=20/20), plus Opt K2K-PLAC512Star 20/20 control.
#  4. twopke_dec DFR error-injection control via --wrap=Decode_m: 1,000 honest
#     twopke ciphertexts x 16 configs (delta in {+114,-114,+228,-228} on
#     k in {1,2,4,8} indices of 0..7) -> 0/1,000 failures in every config.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}"

ID=kex-03-29
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: C compiler ($CC) unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

TMPDIR="${TMPDIR:-/tmp}"
WORK=$(mktemp -d "$TMPDIR/kex03-29-intt-wrap.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

REF_P="kex-03/Implementations/Reference_Implementation/Common/primitives/kem/POLARLAC-512-Star"
REF_K="kex-03/Implementations/Reference_Implementation/CreTAKE512/CreTAKE-K2K-PLAC512Star"
OPT_P="kex-03/Implementations/Optimized_Implementation/Common/primitives/kem/POLARLAC-512-Star"
OPT_K="kex-03/Implementations/Optimized_Implementation/CreTAKE512/CreTAKE-K2K-PLAC512Star"

# 1. Source check
grep -Fq 'a[j] = (t + a[j + len]);' "$REF_P/ntt.c" &&
grep -Fq 'a[j] = fqmul(a[j], fn[127]);' "$REF_P/ntt.c" &&
grep -Fq ',655' "$REF_P/ntt.c" &&
grep -Fq 'mq_poly_intt(poly->coeffs);' "$REF_K/twopke.c" &&
grep -Fq 'INTT_AVX2_Lazy' "$OPT_P/ntt.c" ||
    bad "expected source lines differ from archived submission"
echo "source: Ref POLARLAC-512-Star/ntt.c:107-133 unreduced int16_t butterfly (+fn[127]=655), K2K-PLAC512Star/twopke.c:41 calls mq_poly_intt, Opt ntt.c dispatches INTT_AVX2_Lazy"

# 2. Combined C witness for Reference K2K-PLAC512Star (boundary + 200-vec + 20-trial matrix + 16x1000 twopke_dec injection)
cat > "$WORK/k2k_intt_test.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "ntt.h"
#include "pke.h"
#include "twopke.h"
#include "KEX_AlgorithmInstance.h"
#include "cretake_params.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static const int16_t FN_EXACT[128] = {
601,419,611,568,44,348,78,547,303,439,642,184,415,416,491,318,378,403,740,260,670,755,209,115,664,358,478,355,412,602,241,438,244,252,83,237,522,703,436,652,274,699,276,575,624,531,477,417,220,202,390,428,748,533,557,71,537,542,148,52,134,151,657,23,246,128,506,157,375,589,490,380,188,648,543,170,24,50,462,578,600,481,15,608,502,405,51,683,346,80,124,2,715,272,114,622,192,400,620,10,499,591,570,34,203,487,255,339,75,733,98,76,337,638,143,362,223,16,640,308,120,250,3,583,408,81,164,655
};

static int modq(int32_t x) {
    int r = x % RL_KEM_Q;
    return r < 0 ? r + RL_KEM_Q : r;
}

static int16_t fqmul_exact(int32_t a, int32_t b) {
    int32_t prod = a * b;
    int16_t u = (int16_t)(prod * QINV);
    int32_t t = (prod - (int32_t)u * RL_KEM_Q) >> 16;
    return (int16_t)t;
}

static void exact_mq_poly_intt(int16_t *a) {
    int32_t w[RL_KEM_N];
    for (int i = 0; i < RL_KEM_N; i++) w[i] = a[i];
    unsigned int k = 0;
    for (unsigned int len = 8; len <= RL_KEM_N >> 1; len <<= 1) {
        for (unsigned int start = 0; start < RL_KEM_N; start += 2 * len) {
            int32_t zeta = FN_EXACT[k++];
            for (unsigned int j = start; j < start + len; j++) {
                int32_t t = w[j];
                w[j] = modq(t + w[j + len]);
                w[j + len] = fqmul_exact(zeta, modq(t - w[j + len]));
            }
        }
    }
    for (int j = 0; j < RL_KEM_N; j++) {
        a[j] = (int16_t)modq(fqmul_exact(w[j], FN_EXACT[127]));
    }
}

extern void __real_mq_poly_intt(int16_t *a);
static int g_use_exact = 0;
void __wrap_mq_poly_intt(int16_t *a) {
    if (g_use_exact) exact_mq_poly_intt(a);
    else __real_mq_poly_intt(a);
}

extern void __real_Decode_m(uint8_t *m, int16_t *hatm);
static int g_inject_k = 0;
static int g_inject_delta = 0;
void __wrap_Decode_m(uint8_t *m, int16_t *hatm) {
    if (g_inject_k > 0 && g_inject_delta != 0) {
        for (int i = 0; i < g_inject_k; i++) {
            hatm[i] = (int16_t)modq((int32_t)hatm[i] + g_inject_delta);
        }
    }
    __real_Decode_m(m, hatm);
}

static void fill_sum_idx0(int16_t *a, int target_sum) {
    memset(a, 0, RL_KEM_N * sizeof(int16_t));
    int rem = target_sum;
    for (int g = 0; g < 128; g++) {
        int v = rem > 768 ? 768 : rem;
        a[g * 8] = (int16_t)v;
        rem -= v;
    }
}

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;
static uint32_t xorshift32(void) {
    uint64_t x = rng_state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng_state = x;
    return (uint32_t)((x * 0x2545F4914F6CDD1DULL) >> 32);
}

static int run_matrix_pair(int exact_a, int exact_b, int trials, int *rc_ok_out) {
    unsigned long long pk_l = kex_get_pk_len_bytes(), sk_l = kex_get_sk_len_bytes();
    unsigned long long st_a = kex_get_sta_len_bytes(), st_b = kex_get_stb_len_bytes();
    unsigned long long tot = kex_get_total_msg_len_bytes(), ss_l = kex_get_ss_len_bytes();
    unsigned char *pka = calloc(pk_l, 1), *ska = calloc(sk_l, 1);
    unsigned char *pkb = calloc(pk_l, 1), *skb = calloc(sk_l, 1);
    unsigned char *sta = calloc(st_a, 1), *stb = calloc(st_b, 1);
    unsigned char *m1 = calloc(tot, 1), *m2 = calloc(tot, 1);
    unsigned char *ssa = calloc(ss_l, 1), *ssb = calloc(ss_l, 1);
    int agree = 0, rc_ok = 0;

    for (int t = 0; t < trials; t++) {
        unsigned char seed[64];
        memset(seed, (unsigned char)(0x10 + t), sizeof seed);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        unsigned long long a1, a2, a3, b1, b2, b3, l1, l2, sa, sb;

        g_use_exact = exact_a;
        int ok = (kex_init_a(pka, &a1, ska, &a2, sta, &a3) == 0);
        g_use_exact = exact_b;
        ok &= (kex_init_b(pkb, &b1, skb, &b2, stb, &b3) == 0);
        g_use_exact = exact_a;
        ok &= (kex_generate_pass1_msg_a(ska, a2, pkb, b1, sta, &a3, m1, &l1) == 0);
        g_use_exact = exact_b;
        ok &= (kex_generate_pass2_msg_b(skb, b2, pka, a1, m1, l1, stb, &b3, m2, &l2) == 1);
        g_use_exact = exact_a;
        ok &= (kex_derive_ss_a(ska, a2, pkb, b1, m2, l2, sta, a3, ssa, &sa) == 0);
        g_use_exact = exact_b;
        ok &= (kex_derive_ss_b(skb, b2, pka, a1, m1, l1, stb, b3, ssb, &sb) == 0);
        if (ok) rc_ok++;
        if (ok && sa == sb && memcmp(ssa, ssb, (size_t)sa) == 0) agree++;
    }
    free(pka); free(ska); free(pkb); free(skb);
    free(sta); free(stb); free(m1); free(m2); free(ssa); free(ssb);
    *rc_ok_out = rc_ok;
    return agree;
}

int main(void) {
    /* Part A: boundary tests & 200 random canonical vectors */
    const int sums[6] = {32767, 32768, 49152, 65536, 98303, 98304};
    const int exp_d[6] = {0, 114, 114, 114, 114, 228};
    for (int s = 0; s < 6; s++) {
        int16_t a[RL_KEM_N], b[RL_KEM_N];
        fill_sum_idx0(a, sums[s]);
        memcpy(b, a, sizeof a);
        __real_mq_poly_intt(a);
        exact_mq_poly_intt(b);
        int d = modq(modq(a[0]) - modq(b[0]));
        if (d != exp_d[s]) {
            fprintf(stderr, "boundary sum=%d got diff=%d expected %d\n", sums[s], d, exp_d[s]);
            return 2;
        }
    }
    int d07_114 = 0, d8_any = 0;
    for (int t = 0; t < 200; t++) {
        int16_t a[RL_KEM_N], b[RL_KEM_N];
        for (int i = 0; i < RL_KEM_N; i++) a[i] = (int16_t)(xorshift32() % RL_KEM_Q);
        memcpy(b, a, sizeof a);
        __real_mq_poly_intt(a);
        exact_mq_poly_intt(b);
        for (int i = 0; i < RL_KEM_N; i++) {
            int d = modq(modq(a[i]) - modq(b[i]));
            if (i < 8) { if (d == 114) d07_114++; }
            else { if (d != 0) d8_any++; }
        }
    }
    printf("unit: boundaries 6/6 exact (+114/+228 mod 769); random 200 vecs: d07_114=%d/1600 d8_1023=%d\n", d07_114, d8_any);
    if (d07_114 != 1600 || d8_any != 0) return 3;

    /* Part B: 20-trial CreTAKE-K2K-PLAC512Star handshake matrix */
    int r_rr = 0, r_ee = 0, r_re = 0, r_er = 0;
    int a_rr = run_matrix_pair(0, 0, 20, &r_rr);
    int a_ee = run_matrix_pair(1, 1, 20, &r_ee);
    int a_re = run_matrix_pair(0, 1, 20, &r_re);
    int a_er = run_matrix_pair(1, 0, 20, &r_er);
    printf("k2k-matrix: ref<->ref=%d/20 (rc_ok=%d/20) exact<->exact=%d/20 (rc_ok=%d/20) ref<->exact=%d/20 (rc_ok=%d/20) exact<->ref=%d/20 (rc_ok=%d/20)\n",
           a_rr, r_rr, a_ee, r_ee, a_re, r_re, a_er, r_er);
    if (a_rr != 20 || r_rr != 20 || a_ee != 20 || r_ee != 20 || a_re != 0 || r_re != 20 || a_er != 0 || r_er != 20)
        return 4;

    /* Part C: twopke_dec DFR error-injection control (1,000 ciphertexts x 16 configs = 16,000 decodings) */
    g_use_exact = 0;
    unsigned char pk1[PKE_PUBLIC_KEY_BYTES], sk1[PKE_SECRET_KEY_BYTES];
    unsigned char pk2[PKE_PUBLIC_KEY_BYTES], sk2[PKE_SECRET_KEY_BYTES];
    unsigned char s1[SEED_BYTES], s2[SEED_BYTES];
    memset(s1, 0x61, sizeof s1); memset(s2, 0x62, sizeof s2);
    if (PKE_KeyGen(pk1, sk1, s1) != 0 || PKE_KeyGen(pk2, sk2, s2) != 0) return 5;

    const int n_ct = 1000;
    const size_t ct_sz = 2 * C1_LEN_BYTES + C2_LEN_BYTES;
    unsigned char *cts = malloc((size_t)n_ct * ct_sz);
    unsigned char *msgs = malloc((size_t)n_ct * PKE_MESSAGE_BYTES);
    if (!cts || !msgs) return 6;
    for (int i = 0; i < n_ct; i++) {
        unsigned char e1[SEED_BYTES], e2[SEED_BYTES];
        for (int b = 0; b < PKE_MESSAGE_BYTES; b++) msgs[i * PKE_MESSAGE_BYTES + b] = (unsigned char)xorshift32();
        for (int b = 0; b < SEED_BYTES; b++) { e1[b] = (unsigned char)xorshift32(); e2[b] = (unsigned char)xorshift32(); }
        twopke_enc(pk1, pk2, msgs + i * PKE_MESSAGE_BYTES, e1, e2, cts + i * ct_sz);
    }

    const int deltas[4] = {114, -114, 228, -228};
    const int ks[4] = {1, 2, 4, 8};
    int total_fail = 0;
    for (int di = 0; di < 4; di++) {
        for (int ki = 0; ki < 4; ki++) {
            g_inject_delta = deltas[di];
            g_inject_k = ks[ki];
            int fails = 0;
            for (int i = 0; i < n_ct; i++) {
                unsigned char out_m[PKE_MESSAGE_BYTES];
                twopke_dec(sk1, sk2, cts + i * ct_sz, out_m);
                if (memcmp(out_m, msgs + i * PKE_MESSAGE_BYTES, PKE_MESSAGE_BYTES) != 0) fails++;
            }
            total_fail += fails;
        }
    }
    g_inject_k = 0; g_inject_delta = 0;
    free(cts); free(msgs);
    printf("dfr-control: twopke_dec error injection (+/-114, +/-228 on k=1,2,4,8 of 0..7; 16x1000=16000 trials) -> %d/16000 failures\n", total_fail);
    if (total_fail != 0) return 7;
    return 0;
}
EOF

# 3. Optimized CreTAKE-K2K-PLAC512Star 20-trial self-agreement control (when CPU has AVX2)
cat > "$WORK/opt_self.c" << 'EOF'
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static unsigned char *al(size_t n) {
    void *p = NULL;
    if (posix_memalign(&p, 32, (n + 63u) & ~(size_t)31u) != 0) exit(99);
    memset(p, 0, (n + 63u) & ~(size_t)31u);
    return (unsigned char *)p;
}

int main(void) {
    unsigned long long pk_l = kex_get_pk_len_bytes(), sk_l = kex_get_sk_len_bytes();
    unsigned long long st_a = kex_get_sta_len_bytes(), st_b = kex_get_stb_len_bytes();
    unsigned long long tot = kex_get_total_msg_len_bytes(), ss_l = kex_get_ss_len_bytes();
    unsigned char *pka = al((size_t)pk_l), *ska = al((size_t)sk_l);
    unsigned char *pkb = al((size_t)pk_l), *skb = al((size_t)sk_l);
    unsigned char *sta = al((size_t)st_a), *stb = al((size_t)st_b);
    unsigned char *m1 = al((size_t)tot), *m2 = al((size_t)tot);
    unsigned char *ssa = al((size_t)ss_l), *ssb = al((size_t)ss_l);
    int agree = 0, rc_ok = 0;
    for (int t = 0; t < 20; t++) {
        unsigned char seed[64];
        memset(seed, (unsigned char)(0x80 + t), sizeof seed);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        unsigned long long a1, a2, a3, b1, b2, b3, l1, l2, sa, sb;
        int ok = (kex_init_a(pka, &a1, ska, &a2, sta, &a3) == 0);
        ok &= (kex_init_b(pkb, &b1, skb, &b2, stb, &b3) == 0);
        ok &= (kex_generate_pass1_msg_a(ska, a2, pkb, b1, sta, &a3, m1, &l1) == 0);
        ok &= (kex_generate_pass2_msg_b(skb, b2, pka, a1, m1, l1, stb, &b3, m2, &l2) == 1);
        ok &= (kex_derive_ss_a(ska, a2, pkb, b1, m2, l2, sta, a3, ssa, &sa) == 0);
        ok &= (kex_derive_ss_b(skb, b2, pka, a1, m1, l1, stb, b3, ssb, &sb) == 0);
        if (ok) rc_ok++;
        if (ok && sa == sb && memcmp(ssa, ssb, (size_t)sa) == 0) agree++;
    }
    printf("opt-control: Opt K2K-PLAC512Star self=%d/20 (rc_ok=%d/20, sk_l=%llu)\n", agree, rc_ok, sk_l);
    return (agree == 20 && rc_ok == 20) ? 0 : 1;
}
EOF

build_ref() {
    od="$WORK/obj_ref"
    mkdir -p "$od"
    F="-std=c99 -O2 -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0"
    for f in fips202.c symmetric.c sample.c poly.c pke.c polar.c ntt.c fft.c KEM_AlgorithmInstance.c; do
        $CC $F -I"$REF_P" -c "$REF_P/$f" -o "$od/k_${f%.c}.o"
    done
    for f in KEX_AlgorithmInstance.c twokem.c twopke.c auxfunc.c drng.c secure_bzero.c; do
        $CC $F -I"$REF_K" -I"$REF_P" -c "$REF_K/$f" -o "$od/p_${f%.c}.o"
    done
    $CC $F -I"$REF_K" -I"$REF_P" -c "$WORK/k2k_intt_test.c" -o "$od/drv.o"
    $CC "$od"/*.o -Wl,--wrap=mq_poly_intt -Wl,--wrap=Decode_m -lm -o "$WORK/k2k_intt_test"
}

build_opt() {
    od="$WORK/obj_opt"
    mkdir -p "$od"
    F="-O3 -mavx2 -march=native -w -DBIT_USE_SHAKE=0"
    for f in kem_random.c symmetric.c sample.c poly.c pke.c polar.c ntt.c ntt_tables.c ntt_avx2.c fft.c KEM_AlgorithmInstance.c; do
        $CC $F -I"$OPT_P" -c "$OPT_P/$f" -o "$od/k_${f%.c}.o"
    done
    for f in KEX_AlgorithmInstance.c twokem.c twopke.c auxfunc.c drng.c secure_bzero.c; do
        $CC $F -std=c99 -I"$OPT_K" -I"$OPT_P" -c "$OPT_K/$f" -o "$od/p_${f%.c}.o"
    done
    $CC $F -std=c99 -I"$OPT_K" -I"$OPT_P" -c "$WORK/opt_self.c" -o "$od/drv.o"
    $CC "$od"/*.o -lm -o "$WORK/opt_self"
}

HAS_AVX2=0
grep -qw avx2 /proc/cpuinfo 2>/dev/null && HAS_AVX2=1

build_ref >"$WORK/bref.log" 2>&1 &
if [ "$HAS_AVX2" = 1 ]; then
    build_opt >"$WORK/bopt.log" 2>&1 &
fi
wait

[ -x "$WORK/k2k_intt_test" ] || { cat "$WORK/bref.log"; bad "failed to build k2k_intt_test"; }
"$WORK/k2k_intt_test" || bad "k2k_intt_test failed"

if [ "$HAS_AVX2" = 1 ] && [ -x "$WORK/opt_self" ]; then
    "$WORK/opt_self" || bad "Opt K2K-PLAC512Star self-control failed"
fi

echo "CONFIRMED $ID: Reference POLARLAC-512-Star mq_poly_intt wraps int16_t on indices 0..7 (+114 mod 769), breaking CreTAKE-K2K-PLAC512Star cross-implementation agreement (0/20 silent disagreement vs 20/20 self controls) while 0/16,000 injected twopke_dec trials fail"
exit 0
