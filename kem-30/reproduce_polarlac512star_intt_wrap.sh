#!/usr/bin/env sh
# kem-30-7 (PolarLAC): Reference and ARM (SM3/SHAKE) POLARLAC-512-Star
# mq_poly_intt accumulate 7 butterfly stages (128 canonical [0, 768] coeffs)
# in unreduced int16_t, wrapping indices 0..7 by +114 mod 769 (+228 on all-768),
# whereas Optimized x86 INTT_AVX2_Lazy reduces intermediate sums and matches
# exact arithmetic on indices 0..7.
#
# Checks:
#  1. Source & ARM SM3/SHAKE byte-identity audit across Reference, ARM, and
#     Optimized x86 POLARLAC-512-Star.
#  2. Exact Python rational arithmetic for modular bias (+114 / +228 mod 769)
#     and exact inclusion-exclusion probabilities (P(S_128 <= 32767) = 2^-35.81
#     per index; P(S_64 >= 32768) = 2^-19.43).
#  3. Unit boundary & 200-vector comparison across Reference (GCC & /usr/bin/clang
#     if available), ARM scalar fallback (-DPOLARLAC_FORCE_SCALAR_ARITH=1), and
#     Optimized x86 INTT_AVX2_Lazy (when AVX2 available), plus healthy q=257
#     controls (Light, 128, 256, 512: 0/200 wraps each).
#  4. End-to-end Reference POLARLAC-512-Star PKE (500 trials: 500/500 self ok,
#     4000/4000 v & su wraps), KEM (20 trials Ref vs Exact-INTT via --wrap:
#     20/20 rr & ee, 20/20 silent re/er disagreement starting at offset 2458),
#     and DFR error-injection control via --wrap=Decode_m (+/-114 on k=1,2,3,4,8
#     indices x 2,000 trials = 20,000 decodings -> 0 failures).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}"

ID=kem-30-7
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: C compiler ($CC) unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

TMPDIR="${TMPDIR:-/tmp}"
WORK=$(mktemp -d "$TMPDIR/kem30-7-intt-wrap.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

REF_S="kem-30/Implementations/Reference_Implementation/x86/POLARLAC-512-Star"
OPT_S="kem-30/Implementations/Optimized_Implementation/x86/POLARLAC-512-Star"
ARM_SM3="kem-30/Implementations/Optimized_Implementation/ARM/SM3/POLARLAC-512-Star"
ARM_SHK="kem-30/Implementations/Optimized_Implementation/ARM/SHAKE/POLARLAC-512-Star"

# 1. Source & ARM SM3/SHAKE byte-identity audit
grep -Fq 'a[j] = (t + a[j + len]);' "$REF_S/ntt.c" &&
grep -Fq 'a[j] = fqmul(a[j], fn[127]);' "$REF_S/ntt.c" &&
grep -Fq ',655' "$REF_S/ntt.c" &&
grep -Fq 'poly_intt_to_coeff(&v);' "$REF_S/pke.c" &&
grep -Fq 'poly_intt_to_coeff(&su);' "$REF_S/pke.c" &&
cmp -s "$ARM_SM3/arm_mlwe_arith.h" "$ARM_SHK/arm_mlwe_arith.h" &&
cmp -s "$ARM_SM3/ntt.c" "$ARM_SHK/ntt.c" &&
grep -Fq 'polarlac_neon_wrap_add_s16x8' "$ARM_SM3/arm_mlwe_arith.h" &&
grep -Fq 'polarlac_add_s16' "$ARM_SM3/ntt.c" &&
grep -Fq 'intt_core_extramod' "$OPT_S/ntt_avx2.c" &&
grep -Fq 'INTT_AVX2_Lazy' "$OPT_S/ntt_avx2.c" ||
    bad "expected source lines or ARM SM3/SHAKE identity failed"
echo "source: Ref ntt.c:107-133 wraps int16_t; ARM SM3/SHAKE arm_mlwe_arith.h & ntt.c byte-identical with explicit 16-bit wrapping; Opt x86 INTT_AVX2_Lazy reduces via intt_core_extramod"

# 2. Exact rational modular bias & wrap probabilities (no third-party deps)
python3 -B - << 'PY' || bad "exact probability calculation failed"
import math

q = 769
R = 1 << 16
R_inv = pow(R, -1, q)
fn127 = 655
assert R % q == 171 and R_inv == 9
bias1 = (-R * fn127 * R_inv) % q
bias2 = (-2 * R * fn127 * R_inv) % q
assert bias1 == 114 and bias2 == 228

def exact_prob_le(n, q_val, M):
    # Exact count of (x_1..x_n) in {0..q-1}^n with sum <= M via inclusion-exclusion
    num = 0
    for j in range(M // q_val + 1):
        term = math.comb(n, j) * math.comb(M - q_val * j + n, n)
        num += term if (j % 2 == 0) else -term
    den = q_val ** n
    return num / den

p_nowarp_1 = exact_prob_le(128, 769, 32767)
p_stage64_wrap = 1.0 - exact_prob_le(64, 769, 32767)
log2_nowarp = math.log2(p_nowarp_1)
log2_stage64 = math.log2(p_stage64_wrap)
assert abs(log2_nowarp - (-35.807)) < 0.01, f"unexpected log2(p_nowarp)={log2_nowarp}"
assert abs(log2_stage64 - (-19.431)) < 0.01, f"unexpected log2(p_stage64)={log2_stage64}"
print(f"math: 1-wrap bias=+{bias1} mod 769, 2-wrap=+{bias2} mod 769; exact P(S_128<=32767)={p_nowarp_1:.6e} (2^{log2_nowarp:.3f}/idx), P(S_64>=32768)={p_stage64_wrap:.6e} (2^{log2_stage64:.3f})")
PY

# 3. Unit comparison harness (Ref, ARM scalar fallback, Opt x86 AVX2 INTT_AVX2_Lazy)
cat > "$WORK/unit_test.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "params.h"

extern void ref_mq_poly_intt(int16_t *a);
extern void arm_mq_poly_intt(int16_t *a);
#if HAVE_OPT_AVX2
extern int INTT_AVX2_Lazy(int16_t *a);
#endif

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
    return (int16_t)((prod - (int32_t)u * RL_KEM_Q) >> 16);
}

static void exact_intt(int16_t *a) {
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

static void fill_sum_idx0(int16_t *a, int target) {
    memset(a, 0, RL_KEM_N * sizeof(int16_t));
    int rem = target;
    for (int g = 0; g < 128; g++) {
        int v = rem > 768 ? 768 : rem;
        a[g * 8] = (int16_t)v;
        rem -= v;
    }
}

static uint64_t rng = 0x123456789ABCDEF0ULL;
static uint32_t next_u32(void) {
    uint64_t x = rng;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng = x;
    return (uint32_t)((x * 0x2545F4914F6CDD1DULL) >> 32);
}

int main(void) {
    const int sums[6] = {32767, 32768, 49152, 65536, 98303, 98304};
    const int exp_ref[6] = {200, 57, 413, 0, 200, 57};
    const int exp_ex[6]  = {200, 712, 299, 655, 86, 598};
    const int exp_df[6]  = {0, 114, 114, 114, 114, 228};

    for (int s = 0; s < 6; s++) {
        int16_t a_ref[RL_KEM_N] __attribute__((aligned(64)));
        int16_t a_arm[RL_KEM_N] __attribute__((aligned(64)));
        int16_t a_ex[RL_KEM_N]  __attribute__((aligned(64)));
        int16_t a_opt[RL_KEM_N] __attribute__((aligned(64)));
        fill_sum_idx0(a_ref, sums[s]);
        memcpy(a_arm, a_ref, sizeof a_ref);
        memcpy(a_ex,  a_ref, sizeof a_ref);
        memcpy(a_opt, a_ref, sizeof a_ref);
        ref_mq_poly_intt(a_ref);
        arm_mq_poly_intt(a_arm);
        exact_intt(a_ex);
        int vr = modq(a_ref[0]), va = modq(a_arm[0]), ve = modq(a_ex[0]);
        int df = modq(vr - ve);
        if (vr != exp_ref[s] || va != exp_ref[s] || ve != exp_ex[s] || df != exp_df[s]) {
            fprintf(stderr, "boundary sum=%d mismatch: ref=%d arm=%d ex=%d df=%d\n", sums[s], vr, va, ve, df);
            return 2;
        }
#if HAVE_OPT_AVX2
        INTT_AVX2_Lazy(a_opt);
        int vo = modq(a_opt[0]);
        if (vo != exp_ex[s]) {
            fprintf(stderr, "opt_avx2 sum=%d got %d expected %d\n", sums[s], vo, exp_ex[s]);
            return 3;
        }
#endif
    }

    int d07_114 = 0, d8_any = 0, arm_diffs = 0, opt07_diffs = 0;
    for (int t = 0; t < 200; t++) {
        int16_t a_ref[RL_KEM_N] __attribute__((aligned(64)));
        int16_t a_arm[RL_KEM_N] __attribute__((aligned(64)));
        int16_t a_ex[RL_KEM_N]  __attribute__((aligned(64)));
        int16_t a_opt[RL_KEM_N] __attribute__((aligned(64)));
        for (int i = 0; i < RL_KEM_N; i++) a_ref[i] = (int16_t)(next_u32() % RL_KEM_Q);
        memcpy(a_arm, a_ref, sizeof a_ref);
        memcpy(a_ex,  a_ref, sizeof a_ref);
        memcpy(a_opt, a_ref, sizeof a_ref);
        ref_mq_poly_intt(a_ref);
        arm_mq_poly_intt(a_arm);
        exact_intt(a_ex);
#if HAVE_OPT_AVX2
        INTT_AVX2_Lazy(a_opt);
#endif
        for (int i = 0; i < RL_KEM_N; i++) {
            int vr = modq(a_ref[i]), va = modq(a_arm[i]), ve = modq(a_ex[i]);
            if (vr != va) arm_diffs++;
            int df = modq(vr - ve);
            if (i < 8) {
                if (df == 114) d07_114++;
#if HAVE_OPT_AVX2
                if (modq(a_opt[i]) != ve) opt07_diffs++;
#endif
            } else {
                if (df != 0) d8_any++;
            }
        }
    }
    printf("unit: boundaries 6/6 exact; 200 random vecs: ref_d07_114=%d/1600 ref_d8_1023=%d arm_vs_ref_diffs=%d/204800 opt_avx2_07_vs_exact_diffs=%d/1600\n",
           d07_114, d8_any, arm_diffs, opt07_diffs);
    if (d07_114 != 1600 || d8_any != 0 || arm_diffs != 0 || opt07_diffs != 0) return 4;
    return 0;
}
EOF

# 4. End-to-end PKE (500) + KEM (20 Ref vs Exact) + DFR injection (10x2000) harness
cat > "$WORK/e2e_test.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "ntt.h"
#include "pke.h"
#include "KEM_AlgorithmInstance.h"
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
    return (int16_t)((prod - (int32_t)u * RL_KEM_Q) >> 16);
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
static int g_count_wraps = 0;
static int g_wrap_hits = 0;

void __wrap_mq_poly_intt(int16_t *a) {
    if (g_count_wraps) {
        for (int j = 0; j < 8; j++) {
            int32_t sum = 0;
            for (int g = 0; g < 128; g++) sum += a[g * 8 + j];
            if (sum >= 32768) g_wrap_hits++;
        }
    }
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

static uint64_t rng = 0xCAFEBABE1337BEEFULL;
static uint32_t next_u32(void) {
    uint64_t x = rng;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng = x;
    return (uint32_t)((x * 0x2545F4914F6CDD1DULL) >> 32);
}

int main(void) {
    /* 1. PKE 500 trials: self_ok + v/su wrap counts */
    unsigned char pk[PKE_PUBLIC_KEY_BYTES], sk[PKE_SECRET_KEY_BYTES];
    unsigned char kseed[64];
    memset(kseed, 0x17, sizeof kseed);
    if (PKE_KeyGen(pk, sk, kseed) != 0) return 2;

    int self_ok = 0, vwraps = 0, suwraps = 0;
    for (int t = 0; t < 500; t++) {
        unsigned char m[PKE_MESSAGE_BYTES], mdec[PKE_MESSAGE_BYTES], eseed[64], ct[PKE_CIPHERTEXT_BYTES];
        for (int i = 0; i < PKE_MESSAGE_BYTES; i++) m[i] = (unsigned char)next_u32();
        for (int i = 0; i < 64; i++) eseed[i] = (unsigned char)next_u32();
        g_use_exact = 0;
        g_wrap_hits = 0; g_count_wraps = 1;
        PKE_Encrypt(ct, pk, m, eseed);
        vwraps += g_wrap_hits;
        g_wrap_hits = 0;
        PKE_Decrypt(mdec, ct, sk);
        suwraps += g_wrap_hits;
        g_count_wraps = 0;
        if (memcmp(m, mdec, PKE_MESSAGE_BYTES) == 0) self_ok++;
    }
    printf("pke-500: self_ok=%d/500 vwraps=%d/4000 suwraps=%d/4000\n", self_ok, vwraps, suwraps);
    if (self_ok != 500 || vwraps != 4000 || suwraps != 4000) return 3;

    /* 2. KEM 20 trials: Ref vs Exact-INTT */
    int rr = 0, ee = 0, re_bad = 0, er_bad = 0, first_diff_off = -1, diff_bytes = -1;
    unsigned long long pk_l, sk_l, ct_l, ss_l;
    unsigned char kpk[PKE_PUBLIC_KEY_BYTES], ksk[KEM_SK_BYTES];
    unsigned char ct_r[PKE_CIPHERTEXT_BYTES], ct_e[PKE_CIPHERTEXT_BYTES];
    unsigned char ss_r[KEM_SS_BYTES], ss_e[KEM_SS_BYTES], ss_out[KEM_SS_BYTES];

    for (int t = 0; t < 20; t++) {
        unsigned char s_kg[64], s_enc[64];
        memset(s_kg, (unsigned char)(0x20 + t), sizeof s_kg);
        memset(s_enc, (unsigned char)(0x60 + t), sizeof s_enc);

        init_random_number(&drng_algorithm, s_kg, sizeof s_kg);
        g_use_exact = 0;
        if (kem_keygen(kpk, &pk_l, ksk, &sk_l) != 0) return 4;

        init_random_number(&drng_algorithm, s_enc, sizeof s_enc);
        g_use_exact = 0;
        if (kem_enc(kpk, pk_l, ss_r, &ss_l, ct_r, &ct_l) != 0) return 5;

        init_random_number(&drng_algorithm, s_enc, sizeof s_enc);
        g_use_exact = 1;
        if (kem_enc(kpk, pk_l, ss_e, &ss_l, ct_e, &ct_l) != 0) return 6;

        if (t == 0) {
            int cnt = 0;
            for (unsigned long long i = 0; i < ct_l; i++) {
                if (ct_r[i] != ct_e[i]) {
                    if (first_diff_off < 0) first_diff_off = (int)i;
                    cnt++;
                }
            }
            diff_bytes = cnt;
        }

        g_use_exact = 0;
        if (kem_dec(ksk, sk_l, ct_r, ct_l, ss_out, &ss_l) == 0 && memcmp(ss_out, ss_r, KEM_SS_BYTES) == 0) rr++;
        if (kem_dec(ksk, sk_l, ct_e, ct_l, ss_out, &ss_l) == 0 && memcmp(ss_out, ss_e, KEM_SS_BYTES) != 0) er_bad++;

        g_use_exact = 1;
        if (kem_dec(ksk, sk_l, ct_e, ct_l, ss_out, &ss_l) == 0 && memcmp(ss_out, ss_e, KEM_SS_BYTES) == 0) ee++;
        if (kem_dec(ksk, sk_l, ct_r, ct_l, ss_out, &ss_l) == 0 && memcmp(ss_out, ss_r, KEM_SS_BYTES) != 0) re_bad++;
    }
    printf("kem-20: rr=%d/20 ee=%d/20 re_bad=%d/20 er_bad=%d/20 ct_first_diff=%d (C1_LEN=%d) ct_diff_bytes=%d\n",
           rr, ee, re_bad, er_bad, first_diff_off, C1_LEN_BYTES, diff_bytes);
    if (rr != 20 || ee != 20 || re_bad != 20 || er_bad != 20 || first_diff_off != C1_LEN_BYTES) return 7;

    /* 3. DFR error-injection control: +/-114 on k=1,2,3,4,8 of indices 0..7 x 2,000 trials */
    g_use_exact = 0;
    const int n_ct = 2000;
    unsigned char *cts = malloc((size_t)n_ct * PKE_CIPHERTEXT_BYTES);
    unsigned char *msgs = malloc((size_t)n_ct * PKE_MESSAGE_BYTES);
    if (!cts || !msgs) return 8;
    for (int i = 0; i < n_ct; i++) {
        unsigned char eseed[64];
        for (int b = 0; b < PKE_MESSAGE_BYTES; b++) msgs[i * PKE_MESSAGE_BYTES + b] = (unsigned char)next_u32();
        for (int b = 0; b < 64; b++) eseed[b] = (unsigned char)next_u32();
        PKE_Encrypt(cts + i * PKE_CIPHERTEXT_BYTES, pk, msgs + i * PKE_MESSAGE_BYTES, eseed);
    }
    const int deltas[2] = {114, -114};
    const int ks[5] = {1, 2, 3, 4, 8};
    int total_fail = 0;
    for (int di = 0; di < 2; di++) {
        for (int ki = 0; ki < 5; ki++) {
            g_inject_delta = deltas[di];
            g_inject_k = ks[ki];
            int fails = 0;
            for (int i = 0; i < n_ct; i++) {
                unsigned char out_m[PKE_MESSAGE_BYTES];
                PKE_Decrypt(out_m, cts + i * PKE_CIPHERTEXT_BYTES, sk);
                if (memcmp(out_m, msgs + i * PKE_MESSAGE_BYTES, PKE_MESSAGE_BYTES) != 0) fails++;
            }
            total_fail += fails;
        }
    }
    g_inject_k = 0; g_inject_delta = 0;
    free(cts); free(msgs);
    printf("dfr-control: PKE_Decrypt error injection (+/-114 on k=1,2,3,4,8 of 0..7; 10x2000=20000 trials) -> %d/20000 failures\n", total_fail);
    if (total_fail != 0) return 9;
    return 0;
}
EOF

# 5. Healthy q=257 control (Light, 128, 256, 512: max sum of 128 uniform [0,256] terms has 0/200 wraps)
cat > "$WORK/q257_ctrl.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "ntt.h"

static uint64_t rng = 0x7777666655554444ULL;
static uint32_t next_u32(void) {
    uint64_t x = rng;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng = x;
    return (uint32_t)((x * 0x2545F4914F6CDD1DULL) >> 32);
}

int main(void) {
    int wraps = 0;
    for (int t = 0; t < 200; t++) {
        int16_t a[RL_KEM_N];
        for (int i = 0; i < RL_KEM_N; i++) a[i] = (int16_t)(next_u32() % RL_KEM_Q);
        for (int j = 0; j < 8; j++) {
            int32_t s = 0;
            for (int g = 0; g < RL_KEM_N / 8; g++) s += a[g * 8 + j];
            if (s >= 32768) wraps++;
        }
        mq_poly_intt(a);
    }
    printf("%d", wraps);
    return wraps == 0 ? 0 : 1;
}
EOF

HAS_AVX2=0
grep -qw avx2 /proc/cpuinfo 2>/dev/null && HAS_AVX2=1

CLANG_BIN=""
for cand in "${CLANG:-}" /usr/bin/clang clang-21 clang-20 clang-19 clang-18; do
    [ -n "$cand" ] || continue
    command -v "$cand" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' > "$WORK/cl_t.c"
    if "$cand" -std=c99 -O2 -o "$WORK/cl_t" "$WORK/cl_t.c" >/dev/null 2>&1 && "$WORK/cl_t" >/dev/null 2>&1; then
        CLANG_BIN="$cand"
        break
    fi
done

build_unit() {
    cc=$1; out=$2; tag=$3
    od="$WORK/obj_u_$tag"
    mkdir -p "$od"
    $cc -std=c99 -O2 -w -Dmq_poly_intt=ref_mq_poly_intt -I"$REF_S" -c "$REF_S/ntt.c" -o "$od/ref_ntt.o"
    $cc -std=c99 -O2 -w -DPOLARLAC_FORCE_SCALAR_ARITH=1 \
        -Dmq_poly_intt=arm_mq_poly_intt \
        -Dmq_poly_ntt=arm_mq_poly_ntt \
        -Dmq_poly_pointwise_mul=arm_mq_poly_pointwise_mul \
        -Dcon_poly_ntt=arm_con_poly_ntt \
        -Dcon_poly_intt=arm_con_poly_intt \
        -Dcon_poly_adjoint_ntt=arm_con_poly_adjoint_ntt \
        -Dcon_poly_rejection_score=arm_con_poly_rejection_score \
        -Dcon_poly_within_bound=arm_con_poly_within_bound \
        -I"$ARM_SM3" -c "$ARM_SM3/ntt.c" -o "$od/arm_ntt.o"
    extra_objs=""
    extra_defs="-DHAVE_OPT_AVX2=0"
    if [ "$HAS_AVX2" = 1 ]; then
        $cc -O2 -mavx2 -march=native -w -I"$OPT_S" -c "$OPT_S/ntt_tables.c" -o "$od/opt_tab.o"
        $cc -O2 -mavx2 -march=native -w -I"$OPT_S" -c "$OPT_S/ntt_avx2.c" -o "$od/opt_avx2.o"
        extra_objs="$od/opt_tab.o $od/opt_avx2.o"
        extra_defs="-DHAVE_OPT_AVX2=1"
    fi
    $cc -std=c99 -O2 -w $extra_defs -I"$REF_S" "$WORK/unit_test.c" "$od/ref_ntt.o" "$od/arm_ntt.o" $extra_objs -o "$out"
}

build_e2e() {
    od="$WORK/obj_e2e"
    mkdir -p "$od"
    F="-std=c99 -O2 -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0"
    for f in auxfunc.c drng.c fips202.c symmetric.c sample.c poly.c pke.c polar.c ntt.c fft.c KEM_AlgorithmInstance.c; do
        $CC $F -I"$REF_S" -c "$REF_S/$f" -o "$od/${f%.c}.o"
    done
    $CC $F -I"$REF_S" -c "$WORK/e2e_test.c" -o "$od/drv.o"
    $CC "$od"/*.o -Wl,--wrap=mq_poly_intt -Wl,--wrap=Decode_m -lm -o "$WORK/e2e_test"
}

build_unit "$CC" "$WORK/unit_gcc" gcc >"$WORK/bu_gcc.log" 2>&1 &
if [ -n "$CLANG_BIN" ]; then
    build_unit "$CLANG_BIN" "$WORK/unit_clang" clang >"$WORK/bu_cl.log" 2>&1 &
fi
build_e2e >"$WORK/be2e.log" 2>&1 &
for v in POLARLAC-Light POLARLAC-128 POLARLAC-256 POLARLAC-512; do
    d="kem-30/Implementations/Reference_Implementation/x86/$v"
    $CC -std=c99 -O2 -w -I"$d" "$WORK/q257_ctrl.c" "$d/ntt.c" -o "$WORK/q257_$v" >"$WORK/bq_$v.log" 2>&1 &
done
wait

[ -x "$WORK/unit_gcc" ] || { cat "$WORK/bu_gcc.log"; bad "unit_gcc build failed"; }
[ -x "$WORK/e2e_test" ] || { cat "$WORK/be2e.log"; bad "e2e_test build failed"; }

echo "[gcc -std=c99 -O2]"
"$WORK/unit_gcc" || bad "unit_gcc failed"
if [ -n "$CLANG_BIN" ] && [ -x "$WORK/unit_clang" ]; then
    echo "[$CLANG_BIN -std=c99 -O2]"
    "$WORK/unit_clang" || bad "unit_clang failed"
fi

"$WORK/e2e_test" || bad "e2e_test failed"

ctrl_line=""
for v in POLARLAC-Light POLARLAC-128 POLARLAC-256 POLARLAC-512; do
    [ -x "$WORK/q257_$v" ] || { cat "$WORK/bq_$v.log"; bad "q257_$v build failed"; }
    w=$("$WORK/q257_$v") || bad "q257 control $v wrapped ($w)"
    ctrl_line="$ctrl_line $v=$w/200"
done
echo "q257-controls:$ctrl_line"

echo "CONFIRMED $ID: Reference and ARM POLARLAC-512-Star mq_poly_intt wrap int16_t on indices 0..7 (+114 mod 769), matching each other while diverging from exact R_769 and x86 INTT_AVX2_Lazy (0/20 cross-KEM interop, 500/500 self PKE, 0/20,000 injected Decode_m failures)"
exit 0
