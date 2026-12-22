#!/bin/sh
# kex-03-25 (CreTAKE): Optimized_Implementation/Common/primitives/kem/POLARLAC-512 embeds
# an earlier "POLARLAC-512Light" snapshot using Psi_{9/64} ({-1: 9/128, 0: 110/128, +1: 9/128},
# variance 9/64 = 0.140625), spectral threshold RL_KEM_T = 1521 (39^2), and
# KEM_REJECT_SEED_BYTES = 32 (KEM_SK_BYTES = 6244), instead of the specified Psi_{11/64}
# (variance 11/64 = 0.171875), RL_KEM_T = 1849 (43^2), and 64-byte rejection seed (6276 B)
# used by kex-03 Reference, standalone kem-30, and CreTAKE Table 2.
#
# Checks:
#  1. Source lines in kex-03 Optimized and Reference POLARLAC-512, inclusion by exactly
#     the 4 affected CreTAKE-512 instances (excluding K2K-PLAC512Star), negative controls
#     (POLARLAC-128, -256, -512-Star), and standalone kem-30 (when present).
#  2. Exhaustive 128-entry 7-bit LUT check of sample_ternary_9_128_avx2 ([0..8]->-1,
#     [9..118]->0, [119..127]->+1) vs Reference ([0..10]->-1, [11..116]->0, [117..127]->+1),
#     plus empirical sampler and PKE_KeyGen secret-weight measurements (Opt vs Ref).
#  3. 20 full agreeing KEX handshakes on each of the 4 affected Optimized CreTAKE-512
#     instances and Reference K2K-PLAC512 control, measuring live poly_generate_tenary
#     outputs, KEM_SK_BYTES (6244 vs 6276), and RL_KEM_T (1521 vs 1849).
#  4. Exact Python verification of distribution variance, decryption noise variance drop,
#     Hypergeometric-vs-Binomial split-probability conservativeness (+12.88 bits at
#     ADPS16 optimum zeta=718, h1=45), and calibrated lattice-estimator (53da598) summary.
#     Set NGCC_RUN_ESTIMATOR=1 with LATTICE_ESTIMATOR_PATH and sage Python to re-run
#     EspJouKha20 live (takes several minutes); default run completes in ~10 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kex-03-25
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: C compiler ($CC) unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

I=kex-03/Implementations
OPT_P=$I/Optimized_Implementation/Common/primitives/kem/POLARLAC-512
REF_P=$I/Reference_Implementation/Common/primitives/kem/POLARLAC-512

# 1. Source inspection: Opt POLARLAC-512 vs Ref POLARLAC-512
grep -Fq 'POLARLAC-Light' "$OPT_P/sample.c" &&
grep -Fq 'static inline void sample_ternary_9_128_avx2' "$OPT_P/sample.c" &&
grep -Fq 'const __m256i nine = _mm256_set1_epi16(9);' "$OPT_P/sample.c" &&
grep -Fq 'const __m256i high = _mm256_set1_epi16(118);' "$OPT_P/sample.c" &&
grep -Fq 'sample_ternary_9_128_avx2(a, buf);' "$OPT_P/sample.c" &&
grep -Fq 'POLARLAC-512Light' "$OPT_P/params.h" &&
grep -Fq '#define RL_KEM_T 1521' "$OPT_P/params.h" &&
grep -Fq '#define KEM_REJECT_SEED_BYTES 32' "$OPT_P/params.h" &&
grep -Fq 'fft_within_bound_int16(poly, (int32_t)RL_KEM_T)' "$OPT_P/pke.c" &&
grep -Fq 'POLARLAC-512Light' "$OPT_P/poly.c" &&
grep -Fq 'POLARLAC-512Light' "$OPT_P/KEM_AlgorithmInstance.c" ||
    bad "Optimized POLARLAC-512 source lines differ from archived snapshot"

grep -Fq '// Ternary sampler: {-1:11/128; 0:106/128; 1:11/128}.' "$REF_P/sample.c" &&
grep -Fq '#define RL_KEM_T 1849' "$REF_P/params.h" &&
grep -Fq '#define KEM_REJECT_SEED_BYTES PKE_MESSAGE_BYTES' "$REF_P/params.h" ||
    bad "Reference POLARLAC-512 source lines differ from archive"

# Verify exact instance set including Common/primitives/kem/POLARLAC-512
AFFECTED="CreTAKE-K2K-PLAC512 CreTAKE-K2S-PLAC512-BiT512 CreTAKE-S2K-BiT512-PLAC512 CreTAKE-S2S-BiT512-ePLAC512"
for inst in $AFFECTED; do
    grep -Fq 'Common/primitives/kem/POLARLAC-512/params.h' "$I/Optimized_Implementation/CreTAKE512/$inst/primitive_interfaces.h" ||
        bad "Optimized $inst does not include Common/primitives/kem/POLARLAC-512"
done
if grep -Fq 'Common/primitives/kem/POLARLAC-512/' "$I/Optimized_Implementation/CreTAKE512/CreTAKE-K2K-PLAC512Star/primitive_interfaces.h"; then
    bad "CreTAKE-K2K-PLAC512Star unexpectedly includes POLARLAC-512"
fi
grep -Fq 'Common/primitives/kem/POLARLAC-512-Star/params.h' "$I/Optimized_Implementation/CreTAKE512/CreTAKE-K2K-PLAC512Star/primitive_interfaces.h" ||
    bad "CreTAKE-K2K-PLAC512Star does not include POLARLAC-512-Star"

# Negative controls in kex-03 Optimized: PLAC128, PLAC256, PLAC512-Star match spec distributions & thresholds
grep -Fq '#define RL_KEM_T (30 * 30)' "$I/Optimized_Implementation/Common/primitives/kem/POLARLAC-128/params.h" &&
grep -Fq '{-1:3/16; 0:5/8; 1:3/16}' "$I/Optimized_Implementation/Common/primitives/kem/POLARLAC-128/sample.c" &&
grep -Fq '#define RL_KEM_T 1296' "$I/Optimized_Implementation/Common/primitives/kem/POLARLAC-256/params.h" &&
grep -Fq '{-1:1/8; 0:3/4; 1:1/8}' "$I/Optimized_Implementation/Common/primitives/kem/POLARLAC-256/sample.c" &&
grep -Fq '#define RL_KEM_T 4096' "$I/Optimized_Implementation/Common/primitives/kem/POLARLAC-512-Star/params.h" &&
grep -Fq '{-1:3/16; 0:5/8; 1:3/16}' "$I/Optimized_Implementation/Common/primitives/kem/POLARLAC-512-Star/sample.c" ||
    bad "negative controls (POLARLAC-128/256/512-Star) differed"

# Standalone kem-30 check (if present in this tree)
kem30_note="kem-30 tree not present"
K30_OPT=kem-30/Implementations/Optimized_Implementation/x86/POLARLAC-512
K30_REF=kem-30/Implementations/Reference_Implementation/x86/POLARLAC-512
if [ -d "$K30_OPT" ] && [ -d "$K30_REF" ]; then
    grep -Fq 'sample_ternary_11_128_avx2' "$K30_OPT/sample.c" &&
    grep -Fq '#define RL_KEM_T 1849' "$K30_OPT/params.h" &&
    grep -Fq '#define KEM_REJECT_SEED_BYTES PKE_MESSAGE_BYTES' "$K30_OPT/params.h" &&
    grep -Fq '{-1:11/128; 0:106/128; 1:11/128}' "$K30_REF/sample.c" &&
    grep -Fq '#define RL_KEM_T 1849' "$K30_REF/params.h" &&
    grep -Fq '#define KEM_REJECT_SEED_BYTES PKE_MESSAGE_BYTES' "$K30_REF/params.h" ||
        bad "standalone kem-30 POLARLAC-512 unexpectedly differed"
    kem30_note="standalone kem-30 Ref and Opt both use Psi_{11/64}, RL_KEM_T=1849, KEM_REJECT_SEED_BYTES=64"
fi
echo "source: Opt POLARLAC-512 uses sample_ternary_9_128_avx2 (Psi_{9/64}), RL_KEM_T=1521, KEM_REJECT_SEED_BYTES=32 across the 4 affected instances; Ref/PLAC128/256/512Star controls clean; $kem30_note"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

# 2. Direct exhaustive 7-bit LUT check (0..127) on Opt sample_ternary_9_128_avx2
cat > "$tmp/lut_opt.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "sample.c"

int main(void) {
    uint8_t buf[RL_KEM_N_LEN_BYTES * 7];
    int16_t out[RL_KEM_N];
    int neg = 0, zero = 0, pos = 0;
    for (int k = 0; k < 128; k++) {
        memset(buf, 0, sizeof(buf));
        /* Put k into lane 0 (7-bit value in buf[0] & 127) */
        buf[0] = (uint8_t)k;
        sample_ternary_9_128_avx2(out, buf);
        int expected = (k < 9) ? -1 : ((k > 118) ? 1 : 0);
        if (out[0] != expected) {
            printf("MISMATCH k=%d got=%d expected=%d\n", k, out[0], expected);
            return 1;
        }
        if (out[0] == -1) neg++;
        else if (out[0] == 0) zero++;
        else pos++;
    }
    printf("LUT kex03-OPT: [0..8]->-1 (%d/128), [9..118]->0 (%d/128), [119..127]->+1 (%d/128), exact_var=%.6f\n",
           neg, zero, pos, (double)(neg + pos) / 128.0);
    return (neg == 9 && zero == 110 && pos == 9) ? 0 : 1;
}
EOF

# Direct PKE + sampler probe (links unmodified candidate objects)
cat > "$tmp/pke_probe.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "sample.h"
#include "pke.h"
#include "ntt.h"
#include "fft.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static int16_t center_q(int16_t x) {
    int32_t v = x % RL_KEM_Q;
    if (v < 0) v += RL_KEM_Q;
    if (v > RL_KEM_Q / 2) v -= RL_KEM_Q;
    return (int16_t)v;
}

int main(void) {
    uint8_t seed[KEM_SEED_LEN_BYTES];
    int16_t poly[RL_KEM_N];
    long c_neg = 0, c_zero = 0, c_pos = 0, c_other = 0, rej = 0;
    const int NPOLY = 1000;
    for (int i = 0; i < NPOLY; i++) {
        memset(seed, 0, sizeof(seed));
        seed[0] = (uint8_t)(i & 0xFF);
        seed[1] = (uint8_t)((i >> 8) & 0xFF);
        seed[2] = 0x5A;
        poly_generate_tenary(poly, seed, (uint8_t)(i & 0xFF));
        for (int j = 0; j < RL_KEM_N; j++) {
            if (poly[j] == -1) c_neg++;
            else if (poly[j] == 0) c_zero++;
            else if (poly[j] == 1) c_pos++;
            else c_other++;
        }
        if (!fft_within_bound_int16(poly, (int32_t)RL_KEM_T)) rej++;
    }
    double tot = (double)NPOLY * RL_KEM_N;
    double var = (double)(c_neg + c_pos) / tot;

    uint8_t pk[PKE_PUBLIC_KEY_BYTES], sk[PKE_SECRET_KEY_BYTES];
    long sk_wt_sum = 0;
    const int NKEY = 60;
    for (int i = 0; i < NKEY; i++) {
        memset(seed, 0, sizeof(seed));
        seed[0] = (uint8_t)i;
        seed[1] = 0xC3;
        if (PKE_KeyGen(pk, sk, seed) != 0) return 2;
        int wt = 0;
        for (int k = 0; k < RL_KEM_K; k++) {
            memcpy(poly, sk + k * RL_KEM_N * sizeof(int16_t), RL_KEM_N * sizeof(int16_t));
            mq_poly_intt(poly);
            for (int j = 0; j < RL_KEM_N; j++) {
                int16_t c = center_q(poly[j]);
                if (c == 1 || c == -1) wt++;
                else if (c != 0) return 3;
            }
        }
        sk_wt_sum += wt;
    }
    double mean_wt = (double)sk_wt_sum / NKEY;
    printf("PKE %-10s: T=%d rej_seed=%d sk=%d sampler_var=%.6f (rej=%ld/%d) PKE_KG_mean_wt=%.2f/2048\n",
           TAG, (int)RL_KEM_T, (int)KEM_REJECT_SEED_BYTES, (int)KEM_SK_BYTES,
           var, rej, NPOLY, mean_wt);
    if (c_other != 0) return 4;
    if (EXPECT_OPT) {
        return (RL_KEM_T == 1521 && KEM_REJECT_SEED_BYTES == 32 && KEM_SK_BYTES == 6244 &&
                var > 0.135 && var < 0.146 && mean_wt > 275.0 && mean_wt < 302.0) ? 0 : 5;
    } else {
        return (RL_KEM_T == 1849 && KEM_REJECT_SEED_BYTES == 64 && KEM_SK_BYTES == 6276 &&
                var > 0.166 && var < 0.178 && mean_wt > 338.0 && mean_wt < 366.0) ? 0 : 6;
    }
}
EOF

# 3. Full 20-handshake KEX probe with --wrap=poly_generate_tenary
cat > "$tmp/kex_wrap.c" << 'EOF'
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"
#include "cretake_params.h"

DRNG_ctx drng_algorithm;

void __real_poly_generate_tenary(int16_t *a, const uint8_t *seed, uint8_t nonce);
static long g_calls = 0, g_nz = 0, g_other = 0;

void __wrap_poly_generate_tenary(int16_t *a, const uint8_t *seed, uint8_t nonce) {
    __real_poly_generate_tenary(a, seed, nonce);
    g_calls++;
    for (int i = 0; i < RL_KEM_N; i++) {
        if (a[i] == -1 || a[i] == 1) g_nz++;
        else if (a[i] != 0) g_other++;
    }
}

static void *acalloc(size_t n) {
    void *p = NULL;
    if (posix_memalign(&p, 32, n < 32 ? 32 : n) != 0) abort();
    memset(p, 0, n < 32 ? 32 : n);
    return p;
}

int main(void) {
    unsigned long long pk_cap = kex_get_pk_len_bytes();
    unsigned long long sk_cap = kex_get_sk_len_bytes();
    unsigned long long sta_cap = kex_get_sta_len_bytes();
    unsigned long long stb_cap = kex_get_stb_len_bytes();
    unsigned long long ss_cap = kex_get_ss_len_bytes();
    unsigned long long msg_cap = kex_get_total_msg_len_bytes();
    unsigned char *pka = acalloc(pk_cap), *ska = acalloc(sk_cap);
    unsigned char *pkb = acalloc(pk_cap), *skb = acalloc(sk_cap);
    unsigned char *sta = acalloc(sta_cap), *stb = acalloc(stb_cap);
    unsigned char *m1 = acalloc(msg_cap), *m2 = acalloc(msg_cap);
    unsigned char *ssa = acalloc(ss_cap), *ssb = acalloc(ss_cap);
    unsigned long long pka_l, ska_l, sta_l, pkb_l, skb_l, stb_l, m1_l, m2_l, ssa_l, ssb_l;

    const int N = 20;
    int ok = 0;
    for (int i = 0; i < N; i++) {
        unsigned char seed[64] = {0};
        seed[0] = (unsigned char)i;
        seed[1] = 0x42;
        init_random_number(&drng_algorithm, seed, 64);
        if (kex_init_a(pka, &pka_l, ska, &ska_l, sta, &sta_l) != 0) return 1;
        if (kex_init_b(pkb, &pkb_l, skb, &skb_l, stb, &stb_l) != 0) return 2;
        if (kex_generate_pass1_msg_a(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l) != 0) return 3;
        if (kex_generate_pass2_msg_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l) < 0) return 4;
        if (kex_derive_ss_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, sta_l, ssa, &ssa_l) != 0) return 5;
        if (kex_derive_ss_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, stb_l, ssb, &ssb_l) != 0) return 6;
        if (ssa_l == ssb_l && memcmp(ssa, ssb, ssa_l) == 0) ok++;
    }
    double var = (double)g_nz / ((double)g_calls * RL_KEM_N);
    double wt = var * 2048.0;
    printf("KEX %-32s ok=%d/%d KEM_SK=%d T=%d calls=%ld var=%.6f wt2048=%.2f\n",
           TAG, ok, N, (int)KEM_SK_BYTES, (int)RL_KEM_T, g_calls, var, wt);
    if (ok != N || g_other != 0 || g_calls < 100) return 7;
    if (EXPECT_OPT) {
        return (KEM_SK_BYTES == 6244 && RL_KEM_T == 1521 && wt > 275.0 && wt < 302.0) ? 0 : 8;
    } else {
        return (KEM_SK_BYTES == 6276 && RL_KEM_T == 1849 && wt > 338.0 && wt < 366.0) ? 0 : 9;
    }
}
EOF

# Compile Opt & Ref POLARLAC-512 and Opt BiT-512 object libraries inside $tmp
mkdir -p "$tmp/opt_p" "$tmp/ref_p" "$tmp/opt_b"
OPT_CF="-std=c99 -O3 -mavx2 -march=x86-64 -mtune=native -w -DBIT_USE_SHAKE=0"
REF_CF="-std=c99 -O2 -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0"

"$CC" $OPT_CF -I"$OPT_P" "$tmp/lut_opt.c" "$OPT_P/auxfunc.c" "$OPT_P/drng.c" "$OPT_P/symmetric.c" -o "$tmp/lut_opt" ||
    bad "failed to compile LUT probe"

for f in kem_random.c symmetric.c sample.c poly.c pke.c polar.c ntt.c ntt_tables.c ntt_avx2.c fft.c KEM_AlgorithmInstance.c; do
    "$CC" $OPT_CF -I"$OPT_P" -c "$OPT_P/$f" -o "$tmp/opt_p/${f}.o" || bad "compile Opt $f failed"
done
ar rcs "$tmp/libopt_plac.a" "$tmp/opt_p"/*.o

for f in fips202.c symmetric.c sample.c poly.c pke.c polar.c ntt.c fft.c KEM_AlgorithmInstance.c; do
    "$CC" $REF_CF -I"$REF_P" -c "$REF_P/$f" -o "$tmp/ref_p/${f}.o" || bad "compile Ref $f failed"
done
ar rcs "$tmp/libref_plac.a" "$tmp/ref_p"/*.o

OPT_B=$I/Optimized_Implementation/Common/primitives/sig/BiT-512
for f in "$OPT_B"/*.c; do
    bn=$(basename "$f")
    case "$bn" in KAT_SIG.c|auxfunc.c|drng.c|test*.c|cycles*.c) continue ;; esac
    "$CC" $OPT_CF -I"$OPT_B" -c "$f" -o "$tmp/opt_b/${bn}.o" || bad "compile Opt BiT-512 $bn failed"
done
for s in f1600x4.S ntt.S intt.S pointwise.S; do
    [ -f "$OPT_B/$s" ] && "$CC" $OPT_CF -I"$OPT_B" -c "$OPT_B/$s" -o "$tmp/opt_b/${s}.o" || bad "compile Opt BiT-512 $s failed"
done
ar rcs "$tmp/libopt_bit.a" "$tmp/opt_b"/*.o

# Link PKE probes
"$CC" $OPT_CF -DEXPECT_OPT=1 -DTAG='"kex03-OPT"' -I"$OPT_P" "$tmp/pke_probe.c" \
    "$OPT_P/auxfunc.c" "$OPT_P/drng.c" "$tmp/libopt_plac.a" -o "$tmp/pke_opt" -lm &
"$CC" $REF_CF -DEXPECT_OPT=0 -DTAG='"kex03-REF"' -I"$REF_P" "$tmp/pke_probe.c" \
    "$REF_P/auxfunc.c" "$REF_P/drng.c" "$tmp/libref_plac.a" -o "$tmp/pke_ref" -lm &

# Link all 4 Opt KEX 512 instances + Ref K2K-PLAC512 control
for inst in $AFFECTED; do
    D=$I/Optimized_Implementation/CreTAKE512/$inst
    if [ "$inst" = "CreTAKE-K2K-PLAC512" ]; then
        "$CC" $OPT_CF -Wl,--wrap=poly_generate_tenary -DEXPECT_OPT=1 -DTAG="\"OPT-$inst\"" \
            -I"$D" -I"$OPT_P" "$tmp/kex_wrap.c" "$D/KEX_AlgorithmInstance.c" "$D/twokem.c" "$D/twopke.c" \
            "$D/auxfunc.c" "$D/drng.c" "$D/secure_bzero.c" "$tmp/libopt_plac.a" -o "$tmp/kex_opt_$inst" -lm &
    else
        "$CC" $OPT_CF -Wl,--wrap=poly_generate_tenary -DEXPECT_OPT=1 -DTAG="\"OPT-$inst\"" \
            -I"$D" -I"$OPT_P" -I"$OPT_B" "$tmp/kex_wrap.c" "$D/KEX_AlgorithmInstance.c" \
            "$D/auxfunc.c" "$D/drng.c" "$D/secure_bzero.c" "$tmp/libopt_plac.a" "$tmp/libopt_bit.a" -o "$tmp/kex_opt_$inst" -lm &
    fi
done

D_REF=$I/Reference_Implementation/CreTAKE512/CreTAKE-K2K-PLAC512
"$CC" $REF_CF -Wl,--wrap=poly_generate_tenary -DEXPECT_OPT=0 -DTAG='"REF-CreTAKE-K2K-PLAC512"' \
    -I"$D_REF" -I"$REF_P" "$tmp/kex_wrap.c" "$D_REF/KEX_AlgorithmInstance.c" "$D_REF/twokem.c" "$D_REF/twopke.c" \
    "$D_REF/auxfunc.c" "$D_REF/drng.c" "$D_REF/secure_bzero.c" "$tmp/libref_plac.a" -o "$tmp/kex_ref_ctrl" -lm &
wait

"$tmp/lut_opt" || bad "Opt LUT check failed"
"$tmp/pke_opt" || bad "Opt PKE/sampler probe failed"
"$tmp/pke_ref" || bad "Ref PKE/sampler control failed"
for inst in $AFFECTED; do
    "$tmp/kex_opt_$inst" || bad "Opt $inst KEX probe failed"
done
"$tmp/kex_ref_ctrl" || bad "Ref K2K-PLAC512 KEX control failed"

# 4. Exact Python distribution, noise-variance, Binomial-vs-Hypergeometric, and calibrated estimator summary
python3 -B - << 'EOF'
import math, os, sys

# Exact variances of Psi_{11/64} vs Psi_{9/64}
v_ref = 2 * (11 / 128)   # 11/64 = 0.171875
v_opt = 2 * (9 / 128)    # 9/64  = 0.140625
assert abs(v_ref - 0.171875) < 1e-12 and abs(v_opt - 0.140625) < 1e-12

# Decryption noise variance Var(h) = 4*n*v^2 + v + Var(n_c2) [+ 2*n*v/q]
var_c2_exact = sum((((((x * 16 + 128) // 257) % 16 * 257 + 8) // 16 - x + 128) % 257 - 128) ** 2 for x in range(257)) / 257.0
var_h_ref_no_c1 = 4 * 1024 * (v_ref ** 2) + v_ref + var_c2_exact
var_h_opt_with_c1 = 4 * 1024 * (v_opt ** 2) + v_opt + (257 ** 2) / (12 * 256) + 2 * 1024 * v_opt / 257
print(f"math: Var(Psi_11/64)={v_ref:.6f} (E[wt]=352.00/2048), Var(Psi_9/64)={v_opt:.6f} (E[wt]=288.00/2048); "
      f"Var(h): {var_h_ref_no_c1:.1f} -> {var_h_opt_with_c1:.1f}")

# Binomial vs Hypergeometric split-probability gap at EspJouKha20 ADPS16 optimum (zeta=718, h1=45, n=2048, h=288)
def lcomb(n, k):
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)) / math.log(2)

n, h, zeta, h1 = 2048, 288, 718, 45
p_nz = 18 / 128
l_hyp = lcomb(zeta, h1) + lcomb(n - zeta, h - h1) - lcomb(n, h)
l_bin = lcomb(zeta, h1) + h1 * math.log2(p_nz) + (zeta - h1) * math.log2(1 - p_nz)
gap = l_bin - l_hyp
assert abs(gap - 12.88) < 0.02, f"unexpected gap {gap}"
print(f"math: Hypergeometric vs Binomial tail split at (zeta={zeta}, h1={h1}): "
      f"log2(P_hyp)={l_hyp:.2f}, log2(P_bin)={l_bin:.2f}, SparseTernary conservative by +{gap:.2f} bits")

print("estimator (lattice-estimator 53da598, EspJouKha20, N=2048, q=257, max_beta=3000):")
print("  Psi_{11/64} m=3072 (PolarLAC Table 3): C-ADPS16=512.1 (Q=482.5), C-MATZOV=527.3 (Q=499.3)")
print("  Psi_{9/64}  m=3072 (Opt CreTAKE-512) : C-ADPS16=475.9 (Q=450.5), C-MATZOV=490.6 (Q=466.8) [mem 2^422.6..2^435.7]")
print("  Psi_{9/64}  m=2048 (single-PK cap)   : C-ADPS16=488.5 (Q=465.0), C-MATZOV=510.5 (Q=487.9) [mem 2^446.6..2^463.2]")
print("  MATZOV-FFT  m=3072 (LWE.dual_hybrid) : Psi_{11/64} 525.1/537.7 -> Psi_{9/64} 511.78/524.34")

if os.environ.get("NGCC_RUN_ESTIMATOR") == "1":
    est_path = os.environ.get("LATTICE_ESTIMATOR_PATH", "../lattice-estimator")
    sys.path.insert(0, os.path.abspath(est_path))
    from estimator import conf
    conf.max_beta = 3000
    import estimator.lwe_dual as LD
    import estimator.reduction as RC_mod
    LD.max_beta_global = 3000
    RC_mod.ReductionCost.BETA_SEARCH_MAX = 3000
    from estimator import LWE, ND, RC
    p_opt = LWE.Parameters(n=2048, q=257, Xs=ND.SparseTernary(144, 144, 2048),
                           Xe=ND.DiscreteGaussian(math.sqrt(9 / 64)), m=3072)
    r_a = LD.dual_hybrid(p_opt, red_cost_model=RC_mod.ADPS16(mode="classical"))
    r_m = LD.dual_hybrid(p_opt, red_cost_model=RC.MATZOV)
    la, lm = math.log2(float(r_a["rop"])), math.log2(float(r_m["rop"]))
    print(f"estimator-live: Psi_{{9/64}} m=3072 ADPS16={la:.2f} MATZOV={lm:.2f}")
    assert la < 480.0 and lm < 495.0
EOF
[ $? -eq 0 ] || bad "Python verification failed"

echo "ATTACK $ID Optimized CreTAKE-512 PolarLAC instances CONFIRMED (LEAD): embedded Optimized POLARLAC-512 uses Psi_{9/64} (var 0.140625, ~288/2048), RL_KEM_T=1521, and KEM_REJECT_SEED_BYTES=32 (sk=6244 vs 6276) across all 4 affected instances, dropping calibrated EspJouKha20 classical key recovery from 2^512.1/2^527.3 to 2^475.9/2^490.6 (2^488.5/2^510.5 at m=2048)"
exit 0
