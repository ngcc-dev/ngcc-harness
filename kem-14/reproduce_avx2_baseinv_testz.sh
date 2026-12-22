#!/bin/sh
# kem-14-11 (GH #349): DTRU-{Light,1024,1536,2048} AVX2 base-ring inversion
# (inverse_avx2.c) checks all-lane zero via `_mm256_testz_si256(det, det) ? -1 : 0`
# instead of checking whether ANY of the 16 int16_t lanes is zero.
# Consequently, any polynomial with 1..15 singular CRT slots in a 16-slot AVX2
# chunk is falsely accepted as invertible during key generation, yielding a
# broken key pair with 0/100 PKE and KEM round-trip success.
#
# Reachability:
# - performance-optimized DTRU-Light, DTRU-1024, DTRU-2048: reachable directly
#   through the submitted NGCC KEM_AlgorithmInstance.c:kem_keygen.
# - performance-optimized DTRU-1536: reachable via pke_keygen_avx2 /
#   kem_keygen_avx2 only (KEM_AlgorithmInstance.c calls scalar pke_keygen).
# - resource-optimized DTRU-{Light,1024,1536,2048}: buggy inverse_avx2.c exists
#   in source only; dtru.c / poly.c call scalar poly_baseinv.
# - Reference, ARM, DTRU-648, DTRU-768, DTRU-Prime: not affected.
set -eu
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-14-11
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 CPU required"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: x86-64 only"; exit 77 ;; esac

IMP="$PWD/kem-14/Implementations and Test_Vectors/Implementations"
PERF="$IMP/Optimized_Implementation/performance-optimized"
RES="$IMP/Optimized_Implementation/resource-optimized"
REF="$IMP/Reference_Implementation"
ARM="$IMP/Additional_Implementation"
[ -d "$PERF" ] && [ -d "$RES" ] && [ -d "$REF" ] && [ -d "$ARM" ] || bad "DTRU implementation trees not found"

# 1. Source audit across all affected and unaffected control trees
for tree in "$PERF" "$RES"; do
    for pair in "DTRU-Light:155" "DTRU-1024:174" "DTRU-1536:146" "DTRU-2048:258"; do
        setname=${pair%%:*}; ln=${pair##*:}
        f="$tree/$setname/inverse_avx2.c"
        [ -f "$f" ] || bad "missing $f"
        line=$(sed -n "${ln}p" "$f")
        printf '%s\n' "$line" | grep -qF 'int r = _mm256_testz_si256(det, det) ? -1 : 0;' ||
            bad "expected _mm256_testz_si256 at $f:$ln"
    done
done

# Reachability checks in performance-optimized and resource-optimized
grep -qF 'pke_keygen(pk, sk, coins)' "$PERF/DTRU-Light/KEM_AlgorithmInstance.c" &&
grep -qF 'poly_baseinv_avx2(&finv, &f)' "$PERF/DTRU-Light/dtru.c" &&
grep -qF 'baseinv_avx2(b->coeffs,a->coeffs)' "$PERF/DTRU-Light/poly.c" &&
grep -qF 'pke_keygen(pk, sk, coins)' "$PERF/DTRU-1024/KEM_AlgorithmInstance.c" &&
grep -qF 'poly_baseinv_avx(&finv, &f)' "$PERF/DTRU-1024/dtru.c" &&
grep -qF 'baseinv_avx2(b->coeffs, a->coeffs)' "$PERF/DTRU-1024/poly.c" &&
grep -qF 'pke_keygen_avx2(pk, sk, coins)' "$PERF/DTRU-2048/KEM_AlgorithmInstance.c" &&
grep -qF 'poly_baseinv(&finv, &f)' "$PERF/DTRU-2048/dtru.c" &&
grep -qF 'baseinv_avx2(b->coeffs, a->coeffs)' "$PERF/DTRU-2048/poly.c" &&
grep -qF 'pke_keygen(pk, sk, coins)' "$PERF/DTRU-1536/KEM_AlgorithmInstance.c" &&
grep -qF 'pke_keygen_avx2(pk, sk, coins)' "$PERF/DTRU-1536/kem.c" &&
grep -qF 'poly_baseinv_avx2(&finv, &f)' "$PERF/DTRU-1536/dtru.c" &&
grep -qF 'baseinv_avx2(b->coeffs, a->coeffs, zetas_mul_inv_avx2)' "$PERF/DTRU-1536/poly.c" ||
    bad "performance-optimized reachability lines differ"

for setname in DTRU-Light DTRU-1024 DTRU-1536 DTRU-2048; do
    ! grep -qE '(^|[^_a-zA-Z0-9])baseinv_avx2\(' "$RES/$setname/poly.c" "$RES/$setname/dtru.c" ||
        bad "resource-optimized/$setname unexpectedly calls baseinv_avx2"
done

# Unaffected clean controls: DTRU-648 and DTRU-768 use cmpeq_epi16 + movemask_epi8; no other testz anywhere
grep -qF '_mm256_cmpeq_epi16' "$PERF/DTRU-648/inverse_avx2.c" &&
grep -qF '_mm256_movemask_epi8' "$PERF/DTRU-648/inverse_avx2.c" &&
grep -qF '_mm256_cmpeq_epi16' "$PERF/DTRU-768/inverse_avx2.c" &&
grep -qF '_mm256_movemask_epi8' "$PERF/DTRU-768/inverse_avx2.c" ||
    bad "DTRU-648/DTRU-768 clean control checks differ"

bad_testz=$(grep -rn '_mm256_testz_si256' "$REF" "$ARM" "$PERF/DTRU-648" "$PERF/DTRU-768" "$PERF/DTRU-Prime" "$RES/DTRU-648" "$RES/DTRU-768" "$RES/DTRU-Prime" 2>/dev/null || true)
[ -z "$bad_testz" ] || bad "unexpected _mm256_testz_si256 in unaffected tree: $bad_testz"

echo "source_audit: OK (buggy _mm256_testz_si256 at exact lines in perf+resource Light/1024/1536/2048; clean cmpeq+movemask in 648/768; 0 hits in Ref/ARM/Prime)"

s=$(mktemp -d "${TMPDIR:-/tmp}/kem14_11.XXXXXX") || exit 2
trap 'rm -rf -- "$s"' EXIT HUP INT TERM

# Unified driver for all 4 performance-optimized sets (unmodified & patched)
cat >"$s/drv.c" <<'C'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "dtru.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"
#if defined(SET_1536)
#include "api.h"
#endif

#if defined(SET_LIGHT)
#define SET_NAME "DTRU-Light"
#define SLOT_D 4
#define F_ETA 1
#define F_CBD_BYTES DTRU_CBD1_BYTES
#define CBD_KIND 1
#define CALL_NTT(p) poly_ntt_avx2(p)
#define CALL_BASEINV(b, a) poly_baseinv_avx2(b, a)
#define CALL_PKE_KEYGEN pke_keygen
#define CALL_PKE_ENC pke_enc
#define CALL_PKE_DEC pke_dec
#define CALL_SAMPLE_F poly_sample_keygen_f
#define CALL_MULTI_P poly_multi_p
#define HAS_NGCC_BUG 1
#elif defined(SET_1024)
#define SET_NAME "DTRU-1024"
#define SLOT_D 8
#define F_ETA 2
#define F_CBD_BYTES DTRU_CBD2_BYTES
#define CBD_KIND 2
#define CALL_NTT(p) poly_ntt_avx(p)
#define CALL_BASEINV(b, a) poly_baseinv_avx(b, a)
#define CALL_PKE_KEYGEN pke_keygen
#define CALL_PKE_ENC pke_enc
#define CALL_PKE_DEC pke_dec
#define CALL_SAMPLE_F poly_sample_keygen_f
#define CALL_MULTI_P poly_double_avx
#define HAS_NGCC_BUG 1
#elif defined(SET_1536)
#define SET_NAME "DTRU-1536"
#define SLOT_D 4
#define F_ETA 2
#define F_CBD_BYTES DTRU_CBD2_BYTES
#define CBD_KIND 2
#define CALL_NTT(p) poly_ntt_avx2(p)
#define CALL_BASEINV(b, a) poly_baseinv_avx2(b, a)
#define CALL_PKE_KEYGEN pke_keygen_avx2
#define CALL_PKE_ENC pke_enc_avx2
#define CALL_PKE_DEC pke_dec_avx2
#define CALL_SAMPLE_F poly_sample_keygen_f_avx2
#define CALL_MULTI_P poly_multi_p_avx2
#define HAS_NGCC_BUG 0
int ngcc_kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes,
                    unsigned char *sk, unsigned long long *sk_len_bytes);
int ngcc_kem_enc(unsigned char *pk, unsigned long long pk_len_bytes,
                 unsigned char *ss, unsigned long long *ss_len_bytes,
                 unsigned char *ct, unsigned long long *ct_len_bytes);
int ngcc_kem_dec(unsigned char *sk, unsigned long long sk_len_bytes,
                 unsigned char *ct, unsigned long long ct_len_bytes,
                 unsigned char *ss, unsigned long long *ss_len_bytes);
#elif defined(SET_2048)
#define SET_NAME "DTRU-2048"
#define SLOT_D 16
#define F_ETA 1
#define F_CBD_BYTES DTRU_CBD1_BYTES
#define CBD_KIND 3
#define CALL_NTT(p) poly_ntt_avx2(p)
#define CALL_BASEINV(b, a) poly_baseinv(b, a)
#define CALL_PKE_KEYGEN pke_keygen_avx2
#define CALL_PKE_ENC pke_enc_avx2
#define CALL_PKE_DEC pke_dec_avx2
#define CALL_SAMPLE_F poly_sample_keygen_f_avx2
#define CALL_MULTI_P poly_multi_p_avx2
#define HAS_NGCC_BUG 1
#else
#error "define one of SET_LIGHT, SET_1024, SET_1536, SET_2048"
#endif

#define NUM_SLOTS (DTRU_N / SLOT_D)
#define N_RT 100
#define K_DP 24

DRNG_ctx drng_algorithm;
static uint64_t prng_state = 0x243f6a8885a308d3ULL;
static int hook_mode = 0; /* 0: normal PRNG, 1: inject coins_sing then coins_good, 2: inject coins_good */
static int keygen_attempts = 0;
static unsigned char g_coins_sing[DTRU_COINBYTES_KEYGEN];
static unsigned char g_coins_good[DTRU_COINBYTES_KEYGEN];

static uint8_t next_byte(void) {
    prng_state = prng_state * 6364136223846793005ULL + 1442695040888963407ULL;
    return (uint8_t)(prng_state >> 56);
}

static void fill_prng(unsigned char *buf, size_t n) {
    for (size_t i = 0; i < n; i++) buf[i] = next_byte();
}

int init_random_number(DRNG_ctx *drng, const unsigned char *seed, unsigned long long seed_len_bytes) {
    (void)drng; (void)seed; (void)seed_len_bytes;
    return 0;
}

int get_random_number(DRNG_ctx *drng, unsigned char *out, unsigned long long len_bits) {
    (void)drng;
    unsigned long long n = len_bits / 8;
    if (hook_mode == 1 && n == DTRU_COINBYTES_KEYGEN) {
        if (keygen_attempts == 0) memcpy(out, g_coins_sing, n);
        else if (keygen_attempts == 1) memcpy(out, g_coins_good, n);
        else fill_prng(out, n);
        keygen_attempts++;
        return 0;
    }
    if (hook_mode == 2 && n == DTRU_COINBYTES_KEYGEN) {
        if (keygen_attempts == 0) memcpy(out, g_coins_good, n);
        else fill_prng(out, n);
        keygen_attempts++;
        return 0;
    }
    fill_prng(out, n);
    return 0;
}

#if defined(SET_1536)
void randombytes(unsigned char *x, unsigned long long xlen) {
    fill_prng(x, (size_t)xlen);
}
#endif

static int modq(int x) {
    int r = x % DTRU_Q;
    return r < 0 ? r + DTRU_Q : r;
}

static void encode_fp_to_coins(unsigned char *coins, const poly *fp) {
    memset(coins, 0, F_CBD_BYTES);
#if CBD_KIND == 1
    for (int i = 0; i < DTRU_N / 4; i++) {
        uint8_t b = 0;
        for (int j = 0; j < 4; j++) {
            int v = fp->coeffs[4 * i + j];
            if (v == 1) b |= (uint8_t)(1u << (2 * j));
            else if (v == -1) b |= (uint8_t)(1u << (2 * j + 1));
        }
        coins[i] = b;
    }
#elif CBD_KIND == 2
    static const uint8_t nib[5] = {0xCu, 0x4u, 0x0u, 0x1u, 0x3u}; /* -2,-1,0,+1,+2 */
    for (int i = 0; i < DTRU_N / 2; i++) {
        int c0 = fp->coeffs[2 * i + 0];
        int c1 = fp->coeffs[2 * i + 1];
        coins[i] = (uint8_t)(nib[c0 + 2] | (nib[c1 + 2] << 4));
    }
#elif CBD_KIND == 3
    for (int i = 0; i < DTRU_N / 4; i++) {
        uint8_t b = 0;
        for (int j = 0; j < 4; j++) {
            int v = fp->coeffs[4 * i + j];
            if (v == 1) b |= (uint8_t)(1u << j);
            else if (v == -1) b |= (uint8_t)(1u << (j + 4));
        }
        coins[i] = b;
    }
#endif
}

static int count_zero_slots(const poly *f_ntt, int *slot0_zero) {
    int zeros = 0;
    *slot0_zero = 0;
    for (int s = 0; s < NUM_SLOTS; s++) {
        int allz = 1;
        for (int c = 0; c < SLOT_D; c++) {
            if (modq(f_ntt->coeffs[s * SLOT_D + c]) != 0) {
                allz = 0;
                break;
            }
        }
        if (allz) {
            zeros++;
            if (s == 0) *slot0_zero = 1;
        }
    }
    return zeros;
}

static int build_singular_coins(unsigned char *coins_out) {
    poly one, e, f, fp, fp_chk;
    int b[SLOT_D];
    int group_idx[SLOT_D][NUM_SLOTS];
    int group_w[SLOT_D][NUM_SLOTS];
    int group_len[SLOT_D];

    memset(group_len, 0, sizeof(group_len));
    memset(&one, 0, sizeof(one));
    one.coeffs[0] = 1;
    CALL_NTT(&one);
    for (int r = 0; r < SLOT_D; r++) b[r] = modq(one.coeffs[r]);

    for (int i = 0; i < DTRU_N; i++) {
        memset(&e, 0, sizeof(e));
        e.coeffs[i] = 1;
        CALL_MULTI_P(&f, &e);
        CALL_NTT(&f);
        int hit = -1;
        for (int r = 0; r < SLOT_D; r++) {
            int w = modq(f.coeffs[r]);
            if (w != 0) {
                if (hit != -1) {
                    fprintf(stderr, "unexpected multi-coord coupling at i=%d\n", i);
                    return -1;
                }
                hit = r;
                int pos = group_len[r]++;
                group_idx[r][pos] = i;
                group_w[r][pos] = w;
            }
        }
        if (hit < 0) {
            fprintf(stderr, "unexpected zero column at i=%d\n", i);
            return -1;
        }
    }

    static int16_t prev_val[K_DP + 1][DTRU_Q];
    static int8_t choice[K_DP + 1][DTRU_Q];

    for (int trial = 0; trial < 16; trial++) {
        uint64_t st = 0x9e3779b97f4a7c15ULL ^ (uint64_t)(trial + 1) * 0x517cc1b727220a95ULL;
        memset(&fp, 0, sizeof(fp));
        int ok = 1;

        for (int r = 0; r < SLOT_D; r++) {
            int M = group_len[r];
            int tail = b[r];
            for (int k = K_DP; k < M; k++) {
                st = st * 6364136223846793005ULL + 1442695040888963407ULL;
                int v = (int)((st >> 40) % (2 * F_ETA + 1)) - F_ETA;
                fp.coeffs[group_idx[r][k]] = (int16_t)v;
                tail = (tail + (v + DTRU_Q) * group_w[r][k]) % DTRU_Q;
            }
            int need = (DTRU_Q - tail) % DTRU_Q;
            for (int step = 0; step <= K_DP; step++)
                for (int qv = 0; qv < DTRU_Q; qv++)
                    prev_val[step][qv] = -1;
            prev_val[0][0] = 0;
            for (int step = 0; step < K_DP; step++) {
                int w = group_w[r][step];
                for (int qv = 0; qv < DTRU_Q; qv++) {
                    if (prev_val[step][qv] < 0) continue;
                    for (int v = -F_ETA; v <= F_ETA; v++) {
                        int nv = (qv + (v + DTRU_Q) * w) % DTRU_Q;
                        if (prev_val[step + 1][nv] < 0) {
                            prev_val[step + 1][nv] = (int16_t)qv;
                            choice[step + 1][nv] = (int8_t)v;
                        }
                    }
                }
            }
            if (prev_val[K_DP][need] < 0) { ok = 0; break; }
            int cur = need;
            for (int step = K_DP; step >= 1; step--) {
                int v = choice[step][cur];
                fp.coeffs[group_idx[r][step - 1]] = (int16_t)v;
                cur = prev_val[step][cur];
            }
        }
        if (!ok) continue;

        encode_fp_to_coins(coins_out, &fp);
        for (int i = F_CBD_BYTES; i < DTRU_COINBYTES_KEYGEN; i++) {
            st = st * 6364136223846793005ULL + 1442695040888963407ULL;
            coins_out[i] = (uint8_t)(st >> 56);
        }
        CALL_SAMPLE_F(&fp_chk, coins_out);
        if (memcmp(&fp, &fp_chk, sizeof(poly)) != 0) {
            fprintf(stderr, "coin encoding round-trip mismatch\n");
            return -1;
        }
        CALL_MULTI_P(&f, &fp_chk);
        f.coeffs[0] += 1;
        CALL_NTT(&f);
        int s0 = 0;
        int zcnt = count_zero_slots(&f, &s0);
        if (s0 == 1 && zcnt == 1) return 0;
    }
    return -1;
}

static int run_pke_roundtrips(const unsigned char *pk, const unsigned char *sk) {
    unsigned char ct[DTRU_PKE_CIPHERTEXTBYTES + 64];
    unsigned char m[DTRU_MSGBYTES], m2[DTRU_MSGBYTES], coins[DTRU_COINBYTES_ENC];
    int ok = 0;
    for (int t = 0; t < N_RT; t++) {
        fill_prng(m, sizeof(m));
        fill_prng(coins, sizeof(coins));
        CALL_PKE_ENC(ct, pk, m, coins);
        CALL_PKE_DEC(m2, ct, sk);
        if (memcmp(m, m2, sizeof(m)) == 0) ok++;
    }
    return ok;
}

int main(int argc, char **argv) {
    int is_patched = (argc > 1 && strcmp(argv[1], "patched") == 0);
    const char *mode = is_patched ? "patched" : "unmodified";

    /* 1. k=0..16 lane sweep on baseinv_avx2 */
    poly id, a, b;
    memset(&id, 0, sizeof(id));
    id.coeffs[0] = 1;
    CALL_NTT(&id);

    int rc0 = 0, rc16 = 0, false_accepts = 0;
    for (int k = 0; k <= 16; k++) {
        a = id;
        for (int s = 0; s < k; s++)
            for (int c = 0; c < SLOT_D; c++)
                a.coeffs[s * SLOT_D + c] = 0;
        int rc = CALL_BASEINV(&b, &a);
        if (k == 0) rc0 = rc;
        else if (k == 16) rc16 = rc;
        else if (rc == 0) false_accepts++;
    }

    /* 2. Construct valid-support 1-singular-slot keygen coins via DP, plus valid control coins */
    if (build_singular_coins(g_coins_sing) != 0) {
        fprintf(stderr, "%s (%s): failed to build 1-singular-slot coins\n", SET_NAME, mode);
        return 2;
    }
    /* Build guaranteed-invertible g_coins_good */
    for (int attempt = 0; attempt < 16; attempt++) {
        poly fp, f;
        int s0 = 0;
        fill_prng(g_coins_good, sizeof(g_coins_good));
        CALL_SAMPLE_F(&fp, g_coins_good);
        CALL_MULTI_P(&f, &fp);
        f.coeffs[0] += 1;
        CALL_NTT(&f);
        if (count_zero_slots(&f, &s0) == 0) break;
    }

    /* Allocate buffers with 64-byte slack (avoids unrelated kem-14-6 Light pk over-read at page end) */
    unsigned char *pk = calloc(1, DTRU_KEM_PUBLICKEYBYTES + 64);
    unsigned char *sk = calloc(1, DTRU_KEM_SECRETKEYBYTES + 64);
    unsigned char *ct = calloc(1, DTRU_KEM_CIPHERTEXTBYTES + 64);
    unsigned char *ss1 = calloc(1, DTRU_SHAREDKEYBYTES + 64);
    unsigned char *ss2 = calloc(1, DTRU_SHAREDKEYBYTES + 64);

    /* 3. Direct pke_keygen* check */
    int pke_rc_sing = CALL_PKE_KEYGEN(pk, sk, g_coins_sing);
    int pke_rt_sing = (pke_rc_sing == 0) ? run_pke_roundtrips(pk, sk) : -1;
    int pke_rc_good = CALL_PKE_KEYGEN(pk, sk, g_coins_good);
    int pke_rt_good = (pke_rc_good == 0) ? run_pke_roundtrips(pk, sk) : -1;

    /* 4. End-to-end KEM check */
    int kem_att_sing = 0, kem_rt_sing = 0, kem_att_good = 0, kem_rt_good = 0;
    int ngcc1536_att = 0, ngcc1536_rt = 0;
#if HAS_NGCC_BUG
    unsigned long long pkl = 0, skl = 0, ctl = 0, ssl1 = 0, ssl2 = 0;
    hook_mode = 1; keygen_attempts = 0;
    kem_keygen(pk, &pkl, sk, &skl);
    kem_att_sing = keygen_attempts;
    hook_mode = 0;
    for (int t = 0; t < N_RT; t++) {
        kem_enc(pk, pkl, ss1, &ssl1, ct, &ctl);
        int drc = kem_dec(sk, skl, ct, ctl, ss2, &ssl2);
        if (drc == 0 && memcmp(ss1, ss2, DTRU_SHAREDKEYBYTES) == 0) kem_rt_sing++;
    }
    hook_mode = 2; keygen_attempts = 0;
    kem_keygen(pk, &pkl, sk, &skl);
    kem_att_good = keygen_attempts;
    hook_mode = 0;
    for (int t = 0; t < N_RT; t++) {
        kem_enc(pk, pkl, ss1, &ssl1, ct, &ctl);
        int drc = kem_dec(sk, skl, ct, ctl, ss2, &ssl2);
        if (drc == 0 && memcmp(ss1, ss2, DTRU_SHAREDKEYBYTES) == 0) kem_rt_good++;
    }
#else
    /* DTRU-1536: test BOTH affected AVX2 KEM loop (kem_enc_avx2/kem_dec_avx2) AND unaffected NGCC scalar wrapper */
    unsigned long long pkl = DTRU_KEM_PUBLICKEYBYTES, skl = DTRU_KEM_SECRETKEYBYTES;
    unsigned long long ctl = DTRU_KEM_CIPHERTEXTBYTES, ssl1 = DTRU_SHAREDKEYBYTES, ssl2 = DTRU_SHAREDKEYBYTES;
    /* AVX2 KEM loop with singular coins on attempt 1, valid coins on attempt 2 */
    kem_att_sing = 0;
    while (1) {
        const unsigned char *c = (kem_att_sing == 0) ? g_coins_sing : g_coins_good;
        kem_att_sing++;
        if (pke_keygen_avx2(pk, sk, c) == 0) break;
        if (kem_att_sing >= 4) break;
    }
    memcpy(sk + DTRU_PKE_SECRETKEYBYTES, pk, DTRU_PKE_PUBLICKEYBYTES);
    fill_prng(sk + DTRU_PKE_SECRETKEYBYTES + DTRU_PKE_PUBLICKEYBYTES, DTRU_Z_BYTES);
    for (int t = 0; t < N_RT; t++) {
        kem_enc_avx2(pk, pkl, ss1, &ssl1, ct, &ctl);
        int drc = kem_dec_avx2(sk, skl, ct, ctl, ss2, &ssl2);
        if (drc == 0 && memcmp(ss1, ss2, DTRU_SHAREDKEYBYTES) == 0) kem_rt_sing++;
    }
    /* Positive control on AVX2 KEM */
    kem_att_good = 1;
    pke_keygen_avx2(pk, sk, g_coins_good);
    memcpy(sk + DTRU_PKE_SECRETKEYBYTES, pk, DTRU_PKE_PUBLICKEYBYTES);
    fill_prng(sk + DTRU_PKE_SECRETKEYBYTES + DTRU_PKE_PUBLICKEYBYTES, DTRU_Z_BYTES);
    for (int t = 0; t < N_RT; t++) {
        kem_enc_avx2(pk, pkl, ss1, &ssl1, ct, &ctl);
        int drc = kem_dec_avx2(sk, skl, ct, ctl, ss2, &ssl2);
        if (drc == 0 && memcmp(ss1, ss2, DTRU_SHAREDKEYBYTES) == 0) kem_rt_good++;
    }
    /* Unaffected NGCC KEM_AlgorithmInstance.c scalar control on DTRU-1536 */
    hook_mode = 1; keygen_attempts = 0;
    ngcc_kem_keygen(pk, &pkl, sk, &skl);
    ngcc1536_att = keygen_attempts;
    hook_mode = 0;
    for (int t = 0; t < N_RT; t++) {
        ngcc_kem_enc(pk, pkl, ss1, &ssl1, ct, &ctl);
        int drc = ngcc_kem_dec(sk, skl, ct, ctl, ss2, &ssl2);
        if (drc == 0 && memcmp(ss1, ss2, DTRU_SHAREDKEYBYTES) == 0) ngcc1536_rt++;
    }
#endif

    if (pke_rc_sing == 0) {
        printf("%s (%s): sweep(k=0:%d k=1..15_false_accept=%d/15 k=16:%d) pke_sing(rc=%d rt=%d/100) pke_good(rt=%d/100) kem_sing(att=%d rt=%d/100) kem_good(att=%d rt=%d/100)",
               SET_NAME, mode, rc0, false_accepts, rc16,
               pke_rc_sing, pke_rt_sing, pke_rt_good,
               kem_att_sing, kem_rt_sing, kem_att_good, kem_rt_good);
    } else {
        printf("%s (%s): sweep(k=0:%d k=1..15_false_accept=%d/15 k=16:%d) pke_sing(rc=%d rejected) pke_good(rt=%d/100) kem_sing(att=%d rt=%d/100) kem_good(att=%d rt=%d/100)",
               SET_NAME, mode, rc0, false_accepts, rc16,
               pke_rc_sing, pke_rt_good,
               kem_att_sing, kem_rt_sing, kem_att_good, kem_rt_good);
    }
#if !HAS_NGCC_BUG
    printf(" ngcc_scalar_ctrl(att=%d rt=%d/100)", ngcc1536_att, ngcc1536_rt);
#endif
    printf("\n");

    free(pk); free(sk); free(ct); free(ss1); free(ss2);

    if (rc0 != 0 || rc16 == 0 || pke_rc_good != 0 || pke_rt_good != N_RT || kem_att_good != 1 || kem_rt_good != N_RT)
        return 1;
#if !HAS_NGCC_BUG
    if (ngcc1536_att != 2 || ngcc1536_rt != N_RT)
        return 1;
#endif
    if (!is_patched) {
        return (false_accepts == 15 && pke_rc_sing == 0 && pke_rt_sing == 0 &&
                kem_att_sing == 1 && kem_rt_sing == 0) ? 0 : 1;
    } else {
        return (false_accepts == 0 && pke_rc_sing != 0 &&
                kem_att_sing == 2 && kem_rt_sing == N_RT) ? 0 : 1;
    }
}
C

patch_inv() {
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$1" <<'PY'
import sys
p = sys.argv[1]
src = open(p).read()
old = "int r = _mm256_testz_si256(det, det) ? -1 : 0;"
new = "int r = _mm256_movemask_epi8(_mm256_cmpeq_epi16(det, _mm256_setzero_si256())) ? -1 : 0;"
assert src.count(old) == 1, f"expected 1 occurrence in {p}"
open(p, "w").write(src.replace(old, new, 1))
PY
}

# Build helpers: compile common .o once per set, link unmodified + patched inverse_avx2.o
run_set_light() {
    dir="$PERF/DTRU-Light"; pat="$s/pat_DTRU-Light"; od="$s/o_light"
    mkdir -p "$od"; i=0
    for src in "$s/drv.c" "$dir/KEM_AlgorithmInstance.c" "$dir/auxfunc.c" \
               "$dir/dtru.c" "$dir/poly.c" "$dir/reduce.c" "$dir/coding.c" "$dir/cbd.c" \
               "$dir/ntt.c" "$dir/ntt_avx2.c" "$dir/invntt_avx2.c" "$dir/inverse.c" \
               "$dir/pack.c" "$dir/consts.c"; do
        gcc -O2 -mavx2 -DSET_LIGHT -I"$dir" -w -c "$src" -o "$od/f$i.o"; i=$((i + 1))
    done
    gcc -O2 -mavx2 -I"$dir" -w -c "$dir/inverse_avx2.c" -o "$s/inv_light_u.o"
    gcc -O2 -mavx2 -I"$pat" -w -c "$pat/inverse_avx2.c" -o "$s/inv_light_p.o"
    gcc "$od"/*.o "$s/inv_light_u.o" -o "$s/bin_light_u" -lm
    gcc "$od"/*.o "$s/inv_light_p.o" -o "$s/bin_light_p" -lm
    "$s/bin_light_u" unmodified && "$s/bin_light_p" patched
}

run_set_1024() {
    dir="$PERF/DTRU-1024"; pat="$s/pat_DTRU-1024"; refd="$REF/DTRU-1024"; od="$s/o_1024"
    mkdir -p "$od"; i=0
    for src in "$s/drv.c" "$dir/KEM_AlgorithmInstance.c" "$refd/auxfunc.c" \
               "$dir/dtru.c" "$dir/poly.c" "$dir/reduce.c" "$dir/coding.c" "$dir/cbd.c" \
               "$dir/ntt.c" "$dir/ntt_avx2.c" "$dir/invntt_avx2.c" "$dir/inverse.c" \
               "$dir/pack.c" "$dir/pack_avx2.c" "$dir/consts.c" \
               "$dir/ntt.s" "$dir/intt.s" "$dir/basemul.s" "$dir/inv.s" \
               "$dir/tomont.s" "$dir/reduce.s" "$dir/add.s" "$dir/double.s"; do
        gcc -O2 -mavx2 -DPK_PACK_OPT=1 -DSET_1024 -I"$dir" -I"$refd" -Wa,-I"$dir" -w -c "$src" -o "$od/f$i.o"; i=$((i + 1))
    done
    gcc -O2 -mavx2 -DPK_PACK_OPT=1 -I"$dir" -I"$refd" -w -c "$dir/inverse_avx2.c" -o "$s/inv_1024_u.o"
    gcc -O2 -mavx2 -DPK_PACK_OPT=1 -I"$pat" -I"$refd" -w -c "$pat/inverse_avx2.c" -o "$s/inv_1024_p.o"
    gcc "$od"/*.o "$s/inv_1024_u.o" -o "$s/bin_1024_u" -lm
    gcc "$od"/*.o "$s/inv_1024_p.o" -o "$s/bin_1024_p" -lm
    "$s/bin_1024_u" unmodified && "$s/bin_1024_p" patched
}

run_set_1536() {
    dir="$PERF/DTRU-1536"; pat="$s/pat_DTRU-1536"; refd="$REF/DTRU-1536"; od="$s/o_1536"
    mkdir -p "$od"; i=0
    for src in "$s/drv.c" "$refd/auxfunc.c" "$dir/kem.c" "$dir/fips202.c" \
               "$dir/dtru.c" "$dir/poly.c" "$dir/reduce.c" "$dir/coding.c" "$dir/cbd.c" \
               "$dir/ntt.c" "$dir/ntt_avx2.c" "$dir/invntt_avx2.c" "$dir/inverse.c" \
               "$dir/pack.c"; do
        gcc -O2 -mavx2 -DPK_PACK_OPT=1 -DSET_1536 -I"$dir" -I"$refd" -w -c "$src" -o "$od/f$i.o"; i=$((i + 1))
    done
    gcc -O2 -mavx2 -DPK_PACK_OPT=1 -Dkem_keygen=ngcc_kem_keygen -Dkem_enc=ngcc_kem_enc -Dkem_dec=ngcc_kem_dec \
        -I"$dir" -I"$refd" -w -c "$dir/KEM_AlgorithmInstance.c" -o "$od/ngcc.o"
    gcc -O2 -mavx2 -DPK_PACK_OPT=1 -I"$dir" -I"$refd" -w -c "$dir/inverse_avx2.c" -o "$s/inv_1536_u.o"
    gcc -O2 -mavx2 -DPK_PACK_OPT=1 -I"$pat" -I"$refd" -w -c "$pat/inverse_avx2.c" -o "$s/inv_1536_p.o"
    gcc "$od"/*.o "$s/inv_1536_u.o" -o "$s/bin_1536_u" -lm
    gcc "$od"/*.o "$s/inv_1536_p.o" -o "$s/bin_1536_p" -lm
    "$s/bin_1536_u" unmodified && "$s/bin_1536_p" patched
}

run_set_2048() {
    dir="$PERF/DTRU-2048"; pat="$s/pat_DTRU-2048"; refd="$REF/DTRU-2048"; od="$s/o_2048"
    mkdir -p "$od"; i=0
    for src in "$s/drv.c" "$dir/KEM_AlgorithmInstance.c" "$refd/auxfunc.c" \
               "$dir/dtru.c" "$dir/poly.c" "$dir/reduce.c" "$dir/coding.c" "$dir/cbd.c" \
               "$dir/ntt.c" "$dir/ntt_avx2.c" "$dir/invntt_avx2.c" "$dir/shuffle.c" \
               "$dir/inverse.c" "$dir/pack.c" "$dir/pack_avx2.c"; do
        gcc -O2 -mavx2 -DPK_PACK_OPT=1 -DSET_2048 -I"$dir" -I"$refd" -w -c "$src" -o "$od/f$i.o"; i=$((i + 1))
    done
    gcc -O2 -mavx2 -DPK_PACK_OPT=1 -I"$dir" -I"$refd" -w -c "$dir/inverse_avx2.c" -o "$s/inv_2048_u.o"
    gcc -O2 -mavx2 -DPK_PACK_OPT=1 -I"$pat" -I"$refd" -w -c "$pat/inverse_avx2.c" -o "$s/inv_2048_p.o"
    gcc "$od"/*.o "$s/inv_2048_u.o" -o "$s/bin_2048_u" -lm
    gcc "$od"/*.o "$s/inv_2048_p.o" -o "$s/bin_2048_p" -lm
    "$s/bin_2048_u" unmodified && "$s/bin_2048_p" patched
}

for setname in DTRU-Light DTRU-1024 DTRU-1536 DTRU-2048; do
    cp -R "$PERF/$setname" "$s/pat_$setname"
    patch_inv "$s/pat_$setname/inverse_avx2.c"
done

# Reference and resource-optimized DTRU-Light controls on the exact same DP-constructed 1-singular-slot coins
cat >"$s/ctrl_light.c" <<'C'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "dtru.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

#define SLOT_D 4
#define NUM_SLOTS (DTRU_N / SLOT_D)
#define K_DP 24
#define N_RT 100

DRNG_ctx drng_algorithm;
static uint64_t prng_state = 0x243f6a8885a308d3ULL;
static int hook_mode = 0, keygen_attempts = 0;
static unsigned char g_coins_sing[DTRU_COINBYTES_KEYGEN], g_coins_good[DTRU_COINBYTES_KEYGEN];

static void fill_prng(unsigned char *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        prng_state = prng_state * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (uint8_t)(prng_state >> 56);
    }
}
int init_random_number(DRNG_ctx *drng, const unsigned char *seed, unsigned long long len) {
    (void)drng; (void)seed; (void)len; return 0;
}
int get_random_number(DRNG_ctx *drng, unsigned char *out, unsigned long long len_bits) {
    (void)drng;
    unsigned long long n = len_bits / 8;
    if (hook_mode == 1 && n == DTRU_COINBYTES_KEYGEN) {
        if (keygen_attempts == 0) memcpy(out, g_coins_sing, n);
        else if (keygen_attempts == 1) memcpy(out, g_coins_good, n);
        else fill_prng(out, n);
        keygen_attempts++;
        return 0;
    }
    fill_prng(out, n);
    return 0;
}
static int modq(int x) { int r = x % DTRU_Q; return r < 0 ? r + DTRU_Q : r; }
static void encode_fp(unsigned char *coins, const poly *fp) {
    memset(coins, 0, DTRU_CBD1_BYTES);
    for (int i = 0; i < DTRU_N / 4; i++) {
        uint8_t b = 0;
        for (int j = 0; j < 4; j++) {
            int v = fp->coeffs[4 * i + j];
            if (v == 1) b |= (uint8_t)(1u << (2 * j));
            else if (v == -1) b |= (uint8_t)(1u << (2 * j + 1));
        }
        coins[i] = b;
    }
}
int main(int argc, char **argv) {
    const char *label = argc > 1 ? argv[1] : "ctrl";
    poly one, e, f, fp, fp_chk;
    int b[SLOT_D], gidx[SLOT_D][NUM_SLOTS], gw[SLOT_D][NUM_SLOTS], glen[SLOT_D];
    memset(glen, 0, sizeof(glen));
    memset(&one, 0, sizeof(one)); one.coeffs[0] = 1; poly_ntt(&one);
    for (int r = 0; r < SLOT_D; r++) b[r] = modq(one.coeffs[r]);
    for (int i = 0; i < DTRU_N; i++) {
        memset(&e, 0, sizeof(e)); e.coeffs[i] = 1;
        poly_multi_p(&f, &e); poly_ntt(&f);
        for (int r = 0; r < SLOT_D; r++) {
            int w = modq(f.coeffs[r]);
            if (w != 0) { int p = glen[r]++; gidx[r][p] = i; gw[r][p] = w; }
        }
    }
    static int16_t prev_val[K_DP + 1][DTRU_Q];
    static int8_t choice[K_DP + 1][DTRU_Q];
    uint64_t st = 0x9e3779b97f4a7c15ULL ^ 0x517cc1b727220a95ULL;
    memset(&fp, 0, sizeof(fp));
    for (int r = 0; r < SLOT_D; r++) {
        int M = glen[r], tail = b[r];
        for (int k = K_DP; k < M; k++) {
            st = st * 6364136223846793005ULL + 1442695040888963407ULL;
            int v = (int)((st >> 40) % 3) - 1;
            fp.coeffs[gidx[r][k]] = (int16_t)v;
            tail = (tail + (v + DTRU_Q) * gw[r][k]) % DTRU_Q;
        }
        int need = (DTRU_Q - tail) % DTRU_Q;
        for (int step = 0; step <= K_DP; step++)
            for (int qv = 0; qv < DTRU_Q; qv++) prev_val[step][qv] = -1;
        prev_val[0][0] = 0;
        for (int step = 0; step < K_DP; step++) {
            int w = gw[r][step];
            for (int qv = 0; qv < DTRU_Q; qv++) {
                if (prev_val[step][qv] < 0) continue;
                for (int v = -1; v <= 1; v++) {
                    int nv = (qv + (v + DTRU_Q) * w) % DTRU_Q;
                    if (prev_val[step + 1][nv] < 0) {
                        prev_val[step + 1][nv] = (int16_t)qv;
                        choice[step + 1][nv] = (int8_t)v;
                    }
                }
            }
        }
        int cur = need;
        for (int step = K_DP; step >= 1; step--) {
            fp.coeffs[gidx[r][step - 1]] = choice[step][cur];
            cur = prev_val[step][cur];
        }
    }
    encode_fp(g_coins_sing, &fp);
    fill_prng(g_coins_sing + DTRU_CBD1_BYTES, DTRU_COINBYTES_KEYGEN - DTRU_CBD1_BYTES);
    fill_prng(g_coins_good, sizeof(g_coins_good));
    poly_sample_keygen_f(&fp_chk, g_coins_sing);
    if (memcmp(&fp, &fp_chk, sizeof(poly)) != 0) return 2;

    unsigned char pk[DTRU_KEM_PUBLICKEYBYTES + 64], sk[DTRU_KEM_SECRETKEYBYTES + 64];
    unsigned char ct[DTRU_KEM_CIPHERTEXTBYTES + 64], ss1[DTRU_SHAREDKEYBYTES], ss2[DTRU_SHAREDKEYBYTES];
    unsigned long long pkl = 0, skl = 0, ctl = 0, ssl1 = 0, ssl2 = 0;
    int pke_rc = pke_keygen(pk, sk, g_coins_sing);
    hook_mode = 1; keygen_attempts = 0;
    kem_keygen(pk, &pkl, sk, &skl);
    int att = keygen_attempts;
    hook_mode = 0;
    int rt = 0;
    for (int t = 0; t < N_RT; t++) {
        kem_enc(pk, pkl, ss1, &ssl1, ct, &ctl);
        if (kem_dec(sk, skl, ct, ctl, ss2, &ssl2) == 0 && memcmp(ss1, ss2, DTRU_SHAREDKEYBYTES) == 0) rt++;
    }
    printf("control %s: pke_sing_rc=%d kem_sing(att=%d rt=%d/100)\n", label, pke_rc, att, rt);
    return (pke_rc != 0 && att == 2 && rt == N_RT) ? 0 : 1;
}
C

run_ctrl_ref() {
    gcc -O2 -I"$REF/DTRU-Light" -w "$s/ctrl_light.c" \
        "$REF/DTRU-Light/KEM_AlgorithmInstance.c" "$REF/DTRU-Light/auxfunc.c" \
        "$REF/DTRU-Light/dtru.c" "$REF/DTRU-Light/poly.c" "$REF/DTRU-Light/reduce.c" \
        "$REF/DTRU-Light/coding.c" "$REF/DTRU-Light/cbd.c" "$REF/DTRU-Light/ntt.c" \
        "$REF/DTRU-Light/inverse.c" "$REF/DTRU-Light/pack.c" -o "$s/ctrl_ref" -lm &&
    "$s/ctrl_ref" "Reference/DTRU-Light"
}

run_ctrl_res() {
    gcc -O2 -mavx2 -I"$RES/DTRU-Light" -w "$s/ctrl_light.c" \
        "$RES/DTRU-Light/KEM_AlgorithmInstance.c" "$RES/DTRU-Light/auxfunc.c" \
        "$RES/DTRU-Light/dtru.c" "$RES/DTRU-Light/poly.c" "$RES/DTRU-Light/reduce.c" \
        "$RES/DTRU-Light/coding.c" "$RES/DTRU-Light/cbd.c" "$RES/DTRU-Light/ntt.c" \
        "$RES/DTRU-Light/ntt_avx2.c" "$RES/DTRU-Light/invntt_avx2.c" "$RES/DTRU-Light/inverse.c" \
        "$RES/DTRU-Light/inverse_avx2.c" "$RES/DTRU-Light/pack.c" "$RES/DTRU-Light/consts.c" \
        -o "$s/ctrl_res" -lm &&
    "$s/ctrl_res" "resource-optimized/DTRU-Light"
}

run_set_light >"$s/out_light.txt" 2>&1 & p_light=$!
run_set_1024  >"$s/out_1024.txt"  2>&1 & p_1024=$!
run_set_1536  >"$s/out_1536.txt"  2>&1 & p_1536=$!
run_set_2048  >"$s/out_2048.txt"  2>&1 & p_2048=$!
run_ctrl_ref  >"$s/out_ref.txt"   2>&1 & p_ref=$!
run_ctrl_res  >"$s/out_res.txt"   2>&1 & p_res=$!

fail_any=0
for job in "light:$p_light" "1024:$p_1024" "1536:$p_1536" "2048:$p_2048" "ref:$p_ref" "res:$p_res"; do
    name=${job%%:*}; pid=${job##*:}
    if ! wait "$pid"; then
        echo "FAILED job $name:"
        cat "$s/out_$name.txt"
        fail_any=1
    else
        cat "$s/out_$name.txt"
    fi
done
[ "$fail_any" -eq 0 ] || bad "one or more parameter-set or control checks failed"

echo "ATTACK $id CONFIRMED: DTRU-{Light,1024,1536,2048} baseinv_avx2 _mm256_testz_si256 falsely accepts 15/15 partial-zero lane counts and produces 0/100 PKE/KEM round-trip keys on 1-singular-slot keygen coins (0/15 false accepts, clean retry, and 100/100 round trips with _mm256_cmpeq_epi16+_mm256_movemask_epi8 fix and on Reference/resource-optimized/scalar controls)"
exit 0
