#!/bin/sh
# kem-14-10 (GH #339): DTRU-Prime avx2_ntt.c declares file-scope mutable
# __m256i qinvzeta_vec, zetas_vec, and static __m256i t (avx2_ntt.c:8-10;
# t is used by shuffle.h:7-32 at avx2_ntt.c:244,281,318,370,392,414) and
# overwrites them without synchronization across ntt_stage_biglen,
# invntt_stage_biglen, ntt_avx2_intrinsic, invntt_avx2_intrinsic, and
# basemul3x3_avx2_intrinsic (invoked by poly_radix_ntt_n1087_q1_intrinsic
# and pke_{keygen,enc,dec}_avx2 / kem_{keygen,enc,dec}_avx2).
#
# In shared-library (-O3 -march=x86-64 -mavx2 -flto -fPIC -shared) and
# non-LTO builds, external-linkage qinvzeta_vec and zetas_vec stay in memory
# and race across concurrent threads, corrupting NTT and KEM outputs.
# Moving qinvzeta_vec, zetas_vec, and t to function-local scope eliminates
# all corruption.
set -eu
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-14-10
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 CPU required"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: x86-64 only"; exit 77 ;; esac
ncpu=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
[ "$ncpu" -ge 2 ] || { echo "SKIP $id: at least 2 CPUs required"; exit 77; }

P="$PWD/kem-14/Implementations and Test_Vectors/Implementations/Optimized_Implementation/performance-optimized/DTRU-Prime"
O="$PWD/kem-14/Implementations and Test_Vectors/Implementations/Optimized_Implementation/resource-optimized/DTRU-Prime"
R="$PWD/kem-14/Implementations and Test_Vectors/Implementations/Reference_Implementation/DTRU-Prime"
[ -d "$P" ] && [ -d "$O" ] && [ -d "$R" ] || bad "DTRU-Prime trees not found"

# 1. Source audit across performance-optimized and resource-optimized DTRU-Prime
for d in "$P" "$O"; do
    grep -qF '__m256i qinvzeta_vec;' "$d/avx2_ntt.c" &&
    grep -qF '__m256i zetas_vec;' "$d/avx2_ntt.c" &&
    grep -qF 'static __m256i t;' "$d/avx2_ntt.c" &&
    grep -qF 't = (a);' "$d/shuffle.h" ||
        bad "cited avx2_ntt.c / shuffle.h lines differ in $d"
done
grep -qF 'poly_radix_ntt_n1087_q1_intrinsic(&h, &finv, &g);' "$P/dtru.c" &&
grep -qF 'poly_radix_ntt_n1087_q1_intrinsic(&hr, &hhat, &r);' "$P/dtru.c" &&
grep -qF 'poly_radix_ntt_n1087_q1_intrinsic(&cf, &c, &fhat);' "$P/dtru.c" &&
grep -qF 'pke_dec_avx2(m, ct, sk);' "$P/kem.c" &&
grep -qF 'pke_enc_avx2(ct2, sk + DTRU_PKE_SECRETKEYBYTES, m, buf + DTRU_SHAREDKEYBYTES);' "$P/kem.c" &&
grep -qF 'pke_keygen(pk, sk, coins);' "$P/KEM_AlgorithmInstance.c" &&
grep -qF 'pke_dec(m + DTRU_PREFIXHASHBYTES, ct, sk);' "$P/KEM_AlgorithmInstance.c" &&
! grep -q 'avx2' "$P/KEM_AlgorithmInstance.c" &&
grep -qF 'pke_dec(m, ct, sk);' "$O/dtru.c" &&
! grep -q 'poly_radix_ntt_n1087_q1_intrinsic' "$O/dtru.c" ||
    bad "expected dispatch structure in DTRU-Prime trees differs"
echo "source_audit: OK (file-scope qinvzeta_vec/zetas_vec/t in perf+resource avx2_ntt.c; perf AVX2 reachable; NGCC wrapper and resource-optimized dispatch scalar)"

s=$(mktemp -d "${TMPDIR:-/tmp}/kem14_10.XXXXXX") || exit 2
trap 'rm -rf -- "$s"' EXIT HUP INT TERM

SRCS='dtru.c poly.c reduce.c coding.c randombytes.c cbd.c pack.c kem.c fips202.c inverse.c avx2_ntt.c avx2_cbd.c avx2_poly.c inv_dtru_prime1087_avx2.c radix_ntt_n1087.c'

# Prepare patched copy with function-local qinvzeta_vec, zetas_vec, and t
cp -R "$P" "$s/pat"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$s/pat/avx2_ntt.c" "$s/pat/shuffle.h" <<'PY'
import sys

ntt_path, shuf_path = sys.argv[1], sys.argv[2]

shuf = open(shuf_path).read()
shuf2 = shuf.replace("    t = (a); \\", "    __m256i t = (a); \\")
assert shuf2.count("__m256i t = (a);") == 4, "expected 4 shuffle macros"
open(shuf_path, "w").write(shuf2)

src = open(ntt_path).read()
for g in ("__m256i qinvzeta_vec;\n", "__m256i zetas_vec;\n", "static __m256i t;\n"):
    assert g in src, f"missing {g!r}"
    src = src.replace(g, "", 1)

locals_decl = "    __m256i qinvzeta_vec, zetas_vec;\n"
for sig in (
    "static inline void ntt_stage_biglen(__m256i* f, int L, int* k){\n",
    "static inline void invntt_stage_biglen(__m256i* f, int L, int* k){\n",
    "void ntt_avx2_intrinsic(__m256i* f){\n",
    "void invntt_avx2_intrinsic(__m256i* f){\n",
    "void basemul3x3_avx2_intrinsic(__m256i* c, const __m256i* a, const __m256i* b) {\n",
):
    assert sig in src, f"missing signature {sig!r}"
    src = src.replace(sig, sig + locals_decl, 1)

open(ntt_path, "w").write(src)
PY

build_so() {
    dir=$1 out=$2
    set --
    for f in $SRCS; do set -- "$@" "$dir/$f"; done
    gcc -O3 -march=x86-64 -mavx2 -flto -fPIC -shared -DPK_PACK_OPT=1 -I"$dir" -I"$R" -w "$@" -o "$out" -lm
}

build_so "$P" "$s/libdtru_unpatched.so"
build_so "$s/pat" "$s/libdtru_patched.so"

cat >"$s/race_drv.c" <<'C'
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "avx2_ntt.h"
#include "api.h"

#define N_NTT 2000
#define N_DEC 1000

typedef struct {
    int tid;
    pthread_barrier_t *bar;
    const poly *a, *b, *ref;
    int mismatches;
} ntt_ctx_t;

static void *ntt_worker(void *arg) {
    ntt_ctx_t *ctx = (ntt_ctx_t *)arg;
    poly out;
    int bad = 0;
    pthread_barrier_wait(ctx->bar);
    for (int i = 0; i < N_NTT; i++) {
        poly_radix_ntt_n1087_q1_intrinsic(&out, ctx->a, ctx->b);
        if (memcmp(&out, ctx->ref, sizeof(poly)) != 0) bad++;
    }
    ctx->mismatches = bad;
    return NULL;
}

typedef struct {
    int tid;
    pthread_barrier_t *bar;
    unsigned char *sk, *ct_ok, *ct_bad;
    unsigned char *ss_ok, *ss_other, *ss_rej;
    unsigned long long skl, ctl, ssl;
    int valid_corrupt;
    int key_leaks;
    int bad_accepts;
    int bad_rej_mismatch;
} dec_ctx_t;

static void *dec_worker(void *arg) {
    dec_ctx_t *ctx = (dec_ctx_t *)arg;
    unsigned char ss[DTRU_SHAREDKEYBYTES];
    unsigned long long ssl_out;
    int corrupt = 0, leaks = 0, bad_acc = 0, rej_mis = 0;

    pthread_barrier_wait(ctx->bar);
    for (int i = 0; i < N_DEC; i++) {
        ssl_out = ctx->ssl;
        int rc = kem_dec_avx2(ctx->sk, ctx->skl, ctx->ct_ok, ctx->ctl, ss, &ssl_out);
        if (rc != 0 || memcmp(ss, ctx->ss_ok, ctx->ssl) != 0) corrupt++;
        if (memcmp(ss, ctx->ss_other, ctx->ssl) == 0) leaks++;
    }

    pthread_barrier_wait(ctx->bar);
    for (int i = 0; i < N_DEC; i++) {
        ssl_out = ctx->ssl;
        int rc = kem_dec_avx2(ctx->sk, ctx->skl, ctx->ct_bad, ctx->ctl, ss, &ssl_out);
        if (rc == 0) bad_acc++;
        if (memcmp(ss, ctx->ss_rej, ctx->ssl) != 0) rej_mis++;
        if (memcmp(ss, ctx->ss_ok, ctx->ssl) == 0 || memcmp(ss, ctx->ss_other, ctx->ssl) == 0) leaks++;
    }

    ctx->valid_corrupt = corrupt;
    ctx->key_leaks = leaks;
    ctx->bad_accepts = bad_acc;
    ctx->bad_rej_mismatch = rej_mis;
    return NULL;
}

static void fill_poly(poly *p, uint64_t seed) {
    uint64_t st = seed;
    for (int i = 0; i < DTRU_N; i++) {
        st = st * 6364136223846793005ULL + 1442695040888963407ULL;
        p->coeffs[i] = (int16_t)((st >> 33) % DTRU_Q);
    }
}

int main(int argc, char **argv) {
    const char *label = argc > 1 ? argv[1] : "run";
    int expect_race = (argc > 2 && strcmp(argv[2], "race") == 0);

    poly a[2], b[2], ref[2], tmp;
    fill_poly(&a[0], 0x1111111111111111ULL);
    fill_poly(&b[0], 0x2222222222222222ULL);
    fill_poly(&a[1], 0x3333333333333333ULL);
    fill_poly(&b[1], 0x4444444444444444ULL);
    poly_radix_ntt_n1087_q1_intrinsic(&ref[0], &a[0], &b[0]);
    poly_radix_ntt_n1087_q1_intrinsic(&ref[1], &a[1], &b[1]);

    // Single-thread NTT control
    int st_ntt_bad = 0;
    for (int i = 0; i < N_NTT; i++) {
        poly_radix_ntt_n1087_q1_intrinsic(&tmp, &a[i & 1], &b[i & 1]);
        if (memcmp(&tmp, &ref[i & 1], sizeof(poly)) != 0) st_ntt_bad++;
    }

    // Two-thread concurrent NTT
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, 2);
    ntt_ctx_t nctx[2] = {
        {0, &bar, &a[0], &b[0], &ref[0], 0},
        {1, &bar, &a[1], &b[1], &ref[1], 0}
    };
    pthread_t th[2];
    pthread_create(&th[0], NULL, ntt_worker, &nctx[0]);
    pthread_create(&th[1], NULL, ntt_worker, &nctx[1]);
    pthread_join(th[0], NULL);
    pthread_join(th[1], NULL);
    int mt_ntt_bad = nctx[0].mismatches + nctx[1].mismatches;

    // Prepare two distinct KEM keypairs, valid ciphertexts, and invalid ciphertexts (single-threaded)
    unsigned long long pkl = kem_get_pk_byts(), skl = kem_get_sk_byts();
    unsigned long long ctl = kem_get_ct_byts(), ssl = kem_get_ss_byts();
    unsigned char *pk[2], *sk[2], *ct_ok[2], *ct_bad[2], *ss_ok[2], *ss_rej[2];
    for (int t = 0; t < 2; t++) {
        unsigned long long lp = pkl, ls = skl, lc = ctl, lss = ssl;
        pk[t] = malloc(pkl); sk[t] = malloc(skl);
        ct_ok[t] = malloc(ctl); ct_bad[t] = malloc(ctl);
        ss_ok[t] = malloc(ssl); ss_rej[t] = malloc(ssl);
        kem_keygen(pk[t], &lp, sk[t], &ls);
        kem_enc(pk[t], pkl, ss_ok[t], &lss, ct_ok[t], &lc);
        memcpy(ct_bad[t], ct_ok[t], ctl);
        ct_bad[t][0] ^= 0x01;
        lss = ssl;
        int rc_ok = kem_dec_avx2(sk[t], skl, ct_ok[t], ctl, ss_rej[t], &lss);
        if (rc_ok != 0 || memcmp(ss_rej[t], ss_ok[t], ssl) != 0) {
            fprintf(stderr, "single-thread kem_dec_avx2 setup failed\n");
            return 2;
        }
        lss = ssl;
        int rc_bad = kem_dec_avx2(sk[t], skl, ct_bad[t], ctl, ss_rej[t], &lss);
        if (rc_bad == 0) {
            fprintf(stderr, "single-thread invalid ct unexpectedly accepted\n");
            return 2;
        }
    }

    // Single-thread kem_dec_avx2 control
    int st_dec_bad = 0;
    unsigned char ss_chk[DTRU_SHAREDKEYBYTES];
    for (int i = 0; i < 400; i++) {
        unsigned long long lss = ssl;
        int t = i & 1;
        int rc = kem_dec_avx2(sk[t], skl, ct_ok[t], ctl, ss_chk, &lss);
        if (rc != 0 || memcmp(ss_chk, ss_ok[t], ssl) != 0) st_dec_bad++;
    }

    // Two-thread concurrent kem_dec_avx2 (valid + invalid ciphertexts)
    dec_ctx_t dctx[2] = {
        {0, &bar, sk[0], ct_ok[0], ct_bad[0], ss_ok[0], ss_ok[1], ss_rej[0], skl, ctl, ssl, 0, 0, 0, 0},
        {1, &bar, sk[1], ct_ok[1], ct_bad[1], ss_ok[1], ss_ok[0], ss_rej[1], skl, ctl, ssl, 0, 0, 0, 0}
    };
    pthread_create(&th[0], NULL, dec_worker, &dctx[0]);
    pthread_create(&th[1], NULL, dec_worker, &dctx[1]);
    pthread_join(th[0], NULL);
    pthread_join(th[1], NULL);
    pthread_barrier_destroy(&bar);

    int mt_dec_bad = dctx[0].valid_corrupt + dctx[1].valid_corrupt;
    int leaks = dctx[0].key_leaks + dctx[1].key_leaks;
    int bad_acc = dctx[0].bad_accepts + dctx[1].bad_accepts;
    int rej_mis = dctx[0].bad_rej_mismatch + dctx[1].bad_rej_mismatch;

    printf("%s: single_thread(ntt=%d/%d dec=%d/400) concurrent_2t(ntt=%d/%d [%.1f%%] dec=%d/%d [%.1f%%]) leaks=%d invalid_ct_accepts=%d/%d\n",
           label, st_ntt_bad, N_NTT, st_dec_bad,
           mt_ntt_bad, 2 * N_NTT, 100.0 * mt_ntt_bad / (2 * N_NTT),
           mt_dec_bad, 2 * N_DEC, 100.0 * mt_dec_bad / (2 * N_DEC),
           leaks, bad_acc, 2 * N_DEC);

    for (int t = 0; t < 2; t++) {
        free(pk[t]); free(sk[t]); free(ct_ok[t]); free(ct_bad[t]); free(ss_ok[t]); free(ss_rej[t]);
    }

    if (st_ntt_bad != 0 || st_dec_bad != 0 || leaks != 0 || bad_acc != 0)
        return 1;
    if (expect_race) {
        return (mt_ntt_bad > 0 && mt_dec_bad > 0) ? 0 : 1;
    } else {
        return (mt_ntt_bad == 0 && mt_dec_bad == 0 && rej_mis == 0) ? 0 : 1;
    }
}
C

gcc -O2 -mavx2 -DPK_PACK_OPT=1 -I"$P" -I"$R" -w "$s/race_drv.c" -L"$s" -Wl,-rpath,"$s" -ldtru_unpatched -lpthread -lm -o "$s/drv_unpatched"
gcc -O2 -mavx2 -DPK_PACK_OPT=1 -I"$s/pat" -I"$R" -w "$s/race_drv.c" -L"$s" -Wl,-rpath,"$s" -ldtru_patched -lpthread -lm -o "$s/drv_patched"

"$s/drv_unpatched" "unpatched_shared_lto" race || bad "unpatched shared -flto build did not exhibit expected concurrent NTT/KEM corruption with 0 control/leak/accept failures"
"$s/drv_patched" "patched_local_shared_lto" clean || bad "function-local patched shared -flto control had errors"

echo "ATTACK $id CONFIRMED: DTRU-Prime avx2_ntt.c file-scope qinvzeta_vec/zetas_vec/t corrupt concurrent AVX2 NTT and kem_dec_avx2 calls in shipped -O3 -flto -fPIC -shared build (0 errors single-threaded, 0 errors with function-local fix, 0 cross-thread key leaks, 0 invalid-ct acceptances)"
exit 0
