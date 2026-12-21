#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

typedef int (*fn_mat)(int, int *, int *, int *, int32_t *, int32_t *);
typedef int (*fn_kg)(const uint8_t *, size_t, uint8_t *, uint8_t *);
typedef int (*fn_sign)(uint8_t *, unsigned long long *, const uint8_t *, unsigned long long, const uint8_t *);
typedef int (*fn_verf)(const uint8_t *, unsigned long long, const uint8_t *, unsigned long long, const uint8_t *);
typedef int (*fn_int)(void);

int main(int argc, char **argv) {
    if (argc < 7) {
        fprintf(stderr, "usage: %s <ref_iccs.so> <avx_iccs.so> <ref_sha3.so> <avx_sha3.so> <iccs_mat_seed> <sha3_mat_seed> <sha3_key_seed>\n", argv[0]);
        return 2;
    }
    void *h_ri = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    void *h_ai = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    void *h_rs = dlopen(argv[3], RTLD_NOW | RTLD_LOCAL);
    void *h_as = dlopen(argv[4], RTLD_NOW | RTLD_LOCAL);
    int iccs_seed = atoi(argv[5]);
    int sha3_mat_seed = atoi(argv[6]);
    int sha3_key_seed = atoi(argv[7]);
    if (!h_ri || !h_ai || !h_rs || !h_as) {
        fprintf(stderr, "dlopen error: %s\n", dlerror());
        return 2;
    }

    fn_mat m_ri = (fn_mat)dlsym(h_ri, "w_check_mat");
    fn_mat m_ai = (fn_mat)dlsym(h_ai, "w_check_mat");
    fn_mat m_rs = (fn_mat)dlsym(h_rs, "w_check_mat");
    fn_mat m_as = (fn_mat)dlsym(h_as, "w_check_mat");

    int i1, j1, idx1, i2, j2, idx2;
    int32_t v1, s1, v2, s2;

    /* 1. Matrix check on control seed=0 (all four must match Algorithm 22 Parse) */
    if (m_ri(0, &i1, &j1, &idx1, &v1, &s1) != 0) return 10;
    if (m_ai(0, &i2, &j2, &idx2, &v2, &s2) != 0 || v1 != v2) return 11;
    if (m_rs(0, &i1, &j1, &idx1, &v1, &s1) != 0) return 12;
    if (m_as(0, &i2, &j2, &idx2, &v2, &s2) != 0 || v1 != v2) return 13;

    /* 2. Matrix check on pinned USE_ICCS diverging seed: both REF-ICCS and AVX2-ICCS must diverge identically */
    int d_ri = m_ri(iccs_seed, &i1, &j1, &idx1, &v1, &s1);
    int d_ai = m_ai(iccs_seed, &i2, &j2, &idx2, &v2, &s2);
    if (d_ri != 1 || d_ai != 1 || i1 != i2 || j1 != j2 || idx1 != idx2 || v1 != v2 || s1 != s2) return 14;
    printf("  USE_ICCS mat seed=%d: REF==AVX2 diverge at [%d,%d][%d] impl=%d spec=%d (ctrl seed=0 ok)\n",
           iccs_seed, i1, j1, idx1, v1, s1);

    /* 3. Matrix check on pinned USE_SHA3 diverging seed: REF-SHA3 diverges, AVX2-SHA3 matches spec */
    int d_rs = m_rs(sha3_mat_seed, &i1, &j1, &idx1, &v1, &s1);
    int d_as = m_as(sha3_mat_seed, &i2, &j2, &idx2, &v2, &s2);
    if (d_rs != 1 || d_as != 0) return 15;
    printf("  USE_SHA3 mat seed=%d: REF diverges at [%d,%d][%d] impl=%d spec=%d; AVX2 matches spec (0 diffs)\n",
           sha3_mat_seed, i1, j1, idx1, v1, s1);

    /* 4. End-to-end REF-SHA3 vs AVX2-SHA3 sign/verify interop on control seed=0 and diverging key seed */
    fn_kg r_kg = (fn_kg)dlsym(h_rs, "w_keygen"), a_kg = (fn_kg)dlsym(h_as, "w_keygen");
    fn_sign r_sign = (fn_sign)dlsym(h_rs, "w_sign"), a_sign = (fn_sign)dlsym(h_as, "w_sign");
    fn_verf r_verf = (fn_verf)dlsym(h_rs, "w_verify"), a_verf = (fn_verf)dlsym(h_as, "w_verify");
    int pklen = ((fn_int)dlsym(h_rs, "w_pk_bytes"))();
    int sklen = ((fn_int)dlsym(h_rs, "w_sk_bytes"))();
    int sigmax = ((fn_int)dlsym(h_rs, "w_sig_bytes"))();

    uint8_t *pk_r = malloc(pklen), *sk_r = malloc(sklen);
    uint8_t *pk_a = malloc(pklen), *sk_a = malloc(sklen);
    uint8_t *sig_r = malloc(sigmax), *sig_a = malloc(sigmax);
    const uint8_t msg[16] = "ngcc-sign01-331!";

    /* Control key seed=0 */
    uint8_t seed0[32] = {0};
    unsigned long long sl_r = 0, sl_a = 0;
    r_kg(seed0, sizeof(seed0), pk_r, sk_r);
    a_kg(seed0, sizeof(seed0), pk_a, sk_a);
    r_sign(sig_r, &sl_r, msg, sizeof(msg), sk_r);
    a_sign(sig_a, &sl_a, msg, sizeof(msg), sk_a);
    int c_pk = (memcmp(pk_r, pk_a, pklen) == 0);
    int c_sig = (sl_r == sl_a && memcmp(sig_r, sig_a, sl_r) == 0);
    int c_r2a = (a_verf(msg, sizeof(msg), sig_r, sl_r, pk_r) == 0);
    int c_a2r = (r_verf(msg, sizeof(msg), sig_a, sl_a, pk_a) == 0);
    if (!c_pk || !c_sig || !c_r2a || !c_a2r) return 16;

    /* Diverging key seed */
    uint8_t seedd[32] = {0};
    seedd[0] = (uint8_t)(sha3_key_seed & 0xFF);
    seedd[1] = (uint8_t)((sha3_key_seed >> 8) & 0xFF);
    seedd[2] = (uint8_t)((sha3_key_seed >> 16) & 0xFF);
    seedd[3] = (uint8_t)((sha3_key_seed >> 24) & 0xFF);
    r_kg(seedd, sizeof(seedd), pk_r, sk_r);
    a_kg(seedd, sizeof(seedd), pk_a, sk_a);
    r_sign(sig_r, &sl_r, msg, sizeof(msg), sk_r);
    a_sign(sig_a, &sl_a, msg, sizeof(msg), sk_a);
    int d_pk = (memcmp(pk_r, pk_a, pklen) != 0);
    int r_self = (r_verf(msg, sizeof(msg), sig_r, sl_r, pk_r) == 0);
    int a_self = (a_verf(msg, sizeof(msg), sig_a, sl_a, pk_a) == 0);
    int r2a = (a_verf(msg, sizeof(msg), sig_r, sl_r, pk_r) == 0);
    int a2r = (r_verf(msg, sizeof(msg), sig_a, sl_a, pk_a) == 0);
    if (!d_pk || !r_self || !a_self || r2a != 0 || a2r != 0) return 17;

    printf("  USE_SHA3 interop key_seed=%d: pk_diff=%d r_self=%d a_self=%d ref_sig_on_avx=%d avx_sig_on_ref=%d (ctrl seed=0: eq=%d,r2a=%d,a2r=%d)\n",
           sha3_key_seed, d_pk, r_self, a_self, r2a, a2r, c_sig, c_r2a, c_a2r);
    free(pk_r); free(sk_r); free(pk_a); free(sk_a); free(sig_r); free(sig_a);
    return 0;
}
