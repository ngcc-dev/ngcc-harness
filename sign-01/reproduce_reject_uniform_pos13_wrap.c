#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "hashkdf.h"
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#ifdef IS_AVX2
#include "sample.h"
#endif

DRNG_ctx drng_algorithm;

static int32_t clean_reject_uniform(int32_t *a, int32_t *cur, int32_t n, uint8_t *buf, int32_t buflen) {
    int32_t ctr = *cur, pos = 0;
    uint32_t t[4];
    while (ctr < n && pos + 11 <= buflen) {
        t[0] = (buf[pos] | ((uint32_t)buf[pos + 1] << 8) | ((uint32_t)buf[pos + 2] << 16)) & 0x3FFFFF;
        t[1] = ((buf[pos + 2] >> 6) | ((uint32_t)buf[pos + 3] << 2) | ((uint32_t)buf[pos + 4] << 10) | ((uint32_t)buf[pos + 5] << 18)) & 0x3FFFFF;
        t[2] = ((buf[pos + 5] >> 4) | ((uint32_t)buf[pos + 6] << 4) | ((uint32_t)buf[pos + 7] << 12) | ((uint32_t)buf[pos + 8] << 20)) & 0x3FFFFF;
        t[3] = ((buf[pos + 8] >> 2) | ((uint32_t)buf[pos + 9] << 6) | ((uint32_t)buf[pos + 10] << 14)) & 0x3FFFFF;
        pos += 11;
        for (int k = 0; k < 4 && ctr < n; k++) {
            if (t[k] < PARAM_Q) a[ctr++] = (int32_t)t[k];
        }
    }
    *cur = ctr;
    return pos;
}

static void spec_poly_uniform(poly *a, uint8_t *seed, uint32_t seedbytes) {
    int cur = 0, pos, len;
#ifdef USE_ICCS
    uint8_t buf[352];
    kdfstate ctx;
    kdf_init(&ctx, seed, seedbytes);
    len = 352;
    kdf_squeezeblocks(buf, 11, &ctx);
    clean_reject_uniform(a->coeffs, &cur, PARAM_N, buf, len);
    kdf_squeezeblocks(buf, 11, &ctx);
    clean_reject_uniform(a->coeffs, &cur, PARAM_N, buf, len);
    kdf_squeezeblocks(buf, 11, &ctx);
    clean_reject_uniform(a->coeffs, &cur, PARAM_N, buf, len);
    kdf_squeezeblocks(buf, 11, &ctx);
    pos = clean_reject_uniform(a->coeffs, &cur, PARAM_N, buf, len);
    while (cur < PARAM_N) {
        len = len - pos;
        memmove(buf, buf + pos, (size_t)len);
        kdf_squeezeblocks(buf + len, 1, &ctx);
        len += KDF128RATE;
        pos = clean_reject_uniform(a->coeffs, &cur, PARAM_N, buf, len);
    }
#else
    uint8_t buf[1440 + KDF128RATE];
    int nblock = (1440 + KDF128RATE - 1) / KDF128RATE;
    kdfstate state;
    kdf128_absorb(&state, seed, seedbytes);
    kdf128_squeezeblocks(buf, nblock, &state);
    len = nblock * KDF128RATE;
    pos = clean_reject_uniform(a->coeffs, &cur, PARAM_N, buf, len);
    while (cur < PARAM_N) {
        len -= pos;
        memmove(buf, buf + pos, (size_t)len);
        kdf128_squeezeblocks(buf + len, 1, &state);
        len += KDF128RATE;
        pos = clean_reject_uniform(a->coeffs, &cur, PARAM_N, buf, len);
    }
#endif
}

static void spec_expand_mat(polyvecl mat[PARAM_K], const uint8_t rho[SEEDBYTES]) {
    uint8_t inbuf[SEEDBYTES + 1];
    memcpy(inbuf, rho, SEEDBYTES);
    for (int i = 0; i < PARAM_K; i++) {
        for (int j = 0; j < PARAM_L; j++) {
            inbuf[SEEDBYTES] = (uint8_t)((i << 4) | j);
            spec_poly_uniform(&mat[i].vec[j], inbuf, SEEDBYTES + 1);
        }
    }
}

/* Exported helpers for both standalone matrix check and dlopen cross-interop test */
int w_check_mat(int seed_val, int *out_i, int *out_j, int *out_idx, int32_t *out_impl, int32_t *out_spec) {
    uint8_t rho[SEEDBYTES] = {0};
    rho[0] = (uint8_t)(seed_val & 0xFF);
    rho[1] = (uint8_t)((seed_val >> 8) & 0xFF);
    rho[2] = (uint8_t)((seed_val >> 16) & 0xFF);
    rho[3] = (uint8_t)((seed_val >> 24) & 0xFF);

    polyvecl mat_impl[PARAM_K], mat_spec[PARAM_K];
    expand_mat(mat_impl, rho);
    spec_expand_mat(mat_spec, rho);

    for (int i = 0; i < PARAM_K; i++) {
        for (int j = 0; j < PARAM_L; j++) {
            for (int k = 0; k < PARAM_N; k++) {
                if (mat_impl[i].vec[j].coeffs[k] != mat_spec[i].vec[j].coeffs[k]) {
                    *out_i = i; *out_j = j; *out_idx = k;
                    *out_impl = mat_impl[i].vec[j].coeffs[k];
                    *out_spec = mat_spec[i].vec[j].coeffs[k];
                    return 1;
                }
            }
        }
    }
    *out_i = -1; *out_j = -1; *out_idx = -1;
    *out_impl = mat_impl[0].vec[0].coeffs[511];
    *out_spec = mat_spec[0].vec[0].coeffs[511];
    return 0;
}

int w_keygen(const uint8_t *drng_seed, size_t seedlen, uint8_t *pk, uint8_t *sk) {
    unsigned long long pklen = 0, sklen = 0;
    init_random_number(&drng_algorithm, drng_seed, (unsigned long long)seedlen);
    return sig_keygen(pk, &pklen, sk, &sklen);
}
int w_sign(uint8_t *sm, unsigned long long *smlen, const uint8_t *m, unsigned long long mlen, const uint8_t *sk) {
    return sig_sign((unsigned char *)sk, SK_SIZE_PACKED, (unsigned char *)m, mlen, sm, smlen);
}
int w_verify(const uint8_t *m, unsigned long long mlen, const uint8_t *sm, unsigned long long smlen, const uint8_t *pk) {
    return sig_verify((unsigned char *)pk, PK_SIZE_PACKED, (unsigned char *)sm, smlen, (unsigned char *)m, mlen);
}
int w_pk_bytes(void) { return PK_SIZE_PACKED; }
int w_sk_bytes(void) { return SK_SIZE_PACKED; }
int w_sig_bytes(void) { return SIG_MAX_SIZE_PACKED; }
