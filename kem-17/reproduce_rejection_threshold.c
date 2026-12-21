#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "parameters.h"
#include "symmetric.h"

extern void vect_generate_random_support1(shake256_xof_ctx *ctx, uint32_t *support, uint16_t weight);

#ifdef REAL_XOF_MODE

static uint64_t fnv1a_u32(uint64_t h, const uint32_t *arr, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint32_t v = arr[i];
        for (int b = 0; b < 4; b++) {
            h ^= (uint8_t)((v >> (8 * b)) & 0xFFu);
            h *= 1099511628211ULL;
        }
    }
    return h;
}

int main(int argc, char **argv) {
    int nseeds = (argc > 1) ? atoi(argv[1]) : 200;
    uint32_t sup_y[PARAM_OMEGA];
    uint32_t sup_x[PARAM_OMEGA];

    for (int s = 0; s < nseeds; s++) {
        uint8_t seed[SEED_BYTES];
        memset(seed, 0, sizeof(seed));
        seed[0] = (uint8_t)(s & 0xFF);
        seed[1] = (uint8_t)((s >> 8) & 0xFF);
        seed[2] = (uint8_t)((s >> 16) & 0xFF);
        seed[3] = 0x5Au;

        shake256_xof_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        xof_init(&ctx, seed, SEED_BYTES);
        vect_generate_random_support1(&ctx, sup_y, PARAM_OMEGA);
        vect_generate_random_support1(&ctx, sup_x, PARAM_OMEGA);

        uint64_t h = 14695981039346656037ULL;
        h = fnv1a_u32(h, sup_y, PARAM_OMEGA);
        h = fnv1a_u32(h, sup_x, PARAM_OMEGA);
        printf("%d %016llx\n", s, (unsigned long long)h);
    }
    return 0;
}

#else

/* Deterministic mock XOF feeding unmodified common/vector.c */
static int g_mode = 0; /* 0 = fixed array, 1 = SplitMix64 */
static uint32_t g_fixed[16];
static size_t g_fixed_idx = 0;
static size_t g_fixed_len = 0;
static uint64_t g_rng_state = 0;

static uint64_t splitmix64(void) {
    uint64_t z = (g_rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

void prng_get_bytes(uint8_t *output, uint32_t outlen) {
    memset(output, 0, outlen);
}

void xof_get_bytes(shake256_xof_ctx *xof_ctx, uint8_t *output, uint32_t output_size) {
    (void)xof_ctx;
    if (g_mode == 0 && output_size == 3 && g_fixed_idx < g_fixed_len) {
        uint32_t v = g_fixed[g_fixed_idx++];
        output[0] = (uint8_t)(v & 0xFFu);
        output[1] = (uint8_t)((v >> 8) & 0xFFu);
        output[2] = (uint8_t)((v >> 16) & 0xFFu);
    } else if (g_mode == 1) {
        uint32_t off = 0;
        while (off < output_size) {
            uint64_t r = splitmix64();
            for (int b = 0; b < 8 && off < output_size; b++) {
                output[off++] = (uint8_t)((r >> (8 * b)) & 0xFFu);
            }
        }
    } else {
        memset(output, 0, output_size);
    }
}

static inline uint32_t barrett_check(uint32_t x) {
    uint64_t q = ((uint64_t)x * PARAM_N_MU) >> 32;
    uint32_t r = x - (uint32_t)(q * PARAM_N);
    uint32_t reduce_flag = (((r - PARAM_N) >> 31) ^ 1u);
    uint32_t mask = -reduce_flag;
    r -= mask & PARAM_N;
    return r;
}

int main(int argc, char **argv) {
    const char *label = (argc > 1) ? argv[1] : "HEP-QC";
    int mc_vecs = (argc > 2) ? atoi(argv[2]) : 0;

    const uint32_t M = 1u << 24;
    const uint32_t floor_q = M / PARAM_N;
    const uint32_t floor_thresh = floor_q * PARAM_N;
    const uint32_t rem = M - floor_thresh;

    /* 1. Direct boundary test through unmodified vect_generate_random_support1 */
    g_mode = 0;
    g_fixed[0] = floor_thresh;
    g_fixed[1] = M - 1u;
    g_fixed[2] = 42u;
    g_fixed[3] = 43u;
    g_fixed_idx = 0;
    g_fixed_len = 4;

    uint32_t sup2[2] = {0, 0};
    shake256_xof_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    vect_generate_random_support1(&ctx, sup2, 2);

    /* 2. Exhaustive 24-bit domain audit */
    uint32_t *cnt = calloc(PARAM_N, sizeof(uint32_t));
    if (!cnt) return 2;
    uint32_t rejected = 0;
    uint32_t barrett_err = 0;
    for (uint32_t x = 0; x < M; x++) {
        uint32_t r = barrett_check(x);
        if (r != (x % PARAM_N)) barrett_err++;
        if (x < (uint32_t)UTILS_REJECTION_THRESHOLD) {
            cnt[r]++;
        } else {
            rejected++;
        }
    }
    uint32_t min_c = cnt[0], max_c = cnt[0], hi_coords = 0;
    for (uint32_t i = 0; i < PARAM_N; i++) {
        if (cnt[i] < min_c) min_c = cnt[i];
        if (cnt[i] > max_c) max_c = cnt[i];
        if (cnt[i] > floor_q) hi_coords++;
    }
    free(cnt);

    /* 3. Optional empirical sampling via unmodified vect_generate_random_support1 */
    uint64_t total_coords = 0;
    uint64_t hits_prefix = 0;
    if (mc_vecs > 0) {
        g_mode = 1;
        g_rng_state = 0x123456789ABCDEF0ULL;
        uint32_t sup[PARAM_OMEGA];
        for (int v = 0; v < mc_vecs; v++) {
            vect_generate_random_support1(&ctx, sup, PARAM_OMEGA);
            for (uint32_t j = 0; j < PARAM_OMEGA; j++) {
                total_coords++;
                if (sup[j] < rem) hits_prefix++;
            }
        }
    }

    printf("SET %s N=%u OMEGA=%u THRESH=%u FLOOR=%u REM=%u DRAWS=%zu SUP0=%u SUP1=%u "
           "REJ=%u BARRETT_ERR=%u MIN=%u MAX=%u HI_COORDS=%u MC_TOTAL=%llu MC_PREFIX=%llu\n",
           label, (unsigned)PARAM_N, (unsigned)PARAM_OMEGA,
           (unsigned)UTILS_REJECTION_THRESHOLD, floor_thresh, rem,
           g_fixed_idx, sup2[0], sup2[1],
           rejected, barrett_err, min_c, max_c, hi_coords,
           (unsigned long long)total_coords, (unsigned long long)hits_prefix);

    return (barrett_err == 0) ? 0 : 1;
}
#endif
