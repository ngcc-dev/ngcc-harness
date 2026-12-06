/*
 * TriQ secret-weight witness (kem-37 / kex-09 reference trees).
 *
 * MAP mode (-DMAP_MODE): link only the unmodified src/ref/vector.c and a
 * scripted xof_get_bytes(). Feed every accepted 24-bit draw
 * x < UTILS_REJECTION_THRESHOLD to the real vect_generate_random_support1()
 * with weight 1 and record the support index it returns. Then feed one
 * out-of-range draw followed by valid ones to vect_sample_fixed_weight1()
 * and report the Hamming weight of the resulting vector.
 *
 * KEYS mode (default): link the unmodified reference sources and generate
 * keys with crypto_kem_keypair() after prng_init() with distinct entropy.
 * y is re-derived by triq_dk_pke_from_string() from the decapsulation key and
 * x = s + h*y from the public key, using the library's own functions.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "parameters.h"
#include "symmetric.h"
#include "vector.h"

static int popc(const uint64_t *v, int words)
{
    int w = 0;
    for (int i = 0; i < words; i++) w += __builtin_popcountll(v[i]);
    return w;
}

#ifdef MAP_MODE
static const uint32_t *feed;
static size_t feed_len, feed_pos;

/* Scripted XOF: emits the queued 24-bit values big-endian, as the sampler reads them. */
void xof_get_bytes(triq_xof_ctx *ctx, uint8_t *out, uint32_t len)
{
    (void)ctx;
    for (uint32_t i = 0; i + 2 < len; i += 3) {
        uint32_t v = feed_pos < feed_len ? feed[feed_pos++] : 0;
        out[i] = (uint8_t)(v >> 16);
        out[i + 1] = (uint8_t)(v >> 8);
        out[i + 2] = (uint8_t)v;
    }
}

int main(void)
{
    static uint32_t cnt[PARAM_N];
    const uint32_t T = UTILS_REJECTION_THRESHOLD, per = T / PARAM_N;
    uint32_t bad = 0, low = 0, never = 0, first_low = PARAM_N, first_bad_x = 0, first_never = PARAM_N;
    triq_xof_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    for (uint32_t x = 0; x < T; x++) {
        uint32_t s;
        feed = &x; feed_len = 1; feed_pos = 0;
        vect_generate_random_support1(&ctx, &s, 1);
        if (s >= PARAM_N) { if (!bad) first_bad_x = x; bad++; }
        else cnt[s]++;
    }
    for (uint32_t r = 0; r < PARAM_N; r++) {
        if (cnt[r] < per) { low++; if (r < first_low) first_low = r; }
        if (cnt[r] == 0) { never++; if (r < first_never) first_never = r; }
    }
    printf("n=%d w=%d PARAM_N_MU=%llu floor(2^32/n)=%llu T=%u (=%u*n)\n", PARAM_N, PARAM_OMEGA,
           (unsigned long long)PARAM_N_MU, (unsigned long long)((1ULL << 32) / PARAM_N), T, per);
    printf("out-of-range support values: %u of %u accepted draws (p=%.6f)\n", bad, T, (double)bad / T);
    printf("positions with fewer than %u preimages: %u (from %u to n-1); never produced: %u (from %u to n-1)\n",
           per, low, low ? first_low : 0, never, never ? first_never : 0);

    /* Drop check: one out-of-range draw, then w-1 distinct valid draws. */
    static uint32_t q[PARAM_OMEGA + 8];
    static uint64_t v[VEC_N_SIZE_64];
    triq_xof_ctx c2;
    memset(&c2, 0, sizeof c2);
    q[0] = bad ? first_bad_x : 0;
    for (int i = 1; i < PARAM_OMEGA + 8; i++) q[i] = (uint32_t)(i - 1);
    feed = q; feed_len = PARAM_OMEGA + 8; feed_pos = 0;
    vect_sample_fixed_weight1(&c2, v, PARAM_OMEGA);
    printf("drop check: first draw %u, then 0..%d -> vector weight %d (w=%d)\n",
           q[0], PARAM_OMEGA - 2, popc(v, VEC_N_SIZE_64), PARAM_OMEGA);
    return 0;
}

#else
#include "api.h"
#include "gf2x.h"
#include "parsing.h"
#ifdef OPT
#include <immintrin.h>
#define WORDS VEC_N_256_SIZE_64
#define V256(p) ((__m256i *)(p))
#else
#define WORDS VEC_N_SIZE_64
#define V256(p) (p)
#endif

int main(int argc, char **argv)
{
    int K = argc > 1 ? atoi(argv[1]) : 200;
    const char *label = argc > 2 ? argv[2] : CRYPTO_ALGNAME;
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    static uint64_t x[WORDS] __attribute__((aligned(32))), y[WORDS] __attribute__((aligned(32))),
        h[WORDS] __attribute__((aligned(32))), s[WORDS] __attribute__((aligned(32))),
        t[WORDS] __attribute__((aligned(32)));
    long hist[16] = {0}, below = 0, sum = 0, maxd = 0, bad = 0, bx = 0, by = 0;
    uint64_t digest = 1469598103934665603ULL;
    for (int k = 0; k < K; k++) {
        uint8_t ent[48], pers[48];
        for (int i = 0; i < 48; i++) { ent[i] = (uint8_t)(k * 151 + i * 29 + 3); pers[i] = (uint8_t)i; }
        ent[0] = (uint8_t)k; ent[1] = (uint8_t)(k >> 8); ent[2] = (uint8_t)(k >> 16);
        prng_init(ent, pers, 48, 48);
        if (crypto_kem_keypair(pk, sk) != 0) { printf("keypair failed\n"); return 2; }
        memset(x, 0, sizeof x); memset(y, 0, sizeof y); memset(h, 0, sizeof h);
        memset(s, 0, sizeof s); memset(t, 0, sizeof t);
        /* y as decapsulation re-derives it; x = s + h*y from the public key */
        triq_dk_pke_from_string(V256(y), sk + PUBLIC_KEY_BYTES);
        triq_ek_pke_from_string(h, s, pk);
        vect_mul(V256(t), V256(y), V256(h));
        vect_add(x, s, t, WORDS);
        int wx = popc(x, WORDS), wy = popc(y, WORDS);
        if (wx > PARAM_OMEGA || wy > PARAM_OMEGA) bad++; /* x not recovered: method broken */
        for (int i = 0; i < VEC_N_SIZE_64; i++) {
            digest = (digest ^ x[i]) * 1099511628211ULL;
            digest = (digest ^ y[i]) * 1099511628211ULL;
        }
        int d = (PARAM_OMEGA - wx) + (PARAM_OMEGA - wy);
        if (d < 0) d = 0;
        hist[d < 15 ? d : 15]++;
        bx += wx < PARAM_OMEGA; by += wy < PARAM_OMEGA;
        below += d > 0; sum += d; if (d > maxd) maxd = d;
    }
    printf("%s: %d keys; wt(x)<w %ld (%.1f%%), wt(y)<w %ld (%.1f%%), wt(x)+wt(y)<2w %ld (%.1f%%); mean deficit %.3f, max %ld; unrecovered %ld\n",
           label, K, bx, 100.0 * bx / K, by, 100.0 * by / K, below, 100.0 * below / K,
           (double)sum / K, maxd, bad);
    printf("  deficit of wt(x)+wt(y) 0..10:");
    for (int i = 0; i <= 10; i++) printf(" %ld", hist[i]);
    printf("\n  digest(x,y) %016llx\n", (unsigned long long)digest);
    return bad ? 3 : 0;
}
#endif
