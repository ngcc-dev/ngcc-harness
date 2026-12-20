/* kex-03 CreTAKE K2K-PLAC128 (reference): the responder answers any first
 * message m1 = p~k || c_j by decapsulating c_j under its static PolarLAC key
 * (KEX_AlgorithmInstance.c:165). kem_dec re-encrypts the decrypted message
 * with coins derived from it, and PKE_Encrypt draws r and e1 through
 * sample_screened_poly, whose loop repeats until spectral_bound holds
 * (pke.c:30-42). The number of draws is a function of c_j and the static key.
 *
 * Built by kex-03/reproduce_polarlac_rejection_timing.sh against the
 * unmodified reference sources, linked with -Wl,--wrap=poly_generate_tenary,
 * --wrap=kem_dec: the wrappers count ternary draws inside the responder's
 * kem_dec only (an in-process probe; the attacker sees only time).
 *
 *   ./prog C T   C chosen c_j values (half honest encapsulations to the
 *                responder's key, half with the c2 part tampered), each sent
 *                twice in a fresh m1 (other p~k, other DRBG state): draw
 *                counts must repeat exactly. Then the two c_j with the fewest
 *                and the most draws are each sent T times, interleaved, and
 *                kex_generate_pass2_msg_b is timed with rdtsc; the call also
 *                runs the responder's own randomised 2Encaps. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>
#include "cretake_params.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
typedef unsigned long long U;
U kex_get_pk_len_bytes_initiator(void), kex_get_pk_len_bytes_responder(void),
    kex_get_sk_len_bytes_initiator(void), kex_get_sk_len_bytes_responder(void),
    kex_get_sta_len_bytes(void), kex_get_stb_len_bytes(void), kex_get_total_msg_len_bytes(void);
int kex_init_a(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_init_b(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass1_msg_a(unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass2_msg_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kem_enc(unsigned char *, U, unsigned char *, U *, unsigned char *, U *);

static int in_dec, draws;
void __real_poly_generate_tenary(int16_t *a, const uint8_t *seed, uint8_t nonce);
void __wrap_poly_generate_tenary(int16_t *a, const uint8_t *seed, uint8_t nonce)
{
    draws += in_dec;
    __real_poly_generate_tenary(a, seed, nonce);
}
int __real_kem_dec(unsigned char *, U, unsigned char *, U, unsigned char *, U *);
int __wrap_kem_dec(unsigned char *sk, U skl, unsigned char *ct, U ctl, unsigned char *ss, U *ssl)
{
    in_dec = 1;
    int r = __real_kem_dec(sk, skl, ct, ctl, ss, ssl);
    in_dec = 0;
    return r;
}

static void seed_drbg(int v)
{
    unsigned char x[64];
    for (int i = 0; i < 64; i++) x[i] = (unsigned char)(0x3d + 11 * i + 101 * v);
    init_random_number(&drng_algorithm, x, 64);
}

static unsigned char *pka, *ska, *pkb, *skb, *sta, *stb, *m1, *m2;
static U PKA, SKA, PKB, SKB;

/* a fresh honest m1 (new p~k), then c_j replaced by the attacker's choice; returns draws in kem_dec */
static int deliver(const unsigned char *cj, int v, uint64_t *cycles)
{
    U sl = 0, l1 = 0, l2 = 0;
    seed_drbg(v);
    kex_generate_pass1_msg_a(ska, SKA, pkb, PKB, sta, &sl, m1, &l1);
    memcpy(m1 + TPK_LEN, cj, C_R_LEN);
    draws = 0;
    uint64_t t0 = __rdtsc();
    kex_generate_pass2_msg_b(skb, SKB, pka, PKA, m1, l1, stb, &sl, m2, &l2);
    uint64_t t1 = __rdtsc();
    if (cycles) *cycles = t1 - t0;
    return draws;
}

static int cmp64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

int main(int argc, char **argv)
{
    int C = argc > 1 ? atoi(argv[1]) : 24, T = argc > 2 ? atoi(argv[2]) : 1500;
    PKA = kex_get_pk_len_bytes_initiator(); SKA = kex_get_sk_len_bytes_initiator();
    PKB = kex_get_pk_len_bytes_responder(); SKB = kex_get_sk_len_bytes_responder();
    pka = calloc(PKA, 1); ska = calloc(SKA, 1); pkb = calloc(PKB, 1); skb = calloc(SKB, 1);
    sta = calloc(kex_get_sta_len_bytes() + 64, 1); stb = calloc(kex_get_stb_len_bytes() + 64, 1);
    m1 = calloc(kex_get_total_msg_len_bytes() + 64, 1); m2 = calloc(kex_get_total_msg_len_bytes() + 64, 1);
    unsigned char *cts = calloc((size_t)C, C_R_LEN);
    U a = PKA, b = SKA, c = 0, ss_l, ct_l;
    unsigned char k[64];

    seed_drbg(1000);
    kex_init_a(pka, &a, ska, &b, sta, &c);
    a = PKB; b = SKB;
    kex_init_b(pkb, &a, skb, &b, stb, &c);
    for (int i = 0; i < C; i++) {
        unsigned char *ct = cts + (size_t)i * C_R_LEN;
        seed_drbg(2000 + i);
        kem_enc(pkb, PKB, k, &ss_l, ct, &ct_l);
        if (i % 2) /* tampered: perturb the compressed c2 part, so decryption gives another message */
            for (int j = C1_LEN_BYTES; j < C_R_LEN; j += 3) ct[j] ^= (unsigned char)(0x11 * (j % 7 + 1));
    }
    int *r = calloc((size_t)C, sizeof(int)), repeat = 1, lo = 0, hi = 0, nvals = 0, seen[1024] = {0};
    for (int i = 0; i < C; i++) {
        unsigned char *ct = cts + (size_t)i * C_R_LEN;
        r[i] = deliver(ct, 3000 + i, NULL);
        int again = deliver(ct, 4000 + i, NULL);
        repeat &= (again == r[i]);
        if (r[i] < r[lo]) lo = i;
        if (r[i] > r[hi]) hi = i;
        if (r[i] < 1024 && !seen[r[i]]++) nvals++;
    }
    printf("draws in the responder's kem_dec per c_j:");
    for (int i = 0; i < C; i++) printf(" %d%s", r[i], i % 2 ? "t" : "");
    printf("\nrepeatable=%d distinct_counts=%d min=%d max=%d\n", repeat, nvals, r[lo], r[hi]);

    uint64_t *tl = calloc((size_t)T, 8), *th = calloc((size_t)T, 8);
    for (int t = 0; t < T; t++) {
        deliver(cts + (size_t)lo * C_R_LEN, 5000 + 2 * t, &tl[t]);
        deliver(cts + (size_t)hi * C_R_LEN, 5001 + 2 * t, &th[t]);
    }
    /* paired comparison: the two deliveries of round t share nothing but adjacency in time */
    int wins = 0;
    for (int t = 0; t < T; t++) wins += th[t] > tl[t];
    qsort(tl, (size_t)T, 8, cmp64);
    qsort(th, (size_t)T, 8, cmp64);
    printf("timing T=%d: median cycles of kex_generate_pass2_msg_b %llu (c_j with %d draws) vs %llu (%d draws); "
           "slower in %d/%d rounds\n", T, (U)tl[T / 2], r[lo], (U)th[T / 2], r[hi], wins, T);
    printf("RESULT repeatable=%d distinct=%d dmin=%d dmax=%d med_lo=%llu med_hi=%llu wins=%d T=%d\n", repeat, nvals,
           r[lo], r[hi], (U)tl[T / 2], (U)th[T / 2], wins, T);
    return 0;
}
