/* AFS-KEX C128: which sampler does BW-PKE.Enc use for e1 inside the key exchange?
 * Fig. 1 (BW-PKE.Enc line 3) draws (e1, e2) from B_eta2; Table 1 gives eta_ct = 5 for C128.
 * Linked with -Wl,--wrap=bwkem128_indcpa_enc (observe only): every encryption made by the
 * unmodified KEX passes (pass-1 and pass-2 encapsulations, the re-encryptions inside
 * decapsulation) is rebuilt from the library's own primitives with e1 drawn by
 * poly_getnoise_eta1 (as the code does) or by poly_getnoise_eta2 (as Fig. 1 does).
 * Interop: in pass 1, the ciphertext is replaced by the one a Fig. 1 encapsulator sends for
 * the same m and coins; the unmodified responder and initiator then finish the session. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "indcpa.h"
#include "poly.h"
#include "polyvec.h"
#include "drng.h"
#include "KEX_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

static void rebuild(uint8_t c[KYBER_INDCPA_BYTES], const uint8_t m[KYBER_INDCPA_MSGBYTES],
                    const uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], const uint8_t coins[KYBER_SYMBYTES],
                    int e1_eta2)
{
    polyvec t, sp, ep, b, at[KYBER_K];
    poly v, k, epp;
    uint8_t seed[KYBER_SYMBYTES] = {0};
    uint8_t nonce = 0;
    polyvec_frombytes(&t, pk);
    memcpy(seed, pk + KYBER_POLYVECBYTES, BWKEM128_PUBLICSEEDBYTES);
    gen_matrix(at, seed, 1);
    poly_frommsg(&k, m);
    for (int i = 0; i < KYBER_K; i++) poly_getnoise_eta1(&sp.vec[i], coins, nonce++);
    for (int i = 0; i < KYBER_K; i++) {
        if (e1_eta2) poly_getnoise_eta2(&ep.vec[i], coins, nonce++);
        else         poly_getnoise_eta1(&ep.vec[i], coins, nonce++);
    }
    poly_getnoise_eta2(&epp, coins, nonce++);
    polyvec_ntt(&sp);
    for (int i = 0; i < KYBER_K; i++) polyvec_basemul_acc_montgomery(&b.vec[i], &at[i], &sp);
    polyvec_basemul_acc_montgomery(&v, &t, &sp);
    polyvec_invntt_tomont(&b);
    poly_invntt_tomont(&v);
    polyvec_add(&b, &b, &ep);
    poly_add(&v, &v, &epp);
    poly_add(&v, &v, &k);
    polyvec_reduce(&b);
    poly_reduce(&v);
    polyvec_compress(c, &b);
    poly_compress(c + KYBER_POLYVECCOMPRESSEDBYTES, &v);
}

#define UB KYBER_POLYVECCOMPRESSEDBYTES
#define VB KYBER_POLYCOMPRESSEDBYTES
static long calls, ucode, vcode, ufig, vfig;
static int capture;
static uint8_t fig1_ct[KYBER_INDCPA_BYTES];
void __real_bwkem128_indcpa_enc(uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *);
void __wrap_bwkem128_indcpa_enc(uint8_t *c, const uint8_t *m, const uint8_t *pk, const uint8_t *coins)
{
    uint8_t c2[KYBER_INDCPA_BYTES];
    __real_bwkem128_indcpa_enc(c, m, pk, coins);
    calls++;
    rebuild(c2, m, pk, coins, 0);
    ucode += !memcmp(c, c2, UB); vcode += !memcmp(c + UB, c2 + UB, VB);
    rebuild(c2, m, pk, coins, 1);
    ufig += !memcmp(c, c2, UB); vfig += !memcmp(c + UB, c2 + UB, VB);
    if (capture) { memcpy(fig1_ct, c2, sizeof c2); capture = 0; }
}

static void seed(int s)
{
    unsigned char b[48];
    for (int i = 0; i < 48; i++) b[i] = (unsigned char)(s * 101 + i * 13);
    init_random_number(&drng_algorithm, b, sizeof b);
}
#define PKB (2 * KYBER_PUBLICKEYBYTES)
#define SKB (2 * KYBER_SECRETKEYBYTES)
#define STB (4 * KYBER_SYMBYTES)
#define MSG (2 * KYBER_CIPHERTEXTBYTES + 2 * KYBER_SYMBYTES)
static unsigned char pka[PKB], ska[SKB], sta[STB], pkb[PKB], skb[SKB], stb[STB];

/* one session; fig1 = 1 replaces the pass-1 ciphertext by Fig. 1's for the same m, coins */
static void session(int fig1, int *rc3, int *eq)
{
    static unsigned char m1[MSG], m2[MSG], m3[MSG], m4[MSG], ka[64], kb[64];
    unsigned long long l1, l2, l3, l4, sl, kal = 0, kbl = 0;
    unsigned char sa[STB], sb[STB];
    memcpy(sa, sta, STB); memcpy(sb, stb, STB);
    capture = fig1;
    sl = STB; kex_generate_pass1_msg_a(ska, SKB, pkb, PKB, sa, &sl, m1, &l1);
    if (fig1) memcpy(m1, fig1_ct, KYBER_INDCPA_BYTES);
    sl = STB; kex_generate_pass2_msg_b(skb, SKB, pka, PKB, m1, l1, sb, &sl, m2, &l2);
    sl = STB; *rc3 = kex_generate_pass3_msg_a(ska, SKB, pkb, PKB, m2, l2, sa, &sl, m3, &l3);
    sl = STB; kex_generate_pass4_msg_b(skb, SKB, pka, PKB, m3, l3, sb, &sl, m4, &l4);
    kex_derive_ss_a(ska, SKB, pkb, PKB, m2, l2, sa, STB, ka, &kal);
    kex_derive_ss_b(skb, SKB, pka, PKB, m3, l3, sb, STB, kb, &kbl);
    *eq = kal == kbl && kal > 0 && !memcmp(ka, kb, kal);
}

static void sampler(int which, int *mx, double *var)
{
    uint8_t s[KYBER_SYMBYTES]; long n = 0; double s2 = 0; int m = 0;
    for (int t = 0; t < 400; t++) {
        poly p;
        for (int i = 0; i < KYBER_SYMBYTES; i++) s[i] = (uint8_t)(t * 7 + i * 31 + which);
        if (which == 1) poly_getnoise_eta1(&p, s, (uint8_t)t); else poly_getnoise_eta2(&p, s, (uint8_t)t);
        for (int i = 0; i < KYBER_N; i++) { int x = p.coeffs[i]; if (abs(x) > m) m = abs(x); s2 += (double)x * x; n++; }
    }
    *mx = m; *var = s2 / n;
}

int main(int argc, char **argv)
{
    int T = argc > 1 ? atoi(argv[1]) : 100;
    int m1, m2, rc3, eq; double v1, v2;
    long ok_code = 0, ok_fig = 0, sess = 0;
    unsigned long long x, y, z;
    sampler(1, &m1, &v1); sampler(2, &m2, &v2);
    printf("KYBER_K=%d KYBER_ETA1=%d KYBER_ETA2=%d\n", KYBER_K, KYBER_ETA1, KYBER_ETA2);
    printf("poly_getnoise_eta1: max|x|=%d variance=%.3f; poly_getnoise_eta2: max|x|=%d variance=%.3f\n", m1, v1, m2, v2);
    for (int key = 0; key < 4; key++) {
        seed(1000 + key);
        kex_init_a(pka, &x, ska, &y, sta, &z);
        kex_init_b(pkb, &x, skb, &y, stb, &z);
        for (int t = 0; t < T; t++) {
            seed(key * 100000 + t);
            session(0, &rc3, &eq); ok_code += rc3 == 0 && eq;
            seed(key * 100000 + t);
            session(1, &rc3, &eq); ok_fig += rc3 == 0 && eq;
            sess++;
        }
    }
    printf("encryptions observed in KEX passes: %ld\n", calls);
    printf("e1 with poly_getnoise_eta1 (code): u identical %ld/%ld, v identical %ld/%ld\n", ucode, calls, vcode, calls);
    printf("e1 with poly_getnoise_eta2 (Fig. 1): u identical %ld/%ld, v identical %ld/%ld\n", ufig, calls, vfig, calls);
    printf("sessions completed with agreeing keys: submitted pass 1 %ld/%ld, Fig. 1 pass-1 ciphertext %ld/%ld\n",
           ok_code, sess, ok_fig, sess);
    printf("RESULT %d %d %d %d %ld %ld %ld %ld %ld %ld %ld %ld\n", KYBER_ETA1, KYBER_ETA2, m1, m2,
           calls, ucode, vcode, ufig, vfig, sess, ok_code, ok_fig);
    return 0;
}
