/* OAEP-NTRU: Algorithm 6 (CBD1) as written, s[i] = t[i] - t[i+n] with t = BytesToBits(buf)
 * (Algorithm 7, least significant bit first), against the submitted poly_cbd1.
 * 1. map: feed each of the 2n unit bit vectors to poly_cbd1; count the input bits that land
 *    on the coefficient and sign Algorithm 6 gives them; require one coefficient per bit.
 * 2. encapsulation: rebuild Algorithm 2 from the library's own primitives (G, H, pkDigest,
 *    NTT, encodings; the code's sign), with CBD1 taken either from poly_cbd1 or from
 *    Algorithm 6 (for e, line 3, and inside SOTPEncode, Algorithm 4 line 2). With poly_cbd1
 *    the ciphertext and key must equal kem_enc's for the same DRBG bytes (control); with
 *    Algorithm 6 the unmodified kem_dec must reject. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "poly.h"
#include "symmetric.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
#define N NTRUOAEP_N
#define SYM NTRUOAEP_SYMBYTES

static void cbd1_spec(poly *r, const uint8_t *buf)       /* Algorithms 6 and 7 */
{
    for (int i = 0; i < N; i++) {
        int a = (buf[i >> 3] >> (i & 7)) & 1;
        int b = (buf[(i + N) >> 3] >> ((i + N) & 7)) & 1;
        r->coeffs[i] = (int16_t)(a - b);
    }
}

static int alg5_ok;                                      /* Algorithm 5 on the s and r just used */
static int alg5(const poly *s, const uint8_t *r)
{
    for (int i = 0; i < N; i++) {
        int u = s->coeffs[i] + ((r[(i + N) >> 3] >> ((i + N) & 7)) & 1);
        if (u != 0 && u != 1) return 0;
    }
    return 1;
}

static void encap(int spec, const uint8_t *pk, uint8_t *ct, uint8_t *ss)
{
    uint8_t m[N / 8] = {0}, rnd[N / 4], r[N / 4], tmp[N / 4], buff[SYM + N / 2], sigma[KeyConfirmation_BYTES];
    poly e, s, c, h;
    get_random_number(&drng_algorithm, rnd, N / 4 * 8);           /* e' (line 2) */
    if (spec) cbd1_spec(&e, rnd); else poly_cbd1(&e, rnd);         /* line 3 */
    short_poly_to_bytes(buff + SYM + N / 4, &e);                  /* line 5 */
    hash_g(r, buff + SYM + N / 4);                                /* line 6 */
    for (int i = 0; i < N / 8; i++) tmp[i] = r[i] ^ m[i];         /* Algorithm 4 line 1 */
    for (int i = N / 8; i < N / 4; i++) tmp[i] = r[i];
    if (spec) cbd1_spec(&s, tmp); else poly_cbd1(&s, tmp);         /* Algorithm 4 line 2 */
    alg5_ok = alg5(&s, r);
    short_poly_to_bytes(buff + SYM, &s);                          /* line 8 */
    poly_ntt(&s, &s);
    poly_ntt(&e, &e);
    poly_frombytes(&h, pk);
    hash_f(buff, (uint8_t *)pk);                                  /* pkDigest */
#ifdef OAEP_OPT
    { poly t; poly_basemul(&t, &h, &s); poly_baseadd(&c, &t, &e); }
#else
    poly_basemul_add(&c, &h, &s, &e);                             /* line 11, code's sign */
#endif
    poly_tobytes(ct, &c);
    hash_h_prime(sigma, buff);                                    /* line 12 */
    memcpy(ct + NTRUOAEP_POLYBYTES, sigma, SYM);
    memcpy(ss, sigma + SYM, NTRUOAEP_SSBYTES);
}

int main(int argc, char **argv)
{
    int T = argc > 1 ? atoi(argv[1]) : 20;
    static uint8_t buf[N / 4], pk[NTRUOAEP_PUBLICKEYBYTES], sk[NTRUOAEP_SECRETKEYBYTES];
    static uint8_t ct0[NTRUOAEP_CIPHERTEXTBYTES], ct1[NTRUOAEP_CIPHERTEXTBYTES], ss0[NTRUOAEP_SSBYTES], ss1[NTRUOAEP_SSBYTES], d[NTRUOAEP_SSBYTES];
    poly a, b;
    int same = 0, single = 0;
    for (int bit = 0; bit < 2 * N; bit++) {
        memset(buf, 0, sizeof buf); buf[bit >> 3] = (uint8_t)(1u << (bit & 7));
        poly_cbd1(&a, buf); cbd1_spec(&b, buf);
        int nz = 0, at = -1, v = 0;
        for (int i = 0; i < N; i++) if (a.coeffs[i]) { nz++; at = i; v = a.coeffs[i]; }
        single += nz == 1;
        same += nz == 1 && at == (bit < N ? bit : bit - N) && v == (bit < N ? 1 : -1);
    }
    printf("N=%d map: %d/%d input bits land where Algorithm 6 puts them; one coefficient per bit: %d/%d\n",
           N, same, 2 * N, single, 2 * N);
    int ctl_eq = 0, ctl_dec = 0, spec_rej = 0, spec_diff = 0, a5_code = 0, a5_spec = 0;
    unsigned long long l1, l2;
    int rc1 = -99;
    for (int t = 0; t < T; t++) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(t * 17 + i * 5 + 1);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        kem_keygen(pk, &l1, sk, &l2);
        init_random_number(&drng_algorithm, seed + 1, 47);
        kem_enc(pk, sizeof pk, ss0, &l1, ct0, &l2);
        init_random_number(&drng_algorithm, seed + 1, 47);
        encap(0, pk, ct1, ss1);
        a5_code += alg5_ok;
        int eq = !memcmp(ct0, ct1, sizeof ct0) && !memcmp(ss0, ss1, sizeof ss0);
        int r0 = kem_dec(sk, sizeof sk, ct1, sizeof ct1, d, &l1);
        ctl_eq += eq; ctl_dec += r0 == 0 && !memcmp(d, ss1, sizeof d);
        init_random_number(&drng_algorithm, seed + 1, 47);
        encap(1, pk, ct1, ss1);
        a5_spec += alg5_ok;
        spec_diff += !!memcmp(ct0, ct1, NTRUOAEP_POLYBYTES);
        int r1 = kem_dec(sk, sizeof sk, ct1, sizeof ct1, d, &l1);
        spec_rej += r1 != 0;
        if (t == 0) rc1 = r1;
    }
    printf("rebuild with poly_cbd1: equals kem_enc %d/%d, accepted by kem_dec %d/%d\n", ctl_eq, T, ctl_dec, T);
    printf("rebuild with Algorithm 6: ciphertext differs %d/%d, rejected by kem_dec %d/%d (first rc=%d)\n",
           spec_diff, T, spec_rej, T, rc1);
    printf("Algorithm 5 as written accepts the SOTP part: code's s %d/%d, Algorithm 6's s %d/%d\n", a5_code, T, a5_spec, T);
    printf("RESULT %d %d %d %d %d %d %d %d %d %d\n", N, same, single, T, ctl_eq, ctl_dec, spec_diff, spec_rej, a5_code, a5_spec);
    return 0;
}
