/* OAEP-NTRU: kem_enc after one failed allocation inside the contest pseudoXOF.
 * Built against the unmodified sources with -Wl,--wrap=malloc; the wrapper fails the
 * first allocation of one chosen size during the armed kem_enc call.
 *  G: hash_g(randomness, t) fails -> randomness keeps the DRBG bytes that made t, so
 *     s = SOTP(0, randomness) = t and c = h*t + t. An outsider computes
 *     t = c * (h + 1)^-1 from (pk, ct), then (sigma, k) = H'(F(pk) || s || t).
 *  H: hash_h_prime(sigma, ...) fails -> sigma is the uninitialised stack array; right
 *     after an encapsulation to A it still holds A's tag and key.
 * Controls: the same calls with the fault armed on a size that is never allocated. */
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
void *__real_malloc(size_t);
static size_t fail_size;
static int nfailed;
void *__wrap_malloc(size_t n)
{
    if (fail_size && n == fail_size) { fail_size = 0; nfailed++; return NULL; }
    return __real_malloc(n);
}

#define PK NTRUOAEP_PUBLICKEYBYTES
#define SK NTRUOAEP_SECRETKEYBYTES
#define CT NTRUOAEP_CIPHERTEXTBYTES
#define SS NTRUOAEP_SSBYTES
#define SYM NTRUOAEP_SYMBYTES
static unsigned char pkA[PK], skA[SK], pkB[PK], skB[SK], ctA[CT], ctB[CT];
static unsigned char ssA[SS], ssB[SS], dA[SS], dB[SS], guess[SS];

static int enc(unsigned char *pk, unsigned char *ss, unsigned char *ct, size_t fs, int *nf)
{
    unsigned long long l1, l2;
    nfailed = 0; fail_size = fs;
    int r = kem_enc(pk, PK, ss, &l1, ct, &l2);
    fail_size = 0; *nf = nfailed; return r;
}
static int dec(unsigned char *sk, unsigned char *ct, unsigned char *ss)
{
    unsigned long long l; return kem_dec(sk, SK, ct, CT, ss, &l);
}
static int16_t modq(int32_t x) { x %= NTRUOAEP_Q; return (int16_t)(x < 0 ? x + NTRUOAEP_Q : x); }

/* outsider: from pk and ct only. Returns 1 if t came out ternary (key in guess). */
static int outsider(const unsigned char *pk, const unsigned char *ct)
{
    poly h, hi, e, a, ai, c, th, t;
    uint8_t buff[SYM + NTRUOAEP_N / 2], sigma[KeyConfirmation_BYTES];
    poly_frombytes(&h, pk);
    poly_frombytes(&c, ct);
    if (poly_baseinv(&hi, &h)) return -1;
    poly_basemul(&e, &h, &hi);                       /* the identity of basemul */
    for (int i = 0; i < NTRUOAEP_N; i++) a.coeffs[i] = modq((int32_t)modq(h.coeffs[i]) + modq(e.coeffs[i]));
    if (poly_is_invertible(&a) || poly_baseinv(&ai, &a)) return -1;
    poly_basemul(&th, &c, &ai);
    poly_invntt_normalized(&t, &th);
    for (int i = 0; i < NTRUOAEP_N; i++) {
        int16_t x = modq(t.coeffs[i]);
        if (x != 0 && x != 1 && x != NTRUOAEP_Q - 1) return 0;
        t.coeffs[i] = x == NTRUOAEP_Q - 1 ? -1 : x;
    }
    hash_f(buff, (uint8_t *)pk);
    short_poly_to_bytes(buff + SYM, &t);                  /* s = t */
    short_poly_to_bytes(buff + SYM + NTRUOAEP_N / 4, &t);
    hash_h_prime(sigma, buff);
    if (memcmp(sigma, ct + NTRUOAEP_POLYBYTES, SYM)) return 0;   /* tag must match too */
    memcpy(guess, sigma + SYM, SS);
    return 1;
}

int main(int argc, char **argv)
{
    int T = argc > 1 ? atoi(argv[1]) : 8, nf;
    const size_t NEVER = 7;
    const size_t G_IN = NTRUOAEP_N / 4 + 1 + 4, G_OUT = (NTRUOAEP_N / 4 * 8 + 255) / 8;
    const size_t H_IN = 1 + NTRUOAEP_N / 2 + SYM + 4, H_OUT = (KeyConfirmation_BYTES * 8 + 255) / 8;
    const size_t gs[2] = { G_IN, G_OUT }, hs[2] = { H_IN, H_OUT };
    long g_ok[2] = {0, 0}, g_ctl = 0, h_ok[2] = {0, 0}, h_ctl = 0, g_rc = 0, h_rc = 0;
    for (int s = 0; s < T; s++) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x5a ^ (s * 41 + i * 3));
        init_random_number(&drng_algorithm, seed, sizeof seed);
        unsigned long long l1, l2;
        kem_keygen(pkA, &l1, skA, &l2);
        kem_keygen(pkB, &l1, skB, &l2);
        /* G: failed hash_g allocation (input copy, then output buffer) */
        for (int k = 0; k < 2; k++) {
            int r = enc(pkB, ssB, ctB, gs[k], &nf);
            int rd = dec(skB, ctB, dB);
            int o = outsider(pkB, ctB);
            g_rc += r != 0;
            g_ok[k] += r == 0 && nf == 1 && o == 1 && !memcmp(guess, ssB, SS) && rd != 0;
        }
        { int r = enc(pkB, ssB, ctB, NEVER, &nf); int o = outsider(pkB, ctB); int rd = dec(skB, ctB, dB);
          g_ctl += r == 0 && nf == 0 && o != 1 && rd == 0 && !memcmp(dB, ssB, SS); }
        /* H: encapsulate to A, then to B with a failed hash_h_prime allocation */
        for (int k = 0; k < 2; k++) {
            int ra = enc(pkA, ssA, ctA, 0, &nf);
            int r = enc(pkB, ssB, ctB, hs[k], &nf);
            int da = dec(skA, ctA, dA), db = dec(skB, ctB, dB);
            h_rc += r != 0;
            h_ok[k] += ra == 0 && r == 0 && nf == 1 && !memcmp(ssA, ssB, SS) &&
                       !memcmp(ctA + NTRUOAEP_POLYBYTES, ctB + NTRUOAEP_POLYBYTES, SYM) &&
                       da == 0 && !memcmp(dA, ssA, SS) && db != 0;
        }
        { enc(pkA, ssA, ctA, 0, &nf); int r = enc(pkB, ssB, ctB, NEVER, &nf); int db = dec(skB, ctB, dB);
          h_ctl += r == 0 && nf == 0 && memcmp(ssA, ssB, SS) && db == 0 && !memcmp(dB, ssB, SS); }
    }
    printf("N=%d sizes: hash_g %zu,%zu hash_h_prime %zu,%zu\n", NTRUOAEP_N, G_IN, G_OUT, H_IN, H_OUT);
    printf("hash_g fault: rc!=0 %ld; outsider key from (pk, ct) == encapsulator key, receiver rejects: %ld/%d (input copy) %ld/%d (output buffer); control %ld/%d\n",
           g_rc, g_ok[0], T, g_ok[1], T, g_ctl, T);
    printf("hash_h_prime fault: rc!=0 %ld; key and tag == previous encapsulation's, previous recipient decapsulates it, receiver rejects: %ld/%d (input copy) %ld/%d (output buffer); control %ld/%d\n",
           h_rc, h_ok[0], T, h_ok[1], T, h_ctl, T);
    printf("RESULT %d %ld %ld %ld %ld %ld %ld %ld %ld\n", T, g_rc, g_ok[0], g_ok[1], g_ctl, h_rc, h_ok[0], h_ok[1], h_ctl);
    return 0;
}
