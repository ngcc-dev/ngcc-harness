/* Witness driver for the TSUOV negation alias: (salt, -s) verifies whenever (salt, s) does.
 * Own key from a fixed ICCS DRNG seed; only sig_keygen/sig_sign/sig_verify are called.
 * Signature = salt (TSUOV_SALT_LEN bytes) || k*L*N field elements, 5 bits each, LSB-first. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
#define NF ((size_t)TSUOV_k * TSUOV_L * TSUOV_N)
#define BLK ((size_t)TSUOV_L * TSUOV_N)

static void unpack(const unsigned char *sn, unsigned char *v)
{
    const unsigned char *p = sn + TSUOV_SALT_LEN;
    for (size_t i = 0; i < NF; i++) {
        size_t b = 5 * i;
        unsigned x = p[b >> 3];
        if ((b & 7) > 3) x |= (unsigned)p[(b >> 3) + 1] << 8;
        v[i] = (x >> (b & 7)) & 31;
    }
}

static void pack(const unsigned char *salt_src, const unsigned char *v, unsigned char *sn)
{
    memset(sn, 0, CRYPTO_BYTES);
    memcpy(sn, salt_src, TSUOV_SALT_LEN);
    unsigned char *p = sn + TSUOV_SALT_LEN;
    for (size_t i = 0; i < NF; i++) {
        size_t b = 5 * i;
        unsigned x = (unsigned)v[i] << (b & 7);
        p[b >> 3] |= x & 0xff;
        if ((b & 7) > 3) p[(b >> 3) + 1] |= x >> 8;
    }
}

static int ok(unsigned char *pk, unsigned char *s, unsigned char *m, size_t ml)
{
    return sig_verify(pk, CRYPTO_PUBLICKEYBYTES, s, CRYPTO_BYTES, m, ml) == 0;
}

int main(int argc, char **argv)
{
    static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    static unsigned char sn[CRYPTO_BYTES], t[CRYPTO_BYTES], rp[CRYPTO_BYTES];
    static unsigned char v[NF], w[NF];
    unsigned char seed[48], m[32];
    unsigned long long pl = sizeof pk, sl = sizeof sk, nl = sizeof sn;
    int trials = argc > 1 ? atoi(argv[1]) : 4;
    int honest = 0, repack = 0, neg = 0, distinct = 0, canon = 0, scal = 0, scal_tot = 0, blk0 = 0, othermsg = 0;
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x3c + 7 * i);
    init_random_number(&drng_algorithm, seed, 48);
    if (sig_keygen(pk, &pl, sk, &sl)) return 2;
    for (int tr = 0; tr < trials; tr++) {
        memset(m, 'A' + tr, sizeof m);
        if (sig_sign(sk, sl, m, sizeof m, sn, &nl)) return 2;
        honest += ok(pk, sn, m, sizeof m);
        unpack(sn, v);
        pack(sn, v, rp);
        repack += memcmp(rp, sn, CRYPTO_BYTES) == 0;
        for (size_t i = 0; i < NF; i++) w[i] = (unsigned char)((31 - v[i]) % 31);
        pack(sn, w, t);
        int c = 1;
        for (size_t i = 0; i < NF; i++) c &= w[i] < 31;
        canon += c;
        distinct += memcmp(t, sn, CRYPTO_BYTES) != 0;
        neg += ok(pk, t, m, sizeof m);
        unsigned char m2[32];
        memcpy(m2, m, sizeof m2); m2[31] ^= 1;
        othermsg += !ok(pk, t, m2, sizeof m2);
        for (unsigned a = 2; a <= 29; a += 9) {
            for (size_t i = 0; i < NF; i++) w[i] = (unsigned char)((a * v[i]) % 31);
            pack(sn, w, t);
            scal += !ok(pk, t, m, sizeof m); scal_tot++;
        }
        memcpy(w, v, NF);
        for (size_t i = 0; i < BLK; i++) w[i] = (unsigned char)((31 - v[i]) % 31);
        pack(sn, w, t);
        blk0 += !ok(pk, t, m, sizeof m);
    }
    printf("%s: honest %d/%d repack-identical %d | (salt,-s) accepted %d/%d byte-distinct %d canonical %d"
           " | rejected: -s on other msg %d/%d, a*s a in {2,11,20,29} %d/%d, -s on block 0 only %d/%d\n",
           ALGORITHM_INSTANCE, honest, trials, repack, neg, trials, distinct, canon,
           othermsg, trials, scal, scal_tot, blk0, trials);
    return !(honest == trials && neg == trials && distinct == trials && canon == trials &&
             othermsg == trials && scal == scal_tot && blk0 == trials && repack == trials);
}
