/* BW-KEM: one failed allocation inside the contest pseudohash behind hash_g.
 * Built against the unmodified reference sources with -Wl,--wrap=malloc.
 * The wrapper fails exactly allocation #0 of the armed API call; everything
 * else, including the DRBG, runs normally. Own keys, no network. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static int armed, nfailed;
static long cnt, fail_at = -1;
static size_t failed_size;
void *__wrap_malloc(size_t n)
{
    if (armed && cnt++ == fail_at) { nfailed++; failed_size = n; return NULL; }
    return __real_malloc(n);
}
static void arm(long f) { cnt = 0; fail_at = f; armed = 1; }
static void disarm(void) { armed = 0; fail_at = -1; }
static void seed(int s)
{
    unsigned char b[48];
    for (int i = 0; i < 48; i++) b[i] = (unsigned char)(s * 29 + i * 7);
    init_random_number(&drng_algorithm, b, sizeof b);
}
static int allz(const unsigned char *p, size_t n) { while (n--) if (*p++) return 0; return 1; }

static unsigned long long PK, SK, SS, CT;
static int keygen(int s, long f, unsigned char *pk, unsigned char *sk)
{
    unsigned long long a, b; int r;
    seed(s); arm(f); r = kem_keygen(pk, &a, sk, &b); disarm(); return r;
}
static int enc(int s, long f, unsigned char *pk, unsigned char *ss, unsigned char *ct)
{
    unsigned long long a, b; int r;
    seed(s); arm(f); r = kem_enc(pk, PK, ss, &a, ct, &b); disarm(); return r;
}
static int dec(unsigned char *sk, unsigned char *ct, unsigned char *ss)
{
    unsigned long long a; return kem_dec(sk, SK, ct, CT, ss, &a);
}

int main(void)
{
    PK = kem_get_pk_len_bytes(); SK = kem_get_sk_len_bytes();
    SS = kem_get_ss_len_bytes(); CT = kem_get_ct_len_bytes();
    unsigned char *pk1 = calloc(PK, 1), *pk2 = calloc(PK, 1), *sk1 = calloc(SK, 1), *sk2 = calloc(SK, 1);
    unsigned char *ct = calloc(CT, 1), *k1 = calloc(SS, 1), *k2 = calloc(SS, 1), *k3 = calloc(SS, 1);
    const size_t RHO = KYBER_SYMBYTES;   /* pk = polyvec || rho */
    int r1, r2, same, rz, nf;
    size_t fsz;

    /* 1. key generation: two DRBG seeds, with and without the fault */
    for (int f = 0; f <= 1; f++) {
        nfailed = 0; failed_size = 0;
        r1 = keygen(1, f ? 0 : -1, pk1, sk1);
        r2 = keygen(2, f ? 0 : -1, pk2, sk2);
        same = !memcmp(pk1, pk2, PK);
        rz = allz(pk1 + PK - RHO, RHO) && allz(pk2 + PK - RHO, RHO);
        printf("keygen %s: rc=%d,%d failed=%d size=%zu pk_seed1==pk_seed2:%d rho_zero:%d\n",
               f ? "fault  " : "control", r1, r2, nfailed, failed_size, same, rz);
    }

    /* 2. victim key (faulted or not); honest unfaulted sender encapsulates to it;
     *    an outsider runs its own faulted key generation with an unrelated seed
     *    and decapsulates the honest ciphertext */
    for (int f = 0; f <= 1; f++) {
        r1 = keygen(11, f ? 0 : -1, pk1, sk1);
        int re = enc(12, -1, pk1, k1, ct);
        int ro = dec(sk1, ct, k2);
        keygen(99, 0, pk2, sk2);                      /* outsider: always faulted */
        int ra = dec(sk2, ct, k3);
        printf("victim %s: keygen rc=%d enc rc=%d owner_dec rc=%d match:%d outsider_dec rc=%d match:%d\n",
               f ? "fault  " : "control", r1, re, ro, !memcmp(k1, k2, SS), ra, !memcmp(k1, k3, SS));
    }

    /* 3. encapsulation with the fault: the encapsulator's key */
    keygen(5, -1, pk1, sk1);
    for (int f = 0; f <= 1; f++) {
        nfailed = 0; failed_size = 0;
        memset(k1, 0xA5, SS);
        int re = enc(13, f ? 0 : -1, pk1, k1, ct);
        nf = nfailed; fsz = failed_size;
        int rd = dec(sk1, ct, k2);
        printf("enc %s: rc=%d failed=%d size=%zu ss_zero:%d recipient rc=%d match:%d\n",
               f ? "fault  " : "control", re, nf, fsz, allz(k1, SS), rd, !memcmp(k1, k2, SS));
    }
    return 0;
}
