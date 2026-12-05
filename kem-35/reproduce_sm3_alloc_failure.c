/* kem-35 SM3 family: scloudplus_F/G/K are void and zero their output when
 * the SM3 pseudoXOF path fails; kem_keygen/kem_enc/kem_dec still return 0.
 * Link with -Wl,--wrap=malloc (or build with -DOVERRIDE_MALLOC). The wrapper fails the first allocation of one
 * exact size while armed and counts how often it fired. Every row has an
 * unfaulted control. Only the unmodified public API (and the public hash K
 * for the attacker's prediction) is called. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "KEM_AlgorithmInstance.h"
#include "scloudplus_param_common.h"
#include "hash.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
static size_t target;
static int fired, logging, nlog;
static size_t logsz[8192];
#ifdef OVERRIDE_MALLOC   /* -flto builds: --wrap misses LTO objects, so interpose malloc */
extern void *__libc_malloc(size_t);
#define __real_malloc __libc_malloc
void *malloc(size_t n)
#else
void *__real_malloc(size_t);
void *__wrap_malloc(size_t n)
#endif
{
    if (logging && nlog < 8192) logsz[nlog++] = n;
    if (target != 0 && n == target) { target = 0; fired++; return NULL; }
    return __real_malloc(n);
}

#define PK scloudplus_pk
#define SK scloudplus_kem_sk
#define CT scloudplus_ctx
#define SS scloudplus_ss
#define HB scloudplus_hash_bytes
#define PKESK scloudplus_pke_sk

static void seed(int s)
{
    unsigned char b[48];
    for (int i = 0; i < 48; i++) b[i] = (unsigned char)(37 * s + 11 * i + 5);
    init_random_number(&drng_algorithm, b, 48);
}
static int allzero(const uint8_t *p, size_t n) { while (n--) if (*p++) return 0; return 1; }

static uint8_t pk1[PK], sk1[SK], pk2[PK], sk2[SK], apk[PK], ask[SK];
static uint8_t vpk[PK], vsk[SK], ct[CT], ss[SS], ss2[SS], pred[SS], kin[HB + CT];
static unsigned long long l1, l2;

int main(int argc, char **argv)
{
    const size_t szF = 1 + scloudplus_pke_keygen_coins_bytes + 4; /* helper buffer of F(alpha)       */
    const size_t szG = 1 + SS + HB + 4;                            /* helper buffer of G(m || H(pk))  */
    const size_t szK = 1 + HB + CT;                                /* glue's labelled input of K       */
    const size_t szKh = 1 + HB + CT + 4;                           /* helper buffer of K               */
    int L = scloudplus_l, r1, r2, r3;

    if (argc > 1) { /* count allocations of each target size per operation */
        const size_t sz[4] = {szF, szG, szK, szKh};
        const char *op[3] = {"keygen", "encaps", "decaps"};
        printf("L%d sizes F=%zu G=%zu Kglue=%zu Khelper=%zu\n", L, szF, szG, szK, szKh);
        for (int o = 0; o < 3; o++) {
            seed(1); logging = 1; nlog = 0;
            if (o == 0) kem_keygen(pk1, &l1, sk1, &l2);
            else if (o == 1) kem_enc(pk1, PK, ss, &l1, ct, &l2);
            else kem_dec(sk1, SK, ct, CT, ss, &l1);
            logging = 0;
            printf("L%d %s: %d allocations; count of F,G,Kglue,Khelper sizes:", L, op[o], nlog);
            for (int j = 0; j < 4; j++) { int c = 0; for (int i = 0; i < nlog; i++) c += logsz[i] == sz[j]; printf(" %d", c); }
            printf("\n");
        }
        return 0;
    }

    /* key generation: two victims with different DRBG seeds; the attacker
     * runs the same faulted key generation with a third seed of its own */
    for (int f = 0; f < 2; f++) {
        fired = 0;
        seed(10); target = f ? szF : 0; r1 = kem_keygen(pk1, &l1, sk1, &l2);
        seed(20); target = f ? szF : 0; r2 = kem_keygen(pk2, &l1, sk2, &l2);
        int fv = fired;
        seed(30); target = szF;         r3 = kem_keygen(apk, &l1, ask, &l2);
        target = 0;
        seed(40); kem_enc(pk1, PK, ss, &l1, ct, &l2);      /* honest sender to victim 1 */
        kem_dec(ask, SK, ct, CT, ss2, &l1);                 /* attacker's own secret key  */
        printf("L%d keygen %s rc=%d,%d fired=%d pk1==pk2:%d sk1==sk2(pke part):%d pk1==attacker pk:%d attacker decaps sender's key:%d\n",
               L, f ? "F-fault" : "control", r1, r2, fv, !memcmp(pk1, pk2, PK),
               !memcmp(sk1, sk2, PKESK), !memcmp(pk1, apk, PK), !memcmp(ss, ss2, SS));
        if (r3 != 0) printf("L%d attacker keygen rc=%d\n", L, r3);
    }

    seed(50); kem_keygen(vpk, &l1, vsk, &l2);              /* honest receiver */
    /* encapsulation: control, G helper buffer, K glue buffer */
    for (int f = 0; f < 3; f++) {
        size_t t[3] = {0, szG, szK};
        const char *nm[3] = {"control", "G-fault", "K-fault"};
        seed(60 + f); fired = 0; target = t[f];
        r1 = kem_enc(vpk, PK, ss, &l1, ct, &l2); target = 0;
        r2 = kem_dec(vsk, SK, ct, CT, ss2, &l1);
        memset(kin, 0, HB); memcpy(kin + HB, ct, CT);       /* attacker: K(0^h || ct) */
        scloudplus_K(pred, SS, kin, HB + CT);
        printf("L%d encaps %s rc=%d,%d fired=%d ss==K(0^h||ct):%d ss==0:%d receiver agrees:%d\n",
               L, nm[f], r1, r2, fired, !memcmp(ss, pred, SS), allzero(ss, SS), !memcmp(ss, ss2, SS));
    }
    /* decapsulation of an arbitrary ciphertext: control, K glue, K helper */
    for (int f = 0; f < 3; f++) {
        size_t t[3] = {0, szK, szKh};
        const char *nm[3] = {"control", "K-fault", "Kh-fault"};
        memset(ct, 0xA5, CT); memset(ss2, 0x5A, SS); fired = 0; target = t[f];
        r1 = kem_dec(vsk, SK, ct, CT, ss2, &l1); target = 0;
        printf("L%d decaps %s rc=%d fired=%d ss==0:%d\n", L, nm[f], r1, fired, allzero(ss2, SS));
    }
    return 0;
}
