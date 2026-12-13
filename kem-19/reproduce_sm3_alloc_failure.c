/* kem-19 (Lore, SM3 backend): two ignored allocation failures in the SM3 symmetric layer.
 *
 * mode xof: Lore's own fixed 33-byte malloc in tagged_xof (sm3_xof.c) fails during kem_keygen.
 *   sm3_xof256 then zeroes its output (sm3_xof.c:104-106), so seedA = noiseseed = 0 (indcpa.c:374)
 *   and kem_keygen returns 0 with one fixed key pair per level. A third party that runs its own
 *   key generation with the same failure, from an unrelated DRBG seed, decapsulates the key that an
 *   honest, unfaulted sender encapsulated to the victim. Control: an unfaulted victim.
 * mode kdf: the malloc inside the contest pseudoXOF fails in one sm3_kdf call (sm3.c:11 discards
 *   the status). (A) final encapsulation KDF: kem_enc returns 0 and never writes ss;
 *   (B) implicit-rejection KDF: kem_dec returns the uninitialised ss_invalid stack array;
 *   (C) success KDF: kem_dec returns 0 with a key that differs from the encapsulated one.
 *
 * Link with -Wl,--wrap=malloc,--wrap=pseudoXOF; no candidate file is modified (pseudoXOF is only
 * counted, so that the malloc inside a chosen call can be made to fail).
 * Usage: ./w xof | ./w kdf */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "params.h"
DRNG_ctx drng_algorithm;
int kem_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kem_enc(unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *,
            unsigned long long *);
int kem_dec(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *,
            unsigned long long *);
void *__real_malloc(size_t);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
static size_t fail_size;   /* fail the next malloc of this size */
static int fail_next;      /* fail the next malloc of any size */
static int nfailed, xof_calls, xof_target;
void *__wrap_malloc(size_t n)
{
    if ((fail_size && n == fail_size) || fail_next) {
        fail_size = 0;
        fail_next = 0;
        nfailed++;
        return NULL;
    }
    return __real_malloc(n);
}
int __wrap_pseudoXOF(unsigned long long ol, const unsigned char *m, unsigned long long ml, unsigned char *o)
{
    if (++xof_calls == xof_target) fail_next = 1;
    return __real_pseudoXOF(ol, m, ml, o);
}
static unsigned char pk[3][LORE_KEM_PUBLICKEYBYTES], sk[3][LORE_KEM_SECRETKEYBYTES], ct[LORE_CIPHERTEXTBYTES],
    ct2[LORE_CIPHERTEXTBYTES];
static unsigned long long pl, sl, cl, kl;
static void seed(int s)
{
    unsigned char b[48];
    for (int i = 0; i < 48; i++) b[i] = (unsigned char)(s * 29 + i);
    init_random_number(&drng_algorithm, b, 48);
}
/* key generation in which Lore's own tagged_xof buffer (inlen + 1 = 33 bytes) fails once */
static int keygen(int i, int s, int fault)
{
    seed(s);
    nfailed = 0;
    fail_size = fault ? LORE_SYMBYTES + 1 : 0;
    int rc = kem_keygen(pk[i], &pl, sk[i], &sl);
    fail_size = 0;
    if (fault && nfailed != 1) return -100;
    return rc;
}
static int allbytes(const unsigned char *x, unsigned char v, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (x[i] != v) return 0;
    return 1;
}
__attribute__((noinline)) static void paint(unsigned char v)
{
    volatile unsigned char a[1 << 16];
    for (size_t i = 0; i < sizeof a; i++) a[i] = v;
}
static int mode_xof(void)
{
    unsigned char K[64], Kv[64], Ka[64];
    int r0 = keygen(0, 10, 1), r1 = keygen(1, 11, 1);
    int pk_same = !memcmp(pk[0], pk[1], LORE_KEM_PUBLICKEYBYTES);
    int skp_same = !memcmp(sk[0], sk[1], LORE_SECRETKEYBYTES);
    int seedA0 = allbytes(pk[0], 0, LORE_SYMBYTES);
    int won = 0, ok = 0, ctl_won = 0, ctl_ok = 0, rcs = 0, N = 5;
    for (int t = 0; t < N; t++) {
        int rv = keygen(0, 100 + t, 1);       /* victim: faulted key generation */
        int ra = keygen(2, 200 + t, 1);       /* third party: its own faulted key generation */
        seed(300 + t);                        /* honest sender, no fault */
        int re = kem_enc(pk[0], pl, K, &kl, ct, &cl);
        int rd = kem_dec(sk[0], sl, ct, cl, Kv, &kl);
        int rt = kem_dec(sk[2], sl, ct, cl, Ka, &kl);
        rcs += rv == 0 && ra == 0 && re == 0 && rd == 0 && rt == 0;
        ok += !memcmp(K, Kv, LORE_SSBYTES);
        won += !memcmp(K, Ka, LORE_SSBYTES);
        /* control: unfaulted victim */
        rv = keygen(0, 400 + t, 0);
        seed(500 + t);
        re = kem_enc(pk[0], pl, K, &kl, ct, &cl);
        rd = kem_dec(sk[0], sl, ct, cl, Kv, &kl);
        rt = kem_dec(sk[2], sl, ct, cl, Ka, &kl);
        ctl_ok += rv == 0 && re == 0 && rd == 0 && !memcmp(K, Kv, LORE_SSBYTES);
        ctl_won += !memcmp(K, Ka, LORE_SSBYTES);
    }
    printf("keygen_rc=%d,%d pk_equal_for_two_seeds=%d secret_part_equal=%d seedA_zero=%d all_rc0=%d/%d "
           "victim_ok=%d/%d third_party_key==sender_key=%d/%d control_ok=%d/%d control_third_party=%d/%d\n",
           r0, r1, pk_same, skp_same, seedA0, rcs, N, ok, N, won, N, ctl_ok, N, ctl_won, N);
    return r0 == 0 && r1 == 0 && pk_same && skp_same && seedA0 && rcs == N && ok == N && won == N &&
           ctl_ok == N && ctl_won == 0;
}
static int mode_kdf(void)
{
    unsigned char K[64], Kd[64], X[64], Rj[64];
    int rc, rcd, n, okA, okB = 1, okC, res = 1;
    seed(1);
    kem_keygen(pk[0], &pl, sk[0], &sl);
    seed(2);
    xof_calls = 0;
    xof_target = 0;
    rc = kem_enc(pk[0], pl, K, &kl, ct, &cl);
    n = xof_calls;
    rcd = kem_dec(sk[0], sl, ct, cl, Kd, &kl);
    int ctl = rc == 0 && rcd == 0 && !memcmp(K, Kd, LORE_SSBYTES);
    printf("control: enc_rc=%d dec_rc=%d keys_agree=%d pseudoXOF_calls_in_enc=%d\n", rc, rcd, ctl, n);
    /* (A) final KDF of encapsulation */
    seed(2);
    memset(X, 0xA5, sizeof X);
    nfailed = 0;
    xof_calls = 0;
    xof_target = n;
    rc = kem_enc(pk[0], pl, X, &kl, ct2, &cl);
    xof_target = 0;
    okA = rc == 0 && nfailed == 1 && !memcmp(ct, ct2, LORE_CIPHERTEXTBYTES) && allbytes(X, 0xA5, LORE_SSBYTES);
    printf("(A) enc, final-KDF malloc fails: rc=%d same_ct=%d ss_unwritten=%d\n", rc,
           !memcmp(ct, ct2, LORE_CIPHERTEXTBYTES), allbytes(X, 0xA5, LORE_SSBYTES));
    /* (B) implicit-rejection KDF in decapsulation of a modified ciphertext */
    memcpy(ct2, ct, LORE_CIPHERTEXTBYTES);
    ct2[5] ^= 1;
    xof_calls = 0;
    xof_target = 0;
    kem_dec(sk[0], sl, ct2, cl, Rj, &kl);
    n = xof_calls;
    for (int p = 0; p < 2; p++) {
        unsigned char v = p ? 0x3C : 0x5A;
        memset(X, 0xA5, sizeof X);
        paint(v);
        nfailed = 0;
        xof_calls = 0;
        xof_target = n - 1;
        rc = kem_dec(sk[0], sl, ct2, cl, X, &kl);
        xof_target = 0;
        int good = rc == 0 && nfailed == 1 && memcmp(X, Rj, LORE_SSBYTES);
        okB &= good;
        printf("(B) dec of modified ct, rejection-KDF malloc fails, stack painted 0x%02x: rc=%d "
               "key==rejection_key=%d key==paint=%d\n",
               v, rc, !memcmp(X, Rj, LORE_SSBYTES), allbytes(X, v, LORE_SSBYTES));
    }
    /* (C) success KDF in decapsulation of the honest ciphertext */
    xof_calls = 0;
    xof_target = 0;
    kem_dec(sk[0], sl, ct, cl, Kd, &kl);
    n = xof_calls;
    memset(X, 0xA5, sizeof X);
    nfailed = 0;
    xof_calls = 0;
    xof_target = n;
    rc = kem_dec(sk[0], sl, ct, cl, X, &kl);
    xof_target = 0;
    okC = rc == 0 && nfailed == 1 && memcmp(X, K, LORE_SSBYTES);
    printf("(C) dec of honest ct, success-KDF malloc fails: rc=%d key==encapsulated_key=%d\n", rc,
           !memcmp(X, K, LORE_SSBYTES));
    res = ctl && okA && okB && okC;
    return res;
}
int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    if (!strcmp(argv[1], "xof")) return mode_xof() ? 0 : 1;
    if (!strcmp(argv[1], "kdf")) return mode_kdf() ? 0 : 1;
    return 2;
}
