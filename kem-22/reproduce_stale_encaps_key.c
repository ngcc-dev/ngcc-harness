/* kem-22 (Mithril): RRLWR_KEM_HASH_G is a void wrapper around the contest pseudoXOF (hash_domain.h:240-257,
 * parameters.h:67-73). When the helper's allocation fails, kem_enc encrypts under and returns the stale
 * (K, seedSp) left in its stack array K_seedSp (kem.c:81, :97, :100, :103) and returns 0.
 * Linked with -Wl,--wrap=malloc,--wrap=pseudoXOF; the pseudoXOF wrapper only counts calls, so that the
 * first allocation inside the second call of kem_enc (HASH_G; HASH_F is the first) can be made to fail.
 * Scenario: Alice encapsulates to Mallory, then to Bob from the same caller with that allocation failing;
 * Mallory decapsulates her own ciphertext with her own key. Controls: no failure; the failure after the
 * stack has been overwritten between the sessions. Prints one line per scenario. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kem.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
static int xof_calls, xof_target, fail_next, n_fail;
void *__wrap_malloc(size_t n) { if (fail_next) { fail_next = 0; n_fail++; return NULL; } return __real_malloc(n); }
int __wrap_pseudoXOF(unsigned long long ol, const unsigned char *m, unsigned long long ml, unsigned char *o)
{
    if (++xof_calls == xof_target) fail_next = 1;
    int r = __real_pseudoXOF(ol, m, ml, o);
    fail_next = 0;
    return r;
}
static unsigned long long pkl, skl, ssl, ctl;
__attribute__((noinline)) static void scrub(void) { volatile unsigned char j[1 << 16]; for (size_t i = 0; i < sizeof j; i++) j[i] = (unsigned char)(0xA5 ^ i); }
__attribute__((noinline)) static int session(unsigned char *pk, unsigned char *ct, unsigned char *ss) { return kem_enc(pk, pkl, ss, &ssl, ct, &ctl); }
static void run(const char *name, int fault, int sc)
{
    unsigned char *pkM = malloc(pkl), *skM = malloc(skl), *pkB = malloc(pkl), *skB = malloc(skl);
    unsigned char *ctM = malloc(ctl), *ctB = malloc(ctl), ssM[64], ssB[64], bob[64], mal[64];
    kem_keygen(pkM, &pkl, skM, &skl);
    kem_keygen(pkB, &pkl, skB, &skl);
    int r1 = session(pkM, ctM, ssM);
    if (sc) scrub();
    n_fail = 0; xof_calls = 0; xof_target = fault ? 2 : 0;
    int r2 = session(pkB, ctB, ssB);
    xof_target = 0;
    int r3 = kem_dec(skM, skl, ctM, ctl, mal, &ssl);   /* Mallory: her own key and ciphertext only */
    int r4 = kem_dec(skB, skl, ctB, ctl, bob, &ssl);   /* Bob */
    printf("%s: rc_enc=%d,%d failed_allocs=%d mallory_key==AliceBob_key=%d bob_agrees=%d\n", name, r1, r2, n_fail,
           r3 == 0 && !memcmp(mal, ssB, ssl), r4 == 0 && !memcmp(bob, ssB, ssl));
}
int main(void)
{
    unsigned char b[48];
    pkl = kem_get_pk_len_bytes(); skl = kem_get_sk_len_bytes(); ssl = kem_get_ss_len_bytes(); ctl = kem_get_ct_len_bytes();
    for (int i = 0; i < 48; i++) b[i] = (unsigned char)(5 * i + 3);
    init_random_number(&drng_algorithm, b, 48);
    run("control", 0, 0); run("faulted", 1, 0); run("scrubbed", 1, 1);
    return 0;
}
