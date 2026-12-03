/* sign-15-19: count the heap blocks that 100 sig_sign calls and 100 sig_verify
 * calls leave allocated. malloc/calloc/free are wrapped (-Wl,--wrap=...) and
 * blocks are tracked only while the API calls run. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
void *__real_calloc(size_t, size_t), *__real_malloc(size_t), __real_free(void *);
#define MAXB 4096
static void *live[MAXB]; static size_t lsz[MAXB]; static int track;
void *__wrap_calloc(size_t a, size_t b)
{
    void *p = __real_calloc(a, b);
    if (track && p) for (int i = 0; i < MAXB; i++) if (!live[i]) { live[i] = p; lsz[i] = a * b; break; }
    return p;
}
void *__wrap_malloc(size_t a)
{
    void *p = __real_malloc(a);
    if (track && p) for (int i = 0; i < MAXB; i++) if (!live[i]) { live[i] = p; lsz[i] = a; break; }
    return p;
}
void __wrap_free(void *p)
{
    for (int i = 0; p && i < MAXB; i++) if (live[i] == p) { live[i] = 0; break; }
    __real_free(p);
}
static void count(const char *tag)
{
    int nb = 0; size_t by = 0;
    for (int i = 0; i < MAXB; i++) if (live[i]) { nb++; by += lsz[i]; live[i] = 0; }
    printf(" %s: %d blocks, %zu bytes left;", tag, nb, by);
}
int main(void)
{
    unsigned char seed[48];
    memset(seed, 0x42, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    unsigned long long pkl = sig_get_pk_len_bytes(), skl = sig_get_sk_len_bytes(), snl;
    unsigned char *pk = __real_malloc(pkl), *sk = __real_malloc(skl), m[100];
    unsigned char *sn = __real_malloc(sig_get_sn_len_bytes() + sizeof m);
    if (sig_keygen(pk, &pkl, sk, &skl)) return 2;
    int ok = 0;
    track = 1;
    for (int i = 0; i < 100; i++) { memset(m, i, sizeof m); ok += sig_sign(sk, skl, m, sizeof m, sn, &snl) == 0; }
    track = 0;
    printf("%d/100 signed;", ok);
    count("after 100 signatures");
    int acc = 0;
    track = 1;
    for (int i = 0; i < 100; i++) {
        memset(m, 99, sizeof m);          /* verification overwrites m when it accepts */
        acc += sig_verify(pk, pkl, sn, snl, m, sizeof m) == 0;
        sn[i % 32] ^= (i & 1);            /* alternate accepting and rejecting calls */
    }
    track = 0;
    count("after 100 verifications");
    printf(" %d/100 accepted\n", acc);
    return 0;
}
