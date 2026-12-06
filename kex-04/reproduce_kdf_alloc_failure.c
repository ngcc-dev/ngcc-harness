/* kex-04 DKEX: at DKEX-512 the session-key KDF is the contest pseudoXOF;
 * ADKEX_derive_ss_a (void) and ADKEX_derive_ss_b drop its status, and
 * kex_derive_ss_a / kex_derive_ss_b report a 64-byte key and return 0.
 * Link with -Wl,--wrap=malloc,--wrap=pseudoXOF. While armed, the malloc
 * wrapper fails the k-th allocation made inside one derive call; the
 * pseudoXOF wrapper records the status it returns. Only the unmodified KEX
 * API is called; own keys, no network. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "auxfunc.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
static int armed, nalloc, fail_at = -1, xof_rc, xof_calls;
static size_t sizes[8];
void *__wrap_malloc(size_t n)
{
    if (armed) {
        int i = nalloc++;
        if (i < 8) sizes[i] = n;
        if (i == fail_at) return NULL;
    }
    return __real_malloc(n);
}
int __wrap_pseudoXOF(unsigned long long ob, const unsigned char *m, unsigned long long mb, unsigned char *out)
{
    int r = __real_pseudoXOF(ob, m, mb, out);
    if (armed) { xof_calls++; xof_rc = r; }
    return r;
}

typedef unsigned long long U;
static U PK, SK, STA, STB, SS, ML, l1, l2, l3, sal, sbl;
static unsigned char *pka, *ska, *pkb, *skb, *sta, *stb, *m1, *m2, *m3, *ka, *kb, *good;
static int allv(const unsigned char *p, U n, int v) { while (n--) if (p[n] != v) return 0; return 1; }
static int derive(int side, unsigned char *out, U *len, int fail)
{
    nalloc = 0; fail_at = fail; xof_calls = 0; xof_rc = 0; armed = 1;
    int r = side ? kex_derive_ss_b(skb, SK, pka, PK, m3, l3, stb, sbl, out, len)
                 : kex_derive_ss_a(ska, SK, pkb, PK, m2, l2, sta, sal, out, len);
    armed = 0; fail_at = -1;
    return r;
}

int main(void)
{
    unsigned char seed[48];
    U t, L;
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(9 * i + 4);
    init_random_number(&drng_algorithm, seed, 48);
    PK = kex_get_pk_len_bytes(); SK = kex_get_sk_len_bytes(); STA = kex_get_sta_len_bytes();
    STB = kex_get_stb_len_bytes(); SS = kex_get_ss_len_bytes(); ML = kex_get_total_msg_len_bytes();
    pka = calloc(PK, 1); ska = calloc(SK, 1); pkb = calloc(PK, 1); skb = calloc(SK, 1);
    sta = calloc(STA, 1); stb = calloc(STB, 1); m1 = calloc(ML, 1); m2 = calloc(ML, 1); m3 = calloc(ML, 1);
    ka = calloc(SS, 1); kb = calloc(SS, 1); good = calloc(SS, 1);
    kex_init_a(pka, &t, ska, &t, sta, &sal);
    kex_init_b(pkb, &t, skb, &t, stb, &sbl);
    int r1 = kex_generate_pass1_msg_a(ska, SK, pkb, PK, sta, &sal, m1, &l1);
    int r2 = kex_generate_pass2_msg_b(skb, SK, pka, PK, m1, l1, stb, &sbl, m2, &l2);
    int r3 = kex_generate_pass3_msg_a(ska, SK, pkb, PK, m2, l2, sta, &sal, m3, &l3);
    L = SS; int da = derive(0, ka, &L, -1); int na = nalloc;
    L = SS; int db = derive(1, kb, &L, -1); int nb = nalloc;
    memcpy(good, kb, SS);
    printf("SS=%llu passes rc %d %d %d; control: derive_a=%d derive_b=%d keys agree %d; allocations in derive_a=%d derive_b=%d\n",
           SS, r1, r2, r3, da, db, !memcmp(ka, kb, SS), na, nb);
    if (nb) {
        printf("derive_b allocation sizes:");
        for (int i = 0; i < nb && i < 8; i++) printf(" %zu", sizes[i]);
        printf("\n");
    }
    for (int side = 0; side < 2; side++) {
        unsigned char *o = side ? kb : ka;
        int n = side ? nb : na;
        for (int k = 0; k < n; k++)
            for (int pv = 0; pv < 2; pv++) {
                int pre = pv ? 0xA5 : 0x00;
                memset(o, pre, SS); L = 0;
                int r = derive(side, o, &L, k);
                printf("%c: alloc #%d fails, prefill %02X: pseudoXOF=%d rc=%d len=%llu key==prefill %d key==control %d\n",
                       side ? 'B' : 'A', k, pre, xof_rc, r, L, allv(o, SS, pre), !memcmp(o, good, SS));
            }
    }
    L = SS; memset(kb, 0, SS); db = derive(1, kb, &L, -1);
    printf("unfaulted again: derive_b=%d key==control %d\n", db, !memcmp(kb, good, SS));
    return 0;
}
