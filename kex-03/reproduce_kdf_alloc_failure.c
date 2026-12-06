/* kex-03 CreTAKE: derive_session_key() drops the status of the contest
 * pseudoXOF that writes the session key. Link with
 * -Wl,--wrap=malloc,--wrap=pseudoXOF. The pseudoXOF wrapper recognises the
 * session-key call by its output pointer (the responder's state buffer stb in
 * pass 2, or the initiator's ssa in kex_derive_ss_a) and fails the k-th malloc
 * made inside that one call: #0 is pseudoXOF's message copy, #1 its output
 * block. Only the unmodified KEX API is called; own keys, no network. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "auxfunc.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);

static const unsigned char *target;     /* output pointer of the call to fault */
static int fail_idx, inside = -1, hits, xof_rc;
void *__wrap_malloc(size_t n)
{
    if (inside >= 0 && inside++ == fail_idx) { hits++; return NULL; }
    return __real_malloc(n);
}
int __wrap_pseudoXOF(unsigned long long ob, const unsigned char *m, unsigned long long mb, unsigned char *out)
{
    if (target && out == target) {
        target = NULL; inside = 0;
        xof_rc = __real_pseudoXOF(ob, m, mb, out);
        inside = -1;
        return xof_rc;
    }
    return __real_pseudoXOF(ob, m, mb, out);
}

typedef unsigned long long U;
static U PK, SK, STA, STB, SS, ML, pal, sal, pbl, sbl;
static unsigned char *pka, *ska, *pkb, *skb, *sta, *stb, *ssa, *ssb, *m1, *m2;
static int allv(const unsigned char *p, U n, int v) { while (n--) if (p[n] != v) return 0; return 1; }

/* One session. fb/fa: malloc index to fail in the pass-2 / derive_ss_a KDF (-1: none). */
static void session(int fb, int fa, int *r2, int *ra, int *rb, int *xb, int *xa)
{
    U stal = STA, stbl = STB, l1 = ML, l2 = ML, ssal = SS, ssbl = SS;
    kex_generate_pass1_msg_a(ska, sal, pkb, pbl, sta, &stal, m1, &l1);
    xof_rc = 0; hits = 0;
    if (fb >= 0) { target = stb; fail_idx = fb; }
    *r2 = kex_generate_pass2_msg_b(skb, sbl, pka, pal, m1, l1, stb, &stbl, m2, &l2);
    *xb = fb >= 0 && hits == 1 ? xof_rc : 0; target = NULL;
    xof_rc = 0; hits = 0;
    if (fa >= 0) { target = ssa; fail_idx = fa; }
    *ra = kex_derive_ss_a(ska, sal, pkb, pbl, m2, l2, sta, stal, ssa, &ssal);
    *xa = fa >= 0 && hits == 1 ? xof_rc : 0; target = NULL;
    *rb = kex_derive_ss_b(skb, sbl, pka, pal, m1, l1, stb, stbl, ssb, &ssbl);
}

int main(void)
{
    unsigned char seed[48];
    int r2, ra, rb, xb, xa;
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(11 * i + 5);
    init_random_number(&drng_algorithm, seed, 48);
    PK = kex_get_pk_len_bytes(); SK = kex_get_sk_len_bytes(); STA = kex_get_sta_len_bytes();
    STB = kex_get_stb_len_bytes(); SS = kex_get_ss_len_bytes(); ML = kex_get_total_msg_len_bytes();
    pka = calloc(PK, 1); ska = calloc(SK, 1); pkb = calloc(PK, 1); skb = calloc(SK, 1);
    sta = calloc(STA, 1); stb = calloc(STB, 1); ssa = calloc(SS, 1); ssb = calloc(SS, 1);
    m1 = calloc(ML, 1); m2 = calloc(ML, 1);
    unsigned char *good = calloc(SS, 1);
    U t = STA;
    pal = PK; sal = SK; kex_init_a(pka, &pal, ska, &sal, sta, &t);
    pbl = PK; sbl = SK; t = STB; kex_init_b(pkb, &pbl, skb, &sbl, stb, &t);

    /* Control: a fresh responder state buffer holding stale bytes 0xA5. */
    memset(stb, 0xA5, STB); memset(ssa, 0x5C, SS); memset(ssb, 0x5C, SS);
    session(-1, -1, &r2, &ra, &rb, &xb, &xa);
    memcpy(good, ssb, SS);
    printf("control: pass2=%d derive_a=%d derive_b=%d keys agree %d key all-zero %d stb erased %d\n",
           r2, ra, rb, !memcmp(ssa, ssb, SS), allv(ssb, SS, 0), allv(stb, STB, 0));

    /* Responder, next session in the same state buffer: KDF allocation #k fails. */
    for (int k = 0; k < 2; k++) {
        memset(ssb, 0x5C, SS);
        session(k, -1, &r2, &ra, &rb, &xb, &xa);
        printf("B reused stb, KDF malloc #%d fails: pseudoXOF=%d pass2=%d derive_b=%d responder key all-zero %d "
               "initiator derive_a=%d keys agree %d\n", k, xb, r2, rb, allv(ssb, SS, 0), ra, !memcmp(ssa, ssb, SS));
    }
    /* Responder, first session in a state buffer holding 0xA5: the key is those bytes. */
    memset(stb, 0xA5, STB); memset(ssb, 0x5C, SS);
    session(1, -1, &r2, &ra, &rb, &xb, &xa);
    printf("B fresh stb=A5, KDF malloc #1 fails: pseudoXOF=%d pass2=%d derive_b=%d responder key all-A5 %d\n",
           xb, r2, rb, allv(ssb, SS, 0xA5));
    /* Initiator: KDF allocation #k fails in kex_derive_ss_a; ssa held 0xA5. */
    for (int k = 0; k < 2; k++) {
        memset(ssa, 0xA5, SS);
        session(-1, k, &r2, &ra, &rb, &xb, &xa);
        printf("A KDF malloc #%d fails: pseudoXOF=%d derive_a=%d initiator key all-A5 %d responder derive_b=%d keys agree %d\n",
               k, xa, ra, allv(ssa, SS, 0xA5), rb, !memcmp(ssa, ssb, SS));
    }
    /* Unfaulted again in the reused buffer. */
    session(-1, -1, &r2, &ra, &rb, &xb, &xa);
    printf("unfaulted again: pass2=%d derive_a=%d derive_b=%d keys agree %d key all-zero %d\n",
           r2, ra, rb, !memcmp(ssa, ssb, SS), allv(ssb, SS, 0));
    return 0;
}
