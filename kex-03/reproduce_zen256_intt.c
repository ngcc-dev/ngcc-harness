/* kex-03: the ZEN_256 primitive's inverse NTT wraps in int16_t inside
 * CreTAKE-K2K-ZEN256.
 *
 * Built with -DZEN_SHIM into each CreTAKE-K2K-ZEN256 shared library (DRNG
 * context and seeding entry point), and without it as the driver, which loads
 * the libraries with dlopen and runs honest sessions through the unmodified
 * kex_* API.
 *
 * driver fixtures REF EXACT T...      pinned sessions: REF's own parties derive
 *                                     different keys; EXACT agrees
 * driver self LIB FIRST N             N sessions with both parties from LIB;
 *                                     prints each mismatch
 * driver sweep REF EXACT AVX2 N       N sessions for each initiator/responder pair
 */
#ifdef ZEN_SHIM
#include "drng.h"
DRNG_ctx drng_algorithm;
void zen_witness_seed(const unsigned char *s, unsigned long long n) { init_random_number(&drng_algorithm, s, n); }
#else
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long long ull;
typedef void (*seed_f)(const unsigned char *, ull);
typedef int (*init_f)(unsigned char *, ull *, unsigned char *, ull *, unsigned char *, ull *);
typedef int (*p1_f)(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
typedef int (*p2_f)(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
typedef int (*der_f)(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *);
typedef struct { seed_f seed; init_f ia, ib; p1_f p1; p2_f p2; der_f da, db; } lib_t;

static void *sym(void *h, const char *s)
{
    void *p = dlsym(h, s);
    if (!p) { fprintf(stderr, "dlsym %s\n", s); exit(2); }
    return p;
}
static void load(lib_t *l, const char *path)
{
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); exit(2); }
    l->seed = (seed_f)sym(h, "zen_witness_seed");
    l->ia = (init_f)sym(h, "kex_init_a"); l->ib = (init_f)sym(h, "kex_init_b");
    l->p1 = (p1_f)sym(h, "kex_generate_pass1_msg_a"); l->p2 = (p2_f)sym(h, "kex_generate_pass2_msg_b");
    l->da = (der_f)sym(h, "kex_derive_ss_a"); l->db = (der_f)sym(h, "kex_derive_ss_b");
}
static void mkseed(unsigned char s[48], const char *tag, unsigned long t)
{
    memset(s, 0, 48);
    memcpy(s, tag, strlen(tag));
    for (int j = 0; j < 8; j++) s[40 + j] = (unsigned char)(t >> (8 * j));
}

#define B 8192
static _Alignas(32) unsigned char pka[B], ska[B], sta[B], pkb[B], skb[B], stb[B], m1[B], m2[B], ssa[B], ssb[B];
static int bad_rc;
/* one honest session, initiator from A and responder from Bl; 1 if keys differ */
static int session(lib_t *A, lib_t *Bl, unsigned long t)
{
    unsigned char s[48]; ull l1, l2, l3, l4, pkal, skal, pkbl, skbl, stal, stbl, m1l, m2l;
    memset(sta, 0, B); memset(stb, 0, B);
    mkseed(s, "kex-03 init-a", t); A->seed(s, 48);
    int r1 = A->ia(pka, &pkal, ska, &skal, sta, &l3);
    mkseed(s, "kex-03 init-b", t); Bl->seed(s, 48);
    int r2 = Bl->ib(pkb, &pkbl, skb, &skbl, stb, &l3);
    mkseed(s, "kex-03 pass-1", t); A->seed(s, 48);
    int r3 = A->p1(ska, skal, pkb, pkbl, sta, &stal, m1, &m1l);
    mkseed(s, "kex-03 pass-2", t); Bl->seed(s, 48);
    int r4 = Bl->p2(skb, skbl, pka, pkal, m1, m1l, stb, &stbl, m2, &m2l);
    int r5 = A->da(ska, skal, pkb, pkbl, m2, m2l, sta, stal, ssa, &l1);
    int r6 = Bl->db(skb, skbl, pka, pkal, m1, m1l, stb, stbl, ssb, &l2);
    /* the submitted pass-2 function returns 1 on success */
    if (r1 || r2 || r3 || r4 != 1 || r5 || r6) bad_rc++;
    (void)l4;
    return l1 != l2 || memcmp(ssa, ssb, l1) != 0;
}

int main(int argc, char **argv)
{
    static lib_t R, E, V;
    if (argc >= 5 && !strcmp(argv[1], "fixtures")) {
        load(&R, argv[2]); load(&E, argv[3]);
        int ok = 0, n = 0;
        for (int i = 4; i < argc; i++, n++) {
            unsigned long t = strtoul(argv[i], 0, 10);
            int rf = session(&R, &R, t), ef = session(&E, &E, t);
            printf("session %lu: reference parties %s; exact-arithmetic parties %s\n", t,
                   rf ? "derive different keys, every call reporting success" : "agree", ef ? "DISAGREE" : "agree");
            ok += rf && !ef;
        }
        printf("FIXTURES confirmed=%d/%d bad_rc=%d\n", ok, n, bad_rc);
        return 0;
    }
    if (argc == 5 && !strcmp(argv[1], "self")) {
        load(&R, argv[2]);
        unsigned long first = strtoul(argv[3], 0, 10), n = strtoul(argv[4], 0, 10), f = 0;
        for (unsigned long t = first; t < first + n; t++)
            if (session(&R, &R, t)) { f++; printf("mismatch session %lu\n", t); fflush(stdout); }
        printf("SELF first=%lu n=%lu mismatches=%lu bad_rc=%d\n", first, n, f, bad_rc);
        return 0;
    }
    if (argc == 6 && !strcmp(argv[1], "sweep")) {
        load(&R, argv[2]); load(&E, argv[3]); load(&V, argv[4]);
        lib_t *P[3] = {&R, &E, &V};
        const char *nm[3] = {"ref", "exact", "avx2"};
        unsigned long n = strtoul(argv[5], 0, 10), fail[3][3] = {{0}};
        for (unsigned long t = 0; t < n; t++)
            for (int a = 0; a < 3; a++)
                for (int b = 0; b < 3; b++) fail[a][b] += session(P[a], P[b], 1000000 + t);
        printf("SWEEP n=%lu bad_rc=%d", n, bad_rc);
        for (int a = 0; a < 3; a++)
            for (int b = 0; b < 3; b++) printf(" %s>%s=%lu", nm[a], nm[b], fail[a][b]);
        printf("\n");
        return 0;
    }
    return 2;
}
#endif
