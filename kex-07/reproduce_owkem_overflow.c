/* kex-07: AVX2 NEV-AKE-R3 ow_kem multiplies unreduced operands, and the
 * 32-slot Karatsuba adds 32 coefficients of one lane in int16_t.
 *
 * Built with -DNEV_SHIM into each NEV-AKE-R3 shared library (DRNG context and
 * seeding entry point), and without it as the driver, which loads the
 * libraries with dlopen and runs honest sessions through the unmodified kex_*
 * API.  Lane sums are computed with the AVX2 library's own poly_frombytes.
 *
 * driver fixtures REF FIX AVX2 T...   pinned sessions
 * driver sweep REF FIX AVX2 FIRST N   N sessions for the pairs below
 */
#ifdef NEV_SHIM
#include "drng.h"
DRNG_ctx drng_algorithm;
void nev_witness_seed(const unsigned char *s, unsigned long long n) { init_random_number(&drng_algorithm, s, n); }
#else
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POLYB 2688 /* POLY_BYTES for PARAMS 6 */
typedef unsigned long long ull;
typedef void (*seed_f)(const unsigned char *, ull);
typedef int (*init_f)(unsigned char *, ull *, unsigned char *, ull *, unsigned char *, ull *);
typedef int (*p1_f)(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
typedef int (*p2_f)(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
typedef int (*der_f)(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *);
typedef void (*fb_f)(int16_t *, const uint8_t *);
typedef struct { seed_f seed; init_f ia, ib; p1_f p1; p2_f p2; der_f da, db; fb_f fb; } lib_t;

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
    l->seed = (seed_f)sym(h, "nev_witness_seed");
    l->ia = (init_f)sym(h, "kex_init_a"); l->ib = (init_f)sym(h, "kex_init_b");
    l->p1 = (p1_f)sym(h, "kex_generate_pass1_msg_a"); l->p2 = (p2_f)sym(h, "kex_generate_pass2_msg_b");
    l->da = (der_f)sym(h, "kex_derive_ss_a"); l->db = (der_f)sym(h, "kex_derive_ss_b");
    l->fb = (fb_f)dlsym(h, "poly_frombytes");
}
static void mkseed(unsigned char s[48], const char *tag, unsigned long t)
{
    memset(s, 0, 48);
    memcpy(s, tag, strlen(tag));
    for (int j = 0; j < 8; j++) s[40 + j] = (unsigned char)(t >> (8 * j));
}

#define B 16384
static _Alignas(32) unsigned char pka[B], ska[B], sta[B], pkb[B], skb[B], stb[B], m1[B], m2[B], ssa[B], ssb[B];
static ull m1l, m2l;
static int bad_rc;
static int session(lib_t *A, lib_t *Bl, unsigned long t)
{
    unsigned char s[48]; ull l1, l2, l3, pkal, skal, pkbl, skbl, stal, stbl;
    mkseed(s, "kex-07 init-a", t); A->seed(s, 48);
    int r1 = A->ia(pka, &pkal, ska, &skal, sta, &l3);
    mkseed(s, "kex-07 init-b", t); Bl->seed(s, 48);
    int r2 = Bl->ib(pkb, &pkbl, skb, &skbl, stb, &l3);
    mkseed(s, "kex-07 pass-1", t); A->seed(s, 48);
    int r3 = A->p1(ska, skal, pkb, pkbl, sta, &stal, m1, &m1l);
    mkseed(s, "kex-07 pass-2", t); Bl->seed(s, 48);
    int r4 = Bl->p2(skb, skbl, pka, pkal, m1, m1l, stb, &stbl, m2, &m2l);
    int r5 = A->da(ska, skal, pkb, pkbl, m2, m2l, sta, stal, ssa, &l1);
    int r6 = Bl->db(skb, skbl, pka, pkal, m1, m1l, stb, stbl, ssb, &l2);
    /* the submitted pass-2 function returns 1 on success */
    if (r1 || r2 || r3 || r4 != 1 || r5 || r6) bad_rc++;
    return l1 != l2 || memcmp(ssa, ssb, l1) != 0;
}
/* largest sum of the 32 coefficients k*64 + j of one NTT lane j */
static int maxlane(lib_t *V, const unsigned char *p)
{
    static _Alignas(32) int16_t c[2048];
    int best = -1;
    V->fb(c, p);
    for (int j = 0; j < 64; j++) {
        int s = 0;
        for (int k = 0; k < 32; k++) s += c[k * 64 + j];
        if (s > best) best = s;
    }
    return best;
}
/* after an AVX2 self-session: which ow_kem operand has a lane sum above 32767 */
static const char *site(lib_t *V, char *buf)
{
    int sp = maxlane(V, m1 + (m1l - POLYB)), sc = maxlane(V, m2 + (m2l - POLYB)), ss = maxlane(V, sta + POLYB);
    sprintf(buf, "pk~ %d, ct~ %d, sk~ %d", sp, sc, ss);
    return (sp > 32767 || sc > 32767 || ss > 32767) ? "over" : "none";
}

int main(int argc, char **argv)
{
    static lib_t R, F, V;
    char buf[128];
    if (argc < 6) return 2;
    load(&R, argv[2]); load(&F, argv[3]); load(&V, argv[4]);
    if (!V.fb) { fprintf(stderr, "no poly_frombytes\n"); return 2; }
    if (!strcmp(argv[1], "fixtures")) {
        int ok = 0, n = 0;
        for (int i = 5; i < argc; i++, n++) {
            unsigned long t = strtoul(argv[i], 0, 10);
            int rr = session(&R, &R, t), ff = session(&F, &F, t), vv = session(&V, &V, t);
            const char *o = site(&V, buf);
            printf("session %lu: AVX2 parties %s (largest lane sums %s); guarded AVX2 %s; reference %s\n", t,
                   vv ? "derive different keys, every call reporting success" : "agree", buf,
                   ff ? "DISAGREES" : "agrees", rr ? "DISAGREES" : "agrees");
            ok += vv && !ff && !rr && !strcmp(o, "over");
        }
        printf("FIXTURES confirmed=%d/%d bad_rc=%d\n", ok, n, bad_rc);
        return 0;
    }
    if (!strcmp(argv[1], "sweep") && argc == 7) {
        unsigned long first = strtoul(argv[5], 0, 10), n = strtoul(argv[6], 0, 10);
        unsigned long vv = 0, ff = 0, rr = 0, rv = 0, vr = 0, rf = 0, fr = 0, over = 0, unexplained = 0, missed = 0;
        for (unsigned long t = first; t < first + n; t++) {
            rr += session(&R, &R, t); ff += session(&F, &F, t);
            rf += session(&R, &F, t); fr += session(&F, &R, t);
            rv += session(&R, &V, t); vr += session(&V, &R, t);
            int f = session(&V, &V, t); vv += f;
            int o = !strcmp(site(&V, buf), "over");
            over += o; unexplained += f && !o; missed += o && !f;
            if (f || o) printf("session %lu: AVX2 %s; largest lane sums %s\n", t, f ? "keys differ" : "keys agree", buf);
        }
        printf("SWEEP n=%lu bad_rc=%d avx2>avx2=%lu ref>ref=%lu guarded>guarded=%lu ref>guarded=%lu guarded>ref=%lu ref>avx2=%lu avx2>ref=%lu lane_overflow_sessions=%lu failures_without_overflow=%lu overflow_without_failure=%lu\n",
               n, bad_rc, vv, rr, ff, rf, fr, rv, vr, over, unexplained, missed);
        return 0;
    }
    return 2;
}
#endif
