/* sign-11-9: at every n FlexTree's message digest (hash_message_digest, hash_sm3.c:92) and PORS index hash
 * (pors_hpors_mod, pors_fp.c:231-232) call the contest pseudoXOF and drop its status; pseudoXOF returns
 * without writing when an allocation fails (auxfunc.c:486-497).
 * Links the unmodified reference sources with -Wl,--wrap=malloc,--wrap=pseudoXOF.  The control signature
 * records every pseudoXOF call of one crypto_sign_signature; each trial then runs in a forked child with the
 * DRBG re-seeded to the control's state and the input-copy allocation of pseudoXOF call i failing, and records
 * the return value, whether the failure fired, and whether the signature verifies or equals the control. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <fcntl.h>
#include "params.h"
#include "pors_precomputed.h"
#include "api.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
static int armed = 0, fail_next = 0, fired = 0;
static long ncall = 0, target = -1;
#define MAXC 4096
static unsigned long long outlen[MAXC];
void *__wrap_malloc(size_t n) {
    if (fail_next) { fail_next = 0; return NULL; }
    return __real_malloc(n);
}
int __wrap_pseudoXOF(unsigned long long ol, const unsigned char *m, unsigned long long ml, unsigned char *o) {
    long i = -1;
    if (armed) { i = ncall++; if (i < MAXC) outlen[i] = ol; if (i == target) fail_next = 1; }
    int r = __real_pseudoXOF(ol, m, ml, o);
    if (i >= 0 && i == target) { fired = r != 0; fail_next = 0; }
    return r;
}
static unsigned char MSG[33] = "FlexTree digest fault witness 01";
static unsigned char pk[SPX_PK_BYTES], sk[SPX_SK_BYTES];
static void seed(int tag) {
    unsigned char s[48];
    for (int i = 0; i < 48; i++) s[i] = (unsigned char)(tag * 131 + i * 7 + 1);
    init_random_number(&drng_algorithm, s, 48);
}
#define TREE_BYTES ((SPX_FULL_HEIGHT - (SPX_BOTTOM_TREE_HEIGHT) + 7) / 8)
#define DGST_BYTES (SPX_PORS_FP_MSG_BYTES + TREE_BYTES + (SPX_BOTTOM_TREE_HEIGHT + 7) / 8)
static const char *kind(unsigned long long ol) {
    if (ol == (unsigned long long)DGST_BYTES * 8) return "digest";
    if (ol == (unsigned long long)PORS_HPORS_INPUT_BYTES * 8) return "hpors";
    return "other";
}
int main(void) {
    static unsigned char ctl[SPX_BYTES];
    size_t cl;
    seed(1);
    if (crypto_sign_keypair(pk, sk)) return 3;
    seed(5); ncall = 0; armed = 1;
    int crc = crypto_sign_signature(ctl, &cl, MSG, sizeof MSG, sk);
    armed = 0;
    long total = ncall;
    int cv = crypto_sign_verify(ctl, cl, MSG, sizeof MSG, pk);
    printf("FlexTree n=%d: control rc=%d verify=%d, pseudoXOF calls in one signature=%ld\n", SPX_N, crc, cv, total);
    if (crc || cv || total < 2 || total > MAXC || strcmp(kind(outlen[0]), "digest")) { printf("RESULT=SETUP_FAIL\n"); return 1; }
    fflush(stdout);
    struct sh { int rc, fired, vr, same, done; } *SA = mmap(0, total * sizeof *SA, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (SA == MAP_FAILED) return 2;
    long jobs = sysconf(_SC_NPROCESSORS_ONLN); if (jobs < 1) jobs = 1; if (jobs > 64) jobs = 64;
    for (long i0 = 0; i0 < total; i0 += jobs) {         /* one forked child per call, `jobs` at a time */
        long i1 = i0 + jobs < total ? i0 + jobs : total;
        for (long i = i0; i < i1; i++) {
            if (fork() == 0) {
                struct sh *S = &SA[i];
                static unsigned char sig[SPX_BYTES]; size_t sl;
                int devnull = open("/dev/null", O_WRONLY); if (devnull >= 0) dup2(devnull, 2);
                seed(5); ncall = 0; target = i; fired = 0; armed = 1;
                S->rc = crypto_sign_signature(sig, &sl, MSG, sizeof MSG, sk);
                armed = 0; S->fired = fired;
                S->vr = crypto_sign_verify(sig, sl, MSG, sizeof MSG, pk);
                S->same = sl == cl && !memcmp(sig, ctl, cl);
                S->done = 1;
                _exit(0);
            }
        }
        while (wait(NULL) > 0) ;
    }
    int nfired = 0, nerr = 0, ninvalid = 0, nsame = 0, nother_valid = 0, dig_invalid = 0, hp_invalid = 0, nhp = 0;
    for (long i = 0; i < total; i++) {
        const char *k = kind(outlen[i]);
        struct sh *S = &SA[i];
        if (!strcmp(k, "hpors")) nhp++;
        if (!S->done) { printf("call %ld (%s): child crashed\n", i, k); continue; }
        nfired += S->fired;
        if (S->rc) nerr++;
        if (S->rc == 0 && S->vr != 0) { ninvalid++; if (!strcmp(k, "digest")) dig_invalid++; else if (!strcmp(k, "hpors")) hp_invalid++; }
        if (S->rc == 0 && S->vr == 0) { if (S->same) nsame++; else nother_valid++; }
        if (S->rc == 0 && S->vr != 0)
            printf("call %ld (%s): failure fired=%d, sign rc=%d, verify=%d (invalid signature returned as success)\n", i, k, S->fired, S->rc, S->vr);
    }
    printf("calls=%ld (digest 1, hpors %d), fired=%d, error returns=%d, success with invalid signature=%d"
           " (digest %d, hpors %d), success with the control signature=%d, other valid=%d\n",
           total, nhp, nfired, nerr, ninvalid, dig_invalid, hp_invalid, nsame, nother_valid);
    printf("RESULT=%s\n", (nfired == total && nerr == 0 && dig_invalid == 1 && ninvalid >= 1) ? "OK" : "NOT_CONFIRMED");
    return 0;
}
