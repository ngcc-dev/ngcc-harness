/* ReSolveD-alpha (sign-21), default -DXOF_PSEUDO build: hash_update in xof.h returns
 * without copying the data when its realloc fails, so the message digest mu becomes the digest of the
 * empty message, and a signature on "" verifies for a long message.
 *
 * Linked with the unmodified sources (KAT_SIG.c excepted) and -Wl,--wrap=realloc; the wrapper fails one
 * realloc of at least FAIL_MIN bytes when armed. Only hash_update's growth of its input buffer to hold
 * the message reaches that size.
 *   mode "wrap":   |M| = 1 MiB, one failed realloc per call.
 *   mode "rlimit": |M| = 300 MiB, no failure injected; RLIMIT_AS is set so that the 512 MiB buffer that
 *                  hash_update asks for does not fit next to the message.
 * Output lines: "verify(...) = 0" is accept. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include "drng.h"
#include "SIG_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

void *__real_realloc(void *, size_t);
static size_t fail_min; static int armed, fired;
void *__wrap_realloc(void *p, size_t n)
{
    if (armed && !fired && n >= fail_min) { fired = 1; return NULL; }
    return __real_realloc(p, n);
}
static void arm(size_t m) { armed = 1; fired = 0; fail_min = m; }
static void disarm(void) { armed = 0; }

static size_t vmsize(void)
{
    FILE *f = fopen("/proc/self/statm", "r"); size_t pages = 0;
    if (f) { if (fscanf(f, "%zu", &pages) != 1) pages = 0; fclose(f); }
    return pages * 4096;
}
static void set_as(size_t bytes)
{
    struct rlimit r; getrlimit(RLIMIT_AS, &r);
    r.rlim_cur = bytes ? bytes : r.rlim_max;
    setrlimit(RLIMIT_AS, &r);
}

int main(int argc, char **argv)
{
    const char *name = argc > 1 ? argv[1] : "?";
    int rl = argc > 2 && !strcmp(argv[2], "rlimit");
    unsigned long long PK = sig_get_pk_len_bytes(), SK = sig_get_sk_len_bytes(), SN = sig_get_sn_len_bytes();
    unsigned long long a = PK, b = SK, l0 = SN, l1 = SN;
    unsigned char *pk = malloc(PK), *sk = malloc(SK), *s0 = malloc(SN), *s1 = malloc(SN), e[1] = {0};
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(7 * i + 3);
    init_random_number(&drng_algorithm, seed, 48);
    if (sig_keygen(pk, &a, sk, &b)) { printf("%s keygen failed\n", name); return 1; }
    int r0 = sig_sign(sk, SK, e, 0, s0, &l0);                   /* one signature, on the empty message */
    int v0 = sig_verify(pk, PK, s0, l0, e, 0);

    size_t mlen = rl ? (size_t)300 << 20 : (size_t)1 << 20;
    unsigned char *M = malloc(mlen);
    unsigned x = 12345;
    for (size_t i = 0; i < mlen; i++) { x = x * 1103515245u + 12345u; M[i] = (unsigned char)(x >> 16); }
    int c1 = sig_verify(pk, PK, s0, l0, M, mlen);               /* control: rejected */

    int f1, f2, f3, v1, v2, r2, v3, v4, v5;
    if (!rl) {
        arm(mlen); v1 = sig_verify(pk, PK, s0, l0, M, mlen); f1 = fired; disarm();
        M[4321] ^= 0x80;
        arm(mlen); v2 = sig_verify(pk, PK, s0, l0, M, mlen); f2 = fired; disarm();
        arm(mlen); r2 = sig_sign(sk, SK, M, mlen, s1, &l1); f3 = fired; disarm();
    } else {
        size_t lim = vmsize() + ((size_t)400 << 20);            /* the message fits twice, not a 512 MiB buffer */
        set_as(lim);
        v1 = sig_verify(pk, PK, s0, l0, M, mlen);
        M[4321] ^= 0x80;
        v2 = sig_verify(pk, PK, s0, l0, M, mlen);
        r2 = sig_sign(sk, SK, M, mlen, s1, &l1);
        set_as(0);
        f1 = f2 = f3 = 1;
    }
    v3 = sig_verify(pk, PK, s1, l1, M, mlen);                   /* the long-message signature, honest verifier */
    v4 = sig_verify(pk, PK, s1, l1, e, 0);                      /* ... and for the empty message */
    v5 = sig_verify(pk, PK, s0, l0, M, mlen);                   /* control after the run */

    printf("%s [%s, |M|=%zu]: sign(\"\") rc=%d, verify(sig_\"\", \"\")=%d; verify(sig_\"\", M) without failure=%d\n",
           name, rl ? "RLIMIT_AS" : "one realloc fails", mlen, r0, v0, c1);
    printf("%s   with failure: verify(sig_\"\", M)=%d, verify(sig_\"\", M')=%d (M' = M with one bit flipped); realloc failed: %s\n",
           name, v1, v2, rl ? "RLIMIT_AS, not injected" : (f1 && f2 ? "yes" : "no"));
    printf("%s   signer with failure: sign(M') rc=%d (%s); then verify(sig_M', M')=%d, verify(sig_M', \"\")=%d; control verify(sig_\"\", M')=%d\n",
           name, r2, rl ? "under RLIMIT_AS" : (f3 ? "realloc failed" : "no failure"), v3, v4, v5);
    int ok = r0 == 0 && v0 == 0 && c1 != 0 && f1 && f2 && f3 && v1 == 0 && v2 == 0 && r2 == 0 && v3 != 0 && v4 == 0 && v5 != 0;
    printf("RESULT %s %s\n", ok ? "OK" : "FAIL", name);
    return ok ? 0 : 1;
}
