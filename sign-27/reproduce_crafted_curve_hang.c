/* sign-27-1 extension driver: crafted curves that keep the SQIsignTriangle verifier in
 * find_nqr_factor, and a crafted public-key hint that trips an assertion.
 *
 * For z = 1 + i*b the search tests t0 = A^2 (z - 1) - z^2
 *   = (b^2 - b Im(A^2) - 1) + i b (Re(A^2) - 2).
 * If Re(A^2) = 2, t0 lies in Fp for every b, every element of Fp is a square in Fp2, and the
 * loop `do { ... found = !fp2_is_square(&t0); } while (!found);` never ends.  The search runs
 * when A is a square in Fp2: while decoding a signature's auxiliary curve (to_hint, from b = 1),
 * and while decoding a public key whose hint byte has index 0 and branch bit 1 (from b = 128).
 *
 * Cases (each verified in a forked child under alarm(T)):
 *   sig_r2   signature, E_aux_A = sqrt(2) in Fp                      expect: no return
 *   sig_r2b  signature, E_aux_A = a + b i with a^2 - b^2 = 2         expect: no return
 *   pk_r2    public key A = sqrt(2), hint 0x01, honest signature    expect: no return
 *   honest, changed message, E_aux_A = 2 + i (Re(A^2) = 3), pk A = sqrt(2) with hint 0x03:
 *            controls that must return promptly (accept / reject)
 *   pk_h00   honest public key with its hint byte set to 0x00        reported: aborts when
 *            assertions are enabled (basis.c:239), rejected otherwise
 * Usage: drv <alarm seconds> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include <verification.h>
#include <encoded_sizes.h>
#include <fp2.h>

DRNG_ctx drng_algorithm;

struct res { int kind; double cpu; }; /* kind: 0 accept, 1 reject, 2 no return, 3 abort, 4 other */
static const char *kname[] = { "accept", "reject", "no return", "abort (SIGABRT)", "other" };

static pid_t spawn(const unsigned char *pk, unsigned long long pl, const unsigned char *sn,
                   unsigned long long nl, const unsigned char *m, unsigned long long ml, int secs)
{
    fflush(stdout);
    fflush(stderr);
    pid_t p = fork();
    if (p == 0) {
        alarm(secs);
        _exit(sig_verify(pk, pl, sn, nl, m, ml) == 0 ? 0 : 1);
    }
    return p;
}

static struct res reap(pid_t p)
{
    int st;
    struct rusage ru;
    struct res r = { 4, 0 };
    wait4(p, &st, 0, &ru);
    r.cpu = ru.ru_utime.tv_sec + ru.ru_stime.tv_sec + 1e-6 * (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec);
    if (WIFEXITED(st))
        r.kind = WEXITSTATUS(st) == 0 ? 0 : 1;
    else if (WIFSIGNALED(st) && WTERMSIG(st) == SIGALRM)
        r.kind = 2;
    else if (WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT)
        r.kind = 3;
    return r;
}

/* Im(t0) for z = 1 + i*b as in find_nqr_factor, for every value the uint16_t counter can take */
static int im_nonzero_count(const fp2_t *A)
{
    int bad = 0;
    fp2_t A2, t0, t1, z;
    fp2_sqr(&A2, A);
    for (unsigned n = 0; n < 65536; n++) {
        fp_t b;
        fp_set_small(&b, (uint32_t)(uint16_t)n - 1);
        fp2_set_zero(&t0);
        fp2_set_one(&z);
        fp_copy(&z.im, &b);
        fp_copy(&t0.im, &b);
        fp2_mul(&t0, &t0, &A2);
        fp2_sqr(&t1, &z);
        fp2_sub(&t0, &t0, &t1);
        bad += !fp_is_zero(&t0.im);
    }
    return bad;
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 5;
    unsigned long long pl = sig_get_pk_len_bytes(), sl = sig_get_sk_len_bytes(), nl = sig_get_sn_len_bytes();
    unsigned char *pk = malloc(pl), *sk = malloc(sl), *sn = malloc(nl);
    const unsigned char m[] = "SQIsignTriangle crafted curves", m2[] = "SQIsignTriangle crafted curves!";
    const size_t ml = sizeof m - 1, ml2 = sizeof m2 - 1;
    /* key whose public curve coefficient is a square (hint branch bit 1) */
    int seedno;
    for (seedno = 0; seedno < 64; seedno++) {
        unsigned char seed[48] = { 0x27, 0x01, (unsigned char)seedno, (unsigned char)SECURITY_BITS };
        init_random_number(&drng_algorithm, seed, sizeof seed);
        pl = sig_get_pk_len_bytes(); sl = sig_get_sk_len_bytes(); nl = sig_get_sn_len_bytes();
        if (sig_keygen(pk, &pl, sk, &sl) || sig_sign(sk, sl, m, ml, sn, &nl)) {
            puts("keygen/sign failed");
            return 2;
        }
        if (pk[PUBLICKEY_BYTES - 1] & 1)
            break;
    }
    /* crafted coefficients */
    fp_t two, r2;
    fp_set_small(&two, 2);
    fp_copy(&r2, &two);
    fp_sqrt(&r2);
    fp_t chk;
    fp_sqr(&chk, &r2);
    if (!fp_is_equal(&chk, &two)) {
        puts("2 is not a square in Fp");
        return 2;
    }
    fp2_t A1, A2c, A3;
    fp_copy(&A1.re, &r2);
    fp_set_zero(&A1.im);
    int bsel = 0;
    for (int b = 1; b < 1000 && !bsel; b++) {      /* a^2 = 2 + b^2 with a in Fp, and A square in Fp2 */
        fp_t a2;
        fp_set_small(&a2, 2 + (digit_t)b * b);
        if (!fp_is_square(&a2))
            continue;
        fp_copy(&A2c.re, &a2);
        fp_sqrt(&A2c.re);
        fp_set_small(&A2c.im, b);
        if (fp2_is_square(&A2c))
            bsel = b;
    }
    fp_set_small(&A3.re, 2);
    fp_set_one(&A3.im);
    if (!bsel || !fp2_is_square(&A1)) {
        puts("could not construct the crafted coefficients");
        return 2;
    }
    unsigned char *s1 = malloc(nl), *s2 = malloc(nl), *s3 = malloc(nl);
    unsigned char *p1 = malloc(pl), *p3 = malloc(pl), *p0 = malloc(pl);
    memcpy(s1, sn, nl); fp2_encode(s1, &A1);
    memcpy(s2, sn, nl); fp2_encode(s2, &A2c);
    memcpy(s3, sn, nl); fp2_encode(s3, &A3);
    memcpy(p1, pk, pl); fp2_encode(p1, &A1); p1[PUBLICKEY_BYTES - 1] = 0x01;
    memcpy(p3, pk, pl); fp2_encode(p3, &A1); p3[PUBLICKEY_BYTES - 1] = 0x03;
    memcpy(p0, pk, pl); p0[PUBLICKEY_BYTES - 1] = 0x00;
    int im1 = im_nonzero_count(&A1), im2 = im_nonzero_count(&A2c);
    printf("lambda=%d: honest public-key hint 0x%02x; crafted A = sqrt(2) and A = sqrt(%d) + %d i (Re(A^2) = 2, "
           "both squares in Fp2): counter values with Im(t0) != 0: %d and %d of 65536\n",
           SECURITY_BITS, pk[PUBLICKEY_BYTES - 1], 2 + bsel * bsel, bsel, im1, im2);

    struct { const char *label; const unsigned char *pk, *sn, *m; size_t ml; int want; pid_t pid; struct res r; } t[] = {
        { "honest", pk, sn, m, ml, 0 },
        { "control: changed message", pk, sn, m2, ml2, 1 },
        { "control: signature E_aux_A = 2 + i (Re(A^2) = 3)", pk, s3, m, ml, 1 },
        { "control: public key A = sqrt(2), hint 0x03", p3, sn, m, ml, 1 },
        { "signature E_aux_A = sqrt(2)", pk, s1, m, ml, 2 },
        { "signature E_aux_A = a + b i, Re(A^2) = 2", pk, s2, m, ml, 2 },
        { "public key A = sqrt(2), hint 0x01, honest signature", p1, sn, m, ml, 2 },
        { "honest public key with hint 0x00", p0, sn, m, ml, -1 },
    };
    int n = sizeof t / sizeof t[0], ok = im1 == 0 && im2 == 0 && (pk[PUBLICKEY_BYTES - 1] & 1);
    for (int i = 0; i < n; i++)
        t[i].pid = spawn(t[i].pk, pl, t[i].sn, nl, t[i].m, t[i].ml, secs);
    for (int i = 0; i < n; i++)
        t[i].r = reap(t[i].pid);
    for (int i = 0; i < n; i++) {
        int good = t[i].want < 0 || t[i].r.kind == t[i].want;
        ok &= good;
        printf("  %s: %s", t[i].label, kname[t[i].r.kind]);
        if (t[i].r.kind == 2)
            printf(" within %d s (child CPU %.1f s)", secs, t[i].r.cpu);
        printf("%s\n", good ? "" : "  <-- UNEXPECTED");
    }
    printf("RESULT hint00=%s\n", kname[t[n - 1].r.kind]);
    return ok ? 0 : 1;
}
