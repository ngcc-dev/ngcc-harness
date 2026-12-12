/* sign-25-9 driver: the 2^a torsion-basis hint has no working fallback.
 * Built with the unmodified sources of one SQIsign2D2 tree and one value of COMPRESSED.
 *   HINT lines: the 2^a hint bytes of NSIG honest signatures (recomputed with
 *               ec_curve_to_basis_2f_to_hint as a check), for the caller's statistics.
 *   DECODE:     ec_curve_to_basis_2f_from_hint on an honest signature curve with its own hint
 *               (control) and with the index bits cleared (hint 0 or 1): return value, and whether
 *               a pattern-filled output basis was written.
 *   SPEC:       the specification's decoding of index 0 (x_P = -A if A is a square, else 0) puts
 *               x_Q = -x_P - A or x_P at 0, i.e. the point (0,0) of order 2.
 *   VERIFY:     sig_verify, each in a forked child, on the honest signature, a changed message, and
 *               the signature with the index bits of its 2^a hint cleared. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "sqisigndim2.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
unsigned long long sig_get_pk_len_bytes(void), sig_get_sk_len_bytes(void), sig_get_sn_len_bytes(void);
int sig_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int sig_sign(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *,
             unsigned long long *);
int sig_verify(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *,
               unsigned long long);

#if COMPRESSED
#define CURVE_OFF 0
#define HINT_OFF (SIGNATURE_BYTES - 1) /* hint_diag */
#define MODE "compressed"
#else
#define CURVE_OFF 0                    /* E_aux */
#define HINT_OFF (SIGNATURE_BYTES - 4) /* hint_aux */
#define MODE "uncompressed"
#endif

static const char *verify_child(unsigned char *pk, unsigned long long pl, unsigned char *sn, unsigned long long nl,
                                unsigned char *m, unsigned long long ml)
{
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        alarm(60);
        _exit(sig_verify(pk, pl, sn, nl, m, ml) == 0 ? 0 : 1);
    }
    int st;
    waitpid(p, &st, 0);
    if (WIFEXITED(st))
        return WEXITSTATUS(st) == 0 ? "accept" : "reject";
    return WIFSIGNALED(st) ? "signal" : "abnormal";
}

static int same_x(const ec_point_t *a, const ec_point_t *b)
{
    fp2_t l, r;
    fp2_mul(&l, &a->x, &b->z);
    fp2_mul(&r, &b->x, &a->z);
    return fp2_is_equal(&l, &r) && !fp2_is_zero(&a->z) && !fp2_is_zero(&b->z);
}

static void curve_of(ec_curve_t *E, const unsigned char *sn)
{
    ec_curve_init(E);
    fp2_decode(&E->A, sn + CURVE_OFF);
    fp2_set_one(&E->C);
}

int main(int argc, char **argv)
{
    int nsig = argc > 1 ? atoi(argv[1]) : 32;
    unsigned long long pl = sig_get_pk_len_bytes(), sl = sig_get_sk_len_bytes(), nl = sig_get_sn_len_bytes(), a, b;
    unsigned char *pk = malloc(pl), *sk = malloc(sl), *sn = malloc(nl), *first = malloc(nl), m[40], seed[48];
    int f = (int)TORSION_PLUS_EVEN_POWER, ok = 1;
    for (int i = 0; i < 48; i++)
        seed[i] = (unsigned char)(5 * i + 25);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    if (sig_keygen(pk, &a, sk, &b))
        return 3;
    for (int i = 0; i < nsig; i++) {
        snprintf((char *)m, sizeof m, "hint statistics %d", i);
        if (sig_sign(sk, sl, m, strlen((char *)m), sn, &a) || a != nl)
            return 3;
        ec_curve_t E;
        ec_basis_t B;
        curve_of(&E, sn);
        uint8_t h = ec_curve_to_basis_2f_to_hint(&B, &E, f);
        if (h != sn[HINT_OFF]) {
            printf("hint mismatch: encoded %u recomputed %u\n", sn[HINT_OFF], h);
            ok = 0;
        }
        printf("HINT %u\n", sn[HINT_OFF]);
        if (i == 0)
            memcpy(first, sn, nl);
    }
    /* decoding an honest hint and the same hint with index 0 */
    ec_curve_t E;
    ec_basis_t Bt, Bh, Bz, pat;
    curve_of(&E, first);
    uint8_t h = first[HINT_OFF], hz = h & 1;
    (void)ec_curve_to_basis_2f_to_hint(&Bt, &E, f);
    curve_of(&E, first);
    int rh = ec_curve_to_basis_2f_from_hint(&Bh, &E, f, h);
    int match = same_x(&Bh.P, &Bt.P) && same_x(&Bh.Q, &Bt.Q) && same_x(&Bh.PmQ, &Bt.PmQ);
    memset(&pat, 0xa5, sizeof pat);
    memcpy(&Bz, &pat, sizeof pat);
    curve_of(&E, first);
    int rz = ec_curve_to_basis_2f_from_hint(&Bz, &E, f, hz);
    int untouched = memcmp(&Bz, &pat, sizeof pat) == 0;
    printf("DECODE %s hint=0x%02x (A %s square, index %u): from_hint returns %d, basis equals to_hint's: %s; "
           "hint=0x%02x: from_hint returns %d, output basis left unwritten: %s\n", MODE, h, (h & 1) ? "a" : "not a",
           h >> 1, rh, match ? "yes" : "no", hz, rz, untouched ? "yes" : "no");
    ok &= rh == 1 && match && rz == 0 && untouched;
    /* the specification's direct formula for index 0 */
    ec_point_t P0, Q0;
    fp2_t zero;
    fp2_set_zero(&zero);
    curve_of(&E, first);
    if (hz) {
        fp2_neg(&P0.x, &E.A);  /* x_P = -A/(1 + i*0) */
    } else {
        fp2_set_zero(&P0.x);   /* x_P = 0 * A */
    }
    fp2_add(&Q0.x, &E.A, &P0.x);
    fp2_neg(&Q0.x, &Q0.x);    /* x_Q = -x_P - A */
    fp2_set_one(&P0.z);
    fp2_set_one(&Q0.z);
    const ec_point_t *T = hz ? &Q0 : &P0;
    ec_point_t D;
    ec_dbl(&D, &E, T);
    int two_torsion = fp2_is_equal(&T->x, &zero) && fp2_is_zero(&D.z);
    printf("SPEC index 0 with A %s square: x_%s = 0, [2](0:1) = O: %s; point of order 2^%d: %s\n",
           hz ? "a" : "not a", hz ? "Q" : "P", two_torsion ? "yes" : "no", f,
           test_point_order_twof(T, &E, f) ? "yes" : "no");
    ok &= two_torsion && !test_point_order_twof(T, &E, f);
    /* API level */
    unsigned char *mod = malloc(nl);
    memcpy(mod, first, nl);
    mod[HINT_OFF] = hz;
    snprintf((char *)m, sizeof m, "hint statistics %d", 0);
    unsigned long long ml = strlen((char *)m);
    const char *v1 = verify_child(pk, pl, first, nl, m, ml);
    const char *v3 = verify_child(pk, pl, mod, nl, m, ml);
    m[0] ^= 1;
    const char *v2 = verify_child(pk, pl, first, nl, m, ml);
    printf("VERIFY %s: honest %s; changed message %s; hint index cleared %s\n", MODE, v1, v2, v3);
    ok &= !strcmp(v1, "accept") && !strcmp(v2, "reject") && !strcmp(v3, "reject");
    return ok ? 0 : 1;
}
