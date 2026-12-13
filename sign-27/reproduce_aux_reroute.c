/* sign-27-11 driver: codomain reroute of the auxiliary isogeny (ePrint 2026/1305, Proposition 6.1).
 *   gen OUT [N]  key pair from a fixed seed; signs up to N messages and writes the first signature
 *                whose auxiliary degree 2^e_rsp - q is divisible by 3, with its decoded auxiliary
 *                curve and x-only basis (order 2^e_rsp), to OUT.
 *   stats OUT N  as gen, but signs all N messages and tallies the smallest odd prime factor of
 *                2^e_rsp - q.
 *   enc IN CAND  for every candidate (A'', x(P''), x(Q''), x(P''-Q'')) in CAND, re-encodes the
 *                signature with the submitted encoder and verifies it in a child process for the
 *                original and a changed message.
 * Every verification runs in a forked child, so no state is shared with the signer. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <gmp.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include <verification.h>
#include <encoded_sizes.h>
#include <fp2.h>
#include <ec.h>

DRNG_ctx drng_algorithm;

static int verify_child(const unsigned char *pk, unsigned long long pl, const unsigned char *sn,
                        unsigned long long nl, const unsigned char *m, unsigned long long ml)
{
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        alarm(120);
        _exit(sig_verify(pk, pl, sn, nl, m, ml) == 0 ? 0 : 1);
    }
    int st;
    waitpid(p, &st, 0);
    if (WIFEXITED(st))
        return WEXITSTATUS(st);    /* 0 accept, 1 reject */
    return 100 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0);
}

static const char *word(int r) { return r == 0 ? "accept" : r == 1 ? "reject" : "abnormal"; }

static void hexline(FILE *f, const char *key, const unsigned char *b, size_t n)
{
    fprintf(f, "%s ", key);
    for (size_t i = 0; i < n; i++)
        fprintf(f, "%02x", b[i]);
    fputc('\n', f);
}

static int unhex(unsigned char *b, size_t n, const char *s)
{
    if (strlen(s) != 2 * n)
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return 0;
        b[i] = (unsigned char)v;
    }
    return 1;
}

static void fp2_line(FILE *f, const char *key, const fp2_t *a)
{
    unsigned char b[FP2_ENCODED_BYTES];
    fp2_encode(b, a);
    hexline(f, key, b, sizeof b);
}

static void affine_x(fp2_t *x, const ec_point_t *P)
{
    fp2_t zi = P->z;
    fp2_inv(&zi);
    fp2_mul(x, &P->x, &zi);
}

static void q_of(mpz_t q, const unsigned char *sn)
{
    mpz_import(q, SQISIGNTRIANGLE_Q_BYTES, -1, 1, 0, 0,
               sn + FP2_ENCODED_BYTES + 4 * SQISIGNTRIANGLE_BASIS_COEFF_BYTES);
}

static int gen(const char *out, int nmax, int all)
{
    unsigned long long pl = sig_get_pk_len_bytes(), sl = sig_get_sk_len_bytes(), nl = sig_get_sn_len_bytes();
    unsigned char seed[48] = { 0x27, 0x13, 0x05, (unsigned char)SECURITY_BITS };
    unsigned char *pk = malloc(pl), *sk = malloc(sl), sn[NEW_SIGNATURE_BYTES], keep[NEW_SIGNATURE_BYTES];
    char m[64], mkeep[64];
    init_random_number(&drng_algorithm, seed, sizeof seed);
    if (nl != NEW_SIGNATURE_BYTES || sig_keygen(pk, &pl, sk, &sl)) {
        puts("keygen failed");
        return 2;
    }
    mpz_t q, d;
    mpz_inits(q, d, NULL);
    static const unsigned small[] = { 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47 };
    int cnt[15] = { 0 }, made = 0, found = -1;
    size_t e = 0, ekeep = 0;
    for (int i = 0; i < nmax && (all || found < 0); i++) {
        snprintf(m, sizeof m, "SQIsignTriangle auxiliary reroute %d", i);
        if (sig_sign(sk, sl, (const unsigned char *)m, strlen(m), sn, &nl)) {
            puts("sign failed");
            return 2;
        }
        made++;
        q_of(q, sn);
        e = mpz_sizeinbase(q, 2);
        mpz_set_ui(d, 0);
        mpz_setbit(d, e);
        mpz_sub(d, d, q);    /* auxiliary degree 2^e_rsp - q */
        int k = 0;
        while (k < 14 && !mpz_divisible_ui_p(d, small[k]))
            k++;
        cnt[k]++;
        if (!all) {
            gmp_printf("  signature %d: e_rsp=%zu, 2^e_rsp - q = %Zd, smallest odd prime factor ", i, e, d);
            k < 14 ? printf("%u\n", small[k]) : printf("above 47\n");
        }
        if (k == 0 && found < 0) {
            found = i;
            ekeep = e;
            memcpy(keep, sn, sizeof sn);
            strcpy(mkeep, m);
        }
    }
    if (all) {
        printf("  smallest odd prime factor of 2^e_rsp - q over %d honest signatures:", made);
        for (int k = 0; k < 14; k++)
            if (cnt[k])
                printf(" %u: %d,", small[k], cnt[k]);
        printf(" above 47: %d\n", cnt[14]);
    }
    if (found < 0) {
        puts("no signature with 3 | 2^e_rsp - q");
        return 3;
    }
    new_signature_t sig;
    new_signature_from_bytes(&sig, keep);
    unsigned char re[NEW_SIGNATURE_BYTES];
    new_signature_to_bytes(re, &sig);
    if (memcmp(re, keep, sizeof keep)) {
        puts("decode/encode round trip differs");
        return 2;
    }
    FILE *f = fopen(out, "w");
    if (!f)
        return 2;
    fprintf(f, "level %d\n", SECURITY_BITS);
    hexline(f, "pk", pk, pl);
    hexline(f, "msg", (const unsigned char *)mkeep, strlen(mkeep));
    hexline(f, "sig", keep, sizeof keep);
    fprintf(f, "e %zu\n", ekeep);
    q_of(q, keep);
    gmp_fprintf(f, "q %Zd\n", q);
    fp2_line(f, "A", &sig.E_aux_A);
    fp2_t x;
    affine_x(&x, &sig.B_aux.P);
    fp2_line(f, "xP", &x);
    affine_x(&x, &sig.B_aux.Q);
    fp2_line(f, "xQ", &x);
    affine_x(&x, &sig.B_aux.PmQ);
    fp2_line(f, "xPmQ", &x);
    fclose(f);
    printf("  using signature %d (e_rsp=%zu)\n", found, ekeep);
    return 0;
}

static int enc(const char *in, const char *cand)
{
    unsigned long long pl = sig_get_pk_len_bytes(), nl = sig_get_sn_len_bytes();
    unsigned char *pk = malloc(pl), sn[NEW_SIGNATURE_BYTES], m[256], m2[257];
    size_t ml = 0;
    char key[16], *val = malloc(1 << 16);
    FILE *f = fopen(in, "r");
    if (!f)
        return 2;
    while (fscanf(f, "%15s %65535s", key, val) == 2) {
        if (!strcmp(key, "pk") && !unhex(pk, pl, val))
            return 2;
        if (!strcmp(key, "sig") && !unhex(sn, sizeof sn, val))
            return 2;
        if (!strcmp(key, "msg")) {
            ml = strlen(val) / 2;
            if (ml >= sizeof m || !unhex(m, ml, val))
                return 2;
        }
    }
    fclose(f);
    memcpy(m2, m, ml);
    m2[ml] = '!';
    new_signature_t sig;
    new_signature_from_bytes(&sig, sn);
    ec_curve_t E0;
    fp2_t j0, j1;
    ec_curve_init_from_A(&E0, &sig.E_aux_A);
    ec_j_inv(&j0, &E0);

    int h = verify_child(pk, pl, sn, nl, m, ml), h2 = verify_child(pk, pl, sn, nl, m2, ml + 1);
    printf("  honest signature: %s; changed message: %s\n", word(h), word(h2));
    int ok = h == 0 && h2 == 1, acc = 0, rej = 0, bad = 0;

    f = fopen(cand, "r");
    if (!f)
        return 2;
    char a[4][1024];
    int idx, rho, rho2, isnew;
    while (fscanf(f, "%d %d %d %d %1023s %1023s %1023s %1023s", &idx, &rho, &rho2, &isnew, a[0], a[1], a[2], a[3]) ==
           8) {
        unsigned char b[FP2_ENCODED_BYTES], out[NEW_SIGNATURE_BYTES];
        new_signature_t s2 = sig;
        fp2_t *dst[4] = { &s2.E_aux_A, &s2.B_aux.P.x, &s2.B_aux.Q.x, &s2.B_aux.PmQ.x };
        for (int k = 0; k < 4; k++) {
            if (!unhex(b, sizeof b, a[k]) || !fp2_decode(dst[k], b))
                return 2;
        }
        fp2_set_one(&s2.B_aux.P.z);
        fp2_set_one(&s2.B_aux.Q.z);
        fp2_set_one(&s2.B_aux.PmQ.z);
        ec_curve_t E1;
        if (!ec_curve_init_from_A(&E1, &s2.E_aux_A)) {
            printf("  candidate %d: curve rejected by ec_curve_init_from_A\n", idx);
            bad++;
            continue;
        }
        ec_j_inv(&j1, &E1);
        new_signature_to_bytes(out, &s2);
        int diff = 0;
        for (size_t i = 0; i < sizeof sn; i++)
            diff += out[i] != sn[i];
        int r = verify_child(pk, pl, out, nl, m, ml);
        int r2 = verify_child(pk, pl, out, nl, m2, ml + 1);
        int samej = fp2_is_equal(&j0, &j1) != 0, below = 1;
        mpz_t c, M;
        mpz_inits(c, M, NULL);
        q_of(M, sn);
        size_t e = mpz_sizeinbase(M, 2);
        mpz_set_ui(M, 0);
        mpz_setbit(M, e);
        for (int k = 0; k < 4; k++) {
            mpz_import(c, SQISIGNTRIANGLE_BASIS_COEFF_BYTES, -1, 1, 0, 0,
                       out + FP2_ENCODED_BYTES + k * SQISIGNTRIANGLE_BASIS_COEFF_BYTES);
            below &= mpz_cmp(c, M) < 0;
        }
        mpz_clears(c, M, NULL);
        printf("  candidate %2d (rho %d, rho' %d): j(E_aux'') %s j(E_aux); %3d bytes differ; same message: %s; "
               "changed message: %s\n",
               idx, rho, rho2, samej ? "==" : "!=", diff, word(r), word(r2));
        if (r == 0) {
            acc++;
            ok &= !samej && diff > 0 && r2 == 1 && below;
            printf("    coefficients below 2^e_rsp: %s\n", below ? "yes" : "no");
            hexline(stdout, "    accepted signature", out, sizeof out);
        } else {
            rej++;
            ok &= r == 1;
        }
    }
    fclose(f);
    printf("  candidates: %d accepted, %d rejected, %d invalid curves\n", acc, rej, bad);
    ok &= acc > 0;
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "gen"))
        return gen(argv[2], argc > 3 ? atoi(argv[3]) : 40, 0);
    if (argc == 4 && !strcmp(argv[1], "stats"))
        return gen(argv[2], atoi(argv[3]), 1);
    if (argc == 4 && !strcmp(argv[1], "enc"))
        return enc(argv[2], argv[3]);
    fprintf(stderr, "usage: %s gen OUT [N] | stats OUT N | enc IN CAND\n", argv[0]);
    return 2;
}
