/* sign-27-9 driver: two same-message aliases of a SQIsignTriangle signature.
 *   neg:    the four auxiliary-basis coefficients negated modulo 2^e_rsp (x-only points ignore a common sign)
 *   minusA: E_aux_A replaced by -A, the decoded x-only basis mapped by x -> -x (the isomorphism
 *           (x, y) -> (-x, iy)), and the signature re-encoded with the submitted encoder
 * Controls: changed message; -A written without transporting the basis; only r1, r2 negated.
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

int main(void)
{
    unsigned long long pl = sig_get_pk_len_bytes(), sl = sig_get_sk_len_bytes(), nl = sig_get_sn_len_bytes();
    unsigned char seed[48] = { 0x27, 0xa1, 0x1a, (unsigned char)SECURITY_BITS };
    unsigned char *pk = malloc(pl), *sk = malloc(sl), sn[NEW_SIGNATURE_BYTES], out[NEW_SIGNATURE_BYTES];
    unsigned char neg[NEW_SIGNATURE_BYTES], negp[NEW_SIGNATURE_BYTES], mA[NEW_SIGNATURE_BYTES], mAraw[NEW_SIGNATURE_BYTES];
    const unsigned char m[] = "SQIsignTriangle auxiliary-basis aliases", m2[] = "SQIsignTriangle auxiliary-basis aliases!";
    const size_t ml = sizeof m - 1, ml2 = sizeof m2 - 1;
    init_random_number(&drng_algorithm, seed, sizeof seed);
    if (nl != NEW_SIGNATURE_BYTES || sig_keygen(pk, &pl, sk, &sl) || sig_sign(sk, sl, m, ml, sn, &nl)) {
        puts("keygen/sign failed");
        return 2;
    }
    const size_t off = FP2_ENCODED_BYTES, cb = SQISIGNTRIANGLE_BASIS_COEFF_BYTES;
    mpz_t q, M, c, d;
    mpz_inits(q, M, c, d, NULL);
    mpz_import(q, SQISIGNTRIANGLE_Q_BYTES, -1, 1, 0, 0, sn + off + 4 * cb);
    size_t e = mpz_sizeinbase(q, 2);
    mpz_set_ui(M, 0);
    mpz_setbit(M, e);

    /* neg / negp: coefficients negated modulo 2^e_rsp */
    memcpy(neg, sn, sizeof sn);
    for (int k = 0; k < 4; k++) {
        mpz_import(c, cb, -1, 1, 0, 0, sn + off + k * cb);
        mpz_sub(c, M, c);
        mpz_mod(c, c, M);
        memset(neg + off + k * cb, 0, cb);
        mpz_export(neg + off + k * cb, NULL, -1, 1, 0, 0, c);
    }
    memcpy(negp, sn, sizeof sn);
    memcpy(negp + off, neg + off, 2 * cb);

    /* minusA: model transport through the submitted decoder and encoder */
    new_signature_t sig, sig2;
    new_signature_from_bytes(&sig, sn);
    new_signature_to_bytes(out, &sig);
    int reenc = memcmp(out, sn, sizeof sn) == 0;
    sig2 = sig;
    fp2_neg(&sig2.E_aux_A, &sig.E_aux_A);
    fp2_neg(&sig2.B_aux.P.x, &sig.B_aux.P.x);
    fp2_neg(&sig2.B_aux.Q.x, &sig.B_aux.Q.x);
    fp2_neg(&sig2.B_aux.PmQ.x, &sig.B_aux.PmQ.x);
    new_signature_to_bytes(mA, &sig2);
    int below = 1;
    for (int k = 0; k < 4; k++) {
        mpz_import(c, cb, -1, 1, 0, 0, mA + off + k * cb);
        below &= mpz_cmp(c, M) < 0;
    }
    memcpy(mAraw, sn, sizeof sn);
    fp2_encode(mAraw, &sig2.E_aux_A);
    int dneg = 0, dmA = 0;
    for (size_t i = 0; i < sizeof sn; i++) {
        dneg += neg[i] != sn[i];
        dmA += mA[i] != sn[i];
    }
    printf("lambda=%d: e_rsp=%zu; decode+encode reproduces the signature: %s; negated: %d bytes differ; "
           "-A transported: %d bytes differ, coefficients below 2^e_rsp: %s\n",
           SECURITY_BITS, e, reenc ? "yes" : "no", dneg, dmA, below ? "yes" : "no");

    struct { const char *label; const unsigned char *s; const unsigned char *msg; size_t len; int want; } t[] = {
        { "honest", sn, m, ml, 0 },
        { "control: honest, changed message", sn, m2, ml2, 1 },
        { "coefficients negated mod 2^e_rsp", neg, m, ml, 0 },
        { "control: negated, changed message", neg, m2, ml2, 1 },
        { "control: only r1, r2 negated", negp, m, ml, 1 },
        { "E_aux_A -> -A with the basis transported", mA, m, ml, 0 },
        { "control: -A transported, changed message", mA, m2, ml2, 1 },
        { "control: -A without transporting the basis", mAraw, m, ml, 1 },
    };
    int ok = reenc && below && dneg > 0 && dmA > 0;
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        int r = verify_child(pk, pl, t[i].s, nl, t[i].msg, t[i].len);
        int good = r == t[i].want;
        ok &= good;
        printf("  %s: %s (expected %s)%s\n", t[i].label, word(r), word(t[i].want), good ? "" : "  <-- UNEXPECTED");
    }
    return ok ? 0 : 1;
}
