/* sign-26-9 SQIsign2D-push1/2: the verifier omits Algorithm 28's condition (a), K3' != O (lines 9, 15, 20, 22).
 * reproduce_condition_a.sh links this driver twice: with the submitted sign.c (drvS) and with a copy of it in which
 * protocols_verif also computes K3 (line 9), pushes it through the 2^nrsp step (line 15) and through the
 * (2,2)-chain (line 20), and requires its image to be nonzero (line 22) (drvA). That copy sets ngcc_k3_order3 and
 * ngcc_k3_image_zero, defined here; in drvS they stay -1.
 *   drv gen <seed> <nsig> <file> <limit>  one key per process, then nsig honest signatures through the ICCS API
 *   drv e0 <id> <m> <v> <file>            a transcript for the statement Epk = E0 with commitment Ecom = E0 and
 *                                         response phi_chl o [m] (odd degree 3^e2 m^2, nrsp = 0); size_d = e_rsp + v
 *   drv ver <file> <limit>                every record is verified through sig_verify in a child process forked
 *                                         from a parent that runs no verification, for the signed message and for
 *                                         a copy with one bit changed; prints one V line per record
 * End(E0) is public, so anyone can make the E0 transcripts: they are not forgeries under an honest key. They show
 * that the submitted verifier accepts transcripts that violate condition (a), which Section 4.5 and the proof of
 * Theorem 3 rely on. For phi_rsp = phi_chl o [m] the composite dual(phi_rsp) o phi_chl = [3^e2 m] kills Epk[3], so
 * K3' = dual(phi_rsp)(K3) = O.
 * The auxiliary isogeny E0 -> Eaux of degree q_aux = 2^size_d - q_rsp is built as composed_rand_isog does
 * (sign.c:121-287): alpha in O0 of norm q_aux q' 3^e2 with q' = 2^size_d - q_aux, phi3 the 3^e2-isogeny with
 * kernel from conj(alpha), and the Kani (2^size_d, 2^size_d)-isogeny that splits [3^-e2] phi3 o alpha; its
 * E0-component of degree q_aux (found by the Weil pairing) is phi_aux. The tuple (Eaux, M, chl, nrsp = 0, v) is then
 * assembled as protocols_sign does (sign.c:940-975). */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sqisigndim2.h>
#include <curve_extras.h>
#include <tools.h>
#include <biextension.h>
#include "drng.h"
DRNG_ctx drng_algorithm;
int ngcc_k3_order3 = -1, ngcc_k3_image_zero = -1;
int sig_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int sig_sign(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
int sig_verify(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long);
void hash_to_challenge(ibz_vec_2_t *scalars, const ec_curve_t *curve, const unsigned char *message, const public_key_t *pk, size_t length);
#define ML 16
#define XE2 TORSION_PLUS_EVEN_POWER
#define XE3 TORSION_PLUS_ODD_POWERS[0]

static void seed_drbg(int seedv, int mult) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(mult * i + seedv);
    for (int k = 0; k < 3; k++) seed[45 + k] ^= (unsigned char)(seedv >> (8 * (k + 1)));
    init_random_number(&drng_algorithm, seed, 48);
}

static void put(FILE *f, const unsigned char *pk, const unsigned char *sn, const unsigned char *m) {
    fwrite(pk, 1, PUBLICKEY_BYTES, f); fwrite(sn, 1, SIGNATURE_LEN, f); fwrite(m, 1, ML, f); fflush(f);
}

/* 0 accept, 1 reject, 2 crash or timeout; *fl = (k3_order3, k3_image_zero) as reported by the child */
static int child(unsigned char *pk, unsigned char *sn, unsigned char *m, int limit, int fl[2]) {
    int pfd[2]; if (pipe(pfd)) return 3;
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        close(pfd[0]);
        int dn = open("/dev/null", O_WRONLY); dup2(dn, 1);   /* the library prints timing lines */
        alarm(limit);
        int ok = sig_verify(pk, PUBLICKEY_BYTES, sn, SIGNATURE_LEN, m, ML) == 0;
        int f[2] = { ngcc_k3_order3, ngcc_k3_image_zero };
        if (write(pfd[1], f, sizeof f) != sizeof f) _exit(4);
        _exit(ok ? 0 : 1);
    }
    close(pfd[1]);
    int st; waitpid(p, &st, 0);
    fl[0] = fl[1] = -2;
    if (read(pfd[0], fl, 2 * sizeof(int)) != 2 * sizeof(int)) fl[0] = fl[1] = -2;
    close(pfd[0]);
    return WIFEXITED(st) ? (WEXITSTATUS(st) <= 1 ? WEXITSTATUS(st) : 2) : 2;
}

static int e0_transcript(int mid, int msc, int v, const char *out) {
    seed_drbg(mid, 7);
    unsigned char m[ML] = { 0 }; m[0] = 'E'; m[1] = '0'; m[2] = (unsigned char)mid;
    int size_d = SQISIGN_response_length + v, f = size_d + 2;
    public_key_t pk; unsigned char pkb[PUBLICKEY_BYTES];
    public_key_init(&pk);
    ec_curve_t E0 = CURVE_E0;
    copy_curve(&pk.curve, &CURVE_E0);
    public_key_encode(pkb, &pk); public_key_decode(&pk, pkb);

    /* challenge for the commitment Ecom = E0 */
    ibz_vec_2_t chl; ibz_vec_2_init(&chl);
    hash_to_challenge(&chl, &E0, m, &pk, ML);

    ibz_t qrsp, qaux, two_f, tmp, t3; ibz_init(&qrsp); ibz_init(&qaux); ibz_init(&two_f); ibz_init(&tmp); ibz_init(&t3);
    ibz_set(&tmp, msc); ibz_mul(&qrsp, &tmp, &tmp); ibz_mul(&qrsp, &qrsp, &TORSION_PLUS_3POWER);
    ibz_pow(&qaux, &ibz_const_two, size_d); ibz_sub(&qaux, &qaux, &qrsp);
    if (ibz_cmp(&qaux, &ibz_const_zero) <= 0) { fprintf(stderr, "q_rsp too large\n"); return 2; }
    ibz_pow(&two_f, &ibz_const_two, f);

    /* phi_chl : Epk -> Echl evaluated on [m] BASIS_EVEN, i.e. phi_rsp = phi_chl o [m] on the 2-power torsion */
    ec_basis_t bas3; ec_point_t ker, L[3]; ec_curve_t Echl; ec_isog_odd_t iso;
    ec_curve_to_basis_3(&bas3, &pk.curve);
    ec_biscalar_mul_ibz(&ker, &pk.curve, &chl[0], &chl[1], &bas3, XE3);
    isog_init_three(&iso, &pk.curve, &ker, XE3);
    ibz_set(&tmp, msc);
    ec_mul_ibz(&L[0], &pk.curve, &tmp, &BASIS_EVEN.P); ec_mul_ibz(&L[1], &pk.curve, &tmp, &BASIS_EVEN.Q);
    ec_mul_ibz(&L[2], &pk.curve, &tmp, &BASIS_EVEN.PmQ);
    ec_eval_three(&Echl, &iso, L, 3);
    ec_basis_t resp_two; copy_point(&resp_two.P, &L[0]); copy_point(&resp_two.Q, &L[1]); copy_point(&resp_two.PmQ, &L[2]);

    /* phi_aux : E0 -> Eaux of degree q_aux */
    ec_curve_t Eaux; ec_basis_t bax; int found = 0, tries = 0;
    ibz_t nn, qp, inv; ibz_init(&nn); ibz_init(&qp); ibz_init(&inv);
    ibz_pow(&qp, &ibz_const_two, size_d); ibz_sub(&qp, &qp, &qaux);
    fp2_t w0, w1, w2, wt; ec_point_t AC, A24;
    while (!found && tries < 50) {
        tries++;
        quat_alg_elem_t alpha, alphac; quat_alg_elem_init(&alpha); quat_alg_elem_init(&alphac);
        ibz_mul(&nn, &qaux, &qp); ibz_mul(&nn, &nn, &TORSION_PLUS_3POWER); ibz_copy(&tmp, &nn);
        if (!represent_integer(&alpha, &tmp, &QUATALG_PINFTY) || ibz_cmp(&tmp, &nn) != 0) continue;
        ec_isog_odd_t iso3; ibz_vec_2_t dl; ibz_vec_2_init(&dl);
        quat_alg_conj(&alphac, &alpha);
        quat_to_isog_power_of_three(&iso3, &dl, &alphac);
        ibz_mat_2x2_t ma; ibz_mat_2x2_init(&ma); matrix_of_endomorphism_even(&ma, &alpha);
        ec_basis_t b2 = BASIS_EVEN; matrix_application_even_basis_basic(&b2, &CURVE_E0, &ma);
        ec_point_t LL[3]; copy_point(&LL[0], &b2.P); copy_point(&LL[1], &b2.Q); copy_point(&LL[2], &b2.PmQ);
        ec_curve_t E0dd; ec_eval_three(&E0dd, &iso3, LL, 3);
        theta_couple_curve_t EE; copy_curve(&EE.E1, &E0); copy_curve(&EE.E2, &E0dd);
        theta_couple_point_t T1, T2, T1m2;
        copy_point(&T1.P1, &BASIS_EVEN.P); copy_point(&T2.P1, &BASIS_EVEN.Q); copy_point(&T1m2.P1, &BASIS_EVEN.PmQ);
        ibz_invmod(&inv, &TORSION_PLUS_3POWER, &TORSION_PLUS_2POWER);
        ec_mul_ibz(&T1.P2, &E0dd, &inv, &LL[0]); ec_mul_ibz(&T2.P2, &E0dd, &inv, &LL[1]); ec_mul_ibz(&T1m2.P2, &E0dd, &inv, &LL[2]);
        ec_dbl_iter(&T1.P1, XE2 - f, &E0, &T1.P1); ec_dbl_iter(&T2.P1, XE2 - f, &E0, &T2.P1); ec_dbl_iter(&T1m2.P1, XE2 - f, &E0, &T1m2.P1);
        ec_dbl_iter(&T1.P2, XE2 - f, &E0dd, &T1.P2); ec_dbl_iter(&T2.P2, XE2 - f, &E0dd, &T2.P2); ec_dbl_iter(&T1m2.P2, XE2 - f, &E0dd, &T1m2.P2);
        ibz_invmod(&inv, &qp, &two_f);
        ec_mul_ibz(&T1.P2, &E0dd, &inv, &T1.P2); ec_mul_ibz(&T2.P2, &E0dd, &inv, &T2.P2); ec_mul_ibz(&T1m2.P2, &E0dd, &inv, &T1m2.P2);
        theta_couple_point_t S[3], V[3];
        copy_point(&S[0].P1, &T1.P1); copy_point(&S[1].P1, &T2.P1); copy_point(&S[2].P1, &T1m2.P1);
        theta_chain_t F;
        theta_chain_comput_balanced(&F, size_d, &EE, &T1, &T2, &T1m2);
        for (int i = 0; i < 3; i++) { ec_set_zero(&S[i].P2); theta_chain_eval_special_case(&V[i], &F, &S[i], &EE); }
        /* the component of degree q_aux satisfies e(phi P, phi Q) = e(P, Q)^q_aux at order 2^(size_d+2) */
        copy_point(&AC, &CURVE_E0_A24); A24_from_AC(&A24, &AC); weil(&w0, f, &S[0].P1, &S[1].P1, &S[2].P1, &A24);
        digit_t dq[NWORDS_ORDER] = { 0 }; ibz_mod(&tmp, &qaux, &two_f); ibz_to_digit_array(dq, &tmp);
        fp2_pow_vartime(&wt, &w0, dq, NWORDS_ORDER);
        fp2_copy(&AC.x, &F.codomain.E1.A); fp2_copy(&AC.z, &F.codomain.E1.C); A24_from_AC(&A24, &AC); weil(&w1, f, &V[0].P1, &V[1].P1, &V[2].P1, &A24);
        fp2_copy(&AC.x, &F.codomain.E2.A); fp2_copy(&AC.z, &F.codomain.E2.C); A24_from_AC(&A24, &AC); weil(&w2, f, &V[0].P2, &V[1].P2, &V[2].P2, &A24);
        if (fp2_is_equal(&w1, &wt)) { copy_curve(&Eaux, &F.codomain.E1); copy_point(&bax.P, &V[0].P1); copy_point(&bax.Q, &V[1].P1); copy_point(&bax.PmQ, &V[2].P1); found = 1; }
        else if (fp2_is_equal(&w2, &wt)) { copy_curve(&Eaux, &F.codomain.E2); copy_point(&bax.P, &V[0].P2); copy_point(&bax.Q, &V[1].P2); copy_point(&bax.PmQ, &V[2].P2); found = 1; }
    }
    if (!found) { fprintf(stderr, "aux construction failed after %d tries\n", tries); return 3; }
    ec_normalize_curve(&Eaux);

    /* assemble as protocols_sign does */
    ibz_mat_2x2_t Maux, Mchl; ibz_mat_2x2_init(&Maux); ibz_mat_2x2_init(&Mchl);
    ec_basis_t can_aux, can_chl;
    ec_curve_to_basis_2(&can_aux, &Eaux, XE2);
    ec_dbl_iter(&can_aux.P, XE2 - f, &Eaux, &can_aux.P); ec_dbl_iter(&can_aux.Q, XE2 - f, &Eaux, &can_aux.Q); ec_dbl_iter(&can_aux.PmQ, XE2 - f, &Eaux, &can_aux.PmQ);
    change_of_basis_matrix_two(&Maux, &can_aux, &bax, &Eaux, f);
    ec_curve_to_basis_2(&can_chl, &Echl, XE2);
    ec_dbl_iter(&can_chl.P, XE2 - f, &Echl, &can_chl.P); ec_dbl_iter(&can_chl.Q, XE2 - f, &Echl, &can_chl.Q); ec_dbl_iter(&can_chl.PmQ, XE2 - f, &Echl, &can_chl.PmQ);
    ec_dbl_iter(&resp_two.P, XE2 - f, &Echl, &resp_two.P); ec_dbl_iter(&resp_two.Q, XE2 - f, &Echl, &resp_two.Q); ec_dbl_iter(&resp_two.PmQ, XE2 - f, &Echl, &resp_two.PmQ);
    change_of_basis_matrix_two(&Mchl, &resp_two, &can_chl, &Echl, f);
    ibz_2x2_mul_mod(&Mchl, &Mchl, &Maux, &two_f);
    ibz_invmod(&tmp, &qaux, &two_f); ibz_mul(&tmp, &tmp, &qrsp); ibz_mod(&tmp, &tmp, &two_f);
    for (int i = 0; i < 2; i++) for (int j = 0; j < 2; j++) { ibz_mul(&Mchl[i][j], &Mchl[i][j], &tmp); ibz_mod(&Mchl[i][j], &Mchl[i][j], &two_f); }

    signature_t sig; secret_sig_init(&sig);
    copy_curve(&sig.E_aux, &Eaux); ibz_mat_2x2_copy(&sig.mat_sigma_phichall, &Mchl);
    sig.nrsp = 0; sig.size_d = size_d; ibz_copy(&sig.chl, &chl[1]);
    unsigned char sb[SIGNATURE_LEN]; signature_encode(sb, &sig);
    FILE *o = fopen(out, "ab"); if (!o) return 2;
    put(o, pkb, sb, m); fclose(o);
    fprintf(stderr, "E0 transcript %d: q_rsp = 3^%d * %d, log2 q_aux = %d bits, size_d = %d, aux tries = %d\n",
            mid, (int)XE3, msc * msc, ibz_bitsize(&qaux), size_d, tries);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 6 && !strcmp(argv[1], "gen")) {
        int seedv = atoi(argv[2]), ns = atoi(argv[3]), limit = atoi(argv[5]);
        seed_drbg(seedv, 31);
        unsigned char pk[PUBLICKEY_BYTES], sk[SECRETKEY_BYTES], sn[SIGNATURE_LEN], m[ML];
        unsigned long long a = sizeof pk, b = sizeof sk;
        int dn = open("/dev/null", O_WRONLY); dup2(dn, 1);
        alarm(4 * limit);
        if (sig_keygen(pk, &a, sk, &b)) return 3;
        FILE *f = fopen(argv[4], "ab"); if (!f) return 2;
        for (int s = 0; s < ns; s++) {
            memset(m, 0, ML); m[1] = (unsigned char)s; m[2] = (unsigned char)seedv; m[3] = (unsigned char)(seedv >> 8);
            unsigned long long l = sizeof sn;
            alarm(limit);
            if (sig_sign(sk, sizeof sk, m, ML, sn, &l) || l != SIGNATURE_LEN) return 4;
            put(f, pk, sn, m);
        }
        fclose(f);
        return 0;
    }
    if (argc >= 6 && !strcmp(argv[1], "e0")) {
        int dn = open("/dev/null", O_WRONLY); dup2(dn, 1);
        return e0_transcript(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]), argv[5]);
    }
    if (argc >= 4 && !strcmp(argv[1], "ver")) {
        FILE *f = fopen(argv[2], "rb"); if (!f) return 2;
        int limit = atoi(argv[3]);
        unsigned char pk[PUBLICKEY_BYTES], sn[SIGNATURE_LEN], m[ML], m2[ML];
        static const char *vs[] = { "accept", "reject", "crash" };
        for (int n = 0; fread(pk, 1, sizeof pk, f) == sizeof pk && fread(sn, 1, sizeof sn, f) == sizeof sn &&
                        fread(m, 1, ML, f) == ML; n++) {
            int fa[2], fc[2];
            int r = child(pk, sn, m, limit, fa);
            memcpy(m2, m, ML); m2[ML - 1] ^= 1;
            int c = child(pk, sn, m2, limit, fc);
            printf("V %d nrsp=%d verify=%s K3_order3=%d K3prime_is_O=%d changed_message=%s\n",
                   n, sn[SIGNATURE_LEN - 2], vs[r], fa[0], fa[1], vs[c]);
            fflush(stdout);
        }
        return 0;
    }
    return 2;
}
