/* sign-26-10 SQIsign2D-push1/2: Algorithm 28 lines 11-14 choose the wrong generator for the 2^nrsp step.
 * reproduce_kernel_rule.sh links this driver twice: with the submitted sign.c (drvS) and with a copy in which
 * only the generator rule at sign.c:1092 follows Algorithm 28 lines 11-14 (drvP).
 *   drv gen <seed> <nsig> <file> <limit>  one key per process (drvS), then nsig honest signatures through the ICCS
 *                                 API, each within <limit> seconds; each record (pk, signature, message) is appended
 *                                 and flushed when it exists
 *   drv ver <file> <limit>        every record is verified through sig_verify in a child process forked from a
 *                                 parent that runs no verification, for the signed message and for a copy with
 *                                 one bit changed; prints one V line per record
 * The matrix M_rsp is read from the decoded signature. The verifier applies it as P_chl = M[0][0] P + M[1][0] Q
 * (id2iso.c matrix_application_even_basis), so P_chl has full order unless M[0][0] and M[1][0] are both even. */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sqisigndim2.h>
#include "drng.h"
DRNG_ctx drng_algorithm;
int sig_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int sig_sign(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
int sig_verify(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long);
#define ML 16

static void seed_drbg(int seedv) {   /* fixed seeds, so every run signs the same messages with the same keys */
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(31 * i + seedv);
    for (int k = 0; k < 3; k++) seed[45 + k] ^= (unsigned char)(seedv >> (8 * (k + 1)));
    init_random_number(&drng_algorithm, seed, 48);
}

static int child(unsigned char *pk, unsigned char *sn, unsigned char *m, int limit) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        int dn = open("/dev/null", O_WRONLY); dup2(dn, 1);   /* the library prints timing lines */
        alarm(limit);
        _exit(sig_verify(pk, PUBLICKEY_BYTES, sn, SIGNATURE_LEN, m, ML) == 0 ? 0 : 1);
    }
    int st; waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 2;                  /* 0 accept, 1 reject, 2 crash or timeout */
}

int main(int argc, char **argv) {
    if (argc >= 6 && !strcmp(argv[1], "gen")) {
        int seedv = atoi(argv[2]), ns = atoi(argv[3]), limit = atoi(argv[5]);
        seed_drbg(seedv);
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
            fwrite(pk, 1, sizeof pk, f); fwrite(sn, 1, sizeof sn, f); fwrite(m, 1, ML, f); fflush(f);
        }
        fclose(f);
        return 0;
    }
    if (argc >= 4 && !strcmp(argv[1], "ver")) {
        FILE *f = fopen(argv[2], "rb"); if (!f) return 2;
        int limit = atoi(argv[3]);
        unsigned char pk[PUBLICKEY_BYTES], sn[SIGNATURE_LEN], m[ML], m2[ML];
        static const char *vs[] = { "accept", "reject", "crash" };
        for (int n = 0; fread(pk, 1, sizeof pk, f) == sizeof pk && fread(sn, 1, sizeof sn, f) == sizeof sn &&
                        fread(m, 1, ML, f) == ML; n++) {
            signature_t st; secret_sig_init(&st); signature_decode(&st, sn);
            int nrsp = st.nrsp;
            int m00 = ibz_get(&st.mat_sigma_phichall[0][0]) & 1, m01 = ibz_get(&st.mat_sigma_phichall[0][1]) & 1;
            int m10 = ibz_get(&st.mat_sigma_phichall[1][0]) & 1;
            secret_sig_finalize(&st);
            char code = (!m00 && !m10) ? 'Q' : 'P';               /* sign.c:1092 */
            char alg28 = (m00 && m01) ? 'Q' : 'P';                /* Algorithm 28 lines 11-14 */
            int r = child(pk, sn, m, limit);
            memcpy(m2, m, ML); m2[ML - 1] ^= 1;
            int c = child(pk, sn, m2, limit);
            printf("V %d nrsp=%d M00,M01,M10_mod2=%d%d%d generator_code=%c generator_alg28=%c verify=%s changed_message=%s\n",
                   n, nrsp, m00, m01, m10, nrsp ? code : '-', nrsp ? alg28 : '-', vs[r], vs[c]);
            fflush(stdout);
        }
        return 0;
    }
    return 2;
}
