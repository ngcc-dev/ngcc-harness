/* sign-26-11 SQIsign2D-push1/2: honest signing dies with SIGFPE, or never returns, for some signatures.
 * reproduce_signing_sigfpe.sh links this driver with the submitted sources (drv) and with a copy of sign.c that only
 * adds prints to stderr (drvI): per signature the response degree, nrsp, v and the sign of q_aux, and whether
 * sample_response fell back to the LLL vector; and the result of represent_integer in composed_rand_isog_faster.
 * The copy draws no extra randomness, so it follows the same path as drv for the same seed.
 *   drv <seed> <nsig> <limit> <verify>   one key per process (fixed seed), then up to nsig honest signatures
 *                                        through the ICCS API, each within <limit> seconds (alarm); with verify=1
 *                                        each signature is also checked with sig_verify. Prints "B <i>" before and
 *                                        "S <i> nrsp=.. verify=.." after signature i to stderr; the exit status is
 *                                        the shell's 128 + signal when the process is killed. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "drng.h"
DRNG_ctx drng_algorithm;
unsigned long long sig_get_pk_len_bytes(void), sig_get_sk_len_bytes(void), sig_get_sn_len_bytes(void);
int sig_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int sig_sign(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
int sig_verify(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long);

int main(int argc, char **argv) {
    if (argc < 5) return 2;
    int seedv = atoi(argv[1]), ns = atoi(argv[2]), limit = atoi(argv[3]), ver = atoi(argv[4]);
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(31 * i + seedv);
    for (int k = 0; k < 3; k++) seed[45 + k] ^= (unsigned char)(seedv >> (8 * (k + 1)));
    init_random_number(&drng_algorithm, seed, 48);
    unsigned long long PL = sig_get_pk_len_bytes(), SL = sig_get_sk_len_bytes(), NL = sig_get_sn_len_bytes(), a = PL, b = SL;
    unsigned char *pk = malloc(PL), *sk = malloc(SL), *sn = malloc(NL), m[16];
    int dn = open("/dev/null", O_WRONLY); dup2(dn, 1);       /* the library prints timing lines */
    setvbuf(stderr, NULL, _IONBF, 0);
    alarm(4 * limit);
    if (sig_keygen(pk, &a, sk, &b)) { fprintf(stderr, "keygen failed\n"); return 3; }
    for (int s = 0; s < ns; s++) {
        memset(m, 0, 16); m[1] = (unsigned char)s; m[2] = (unsigned char)seedv; m[3] = (unsigned char)(seedv >> 8);
        unsigned long long l = NL;
        fprintf(stderr, "B %d\n", s);
        alarm(limit);
        int r = sig_sign(sk, SL, m, 16, sn, &l);
        alarm(0);
        if (r) { fprintf(stderr, "S %d sign returned %d\n", s, r); return 4; }
        int v = ver ? sig_verify(pk, PL, sn, l, m, 16) : 0;
        fprintf(stderr, "S %d nrsp=%d verify=%s\n", s, sn[NL - 2], ver ? (v == 0 ? "accept" : "reject") : "-");
    }
    return 0;
}
