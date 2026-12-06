/* sign-26 SQIsign2D-push: the unchecked nrsp signature byte sets the verifier's chain length.
 * signature_decode copies nrsp and size_d - SQISIGN_response_length from the last two signature bytes
 * (sqisign.c:375-376) and protocols_verif passes size_d - nrsp to theta_chain_comput_balanced
 * (sign.c:1124-1125), which sizes its stack arrays and its recursion with it (theta_isogenies.c:1631-1708).
 * The driver generates one key and one honest signature through the ICCS API, then verifies the honest
 * signature, the same signature on a changed message, and copies in which only the nrsp byte is changed so
 * that the chain length n = size_d - nrsp is 3 (control), 2, 1, 0 and -1. Each verification runs in its own
 * child process with an alarm of T seconds; the children run in parallel.
 * usage: drv L T            L = SQISIGN_response_length (128 at Level 1, 188 at Level 2)
 *        drv L T n          verify the copy with chain length n in this process (for ASan and gdb)  */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "drng.h"
DRNG_ctx drng_algorithm;
unsigned long long sig_get_pk_len_bytes(void), sig_get_sk_len_bytes(void), sig_get_sn_len_bytes(void);
int sig_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int sig_sign(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
int sig_verify(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long);
static unsigned char *pk, *sig, m[32] = "own key, own message";
static unsigned long long PL, NL;
#define MAXC 16
static pid_t pids[MAXC]; static char labels[MAXC][48]; static int nc;
static void start(const char *label, const unsigned char *s, int msgflip, int T) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        int dn = open("/dev/null", O_WRONLY); dup2(dn, 1);   /* the library prints timing lines */
        unsigned char *s2 = malloc(NL), mm[32];
        memcpy(s2, s, NL); memcpy(mm, m, sizeof mm); mm[0] ^= (unsigned char)msgflip;
        alarm((unsigned)T);
        int r = sig_verify(pk, PL, s2, NL, mm, sizeof mm);
        _exit(r == 0 ? 0 : 1);
    }
    pids[nc] = p; snprintf(labels[nc], sizeof labels[nc], "%s", label); nc++;
}
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    int L = atoi(argv[1]), T = atoi(argv[2]);
    unsigned long long SL = sig_get_sk_len_bytes(), a, b;
    PL = sig_get_pk_len_bytes(); NL = sig_get_sn_len_bytes();
    pk = malloc(PL); sig = malloc(NL);
    unsigned char *sk = malloc(SL), *s2 = malloc(NL), seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(17 * i + 3);
    init_random_number(&drng_algorithm, seed, 48);
    unsigned long long n = NL;
    fflush(stdout);
    int keep = dup(1), dn = open("/dev/null", O_WRONLY); dup2(dn, 1);
    int kg = sig_keygen(pk, &a, sk, &b), sg = sig_sign(sk, SL, m, sizeof m, sig, &n);
    fflush(stdout); dup2(keep, 1);
    if (kg || sg) { printf("R keygen/sign failed %d %d\n", kg, sg); return 2; }
    int Lv = L + sig[NL - 1];                                  /* size_d = L + v */
    printf("R sizes pk=%llu sig=%llu honest nrsp=%d v=%d chain length n=%d\n", PL, NL, sig[NL - 2], sig[NL - 1], Lv - sig[NL - 2]);
    if (argc > 3) {                                            /* direct mode */
        int d = atoi(argv[3]);
        memcpy(s2, sig, NL); s2[NL - 2] = (unsigned char)(Lv - d);
        printf("R direct nrsp=%d n=%d\n", Lv - d, d); fflush(stdout);
        dup2(dn, 1);
        int r = sig_verify(pk, PL, s2, NL, m, sizeof m);
        dup2(keep, 1); printf("R direct verify returned %d\n", r);
        return 0;
    }
    start("honest", sig, 0, T);
    start("honest-changed-message", sig, 1, T);
    for (int d = 3; d >= -1; d--) {
        int v = Lv - d; if (v < 0 || v > 255) continue;
        char lab[48]; snprintf(lab, sizeof lab, "nrsp=%d(n=%d)", v, d);
        memcpy(s2, sig, NL); s2[NL - 2] = (unsigned char)v; start(lab, s2, 0, T);
    }
    for (int i = 0; i < nc; i++) {
        int st; waitpid(pids[i], &st, 0);
        if (WIFEXITED(st)) printf("R %s verify=%s\n", labels[i], WEXITSTATUS(st) == 0 ? "accept" : "reject");
        else if (WTERMSIG(st) == SIGALRM) printf("R %s no-verdict-after-%ds\n", labels[i], T);
        else printf("R %s killed-by-signal-%d\n", labels[i], WTERMSIG(st));
    }
    return 0;
}
