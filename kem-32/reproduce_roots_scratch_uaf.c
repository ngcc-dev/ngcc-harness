/* kem-32: the optimized root finder keeps its level scratch polynomials after
 * freeing them, so a low-degree ciphertext decapsulated first corrupts the heap.
 *
 * Built by kem-32/reproduce_roots_scratch_uaf.sh against one unmodified QCTM
 * tree and the official api/drng.c; every call goes through the submitted
 * KEM_AlgorithmInstance.c. One key pair is generated, then each scenario runs
 * in a forked child, so every child starts from the same state: a process
 * that holds a key pair and has not decapsulated yet.
 *
 * Tokens of a scenario: h = honest kem_enc + kem_dec (prints whether the keys
 * agree); an integer d = kem_dec of the ciphertext whose first d bits are 1,
 * i.e. the sum of d identity columns of the public matrix (public data only).
 *
 * usage: driver SCENARIO [SCENARIO ...]   (a scenario is a comma-separated
 *        token list such as 40,h) or: driver sweep LO HI (d,h for d=LO..HI)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
static unsigned char *pk, *sk, *ct, *s1, *s2;
static unsigned long long PK, SK, CT, SS;

static int run_child(const char *scen, int quiet)
{
    char buf[256], *save = NULL, *tok;
    int k = 0;
    strncpy(buf, scen, sizeof buf - 1);
    buf[sizeof buf - 1] = 0;
    for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        unsigned long long l1 = SS, l2 = SS, lc = CT;
        k++;
        if (!strcmp(tok, "h")) {
            int re = kem_enc(pk, PK, s1, &l1, ct, &lc);
            int rd = kem_dec(sk, SK, ct, CT, s2, &l2);
            if (!quiet) printf("    call %d honest: kem_enc=%d kem_dec=%d keys agree=%d\n", k, re, rd, !memcmp(s1, s2, SS));
            if (re || rd || memcmp(s1, s2, SS)) return 3;
        } else {
            int d = atoi(tok);
            memset(ct, 0, CT);
            for (int i = 0; i < d; i++) ct[i / 8] |= (unsigned char)(1u << (i % 8));
            int rd = kem_dec(sk, SK, ct, CT, s2, &l2);
            if (!quiet) printf("    call %d crafted d=%d: kem_dec=%d\n", k, d, rd);
        }
        fflush(stdout);
    }
    return 0;
}

/* returns: 0 completed, 3 wrong honest key, 128+sig killed */
static int scenario(const char *scen, int quiet)
{
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        struct rlimit r = {0, 0};
        setrlimit(RLIMIT_CORE, &r);
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);   /* no core dump or crash reporter for the expected crashes */
        _exit(run_child(scen, quiet));
    }
    int st = 0;
    waitpid(p, &st, 0);
    return WIFSIGNALED(st) ? 128 + WTERMSIG(st) : WEXITSTATUS(st);
}

int main(int argc, char **argv)
{
    unsigned char seed[48];
    unsigned long long a, b;
    if (argc < 2) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x5b + 13 * i);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;
    PK = kem_get_pk_len_bytes(); SK = kem_get_sk_len_bytes();
    CT = kem_get_ct_len_bytes(); SS = kem_get_ss_len_bytes();
    pk = malloc(PK); sk = malloc(SK); ct = malloc(CT); s1 = malloc(SS); s2 = malloc(SS);
    a = PK; b = SK;
    if (!pk || !sk || !ct || !s1 || !s2 || kem_keygen(pk, &a, sk, &b) != 0) { puts("keygen failed"); return 2; }
    if (!strcmp(argv[1], "sweep") && argc == 4) {
        int lo = atoi(argv[2]), hi = atoi(argv[3]), killed = 0, wrong = 0, ok = 0;
        for (int d = lo; d <= hi; d++) {
            char s[32];
            snprintf(s, sizeof s, "%d,h", d);
            int r = scenario(s, 1);
            if (r >= 128) killed++; else if (r) wrong++; else ok++;
        }
        printf("SWEEP d=%d..%d then one honest round trip: killed=%d wrong_key=%d completed=%d\n", lo, hi, killed, wrong, ok);
        return 0;
    }
    for (int i = 1; i < argc; i++) {
        printf("SCENARIO %s\n", argv[i]);
        int r = scenario(argv[i], 0);
        if (r >= 128) printf("RESULT %s: killed by signal %d (%s)\n", argv[i], r - 128, strsignal(r - 128));
        else printf("RESULT %s: %s\n", argv[i], r ? "honest key mismatch" : "completed");
    }
    return 0;
}
