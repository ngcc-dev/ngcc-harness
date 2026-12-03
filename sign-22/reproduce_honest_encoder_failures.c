/* sign-22-5: honest Rhyme signing and verification with one key. Each signature
 * runs in a child process, so a crash is counted rather than fatal. The
 * instrumented build (encoding.c copy that increments *ngcc_overrun when a z1
 * symbol index reaches the table size) reports, per outcome, how many
 * signatures hit that index; the unmodified build never touches the counter. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
volatile int *ngcc_overrun;

int main(int argc, char **argv)
{
    int T = argc > 1 ? atoi(argv[1]) : 100, n[4] = {0}, ov[4] = {0};
    unsigned long long pkl = sig_get_pk_len_bytes(), skl = sig_get_sk_len_bytes(), snl;
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *sn = malloc(sig_get_sn_len_bytes()), m[32];
    unsigned char seed[48];
    ngcc_overrun = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (ngcc_overrun == MAP_FAILED || !pk || !sk || !sn) return 2;
    memset(seed, 0x42, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    if (sig_keygen(pk, &pkl, sk, &skl)) { puts("keygen failed"); return 2; }
    for (int t = 0; t < T; t++) {
        seed[47] = (unsigned char)(t + 1); seed[46] = (unsigned char)((t + 1) >> 8);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        memset(m, 0, sizeof m);
        m[0] = (unsigned char)t; m[1] = (unsigned char)(t >> 8);
        *ngcc_overrun = 0;
        fflush(stdout);
        pid_t c = fork();
        if (c == 0) {
            if (sig_sign(sk, skl, m, sizeof m, sn, &snl)) _exit(3);
            _exit(sig_verify(pk, pkl, sn, snl, m, sizeof m) == 0 ? 0 : 1);
        }
        int st;
        waitpid(c, &st, 0);
        int k = WIFSIGNALED(st) ? 2 : WEXITSTATUS(st) == 0 ? 0 : WEXITSTATUS(st) == 1 ? 1 : 3;
        n[k]++;
        if (*ngcc_overrun) ov[k]++;
    }
    printf("%d signatures: %d verified, %d rejected, %d crashed, %d sign errors; past-table index in %d/%d/%d\n",
           T, n[0], n[1], n[2], n[3], ov[0], ov[1], ov[2]);
    return 0;
}
