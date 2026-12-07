/* kem-19: a failed allocation in the lazy BCH initialisation makes kem_enc return success
 * with a ciphertext whose BCH parity is zero, which the recipient decapsulates to another key.
 * The first calloc inside the first init_bch call (bch_codec.c, the bch_control structure)
 * returns NULL when FAIL=1 (-Wl,--wrap=calloc,--wrap=init_bch); nothing else is changed.
 * Sender and recipients run in separate processes; one recipient initialises its own BCH
 * context first.  Usage: ./w FAIL TRIALS
 * prints: enc_rc0=<n> recipient_wrong=<n> warm_recipient_wrong=<n> trials=<n> */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
struct bch_control;
DRNG_ctx drng_algorithm;
static int fail, armed, in_init;
void *__real_calloc(size_t, size_t);
void *__wrap_calloc(size_t n, size_t sz)
{
    if (in_init && armed) {
        armed = 0;
        return NULL;
    }
    return __real_calloc(n, sz);
}
struct bch_control *__real_init_bch(int, int, unsigned int);
struct bch_control *__wrap_init_bch(int m, int t, unsigned int p)
{
    in_init = 1;
    struct bch_control *r = __real_init_bch(m, t, p);
    in_init = 0;
    return r;
}
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    fail = atoi(argv[1]);
    long trials = atol(argv[2]), rc0 = 0, wrong = 0, wrong_warm = 0;
    unsigned long long PKB = kem_get_pk_len_bytes(), SKB = kem_get_sk_len_bytes(), CTB = kem_get_ct_len_bytes(),
                       SSB = kem_get_ss_len_bytes();
    unsigned char *pk = malloc(PKB), *sk = malloc(SKB), *ct = malloc(CTB), K[256], k[256];
    for (long i = 0; i < trials; i++) {
        int fd[2];
        if (pipe(fd)) return 2;
        pid_t p = fork();
        if (p == 0) { /* sender process: key pair, then kem_enc (the first BCH use in this process) */
            unsigned char s[48];
            unsigned long long a = PKB, b = SKB, c = CTB, l = SSB;
            close(fd[0]);
            for (int j = 0; j < 48; j++) s[j] = (unsigned char)(j + 37 * i);
            init_random_number(&drng_algorithm, s, 48);
            if (kem_keygen(pk, &a, sk, &b)) _exit(3);
            armed = fail;
            int r = kem_enc(pk, PKB, K, &l, ct, &c);
            if (write(fd[1], &r, sizeof r) != sizeof r || write(fd[1], sk, SKB) != (ssize_t)SKB ||
                write(fd[1], ct, CTB) != (ssize_t)CTB || write(fd[1], K, SSB) != (ssize_t)SSB)
                _exit(4);
            _exit(0);
        }
        close(fd[1]);
        int r = -99;
        FILE *f = fdopen(fd[0], "rb");
        if (!f || fread(&r, sizeof r, 1, f) != 1 || fread(sk, 1, SKB, f) != SKB || fread(ct, 1, CTB, f) != CTB ||
            fread(K, 1, SSB, f) != SSB)
            return 2;
        fclose(f);
        int st;
        waitpid(p, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st)) return 2;
        rc0 += r == 0;
        /* recipients: separate processes (this parent never calls the KEM, so every child
         * starts uninitialised); the second one first initialises its BCH context */
        for (int warm = 0; warm < 2; warm++) {
            p = fork();
            if (p == 0) {
                unsigned long long l = SSB;
                if (warm) {
                    unsigned char *pk2 = malloc(PKB), *sk2 = malloc(SKB), *ct2 = malloc(CTB), K2[256];
                    unsigned long long a = PKB, b = SKB, c = CTB, l2 = SSB;
                    if (kem_keygen(pk2, &a, sk2, &b) || kem_enc(pk2, PKB, K2, &l2, ct2, &c)) _exit(3);
                }
                int x = kem_dec(sk, SKB, ct, CTB, k, &l);
                _exit(x != 0 || memcmp(k, K, SSB) != 0);
            }
            waitpid(p, &st, 0);
            if (!WIFEXITED(st) || WEXITSTATUS(st) > 1) return 2;
            if (warm) wrong_warm += WEXITSTATUS(st); else wrong += WEXITSTATUS(st);
        }
    }
    printf("enc_rc0=%ld recipient_wrong=%ld warm_recipient_wrong=%ld trials=%ld\n", rc0, wrong, wrong_warm, trials);
    return 0;
}
