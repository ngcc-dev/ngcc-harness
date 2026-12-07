/* kem-26: the Reed-Solomon decoder's first attempt reads gf_exp/gf_log before anything in the
 * process has run gf_init, so the first decoding in a fresh process fails for a received word
 * with exactly max_errors symbol errors.  This parent never calls the code layer or the KEM;
 * every check runs in a forked child, either uninitialised ("cold") or after one encoding
 * ("warm").  Nothing in the submitted sources is changed.
 *   ./w decoder TRIALS : words with exactly t = (n1-k1)/2, (n1-k1)/2 - 1 and 0 symbol errors
 *                        (blocks copied from a second codeword); prints ok/wrong/fail counts
 *   ./w kem IDX...     : key pair from DRBG seed -1, honest kem_enc from seed IDX; kem_dec in a
 *                        cold and in a warm child; prints whether each recovered the key */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "params.h"
#include "nss_hqc_core.h"
#include "code_layer.h"
#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
#define BLK (128u * NSS_HQC_MULT / 8u)

static int wait_child(pid_t p)
{
    int st;
    if (waitpid(p, &st, 0) < 0 || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}
static void seed_for(long i)
{
    unsigned char seed[48];
    for (int j = 0; j < 48; j++) seed[j] = (unsigned char)(j * 7 + (i >> (8 * (j % 4))));
    seed[47] = 0xA5;
    init_random_number(&drng_algorithm, seed, 48);
}
static void warm_up(void)
{
    uint8_t cw[NSS_HQC_NC_BYTES], z[NSS_HQC_MSG_BYTES] = {0};
    nss_hqc_code_encode(cw, z); /* runs gf_init */
}

/* decoder: child computes the word, cold/warm children decode it */
static int decoder(long trials)
{
    unsigned ts[3] = {(NSS_HQC_N1 - NSS_HQC_K1) / 2u, (NSS_HQC_N1 - NSS_HQC_K1) / 2u - 1u, 0u};
    static uint8_t m[NSS_HQC_MSG_BYTES], cw[NSS_HQC_NC_BYTES];
    for (int k = 0; k < 3; k++) {
        long c[2][3] = {{0}};
        for (long i = 0; i < trials; i++) {
            int fd[2];
            if (pipe(fd)) return 2;
            pid_t p = fork();
            if (p == 0) {
                uint8_t m2[NSS_HQC_MSG_BYTES], cw2[NSS_HQC_NC_BYTES];
                unsigned done = 0;
                close(fd[0]);
                srand((unsigned)(1000 * k + i + 1));
                for (unsigned j = 0; j < NSS_HQC_MSG_BYTES; j++) m[j] = (uint8_t)rand(), m2[j] = (uint8_t)rand();
                nss_hqc_code_encode(cw, m);
                nss_hqc_code_encode(cw2, m2);
                for (unsigned b = 0; b < NSS_HQC_N1 && done < ts[k]; b++)
                    if (memcmp(cw + b * BLK, cw2 + b * BLK, BLK)) {
                        memcpy(cw + b * BLK, cw2 + b * BLK, BLK);
                        done++;
                    }
                _exit(write(fd[1], m, sizeof m) != sizeof m || write(fd[1], cw, sizeof cw) != sizeof cw || done != ts[k]);
            }
            close(fd[1]);
            FILE *f = fdopen(fd[0], "rb");
            if (!f || fread(m, 1, sizeof m, f) != sizeof m || fread(cw, 1, sizeof cw, f) != sizeof cw) return 2;
            fclose(f);
            if (wait_child(p) != 0) return 2;
            for (int w = 0; w < 2; w++) {
                p = fork();
                if (p == 0) {
                    uint8_t out[NSS_HQC_MSG_BYTES];
                    if (w) warm_up();
                    int r = nss_hqc_code_decode(out, cw);
                    _exit(r != 0 ? 2 : memcmp(out, m, sizeof out) ? 1 : 0);
                }
                int r = wait_child(p);
                if (r < 0 || r > 2) return 2;
                c[w][r]++;
            }
        }
        printf("decoder t=%u trials=%ld cold: ok=%ld wrong=%ld fail=%ld | warm: ok=%ld wrong=%ld fail=%ld\n", ts[k], trials,
               c[0][0], c[0][1], c[0][2], c[1][0], c[1][1], c[1][2]);
    }
    return 0;
}

static int kem(int argc, char **argv)
{
    unsigned long long PKB = kem_get_pk_len_bytes(), SKB = kem_get_sk_len_bytes(), CTB = kem_get_ct_len_bytes(),
                       SSB = kem_get_ss_len_bytes();
    unsigned char *pk = malloc(PKB), *sk = malloc(SKB), *ct = malloc(CTB), K[64], k[64];
    for (int a = 2; a < argc; a++) {
        long idx = atol(argv[a]);
        int fd[2];
        if (pipe(fd)) return 2;
        pid_t p = fork();
        if (p == 0) { /* helper: key pair and the honest encapsulation */
            unsigned long long x = PKB, y = SKB, c = CTB, s = SSB;
            close(fd[0]);
            seed_for(-1);
            if (kem_keygen(pk, &x, sk, &y)) _exit(3);
            seed_for(idx);
            if (kem_enc(pk, PKB, K, &s, ct, &c)) _exit(3);
            _exit(write(fd[1], sk, SKB) != (ssize_t)SKB || write(fd[1], ct, CTB) != (ssize_t)CTB ||
                  write(fd[1], K, SSB) != (ssize_t)SSB);
        }
        close(fd[1]);
        FILE *f = fdopen(fd[0], "rb");
        if (!f || fread(sk, 1, SKB, f) != SKB || fread(ct, 1, CTB, f) != CTB || fread(K, 1, SSB, f) != SSB) return 2;
        fclose(f);
        if (wait_child(p) != 0) return 2;
        int res[2];
        for (int w = 0; w < 2; w++) {
            p = fork();
            if (p == 0) {
                unsigned long long l = SSB;
                if (w) warm_up();
                int r = kem_dec(sk, SKB, ct, CTB, k, &l);
                _exit(r == 0 && !memcmp(k, K, SSB) ? 0 : 1);
            }
            res[w] = wait_child(p);
        }
        printf("kem idx=%ld cold=%s warm=%s\n", idx, res[0] == 0 ? "ok" : res[0] == 1 ? "wrong" : "error",
               res[1] == 0 ? "ok" : res[1] == 1 ? "wrong" : "error");
    }
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc >= 3 && !strcmp(argv[1], "decoder")) return decoder(atol(argv[2]));
    if (argc >= 3 && !strcmp(argv[1], "kem")) return kem(argc, argv);
    fprintf(stderr, "usage: %s decoder TRIALS | kem IDX...\n", argv[0]);
    return 2;
}
