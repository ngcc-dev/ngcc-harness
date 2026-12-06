/* sign-11-10: sig_verify and sig_sign discard pk_len_bytes and sk_len_bytes.
 * Run under AddressSanitizer. Keys live in heap buffers of exactly the length
 * passed to the API. Controls in the parent process: sig_keygen, sig_sign with
 * the full secret key and sig_verify with the full public key must run cleanly
 * and verify. Then one child per case passes a copy one byte short, declared at
 * that length: "pk" calls sig_verify, "sk" calls sig_sign. Each child's
 * AddressSanitizer report (if any) goes to stderr; the parent prints how each
 * child ended. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
int main(void)
{
    unsigned long long pkl = sig_get_pk_len_bytes(), skl = sig_get_sk_len_bytes(), snl = sig_get_sn_len_bytes();
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *sn = malloc(snl), m[32] = {1};
    unsigned long long a = pkl, b = skl, l = snl;
    uint8_t seed[48] = {5};
    init_random_number(&drng_algorithm, seed, 48);
    if (!pk || !sk || !sn || sig_keygen(pk, &a, sk, &b) != 0) { puts("keygen failed"); return 2; }
    int rs = sig_sign(sk, skl, m, 32, sn, &l);
    int rv = sig_verify(pk, pkl, sn, l, m, 32);
    printf("control: pk=%llu sk=%llu sign_rc=%d verify_rc=%d\n", pkl, skl, rs, rv);
    if (rs != 0 || rv != 0) return 1;
    for (int c = 0; c < 2; c++) {
        unsigned long long decl = (c ? skl : pkl) - 1;
        fflush(stdout); fflush(stderr);
        pid_t p = fork();
        if (p == 0) {
            unsigned char *k = malloc(decl), *sn2 = malloc(snl);
            unsigned long long l2 = snl;
            memcpy(k, c ? sk : pk, decl);
            int rc = c ? sig_sign(k, decl, m, 32, sn2, &l2) : sig_verify(k, decl, sn, l, m, 32);
            printf("%s short by one (declared %llu): returned %d\n", c ? "sk" : "pk", decl, rc);
            fflush(stdout);
            _exit(0);
        }
        int st = 0;
        waitpid(p, &st, 0);
        if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0))
            printf("%s short by one (declared %llu): child stopped (status %d)\n", c ? "sk" : "pk", decl, st);
    }
    return 0;
}
