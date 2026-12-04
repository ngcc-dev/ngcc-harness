/* sign-27-1 witness driver (SQIsignTriangle): honest keygen/sign/verify through the unmodified
 * ICCS API, then verification of the same signature with E_aux_A replaced by the canonical
 * encoding of 2 or -2 (singular Montgomery curves), or an all-zero signature.
 * Usage: driver control|a2|am2|zero */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + 1e-9 * t.tv_nsec; }

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "control";
    unsigned char seed[48] = {0x27, 0x71, 3, 4};
    init_random_number(&drng_algorithm, seed, sizeof seed);
    unsigned long long pl = sig_get_pk_len_bytes(), sl = sig_get_sk_len_bytes(), nl = sig_get_sn_len_bytes();
    unsigned char *pk = malloc(pl), *sk = malloc(sl), *sn = malloc(nl);
    unsigned char msg[] = "sign-27 E_aux_A check";
    if (sig_keygen(pk, &pl, sk, &sl) || sig_sign(sk, sl, msg, sizeof msg - 1, sn, &nl)) { puts("keygen/sign failed"); return 3; }
    size_t fpb = (pl - 1) / 2;                      /* public key = Fp2 element A || 1-byte hint */
    double t0 = now();
    int rc = sig_verify(pk, pl, sn, nl, msg, sizeof msg - 1);
    double t1 = now();
    msg[0] ^= 1;
    int rc2 = sig_verify(pk, pl, sn, nl, msg, sizeof msg - 1);
    msg[0] ^= 1;
    printf("pk=%llu sn=%llu fp_bytes=%zu honest sig_verify=%d (%.3f s) changed-message sig_verify=%d\n",
           pl, nl, fpb, rc, t1 - t0, rc2);
    if (!strcmp(mode, "control")) return rc == 0 && rc2 == -1 ? 0 : 1;

    if (!strcmp(mode, "zero")) {
        memset(sn, 0, nl);
    } else {
        memset(sn, 0, 2 * fpb);                     /* E_aux_A = re + i*im, little-endian, canonical */
        if (!strcmp(mode, "a2")) {
            sn[0] = 2;
        } else if (!strcmp(mode, "am2")) {          /* p - 2 with p = c*2^e - 1 */
            unsigned c, e;
            if (fpb == 32) { c = 5; e = 248; } else if (fpb == 40) { c = 9; e = 309; }
            else if (fpb == 64) { c = 27; e = 500; } else { c = 113; e = 1016; }
            unsigned char big[160] = {0};
            unsigned long long v = (unsigned long long)c << (e % 8);
            for (size_t i = e / 8; v; i++, v >>= 8) big[i] = v & 0xff;    /* c*2^e */
            for (size_t i = 0;; i++) { if (big[i]--) break; }             /* -1 */
            big[0] -= 2;                                                     /* -2 (low byte 0xff) */
            memcpy(sn, big, fpb);
        } else { puts("bad mode"); return 3; }
    }
    printf("mode=%s E_aux_A.re[0..1]=%02x%02x ... re[top]=%02x; calling sig_verify\n", mode, sn[0], sn[1], sn[fpb - 1]);
    fflush(stdout);
    t0 = now();
    rc = sig_verify(pk, pl, sn, nl, msg, sizeof msg - 1);
    printf("crafted sig_verify=%d (%.3f s)\n", rc, now() - t0);
    return 0;
}
