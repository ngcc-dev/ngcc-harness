/*
 * Standalone witness driver for Chinith EM (sign-05) uninitialized
 * unpacked_sk.witness cleanup on invalid secret key:
 * When (SK_KEY(sk)[0] & 3) == 3, <inst>_unpack_private_key returns 1 before
 * initializing unpacked_sk->witness; <inst>_sign_with_randomness then calls
 * <inst>_clear_unpacked_private_key(&unpacked_sk), invoking explicit_bzero
 * and free on the uninitialized stack pointer.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "drng.h"

extern unsigned long long sig_get_pk_len_bytes(void);
extern unsigned long long sig_get_sk_len_bytes(void);
extern unsigned long long sig_get_sn_len_bytes(void);
extern int sig_keygen(unsigned char *pk, unsigned long long *pk_len_bytes,
                      unsigned char *sk, unsigned long long *sk_len_bytes);
extern int sig_sign(unsigned char *sk, unsigned long long sk_len_bytes,
                    unsigned char *m, unsigned long long m_len_bytes,
                    unsigned char *sn, unsigned long long *sn_len_bytes);
extern int sig_verify(unsigned char *pk, unsigned long long pk_len_bytes,
                      unsigned char *sn, unsigned long long sn_len_bytes,
                      unsigned char *m, unsigned long long m_len_bytes);

DRNG_ctx drng_algorithm;

__attribute__((noinline))
static void fill_stack(uint8_t val) {
    volatile uint8_t buf[1024];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = val;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "control";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x21 + i);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned long long pklen = sig_get_pk_len_bytes();
    unsigned long long sklen = sig_get_sk_len_bytes();
    unsigned long long snlen = sig_get_sn_len_bytes();
    uint8_t *pk = calloc(1, (size_t)pklen);
    uint8_t *sk = calloc(1, (size_t)sklen);
    uint8_t *sn = calloc(1, (size_t)snlen);
    if (!pk || !sk || !sn) return 2;

    unsigned long long pkl = pklen, skl = sklen, snl = snlen;
    unsigned char msg[] = "chinith_em_test";

    if (sig_keygen(pk, &pkl, sk, &skl) != 0) return 2;

    if (strcmp(mode, "control") == 0) {
        fill_stack(0x5a);
        int rc_s = sig_sign(sk, skl, msg, sizeof(msg) - 1, sn, &snl);
        int rc_v = sig_verify(pk, pkl, sn, snl, msg, sizeof(msg) - 1);
        printf("control %s: sk[%llu]&3=%u sign=%d verify=%d\n",
               SET_LABEL, sklen / 2, sk[sklen / 2] & 3u, rc_s, rc_v);
        free(pk); free(sk); free(sn);
        return (rc_s == 0 && rc_v == 0) ? 0 : 1;
    }

    /* Mutate sk so (SK_KEY(sk)[0] & 3) == 3, triggering early return 1 in unpack_private_key */
    sk[sklen / 2] |= 0x03u;
    if (strcmp(mode, "poison") == 0) {
        fill_stack(0x5a);
    }
    int rc = sig_sign(sk, skl, msg, sizeof(msg) - 1, sn, &snl);
    printf("returned %s (%s): rc=%d\n", SET_LABEL, mode, rc);
    free(pk); free(sk); free(sn);
    return 0;
}
