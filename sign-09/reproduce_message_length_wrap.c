/* sign-09: m_len_bytes + DOVE_PK_SEED_BYTES wraps in sig_sign and sig_verify.
 * Usage: reproduce_message_length_wrap sign|verify <length>. Makes a key and an honest signature on a
 * 64-byte message, then passes the same 64-byte buffer with the declared length. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    unsigned long long mlen = strtoull(argv[2], 0, 0), l, a, b;
    unsigned long long PK = sig_get_pk_len_bytes(), SK = sig_get_sk_len_bytes(), SN = sig_get_sn_len_bytes();
    /* pkc_skc signing reads past an exact-size key (sign-09-3); give it room */
    uint8_t *pk = calloc(1, PK), *sk = calloc(1, SK + (1u << 20)), *sn = calloc(1, SN), *sn2 = calloc(1, SN), *m = calloc(1, 64), seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(i * 5 + 1);
    init_random_number(&drng_algorithm, seed, 48);
    if (sig_keygen(pk, &a, sk, &b) || sig_sign(sk, SK, m, 64, sn, &l)) return 3;
    printf("declared m_len=%#llx, allocation m_len+16=%zu\n", mlen, (size_t)(mlen + 16));
    fflush(stdout);
    int r = !strcmp(argv[1], "sign") ? sig_sign(sk, SK, m, mlen, sn2, &l) : sig_verify(pk, PK, sn, SN, m, mlen);
    printf("%s returned %d\n", argv[1], r);
    return 0;
}
