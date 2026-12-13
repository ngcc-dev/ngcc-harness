/* kem-40 (YuanYang): yy_decapsulate_API ignores the status of its final in-place pseudohash
 * (kem.c:272). When the helper's first allocation fails, tmphash still holds the selection of
 * kem.c:265-269, so kem_dec returns 0 with ss = K' (the per-key rejection secret stored in sk,
 * kem.c:266) for an invalid ciphertext and with the unhashed pre-key for a valid one.
 * Built with kem.c included and -Wl,--wrap=malloc. When armed, the wrapper fails the first
 * allocation of the size pseudohash_512 requests for that call ((YY_SEC + 8 ct_len + 8 + 7)/8 + 2).
 * Prints one line per scenario. */
#include "kem.c"
#include <stdlib.h>
#include "KEM_AlgorithmInstance.h"
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static size_t fail_size; static int nfail;
void *__wrap_malloc(size_t n) { if (fail_size && n == fail_size) { fail_size = 0; nfail++; return NULL; } return __real_malloc(n); }
/* the rejection key of a ciphertext, from K': H(K' || ct || 43) */
static void reject_key(unsigned char *out, const unsigned char *kp, const unsigned char *ct, unsigned long long ctl)
{
    static uint8_t buf[8192];
    memcpy(buf, kp, YY_SEC / 8); memcpy(buf + YY_SEC / 8, ct, ctl); buf[YY_SEC / 8 + ctl] = 43;
    pseudohash(512, buf, YY_SEC + ctl * 8 + 8, buf);
    memcpy(out, buf, YY_SEC / 8);
}
int main(void)
{
    unsigned char seed[48];
    unsigned long long pkl = kem_get_pk_len_bytes(), skl = kem_get_sk_len_bytes(), ssl = kem_get_ss_len_bytes(), ctl = kem_get_ct_len_bytes();
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *ct = malloc(ctl), *bad = malloc(ctl), *bad2 = malloc(ctl);
    unsigned char *ss = malloc(ssl), *sd = malloc(ssl), *sf = malloc(ssl), *pred = malloc(ssl);
    size_t fsz = (YY_SEC + ctl * 8 + 8 + 7) / 8 + 2;
    const unsigned char *kp = sk + 3 * YUANYANG_D / 2 + YY_SEC / 8;   /* K' (kem.c:266) */
    memset(seed, 5, sizeof seed);
    init_random_number(&drng_algorithm, seed, 48);
    if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 2;
    int re = kem_enc(pk, pkl, ss, &ssl, ct, &ctl);
    memcpy(bad, ct, ctl); bad[0] ^= 1;
    memcpy(bad2, ct, ctl); bad2[ctl - 1] ^= 0x80;
    int rd = kem_dec(sk, skl, ct, ctl, sd, &ssl);
    printf("control honest: rc_enc=%d rc_dec=%d agrees=%d\n", re, rd, !memcmp(ss, sd, ssl));
    rd = kem_dec(sk, skl, bad, ctl, sd, &ssl);
    printf("control invalid: rc_dec=%d ss==K'=%d\n", rd, !memcmp(sd, kp, ssl));
    memset(sf, 0xEE, ssl); nfail = 0; fail_size = fsz;
    rd = kem_dec(sk, skl, bad, ctl, sf, &ssl); fail_size = 0;
    printf("faulted invalid: failed=%d rc_dec=%d ss==K'=%d\n", nfail, rd, !memcmp(sf, kp, ssl));
    reject_key(pred, sf, bad2, ctl);
    rd = kem_dec(sk, skl, bad2, ctl, sd, &ssl);
    printf("later invalid: rc_dec=%d rejection_key==H(returned||ct||43)=%d\n", rd, !memcmp(pred, sd, ssl));
    memset(sf, 0xEE, ssl); nfail = 0; fail_size = fsz;
    rd = kem_dec(sk, skl, ct, ctl, sf, &ssl); fail_size = 0;
    printf("faulted honest: failed=%d rc_dec=%d agrees=%d ss==K'=%d\n", nfail, rd, !memcmp(ss, sf, ssl), !memcmp(sf, kp, ssl));
    return 0;
}
