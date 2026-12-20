/* kex-03-7 extension: the K2K-PLAC512 double-key KEM computes H(pk || pk') with
 * pseudohash(SEED_BYTES*8, buf, sizeof(buf), buf2), a byte count passed as a bit
 * length, so only the first sizeof(buf)/8 bytes of pk || pk' are hashed.
 *
 * Built three times by kex-03/reproduce_k2k_pk_digest.sh: with twokem.c as
 * submitted (VARIANT 0), with only the sizeof(buf3) length corrected (1), and
 * with both lengths corrected (2). With the DRBG reseeded before each call, so
 * that m is the same, it compares the encapsulated key for
 *   pk2 vs pk2'                                (another second key)
 *   pk1 with its last hashed byte flipped, or with the first byte that is
 *   not read and the last byte flipped
 * and checks that each build decapsulates its honest ciphertexts. */
#include <stdio.h>
#include <string.h>
#include "twokem.h"
#include "cretake_params.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static void seed(int v)
{
    unsigned char s[64];
    memset(s, v, sizeof s);
    init_random_number(&drng_algorithm, s, 64);
}

int main(void)
{
    static unsigned char pk1[8192], sk1[16384], pk2[8192], sk2[16384], pk3[8192], sk3[16384], pkx[8192];
    static unsigned char ct[16384];
    unsigned char ss0[64], ss2[64], ssa[64], ssb[64], d[64], s2[64];
    unsigned long long pk1l, sk1l, pk2l, sk2l, pk3l, sk3l, ctl, ssl, l;
    int dec_ok = 1;
    const unsigned long long lo = (2ULL * PKE_PUBLIC_KEY_BYTES) / 8 - 1;   /* last whole byte absorbed */
    const unsigned long long hi = (2ULL * PKE_PUBLIC_KEY_BYTES + 7) / 8;   /* first byte not read */

    seed(1);
    twokem_keygen1(pk1, &pk1l, sk1, &sk1l);
    memset(s2, 2, sizeof s2);
    twokem_keygen2_withseed(s2, SEED_BYTES, pk2, &pk2l, sk2, &sk2l);
    memset(s2, 3, sizeof s2);
    twokem_keygen2_withseed(s2, SEED_BYTES, pk3, &pk3l, sk3, &sk3l);

    seed(9); twokem_enc(pk1, pk1l, pk2, pk2l, ss0, &ssl, ct, &ctl);
    twokem_dec(sk1, sk1l, sk2, sk2l, pk2, pk2l, ct, ctl, d, &l); dec_ok &= !memcmp(d, ss0, 64);
    seed(9); twokem_enc(pk1, pk1l, pk3, pk3l, ss2, &ssl, ct, &ctl);
    twokem_dec(sk1, sk1l, sk3, sk3l, pk3, pk3l, ct, ctl, d, &l); dec_ok &= !memcmp(d, ss2, 64);

    memcpy(pkx, pk1, pk1l); pkx[lo] ^= 0x80;
    seed(9); twokem_enc(pkx, pk1l, pk2, pk2l, ssa, &ssl, ct, &ctl);
    memcpy(pkx, pk1, pk1l); pkx[hi] ^= 0x01; pkx[pk1l - 1] ^= 0x01;
    seed(9); twokem_enc(pkx, pk1l, pk2, pk2l, ssb, &ssl, ct, &ctl);

    printf("variant=%d pk_bytes=%llu hashed_bits=%llu decaps_ok=%d pk2_changes_key=%d "
           "pk1_byte%llu_changes_key=%d pk1_bytes%llu_to_end_change_key=%d\n",
           VARIANT, pk1l, 2ULL * PKE_PUBLIC_KEY_BYTES, dec_ok, memcmp(ss0, ss2, 64) != 0, lo,
           memcmp(ss0, ssa, 64) != 0, hi, memcmp(ss0, ssb, 64) != 0);
    return 0;
}
