/* sign-29 (Tins): the low 8*FE_BYTES - K bits of the public key's last byte are never read.
 * Generates a key, signs, then for all 16 values of the low nibble of the last public-key byte:
 *  - decodes v_{n-1} with the unmodified fe_decompress and compares it with the honest decoding;
 *  - verifies through sig_verify. sm3hash is wrapped at link time (-Wl,--wrap=sm3hash) only to record the
 *    Hash2 digest that sig_verify recomputes, so the intended acceptance test (recomputed h_piop equal to
 *    the signature's h_piop) is visible even where sig_verify's own comparison is broken.
 * Controls: the used bit 0x10 of the same byte flipped, and a changed message. hash2_match is -1 where
 * Hash2 is not computed with sm3hash (Tins256 and Tins512 use pseudohash).
 * Built with -DDECODE_ONLY, the driver only decodes random encodings with fe_decompress (no key generation). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "params.h"
#include "ff_arith.h"
#include "bavc_commit.h"
#include SIGHDR
DRNG_ctx drng_algorithm;
#ifdef DECODE_ONLY
/* decode-only mode: random v_{n-1} encodings, no key generation */
int main(void) {
    unsigned char b[FE_BYTES], c[FE_BYTES]; fe f0, f1; int same = 0, used = 0;
    unsigned x = 12345;
    for (int t = 0; t < 1000; t++) {
        for (int i = 0; i < FE_BYTES; i++) { x = x * 1103515245u + 12345u; b[i] = (unsigned char)(x >> 16); }
        memset(f0, 0, sizeof f0); fe_decompress(b, &f0, 1);
        for (int v = 0; v < 16; v++) {
            memcpy(c, b, FE_BYTES); c[FE_BYTES - 1] = (unsigned char)((c[FE_BYTES - 1] & 0xf0) | v);
            memset(f1, 0, sizeof f1); fe_decompress(c, &f1, 1); same += memcmp(f0, f1, sizeof f0) == 0;
        }
        memcpy(c, b, FE_BYTES); c[FE_BYTES - 1] ^= 0x10;
        memset(f1, 0, sizeof f1); fe_decompress(c, &f1, 1); used += memcmp(f0, f1, sizeof f0) != 0;
    }
    printf("R decode K=%d FE_BYTES=%d unused_bits=%d: 16 low-nibble values give the same v_{n-1} in %d/16000; bit 0x10 changes it in %d/1000\n",
           K, FE_BYTES, 8 * FE_BYTES - K, same, used);
    return 0;
}
#else
static unsigned char last_digest[64];
static int hashed;   /* sm3hash called during this verification (Tins128; Tins256 and Tins512 use pseudohash) */
int __real_sm3hash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *digest);
int __wrap_sm3hash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *digest) {
    int r = __real_sm3hash(bits, msg, msg_bits, digest); memcpy(last_digest, digest, (size_t)bits / 8); hashed = 1; return r;
}
static unsigned long long PL, NL, SN;   /* SN: length of the signature sig_sign returned */
/* returns sig_verify's value; *match = recomputed Hash2 digest equals the signature's h_piop */
static int ver(const unsigned char *pk, const unsigned char *sn0, const unsigned char *m, unsigned long long ml, int *match) {
    unsigned char *sn = malloc(NL), *p = malloc(PL);     /* fresh copies: Tins512 verification writes into sn */
    memcpy(sn, sn0, SN); memcpy(p, pk, PL); memset(last_digest, 0xa5, sizeof last_digest); hashed = 0;
    int r = sig_verify(p, PL, sn, SN, (unsigned char *)m, ml);
    *match = hashed ? memcmp(last_digest, sn0 + SALT_SIZE + sizeof(long long), 32) == 0 : -1;
    free(sn); free(p); return r;
}
int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(7 * i + 1);
    init_random_number(&drng_algorithm, seed, 48);
    unsigned long long SL = sig_get_sk_len_bytes(), pl, sl;
    PL = sig_get_pk_len_bytes(); NL = sig_get_sn_len_bytes();
    unsigned char *pk = malloc(PL), *a = malloc(PL), *sk = malloc(SL), *sn = malloc(NL);
    unsigned long long nl = NL;
    if (sig_keygen(pk, &pl, sk, &sl)) { puts("keygen failed"); return 2; }
    const unsigned char m[] = "tins pk alias", mx[] = "tins pk aliaz";
    if (sig_sign(sk, SL, (unsigned char *)m, sizeof m - 1, sn, &nl)) { puts("sign failed"); return 2; }
    SN = nl;
    unsigned char last = pk[PL - 1];
    printf("R pk_len=%llu sig_len=%llu unused_bits=%d last_pk_byte=0x%02x\n", PL, SN, 8 * FE_BYTES - K, last);
    int mt, r = ver(pk, sn, m, sizeof m - 1, &mt);
    printf("R honest sig_verify=%d hash2_match=%d\n", r, mt);
    fe f0, f1; int same = 0, acc = 0, hm = 0;
    memset(f0, 0, sizeof f0); fe_decompress(pk + PK_SEEDLEN, &f0, 1);
    for (int v = 0; v < 16; v++) {
        if (v == (last & 0x0f)) continue;
        memcpy(a, pk, PL); a[PL - 1] = (unsigned char)((last & 0xf0) | v);
        memset(f1, 0, sizeof f1); fe_decompress(a + PK_SEEDLEN, &f1, 1);
        same += memcmp(f0, f1, sizeof f0) == 0;
        acc += ver(a, sn, m, sizeof m - 1, &mt) == 0; hm += mt > 0;
    }
    printf("R other pk encodings: same v_{n-1} %d/15, hash2_match %d/15, sig_verify accepts %d/15\n", same, hm, acc);
    memcpy(a, pk, PL); a[PL - 1] ^= 0x10;
    memset(f1, 0, sizeof f1); fe_decompress(a + PK_SEEDLEN, &f1, 1);
    r = ver(a, sn, m, sizeof m - 1, &mt);
    printf("R control used bit 0x10 flipped: same v_{n-1}=%d sig_verify=%d hash2_match=%d\n", memcmp(f0, f1, sizeof f0) == 0, r, mt);
    memcpy(a, pk, PL); a[PL - 1] ^= 0x0f;
    r = ver(a, sn, mx, sizeof mx - 1, &mt);
    printf("R control alias + changed message: sig_verify=%d hash2_match=%d\n", r, mt);
    return 0;
}
#endif
