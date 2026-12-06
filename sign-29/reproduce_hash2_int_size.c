/* sign-29 (Tins): sig_sign and sig_verify keep the Hash2 buffer size in an int,
 *   int NBytes = 1 + PK_SEEDLEN + SALT_SIZE + m_len_bytes + sizeof(hash_t) + (K*2*TAU+K+7)/8;
 * then copy m_len_bytes message bytes into calloc(NBytes, 1). For m_len_bytes = 2^32 + 64 - base the int is 64.
 * The long message is a read-only MAP_NORESERVE mapping (address space only; its pages are never written).
 * Modes (argv[1]):
 *   ctl      sign and verify "abc"; verify a valid signature with a 64 MiB message (control)
 *   v64      verify a valid signature (on "abc") with a message of 2^32 + 64 - base bytes
 *   s64      sign a message of 2^32 + 64 - base bytes
 *   vneg     verify with a message of 2^31 bytes (NBytes negative)
 * sig_verify and sig_sign also never compare pk_len_bytes and sk_len_bytes with PK_SIZE and SK_SIZE:
 *   shortpk  verify with a public key of PK_SEEDLEN bytes, declared at that length
 *   shortsk  sign with a secret key of SK_SEEDLEN bytes, declared at that length                     */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "drng.h"
#include "params.h"
#include "bavc_commit.h"
#include SIGHDR
DRNG_ctx drng_algorithm;
int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "ctl";
    if (!strcmp(mode, "shortpk") || !strcmp(mode, "shortsk")) {   /* no key generation needed */
        unsigned long long nl = sig_get_sn_len_bytes();
        unsigned char *z = calloc(nl, 1), *k = malloc(PK_SEEDLEN > SK_SEEDLEN ? PK_SEEDLEN : SK_SEEDLEN);
        memset(k, 1, PK_SEEDLEN > SK_SEEDLEN ? PK_SEEDLEN : SK_SEEDLEN);
        printf("R mode=%s key buffer and declared length %d bytes (PK_SIZE=%d SK_SIZE=%d)\n", mode,
               mode[5] == 'p' ? PK_SEEDLEN : SK_SEEDLEN, (int)PK_SIZE, (int)SK_SIZE);
        fflush(stdout);
        if (mode[5] == 'p') printf("R verify returned %d\n", sig_verify(k, PK_SEEDLEN, z, nl, (unsigned char *)"abc", 3));
        else { unsigned long long l = nl; printf("R sign returned %d\n", sig_sign(k, SK_SEEDLEN, (unsigned char *)"abc", 3, z, &l)); }
        return 0;
    }
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(5 * i + 2);
    init_random_number(&drng_algorithm, seed, 48);
    unsigned long long pkl, skl, SL = sig_get_sk_len_bytes(), NL = sig_get_sn_len_bytes(), sl = NL;
    unsigned char *pk = malloc(sig_get_pk_len_bytes()), *sk = malloc(SL), *sn = malloc(NL);
    unsigned long long base = 1ull + PK_SEEDLEN + SALT_SIZE + sizeof(hash_t) + (K * 2 * TAU + K + 7) / 8, L;
    if (sig_keygen(pk, &pkl, sk, &skl)) { puts("R keygen failed"); return 2; }
    if (!strcmp(mode, "s64")) L = (1ull << 32) + 64 - base;
    else {
        int r = sig_sign(sk, SL, (unsigned char *)"abc", 3, sn, &sl);
        printf("R sign(abc)=%d verify(abc)=%d\n", r, sig_verify(pk, pkl, sn, sl, (unsigned char *)"abc", 3));
        L = !strcmp(mode, "vneg") ? 1ull << 31 : !strcmp(mode, "ctl") ? 64ull << 20 : (1ull << 32) + 64 - base;
    }
    printf("R mode=%s base=%llu m_len_bytes=%llu (int)NBytes=%d\n", mode, base, L, (int)(base + L));
    fflush(stdout);
    unsigned char *big = mmap(NULL, L, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (big == MAP_FAILED) { perror("mmap"); return 3; }
    if (mode[0] == 's') { unsigned long long s2 = NL; printf("R sign returned %d\n", sig_sign(sk, SL, big, L, sn, &s2)); }
    else printf("R verify returned %d\n", sig_verify(pk, pkl, sn, sl, big, L));
    return 0;
}
