/* kem-19 driver (sparse secret and fixed-weight sampler): generate a key pair
 * and an honest ciphertext, then mark the secret key undefined for Valgrind
 * memcheck (the embedded public key stays defined) and decapsulate the honest
 * ciphertext and a copy with one bit flipped. Memcheck then reports each
 * branch ("Conditional jump") and each address ("Use of uninitialised value")
 * that depends on the secret key or on the secret re-encryption coins.
 * Unless NGCC_VG_SECRET=1 nothing is marked (control). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

int main(void)
{
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(3 * i + 17);
    init_random_number(&drng_algorithm, seed, 48);
    unsigned long long pkl = kem_get_pk_len_bytes(), skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes(), ssl = kem_get_ss_len_bytes(), n;
    unsigned char *pk = calloc(1, pkl), *sk = calloc(1, skl), *ct = calloc(1, ctl);
    unsigned char *ss = calloc(1, ssl), *ss2 = calloc(1, ssl);
    if (!pk || !sk || !ct || !ss || !ss2) return 2;
    n = pkl; unsigned long long m = skl, c = ctl, k = ssl;
    if (kem_keygen(pk, &n, sk, &m) || kem_enc(pk, pkl, ss, &k, ct, &c)) { puts("setup failed"); return 1; }
    unsigned char *p = memmem(sk, skl, pk, pkl);
    const char *mark = getenv("NGCC_VG_SECRET");
    if (mark && mark[0] == '1') {          /* otherwise: control run, nothing secret */
        VALGRIND_MAKE_MEM_UNDEFINED(sk, skl);
        if (p) VALGRIND_MAKE_MEM_DEFINED(p, pkl);
    }
    int r1 = kem_dec(sk, skl, ct, ctl, ss2, &k);
    VALGRIND_MAKE_MEM_DEFINED(ss2, ssl);
    int same = memcmp(ss, ss2, ssl) == 0;
    ct[ctl / 2] ^= 1;
    int r2 = kem_dec(sk, skl, ct, ctl, ss2, &k);
    VALGRIND_MAKE_MEM_DEFINED(&r1, sizeof r1); VALGRIND_MAKE_MEM_DEFINED(&r2, sizeof r2);
    VALGRIND_MAKE_MEM_DEFINED(ss2, ssl);
    printf("pk_in_sk=%d honest_rc=%d honest_key_ok=%d tampered_rc=%d tampered_key_differs=%d\n",
           p != NULL, r1, same, r2, memcmp(ss, ss2, ssl) != 0);
    return 0;
}
