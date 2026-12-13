/* kem-25 (Pt2noise parity block) driver: NEV KEM round trips between the
 * submitted code and a copy whose Pt2noise puts the parity block last
 * (Section 3.1, Fig. 4); the copy's symbols carry the prefix spec_ (objcopy). Key
 * generation does not use Pt2noise, so the submitted kem_keygen's key pair
 * serves both. usage: ./x trials */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
typedef unsigned long long ull;
DRNG_ctx drng_algorithm;
int kem_keygen(unsigned char *, ull *, unsigned char *, ull *);
int kem_enc(unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
int kem_dec(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *);
int spec_kem_enc(unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
int spec_kem_dec(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *);
ull kem_get_pk_len_bytes(void), kem_get_sk_len_bytes(void), kem_get_ss_len_bytes(void), kem_get_ct_len_bytes(void);
int main(int argc, char **argv)
{
    int (*E[2])(unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *) = {kem_enc, spec_kem_enc};
    int (*D[2])(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *) = {kem_dec, spec_kem_dec};
    const char *nm[2] = {"submitted", "parity-last"};
    int T = argc > 1 ? atoi(argv[1]) : 20;
    ull PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes(), SS = kem_get_ss_len_bytes(), CT = kem_get_ct_len_bytes(), a, b;
    unsigned char *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), ss[256], ss2[256], seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(5 * i + 9);
    init_random_number(&drng_algorithm, seed, 48);
    a = PK; b = SK;
    if (SS > 256 || kem_keygen(pk, &a, sk, &b)) { puts("keygen failed"); return 2; }
    int agree[2][2] = {{0}};
    for (int t = 0; t < T; t++)
        for (int x = 0; x < 2; x++) for (int y = 0; y < 2; y++) {
            a = SS; b = CT; E[x](pk, PK, ss, &a, ct, &b);
            a = SS; memset(ss2, 0x5a, SS); D[y](sk, SK, ct, CT, ss2, &a);
            agree[x][y] += memcmp(ss, ss2, SS) == 0;
        }
    for (int x = 0; x < 2; x++) for (int y = 0; y < 2; y++)
        printf("enc=%s dec=%s agree=%d/%d\n", nm[x], nm[y], agree[x][y], T);
    return 0;
}
