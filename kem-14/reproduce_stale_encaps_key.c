/* kem-14 witness driver: DTRU kem_enc ignores the status of the contest pseudohash.
 *
 * Linked with the unmodified reference sources and -Wl,--wrap=malloc,--wrap=pseudohash. The pseudohash
 * wrap only counts calls; when armed, the first malloc made inside the first pseudohash call of a
 * kem_enc (auxfunc.c:229, the (|ID(pk)| + |m|)-byte cascade buffer) returns NULL, so the helper
 * returns MEMORY_ALLOCATION_FAILED without writing its 64-byte output.
 *
 * One process: key pairs for Mallory and Bob; Alice encapsulates to Mallory, then to Bob with the
 * fault armed. Mallory decapsulates her own ciphertext. Checks: kem_enc's return code, whether the
 * key Alice got for Bob equals the key Mallory holds, and whether Bob's decapsulation agrees.
 * Controls: no fault; and the same fault with the stack overwritten between the two encapsulations.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"

DRNG_ctx drng_algorithm;
typedef unsigned long long ull;
unsigned long long kem_get_pk_len_bytes(void), kem_get_sk_len_bytes(void), kem_get_ss_len_bytes(void),
    kem_get_ct_len_bytes(void);
int kem_keygen(unsigned char *, ull *, unsigned char *, ull *);
int kem_enc(unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
int kem_dec(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *);

static int armed, hcalls, fail_next;
static size_t failed_size;
void *__real_malloc(size_t);
void *__wrap_malloc(size_t n) {
    if (fail_next) { fail_next = 0; failed_size = n; return NULL; }
    return __real_malloc(n);
}
int __real_pseudohash(int, const unsigned char *, unsigned long long, unsigned char *);
int __wrap_pseudohash(int a, const unsigned char *b, unsigned long long c, unsigned char *d) {
    if (armed && ++hcalls == 1) fail_next = 1;
    int rc = __real_pseudohash(a, b, c, d);
    fail_next = 0;
    return rc;
}

__attribute__((noinline)) static void scrub_stack(void) {
    volatile unsigned char big[65536];
    for (size_t i = 0; i < sizeof big; i++) big[i] = 0x5C;
}

static unsigned char pkM[1 << 16], skM[1 << 16], pkB[1 << 16], skB[1 << 16], ctM[1 << 16], ctB[1 << 16];
static unsigned char ssM[128], ssMd[128], ssA[128], ssBd[128];

int main(void) {
    ull PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes(), CT = kem_get_ct_len_bytes(),
        SS = kem_get_ss_len_bytes(), a, b;
    if (PK > sizeof pkM || SK > sizeof skM || CT > sizeof ctM || SS > sizeof ssM) return 2;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(7 * i + 1);
    init_random_number(&drng_algorithm, seed, 48);
    kem_keygen(pkM, &a, skM, &b);
    kem_keygen(pkB, &a, skB, &b);
    const char *name[3] = {"none (control)", "pseudohash malloc#1", "pseudohash malloc#1 + stack scrub (control)"};
    for (int mode = 0; mode < 3; mode++) {
        memset(ssA, 0, sizeof ssA);
        int r1 = kem_enc(pkM, PK, ssM, &a, ctM, &b);              /* Alice -> Mallory */
        if (mode == 2) scrub_stack();
        armed = mode != 0; hcalls = 0; failed_size = 0;
        int r2 = kem_enc(pkB, PK, ssA, &a, ctB, &b);              /* Alice -> Bob */
        armed = 0;
        int d1 = kem_dec(skM, SK, ctM, CT, ssMd, &a);             /* Mallory */
        int d2 = kem_dec(skB, SK, ctB, CT, ssBd, &a);             /* Bob */
        printf("fault=%s size=%zu enc_rc=%d,%d mallory_dec_rc=%d alice_key_for_bob==mallory_key=%d "
               "bob_rc=%d bob_agrees=%d\n",
               name[mode], failed_size, r1, r2, d1, !memcmp(ssA, ssMd, SS) && !memcmp(ssMd, ssM, SS), d2,
               !memcmp(ssA, ssBd, SS));
    }
    return 0;
}
