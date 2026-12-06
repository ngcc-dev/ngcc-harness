/* kem-15 (FLIT): the hash_g, prf and kdf macros (symmetric.h) drop the status of the contest
 * pseudohash/pseudoXOF, and the KEM functions return 0 with unwritten buffers.
 * Link with -Wl,--wrap=malloc,--wrap=pseudoXOF,--wrap=pseudohash. Candidate sources are unmodified;
 * the two hash wrappers only pick the call whose first malloc returns NULL.
 *   K: the PRF that samples g (last pseudoXOF of key generation) fails: rc 0, a working key pair,
 *      public key different from the unfaulted one for the same DRBG state.
 *   S: the final kdf fails in kem_enc, kem_dec and kem_dec of a modified ciphertext: rc 0 and the
 *      caller's pre-filled buffer comes back unchanged.
 *   G: encapsulate to A, then to B with hash_g failing: B's returned key equals
 *      kdf(Kbar_A || H(ct_B)), which A computes from its own decapsulation.
 * Prints one line per part; exit 0 iff all hold and the unfaulted controls do not match. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "drng.h"
#include "params.h"
#include "indcpa.h"
#include "symmetric.h"
DRNG_ctx drng_algorithm;
int kem_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kem_enc(unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kem_dec(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
void *__real_malloc(size_t);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
int __real_pseudohash(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
enum { A_NONE, A_XOF_NTH, A_KDF, A_HASHG };
static int armed, nth, nxof, fail_next, nfail;
void *__wrap_malloc(size_t n) { if (fail_next) { fail_next = 0; nfail++; return NULL; } return __real_malloc(n); }
int __wrap_pseudoXOF(unsigned long long ob, const unsigned char *m, unsigned long long mb, unsigned char *o) {
    ++nxof;
    if (armed == A_XOF_NTH && nxof == nth) { armed = A_NONE; fail_next = 1; }
    if (armed == A_KDF && ob == 8ULL * SEEDBYTES && mb == 16ULL * SEEDBYTES) { armed = A_NONE; fail_next = 1; }
    int r = __real_pseudoXOF(ob, m, mb, o); fail_next = 0; return r;
}
int __wrap_pseudohash(unsigned long long ob, const unsigned char *m, unsigned long long mb, unsigned char *o) {
    if (armed == A_HASHG && ob == 16ULL * SEEDBYTES) { armed = A_NONE; fail_next = 1; }
    int r = __real_pseudohash(ob, m, mb, o); fail_next = 0; return r;
}
static unsigned char pk[KEM_PUBLICKEYBYTES], sk[KEM_SECRETKEYBYTES], pk0[KEM_PUBLICKEYBYTES], ct[KEM_CIPHERTEXTBYTES];
static unsigned char pkA[KEM_PUBLICKEYBYTES], skA[KEM_SECRETKEYBYTES], pkB[KEM_PUBLICKEYBYTES], skB[KEM_SECRETKEYBYTES], ctA[KEM_CIPHERTEXTBYTES];
static unsigned char k1[KEM_MSGBYTES], k2[KEM_MSGBYTES], k3[KEM_MSGBYTES];
static void seed_drng(int s) { unsigned char x[48]; for (int i = 0; i < 48; i++) x[i] = (unsigned char)(s * 31 + i * 9 + 7); init_random_number(&drng_algorithm, x, 48); }
static int all(const unsigned char *p, size_t n, unsigned char v) { for (size_t i = 0; i < n; i++) if (p[i] != v) return 0; return 1; }
/* what A computes for a later ciphertext ct2: kdf(Kbar_A || H(ct2)), Kbar_A from A's own decryption of ctA */
static void a_predicts(unsigned char *out, const unsigned char *ct2) {
    uint8_t buf[2 * SEEDBYTES], kr[2 * SEEDBYTES];
    indcpa_dec(buf, ctA, skA);
    memcpy(buf + SEEDBYTES, skA + KEM_SECRETKEYBYTES - 2 * SEEDBYTES, SEEDBYTES);
    hash_g(kr, buf, 2 * SEEDBYTES);
    hash_h(kr + SEEDBYTES, ct2, KEM_CIPHERTEXTBYTES);
    kdf(out, kr, 2 * SEEDBYTES);
}
int main(int argc, char **argv) {
    int K = argc > 1 ? atoi(argv[1]) : 4; unsigned long long a, b; int kg = 0, sv = 0, gv = 0, gctl = 0, sctl = 1;
    for (int s = 0; s < K; s++) {
        /* K: key generation */
        seed_drng(s); nxof = 0; kem_keygen(pk0, &a, sk, &b); int last = nxof;
        seed_drng(s); nxof = 0; nfail = 0; armed = A_XOF_NTH; nth = last;
        int rk = kem_keygen(pk, &a, sk, &b); armed = A_NONE; int nf = nfail;
        int rt = 0; for (int t = 0; t < 4; t++) { kem_enc(pk, sizeof pk, k1, &a, ct, &b); rt += kem_dec(sk, sizeof sk, ct, sizeof ct, k2, &a) == 0 && !memcmp(k1, k2, sizeof k1); }
        kg += rk == 0 && nf == 1 && rt == 4 && memcmp(pk, pk0, sizeof pk) != 0;
        /* S: final kdf */
        int c1 = kem_enc(pk, sizeof pk, k1, &a, ct, &b), c2 = kem_dec(sk, sizeof sk, ct, sizeof ct, k2, &a);
        sctl &= c1 == 0 && c2 == 0 && !memcmp(k1, k2, sizeof k1) && !all(k1, sizeof k1, 0xA5);
        memset(k1, 0xA5, sizeof k1); nfail = 0; armed = A_KDF; int re = kem_enc(pk, sizeof pk, k1, &a, ct, &b);
        memset(k2, 0x5A, sizeof k2); armed = A_KDF; int rd = kem_dec(sk, sizeof sk, ct, sizeof ct, k2, &a);
        ct[0] ^= 1; kem_dec(sk, sizeof sk, ct, sizeof ct, k3, &a); sctl &= !all(k3, sizeof k3, 0);
        memset(k3, 0x00, sizeof k3); armed = A_KDF; int rj = kem_dec(sk, sizeof sk, ct, sizeof ct, k3, &a); armed = A_NONE;
        sv += re == 0 && rd == 0 && rj == 0 && nfail == 3 && all(k1, sizeof k1, 0xA5) && all(k2, sizeof k2, 0x5A) && all(k3, sizeof k3, 0);
        /* G: back-to-back encapsulations, hash_g fails in the second */
        seed_drng(100 + s); kem_keygen(pkA, &a, skA, &b); kem_keygen(pkB, &a, skB, &b);
        kem_enc(pkA, sizeof pkA, k1, &a, ctA, &b);
        kem_enc(pkB, sizeof pkB, k2, &a, ct, &b); a_predicts(k3, ct); gctl += !memcmp(k2, k3, sizeof k2);   /* control */
        kem_enc(pkA, sizeof pkA, k1, &a, ctA, &b);
        nfail = 0; armed = A_HASHG; int rg = kem_enc(pkB, sizeof pkB, k2, &a, ct, &b); armed = A_NONE; int ng = nfail;
        a_predicts(k3, ct); kem_dec(skB, sizeof skB, ct, sizeof ct, k1, &a);
        gv += rg == 0 && ng == 1 && !memcmp(k2, k3, sizeof k2) && memcmp(k1, k2, sizeof k1);
    }
    printf("K: %d/%d key generations returned 0 after one failed PRF allocation with a working key pair and a changed public key\n", kg, K);
    printf("S: %d/%d runs: kem_enc, kem_dec and kem_dec(modified ct) returned 0 with the caller's buffer unwritten after a failed kdf allocation; controls %s\n", sv, K, sctl ? "ok" : "FAILED");
    printf("G: %d/%d encapsulations to B returned 0 after a failed hash_g allocation with a key the previous recipient A computes (B disagrees); unfaulted controls matched %d/%d\n", gv, K, gctl, K);
    return !(kg == K && sv == K && sctl && gctl == 0);
}
