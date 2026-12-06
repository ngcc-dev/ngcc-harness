/* kem-27 (NTRE): a failed pseudoXOF allocation in key generation returns a key pair whose
 * decapsulation key f = (1 - h)^-1 anyone computes from the public key.
 * Link with -Wl,--wrap=malloc; candidate sources unmodified. The wrapper only counts
 * allocations and returns NULL for one chosen request.
 *   1. Unfaulted kem_keygen from a fixed DRBG state: record the allocation sizes and take the
 *      last request of the sample_psi1 message-buffer size (1 + NTRE_SYMBYTES + 4 bytes),
 *      which is the g' sample.
 *   2. Same DRBG state, fail that request once. Attacker: f = baseinv(NTT(1) - h) from pk,
 *      sk' = f || pk || G(pk); decapsulate fresh encapsulations with sk'.
 *   3. Control: the same attacker step on the unfaulted key pair.
 *   4. Encapsulation: encapsulate to A, then to B with the first allocation of hash_H failing;
 *      compare B's returned key with A's.
 * Prints one summary line per part; exit 0 iff every faulted case and no control matches. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "drng.h"
#include "KEM_AlgorithmInstance.h"
#include "params.h"
#include "poly.h"
#include "symmetric.h"
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static int rec, nrec, failat = -1, cnt, nfail;
static size_t sizes[4096];
void *__wrap_malloc(size_t n) {
    cnt++;
    if (rec && nrec < 4096) sizes[nrec++] = n;
    if (cnt == failat) { nfail++; return NULL; }
    return __real_malloc(n);
}
static void seed_drng(int s) { unsigned char x[48]; for (int i = 0; i < 48; i++) x[i] = (unsigned char)(s * 29 + i * 7 + 5); init_random_number(&drng_algorithm, x, 48); }
static unsigned char pk[NTRE_PUBLICKEYBYTES], sk[NTRE_SECRETKEYBYTES], fsk[NTRE_SECRETKEYBYTES], ct[NTRE_CIPHERTEXTBYTES];
/* 1 if the key recovered from pk equals sk's f and decapsulates 4 fresh encapsulations correctly */
static int attack(int *eq) {
    poly h, one, x, f; unsigned long long a, b; unsigned char s1[NTRE_SSBYTES], s2[NTRE_SSBYTES];
    memset(&one, 0, sizeof one); one.coeffs[0] = 1; poly_ntt(&one);
    poly_frombytes(&h, pk); poly_sub(&x, &one, &h);
    *eq = 0;
    if (poly_baseinv(&f, &x)) return 0;
    poly_tobytes(fsk, &f); *eq = !memcmp(fsk, sk, NTRE_POLYBYTES);
    memcpy(fsk + NTRE_POLYBYTES, pk, NTRE_PUBLICKEYBYTES);
    hash_G(fsk + NTRE_POLYBYTES + NTRE_PUBLICKEYBYTES, pk);
    int ok = 0;
    for (int t = 0; t < 4; t++) {
        if (kem_enc(pk, NTRE_PUBLICKEYBYTES, s1, &a, ct, &b)) return 0;
        ok += kem_dec(fsk, NTRE_SECRETKEYBYTES, ct, NTRE_CIPHERTEXTBYTES, s2, &a) == 0 && !memcmp(s1, s2, NTRE_SSBYTES);
    }
    return ok == 4;
}
int main(int argc, char **argv) {
    int K = argc > 1 ? atoi(argv[1]) : 8; unsigned long long a, b;
    int f_ok = 0, f_eq = 0, f_rt = 0, c_ok = 0, c_eq = 0;
    const size_t psi_msg = 1 + NTRE_SYMBYTES + 4;
    for (int s = 0; s < K; s++) {
        seed_drng(s); rec = 1; nrec = 0; cnt = 0; failat = -1;
        int rk = kem_keygen(pk, &a, sk, &b); rec = 0;
        int last = -1; for (int i = 0; i < nrec; i++) if (sizes[i] == psi_msg) last = i;
        int eq, w = attack(&eq); c_ok += w; c_eq += eq;            /* control */
        if (rk || last < 0) { printf("setup failed\n"); return 2; }
        seed_drng(s); cnt = 0; nfail = 0; failat = last + 1;
        rk = kem_keygen(pk, &a, sk, &b); failat = -1;
        /* the owner's own round trip */
        unsigned char s1[NTRE_SSBYTES], s2[NTRE_SSBYTES];
        int rt = kem_enc(pk, NTRE_PUBLICKEYBYTES, s1, &a, ct, &b) == 0 &&
                 kem_dec(sk, NTRE_SECRETKEYBYTES, ct, NTRE_CIPHERTEXTBYTES, s2, &a) == 0 && !memcmp(s1, s2, NTRE_SSBYTES);
        w = attack(&eq);
        f_ok += rk == 0 && nfail == 1 && w; f_eq += eq; f_rt += rt;
    }
    printf("keygen: %d/%d faulted key generations returned 0 after one failed allocation with f from pk == stored f in %d/%d and a key built from pk alone decapsulating 4/4 fresh encapsulations; owner round trip %d/%d; unfaulted controls: f from pk == stored f %d/%d, attacker key works %d/%d\n",
           f_ok, K, f_eq, K, f_rt, K, c_eq, K, c_ok, K);
    /* encapsulation: previous session's key */
    static unsigned char pkA[NTRE_PUBLICKEYBYTES], skA[NTRE_SECRETKEYBYTES], pkB[NTRE_PUBLICKEYBYTES], skB[NTRE_SECRETKEYBYTES];
    unsigned char ssA[NTRE_SSBYTES], ssB[NTRE_SSBYTES], d[NTRE_SSBYTES]; int e_ok = 0, e_ctl = 0;
    const size_t h_msg = 1 + NTRE_RBYTES + NTRE_GBYTES + 4;
    for (int s = 0; s < K; s++) {
        seed_drng(100 + s); kem_keygen(pkA, &a, skA, &b); kem_keygen(pkB, &a, skB, &b);
        kem_enc(pkA, NTRE_PUBLICKEYBYTES, ssA, &a, ct, &b);
        rec = 1; nrec = 0; cnt = 0; kem_enc(pkB, NTRE_PUBLICKEYBYTES, ssB, &a, ct, &b); rec = 0;   /* control */
        e_ctl += !memcmp(ssA, ssB, NTRE_SSBYTES);
        int first = -1; for (int i = 0; i < nrec; i++) if (sizes[i] == h_msg) { first = i; break; }
        kem_enc(pkA, NTRE_PUBLICKEYBYTES, ssA, &a, ct, &b);
        cnt = 0; nfail = 0; failat = first + 1;
        int re = kem_enc(pkB, NTRE_PUBLICKEYBYTES, ssB, &a, ct, &b); failat = -1;
        int rd = kem_dec(skB, NTRE_SECRETKEYBYTES, ct, NTRE_CIPHERTEXTBYTES, d, &a);
        e_ok += re == 0 && nfail == 1 && !memcmp(ssA, ssB, NTRE_SSBYTES) && memcmp(d, ssB, NTRE_SSBYTES);
    }
    printf("encaps: %d/%d encapsulations to B returned 0 after one failed hash_H allocation with A's shared secret (B disagrees); unfaulted controls equal to A's: %d/%d\n", e_ok, K, e_ctl, K);
    /* every faulted key generation must recover f and round-trip for its owner; every control must fail;
       every faulted encapsulation must return the previous key, and no unfaulted one */
    return (f_ok == K && f_eq == K && f_rt == K && c_ok == 0 && c_eq == 0 && e_ok == K && e_ctl == 0) ? 0 : 1;
}
