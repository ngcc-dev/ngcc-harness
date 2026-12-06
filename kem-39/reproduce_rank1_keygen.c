/* kem-39 (new): WeaverKEM's symmetric-iccs.c wrappers return void and drop
 * the pseudoXOF status. poly_getnoise_eta1 samples s_i from a stack buffer
 * filled by prf(); when the helper's allocation fails the buffer keeps the
 * previous sample, so s_i = s_(i-1), and kem_keygen still returns 0.
 *
 * Linked with -Wl,--wrap=malloc. The wrapper counts allocations of the size
 * pseudoXOF requests for prf() (WEAVER_SYMBYTES + 1 + 4 bytes; K of them in an
 * unfaulted key generation) and of the size for rkprf() in decapsulation.
 *
 *   ./prog         control, one failure at call 1, failures at calls 1..K-1,
 *                  failures at calls 0..K-1 (rc, distinct secret polynomials,
 *                  owner round trips); then decapsulation of a modified
 *                  ciphertext with the rkprf allocation failing, into the
 *                  buffer that holds the previous session key.
 *   ./prog gen D   key generation with failures at calls 1..K-1 (none if
 *                  NGCC_CONTROL is set); writes D/pk.bin, D/sk.bin and the
 *                  attacker's instance D/inst.txt, computed from pk alone: rows
 *                  of s0 -> InvNTT(A o NTT(s0,...,s0)) mod q (tree's own
 *                  gen_matrix, NTT and basemul) and t = Decompress_dt(pk).
 *   ./prog check D reads pk.bin and s0.txt, assembles
 *                  sk' = NTT(s0,...,s0) || pk || H(pk) || z and compares its
 *                  decapsulations of 8 honest encapsulations with the sender's
 *                  key; sk.bin is used only to report s0 == owner's. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "drng.h"
#include "poly.h"
#include "polyvec.h"
#include "indcpa.h"
#include "symmetric.h"
#include KEM_HDR

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);

#define PRF_SZ (WEAVER_SYMBYTES + 1 + 4)
#define RKPRF_SZ (WEAVER_SYMBYTES + WEAVER_CIPHERTEXTBYTES + 4)
static int armed, seen, fail_lo, fail_hi, failed, fail_rkprf;

void *__wrap_malloc(size_t n)
{
    if (armed && n == PRF_SZ) {
        int i = seen++;
        if (i >= fail_lo && i <= fail_hi) { failed++; return NULL; }
    }
    if (fail_rkprf && n == RKPRF_SZ) { fail_rkprf = 0; failed++; return NULL; }
    return __real_malloc(n);
}

static unsigned char pk[WEAVER_PUBLICKEYBYTES], sk[WEAVER_SECRETKEYBYTES], ska[WEAVER_SECRETKEYBYTES];
static unsigned char ct[WEAVER_CIPHERTEXTBYTES], k1[WEAVER_SSBYTES], k2[WEAVER_SSBYTES], prev[WEAVER_SSBYTES];
#define PB (WEAVER_INDCPA_SECRETKEYBYTES / WEAVER_K)

static void seed_drbg(int v)
{
    unsigned char x[48];
    for (int i = 0; i < 48; i++) x[i] = (unsigned char)(0x61 + 29 * i + 83 * v);
    init_random_number(&drng_algorithm, x, 48);
}

static int keygen(int lo, int hi)
{
    unsigned long long a, b;
    seen = failed = 0; fail_lo = lo; fail_hi = hi; armed = 1;
    int rc = kem_keygen(pk, &a, sk, &b);
    armed = 0;
    return rc;
}

static int distinct_polys(void)
{
    int d = 0;
    for (int i = 0; i < WEAVER_K; i++) {
        int dup = 0;
        for (int j = 0; j < i; j++) if (!memcmp(sk + i * PB, sk + j * PB, PB)) dup = 1;
        d += !dup;
    }
    return d;
}

static int roundtrips(const unsigned char *key)
{
    unsigned long long a, b;
    int ok = 0;
    for (int t = 0; t < 8; t++) {
        kem_enc(pk, sizeof pk, k1, &a, ct, &b);
        kem_dec((unsigned char *)key, WEAVER_SECRETKEYBYTES, ct, sizeof ct, k2, &a);
        ok += !memcmp(k1, k2, sizeof k1);
    }
    return ok;
}

static void report(const char *name, int v, int lo, int hi)
{
    seed_drbg(v);
    int rc = keygen(lo, hi);
    int calls = seen, f = failed;
    printf("%s: rc=%d prf_calls=%d failed=%d distinct=%d/%d owner=%d/8\n",
           name, rc, calls, f, distinct_polys(), WEAVER_K, roundtrips(sk));
}

static void dec_case(int fault)
{
    unsigned long long a, b;
    seed_drbg(50);
    keygen(-1, -1);
    kem_enc(pk, sizeof pk, k1, &a, ct, &b);
    kem_dec(sk, sizeof sk, ct, sizeof ct, k2, &a);      /* previous session key in k2 */
    memcpy(prev, k2, sizeof prev);
    kem_enc(pk, sizeof pk, k1, &a, ct, &b);
    ct[5] ^= 1;                                         /* invalid ciphertext */
    failed = 0; fail_rkprf = fault;
    int rc = kem_dec(sk, sizeof sk, ct, sizeof ct, k2, &a);
    fail_rkprf = 0;
    printf("dec %s: rc=%d failed=%d ss_is_previous_key=%d\n", fault ? "rkprf fault" : "control", rc, failed,
           !memcmp(k2, prev, sizeof prev));
}

static FILE *open_in(const char *d, const char *f, const char *m)
{
    char p[4096];
    snprintf(p, sizeof p, "%s/%s", d, f);
    FILE *fp = fopen(p, m);
    if (!fp) { perror(p); exit(2); }
    return fp;
}

static int mq(int x) { x %= WEAVER_Q; return x < 0 ? x + WEAVER_Q : x; }

static void gen(const char *dir)
{
    seed_drbg(7);
    int rc = getenv("NGCC_CONTROL") ? keygen(-1, -1) : keygen(1, WEAVER_K - 1);
    FILE *f = open_in(dir, "pk.bin", "wb"); fwrite(pk, 1, sizeof pk, f); fclose(f);
    f = open_in(dir, "sk.bin", "wb"); fwrite(sk, 1, sizeof sk, f); fclose(f);

    /* attacker, from pk only */
    static polyvec a[WEAVER_K];
    static int16_t col[WEAVER_N][WEAVER_K * WEAVER_N];
    polyvec t, u, r;
    const uint8_t *seed = pk + WEAVER_PK_POLYVECBYTES;
    polyvec_decompress_pk(&t, pk);
    gen_matrix(a, seed, 0);                              /* gen_a in indcpa_keypair_derand */
    for (int c = 0; c < WEAVER_N; c++) {
        memset(&u, 0, sizeof u);
        for (int i = 0; i < WEAVER_K; i++) u.vec[i].coeffs[c] = 1;
        polyvec_ntt(&u);
        for (int i = 0; i < WEAVER_K; i++) polyvec_basemul_acc_montgomery(&r.vec[i], &a[i], &u);
        polyvec_invntt_tomont(&r);
        polyvec_reduce(&r);
        for (int j = 0; j < WEAVER_K; j++)
            for (int k = 0; k < WEAVER_N; k++) col[c][j * WEAVER_N + k] = (int16_t)mq(r.vec[j].coeffs[k]);
    }
    f = open_in(dir, "inst.txt", "w");
    fprintf(f, "%d %d %d %d\n", WEAVER_N, WEAVER_K * WEAVER_N, WEAVER_Q, WEAVER_DT);
    for (int j = 0; j < WEAVER_K; j++)
        for (int k = 0; k < WEAVER_N; k++) {
            for (int c = 0; c < WEAVER_N; c++) fprintf(f, "%d ", col[c][j * WEAVER_N + k]);
            fprintf(f, "%d\n", mq(t.vec[j].coeffs[k]));
        }
    fclose(f);
    printf("gen: rc=%d failed=%d distinct=%d/%d owner=%d/8\n", rc, failed, distinct_polys(), WEAVER_K, roundtrips(sk));
}

static void check(const char *dir)
{
    FILE *f = open_in(dir, "pk.bin", "rb");
    if (fread(pk, 1, sizeof pk, f) != sizeof pk) exit(2);
    fclose(f);
    f = open_in(dir, "sk.bin", "rb");
    if (fread(sk, 1, sizeof sk, f) != sizeof sk) exit(2);
    fclose(f);
    polyvec s;
    memset(&s, 0, sizeof s);
    char path[4096];
    snprintf(path, sizeof path, "%s/s0.txt", dir);
    if (!(f = fopen(path, "r"))) { printf("check: no solution\n"); return; }
    for (int c = 0; c < WEAVER_N; c++) {
        int x;
        if (fscanf(f, "%d", &x) != 1) { printf("check: no solution\n"); return; }
        for (int i = 0; i < WEAVER_K; i++) s.vec[i].coeffs[c] = (int16_t)x;
    }
    fclose(f);
    polyvec_ntt(&s);
    polyvec_reduce(&s);
    memset(ska, 0, sizeof ska);
    polyvec_tobytes(ska, &s);
    memcpy(ska + WEAVER_INDCPA_SECRETKEYBYTES, pk, WEAVER_PUBLICKEYBYTES);
    hash_h(ska + WEAVER_SK_HPK_OFFSET, pk, WEAVER_PUBLICKEYBYTES);
    memset(ska + WEAVER_SK_Z_OFFSET, 0x5C, WEAVER_SYMBYTES);
    int same = !memcmp(ska, sk, WEAVER_INDCPA_SECRETKEYBYTES);
    seed_drbg(99);
    printf("check: attacker=%d/8 same_as_owner=%d\n", roundtrips(ska), same);
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "gen")) { gen(argv[2]); return 0; }
    if (argc == 3 && !strcmp(argv[1], "check")) { check(argv[2]); return 0; }
    report("control", 1, -1, -1);
    report("fail call 1", 2, 1, 1);
    report("fail calls 1..K-1", 3, 1, WEAVER_K - 1);
    report("fail calls 0..K-1", 4, 0, WEAVER_K - 1);
    dec_case(0);
    dec_case(1);
    return 0;
}
