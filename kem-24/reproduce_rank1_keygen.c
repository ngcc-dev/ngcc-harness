/* kem-24 (new): MORNING-Scabbard's gen_s samples all L secret polynomials
 * through one stack buffer and drops the pseudoXOF status. When the helper's
 * message allocation fails, cbd() re-reads the previous polynomial's bytes, so
 * s_i = s_(i-1), and kem_keygen still returns 0.
 *
 * Linked with -Wl,--wrap=malloc. During kem_keygen the wrapper counts the
 * allocations of the size pseudoXOF requests for a gen_s call
 * (SCABBARD_SYMBYTES + 1 + 4 bytes; L of them in an unfaulted key generation).
 *
 *   ./prog         control, one failure at call 1, failures at calls 1..L-1,
 *                  failures at calls 0..L-1; prints rc, how many of the L
 *                  secret polynomials are distinct and owner round trips.
 *   ./prog gen D   key generation with failures at calls 1..L-1 (or none if
 *                  NGCC_CONTROL is set); writes D/pk.bin and D/sk.bin, and
 *                  D/inst.txt, the attacker's LWR instance computed from pk
 *                  alone: rows of the map s0 -> A^T (s0,...,s0) mod q (tree's own
 *                  gen_a and matrix_vector_mul) and t = b * 2^(EQ-EP).
 *   ./prog check D reads pk.bin and D/s0.txt (attacker's solution), assembles
 *                  sk' = (s0,...,s0) || pk || H(pk) || z, and compares its
 *                  decapsulations of 8 honest encapsulations to pk with the
 *                  sender's key; sk.bin is used only to report s0 == owner's. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "drng.h"
#include "auxfunc.h"
#include "poly.h"
#include "polyvec.h"
#include "packing.h"
#include KEM_HDR

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);

#define GEN_S_SZ (SCABBARD_SYMBYTES + 1 + 4)
#define D_BITS (SCABBARD_EQ - SCABBARD_EP)
static int armed, seen, fail_lo, fail_hi, failed;

void *__wrap_malloc(size_t n)
{
    if (armed && n == GEN_S_SZ) {
        int i = seen++;
        if (i >= fail_lo && i <= fail_hi) { failed++; return NULL; }
    }
    return __real_malloc(n);
}

static unsigned char pk[SCABBARD_PUBLICKEYBYTES], sk[SCABBARD_SECRETKEYBYTES], ska[SCABBARD_SECRETKEYBYTES];
static unsigned char ct[SCABBARD_CIPHERTEXTBYTES], k1[SCABBARD_SSBYTES], k2[SCABBARD_SSBYTES];

static void seed_drbg(int v)
{
    unsigned char x[48];
    for (int i = 0; i < 48; i++) x[i] = (unsigned char)(0x2B + 13 * i + 97 * v);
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

static int distinct_polys(const unsigned char *s)
{
    int d = 0;
    for (int i = 0; i < SCABBARD_L; i++) {
        int dup = 0;
        for (int j = 0; j < i; j++)
            if (!memcmp(s + i * SCABBARD_S_POLYBYTES, s + j * SCABBARD_S_POLYBYTES, SCABBARD_S_POLYBYTES)) dup = 1;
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
        kem_dec((unsigned char *)key, SCABBARD_SECRETKEYBYTES, ct, sizeof ct, k2, &a);
        ok += !memcmp(k1, k2, sizeof k1);
    }
    return ok;
}

static void report(const char *name, int v, int lo, int hi)
{
    seed_drbg(v);
    int rc = keygen(lo, hi);
    int calls = seen, f = failed;
    printf("%s: rc=%d gen_s_calls=%d failed=%d distinct=%d/%d owner=%d/8\n",
           name, rc, calls, f, distinct_polys(sk), SCABBARD_L, roundtrips(sk));
}

static FILE *open_in(const char *d, const char *f, const char *m)
{
    char p[4096];
    snprintf(p, sizeof p, "%s/%s", d, f);
    FILE *fp = fopen(p, m);
    if (!fp) { perror(p); exit(2); }
    return fp;
}

static void gen(const char *dir)
{
    seed_drbg(7);
    int rc = getenv("NGCC_CONTROL") ? keygen(-1, -1) : keygen(1, SCABBARD_L - 1);
    FILE *f = open_in(dir, "pk.bin", "wb"); fwrite(pk, 1, sizeof pk, f); fclose(f);
    f = open_in(dir, "sk.bin", "wb"); fwrite(sk, 1, sizeof sk, f); fclose(f);

    /* attacker, from pk only */
    static polyvec a[SCABBARD_L];
    polyvec b, u, r;
    uint8_t seed[SCABBARD_SYMBYTES];
    static uint16_t col[SCABBARD_N][SCABBARD_L * SCABBARD_N];
    unpack_pk(&b, seed, pk);
    gen_a(a, seed);
    for (int c = 0; c < SCABBARD_N; c++) {
        memset(&u, 0, sizeof u);
        for (int i = 0; i < SCABBARD_L; i++) u.vec[i].coeffs[c] = 1;
        matrix_vector_mul(&r, a, &u, 1);
        for (int j = 0; j < SCABBARD_L; j++)
            for (int k = 0; k < SCABBARD_N; k++)
                col[c][j * SCABBARD_N + k] = r.vec[j].coeffs[k] & SCABBARD_Q;
    }
    f = open_in(dir, "inst.txt", "w");
    fprintf(f, "%d %d %d %d\n", SCABBARD_N, SCABBARD_L * SCABBARD_N, SCABBARD_Q + 1, D_BITS);
    for (int j = 0; j < SCABBARD_L; j++)
        for (int k = 0; k < SCABBARD_N; k++) {
            for (int c = 0; c < SCABBARD_N; c++) fprintf(f, "%u ", col[c][j * SCABBARD_N + k]);
            fprintf(f, "%u\n", ((unsigned)b.vec[j].coeffs[k] << D_BITS) & SCABBARD_Q);
        }
    fclose(f);
    printf("gen: rc=%d failed=%d distinct=%d/%d owner=%d/8\n", rc, failed, distinct_polys(sk), SCABBARD_L, roundtrips(sk));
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
    char path[4096];
    snprintf(path, sizeof path, "%s/s0.txt", dir);
    if (!(f = fopen(path, "r"))) { printf("check: no solution\n"); return; }
    for (int c = 0; c < SCABBARD_N; c++) {
        int x;
        if (fscanf(f, "%d", &x) != 1) { printf("check: no solution\n"); return; }
        for (int i = 0; i < SCABBARD_L; i++) s.vec[i].coeffs[c] = (int16_t)x;
    }
    fclose(f);
    memset(ska, 0, sizeof ska);
    pack_sk(ska, &s);
    memcpy(ska + SCABBARD_INDCPA_SECRETKEYBYTES, pk, SCABBARD_INDCPA_PUBLICKEYBYTES);
    pseudoXOF(SCABBARD_SYMBYTES * 8, pk, SCABBARD_PUBLICKEYBYTES * 8, ska + SCABBARD_SECRETKEYBYTES - 2 * SCABBARD_SYMBYTES);
    memset(ska + SCABBARD_SECRETKEYBYTES - SCABBARD_SYMBYTES, 0x5C, SCABBARD_SYMBYTES);
    int same = !memcmp(ska, sk, SCABBARD_INDCPA_SECRETKEYBYTES);
    seed_drbg(99);
    printf("check: attacker=%d/8 same_as_owner=%d\n", roundtrips(ska), same);
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "gen")) { gen(argv[2]); return 0; }
    if (argc == 3 && !strcmp(argv[1], "check")) { check(argv[2]); return 0; }
    report("control", 1, -1, -1);
    report("fail call 1", 2, 1, 1);
    report("fail calls 1..L-1", 5, 1, SCABBARD_L - 1);
    report("fail calls 0..L-1", 4, 0, SCABBARD_L - 1);
    return 0;
}
