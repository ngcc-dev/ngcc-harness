/* kem-34-7 (extension): Rudraksh2's indcpa_keypair samples every s_j and
 * every e_i through one stack buffer buf1 and drops the status of each
 * pseudoXOF call. When the helper cannot allocate, buf1 keeps the previous
 * sample, so failed e-calls give e_i = s_{L-1}, the public key becomes
 * b = A*s_hat + s_hat_{L-1} with no noise, and kem_keygen still returns 0.
 *
 * Linked with -Wl,--wrap=malloc. During kem_keygen the wrapper counts the
 * allocations of the size pseudoXOF requests for a noise call
 * (KEM_SYMBYTES + 1 + 4 bytes); the first L are the s-calls, the next L the
 * e-calls. Cases:
 *   control  no failure;
 *   e-calls  the message allocation of each of the L e-calls fails once;
 *   persist  every allocation fails from the first e-call to the end of
 *            kem_keygen (H(pk) and z in sk are then left unwritten too).
 * Attacker (public key only): expands A with the tree's gen_matrix, builds the
 * linear map s_hat -> A*s_hat + s_hat_{L-1} with the tree's own basemul,
 * solves it mod q, accepts the solution only if its inverse NTT takes at most
 * 2*eta+1 distinct values, and assembles sk' = s_hat' || pk || H(pk) || z.
 * An honest sender then encapsulates to pk; owner's and attacker's
 * decapsulations are compared with the sender's key. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include KEM_HEADER
#include "params.h"
#include "drng.h"
#include "poly.h"
#include "polyvec.h"
#include "indcpa.h"
#include "symmetric.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);

#define NOISE_SZ (KEM_SYMBYTES + 1 + 4)
#define NN (KEM_L * KEM_N)
enum { CONTROL, ECALLS, PERSIST };
static int armed, mode, noise_seen, persisting, failed;

void *__wrap_malloc(size_t n)
{
    if (armed) {
        if (n == NOISE_SZ) {
            int idx = noise_seen++;
            if (mode == ECALLS && idx >= KEM_L && idx < 2 * KEM_L) { failed++; return NULL; }
            if (mode == PERSIST && idx == KEM_L) persisting = 1;
        }
        if (persisting) { failed++; return NULL; }
    }
    return __real_malloc(n);
}

static int mq(int64_t x) { x %= KEM_Q; return (int)(x < 0 ? x + KEM_Q : x); }
static int inv(int a)
{
    int64_t r = 1, b = a, e = KEM_Q - 2;
    while (e) { if (e & 1) r = r * b % KEM_Q; b = b * b % KEM_Q; e >>= 1; }
    return (int)r;
}

static int32_t M[NN][NN + 1];
static int nz[NN + 1];

/* Attacker: pk -> s_hat'. Returns the rank of the linear map. */
static int solve(const unsigned char *pk, polyvec *s)
{
    static polyvec a[KEM_L];
    polyvec b, u;
    poly t;
    uint8_t seed[KEM_SYMBYTES];
    int rank = 0, piv[NN];

    unpack_pk(&b, seed, pk);
    gen_matrix(a, seed, 1); /* gen_a in indcpa_keypair */
    for (int k = 0; k < KEM_L; k++)
        for (int c = 0; c < KEM_N; c++) {
            int col = k * KEM_N + c;
            memset(&u, 0, sizeof u);
            u.vec[k].coeffs[c] = 1;
            for (int i = 0; i < KEM_L; i++) {
                polyvec_basemul_acc_montgomery(&t, &a[i], &u);
                for (int r = 0; r < KEM_N; r++)
                    M[i * KEM_N + r][col] = mq(t.coeffs[r] + (k == KEM_L - 1 && r == c));
            }
        }
    for (int i = 0; i < KEM_L; i++)
        for (int r = 0; r < KEM_N; r++)
            M[i * KEM_N + r][NN] = mq(b.vec[i].coeffs[r]);

    for (int col = 0; col < NN; col++) {
        int p = -1;
        for (int r = rank; r < NN; r++) if (M[r][col]) { p = r; break; }
        if (p < 0) continue;
        if (p != rank)
            for (int j = 0; j <= NN; j++) { int32_t x = M[p][j]; M[p][j] = M[rank][j]; M[rank][j] = x; }
        int iv = inv(M[rank][col]), m = 0;
        for (int j = col; j <= NN; j++)
            if (M[rank][j]) { M[rank][j] = mq((int64_t)M[rank][j] * iv); nz[m++] = j; }
        for (int r = 0; r < NN; r++)
            if (r != rank && M[r][col]) {
                int64_t f = M[r][col];
                for (int x = 0; x < m; x++) M[r][nz[x]] = mq(M[r][nz[x]] - f * M[rank][nz[x]]);
            }
        piv[rank++] = col;
    }
    memset(s, 0, sizeof *s);
    for (int r = 0; r < rank; r++) s->vec[piv[r] / KEM_N].coeffs[piv[r] % KEM_N] = (int16_t)M[r][NN];
    return rank;
}

static void seed_drbg(int v)
{
    unsigned char x[48];
    for (int i = 0; i < 48; i++) x[i] = (unsigned char)(0x3C + 17 * i + 101 * v);
    init_random_number(&drng_algorithm, x, 48);
}

static void run(const char *name, int md, int v)
{
    unsigned long long pkl, skl, ssl, ctl;
    unsigned char *pk = calloc(1, KEM_PUBLICKEYBYTES), *sk = calloc(1, KEM_SECRETKEYBYTES);
    unsigned char *ska = calloc(1, KEM_SECRETKEYBYTES), *ct = calloc(1, KEM_CIPHERTEXTBYTES);
    unsigned char ss[KEM_SSBYTES], so[KEM_SSBYTES], sa[KEM_SSBYTES];
    polyvec sh, st, sc;

    seed_drbg(v);
    mode = md; noise_seen = persisting = failed = 0; armed = 1;
    int rc = kem_keygen(pk, &pkl, sk, &skl);
    armed = 0; persisting = 0;
    int calls = noise_seen;

    /* attacker, from pk only */
    int rank = solve(pk, &sh);
    sc = sh;
    polyvec_invntt_tomont(&sc);
    static unsigned char seen[KEM_Q];
    memset(seen, 0, sizeof seen);
    int distinct = 0;
    for (int k = 0; k < KEM_L; k++)
        for (int c = 0; c < KEM_N; c++) {
            int x = mq(sc.vec[k].coeffs[c]);
            if (!seen[x]) { seen[x] = 1; distinct++; }
        }
    int accept = distinct <= 2 * KEM_ETA + 1;
    pack_sk(ska, &sh);
    memcpy(ska + KEM_INDCPA_SECRETKEYBYTES, pk, KEM_INDCPA_PUBLICKEYBYTES);
    hash_h(ska + KEM_SECRETKEYBYTES - 2 * KEM_SYMBYTES, pk, KEM_PUBLICKEYBYTES);
    memset(ska + KEM_SECRETKEYBYTES - KEM_SYMBYTES, 0x77, KEM_SYMBYTES);

    /* check only: does the solution equal the owner's s_hat? */
    unpack_sk(&st, sk);
    int same = 1;
    for (int k = 0; k < KEM_L; k++)
        for (int c = 0; c < KEM_N; c++)
            if (mq(st.vec[k].coeffs[c]) != mq(sh.vec[k].coeffs[c])) same = 0;

    int own = 0, att = 0;
    for (int t = 0; t < 8; t++) {
        kem_enc(pk, KEM_PUBLICKEYBYTES, ss, &ssl, ct, &ctl);
        kem_dec(sk, KEM_SECRETKEYBYTES, ct, KEM_CIPHERTEXTBYTES, so, &ssl);
        kem_dec(ska, KEM_SECRETKEYBYTES, ct, KEM_CIPHERTEXTBYTES, sa, &ssl);
        own += !memcmp(so, ss, KEM_SSBYTES);
        att += accept && !memcmp(sa, ss, KEM_SSBYTES);
    }
    printf("%s: rc=%d noise_calls=%d failed=%d rank=%d/%d distinct=%d accept=%d same=%d owner=%d/8 attacker=%d/8\n",
           name, rc, calls, failed, rank, NN, distinct, accept, same, own, att);
    free(pk); free(sk); free(ska); free(ct);
}

int main(void)
{
    run("control", CONTROL, 1);
    run("e-calls", ECALLS, 2);
    run("persist", PERSIST, 3);
    return 0;
}
