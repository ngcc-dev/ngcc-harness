/* kem-32-6: chosen-ciphertext check of the QCTM decapsulation failure path.
 *
 * Built by kem-32/reproduce_opt_decode_fallback.sh against one unmodified QCTM
 * tree (Optimized or Reference) and the official api/drng.c. Every KEM call
 * goes through the submitted KEM_AlgorithmInstance.c (kem_keygen, kem_enc,
 * kem_dec, compiled with -DAPI_PKC_KAT_DRNG_BRIDGE as in kem-32/Makefile).
 *
 * The attacker uses only pk (public columns H_j via the public, linear
 * encrypt_nied), the target ciphertext C* and kem_dec on ciphertexts != C*.
 * Its test value P(C) = SHAKE256(0x01 || e_fixed || C), e_fixed = {0,...,w-1},
 * is computed with OpenSSL, not with the candidate's hash. The secret s in sk
 * is read only to label the other answers as the implicit-rejection value.
 *
 * usage: driver MODE FLIPS BERLCTL TARGETS FULL [48-byte DRNG seed, hex]
 *   MODE oracle: fixed queries with ground truth; attack: oracle + recovery
 *   FLIPS: in-support and out-of-support columns tested in the oracle part
 *   BERLCTL 1: repeat the low-weight queries with QCTM_LOCATE_BERL=1
 *   TARGETS: challenge ciphertexts attacked; FULL 1: scan all n columns
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include "scheme_api.h"
#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
int encrypt_nied(unsigned char *syndrome, int *e, unsigned char *pk);

#define N LENGTH
#define W ERROR_WEIGHT
#define CTB CRYPTO_CIPHERTEXTBYTES
#define SSB CRYPTO_BYTES
#define EB ((N + 7) / 8)

static unsigned char *pk, *sk, s_lsb[EB], efix[EB];
static unsigned long long pkl, skl;

static void shake(unsigned char *out, unsigned char b, const unsigned char *e,
                  const unsigned char *ct)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c || !EVP_DigestInit_ex(c, EVP_shake256(), NULL) ||
        !EVP_DigestUpdate(c, &b, 1) || !EVP_DigestUpdate(c, e, EB) ||
        !EVP_DigestUpdate(c, ct, CTB) || !EVP_DigestFinalXOF(c, out, SSB)) {
        fprintf(stderr, "OpenSSL SHAKE256 failed\n");
        exit(2);
    }
    EVP_MD_CTX_free(c);
}

/* Column j of the public parity-check matrix from pk alone: encrypt_nied
 * XORs the w listed columns, and column 0 is the unit vector of row 0. */
static void column(unsigned char *h, int j)
{
    int e[W];
    unsigned char a[CTB], z[CTB];
    memset(e, 0, sizeof e);
    encrypt_nied(z, e, pk);
    e[0] = j;
    encrypt_nied(a, e, pk);
    for (int i = 0; i < CTB; i++) h[i] = a[i] ^ z[i];
    h[0] ^= 1;
}

static unsigned long long rnd64(void)
{
    static FILE *f;
    unsigned long long x;
    if (!f) f = fopen("/dev/urandom", "rb");
    if (!f || fread(&x, sizeof x, 1, f) != 1) exit(2);
    return x;
}

static void random_support(int *e)
{
    static unsigned char used[N];
    memset(used, 0, sizeof used);
    for (int i = 0; i < W;) {
        int j = (int)(rnd64() % N);
        if (!used[j]) { used[j] = 1; e[i++] = j; }
    }
}

static void to_vec(unsigned char *v, const int *pos, int cnt)
{
    memset(v, 0, EB);
    for (int i = 0; i < cnt; i++) v[pos[i] / 8] |= (unsigned char)(1u << (pos[i] % 8));
}

/* kem_dec(C), labelled: P = public value SHAKE256(01||e_fixed||C),
 * R = implicit rejection H(0,s,C), H = H(1,e,C) for a supplied e, ? = other */
static char dec_class(const unsigned char *c, const unsigned char *e_honest)
{
    unsigned char k[SSB], p[SSB], r[SSB], h[SSB], cc[CTB];
    unsigned long long kl = 0;
    memcpy(cc, c, CTB);
    if (kem_dec(sk, skl, cc, CTB, k, &kl) != 0 || kl != SSB) {
        fprintf(stderr, "kem_dec returned an error\n");
        exit(2);
    }
    shake(p, 1, efix, c);
    shake(r, 0, s_lsb, c);
    if (!memcmp(k, p, SSB)) return 'P';
    if (!memcmp(k, r, SSB)) return 'R';
    if (e_honest) {
        shake(h, 1, e_honest, c);
        if (!memcmp(k, h, SSB)) return 'H';
    }
    return '?';
}

static void add_col(unsigned char *dst, const unsigned char *src, int j)
{
    unsigned char h[CTB];
    column(h, j);
    for (int b = 0; b < CTB; b++) dst[b] = src[b] ^ h[b];
}

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

int main(int argc, char **argv)
{
    if (argc < 6) {
        fprintf(stderr, "usage: %s oracle|attack FLIPS BERLCTL TARGETS FULL [seedhex]\n", argv[0]);
        return 2;
    }
    int is_attack = !strcmp(argv[1], "attack");
    int flips = atoi(argv[2]), berlctl = atoi(argv[3]);
    int targets = atoi(argv[4]), full = atoi(argv[5]);
    unsigned char seed[48];
    double t0;

    if (flips < 1 || flips > 16) flips = 6;
    if (argc > 6 && strlen(argv[6]) == 96) {
        for (int i = 0; i < 48; i++) sscanf(argv[6] + 2 * i, "%2hhx", &seed[i]);
    } else {
        for (int i = 0; i < 48; i += 8) { unsigned long long x = rnd64(); memcpy(seed + i, &x, 8); }
    }
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;
    printf("PARAMS %s n=%d w=%d ct=%d ss=%d drng_seed=", CRYPTO_ALGNAME, N, W, CTB, SSB);
    for (int i = 0; i < 48; i++) printf("%02x", seed[i]);
    printf("\n");
    fflush(stdout);

    pk = malloc(CRYPTO_PUBLICKEYBYTES);
    sk = malloc(CRYPTO_SECRETKEYBYTES);
    if (!pk || !sk) return 2;
    t0 = now();
    if (kem_keygen(pk, &pkl, sk, &skl) != 0) { puts("keygen failed"); return 2; }
    printf("keygen %.1f s\n", now() - t0);
    for (int i = 0; i < N; i++)   /* evaluator-only: s, to label rejection answers */
        if ((sk[SECRETKEY_S_OFFSET + i / 8] >> (7 - i % 8)) & 1) s_lsb[i / 8] |= (unsigned char)(1u << (i % 8));
    for (int i = 0; i < W; i++) efix[i / 8] |= (unsigned char)(1u << (i % 8));

    {   /* the public column map is linear and matches encrypt_nied */
        int e[W];
        unsigned char c[CTB], acc[CTB], h[CTB];
        random_support(e);
        encrypt_nied(c, e, pk);
        memset(acc, 0, CTB);
        for (int i = 0; i < W; i++) { column(h, e[i]); for (int b = 0; b < CTB; b++) acc[b] ^= h[b]; }
        printf("CHECK public columns: sum of H_j over a weight-w support equals encrypt_nied: %d\n",
               !memcmp(acc, c, CTB));
        if (memcmp(acc, c, CTB)) return 2;
    }

    {
        int e[W];
        static int in_e[N];
        unsigned char c[CTB], c2[CTB], low[CTB], ev[EB], ct[CTB], k1[SSB], k2[SSB];
        unsigned long long l1, l2;
        char rin[17] = {0}, rout[17] = {0}, cw;
        int nin = 0, nout = 0;

        kem_enc(pk, pkl, k1, &l1, ct, &l2);
        kem_dec(sk, skl, ct, CTB, k2, &l1);
        printf("CONTROL honest kem_enc/kem_dec round trip: %s\n", memcmp(k1, k2, SSB) ? "MISMATCH" : "ok");
        memset(low, 0, CTB);               /* weight w-1: H_0 + ... + H_{w-2} */
        for (int j = 0; j < W - 1; j++) add_col(low, low, j);
        t0 = now();
        cw = dec_class(low, NULL);
        printf("QUERY weight-(w-1) syndrome H_0+...+H_{w-2}: %c (%.1f ms)\n", cw, 1e3 * (now() - t0));
        random_support(e);                 /* honest syndrome, e known as ground truth */
        to_vec(ev, e, W);
        encrypt_nied(c, e, pk);
        for (int i = 0; i < W; i++) in_e[e[i]] = 1;
        printf("CONTROL honest syndrome of a known weight-w e: %c\n", dec_class(c, ev));
        for (int k = 0; k < flips; k++) { add_col(c2, c, e[k]); rin[nin++] = dec_class(c2, ev); }
        for (int j = (int)(rnd64() % N); nout < flips; j = (j + 1 + (int)(rnd64() % 997)) % N) {
            if (in_e[j]) continue;
            add_col(c2, c, j);
            rout[nout++] = dec_class(c2, ev);
        }
        printf("QUERY C+H_j, j in supp(e)  (%d columns): %s\n", flips, rin);
        printf("QUERY C+H_j, j not in supp (%d columns): %s\n", flips, rout);
        if (berlctl) {                     /* the candidate's own fail-closed switch */
            setenv("QCTM_LOCATE_BERL", "1", 1);
            for (int k = 0; k < flips; k++) { add_col(c2, c, e[k]); rin[k] = dec_class(c2, ev); }
            cw = dec_class(low, NULL);
            unsetenv("QCTM_LOCATE_BERL");
            printf("CONTROL QCTM_LOCATE_BERL=1: weight-(w-1) syndrome: %c; C+H_j, j in supp(e): %s\n", cw, rin);
        }
        printf("LEGEND P = public SHAKE256(01||e_fixed||C), R = implicit rejection H(0,s,C), H = H(1,e,C)\n");
        fflush(stdout);
        if (!is_attack) return 0;
    }

    for (int t = 0; t < targets; t++) {
        unsigned char cs[CTB], ks[SSB], c[CTB], base[CTB], erec[EB], chk[CTB], kr[SSB];
        static unsigned char found[N];
        unsigned long long l1, l2;
        int pos[W], hits = 0, q = 0, extra = 0, nrej = 0, nother = 0, same = 0, okc = 0;
        int hits1, q1, rounds = 0;

        if (kem_enc(pk, pkl, ks, &l1, cs, &l2) != 0) return 2;
        memset(found, 0, sizeof found);
        t0 = now();
        /* pass 1: C* + H_j is a weight-(w-1) syndrome iff j is in supp(e*) */
        for (int j = 0; j < N; j++) {
            if (hits == W && !full) break;
            add_col(c, cs, j);
            if (!memcmp(c, cs, CTB)) { same++; continue; }
            char cl = dec_class(c, NULL);
            q++;
            if (cl == 'P') { if (hits < W) { pos[hits] = j; found[j] = 1; } else extra++; hits++; }
            else if (cl == 'R') nrej++;
            else nother++;
        }
        hits1 = hits; q1 = q;
        /* completion, only if pass 1 missed positions: for a found a, C* + H_a + H_j
         * has weight w-2 if j is in supp(e*) and weight w otherwise */
        for (int r = 0; hits < W && r < hits && r < 8; r++) {
            rounds++;
            add_col(base, cs, pos[r]);
            for (int j = 0; j < N && hits < W; j++) {
                if (found[j]) continue;
                add_col(c, base, j);
                if (!memcmp(c, cs, CTB)) { same++; continue; }
                q++;
                if (dec_class(c, NULL) == 'P') { pos[hits++] = j; found[j] = 1; }
            }
        }
        double dt = now() - t0;
        int nrec = hits < W ? hits : W;
        to_vec(erec, pos, nrec);
        if (nrec == W) { encrypt_nied(chk, pos, pk); okc = !memcmp(chk, cs, CTB); }
        shake(kr, 1, erec, cs);
        printf("TARGET %d: pass-1 queries=%d public-value answers=%d (beyond w: %d) rejection answers=%d other=%d; "
               "completion rounds=%d queries=%d; total queries=%d (equal to C*: %d) "
               "H*e_rec==C*: %d recovered K == encapsulated K*: %d time=%.1f s (%.2f ms/query)\n",
               t, q1, hits1 > W ? W : hits1, extra, nrej, nother, rounds, q - q1, q, same, okc,
               !memcmp(kr, ks, SSB), dt, 1e3 * dt / q);
        fflush(stdout);
    }
    return 0;
}
