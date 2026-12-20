/* kex-05 Loom (ICCS build): the KEM noise PRF weaver_iccs_prf returns void
 * and drops the status of the contest pseudoXOF (loom/symmetric-iccs.c:55-62).
 * poly_getnoise_eta1 decodes the stack buffer it passed to prf()
 * (kem/poly.c:116-121); after a failed allocation that buffer still holds the
 * previous sample, so s_i = s_(i-1). crypto_kem_keypair returns 0
 * (kem/kem_cpaf.c:50-56), crypto_loom_init (loom/loom.c:310) proceeds and
 * sends the public key in msg1 (:316).
 *
 * Built by kex-05/reproduce_kem_prf_alloc_failure.sh against the unmodified
 * LoomKEX-N reference sources, linked with -Wl,--wrap=malloc and
 * --wrap=<ns>_keypair,--wrap=<ns>_poly_getnoise_eta1. The keypair wrapper counts, inside the initiator's
 * KEM key generation only, the pseudoXOF allocations of prf()'s size
 * (WEAVER_SYMBYTES + 1 + 4 bytes; K per key generation) and fails the chosen
 * ones; a poly_getnoise_eta1 wrapper records the sampled secret polynomials
 * for the report.
 *
 *   ./prog            per mode (control: no failure; "1..K-1": calls 1..K-1
 *                     fail): one Loom session through the unmodified KEX API;
 *                     rc of all six calls, agreement of the session keys,
 *                     distinct secret polynomials; then the attacker test:
 *                     with sk' = NTT(s0, ..., s0) built from the first secret
 *                     polynomial only, decapsulate the ciphertext in msg2 and
 *                     derive the session key from (K, NI, NR) of msg1/msg2.
 *   ./prog gen D      faulted session (control if NGCC_CONTROL is set); writes
 *                     D/msg1.bin, D/msg2.bin, D/ss.bin (initiator's session
 *                     key), D/s_owner.bin (owner's sampled secret, used only
 *                     for the report) and the attacker's instance D/inst.txt computed
 *                     from the pk in msg1 alone: rows of
 *                     s0 -> InvNTT(A o NTT(s0, ..., s0)) mod q (the tree's own
 *                     gen_matrix, NTT and basemul) and t = Decompress_dt(pk).
 *   ./prog check D    reads s0.txt (solver output), msg1.bin, msg2.bin and
 *                     compares the session key derived from them with ss.bin.
 * Own keys, local only. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "drng.h"
#include "kem.h"
#include "indcpa.h"
#include "poly.h"
#include "polyvec.h"
#include "prf_mac.h"

#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
#define WRAP(x) CAT(__wrap_, x) /* x is the namespaced macro */
#define REAL(x) CAT(__real_, x)

typedef unsigned long long U;
U kex_get_pk_len_bytes(void), kex_get_sk_len_bytes(void), kex_get_sta_len_bytes(void),
    kex_get_stb_len_bytes(void), kex_get_ss_len_bytes(void), kex_get_total_msg_len_bytes(void);
int kex_init_a(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_init_b(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass1_msg_a(unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass2_msg_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass3_msg_a(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass4_msg_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_derive_ss_a(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *);
int kex_derive_ss_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *);

DRNG_ctx drng_algorithm;

/* ---- fault injection inside the initiator's KEM key generation only ---- */
#define PRF_SZ (WEAVER_SYMBYTES + 1 + 4)
void *__real_malloc(size_t);
static int armed, seen, fail_lo = -1, fail_hi = -1, failed;
void *__wrap_malloc(size_t n)
{
    if (armed && n == PRF_SZ) {
        int i = seen++;
        if (i >= fail_lo && i <= fail_hi) { failed++; return NULL; }
    }
    return __real_malloc(n);
}
static poly samp[WEAVER_K];
static int nsamp;
void REAL(poly_getnoise_eta1)(poly *r, const uint8_t *seed, uint8_t nonce);
void WRAP(poly_getnoise_eta1)(poly *r, const uint8_t *seed, uint8_t nonce)
{
    REAL(poly_getnoise_eta1)(r, seed, nonce);
    if (armed && nsamp < WEAVER_K) samp[nsamp++] = *r;
}
int REAL(crypto_kem_keypair)(uint8_t *pk, uint8_t *sk);
int WRAP(crypto_kem_keypair)(uint8_t *pk, uint8_t *sk)
{
    seen = failed = 0; nsamp = 0; armed = 1;
    int r = REAL(crypto_kem_keypair)(pk, sk);
    armed = 0;
    return r;
}

static void seed_drbg(int v)
{
    unsigned char x[48];
    for (int i = 0; i < 48; i++) x[i] = (unsigned char)(0x2b + 31 * i + 97 * v);
    init_random_number(&drng_algorithm, x, 48);
}

static U PK, SK, STA, STB, SS, ML;
static unsigned char *m[5], *ka, *kb;
static U ml[5];
static int rc[6];

/* one session with fresh long-term keys; returns 1 if every call succeeds and the keys agree */
static int session(int v)
{
    unsigned char *pka = calloc(PK, 1), *ska = calloc(SK, 1), *pkb = calloc(PK, 1), *skb = calloc(SK, 1);
    unsigned char *sta = calloc(STA, 1), *stb = calloc(STB, 1);
    U a = PK, b = SK, sal = STA, sbl = STB, kal = SS, kbl = SS;
    seed_drbg(v);
    kex_init_a(pka, &a, ska, &b, sta, &sal);
    a = PK; b = SK;
    kex_init_b(pkb, &a, skb, &b, stb, &sbl);
    for (int i = 0; i < 5; i++) { memset(m[i], 0, ML); ml[i] = 0; }
    memset(ka, 0, SS); memset(kb, 0x55, SS);
    rc[0] = kex_generate_pass1_msg_a(ska, SK, pkb, PK, sta, &sal, m[1], &ml[1]);
    rc[1] = kex_generate_pass2_msg_b(skb, SK, pka, PK, m[1], ml[1], stb, &sbl, m[2], &ml[2]);
    rc[2] = kex_generate_pass3_msg_a(ska, SK, pkb, PK, m[2], ml[2], sta, &sal, m[3], &ml[3]);
    rc[3] = kex_generate_pass4_msg_b(skb, SK, pka, PK, m[3], ml[3], stb, &sbl, m[4], &ml[4]);
    rc[4] = kex_derive_ss_a(ska, SK, pkb, PK, m[4], ml[4], sta, sal, ka, &kal);
    rc[5] = kex_derive_ss_b(skb, SK, pka, PK, m[3], ml[3], stb, sbl, kb, &kbl);
    free(pka); free(ska); free(pkb); free(skb); free(sta); free(stb);
    for (int i = 0; i < 6; i++) if (rc[i] < 0) return 0;
    return kal == SS && kbl == SS && !memcmp(ka, kb, SS);
}

static int distinct_polys(void)
{
    int d = 0;
    for (int i = 0; i < nsamp; i++) {
        int dup = 0;
        for (int j = 0; j < i; j++) if (!memcmp(samp[i].coeffs, samp[j].coeffs, sizeof samp[i].coeffs)) dup = 1;
        d += !dup;
    }
    return d;
}

/* attacker: given s0 (plain domain), msg1 and msg2, derive the session key */
static int attacker_key(uint8_t *out, const int16_t *s0, const unsigned char *msg1, const unsigned char *msg2)
{
    polyvec s;
    uint8_t skp[WEAVER_SECRETKEYBYTES], k[LOOM_KEM_SSBYTES], mki[LOOM_MACBYTES], mkr[LOOM_MACBYTES];
    memset(&s, 0, sizeof s);
    for (int i = 0; i < WEAVER_K; i++)
        for (int c = 0; c < WEAVER_N; c++) s.vec[i].coeffs[c] = s0[c];
    polyvec_ntt(&s);
    polyvec_reduce(&s);
    memset(skp, 0, sizeof skp);
    polyvec_tobytes(skp, &s);
    const uint8_t *ct = msg2 + LOOM_SPIBYTES;
    const uint8_t *ni = msg1 + LOOM_SPIBYTES + LOOM_KEM_PKBYTES;
    const uint8_t *nr = msg2 + LOOM_SPIBYTES + LOOM_KEM_CTBYTES;
    if (crypto_kem_dec_rigid(k, ct, skp) != 0) return -1;
    return loom_prf_derive(out, mki, mkr, k, ni, nr);
}

static int mq(int x) { x %= WEAVER_Q; return x < 0 ? x + WEAVER_Q : x; }

/* the owner's s0 as sampled (plain domain), recorded by the poly_getnoise_eta1 wrapper */
static int owner_plain_s0(int16_t *s0)
{
    if (nsamp < 1) return -1;
    memcpy(s0, samp[0].coeffs, sizeof samp[0].coeffs);
    return 0;
}

static void report(const char *name, int v, int lo, int hi)
{
    fail_lo = lo; fail_hi = hi;
    int ok = session(v);
    int f = failed, calls = seen;
    fail_lo = fail_hi = -1;
    int16_t s0[WEAVER_N];
    uint8_t key[LOOM_KEM_SSBYTES];
    int att = 0;
    if (owner_plain_s0(s0) == 0 && attacker_key(key, s0, m[1], m[2]) == 0) att = !memcmp(key, ka, LOOM_KEM_SSBYTES);
    printf("%s: rc=%d,%d,%d,%d,%d,%d session_keys_agree=%d prf_calls=%d failed=%d distinct=%d/%d s0_only_key_gives_session_key=%d\n",
           name, rc[0], rc[1], rc[2], rc[3], rc[4], rc[5], ok, calls, f, distinct_polys(), WEAVER_K, att);
}

static FILE *open_in(const char *d, const char *f, const char *mode)
{
    char p[4096];
    snprintf(p, sizeof p, "%s/%s", d, f);
    FILE *fp = fopen(p, mode);
    if (!fp) { perror(p); exit(2); }
    return fp;
}

static void wr(const char *d, const char *f, const void *p, size_t n)
{
    FILE *fp = open_in(d, f, "wb");
    if (fwrite(p, 1, n, fp) != n) exit(2);
    fclose(fp);
}

static void rd(const char *d, const char *f, void *p, size_t n)
{
    FILE *fp = open_in(d, f, "rb");
    if (fread(p, 1, n, fp) != n) exit(2);
    fclose(fp);
}

static void gen(const char *dir)
{
    if (getenv("NGCC_CONTROL")) { fail_lo = fail_hi = -1; } else { fail_lo = 1; fail_hi = WEAVER_K - 1; }
    int ok = session(7);
    fail_lo = fail_hi = -1;
    wr(dir, "msg1.bin", m[1], LOOM_MSG1BYTES);
    wr(dir, "msg2.bin", m[2], LOOM_MSG2BYTES);
    wr(dir, "ss.bin", ka, LOOM_KEM_SSBYTES);
    wr(dir, "s_owner.bin", samp, sizeof samp);

    /* attacker, from the pk in msg1 only */
    static polyvec a[WEAVER_K];
    static int16_t col[WEAVER_N][WEAVER_K * WEAVER_N];
    polyvec t, u, r;
    const uint8_t *pk = m[1] + LOOM_SPIBYTES;
    const uint8_t *seed = pk + WEAVER_PK_POLYVECBYTES;
    polyvec_decompress_pk(&t, pk);
    gen_matrix(a, seed, 0); /* gen_a in indcpa_keypair_derand */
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
    FILE *f = open_in(dir, "inst.txt", "w");
    fprintf(f, "%d %d %d %d\n", WEAVER_N, WEAVER_K * WEAVER_N, WEAVER_Q, LOOM_KEM_DT);
    for (int j = 0; j < WEAVER_K; j++)
        for (int k = 0; k < WEAVER_N; k++) {
            for (int c = 0; c < WEAVER_N; c++) fprintf(f, "%d ", col[c][j * WEAVER_N + k]);
            fprintf(f, "%d\n", mq(t.vec[j].coeffs[k]));
        }
    fclose(f);
    printf("gen: session_keys_agree=%d failed=%d distinct=%d/%d\n", ok, failed, distinct_polys(), WEAVER_K);
}

static void check(const char *dir)
{
    static unsigned char msg1[LOOM_MSG1BYTES], msg2[LOOM_MSG2BYTES];
    uint8_t ss[LOOM_KEM_SSBYTES], key[LOOM_KEM_SSBYTES];
    int16_t s0[WEAVER_N], o0[WEAVER_N];
    rd(dir, "msg1.bin", msg1, sizeof msg1);
    rd(dir, "msg2.bin", msg2, sizeof msg2);
    rd(dir, "ss.bin", ss, sizeof ss);
    rd(dir, "s_owner.bin", samp, sizeof samp);
    nsamp = WEAVER_K;
    char path[4096];
    snprintf(path, sizeof path, "%s/s0.txt", dir);
    FILE *f = fopen(path, "r");
    if (!f) { printf("check: no solution\n"); return; }
    for (int c = 0; c < WEAVER_N; c++) {
        int x;
        if (fscanf(f, "%d", &x) != 1) { printf("check: no solution\n"); fclose(f); return; }
        s0[c] = (int16_t)x;
    }
    fclose(f);
    int same = owner_plain_s0(o0) == 0 && !memcmp(o0, s0, sizeof s0);
    int got = attacker_key(key, s0, msg1, msg2) == 0 && !memcmp(key, ss, sizeof ss);
    printf("check: session_key_from_msg1_msg2=%d s0_equals_owner=%d\n", got, same);
}

int main(int argc, char **argv)
{
    PK = kex_get_pk_len_bytes(); SK = kex_get_sk_len_bytes(); STA = kex_get_sta_len_bytes();
    STB = kex_get_stb_len_bytes(); SS = kex_get_ss_len_bytes(); ML = kex_get_total_msg_len_bytes() + 64;
    for (int i = 0; i < 5; i++) m[i] = calloc(ML, 1);
    ka = calloc(SS, 1); kb = calloc(SS, 1);
    if (argc == 3 && !strcmp(argv[1], "gen")) { gen(argv[2]); return 0; }
    if (argc == 3 && !strcmp(argv[1], "check")) { check(argv[2]); return 0; }
    printf("LoomKEX: n=%d k=%d q=%d eta1=%d dt=%d pk=%d bytes in msg1\n", WEAVER_N, WEAVER_K, WEAVER_Q, WEAVER_ETA1,
           LOOM_KEM_DT, (int)LOOM_KEM_PKBYTES);
    report("control", 1, -1, -1);
    report("fail calls 1..K-1", 2, 1, WEAVER_K - 1);
    return 0;
}
