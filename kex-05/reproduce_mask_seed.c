/* kex-05 Loom: the embedded Shuttle signer derives its masking seed
 * seed_y = ExpandSigningSeeds(K || rnd || mu || kappa) with SEEDBYTES = LAMBDA/8
 * (loom/sigparams.h; sig/polyvec.c expand_signing_seeds), and seed_y alone
 * fixes y = SampleY(seed_y). T(pk, seed) = EncodeCom(HighBits/LSB of A*CompressY(y))
 * is computable from the public key and a seed guess and equals the verifier's
 * recomputed commitment of the signature made with that seed, so one evaluation
 * tests a guess against every collected signature (about 2^lambda/Q guesses).
 *
 * Built by kex-05/reproduce_mask_seed.sh against the unmodified LoomKEX-N
 * reference sources; sig/sign.c is #included for its static helpers (and
 * replaces sign.o). Linked with --wrap=<ns>_expand_signing_seeds: the wrapper
 * records the seed each signing attempt used (evaluation only) and, in the
 * reduced-width model, keeps only the low <trunc> bits of seed_y.
 *
 *   mask <trunc> <enum> <n>
 *       one identity key pair for initiator A and responder B, n Loom sessions
 *       between them; a passive observer keeps pk_A, pk_B and the wire messages
 *       m3 (A's signature) and m4 (B's signature). It builds the table of
 *       verifier commitments, checks that T(pk, true seed) hits its entry and a
 *       one-bit-changed seed misses all (identity; the true seed is read from
 *       the wrapper for this check only), then enumerates all 2^<enum> seeds
 *       against both tables. Every hit gives s1 from z1 - y' = (c', s1 c');
 *       the first hit per party is completed to an equivalent key from pk and
 *       signs a fresh message that the unmodified verifier accepts.
 *       trunc = 0 keeps the shipped width (control: enumeration finds nothing).
 * Own keys, local only. */
#include "sign.c"
#include "drng.h"
#include <stdio.h>
#include <stdlib.h>

#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
#define WRAP(x) CAT(__wrap_, x)   /* x is already the namespaced macro */
#define REAL(x) CAT(__real_, x)

typedef unsigned long long U;
int kex_init_a(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_init_b(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass1_msg_a(unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass2_msg_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass3_msg_a(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass4_msg_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_derive_ss_a(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *);
int kex_derive_ss_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *);
U kex_get_pk_len_bytes(void), kex_get_sk_len_bytes(void), kex_get_sta_len_bytes(void),
  kex_get_stb_len_bytes(void), kex_get_ss_len_bytes(void), kex_get_total_msg_len_bytes(void);

DRNG_ctx drng_algorithm;

/* ---- reduced-width model and evaluation record of seed_y ---- */
static int trunc_bits;                  /* 0: shipped width */
static uint8_t last_seedY[SEEDBYTES];   /* seed of the latest signing attempt (evaluation only) */
void REAL(expand_signing_seeds)(uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *, uint32_t);
void WRAP(expand_signing_seeds)(uint8_t *sy, const uint8_t *K, const uint8_t *rnd, const uint8_t *mu, uint32_t kappa)
{
    REAL(expand_signing_seeds)(sy, K, rnd, mu, kappa);
    if (trunc_bits > 0) {
        unsigned kb = (unsigned)trunc_bits / 8, rb = (unsigned)trunc_bits % 8;
        if (rb) sy[kb++] &= (uint8_t)((1u << rb) - 1);
        memset(sy + kb, 0, SEEDBYTES - kb);
    }
    memcpy(last_seedY, sy, SEEDBYTES);
}

static uint64_t fnv(const uint8_t *p, size_t n)
{
    uint64_t h = 1469598103934665603ULL;
    while (n--) { h ^= *p++; h *= 1099511628211ULL; }
    return h;
}
static void seed_drbg(int s)
{
    unsigned char b[48];
    for (int i = 0; i < 48; i++) b[i] = (unsigned char)(s * 97 + i * 5 + 1);
    init_random_number(&drng_algorithm, b, 48);
}

/* ---- public attacker side (pk and signature only) ---- */
static int public_commitment(uint8_t *enc, const uint8_t *pk, const uint8_t *sig)
{
    uint8_t seedA[SEEDBYTES], seedC[CHALLENGESEEDBYTES];
    poly b[EM], z1[Z1LEN], hint[EM], c, comY0p[EM], comY_tilde[EM], comY_h[EM], z2p[EM];
    static poly16 agen[EM], hAgen[EM * ELL], bhat[EM], Ahat[EM * ELL];
    if (unpack_pk(seedA, b, pk) != 0) return -1;
    if (unpack_sig(seedC, z1, hint, sig) != 0) return -1;
    sample_c(&c, seedC);
    expand_a(agen, hAgen, seedA);
    build_cached_matrix(bhat, Ahat, b, agen, hAgen);
    recon_comY0p(&comY0p[0], &z1[0], &c);
    for (int j = 1; j < EM; ++j) memset(&comY0p[j], 0, sizeof comY0p[j]);
    mat_mul_z1_2q(comY_tilde, z1, &c, bhat, Ahat);
    use_hint(comY_h, z2p, hint, comY_tilde, &comY0p[0]);
    encode_com_vec(enc, comY_h, comY0p);
    return 0;
}
/* T(pk, seed); the expanded public matrix is cached per public key */
static void attacker_T(uint8_t out[ENCODECOM_VEC_BYTES], const uint8_t *pk, const uint8_t seedY[SEEDBYTES], poly yp_out[KVEC])
{
    static uint64_t cached = 0;
    static poly16 agen[EM], hAgen[EM * ELL], bhat[EM], Ahat[EM * ELL];
    uint8_t seedA[SEEDBYTES];
    poly b[EM], y[KVEC], yp[KVEC], comY[EM], comY_h[EM], comY_0[EM];
    uint64_t h = fnv(pk, CRYPTO_PUBLICKEYBYTES);
    if (h != cached) {
        unpack_pk(seedA, b, pk);
        expand_a(agen, hAgen, seedA);
        build_cached_matrix(bhat, Ahat, b, agen, hAgen);
        cached = h;
    }
    sample_y(y, seedY);
    compress_y(yp, y);
    mat_mul_2q(comY, yp, bhat, Ahat);
    for (int j = 0; j < EM; ++j)
        for (int k = 0; k < N; ++k) {
            comY_0[j].coeffs[k] = lsb_coeff(comY[j].coeffs[k]);
            comY_h[j].coeffs[k] = highbits_reduced(comY[j].coeffs[k]);
        }
    encode_com_vec(out, comY_h, comY_0);
    if (yp_out) memcpy(yp_out, yp, sizeof(yp));
}
static int64_t pw(int64_t a, int64_t e)
{
    int64_t r = 1; a %= Q; if (a < 0) a += Q;
    while (e) { if (e & 1) r = r * a % Q; a = a * a % Q; e >>= 1; }
    return r;
}
static int64_t psi_pow[2 * N];
static void init_psi(void)
{
    int64_t psi = 0;
    for (int64_t g = 2; g < Q; ++g) {
        int64_t cand = pw(g, (Q - 1) / (2 * N));
        if (pw(cand, N) == Q - 1) { psi = cand; break; }
    }
    for (int i = 0; i < 2 * N; ++i) psi_pow[i] = pw(psi, i);
}
static void eval(int64_t out[N], const int32_t *a)
{
    for (int k = 0; k < N; ++k) {
        int64_t acc = 0;
        for (int j = 0; j < N; ++j) {
            int64_t v = a[j] % Q; if (v < 0) v += Q;
            acc = (acc + v * psi_pow[((2 * k + 1) * j) % (2 * N)]) % Q;
        }
        out[k] = acc;
    }
}
static void interp(int32_t *a, const int64_t in[N])
{
    int64_t ninv = pw(N, Q - 2);
    for (int j = 0; j < N; ++j) {
        int64_t acc = 0;
        for (int k = 0; k < N; ++k) {
            int e = (int)(((int64_t)(2 * k + 1) * j) % (2 * N));
            acc = (acc + in[k] * psi_pow[(2 * N - e) % (2 * N)]) % Q;
        }
        acc = acc * ninv % Q;
        if (acc > Q / 2) acc -= Q;
        a[j] = (int32_t)acc;
    }
}
/* s_i = d_i / d0, where d_i = A[1+i] - B[1+i], d0 = A[0] - B[0]. */
static int divide_out(poly s[ELL], const poly *A, const poly *B)
{
    int32_t d[N];
    int64_t D0[N], Di[N], S[N];
    for (int j = 0; j < N; ++j) d[j] = A[0].coeffs[j] - B[0].coeffs[j];
    eval(D0, d);
    for (int k = 0; k < N; ++k) if (D0[k] == 0) return -2;
    for (int i = 0; i < ELL; ++i) {
        for (int j = 0; j < N; ++j) d[j] = A[1 + i].coeffs[j] - B[1 + i].coeffs[j];
        eval(Di, d);
        for (int k = 0; k < N; ++k) S[k] = Di[k] * pw(D0[k], Q - 2) % Q;
        interp(s[i].coeffs, S);
    }
    return 0;
}
static int complete_key(uint8_t *sk_out, const uint8_t *pk, const poly s[ELL])
{
    uint8_t seedA[SEEDBYTES], masterK[CHALLENGESEEDBYTES] = {0}, tr[CHALLENGESEEDBYTES];
    poly b[EM], b0[EM], ep[EM], zero[EM], full[KVEC], stretched[KVEC];
    static poly16 agen[EM], hAgen[EM * ELL];
    memset(zero, 0, sizeof zero);
    if (unpack_pk(seedA, b, pk) != 0) return -1;
    expand_a(agen, hAgen, seedA);
    keygen_bproduct(b0, agen, hAgen, s, zero);
    for (unsigned i = 0; i < EM; ++i)
        for (unsigned j = 0; j < N; ++j) {
            int32_t d = freeze(b[i].coeffs[j] - b0[i].coeffs[j]);
            if (d > Q / 2) d -= Q;
            if (d < -BE_ENC || d > BE_ENC) return -1;
            ep[i].coeffs[j] = d;
        }
    memset(full, 0, sizeof full);
    full[0].coeffs[0] = 1;
    for (unsigned i = 0; i < ELL; ++i) full[1 + i] = s[i];
    for (unsigned i = 0; i < EM; ++i) full[1 + ELL + i] = ep[i];
    stretch_s(stretched, full);
    if (!keygen_norm_ok(stretched)) return -1;
    static uint8_t in[1 + CRYPTO_PUBLICKEYBYTES];
    xof_ctx ctx;
    in[0] = DS_HASH_PK;
    memcpy(in + 1, pk, CRYPTO_PUBLICKEYBYTES);
    xof256_init(&ctx, in, sizeof in);
    xof256_squeeze(&ctx, tr, CHALLENGESEEDBYTES);
    pack_sk(sk_out, seedA, b, masterK, tr, s, ep);
    return 0;
}
static int oracle_s1_equal(const uint8_t *sk, const poly s[ELL])
{
    uint8_t sA[SEEDBYTES], K[CHALLENGESEEDBYTES], tr[CHALLENGESEEDBYTES];
    static poly bb[EM], ts[ELL], te[EM];
    unpack_sk(sA, bb, K, tr, ts, te, sk);
    for (int i = 0; i < ELL; ++i)
        for (int j = 0; j < N; ++j)
            if (ts[i].coeffs[j] != s[i].coeffs[j]) return 0;
    return 1;
}

/* ---- Loom session through the KEX API ---- */
static U PK, SK, STA, STB, SS, ML;
static unsigned char *m[5];
static U ml[5];
static uint8_t seed3[SEEDBYTES], seed4[SEEDBYTES];   /* evaluation: accepted seeds of pass 3 and pass 4 */
static int session(const unsigned char *sa0, U sal0, unsigned char *pka, unsigned char *ska,
                   const unsigned char *sb0, U sbl0, unsigned char *skb, unsigned char *pkb)
{
    static unsigned char *sta, *stb, *ka, *kb;
    if (!sta) { sta = calloc(STA, 1); stb = calloc(STB, 1); ka = calloc(SS, 1); kb = calloc(SS, 1); }
    memcpy(sta, sa0, STA); memcpy(stb, sb0, STB);
    U sal = sal0, sbl = sbl0, kal = SS, kbl = SS;
    int r1, r2, r3, r4, da, db;
    for (int i = 0; i < 5; i++) { memset(m[i], 0, ML); ml[i] = 0; }
    r1 = kex_generate_pass1_msg_a(ska, SK, pkb, PK, sta, &sal, m[1], &ml[1]);
    r2 = kex_generate_pass2_msg_b(skb, SK, pka, PK, m[1], ml[1], stb, &sbl, m[2], &ml[2]);
    r3 = kex_generate_pass3_msg_a(ska, SK, pkb, PK, m[2], ml[2], sta, &sal, m[3], &ml[3]);
    memcpy(seed3, last_seedY, SEEDBYTES);
    r4 = kex_generate_pass4_msg_b(skb, SK, pka, PK, m[3], ml[3], stb, &sbl, m[4], &ml[4]);
    memcpy(seed4, last_seedY, SEEDBYTES);
    da = kex_derive_ss_a(ska, SK, pkb, PK, m[4], ml[4], sta, sal, ka, &kal);
    db = kex_derive_ss_b(skb, SK, pka, PK, m[3], ml[3], stb, sbl, kb, &kbl);
    return r1 == 0 && r2 >= 0 && r3 >= 0 && r4 >= 0 && da == 0 && db == 0 && kal == kbl && !memcmp(ka, kb, SS);
}
/* the observer parses idlen(2) || id || siglen(2) || sig from the wire message */
static const uint8_t *wire_sig(const unsigned char *msg)
{
    size_t idl = msg[0] | (size_t)msg[1] << 8;
    return msg + 2 + idl + 2;
}

typedef struct { uint64_t h; unsigned idx; } entry;
static int cmp_entry(const void *a, const void *b)
{
    uint64_t x = ((const entry *)a)->h, y = ((const entry *)b)->h;
    return x < y ? -1 : x > y;
}
typedef struct {
    const char *name;
    unsigned char *pk, *sk;
    uint8_t (*table)[ENCODECOM_VEC_BYTES];
    uint8_t (*seeds)[SEEDBYTES];
    poly (*z1s)[Z1LEN];
    entry *E;
    unsigned n;
} party;

static void add_sig(party *P, const uint8_t *sig, const uint8_t *seed)
{
    uint8_t seedC[CHALLENGESEEDBYTES];
    poly hint[EM];
    unsigned t = P->n;
    if (public_commitment(P->table[t], P->pk, sig) != 0) return;
    if (unpack_sig(seedC, P->z1s[t], hint, sig) != 0) return;
    memcpy(P->seeds[t], seed, SEEDBYTES);
    P->E[t].h = fnv(P->table[t], ENCODECOM_VEC_BYTES); P->E[t].idx = t;
    P->n++;
}
static int lookup(const party *P, const uint8_t *T)
{
    uint64_t hv = fnv(T, ENCODECOM_VEC_BYTES);
    size_t lo = 0, hi = P->n;
    while (lo < hi) { size_t mid = (lo + hi) / 2; if (P->E[mid].h < hv) lo = mid + 1; else hi = mid; }
    for (; lo < P->n && P->E[lo].h == hv; lo++)
        if (!memcmp(T, P->table[P->E[lo].idx], ENCODECOM_VEC_BYTES)) return (int)P->E[lo].idx;
    return -1;
}
static int forge_check(const uint8_t *eq, const uint8_t *pk, int *changed_rej)
{
    static uint8_t fresh[65536];
    const uint8_t msg[] = "kex-05: forged with a key recovered by a mask-seed search over passive Loom signatures";
    size_t fl = 0;
    uint8_t rnd[RNDBYTES] = {1};
    int saved = trunc_bits, ok = 0;
    trunc_bits = 0;                                    /* the forger signs at the shipped width */
    if (crypto_sign_signature_rnd(fresh, &fl, msg, sizeof msg - 1, eq, rnd) == 0) {
        ok = crypto_sign_verify(fresh, fl, msg, sizeof msg - 1, pk) == 0;
        uint8_t m2b[sizeof msg]; memcpy(m2b, msg, sizeof msg); m2b[0] ^= 1;
        *changed_rej = crypto_sign_verify(fresh, fl, m2b, sizeof msg - 1, pk) != 0;
    }
    trunc_bits = saved;
    return ok;
}

static int run_mask(int tb, int eb, unsigned nsess)
{
    unsigned char *pkA = calloc(PK, 1), *skA = calloc(SK, 1), *pkB = calloc(PK, 1), *skB = calloc(SK, 1);
    unsigned char *sA = calloc(STA, 1), *sB = calloc(STB, 1), *eq = calloc(SK, 1);
    party P[2] = {{"initiator A (m3)", pkA, skA, 0, 0, 0, 0, 0}, {"responder B (m4)", pkB, skB, 0, 0, 0, 0, 0}};
    for (int p = 0; p < 2; p++) {
        P[p].table = malloc((size_t)nsess * ENCODECOM_VEC_BYTES);
        P[p].seeds = malloc((size_t)nsess * SEEDBYTES);
        P[p].z1s = malloc(sizeof(poly) * Z1LEN * nsess);
        P[p].E = malloc(sizeof(entry) * nsess);
        if (!P[p].table || !P[p].seeds || !P[p].z1s || !P[p].E) return 2;
    }
    U a, b, lA = STA, lB = STB;
    trunc_bits = tb;
    seed_drbg(4242 + tb);
    a = PK; b = SK; if (kex_init_a(pkA, &a, skA, &b, sA, &lA) != 0) return 3;
    a = PK; b = SK; if (kex_init_b(pkB, &a, skB, &b, sB, &lB) != 0) return 3;
    unsigned done = 0;
    for (unsigned t = 0; t < nsess; t++) {
        done += session(sA, lA, pkA, skA, sB, lB, skB, pkB);
        add_sig(&P[0], wire_sig(m[3]), seed3);        /* passive: pk and wire bytes only */
        add_sig(&P[1], wire_sig(m[4]), seed4);
    }
    printf("model: seed_y %s (SEEDBYTES = %d); %u sessions under one identity key pair, completed with agreeing keys %u; "
           "table entries A %u, B %u\n", tb ? "cut to the low bits below" : "at the shipped width", SEEDBYTES,
           nsess, done, P[0].n, P[1].n);
    if (tb) printf("model: %d of %d seed bits kept\n", tb, 8 * SEEDBYTES);
    unsigned distinct_tables = 1;
    for (int p = 0; p < 2; p++) {
        qsort(P[p].E, P[p].n, sizeof(entry), cmp_entry);
        for (unsigned i = 1; i < P[p].n; i++) if (P[p].E[i].h == P[p].E[i - 1].h) distinct_tables = 0;
    }
    /* identity: T(pk, true seed) hits its own entry, a one-bit-changed seed misses all, exact s1 */
    int id_ok = 1;
    for (int p = 0; p < 2; p++) {
        unsigned check = P[p].n < 3 ? P[p].n : 3;
        for (unsigned t = 0; t < check; t++) {
            uint8_t T[ENCODECOM_VEC_BYTES], s2[SEEDBYTES];
            poly yp[KVEC], s[ELL], ypz[Z1LEN];
            attacker_T(T, P[p].pk, P[p].seeds[t], yp);
            int hit = !memcmp(T, P[p].table[t], ENCODECOM_VEC_BYTES);
            memcpy(s2, P[p].seeds[t], SEEDBYTES); s2[SEEDBYTES - 1] ^= 0x80;   /* outside any reduced space */
            attacker_T(T, P[p].pk, s2, NULL);
            int miss = lookup(&P[p], T) < 0;
            for (int i = 0; i < Z1LEN; i++) ypz[i] = yp[i];
            int ok = divide_out(s, P[p].z1s[t], ypz) == 0 && oracle_s1_equal(P[p].sk, s);
            id_ok &= hit && miss && ok;
        }
        printf("identity %s: T(pk, true seed) hits its own entry, one-bit-changed seed misses all, exact s1: %s (%u checked)\n",
               P[p].name, id_ok ? "yes" : "no", check);
    }
    printf("RESULT check identity=%d distinct=%d done=%u\n", id_ok, distinct_tables, done);
    if (eb <= 0) return 0;
    /* enumeration of all 2^eb seeds, one T evaluation per guess per party */
    uint64_t space = 1ULL << eb;
    for (int p = 0; p < 2; p++) {
        unsigned found = 0, s_ok = 0, s_fail = 0;
        uint64_t first = 0;
        int completed = -9, forged = 0, changed = 0, oracle = 0;
        unsigned char *seen = calloc(P[p].n, 1);
        for (uint64_t g = 0; g < space; g++) {
            uint8_t T[ENCODECOM_VEC_BYTES], cand[SEEDBYTES];
            poly yp[KVEC];
            memset(cand, 0, SEEDBYTES);
            for (int i = 0; i < (eb + 7) / 8; i++) cand[i] = (uint8_t)(g >> (8 * i));
            attacker_T(T, P[p].pk, cand, yp);
            int idx = lookup(&P[p], T);
            if (idx < 0) continue;
            /* equal seeds give equal commitments: count every signature sharing this entry */
            for (unsigned j = 0; j < P[p].n; j++) {
                if (seen[j] || memcmp(P[p].table[j], P[p].table[idx], ENCODECOM_VEC_BYTES)) continue;
                seen[j] = 1; found++;
                poly s[ELL], ypz[Z1LEN];
                for (int i = 0; i < Z1LEN; i++) ypz[i] = yp[i];
                if (divide_out(s, P[p].z1s[j], ypz) != 0) { s_fail++; continue; }   /* c' not invertible */
                s_ok++;
                if (completed == -9) {
                    first = g + 1;
                    completed = complete_key(eq, P[p].pk, s);
                    if (completed == 0) forged = forge_check(eq, P[p].pk, &changed);
                    oracle = oracle_s1_equal(P[p].sk, s);
                }
            }
        }
        free(seen);
        if (found == 0)
            printf("enumeration %s: 2^%d guesses, signatures found 0 of %u\n", P[p].name, eb, P[p].n);
        else
            printf("enumeration %s: 2^%d guesses, signatures found %u of %u, s1 solved from %u (c' not invertible %u); "
                   "first hit after %llu guesses (about %.0f expected); public completion %s, fresh-message forgery %s, "
                   "changed message %s; [evaluation] s1 equals the identity key's s1: %s\n",
                   P[p].name, eb, found, P[p].n, s_ok, s_fail, (unsigned long long)first, (double)space / (P[p].n + 1),
                   completed == 0 ? "accepted" : "failed", forged ? "accepted" : "rejected",
                   changed ? "rejected" : "accepted", oracle ? "yes" : "no");
        printf("RESULT enum party=%d found=%u n=%u solved=%u completion=%d forgery=%d changed=%d oracle=%d first=%llu\n",
               p, found, P[p].n, s_ok, completed, forged, changed, oracle, (unsigned long long)first);
    }
    return 0;
}

int main(int argc, char **argv)
{
    init_psi();
    PK = kex_get_pk_len_bytes(); SK = kex_get_sk_len_bytes(); STA = kex_get_sta_len_bytes();
    STB = kex_get_stb_len_bytes(); SS = kex_get_ss_len_bytes(); ML = kex_get_total_msg_len_bytes() + 64;
    for (int i = 0; i < 5; i++) m[i] = calloc(ML, 1);
    printf("LoomKEX: N=%d Q=%d SEEDBYTES=%d pk=%llu sk=%llu\n", N, Q, SEEDBYTES, PK, SK);
    if (argc > 4 && !strcmp(argv[1], "mask"))
        return run_mask(atoi(argv[2]), atoi(argv[3]), (unsigned)strtoul(argv[4], 0, 10));
    fprintf(stderr, "usage: %s mask <trunc-bits, 0 = shipped> <enum-bits, 0 = none> <sessions>\n", argv[0]);
    return 2;
}
