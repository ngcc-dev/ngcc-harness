/* kex-05 Loom (ICCS build): xof256_init casts the status of
 * init_random_number to void (loom/symmetric-iccs.c:94). If the 55..325-byte
 * seed_material allocation of SM3_DRNG_Instantiate fails, the DRBG context
 * stays all zero and the "XOF" output is one public constant Z.
 *
 * Built by kex-05/reproduce_xof_alloc_failure.sh against the unmodified
 * LoomKEX-N reference sources; sig/sign.c is #included for its static
 * helpers (and replaces sign.o). Linked with -Wl,--wrap=malloc and
 * --wrap=<ns>_expand_seeds,--wrap=<ns>_expand_signing_seeds: the wrappers
 * only arm a one-shot failure of the first malloc inside the call, which is
 * the seed_material buffer.
 *
 *   keygen   kex_init_b with the first expand_seeds failing, for several DRBG
 *            seeds; an attacker runs the same faulted key generation with its
 *            own seed; at a fixed key it completes a session as the victim
 *            responder with an honest initiator (control: its own key).
 *   sign <n> n Loom sessions; in each, the initiator's pass-3 signature is
 *            made with the first expand_signing_seeds failing. From pk_A and
 *            m3 only, the attacker computes y' = CompressY(SampleY(Z)), tests
 *            the verifier commitment, solves s1 from z1 - y' = (c', s1 c'),
 *            completes the key from pk_A and signs a fresh message that the
 *            unmodified verifier accepts. Control: unfaulted sessions. The
 *            oracle secret key is read only afterwards, to report agreement.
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

/* ---- fault injection: fail the first malloc inside one armed call ---- */
void *__real_malloc(size_t);
static int fail_next, ks_arm, ss_arm, ks_hits, ss_hits;
static size_t failed_size;
void *__wrap_malloc(size_t n)
{
    if (fail_next) { fail_next = 0; failed_size = n; return NULL; }
    return __real_malloc(n);
}
void REAL(expand_seeds)(uint8_t *, const uint8_t *, uint32_t);
void WRAP(expand_seeds)(uint8_t *T, const uint8_t *xi, uint32_t kappa)
{
    int armed = ks_arm;
    if (ks_arm) { ks_arm = 0; fail_next = 1; failed_size = 0; }
    REAL(expand_seeds)(T, xi, kappa);
    if (armed && !fail_next && failed_size) ks_hits++;
    fail_next = 0;
}
static uint8_t last_seedY[SEEDBYTES];
void REAL(expand_signing_seeds)(uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *, uint32_t);
void WRAP(expand_signing_seeds)(uint8_t *sy, const uint8_t *K, const uint8_t *rnd, const uint8_t *mu, uint32_t kappa)
{
    int armed = ss_arm;
    if (ss_arm) { ss_arm = 0; fail_next = 1; failed_size = 0; }
    REAL(expand_signing_seeds)(sy, K, rnd, mu, kappa);
    if (armed && !fail_next && failed_size) { ss_hits++; memcpy(last_seedY, sy, SEEDBYTES); }
    fail_next = 0;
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
static void attacker_T(uint8_t out[ENCODECOM_VEC_BYTES], const uint8_t *pk, const uint8_t seedY[SEEDBYTES], poly yp_out[KVEC])
{
    uint8_t seedA[SEEDBYTES];
    poly b[EM], y[KVEC], yp[KVEC], comY[EM], comY_h[EM], comY_0[EM];
    static poly16 agen[EM], hAgen[EM * ELL], bhat[EM], Ahat[EM * ELL];
    unpack_pk(seedA, b, pk);
    expand_a(agen, hAgen, seedA);
    build_cached_matrix(bhat, Ahat, b, agen, hAgen);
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
/* One session from saved init states (sa0/sb0); returns 1 if all passes succeed and the keys agree.
 * m[3] keeps A's pass-3 message. */
static int session(const unsigned char *sa0, U sal0, unsigned char *pka, unsigned char *ska,
                   const unsigned char *sb0, U sbl0, unsigned char *skb, unsigned char *pkb_expected,
                   int fault_a_sign, int *r3, int *da)
{
    static unsigned char *sta, *stb, *ka, *kb;
    if (!sta) { sta = calloc(STA, 1); stb = calloc(STB, 1); ka = calloc(SS, 1); kb = calloc(SS, 1); }
    memcpy(sta, sa0, STA); memcpy(stb, sb0, STB);
    U sal = sal0, sbl = sbl0, kal = SS, kbl = SS;
    int r1, r2, r4, db;
    for (int i = 0; i < 5; i++) { memset(m[i], 0, ML); ml[i] = 0; }
    r1 = kex_generate_pass1_msg_a(ska, SK, pkb_expected, PK, sta, &sal, m[1], &ml[1]);
    r2 = kex_generate_pass2_msg_b(skb, SK, pka, PK, m[1], ml[1], stb, &sbl, m[2], &ml[2]);
    if (fault_a_sign) ss_arm = 1;
    *r3 = kex_generate_pass3_msg_a(ska, SK, pkb_expected, PK, m[2], ml[2], sta, &sal, m[3], &ml[3]);
    ss_arm = 0;
    r4 = kex_generate_pass4_msg_b(skb, SK, pka, PK, m[3], ml[3], stb, &sbl, m[4], &ml[4]);
    *da = kex_derive_ss_a(ska, SK, pkb_expected, PK, m[4], ml[4], sta, sal, ka, &kal);
    db = kex_derive_ss_b(skb, SK, pka, PK, m[3], ml[3], stb, sbl, kb, &kbl);
    return r1 == 0 && r2 >= 0 && *r3 >= 0 && r4 >= 0 && *da == 0 && db == 0 && kal == kbl && !memcmp(ka, kb, SS);
}
/* the attacker parses idlen(2) || id || siglen(2) || sig from the wire message */
static const uint8_t *wire_sig(const unsigned char *msg)
{
    size_t idl = msg[0] | (size_t)msg[1] << 8;
    return msg + 2 + idl + 2;
}

static int run_keygen(void)
{
    unsigned char *pk = calloc(PK, 1), *sk = calloc(SK, 1), *st = calloc(STB > STA ? STB : STA, 1);
    unsigned char *pkB = calloc(PK, 1), *skB = calloc(SK, 1), *pkE = calloc(PK, 1), *skE = calloc(SK, 1);
    unsigned char *pkA = calloc(PK, 1), *skA = calloc(SK, 1), *pkH = calloc(PK, 1), *skH = calloc(SK, 1);
    U a, b, c;
    uint64_t h0 = 0;
    int same = 1, distinct = 1, rcs = 0, fixed_hits = 0;
    uint64_t hc[3];
    for (int s = 0; s < 3; s++) {          /* control: no fault */
        seed_drbg(100 + s); a = PK; b = SK; c = STB;
        rcs |= kex_init_b(pk, &a, sk, &b, st, &c);
        hc[s] = fnv(sk, SK);
    }
    distinct = hc[0] != hc[1] && hc[1] != hc[2] && hc[0] != hc[2];
    printf("control: 3 unfaulted kex_init_b, rc=%d, distinct secret keys %d\n", rcs, distinct);
    rcs = 0;
    for (int s = 0; s < 4; s++) {
        seed_drbg(200 + s); a = PK; b = SK; c = STB; ks_hits = 0; failed_size = 0; ks_arm = 1;
        rcs |= kex_init_b(pk, &a, sk, &b, st, &c);
        ks_arm = 0; fixed_hits += ks_hits;
        uint64_t h = fnv(sk, SK) ^ fnv(pk, PK);
        if (s == 0) h0 = h; else if (h != h0) same = 0;
    }
    printf("fault (seed_material of the first expand_seeds, %zu bytes): 4 seeds, rc=%d, faults hit %d, "
           "keygen attempts on the last %u, identical key pairs %d\n",
           failed_size, rcs, fixed_hits, (unsigned)shuttle_last_keygen_attempts, same);
    if (!same) { printf("RESULT keygen fixed=0\n"); return 0; }
    /* victim B and attacker E both run the faulted key generation, with different DRBG seeds */
    unsigned char *sB = calloc(STB, 1), *sE = calloc(STB, 1), *sA = calloc(STA, 1), *sH = calloc(STB, 1);
    U lB = STB, lE = STB, lA = STA, lH = STB;
    seed_drbg(300); a = PK; b = SK; ks_arm = 1; kex_init_b(pkB, &a, skB, &b, sB, &lB); ks_arm = 0;
    seed_drbg(301); a = PK; b = SK; ks_arm = 1; kex_init_b(pkE, &a, skE, &b, sE, &lE); ks_arm = 0;
    seed_drbg(302); a = PK; b = SK; kex_init_a(pkA, &a, skA, &b, sA, &lA);
    seed_drbg(303); a = PK; b = SK; kex_init_b(pkH, &a, skH, &b, sH, &lH);
    int r3, da;
    int imp = session(sA, lA, pkA, skA, sE, lE, skE, pkB, 0, &r3, &da);
    printf("attacker key == victim key: %d; A (expects pk_B) <-> attacker with sk_E: session completes, keys agree %d\n",
           !memcmp(skE, skB, SK) && !memcmp(pkE, pkB, PK), imp);
    int ctl = session(sA, lA, pkA, skA, sH, lH, skH, pkB, 0, &r3, &da);
    printf("control: A (expects pk_B) <-> responder with an honest key of its own: completes %d (A's derive rc=%d)\n", ctl, da);
    printf("RESULT keygen fixed=1 impersonation=%d control=%d\n", imp, ctl);
    return 0;
}

static int run_sign(int nsess)
{
    unsigned char *pkA = calloc(PK, 1), *skA = calloc(SK, 1), *pkB = calloc(PK, 1), *skB = calloc(SK, 1);
    unsigned char *sA = calloc(STA, 1), *sB = calloc(STB, 1), *eq = calloc(SK, 1);
    U a, b;
    uint8_t Z[SEEDBYTES], T[ENCODECOM_VEC_BYTES], enc[ENCODECOM_VEC_BYTES];
    poly yp[KVEC], ypz[Z1LEN], z1[Z1LEN], hint[EM], s[ELL];
    uint8_t seedC[CHALLENGESEEDBYTES];
    DRNG_ctx zero;
    memset(&zero, 0, sizeof zero);
    get_random_number(&zero, Z, 8ULL * SEEDBYTES);          /* the public constant */
    printf("public zero-state seed_y = %02x%02x%02x%02x%02x%02x%02x%02x...\n", Z[0], Z[1], Z[2], Z[3], Z[4], Z[5], Z[6], Z[7]);
    for (int fault = 0; fault < 2; fault++) {
        int done = 0, hit = 0, solved = 0, completed = 0, forged = 0, changed_rej = 0, oracle = 0, sy_const = 0;
        for (int t = 0; t < nsess; t++) {
            int r3, da;
            U lA = STA, lB = STB;
            seed_drbg(500 + 7 * t + fault); a = PK; b = SK; kex_init_a(pkA, &a, skA, &b, sA, &lA);
            a = PK; b = SK; kex_init_b(pkB, &a, skB, &b, sB, &lB);
            ss_hits = 0; failed_size = 0;
            int ok = session(sA, lA, pkA, skA, sB, lB, skB, pkB, fault, &r3, &da);
            done += ok;
            if (fault && ss_hits == 1 && !memcmp(last_seedY, Z, SEEDBYTES)) sy_const++;
            /* attacker: pk_A and m3 only */
            const uint8_t *sig = wire_sig(m[3]);
            if (public_commitment(enc, pkA, sig) != 0) continue;
            attacker_T(T, pkA, Z, yp);
            if (memcmp(T, enc, ENCODECOM_VEC_BYTES) != 0) continue;
            hit++;
            if (unpack_sig(seedC, z1, hint, sig) != 0) continue;
            for (int i = 0; i < Z1LEN; i++) ypz[i] = yp[i];
            if (divide_out(s, z1, ypz) != 0) continue;
            solved++;
            if (complete_key(eq, pkA, s) != 0) continue;
            completed++;
            {
                static uint8_t fresh[65536];
                const uint8_t msg[] = "kex-05: forged with a key recovered from one faulted Loom signature";
                size_t fl = 0;
                uint8_t rnd[RNDBYTES] = {1};
                if (crypto_sign_signature_rnd(fresh, &fl, msg, sizeof msg - 1, eq, rnd) == 0) {
                    forged += crypto_sign_verify(fresh, fl, msg, sizeof msg - 1, pkA) == 0;
                    uint8_t m2b[sizeof msg]; memcpy(m2b, msg, sizeof msg); m2b[0] ^= 1;
                    changed_rej += crypto_sign_verify(fresh, fl, m2b, sizeof msg - 1, pkA) != 0;
                }
            }
            oracle += oracle_s1_equal(skA, s);
        }
        printf("%s: %d sessions, completed with agreeing keys %d, signer's seed_y == Z %d; attacker from pk_A and m3: "
               "commitment hit %d, s1 solved %d, key completed %d, fresh-message forgery accepted %d, changed message rejected %d; "
               "[evaluation] s1 == oracle %d\n", fault ? "FAULT in A's pass-3 signing" : "control (no fault)",
               nsess, done, sy_const, hit, solved, completed, forged, changed_rej, oracle);
        printf("RESULT sign fault=%d sessions=%d done=%d const=%d hit=%d solved=%d forged=%d oracle=%d\n",
               fault, nsess, done, sy_const, hit, solved, forged, oracle);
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
    if (argc > 1 && !strcmp(argv[1], "keygen")) return run_keygen();
    if (argc > 2 && !strcmp(argv[1], "sign")) return run_sign(atoi(argv[2]));
    fprintf(stderr, "usage: %s keygen | sign <n>\n", argv[0]);
    return 2;
}
