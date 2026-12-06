/* sign-23 Shuttle (ICCS build): xof256_init casts the status of
 * init_random_number to void (symmetric.c:77). SM3_DRNG_Instantiate zeroes
 * the context and returns if its seed_material allocation fails
 * (drng.c:243-249), so the "XOF" output becomes one public constant Z.
 *
 * Built by sign-23/reproduce_drbg_alloc_failure.sh against the unmodified
 * SHUTTLE-N sources; sign.c is #included for its static helpers (and
 * replaces sign.o). Linked with -Wl,--wrap=malloc,--wrap=init_random_number
 * (and --wrap=init_random_number_avx2 for the AVX2 tree). The
 * init_random_number wrapper only arms a one-shot failure of the next malloc
 * (the seed_material buffer) for the first DRBG instantiation whose input
 * starts with a chosen domain tag, inside one armed sig_* call.
 *
 *   keygen   sig_keygen with the ExpandSeeds (tag 0x00) instantiation failing,
 *            for several DRBG seeds; at a fixed key an attacker that ran the
 *            same faulted key generation signs a fresh message that the
 *            victim's public key accepts (control: an honest own key).
 *   sign <n> n sig_sign calls with the first ExpandSigningSeeds (tag 0x01)
 *            instantiation failing. From pk and the signature only, the
 *            attacker computes y' = CompressY(SampleY(Z)), tests the verifier
 *            commitment, solves s1 from z1 - y' = (c', s1 c'), completes the
 *            key from pk and signs a fresh message that sig_verify accepts.
 *            Control: unfaulted signatures. The oracle secret key is read
 *            only afterwards, to report agreement.
 *   verify   a signature built from pk alone with seedC = the zero-state
 *            HashCh output, z1 = 0 and hint = 0, for a fresh message;
 *            sig_verify with its HashCh (tag 0x04) instantiation failing,
 *            and without (control).
 *   nway <n> (AVX2 tree) n sig_sign calls with the first lane-batch of SampleY
 *            failing inside the tree's own drng_avx2.c (df_8way malloc);
 *            from pk and the signature only, s_1 and s_2 are solved.
 * Own keys, local only. */
#include "sign.c"
#include "drng.h"
#include "SIG_AlgorithmInstance.h"
#include <stdio.h>
#include <stdlib.h>

#ifdef NGCC_NWAY
#    include "drng_avx2.h"
#endif

typedef unsigned long long U;
DRNG_ctx drng_algorithm;

/* ---- fault injection ---- */
void *__real_malloc(size_t);
static int fail_next, arm_tag = -1, arm_left, inst_rc_seen;
static size_t failed_size;
static int fails_done;
void *__wrap_malloc(size_t n)
{
    if (fail_next) { fail_next = 0; failed_size = n; fails_done++; return NULL; }
    return __real_malloc(n);
}
int __real_init_random_number(DRNG_ctx *, const unsigned char *, unsigned long long);
int __wrap_init_random_number(DRNG_ctx *d, const unsigned char *seed, unsigned long long len)
{
    int armed = 0, rc;
    if (arm_tag >= 0 && arm_left > 0 && len && seed[0] == (unsigned char)arm_tag) {
        arm_left--; fail_next = 1; armed = 1;
    }
    rc = __real_init_random_number(d, seed, len);
    if (armed) inst_rc_seen = rc;
    fail_next = 0;
    return rc;
}
#ifdef NGCC_NWAY
int __real_init_random_number_avx2(DRNG_ctx_avx2 *, const unsigned char *const[DRNG_WAY_AVX2], unsigned long long);
static int arm_nway;
int __wrap_init_random_number_avx2(DRNG_ctx_avx2 *d, const unsigned char *const seed[DRNG_WAY_AVX2],
                                   unsigned long long len)
{
    int armed = 0, rc;
    /* lane 0 of pass 0 of SampleY: nonce = 0x08 || seed_y || LE16(0) */
    if (arm_nway && seed[0][0] == DS_SAMPLE_Y && seed[0][1 + SEEDBYTES] == 0 && seed[0][2 + SEEDBYTES] == 0) {
        arm_nway = 0; fail_next = 1; armed = 1;
    }
    rc = __real_init_random_number_avx2(d, seed, len);
    if (armed) inst_rc_seen = rc;
    fail_next = 0;
    return rc;
}
#endif
static void arm(int tag) { arm_tag = tag; arm_left = 1; fails_done = 0; failed_size = 0; inst_rc_seen = 0; }
static void disarm(void) { arm_tag = -1; arm_left = 0; }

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
/* s_i = d_i / d0 for i < cnt, where d_i = A[1+i] - B[1+i], d0 = A[0] - B[0]. */
static int divide_out(poly s[ELL], const poly *A, const poly *B, int cnt)
{
    int32_t d[N];
    int64_t D0[N], Di[N], S[N];
    for (int j = 0; j < N; ++j) d[j] = A[0].coeffs[j] - B[0].coeffs[j];
    eval(D0, d);
    for (int k = 0; k < N; ++k) if (D0[k] == 0) return -2;
    for (int i = 0; i < cnt; ++i) {
        for (int j = 0; j < N; ++j) d[j] = A[1 + i].coeffs[j] - B[1 + i].coeffs[j];
        eval(Di, d);
        for (int k = 0; k < N; ++k) S[k] = Di[k] * pw(D0[k], Q - 2) % Q;
        interp(s[i].coeffs, S);
    }
    return 0;
}
static int small_poly(const poly *p)
{
    for (int j = 0; j < N; ++j) if (p->coeffs[j] < -BS_ENC || p->coeffs[j] > BS_ENC) return 0;
    return 1;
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
static int oracle_s_equal(const uint8_t *sk, const poly s[ELL], int cnt)
{
    uint8_t sA[SEEDBYTES], K[CHALLENGESEEDBYTES], tr[CHALLENGESEEDBYTES];
    static poly bb[EM], ts[ELL], te[EM];
    unpack_sk(sA, bb, K, tr, ts, te, sk);
    for (int i = 0; i < cnt; ++i)
        for (int j = 0; j < N; ++j)
            if (ts[i].coeffs[j] != s[i].coeffs[j]) return 0;
    return 1;
}
/* fresh-message forgery with a key, checked by the unmodified verifier */
static int forge_check(const uint8_t *sk, const uint8_t *pk, int *changed_rejected)
{
    static uint8_t sig[CRYPTO_BYTES + 64];
    unsigned char msg[] = "sign-23: fresh message signed with a key recovered from public data";
    U sl = 0;
    int ok = 0;
    if (sig_sign((unsigned char *)sk, CRYPTO_SECRETKEYBYTES, msg, sizeof msg - 1, sig, &sl) == 0) {
        ok = sig_verify((unsigned char *)pk, CRYPTO_PUBLICKEYBYTES, sig, sl, msg, sizeof msg - 1) == 0;
        msg[0] ^= 1;
        if (changed_rejected)
            *changed_rejected = sig_verify((unsigned char *)pk, CRYPTO_PUBLICKEYBYTES, sig, sl, msg, sizeof msg - 1) != 0;
    }
    return ok;
}

static int run_keygen(void)
{
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    static uint8_t pkV[CRYPTO_PUBLICKEYBYTES], skV[CRYPTO_SECRETKEYBYTES], pkE[CRYPTO_PUBLICKEYBYTES], skE[CRYPTO_SECRETKEYBYTES];
    static uint8_t pkH[CRYPTO_PUBLICKEYBYTES], skH[CRYPTO_SECRETKEYBYTES];
    U a, b;
    uint64_t hc[3], h0 = 0;
    int rcs = 0, same = 1, hits = 0, irc = 0;
    for (int s = 0; s < 3; s++) {          /* control: no fault */
        seed_drbg(100 + s); a = b = 0;
        rcs |= sig_keygen(pk, &a, sk, &b);
        hc[s] = fnv(sk, sizeof sk);
    }
    printf("control: 3 unfaulted sig_keygen, rc=%d, distinct secret keys %d\n", rcs,
           hc[0] != hc[1] && hc[1] != hc[2] && hc[0] != hc[2]);
    rcs = 0;
    for (int s = 0; s < 4; s++) {
        seed_drbg(200 + s); a = b = 0;
        arm(DS_EXPAND_SEEDS);
        rcs |= sig_keygen(pk, &a, sk, &b);
        disarm(); hits += fails_done; irc = inst_rc_seen;
        uint64_t h = fnv(sk, sizeof sk) ^ fnv(pk, sizeof pk);
        if (s == 0) h0 = h; else if (h != h0) same = 0;
    }
    printf("fault (seed_material of the first ExpandSeeds instantiation, %zu bytes; init_random_number rc=%d ignored): "
           "4 seeds, sig_keygen rc=%d, faults hit %d, keygen attempts on the last %u, identical key pairs %d\n",
           failed_size, irc, rcs, hits, (unsigned)shuttle_last_keygen_attempts, same);
    if (!same) { printf("RESULT keygen fixed=0\n"); return 0; }
    seed_drbg(300); a = b = 0; arm(DS_EXPAND_SEEDS); sig_keygen(pkV, &a, skV, &b); disarm();   /* victim */
    seed_drbg(301); a = b = 0; arm(DS_EXPAND_SEEDS); sig_keygen(pkE, &a, skE, &b); disarm();   /* attacker */
    seed_drbg(302); a = b = 0; sig_keygen(pkH, &a, skH, &b);                                   /* honest own key */
    seed_drbg(303);
    int rej = 0;
    int imp = forge_check(skE, pkV, &rej);
    int ctl = forge_check(skH, pkV, NULL);
    printf("attacker key == victim key: %d; attacker's fresh-message signature accepted under the victim's pk %d "
           "(changed message rejected %d); control: honest own key accepted under the victim's pk %d\n",
           !memcmp(skE, skV, sizeof skV) && !memcmp(pkE, pkV, sizeof pkV), imp, rej, ctl);
    printf("RESULT keygen fixed=1 forged=%d control=%d\n", imp, ctl);
    return 0;
}

static int run_sign(int n)
{
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], eq[CRYPTO_SECRETKEYBYTES];
    static uint8_t sig[CRYPTO_BYTES + 64];
    uint8_t Z[SEEDBYTES], T[ENCODECOM_VEC_BYTES], enc[ENCODECOM_VEC_BYTES], seedC[CHALLENGESEEDBYTES];
    poly yp[KVEC], z1[Z1LEN], hint[EM], s[ELL];
    DRNG_ctx zero;
    U a, b, sl;
    unsigned char msg[48];
    memset(&zero, 0, sizeof zero);
    get_random_number(&zero, Z, 8ULL * SEEDBYTES);          /* the public constant */
    printf("public zero-state seed_y = %02x%02x%02x%02x%02x%02x%02x%02x...\n", Z[0], Z[1], Z[2], Z[3], Z[4], Z[5], Z[6], Z[7]);
    for (int fault = 0; fault < 2; fault++) {
        int done = 0, hit = 0, solved = 0, completed = 0, forged = 0, rej = 0, oracle = 0, irc = 0;
        size_t fsz = 0;
        for (int t = 0; t < n; t++) {
            seed_drbg(500 + 7 * t + fault); a = b = 0;
            if (sig_keygen(pk, &a, sk, &b) != 0) continue;
            for (int i = 0; i < (int)sizeof msg; i++) msg[i] = (unsigned char)(t * 31 + i);
            if (fault) arm(DS_EXPAND_SIGNING);
            int rc = sig_sign(sk, sizeof sk, msg, sizeof msg, sig, &sl);
            if (fault) { disarm(); if (fails_done) { fsz = failed_size; irc = inst_rc_seen; } }
            if (rc != 0 || sig_verify(pk, sizeof pk, sig, sl, msg, sizeof msg) != 0) continue;
            done++;
            /* attacker: pk and sig only */
            if (public_commitment(enc, pk, sig) != 0) continue;
            attacker_T(T, pk, Z, yp);
            if (memcmp(T, enc, ENCODECOM_VEC_BYTES) != 0) continue;
            hit++;
            if (unpack_sig(seedC, z1, hint, sig) != 0) continue;
            if (divide_out(s, z1, yp, ELL) != 0) continue;
            solved++;
            if (complete_key(eq, pk, s) != 0) continue;
            completed++;
            int r = 0;
            forged += forge_check(eq, pk, &r);
            rej += r;
            oracle += oracle_s_equal(sk, s, ELL);
        }
        if (fault)
            printf("fault (seed_material of the first ExpandSigningSeeds instantiation, %zu bytes; rc=%d ignored): ", fsz, irc);
        else
            printf("control (no fault): ");
        printf("%d signatures returned 0 and verify %d; attacker from pk and the signature: commitment hit %d, "
               "s1 solved %d, key completed %d, fresh-message forgery accepted %d, changed message rejected %d; "
               "[evaluation] s1 == oracle %d\n", n, done, hit, solved, completed, forged, rej, oracle);
        printf("RESULT sign fault=%d n=%d done=%d hit=%d solved=%d forged=%d oracle=%d\n",
               fault, n, done, hit, solved, forged, oracle);
    }
    return 0;
}

static int run_verify(void)
{
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_BYTES + 64];
    uint8_t Zc[CHALLENGESEEDBYTES];
    poly z1[Z1LEN], hint[EM];
    DRNG_ctx zero;
    U a, b;
    int acc_fault = 0, acc_ctl = 0, n = 0, irc = 0;
    memset(&zero, 0, sizeof zero);
    get_random_number(&zero, Zc, 8ULL * CHALLENGESEEDBYTES);   /* public zero-state HashCh output */
    memset(z1, 0, sizeof z1);
    memset(hint, 0, sizeof hint);
    if (pack_sig(sig, Zc, z1, hint) != 0) { printf("pack_sig of the constructed signature failed\nRESULT verify packed=0\n"); return 0; }
    for (int t = 0; t < 8; t++) {
        unsigned char msg[] = "sign-23: message never signed by the key holder #0";
        msg[sizeof msg - 2] = (unsigned char)('0' + t);
        seed_drbg(700 + t); a = b = 0;
        if (sig_keygen(pk, &a, sk, &b) != 0) continue;  /* victim key; only pk is used below */
        n++;
        acc_ctl += sig_verify(pk, sizeof pk, sig, CRYPTO_BYTES, msg, sizeof msg - 1) == 0;
        arm(DS_HASH_CH);
        acc_fault += sig_verify(pk, sizeof pk, sig, CRYPTO_BYTES, msg, sizeof msg - 1) == 0;
        disarm(); irc = inst_rc_seen;
    }
    printf("signature from public data only (seedC = zero-state HashCh output, z1 = 0, hint = 0): "
           "%d keys; accepted with the verifier's HashCh seed_material allocation failing (%zu bytes; rc=%d ignored) %d; "
           "accepted without the fault (control) %d\n", n, failed_size, irc, acc_fault, acc_ctl);
    printf("RESULT verify packed=1 n=%d fault=%d control=%d\n", n, acc_fault, acc_ctl);
    return 0;
}

#ifdef NGCC_NWAY
static int run_nway(int n)
{
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_BYTES + 64];
    uint8_t seedC[CHALLENGESEEDBYTES], anyseed[SEEDBYTES];
    poly y[KVEC], yp[KVEC], z1[Z1LEN], hint[EM], s[ELL];
    U a, b, sl;
    unsigned char msg[48];
    int known = (KVEC * N / 2) / N;   /* whole polys of y covered by lanes 0..7 */
    int cnt = known - 1;               /* s_1 .. s_{known-1} */
    /* attacker: the first half of y from zero-state lanes; the seed does not matter */
    memset(anyseed, 0x5a, sizeof anyseed);
    arm_nway = 1; fails_done = 0;
    sample_y(y, anyseed);
    int self_hit = fails_done; arm_nway = 0;
    compress_y(yp, y);
    printf("AVX2 SampleY: lanes 0-7 of %d cover y_0..y_%d (%d of %d polys); attacker-side table from the faulted lanes: fault hit %d (%zu bytes)\n",
           XOF_STREAMS, known - 1, known, KVEC, self_hit, failed_size);
    for (int fault = 0; fault < 2; fault++) {
        int done = 0, solved = 0, oracle = 0;
        for (int t = 0; t < n; t++) {
            seed_drbg(900 + 7 * t + fault); a = b = 0;
            if (sig_keygen(pk, &a, sk, &b) != 0) continue;
            for (int i = 0; i < (int)sizeof msg; i++) msg[i] = (unsigned char)(t * 17 + i);
            if (fault) { arm_nway = 1; fails_done = 0; }
            int rc = sig_sign(sk, sizeof sk, msg, sizeof msg, sig, &sl);
            arm_nway = 0;
            if (rc != 0 || sig_verify(pk, sizeof pk, sig, sl, msg, sizeof msg) != 0) continue;
            done++;
            if (unpack_sig(seedC, z1, hint, sig) != 0) continue;
            if (divide_out(s, z1, yp, cnt) != 0) continue;
            int ok = 1;
            for (int i = 0; i < cnt; i++) ok &= small_poly(&s[i]);
            if (!ok) continue;
            solved++;
            oracle += oracle_s_equal(sk, s, cnt);
        }
        printf("%s: %d signatures returned 0 and verify %d; s_1..s_%d solved from pk and the signature (all coefficients within +-%d) %d; [evaluation] equal to the key's %d\n",
               fault ? "fault (first SampleY lane batch, drng_avx2.c df_8way malloc)" : "control (no fault)",
               n, done, cnt, BS_ENC, solved, oracle);
        printf("RESULT nway fault=%d n=%d done=%d solved=%d oracle=%d\n", fault, n, done, solved, oracle);
    }
    return 0;
}
#endif

int main(int argc, char **argv)
{
    init_psi();
    printf("SHUTTLE: N=%d Q=%d SEEDBYTES=%d pk=%d sk=%d sig=%d\n", N, Q, SEEDBYTES,
           (int)CRYPTO_PUBLICKEYBYTES, (int)CRYPTO_SECRETKEYBYTES, (int)CRYPTO_BYTES);
    if (argc > 1 && !strcmp(argv[1], "keygen")) return run_keygen();
    if (argc > 2 && !strcmp(argv[1], "sign")) return run_sign(atoi(argv[2]));
    if (argc > 1 && !strcmp(argv[1], "verify")) return run_verify();
#ifdef NGCC_NWAY
    if (argc > 2 && !strcmp(argv[1], "nway")) return run_nway(atoi(argv[2]));
#endif
    fprintf(stderr, "usage: %s keygen | sign <n> | verify | nway <n>\n", argv[0]);
    return 2;
}
