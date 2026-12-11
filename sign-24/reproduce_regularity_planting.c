/*
 * sign-24 witness: Sigurd regularity-check root planting (key-free forger).
 *
 * Default build: compiled inside a copy of a reference Sigurd-256/-512 tree; it
 * includes that tree's sig_core.c to reuse its static transcript helpers and
 * links the tree's SIG_AlgorithmInstance.c, rsencode*.c, auxfunc.c and drng.c.
 *   full   (unmodified copy) honest sign/verify control; a non-regular witness
 *          solved from the public key alone passes every verifier check except
 *          the final regularity identity, where PC - VC = E*Delta^6; a planted
 *          G' satisfies the identity at exactly its 6 chosen Deltas.
 *   scaled (copy whose hash_to_rand_Mask keeps only the constant GF(2^16)
 *          coefficient of Delta, in signer and verifier alike) grinds real
 *          Fiat-Shamir trials until Delta hits a planted root and verifies the
 *          resulting fresh-message forgery with sig_verify.
 * -DVERIFY_ONLY: run a tree's sig_verify on pk, message and signature files.
 */
#ifdef VERIFY_ONLY
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include <stdio.h>
#include <stdlib.h>
DRNG_ctx drng_algorithm;
static unsigned char *rf(const char *p, unsigned long long *n)
{
    FILE *f = fopen(p, "rb"); long l; unsigned char *b;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); l = ftell(f); fseek(f, 0, SEEK_SET);
    b = malloc((size_t)l + 1);
    if (!b || fread(b, 1, (size_t)l, f) != (size_t)l) { fclose(f); return NULL; }
    fclose(f); *n = (unsigned long long)l; return b;
}
int main(int argc, char **argv)
{
    unsigned char seed[48] = {0};
    unsigned long long a, b, c;
    unsigned char *pk, *m, *s;
    if (argc < 4) return 2;
    pk = rf(argv[1], &a); m = rf(argv[2], &b); s = rf(argv[3], &c);
    if (!pk || !m || !s) return 2;
    init_random_number(&drng_algorithm, seed, sizeof seed);
    return sig_verify(pk, a, s, c, m, b) == 0 ? 0 : 1;
}
#else
#include "sig_core.c"
#include "SIG_AlgorithmInstance.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

DRNG_ctx drng_algorithm;

typedef RawGF2EX el;

static void fmul(el *r, const el *a, const el *b)
{
    RawGF2EX_Product p;
    mul_raw(&p, a, b);
    rem_raw(r, &p);
}
static int fzero(const el *a)
{
    int i;
    for (i = 0; i < RAW_POLY_LEN; ++i) if (a->coeffs[i]) return 0;
    return 1;
}
/* attacker-side root sampling: any generator works; xorshift64* keeps trials cheap */
static uint64_t xs = 0x9E3779B97F4A7C15ull;
static uint16_t xr16(void) { xs ^= xs >> 12; xs ^= xs << 25; xs ^= xs >> 27; return (uint16_t)((xs * 0x2545F4914F6CDD1Dull) >> 48); }
static void frand_full(el *a) { int i; for (i = 0; i < RAW_POLY_LEN; ++i) a->coeffs[i] = xr16(); }
static void frand_const(el *a)
{
    memset(a, 0, sizeof *a);
    do { a->coeffs[0] = xr16(); } while (a->coeffs[0] == 0);
}

/* ---------------- key-free witness: solve H e = y over GF(2) ---------------- */
#define W64 ((M + 1 + 63) / 64)
static int solve_irregular(unsigned long e_bits[M], unsigned long (*H)[M], const unsigned long y_bits[embded_num])
{
    static uint64_t A[embded_num][W64];
    static int pivcol[embded_num];
    static unsigned char ispiv[M];
    int r, c, rank = 0, i, irregular = 0;

    memset(A, 0, sizeof A);
    for (r = 0; r < embded_num; ++r) {
        for (c = 0; c < M; ++c) if (H[r][c] & 1u) A[r][c / 64] |= (uint64_t)1 << (c % 64);
        if (y_bits[r] & 1u) A[r][M / 64] |= (uint64_t)1 << (M % 64);
    }
    memset(ispiv, 0, sizeof ispiv);
    for (c = 0; c < M && rank < embded_num; ++c) {
        int p = -1;
        for (r = rank; r < embded_num; ++r) if (A[r][c / 64] >> (c % 64) & 1) { p = r; break; }
        if (p < 0) continue;
        if (p != rank) for (i = 0; i < W64; ++i) { uint64_t t = A[p][i]; A[p][i] = A[rank][i]; A[rank][i] = t; }
        for (r = 0; r < embded_num; ++r)
            if (r != rank && (A[r][c / 64] >> (c % 64) & 1))
                for (i = 0; i < W64; ++i) A[r][i] ^= A[rank][i];
        pivcol[rank] = c; ispiv[c] = 1; ++rank;
    }
    for (r = rank; r < embded_num; ++r) if (A[r][M / 64] >> (M % 64) & 1) return -1;  /* inconsistent */
    for (c = 0; c < M; ++c) e_bits[c] = ispiv[c] ? 0u : (unsigned long)(sig_random_u16() & 1u);
    for (r = 0; r < rank; ++r) {
        unsigned long v = (unsigned long)(A[r][M / 64] >> (M % 64) & 1);
        for (c = 0; c < M; ++c) if (!ispiv[c] && e_bits[c] && (A[r][c / 64] >> (c % 64) & 1)) v ^= 1u;
        e_bits[pivcol[r]] = v;
    }
    for (i = 0; i < M / 6; ++i) {
        int w = 0, j;
        for (j = 0; j < 6; ++j) w += (int)e_bits[6 * i + j];
        if (w != 1) ++irregular;
    }
    printf("  key-free witness: rank(H)=%d of %d rows, %d of %d blocks not weight-1\n", rank, embded_num, irregular, M / 6);
    return irregular;
}

/* ---------------- forger state (mirrors Prover() up to the G response) ---------------- */
static ProverWorkspace *ws;
static unsigned char pk[PK_LEN_BYTES], fsci[FS_COMMITMENT_INPUT_BYTES];
static unsigned long (*Hb)[M];
static unsigned long e_bits[M], y_bits[embded_num], y_chk[embded_num];
static RawGF2EX (*H_hat)[COLS];
static uint16_t y_hat[ROWS];
static el e_hat[N_PRIME_LEN], ye[ROWS], z_commit, e_eval, v_eval, Ecoef;
static uint16_t zeta_g;

static void forger_setup(const unsigned char *msg, size_t mlen)
{
    unsigned char H_seed[SEED_BYTES];
    uint16_t (*rc)[ROWS];
    uint16_t zeta = 0;
    int i, j;

    sig_unpack_public_key(pk, H_seed, y_bits);           /* public key only */
    random_H(Hb, H_seed);
    if (solve_irregular(e_bits, Hb, y_bits) <= 0) { printf("UNEXPECTED: no irregular solution\n"); exit(1); }
    generate_y(y_chk, e_bits, Hb);
    if (memcmp(y_chk, y_bits, sizeof y_bits) != 0) { printf("UNEXPECTED: H e != y\n"); exit(1); }
    printf("  H e = y holds for the irregular witness\n");
    embed_H_raw(H_hat, Hb);
    embed_y_raw(y_hat, y_bits);
    embed_e_raw(e_hat, e_bits);
    Compute_YE_Raw(ye, H_hat, e_hat);

    memset(fsci, 0, HASH_DIGEST_LENGTH);
    memcpy(fsci + HASH_DIGEST_LENGTH, pk, PK_LEN_BYTES);
    sig_init_prover_workspace(ws);
    /* ---- the following lines follow Prover() step by step ---- */
    sig_hash_bytes(msg, mlen, ws->message_hash);
    sig_hash_ctx_init(&ws->message_prefix_ctx);
    sig_hash_ctx_update(&ws->message_prefix_ctx, ws->message_hash, HASH_DIGEST_LENGTH);
    memcpy(fsci, ws->message_hash, HASH_DIGEST_LENGTH);
    Commitment_Raw(ws->commitment_hash_storage, e_hat, ws->v_hat_prime_raw, ws->v_encoded, ws->e_hat_encoded, ws->root_hash_storage);
    sig_hash_ctx_init(&ws->sha_ctx);
    sig_hash_ctx_update(&ws->sha_ctx, fsci, FS_COMMITMENT_INPUT_BYTES);
    sig_hash_ctx_update(&ws->sha_ctx, (const unsigned char *)ws->root_hash_storage, total_groups * HASH_DIGEST_LENGTH);
    sig_hash_ctx_final(&ws->sha_ctx, ws->fs_value_commitment);
    hash_to_rand_commitment(&z_commit, ws->fs_value_commitment);
    Commitment_Evals_Raw(e_hat, ws->v_hat_prime_raw, &z_commit, &e_eval, &v_eval);
    memcpy(ws->ye_raw, ye, sizeof(el) * ROWS);
    Initial_Computation_Prover_Raw(ws->yv_raw, H_hat, ws->v_hat_prime_raw);
    sig_hash_ctx_copy(&ws->sha_ctx, &ws->message_prefix_ctx);
    sig_hash_ctx_update(&ws->sha_ctx, ws->fs_value_commitment, HASH_DIGEST_LENGTH);
    sig_hash_ctx_update(&ws->sha_ctx, (const unsigned char *)&e_eval, sizeof(el));
    sig_hash_ctx_update(&ws->sha_ctx, (const unsigned char *)&v_eval, sizeof(el));
    sig_hash_ctx_final(&ws->sha_ctx, ws->fs_value_intercheck);
    rc = (uint16_t (*)[ROWS])ws->rand_challenges_flat;
    hash_to_rand_InterCheck(rc, ws->gamma_vec, ws->fs_value_intercheck);
    Interactive_Check_Raw_Prover(ws->p_poly_interactive, ws->rv_out_interactive, ws->ye_raw, ws->yv_raw, ws->v_hat_prime_raw, e_hat, y_hat, rc, ws->gamma_vec);
    get_polydef_cached(ws->f_coeffs_raw);
    sig_hash_ctx_copy(&ws->sha_ctx, &ws->message_prefix_ctx);
    sig_hash_ctx_update(&ws->sha_ctx, ws->fs_value_intercheck, HASH_DIGEST_LENGTH);
    sig_hash_ctx_update(&ws->sha_ctx, (const unsigned char *)ws->p_poly_interactive, sizeof(ws->p_poly_interactive));
    sig_hash_ctx_update(&ws->sha_ctx, (const unsigned char *)ws->rv_out_interactive, sizeof(ws->rv_out_interactive));
    sig_hash_ctx_final(&ws->sha_ctx, ws->fs_value_polyres);
    hash_to_rand_PolyRes(ws->tau_vec_raw, &zeta, ws->fs_value_polyres);
    ProverPolynomialResponse_Final_Raw(ws->G_coeffs_raw, COLS, e_hat, ws->v_hat_prime_raw, ws->f_coeffs_raw, ws->tau_vec_raw, e_hat + TAIL_POLY_OFFSET, ws->v_hat_prime_raw + TAIL_POLY_OFFSET, zeta);
    zeta_g = zeta;
    /* independent leading coefficient E = sum_i tau_i F(e_i), F(x) = sum_k f_k x^k */
    memset(&Ecoef, 0, sizeof Ecoef);
    for (i = 0; i < COLS; ++i) {
        el acc = ws->f_coeffs_raw[6], t;
        for (j = 5; j >= 0; --j) { fmul(&acc, &acc, &e_hat[i]); add_raw(&acc, &acc, &ws->f_coeffs_raw[j]); }
        fmul(&t, &ws->tau_vec_raw[i], &acc);
        add_raw(&Ecoef, &Ecoef, &t);
    }
    printf("  leading coefficient E = sum tau_i F(e_i) is %s\n", fzero(&Ecoef) ? "ZERO" : "nonzero");
}

/* Delta that the verifier will derive for response coefficients G */
static void delta_for(el *delta, const el G[6])
{
    sig_hash_ctx_copy(&ws->sha_ctx, &ws->message_prefix_ctx);
    sig_hash_ctx_update(&ws->sha_ctx, ws->fs_value_polyres, HASH_DIGEST_LENGTH);
    sig_hash_ctx_update(&ws->sha_ctx, (const unsigned char *)G, 6 * sizeof(el));
    sig_hash_ctx_final(&ws->sha_ctx, ws->fs_value_mask);
    hash_to_rand_Mask(delta, ws->fs_value_mask);
}

/* G' = G + E*(X^6 + prod_k (X + z_k)), degree <= 5 (characteristic 2), so PC - VC(G') = E * prod_k (Delta + z_k) */
static void plant(el Gp[6], const el z[6])
{
    el P[7], t;
    int k, j;
    memset(P, 0, sizeof P);
    P[0].coeffs[0] = 1;
    for (k = 0; k < 6; ++k) {
        for (j = k + 1; j >= 1; --j) { fmul(&t, &P[j], &z[k]); add_raw(&P[j], &P[j - 1], &t); }
        fmul(&P[0], &P[0], &z[k]);
    }
    for (j = 0; j < 6; ++j) { fmul(&t, &Ecoef, &P[j]); add_raw(&Gp[j], &ws->G_coeffs_raw[j], &t); }
}

/* PC(Delta) == VC(Delta) for the shipped functions, using w = Delta*e + v */
static el wbuf[N_PRIME_LEN];
static int shipped_identity(const el G[6], const el *delta, el *diff)
{
    el pc, vc;
    int i;
    for (i = 0; i < N_PRIME_LEN; ++i) { el t; fmul(&t, &e_hat[i], delta); add_raw(&wbuf[i], &t, &ws->v_hat_prime_raw[i]); }
    Polynomial_Challenge_Raw(&pc, COLS, ws->tau_vec_raw, zeta_g, wbuf, wbuf + TAIL_POLY_OFFSET, ws->f_coeffs_raw, delta);
    VerifierCheck_Raw(&vc, G, delta);
    if (diff) add_raw(diff, &pc, &vc);
    return raw_equals(&pc, &vc);
}

/* finish the transcript at G (Delta already derived from it) and serialize */
static void forger_finish(const el G[6], el *delta, unsigned char *sn, unsigned long long *snlen)
{
    ProverOutputs out;
    memcpy(ws->G_coeffs_raw, G, 6 * sizeof(el));
    delta_for(delta, ws->G_coeffs_raw);
    Masking_Setup_Raw(delta, e_hat, ws->v_hat_prime_raw, ws->w_hat_prime_raw);
    sig_hash_ctx_copy(&ws->sha_ctx, &ws->message_prefix_ctx);
    sig_hash_ctx_update(&ws->sha_ctx, ws->fs_value_polyres, HASH_DIGEST_LENGTH);
    sig_hash_ctx_update(&ws->sha_ctx, (const unsigned char *)ws->w_hat_prime_raw, sizeof(ws->w_hat_prime_raw));
    sig_hash_ctx_final(&ws->sha_ctx, ws->fs_value_open);
    hash_to_rand_Open(ws->commitment_open_trees, ws->commitment_open_choices, ws->fs_value_open);
    ws->commitment_open_hash_count = Commitment_Open_Prover_Raw(ws->commitment_open_hashes, ws->e_hat_encoded_commitment_open_output, ws->commitment_open_trees, ws->commitment_open_choices, ws->commitment_hash_storage, ws->e_hat_encoded);
    memset(&out, 0, sizeof out);
    out.root_hash_ptr = ws->root_hash_storage;
    out.e_eval_commit_ptr = &e_eval;
    out.v_eval_commit_ptr = &v_eval;
    out.p_poly_interactive_ptr = ws->p_poly_interactive;
    out.rv_out_interactive_ptr = ws->rv_out_interactive;
    out.G_coeffs_raw_ptr = ws->G_coeffs_raw;
    out.w_hat_prime_raw_ptr = ws->w_hat_prime_raw;
    out.commitment_open_hashes_ptr = ws->commitment_open_hashes;
    out.commitment_open_hash_count = ws->commitment_open_hash_count;
    out.e_hat_encoded_commitment_open_output_ptr = ws->e_hat_encoded_commitment_open_output;
    if (sig_serialize_signature(sn, snlen, &out) != 0) { printf("UNEXPECTED: serialize\n"); exit(1); }
}

static int wfile(const char *p, const unsigned char *b, size_t n)
{
    FILE *f = fopen(p, "wb");
    if (!f) return -1;
    if (fwrite(b, 1, n, f) != n) { fclose(f); return -1; }
    return fclose(f);
}
int main(int argc, char **argv)
{
    unsigned char seed[48], sk[SK_LEN_BYTES], msg[32] = "Sigurd fresh message, no key 01";
    unsigned long long pklen, sklen, snlen;
    unsigned char *sn;
    int ok = 1, i;

    if (argc < 2) return 2;
    for (i = 0; i < 48; ++i) seed[i] = (unsigned char)(0xA5 ^ i ^ (argc > 2 ? atoi(argv[2]) : 0));
    init_random_number(&drng_algorithm, seed, 48);
    xs ^= (uint64_t)(argc > 2 ? atoi(argv[2]) : 0) * 0x100000001B3ull;
    ws = calloc(1, sizeof *ws);
    Hb = malloc(sizeof(unsigned long) * embded_num * M);
    H_hat = malloc(sizeof(el) * ROWS * COLS);
    sn = malloc(MAX_SIGNATURE_BYTES);
    if (!ws || !Hb || !H_hat || !sn) return 2;
    printf("level: RAW_POLY_LEN=%d (Delta in GF(2^%d))%s, COLS=%d, B=6\n", RAW_POLY_LEN, 16 * RAW_POLY_LEN,
#ifdef SCALED_DELTA
           " [SCALED: Delta restricted to GF(2^16) constants]",
#else
           "",
#endif
           COLS);

    /* honest control */
    if (sig_keygen(pk, &pklen, sk, &sklen) != 0) return 2;
    {
        unsigned char hm[16] = "honest message";
        int r1, r2;
        sig_sign(sk, sklen, hm, sizeof hm, sn, &snlen);
        r1 = sig_verify(pk, pklen, sn, snlen, hm, sizeof hm);
        if (argc > 8 && (wfile(argv[7], hm, sizeof hm) || wfile(argv[8], sn, snlen))) ok = 0;
        hm[0] ^= 1;
        r2 = sig_verify(pk, pklen, sn, snlen, hm, sizeof hm);
        printf("[ctl] honest signature: verify=%s; altered message: verify=%s\n", r1 == 0 ? "accept" : "reject", r2 == 0 ? "accept" : "reject");
        ok &= (r1 == 0) && (r2 != 0);
    }
    memset(sk, 0, sizeof sk);   /* the forger below uses pk only */

    forger_setup(msg, sizeof msg);
    ok &= !fzero(&Ecoef);

    if (strcmp(argv[1], "full") == 0) {
        el delta, diff, d6, z[6], Gp[6];
        VerifierWorkspace *vws = calloc(1, sizeof *vws);
        int r, acc = 0, rnd = 0;
        /* (a) unplanted transcript from the irregular witness */
        forger_finish(ws->G_coeffs_raw, &delta, sn, &snlen);
        r = sig_verify(pk, pklen, sn, snlen, msg, sizeof msg);
        shipped_identity(ws->G_coeffs_raw, &delta, &diff);
        d6 = delta; for (i = 0; i < 5; ++i) fmul(&d6, &d6, &delta);
        fmul(&d6, &Ecoef, &d6);
        printf("[a] irregular witness, honest G: sig_verify=%s; PC-VC == E*Delta^6: %s\n", r == 0 ? "accept" : "reject", raw_equals(&diff, &d6) ? "yes" : "no");
        ok &= (r != 0) && raw_equals(&diff, &d6);
        /* (b) the verifier passes its Merkle-opening and Sigma checks for this signature */
        {
            RawGF2EX ee, ve, pp[SIGMA_REPETITIONS], rv[SIGMA_REPETITIONS], G6[6], *w = malloc(sizeof(el) * N_PRIME_LEN), *eo = malloc(sizeof(el) * opennum), zc, dl, pc, vc;
            unsigned char (*rh)[HASH_DIGEST_LENGTH] = malloc(total_groups * HASH_DIGEST_LENGTH);
            unsigned char (*oh)[HASH_DIGEST_LENGTH] = malloc(MERKLE_MAX_PROOF_HASHES * HASH_DIGEST_LENGTH);
            size_t ohc = 0;
            unsigned char H_seed[SEED_BYTES];
            unsigned long yb[embded_num];
            static RawGF2EX Hh[ROWS][COLS];
            uint16_t yh[ROWS];
            unsigned char fc[FS_COMMITMENT_INPUT_BYTES];
            int v;
            sig_deserialize_signature(sn, snlen, &ee, &ve, rh, pp, rv, G6, w, oh, &ohc, eo);
            sig_unpack_public_key(pk, H_seed, yb);
            random_H(Hb, H_seed); embed_H_raw(Hh, Hb); embed_y_raw(yh, yb);
            memset(fc, 0, HASH_DIGEST_LENGTH); memcpy(fc + HASH_DIGEST_LENGTH, pk, PK_LEN_BYTES);
            memset(&pc, 0, sizeof pc); memset(&vc, 0, sizeof vc);
            sig_init_verifier_workspace(vws);
            v = Verifier(vws, msg, sizeof msg, fc, Hh, yh, &ee, &ve, rh, pp, rv, G6, w, oh, ohc, eo, &zc, &dl, &pc, &vc);
            printf("[b] shipped Verifier() on it: result=%d, reached the final regularity identity (PC computed): %s\n", v, fzero(&pc) ? "no" : "yes");
            ok &= (v == 0) && !fzero(&pc);
        }
        /* (c) plant 6 random full-field roots */
        for (i = 0; i < 6; ++i) frand_full(&z[i]);
        plant(Gp, z);
        for (i = 0; i < 6; ++i) acc += shipped_identity(Gp, &z[i], NULL);
        for (i = 0; i < 8; ++i) { el d; frand_full(&d); rnd += shipped_identity(Gp, &d, NULL); }
        delta_for(&delta, Gp);
        printf("[c] planted G' (6 random roots in GF(2^%d)): shipped identity holds at %d/6 roots, %d/8 random Deltas, hashed Delta: %s\n",
               16 * RAW_POLY_LEN, acc, rnd, shipped_identity(Gp, &delta, NULL) ? "holds" : "fails");
        ok &= (acc == 6) && (rnd == 0);
        forger_finish(Gp, &delta, sn, &snlen);
        r = sig_verify(pk, pklen, sn, snlen, msg, sizeof msg);
        printf("[c] planted forgery at its hashed Delta: sig_verify=%s (expected reject: hit probability 6/2^%d)\n", r == 0 ? "accept" : "reject", 16 * RAW_POLY_LEN);
        ok &= (r != 0);
        if (argc > 6 && (wfile(argv[4], pk, pklen) || wfile(argv[5], msg, sizeof msg) || wfile(argv[6], sn, snlen))) ok = 0;
    } else if (strcmp(argv[1], "scaled") == 0) {
#ifndef SCALED_DELTA
        printf("scaled mode needs -DSCALED_DELTA\n");
        return 2;
#else
        long trials = argc > 3 ? atol(argv[3]) : 0, t, first = 0;
        int hits6 = 0, hits1 = 0, r;
        el z[6], Gp[6], delta, hitG[6];
        int have = 0;
        for (i = 0; i < 6; ++i) {
            int k, dup;
            do { frand_const(&z[i]); dup = 0; for (k = 0; k < i; ++k) dup |= raw_equals(&z[k], &z[i]); } while (dup);
        }
        {
            int a6 = 0, a1;
            plant(Gp, z);
            for (i = 0; i < 6; ++i) a6 += shipped_identity(Gp, &z[i], NULL);
            for (i = 1; i < 6; ++i) frand_full(&z[i]);
            plant(Gp, z);
            a1 = shipped_identity(Gp, &z[0], NULL);
            printf("[s] algebra: planted G' satisfies the shipped identity at %d/6 roots; control G' at its GF(2^16) root: %s\n", a6, a1 ? "yes" : "no");
            ok &= (a6 == 6) && a1;
        }
        /* grind: fresh roots every trial, all 6 in the challenge set, until Delta hits one */
        for (t = 1; t <= (1L << 20) && !have; ++t) {
            int k, dup;
            for (i = 0; i < 6; ++i)
                do { frand_const(&z[i]); dup = 0; for (k = 0; k < i; ++k) dup |= raw_equals(&z[k], &z[i]); } while (dup);
            plant(Gp, z);
            delta_for(&delta, Gp);
            for (k = 0; k < 6; ++k) if (raw_equals(&delta, &z[k])) { memcpy(hitG, Gp, sizeof hitG); have = 1; first = t; break; }
        }
        printf("[s] grinding: Delta hit a planted root after %ld Fiat-Shamir trials (expected 65536/6 = 10923)\n", first);
        ok &= have;
        if (trials > 0) {
            for (t = 0; t < trials; ++t) {               /* rate: all 6 roots in the challenge set */
                int k, dup;
                for (i = 0; i < 6; ++i)
                    do { frand_const(&z[i]); dup = 0; for (k = 0; k < i; ++k) dup |= raw_equals(&z[k], &z[i]); } while (dup);
                plant(Gp, z);
                delta_for(&delta, Gp);
                for (k = 0; k < 6; ++k) if (raw_equals(&delta, &z[k])) { ++hits6; break; }
            }
            for (t = 0; t < trials; ++t) {               /* control: same work, 1 of the 6 roots in the challenge set */
                int k;
                frand_const(&z[0]);
                for (i = 1; i < 6; ++i) frand_full(&z[i]);
                plant(Gp, z);
                delta_for(&delta, Gp);
                for (k = 0; k < 6; ++k) if (raw_equals(&delta, &z[k])) { ++hits1; break; }
            }
            printf("[s] rate, %ld trials each: 6 roots in the challenge set -> %d hits (expected %.1f); control with 1 of 6 there -> %d hits (expected %.1f)\n",
                   trials, hits6, trials * 6.0 / 65536.0, hits1, trials / 65536.0);
            ok &= hits6 >= (int)(trials * 6.0 / 65536.0 / 2) && hits6 <= (int)(trials * 6.0 / 65536.0 * 2) && hits6 > 3 * hits1;
        }
        if (have) {
            forger_finish(hitG, &delta, sn, &snlen);
            r = sig_verify(pk, pklen, sn, snlen, msg, sizeof msg);
            printf("[s] key-free forgery on a fresh message from the irregular witness: scaled sig_verify=%s\n", r == 0 ? "accept" : "reject");
            ok &= (r == 0);
            msg[0] ^= 1;
            r = sig_verify(pk, pklen, sn, snlen, msg, sizeof msg);
            msg[0] ^= 1;
            printf("[s] same forgery, altered message: scaled sig_verify=%s\n", r == 0 ? "accept" : "reject");
            ok &= (r != 0);
            if (argc > 6 && (wfile(argv[4], pk, pklen) || wfile(argv[5], msg, sizeof msg) || wfile(argv[6], sn, snlen))) ok = 0;
        }
#endif
    } else return 2;
    printf("RESULT: %s\n", ok ? "ALL CHECKS AS PREDICTED" : "UNEXPECTED");
    return ok ? 0 : 1;
}
#endif
