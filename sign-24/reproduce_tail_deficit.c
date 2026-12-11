/*
 * sign-24 witness: with one Reed-Solomon code, as Algorithm 4.1 specifies, the
 * Table 2 tail leaves Sigurd-128 and -512 only Q_VC random padding coefficients
 * against Q_VC opened symbols plus U(z), so every signature reveals one
 * F-linear form of the witness and a few signatures determine it.
 *
 * Built inside a copy of a reference Sigurd tree whose 32-chunk RS_encode is
 * renamed away; this file supplies RS_encode as one Reed-Solomon code of
 * dimension N' and length N, evaluated at g^(p+1), p = 0..N-1 (the points of
 * the submitted scalar encoder), as Algorithm 4.1 specifies.  It includes that
 * tree's sig_core.c and links SIG_AlgorithmInstance.c, rsencode*.c, auxfunc.c
 * and drng.c; everything except the encoder is the submitted code.
 *
 * usage: attack <keyseed> <max signatures> recover|control
 *   The signer (sig_keygen, sig_sign) is the tree's own.  The attacker uses
 *   only pk, messages and signatures: it replays Verifier() for the public
 *   challenges, takes the dual Reed-Solomon combination of the Q_VC opened
 *   symbols and U(z) that cancels the padding, writes the result as an affine
 *   function of the 6*COLS witness indicator bits, and solves it together with
 *   the public syndrome and one-hot rows over GF(2).  The secret witness is
 *   used only to check the answer and for a diagnostic line.
 *   recover: needs a unique solution equal to the signer's witness, a forged
 *            fresh-message signature accepted by sig_verify, and rejection of a
 *            forgery made with one block altered.
 *   control: needs the system to become inconsistent (padding not cancelled).
 */
#include "sig_core.h"
void RS_encode(RawGF2EX e_hat_encoded[N], const RawGF2EX e_hat_prime[N_PRIME_LEN]);
#include "sig_core.c"
#include "SIG_AlgorithmInstance.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

DRNG_ctx drng_algorithm;

typedef RawGF2EX el;
#define T RAW_POLY_LEN
#define J0 (TAIL_POLY_OFFSET + TAIL_POLY_LEN) /* first padding coefficient */
#define NS (opennum + 1)
#define W64 ((M + 1 + 63) / 64)

static el ZE;
static el fone(void) { el r = ZE; r.coeffs[0] = 1; return r; }
static void fmul(el *r, const el *a, const el *b) { RawGF2EX_Product p; mul_raw(&p, a, b); rem_raw(r, &p); }
static void finv(el *r, const el *a) /* a^(2^(16T)-2) */
{
    el s = *a, acc = fone();
    int i;
    for (i = 1; i < 16 * T; ++i) { fmul(&s, &s, &s); fmul(&acc, &acc, &s); }
    *r = acc;
}
static int fiszero(const el *a) { int i; for (i = 0; i < T; ++i) if (a->coeffs[i]) return 0; return 1; }
static uint16_t s_pow(uint16_t a, unsigned e) { uint16_t r = 1; while (e) { if (e & 1) r = mul_gf2_16(r, a); a = mul_gf2_16(a, a); e >>= 1; } return r; }
static uint16_t s_inv(uint16_t a) { return s_pow(a, 65534u); }
static uint16_t dom(int p) { return gf_exp_table[(p + 1) % 65535]; } /* submitted scalar encoder: g^(p+1) */
static el ymono(int k) { el r = ZE; r.coeffs[k] = 1; return r; }

/* one code: out[p] = sum_j in[j] x_p^j with x_p = g^(p+1), lane by lane over GF(2^16) */
void RS_encode(RawGF2EX out[N], const RawGF2EX in[N_PRIME_LEN])
{
    static uint16_t lo[256], hi[256];
    uint16_t acc[T];
    int p, j, c;
    gf_init_tables();
    for (p = 0; p < N; ++p) {
        uint16_t x = dom(p);
        for (c = 0; c < 256; ++c) { lo[c] = mul_gf2_16((uint16_t)c, x); hi[c] = mul_gf2_16((uint16_t)(c << 8), x); }
        memset(acc, 0, sizeof acc);
        for (j = N_PRIME_LEN - 1; j >= 0; --j)
            for (c = 0; c < T; ++c) acc[c] = (uint16_t)(lo[acc[c] & 255u] ^ hi[acc[c] >> 8] ^ in[j].coeffs[c]);
        for (c = 0; c < T; ++c) out[p].coeffs[c] = acc[c];
    }
}

/* ---------------- public transcript ---------------- */
typedef struct {
    el e_eval, v_eval, p_poly[SIGMA_REPETITIONS], rv[SIGMA_REPETITIONS], G[6], w[N_PRIME_LEN], open[opennum];
    unsigned char root[total_groups][HASH_DIGEST_LENGTH];
    unsigned char hashes[MERKLE_MAX_PROOF_HASHES][HASH_DIGEST_LENGTH];
    size_t nh;
    el z, delta, tau[COLS];
    uint16_t zeta, gamma[SIGMA_REPETITIONS], rch[SIGMA_REPETITIONS][ROWS];
    int pos[opennum];
} Pub;

static int replay(Pub *P, const unsigned char *pk, const unsigned char *sn, unsigned long long snlen,
                  const unsigned char *m, size_t mlen, el (*Hh)[COLS], uint16_t *yh)
{
    unsigned char fsin[FS_COMMITMENT_INPUT_BYTES];
    el vcp, vcc, ttmp[COLS];
    int i, ok;
    VerifierWorkspace *ws = calloc(1, sizeof *ws);
    if (!ws) return -1;
    if (sig_deserialize_signature(sn, snlen, &P->e_eval, &P->v_eval, P->root, P->p_poly, P->rv, P->G, P->w,
                                  P->hashes, &P->nh, P->open) != 0) { free(ws); return -1; }
    memset(fsin, 0, HASH_DIGEST_LENGTH);
    memcpy(fsin + HASH_DIGEST_LENGTH, pk, PK_LEN_BYTES);
    sig_init_verifier_workspace(ws);
    ok = Verifier(ws, m, mlen, fsin, Hh, yh, &P->e_eval, &P->v_eval, P->root, P->p_poly, P->rv, P->G, P->w,
                  P->hashes, P->nh, P->open, &P->z, &P->delta, &vcp, &vcc);
    for (i = 0; i < opennum; ++i)
        P->pos[i] = ws->derived_trees[i] * group_size + (ws->derived_choices[i] - MERKLE_LEAF_OFFSET);
    memcpy(P->tau, ws->tau_vec_raw, sizeof P->tau);
    memcpy(P->gamma, ws->gamma_vec, sizeof P->gamma);
    memcpy(P->rch, ws->rand_challenges_flat, sizeof P->rch);
    hash_to_rand_PolyRes(ttmp, &P->zeta, ws->fs_value_polyres);
    free(ws);
    return ok ? 0 : -2;
}

/* r_hat part of the leak: sum_k c[TP+k] r_hat_k as a function of E (6 elements) */
static el rpart(const Pub *P, const el *c, const el E[6])
{
    el F[6], r[5], acc = ZE, t;
    uint16_t zi = s_inv(P->zeta);
    int j;
    for (j = 0; j < 6; ++j) { add_raw(&t, &P->G[j], &E[j]); scalar_mul_raw(&F[j], zi, &t); }
    r[0] = F[5];
    for (j = 1; j < 5; ++j) { fmul(&t, &P->delta, &r[j - 1]); add_raw(&t, &t, &P->w[TAIL_POLY_OFFSET + j - 1]); add_raw(&r[j], &t, &F[5 - j]); }
    for (j = 0; j < 5; ++j) { fmul(&t, &c[TAIL_POLY_OFFSET + j], &r[j]); add_raw(&acc, &acc, &t); }
    return acc;
}

/*
 * Leak of one signature: Lam_pub (public value) and the affine map
 * Lam = cst + sum_i phi[i][a_i] over the witness block positions a_i.
 * Returns the number of annihilated padding monomials (of EXTRA_RANDOM_TAIL), or -1.
 */
static int leak(const Pub *P, el (*Hh)[COLS], const uint16_t *yh, el *Lam, el *cst, el (*phi)[6])
{
    static el lam[NS], den[NS], pre[NS + 1], cur[NS], c[N_PRIME_LEN], beta[ROWS];
    static uint16_t xs[opennum];
    el t, inv, zj, f[7];
    int p, q, j, s, r, i, k, ann = 0;

    if (P->zeta == 0) return -1;
    for (s = 0; s < SIGMA_REPETITIONS; ++s) if (P->gamma[s] == 0) return -1;
    for (p = 0; p < opennum; ++p) xs[p] = dom(P->pos[p]);
    /* dual weights lambda_x = 1 / (x^J0 * prod_{y != x} (x - y)) over S = {x_p} u {z} */
    for (p = 0; p < opennum; ++p) {
        uint16_t sp = s_pow(xs[p], J0);
        for (q = 0; q < opennum; ++q) if (q != p) sp = mul_gf2_16(sp, (uint16_t)(xs[p] ^ xs[q]));
        t = P->z; t.coeffs[0] ^= xs[p];
        scalar_mul_raw(&den[p], sp, &t);
    }
    zj = fone();
    for (j = 0; j < J0; ++j) fmul(&zj, &zj, &P->z);
    den[opennum] = zj;
    for (p = 0; p < opennum; ++p) { t = P->z; t.coeffs[0] ^= xs[p]; fmul(&den[opennum], &den[opennum], &t); }
    pre[0] = fone();
    for (p = 0; p < NS; ++p) fmul(&pre[p + 1], &pre[p], &den[p]);
    finv(&inv, &pre[NS]);
    for (p = NS - 1; p >= 0; --p) { fmul(&lam[p], &inv, &pre[p]); fmul(&inv, &inv, &den[p]); }
    fmul(&t, &lam[0], &den[0]);
    inv = fone();
    if (!raw_equals(&t, &inv)) { puts("   field inversion self-check failed"); exit(2); }
    /* Lam_pub from the opened symbols U(x_p) and e_eval = U(z) */
    *Lam = ZE;
    for (p = 0; p < opennum; ++p) { fmul(&t, &lam[p], &P->open[p]); add_raw(Lam, Lam, &t); }
    fmul(&t, &lam[opennum], &P->e_eval); add_raw(Lam, Lam, &t);
    /* c_j = sum_x lambda_x x^j for all j < N'; count padding exponents with c_j = 0 */
    for (p = 0; p < NS; ++p) cur[p] = lam[p];
    for (j = 0; j < N_PRIME_LEN; ++j) {
        c[j] = ZE;
        for (p = 0; p < NS; ++p) add_raw(&c[j], &c[j], &cur[p]);
        for (p = 0; p < opennum; ++p) scalar_mul_raw(&cur[p], xs[p], &cur[p]);
        fmul(&cur[opennum], &cur[opennum], &P->z);
        if (j >= J0 && fiszero(&c[j])) ++ann;
    }
    /* interactive masks: aux_s = gamma_s^-1 (p_poly_s + P0_s Y^5 + sum_r r_sr (H e)_r) */
    *cst = ZE;
    memset(beta, 0, sizeof beta);
    for (s = 0; s < SIGMA_REPETITIONS; ++s) {
        uint16_t gi = s_inv(P->gamma[s]), p0 = 0;
        for (r = 0; r < ROWS; ++r) p0 ^= mul_gf2_16(P->rch[s][r], yh[r]);
        t = P->p_poly[s]; t.coeffs[5] ^= p0;
        scalar_mul_raw(&t, gi, &t);
        fmul(&t, &c[COLS + s], &t); add_raw(cst, cst, &t);
        for (r = 0; r < ROWS; ++r) scalar_mul_add_raw(&beta[r], mul_gf2_16(gi, P->rch[s][r]), &c[COLS + s]);
    }
    /* quotient masks r_hat: affine in E_j = sum_i tau_i g_ij(e_i, w_i + Delta e_i) */
    {
        el E[6], base, kap[6];
        memset(E, 0, sizeof E);
        base = rpart(P, c, E);
        add_raw(cst, cst, &base);
        for (j = 0; j < 6; ++j) { memset(E, 0, sizeof E); E[j] = fone(); kap[j] = rpart(P, c, E); add_raw(&kap[j], &kap[j], &base); }
        get_polydef_cached(f);
        for (i = 0; i < COLS; ++i) {
            RawGF2EX_Product acc;
            el th, ci;
            memset(&acc, 0, sizeof acc);
            for (r = 0; r < ROWS; ++r) mul_raw_accumulate(&acc, &beta[r], &Hh[r][i]);
            rem_raw(&th, &acc);
            add_raw(&ci, &c[i], &th);
            for (k = 0; k < 6; ++k) {
                el e = ymono(k), v, g[6], sum = ZE, u;
                fmul(&v, &P->delta, &e); add_raw(&v, &v, &P->w[i]);
                get_gi_coeffs_from_formula_Raw(g, &e, &v, f);
                for (j = 0; j < 6; ++j) { fmul(&u, &kap[j], &g[j]); add_raw(&sum, &sum, &u); }
                fmul(&sum, &sum, &P->tau[i]);
                fmul(&u, &ci, &e);
                add_raw(&phi[i][k], &sum, &u);
            }
        }
    }
    return ann;
}

/* ---------------- incremental GF(2) elimination ---------------- */
static uint64_t (*piv)[W64];
static int *has, rank, incons;
static void addrow(uint64_t *row)
{
    int w;
    for (w = 0; w < W64; ++w) {
        while (row[w]) {
            int col = w * 64 + __builtin_ctzll(row[w]), q;
            if (col >= M) { ++incons; return; } /* 0 = 1 */
            if (!has[col]) { memcpy(piv[col], row, sizeof(uint64_t) * W64); has[col] = 1; ++rank; return; }
            for (q = w; q < W64; ++q) row[q] ^= piv[col][q];
        }
    }
}
static void setbit(uint64_t *row, int c) { row[c >> 6] ^= 1ull << (c & 63); }
static int getbit(const uint64_t *row, int c) { return (int)((row[c >> 6] >> (c & 63)) & 1u); }

/* sign with a given witness through the tree's own Prover and serializer */
static int sign_with(const unsigned char *pk, const unsigned long *ebits, const char *msg, unsigned char *sn,
                     unsigned long long *snlen, el (*Hh)[COLS], uint16_t *yh)
{
    unsigned char fsin[FS_COMMITMENT_INPUT_BYTES];
    ProverWorkspace *ws = calloc(1, sizeof *ws);
    el *eh = calloc(N_PRIME_LEN, sizeof(el)), ye[ROWS], z, ee, ve, d;
    ProverOutputs out;
    int rc;
    if (!ws || !eh) return -1;
    embed_e_raw(eh, ebits);
    Compute_YE_Raw(ye, Hh, eh);
    memset(fsin, 0, HASH_DIGEST_LENGTH);
    memcpy(fsin + HASH_DIGEST_LENGTH, pk, PK_LEN_BYTES);
    memset(&out, 0, sizeof out); memset(&z, 0, sizeof z); memset(&ee, 0, sizeof ee); memset(&ve, 0, sizeof ve); memset(&d, 0, sizeof d);
    sig_init_prover_workspace(ws);
#ifdef PROVER_EBITS /* Sigurd-256 passes an unused e_bits argument */
    Prover(ws, (const unsigned char *)msg, strlen(msg), fsin, (unsigned long *)ebits, Hh, yh, eh, ye, &z, &ee, &ve, &d, &out);
#else
    Prover(ws, (const unsigned char *)msg, strlen(msg), fsin, Hh, yh, eh, ye, &z, &ee, &ve, &d, &out);
#endif
    rc = sig_serialize_signature(sn, snlen, &out);
    free(ws); free(eh);
    return rc;
}

int main(int argc, char **argv)
{
    unsigned keyseed = argc > 1 ? (unsigned)atoi(argv[1]) : 1;
    int maxsig = argc > 2 ? atoi(argv[2]) : 6, recover = argc > 3 && strcmp(argv[3], "recover") == 0;
    unsigned char seed[48], Hs[SEED_BYTES], Hs2[SEED_BYTES], es[SEED_BYTES];
    unsigned char *pk = malloc(PK_LEN_BYTES), *sk = malloc(SK_LEN_BYTES), *sn = malloc(sig_get_sn_len_bytes() + 64);
    unsigned long long pkl, skl, snl;
    unsigned long (*Hbits)[M] = calloc(embded_num, sizeof *Hbits), ybits[embded_num];
    static unsigned long etrue[M], erec[M];
    el (*Hh)[COLS] = calloc(ROWS, sizeof *Hh), (*phi)[6] = calloc(COLS, sizeof *phi), Lam, cst;
    uint16_t yh[ROWS];
    uint64_t row[W64];
    Pub *P = calloc(1, sizeof *P);
    int i, k, b, s, used = 0, diag_eq = 0, ann = 0, ok = 1;

    piv = calloc(M, sizeof *piv); has = calloc(M, sizeof *has);
    if (!pk || !sk || !sn || !Hbits || !Hh || !phi || !P || !piv || !has) { puts("allocation failed"); return 2; }
    for (i = 0; i < 48; ++i) seed[i] = (unsigned char)(keyseed * 167u + (unsigned)i * 13u + 5u);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    gf_init_tables();
    printf("   M=%d COLS=%d Q_VC=%d padding=%d (first padding index %d) N'=%d N=%d iota*tau=%d\n",
           M, COLS, opennum, EXTRA_RANDOM_TAIL, J0, N_PRIME_LEN, N, 16 * T);
    if (sig_keygen(pk, &pkl, sk, &skl) != 0) { puts("keygen failed"); return 2; }
    sig_unpack_secret_key(sk, Hs2, es); /* the signer's witness: used only to check the result */
    random_e(etrue, es);

    /* attacker: public key only */
    sig_unpack_public_key(pk, Hs, ybits);
    random_H(Hbits, Hs);
    embed_H_raw(Hh, Hbits);
    embed_y_raw(yh, ybits);
    { /* the encoder is one code: Horner at g^(p+1) equals RS_encode output */
        el *v = calloc(N_PRIME_LEN, sizeof(el)), *cw = calloc(N, sizeof(el));
        int p, bad = 0;
        for (i = 0; i < N_PRIME_LEN; ++i) for (k = 0; k < T; ++k) v[i].coeffs[k] = (uint16_t)(i * 7919u + (unsigned)k * 104729u + 1u);
        RS_encode(cw, v);
        for (p = 0; p < N; p += 97) {
            el acc = ZE;
            for (i = N_PRIME_LEN - 1; i >= 0; --i) { scalar_mul_raw(&acc, dom(p), &acc); add_raw(&acc, &acc, &v[i]); }
            bad += !raw_equals(&acc, &cw[p]);
        }
        printf("   one-code check (Horner at g^(p+1) == RS_encode, every 97th position): %s\n", bad ? "MISMATCH" : "OK");
        free(v); free(cw);
        if (bad) return 1;
    }
    for (b = 0; b < embded_num; ++b) {
        memset(row, 0, sizeof row);
        for (i = 0; i < M; ++i) if (Hbits[b][i] & 1u) setbit(row, i);
        if (ybits[b] & 1u) setbit(row, M);
        addrow(row);
    }
    for (i = 0; i < COLS; ++i) {
        memset(row, 0, sizeof row);
        for (k = 0; k < 6; ++k) setbit(row, 6 * i + k);
        setbit(row, M);
        addrow(row);
    }
    printf("   rank of syndrome + one-hot rows: %d of %d\n", rank, M);

    for (s = 0; s < maxsig && !(recover && rank == M); ++s) {
        char msg[64];
        int a;
        el pred;
        snprintf(msg, sizeof msg, "sign-24 tail-deficit message %u.%d", keyseed, s);
        if (sig_sign(sk, skl, (unsigned char *)msg, strlen(msg), sn, &snl) != 0) { puts("sign failed"); return 2; }
        a = replay(P, pk, sn, snl, (unsigned char *)msg, strlen(msg), Hh, yh);
        if (a != 0) { printf("   signature %d: verifier %s\n", s + 1, a == -2 ? "REJECTS" : "parse error"); return 1; }
        a = leak(P, Hh, yh, &Lam, &cst, phi);
        if (a < 0) { printf("   signature %d: zero challenge, skipped\n", s + 1); continue; }
        ann = a; ++used;
        for (b = 0; b < 16 * T; ++b) {
            memset(row, 0, sizeof row);
            for (i = 0; i < COLS; ++i) for (k = 0; k < 6; ++k)
                if ((phi[i][k].coeffs[b >> 4] >> (b & 15)) & 1u) setbit(row, 6 * i + k);
            if (((Lam.coeffs[b >> 4] ^ cst.coeffs[b >> 4]) >> (b & 15)) & 1u) setbit(row, M);
            addrow(row);
        }
        pred = cst; /* diagnostic only: the affine form at the signer's witness */
        for (i = 0; i < COLS; ++i) for (k = 0; k < 6; ++k) if (etrue[6 * i + k]) add_raw(&pred, &pred, &phi[i][k]);
        diag_eq += raw_equals(&pred, &Lam);
        printf("   signature %d: verifier accepts; padding monomials cancelled %d of %d; rank %d of %d; inconsistent rows %d; [diagnostic: form at true witness %s]\n",
               s + 1, a, EXTRA_RANDOM_TAIL, rank, M, incons, raw_equals(&pred, &Lam) ? "matches" : "differs");
    }
    if (!recover) {
        printf("   control: %d signatures, padding cancelled %d of %d, inconsistent rows %d, diagnostic matches %d\n",
               used, ann, EXTRA_RANDOM_TAIL, incons, diag_eq);
        return (incons > 0 && diag_eq == 0 && ann < EXTRA_RANDOM_TAIL) ? 0 : 1;
    }
    if (rank != M || incons) { printf("   no unique solution (rank %d, inconsistent rows %d)\n", rank, incons); return 1; }
    for (i = M - 1; i >= 0; --i) { /* back substitution: pivot row i has lowest set bit i */
        int v = getbit(piv[i], M), j2;
        for (j2 = i + 1; j2 < M; ++j2) if (getbit(piv[i], j2)) v ^= (int)erec[j2];
        erec[i] = (unsigned long)v;
    }
    {
        int onehot = 1, same = 1, flip;
        unsigned long long fl;
        unsigned char *fs = malloc(sig_get_sn_len_bytes() + 64);
        const char *fresh = "fresh message never signed by the key owner";
        for (i = 0; i < COLS; ++i) { int w = 0; for (k = 0; k < 6; ++k) w += (int)erec[6 * i + k]; onehot &= (w == 1); }
        for (i = 0; i < M; ++i) same &= (erec[i] == etrue[i]);
        printf("   recovered from %d signatures: one-hot %s, equal to the signer's witness: %s\n", used, onehot ? "yes" : "no", same ? "yes" : "no");
        if (!onehot || !same) return 1;
        if (sign_with(pk, erec, fresh, fs, &fl, Hh, yh) != 0) { puts("forgery serialization failed"); return 1; }
        ok = sig_verify(pk, pkl, fs, fl, (unsigned char *)fresh, strlen(fresh)) == 0;
        printf("   forgery on a fresh message with the recovered witness: sig_verify %s\n", ok ? "accepts" : "rejects");
        flip = (int)(keyseed % COLS); /* control: move one block of the recovered witness */
        for (k = 0; k < 6; ++k) if (erec[6 * flip + k]) { erec[6 * flip + k] = 0; erec[6 * flip + (k + 1) % 6] = 1; break; }
        if (sign_with(pk, erec, fresh, fs, &fl, Hh, yh) != 0) { puts("control serialization failed"); return 1; }
        flip = sig_verify(pk, pkl, fs, fl, (unsigned char *)fresh, strlen(fresh)) == 0;
        printf("   control forgery with one block moved: sig_verify %s\n", flip ? "accepts" : "rejects");
        printf("RESULT recovered=%d sigs=%d forged=%d control_rejected=%d\n", same, used, ok, !flip);
        return (ok && !flip) ? 0 : 1;
    }
}
