/* sign-32-6: init_seeded_drng_nonce (SIG_AlgorithmInstance.c:108-114) drops the status of
 * init_random_number, and generate_f3_matrix / generate_dp_matrix (:116-143) draw from the context
 * anyway. SM3_DRNG_Instantiate clears the context before its 55-byte seed allocation and returns on
 * failure (drng.c:243-248), so a failed allocation replaces that matrix by the one the all-zero
 * state gives, which anyone can compute.
 *
 * Built with SIG_AlgorithmInstance.c included (the intended uvw_verify is called directly, since
 * sig_verify always returns 0) and -Wl,--wrap=init_random_number,--wrap=malloc.
 *   keygen-d   the instantiate of the last key-generation call (the monomial matrix D of the
 *              successful try_build_keypair) fails once. Checks rc, sk/pk against an unfaulted key
 *              generation from the same DRBG state, and the owner's own signature under the returned
 *              pk. Then the attacker, with the public key only, takes D0 = the zero-state D, pairs the
 *              public columns D0 maps from i and i + n/2, and builds an equivalent (U|U+V) key as the
 *              sign-32-3 recovery does; it signs a fresh message, checked with uvw_verify.
 *   control    the same attacker against the unfaulted key pair.
 *   sign       an unfaulted key; every matrix instantiate of one sig_sign fails. */
#include "SIG_AlgorithmInstance.c"
#include <stdint.h>
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_init_random_number(DRNG_ctx *, const unsigned char *, unsigned long long);
static int armed, n_inst, fail_at, fail_next, fired;          /* fail_at: k-th instantiate; 0 = all */
void *__wrap_malloc(size_t n) { if (fail_next) { fail_next = 0; fired++; return NULL; } return __real_malloc(n); }
int __wrap_init_random_number(DRNG_ctx *d, const unsigned char *s, unsigned long long l)
{
    if (armed) { n_inst++; if (fail_at == 0 || n_inst == fail_at) fail_next = 1; }
    int r = __real_init_random_number(d, s, l);
    fail_next = 0;
    return r;
}
static int intended_verify(const unsigned char *pkb, const unsigned char *snb, const char *m)
{
    uvw_public_key p; uvw_signature s; shake256_ctx c;
    deserialize_pk(&p, pkb); deserialize_sn(&s, snb);
    uvw_hash_init(&c); uvw_hash_update(&c, (unsigned char *)m, strlen(m));
    int ok = uvw_verify(p, &c, s);
    uvw_hash_free(&c); uvw_free_public_key(p); uvw_free_signature(s);
    return ok;
}

/* ---- equivalent key from a known monomial matrix (after sign-32/reproduce_uvw_pairs_recover.c) ---- */
static size_t nk, n, h, rank_;
static vf3_e **Bs; static size_t *piv;
static void reduce(vf3_e *u) { for (size_t k = 0; k < rank_; k++) { uint8_t c = vf3_get_element(piv[k], u); if (c) vf3_vector_add_multiple_inplace(u, 3 - c, Bs[k]); } }
static int first_nz(const vf3_e *u) { for (size_t i = 0; i < u->alloc; i++) if (u->r0[i]) return i * 64 + __builtin_ctzll(u->r0[i]); return -1; }
static int insert(vf3_e *u)
{
    int p = first_nz(u); if (p < 0) return 0;
    if (vf3_get_element(p, u) == 2) vf3_vector_scalarmul_inplace(u, 2);
    for (size_t k = 0; k < rank_; k++) { uint8_t c = vf3_get_element(p, Bs[k]); if (c) vf3_vector_add_multiple_inplace(Bs[k], 3 - c, u); }
    Bs[rank_] = u; piv[rank_] = p; rank_++; return 1;
}
static int forge_with_d0(const unsigned char *pkb, const dp_e *D0, const char *msg, const char *msg2)
{
    uvw_public_key pk; deserialize_pk(&pk, pkb); uvw_param P = pk.param;
    n = P.n; nk = P.n - P.k; h = n / 2; rank_ = 0;
    size_t want = h - P.k1;
    mf3_e *Rt = mf3_alloc(P.k, nk); mf3_transpose_and_copy(Rt, pk.r);
    vf3_e **col = malloc(n * sizeof *col);
    for (size_t j = 0; j < n; j++) { col[j] = vf3_alloc(nk); if (j < nk) vf3_set_coeff(j, col[j], 1); else vf3_copy(col[j], &Rt->rows[j - nk]); vf3_trim(col[j]); }
    Bs = malloc(nk * sizeof *Bs); piv = malloc(nk * sizeof *piv);
    long *pa = malloc(n * sizeof(long)); int8_t *rel = malloc(n);
    for (size_t i = 0; i < h; i++) {           /* D0 maps secret columns i and i + h to p[i], p[i + h] */
        size_t a = D0->p[i], b = D0->p[i + h];
        int c = (vf3_get_element(i, D0->d) * vf3_get_element(i + h, D0->d)) % 3;
        pa[a] = b; pa[b] = a; rel[a] = rel[b] = c == 1 ? 1 : -1;
    }
    for (size_t j = 0; j < n; j++) if ((long)j < pa[j]) { vf3_e *u = vf3_alloc(nk); vf3_copy(u, col[j]); vf3_vector_add_multiple_inplace(u, rel[j] == 1 ? 1 : 2, col[pa[j]]); reduce(u); if (!insert(u)) vf3_free(u); }
    printf("  attacker: span of the D0-paired public columns has dim %zu (n/2 - k1 = %zu)\n", rank_, want);
    if (rank_ != want) return 0;
    mf3_e *Hp = mf3_alloc(nk, n);
    for (size_t r = 0; r < nk; r++) { vf3_set_coeff(r, &Hp->rows[r], 1); for (size_t j = 0; j < P.k; j++) { uint8_t v = mf3_coeff(pk.r, r, j); if (v) vf3_set_coeff(nk + j, &Hp->rows[r], v); } }
    uint8_t *ispiv = calloc(nk, 1); for (size_t k = 0; k < rank_; k++) ispiv[piv[k]] = 1;
    mf3_e *Hs = mf3_alloc(nk, n); size_t rt = 0, rb = h - P.k1;
    for (size_t k = 0; k < rank_; k++) vf3_copy(&Hs->rows[rt++], &Hp->rows[piv[k]]);
    for (size_t fcol = 0; fcol < nk; fcol++) if (!ispiv[fcol]) {
        vf3_e *row = &Hs->rows[rb++]; vf3_copy(row, &Hp->rows[fcol]);
        for (size_t k = 0; k < rank_; k++) { uint8_t bk = vf3_get_element(fcol, Bs[k]); if (bk) vf3_vector_add_multiple_inplace(row, 3 - bk, &Hp->rows[piv[k]]); }
    }
    dp_e *D = dp_alloc(n); size_t ii = 0;
    for (size_t j = 0; j < n; j++) if ((long)j < pa[j]) { D->p[ii] = j; vf3_set_coeff(ii, D->d, 1); D->p[ii + h] = pa[j]; vf3_set_coeff(ii + h, D->d, rel[j] == 1 ? 1 : 2); ii++; }
    size_t r1 = h - P.k1, r2 = h - P.k2, zbad = 0;
    mf3_e *HX = mf3_alloc(r1, h), *HY = mf3_alloc(r1, h), *HZ = mf3_alloc(r2, h);
    for (size_t i = 0; i < h; i++) {
        uint8_t ci = vf3_get_element(i + h, D->d);
        for (size_t r = 0; r < nk; r++) {
            uint8_t L = mf3_coeff(Hs, r, D->p[i]), Rr = (mf3_coeff(Hs, r, D->p[i + h]) * ci) % 3;
            if (r < r1) { mf3_setcoeff(HX, r, i, L); mf3_setcoeff(HY, r, i, Rr); }
            else { mf3_setcoeff(HZ, r - r1, i, Rr); if ((L + Rr) % 3) zbad++; }
        }
    }
    printf("  attacker: equivalent key built; (-Z|Z) violations %zu\n", zbad);
    uvw_secret_key sk; sk.param = P; sk.h_x = HX; sk.h_y = HY; sk.h_z = HZ; sk.d = D;
    mf3_e *H1 = mf3_alloc(nk, nk);
    for (size_t r = 0; r < nk; r++) for (size_t j = 0; j < nk; j++) { uint8_t v = mf3_coeff(Hs, r, j); if (v) mf3_setcoeff(H1, r, j, v); }
    sk.sti = mf3_alloc(nk, nk); mf3_transpose_and_copy(sk.sti, H1);
    unsigned char sd[48] = "sign-32 D0 forger randomness"; __real_init_random_number(uvw_drng, sd, 48);
    shake256_ctx ctx; uvw_hash_init(&ctx); uvw_hash_update(&ctx, (unsigned char *)msg, strlen(msg));
    uvw_signature sig = uvw_sign(sk, &ctx); uvw_hash_free(&ctx);
    unsigned char *sn = malloc(sn_serialized_size(&P)); serialize_sn(sn, &sig);
    int ok1 = intended_verify(pkb, sn, msg), ok2 = intended_verify(pkb, sn, msg2);
    printf("  attacker: forged signature, intended uvw_verify on the fresh message = %d, on a changed message = %d\n", ok1, ok2);
    return ok1 && !ok2 && zbad == 0;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "keygen-d";
    unsigned char s[48];
    for (int i = 0; i < 48; i++) s[i] = (unsigned char)(i * 11 + 1);
    unsigned long long pl = sig_get_pk_len_bytes(), skl = sig_get_sk_len_bytes(), snl = sig_get_sn_len_bytes(), a, b, l;
    unsigned char *pk0 = malloc(pl), *sk0 = malloc(skl), *pk1 = malloc(pl), *sk1 = malloc(skl), *sn = malloc(snl);
    const char *txt_one = "message one", *txt_fresh = "sign-32: fresh message never signed by the key owner", *txt_changed = "sign-32: changed message";

    __real_init_random_number(&drng_algorithm, s, 48);
    armed = 1; n_inst = 0; fail_at = -1; a = pl; b = skl;
    int rc0 = sig_keygen(pk0, &a, sk0, &b);
    armed = 0; int T = n_inst;
    printf("control keygen: rc=%d, %d matrix instantiates\n", rc0, T);
    if (!strcmp(mode, "sign")) {
        armed = 1; n_inst = 0; fail_at = 0; fired = 0; l = snl;
        int rs = sig_sign(sk0, skl, (unsigned char *)txt_one, strlen(txt_one), sn, &l);
        armed = 0;
        int iv = intended_verify(pk0, sn, txt_one);
        int sv = sig_verify(pk0, pl, sn, l, (unsigned char *)txt_one, strlen(txt_one));
        printf("sign with every matrix instantiate failing: rc=%d failed=%d intended_verify=%d sig_verify=%d\n", rs, fired, iv, sv);
        l = snl; sig_sign(sk0, skl, (unsigned char *)txt_one, strlen(txt_one), sn, &l);
        int iv0 = intended_verify(pk0, sn, txt_one);
        printf("control signature: intended_verify=%d\nRESULT=%s\n", iv0, rs == 0 && fired > 0 && !iv && iv0 ? "OK" : "MISMATCH");
        return 0;
    }
    const unsigned char *pkx = pk0;
    if (!strcmp(mode, "keygen-d")) {
        __real_init_random_number(&drng_algorithm, s, 48);
        armed = 1; n_inst = 0; fail_at = T; fired = 0; a = pl; b = skl;
        int rc1 = sig_keygen(pk1, &a, sk1, &b);
        armed = 0;
        printf("faulted keygen (instantiate %d fails): rc=%d failed=%d sk same=%d pk same=%d\n", T, rc1, fired, !memcmp(sk0, sk1, skl), !memcmp(pk0, pk1, pl));
        l = snl; sig_sign(sk1, skl, (unsigned char *)txt_one, strlen(txt_one), sn, &l);
        printf("owner's signature under the returned pk: intended_verify=%d sig_verify=%d\n", intended_verify(pk1, sn, txt_one),
               sig_verify(pk1, pl, sn, l, (unsigned char *)txt_one, strlen(txt_one)));
        pkx = pk1;
    }
    /* attacker: D0 = the monomial matrix of an all-zero DRNG state (public) */
    uvw_param P = uvw_param_from_level(1);
    dp_e *D0 = dp_alloc(P.n);
    unsigned char any[SEED_LEN_BYTES] = {0};
    armed = 1; fail_at = 0; generate_dp_matrix(D0, any, 0); armed = 0;
    int forged = forge_with_d0(pkx, D0, txt_fresh, txt_changed);
    printf("RESULT=%s\n", !strcmp(mode, "control") ? (forged ? "MISMATCH" : "OK") : (forged ? "OK" : "MISMATCH"));
    return 0;
}
