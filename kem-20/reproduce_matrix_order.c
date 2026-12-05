/* reproduce_matrix_order.c -- kem-20 (MAMBA-Frost): order of S, R, U and V.
 *
 * Section 9 (physical p. 22) serialises matrices in row-major order unless
 * stated otherwise, and Section 9.6 (physical p. 24) fills the CBD draws into
 * S (n x lr) and R (m x ls) in increasing row-major order.  This driver
 * includes the unmodified core (-DCORE="<tree>/Frost*\/src/frost*.c") so that
 * it can reuse the core's dither expander, quantiser, packer and E8 encoder,
 * supplies the core's randombytes() from a fixed test stream, and rebuilds
 *   - the public key from the key-generation draws, with S filled row-major
 *     (specification) and column-major (code), using its own AES expansion of
 *     A (Section 9.5) and its own matrix product;
 *   - the ciphertext from the encapsulation coins, with R filled and U, V
 *     serialised row-major (specification) or column-major (code), and with
 *     only one of R, U, V changed to the specification order;
 * and decapsulates each rebuilt ciphertext with the unmodified crypto_kem_dec.
 * The code-order rebuild must equal the library output byte for byte
 * (control).  Usage: ./t <id> [trials [set-label]]                                     */
#include CORE
#include <stdio.h>

#define N PARAMS_N
#define LR PARAMS_NBAR_R
#define LS PARAMS_NBAR_S
#define QMASK ((uint32_t)((1u << PARAMS_LOGQ) - 1u))

/* ---- test randomness: the core's only entropy hook ---- */
static uint8_t rb_last[256];
static unsigned long long rb_ctr;
int randombytes(unsigned char *out, unsigned long long n)
{
    uint8_t in[16] = "kem20-order-rng";
    in[15] = (uint8_t)rb_ctr++;
    shake128(out, n, in, sizeof in);
    if (n <= sizeof rb_last) memcpy(rb_last, out, n);
    return 0;
}

static uint16_t *A;
static void expand_A(const uint8_t *seedA)
{ /* Section 9.5, AES backend: the block at row i, column j (j a multiple of 8)
     holds little-endian i and j, zero padded, encrypted under the seed. */
    size_t len = (size_t)N * N * 2;
    uint8_t *buf = calloc(len, 1), sch[16 * 11];
    for (size_t i = 0; i < N; i++)
        for (size_t j = 0; j < N; j += 8) {
            uint8_t *b = buf + 2 * (i * N + j);
            b[0] = (uint8_t)i; b[1] = (uint8_t)(i >> 8);
            b[2] = (uint8_t)j; b[3] = (uint8_t)(j >> 8);
        }
    AES128_load_schedule(seedA, sch);
    AES128_ECB_enc_sch(buf, len, sch, buf);
    for (size_t t = 0; t < (size_t)N * N; t++) A[t] = (uint16_t)(buf[2 * t] | (buf[2 * t + 1] << 8));
    free(buf);
}

static void cbd_draws(int16_t *d, size_t cnt, uint8_t dom, const uint8_t *seed, int eta)
{ /* Section 9.6: XOF(dom || seed) as little-endian 16-bit words, then B_eta */
    uint8_t in[1 + BYTES_SEED_SE], *buf = malloc(2 * cnt);
    in[0] = dom; memcpy(in + 1, seed, BYTES_SEED_SE);
    shake(buf, 2 * cnt, in, sizeof in);
    for (size_t t = 0; t < cnt; t++) {
        unsigned x = buf[2 * t] | (buf[2 * t + 1] << 8);
        int s = 0;
        for (int j = 0; j < eta; j++) s += (int)((x >> j) & 1) - (int)((x >> (eta + j)) & 1);
        d[t] = (int16_t)s;
    }
    free(buf);
}

/* M (rows x cols, M[r*cols+c]) from draws: row-major (spec) or column-major (code) */
static void fill(int16_t *M, const int16_t *d, size_t rows, size_t cols, int colmajor)
{
    for (size_t r = 0; r < rows; r++)
        for (size_t c = 0; c < cols; c++)
            M[r * cols + c] = d[colmajor ? c * rows + r : r * cols + c];
}

/* quantise (Section 9.7) and pack (Section 9.4) M serialised row- or column-major */
static void qpack(uint8_t *out, size_t outlen, const uint16_t *M, size_t rows, size_t cols, int colmajor,
                  const uint8_t *seed, size_t seedlen, uint8_t dom, unsigned logp)
{
    size_t cnt = rows * cols;
    uint16_t *v = malloc(2 * cnt), *q = malloc(2 * cnt);
    for (size_t r = 0; r < rows; r++)
        for (size_t c = 0; c < cols; c++)
            v[colmajor ? c * rows + r : r * cols + c] = M[r * cols + c];
    frost_quantize_dithered_local(q, v, cnt, seed, seedlen, dom, logp);
    frost_pack(out, outlen, q, cnt, (unsigned char)logp);
    free(v); free(q);
}

static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], ct[CRYPTO_CIPHERTEXTBYTES];
static uint8_t pk2[CRYPTO_PUBLICKEYBYTES], ct2[CRYPTO_CIPHERTEXTBYTES], skp[SK_PKE_PACKED_BYTES];
static uint8_t ss[CRYPTO_BYTES], ssd[CRYPTO_BYTES], ssx[CRYPTO_BYTES];
static int16_t Sd[N * LR], Rd[N * LS], Sm[N * LR], Rm[N * LS];
static uint16_t Bm[N * LR], Bh[N * LR], Um[N * LS], Vm[LR * LS], Y[LR * LS], enc[LR * LS];

int main(int argc, char **argv)
{
    const char *id = argc > 1 ? argv[1] : "kem-20";
    int T = argc > 2 ? atoi(argv[2]) : 2;
    const char *set = argc > 3 ? argv[3] : CRYPTO_ALGNAME;
    enum { CODE, SPEC, R_ONLY, U_ONLY, V_ONLY, NV };
    const char *vname[NV] = {"code order", "spec order", "R row-major only", "U row-major only", "V row-major only"};
    int pk_code = 0, pk_spec = 0, sk_same = 0, ct_code = 0, ss_code = 0, agree[NV] = {0};
    A = malloc(sizeof(uint16_t) * (size_t)N * N);

    for (int t = 0; t < T; t++) {
        /* key generation: randomness = z || seedSE || seedA input */
        if (crypto_kem_keypair(pk, sk) != 0) { printf("keypair failed\n"); return 1; }
        uint8_t kr[CRYPTO_BYTES + BYTES_SEED_SE + BYTES_SEED_A];
        memcpy(kr, rb_last, sizeof kr);
        uint8_t rho[BYTES_SEED_A];
        shake(rho, BYTES_SEED_A, kr + CRYPTO_BYTES + BYTES_SEED_SE, BYTES_SEED_A);
        if (memcmp(rho, pk, BYTES_SEED_A) != 0) { printf("seed anchor failed\n"); return 1; }
        expand_A(rho);
        cbd_draws(Sd, (size_t)N * LR, 0x5F, kr + CRYPTO_BYTES, PARAMS_ETA_S);
        for (int col = 0; col <= 1; col++) {
            fill(Sm, Sd, N, LR, col);
            memset(Bm, 0, sizeof Bm);                     /* B = A S, n x lr */
            for (size_t i = 0; i < N; i++)
                for (size_t j = 0; j < N; j++) {
                    uint16_t a = A[i * N + j];
                    for (size_t k = 0; k < LR; k++) Bm[i * LR + k] = (uint16_t)(Bm[i * LR + k] + a * (uint16_t)Sm[j * LR + k]);
                }
            memcpy(pk2, rho, BYTES_SEED_A);
            qpack(pk2 + BYTES_SEED_A, PK_PACKED_BYTES, Bm, N, LR, 0, rho, BYTES_SEED_A, DITHER_DOMAIN_PK, PARAMS_PK_LOGP);
            if (memcmp(pk2, pk, sizeof pk) == 0) { if (col) pk_code++; else pk_spec++; }
        }
        /* the packed S in sk is the draw sequence itself under both readings */
        { uint16_t *u = malloc(2 * (size_t)N * LR);
          for (size_t i = 0; i < (size_t)N * LR; i++) u[i] = (uint16_t)Sd[i];
          frost_pack(skp, SK_PKE_PACKED_BYTES, u, (size_t)N * LR, PARAMS_SECRET_COEFF_BITS);
          sk_same += memcmp(skp, sk, SK_PKE_PACKED_BYTES) == 0; free(u); }

        /* encapsulation: randomness = mu || salt */
        if (crypto_kem_enc(ct, ss, pk) != 0) { printf("enc failed\n"); return 1; }
        uint8_t G[BYTES_PKHASH + BYTES_MU + BYTES_SALT], Go[BYTES_SEED_SE + CRYPTO_BYTES];
        shake(G, BYTES_PKHASH, pk, sizeof pk);
        memcpy(G + BYTES_PKHASH, rb_last, BYTES_MU + BYTES_SALT);
        shake(Go, sizeof Go, G, sizeof G);
        const uint8_t *mu = G + BYTES_PKHASH, *salt = mu + BYTES_MU, *k = Go + BYTES_SEED_SE;
        cbd_draws(Rd, (size_t)N * LS, 0x96, Go, PARAMS_ETA_R);
        { uint16_t *lab = malloc(2 * (size_t)N * LR);           /* B-hat, n x lr, row-major */
          frost_unpack(lab, (size_t)N * LR, pk + BYTES_SEED_A, PK_PACKED_BYTES, PARAMS_PK_LOGP);
          frost_reconstruct_dithered_local(Bh, lab, (size_t)N * LR, pk, BYTES_SEED_A, DITHER_DOMAIN_PK, PARAMS_PK_LOGP);
          free(lab); }
        /* Encode(M): the code's encoder writes into its internal lr x ls layout,
           which stores V transposed, so Y[i][k] = enc[k*lr + i]. */
        { uint16_t mbuf[(BYTES_MU + 1) / 2 + 1]; memset(mbuf, 0, sizeof mbuf); memcpy(mbuf, mu, BYTES_MU);
          frost_key_encode(enc, mbuf); }
        for (size_t i = 0; i < LR; i++) for (size_t kk = 0; kk < LS; kk++) Y[i * LS + kk] = enc[kk * LR + i];

        for (int v = 0; v < NV; v++) {
            int rcol = !(v == SPEC || v == R_ONLY), ucol = !(v == SPEC || v == U_ONLY), vcol = !(v == SPEC || v == V_ONLY);
            fill(Rm, Rd, N, LS, rcol);
            memset(Um, 0, sizeof Um);                                  /* U = A^T R, n x ls */
            for (size_t j = 0; j < N; j++)
                for (size_t i = 0; i < N; i++) {
                    uint16_t a = A[j * N + i];
                    for (size_t kk = 0; kk < LS; kk++) Um[i * LS + kk] = (uint16_t)(Um[i * LS + kk] + a * (uint16_t)Rm[j * LS + kk]);
                }
            for (size_t i = 0; i < LR; i++)                            /* V = B-hat^T R + Encode(M) */
                for (size_t kk = 0; kk < LS; kk++) {
                    uint16_t s = Y[i * LS + kk];
                    for (size_t j = 0; j < N; j++) s = (uint16_t)(s + Bh[j * LR + i] * (uint16_t)Rm[j * LS + kk]);
                    Vm[i * LS + kk] = s;
                }
            for (size_t i = 0; i < (size_t)N * LS; i++) Um[i] &= QMASK;
            for (size_t i = 0; i < (size_t)LR * LS; i++) Vm[i] &= QMASK;
            qpack(ct2, CT_C1_PACKED_BYTES, Um, N, LS, ucol, salt, BYTES_SALT, DITHER_DOMAIN_U, PARAMS_U_LOGP);
            qpack(ct2 + CT_C1_PACKED_BYTES, CT_C2_PACKED_BYTES, Vm, LR, LS, vcol, salt, BYTES_SALT, DITHER_DOMAIN_V, PARAMS_V_LOGP);
            memcpy(ct2 + CRYPTO_CIPHERTEXTBYTES - BYTES_SALT, salt, BYTES_SALT);
            uint8_t fin[CRYPTO_CIPHERTEXTBYTES + CRYPTO_BYTES];        /* encapsulator's key */
            memcpy(fin, ct2, CRYPTO_CIPHERTEXTBYTES); memcpy(fin + CRYPTO_CIPHERTEXTBYTES, k, CRYPTO_BYTES);
            shake(ssx, CRYPTO_BYTES, fin, sizeof fin);
            if (v == CODE) { ct_code += memcmp(ct2, ct, sizeof ct) == 0; ss_code += memcmp(ssx, ss, sizeof ss) == 0; }
            crypto_kem_dec(ssd, ct2, sk);
            agree[v] += memcmp(ssd, ssx, sizeof ssx) == 0;
        }
    }
    printf("%s (n=%d, lr=%d, ls=%d), %d trials\n", CRYPTO_ALGNAME, N, LR, LS, T);
    printf("  pk rebuilt with S column-major (code)  == library pk: %d/%d\n", pk_code, T);
    printf("  pk rebuilt with S row-major (Sec. 9.6) == library pk: %d/%d\n", pk_spec, T);
    printf("  packed S in sk == packed draw sequence:              %d/%d\n", sk_same, T);
    printf("  ct rebuilt in code order == library ct: %d/%d, key == library key: %d/%d\n", ct_code, T, ss_code, T);
    for (int v = 0; v < NV; v++)
        printf("  crypto_kem_dec key == encapsulator key, %-17s %d/%d\n", vname[v], agree[v], T);
    int ok = pk_code == T && pk_spec == 0 && ct_code == T && ss_code == T && agree[CODE] == T &&
             agree[SPEC] == 0 && agree[R_ONLY] == 0 && agree[U_ONLY] == 0 && agree[V_ONLY] == 0;
    if (ok)
        printf("ATTACK %s %s CONFIRMED: row-major S gives another pk (0/%d); spec-order ciphertexts decapsulate to another key (0/%d); code-order controls %d/%d\n",
               id, set, T, T, agree[CODE], T);
    else
        printf("NOT CONFIRMED %s: %s pattern differs from the expected one\n", id, set);
    free(A);
    return ok ? 0 : 1;
}
