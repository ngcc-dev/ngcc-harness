/* reproduce_sampler_map.c -- kem-22 (Mithril): D_A and D_s of Section 4 against
 * the submitted samplers.
 *
 * The XOF streams are built here from the specification text (physical p. 22:
 * "AMX1" || id || lambda(2) || k(1) || outlen(2) || |s|(1) || s || i(1) || lane(1),
 * pseudoXOF underneath), independently of hash_domain.h.
 *   cmp      : compare the unmodified ring_uniform_Awin_base / ring_uniform with
 *              the Section 4 formulas applied to those streams; Dec_b(field) =
 *              2^(b-1) - 1 - field is the positive control.
 *   gen FILE : NREC x (keygen, encaps) with this build, write pk|sk|ct|ss.
 *   dec FILE : decapsulate the records with this build, compare the keys.
 * Replacement samplers for the "spec" builds (unmodified ring.c compiled with
 * -Dring_uniform_Awin_base=spec_Awin_base, unmodified pke.c with
 * -Dring_uniform=spec_ring_uniform):
 *   SPEC_A=1: alpha = B_i[13j : 13(j+1)] as written; SPEC_A=0: Dec_13(alpha).
 *   SPEC_S=1: sigma = B[2(in+j) : 2(in+j+1)] read as its representative in
 *             [-eta, eta-1] (two's complement); SPEC_S=0: Dec_2(sigma).
 * SPEC_A=0 SPEC_S=0 reproduces the submitted samplers (plumbing control).      */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "parameters.h"
#include "ring.h"
#include "uniform.h"
#include "kem.h"
#include "drng.h"
#include "auxfunc.h"

#ifndef SPEC_A
#define SPEC_A 0
#endif
#ifndef SPEC_S
#define SPEC_S 0
#endif
DRNG_ctx drng_algorithm;
#define NREC 16

void spec_Awin_base(ring_element_Awin *aw, int32_t bitlen, const unsigned char *seed, int32_t seed_len);
void spec_ring_uniform(ring_element *r, int32_t bitlen, const unsigned char *seed, int32_t seed_len);

static void spec_xof(uint8_t *out, size_t outlen, int id, const uint8_t *s, size_t slen, int i, int lane)
{
    uint8_t in[16 + 256];
    size_t p = 0;
    memcpy(in, "AMX1", 4); p = 4;
    in[p++] = (uint8_t)id;
    in[p++] = (uint8_t)(RRLWR_SECURITY_LEVEL & 0xff); in[p++] = (uint8_t)(RRLWR_SECURITY_LEVEL >> 8);
    in[p++] = (uint8_t)RRLWR_K;
    in[p++] = (uint8_t)(outlen & 0xff); in[p++] = (uint8_t)(outlen >> 8);
    in[p++] = (uint8_t)slen; memcpy(in + p, s, slen); p += slen;
    in[p++] = (uint8_t)i; in[p++] = (uint8_t)lane;
    pseudoXOF(8ULL * outlen, in, 8ULL * p, out);
}

static uint32_t bits(const uint8_t *B, size_t a, size_t b)   /* B[a:b], little-endian bit order */
{
    uint32_t v = 0;
    for (size_t t = a; t < b; t++) v |= (uint32_t)((B[t >> 3] >> (t & 7)) & 1u) << (t - a);
    return v;
}

static uint8_t Bs[4 * RRLWR_N * RRLWR_K];

void spec_Awin_base(ring_element_Awin *aw, int32_t bitlen, const unsigned char *seed, int32_t seed_len)
{
    uint8_t B[16 * RRLWR_N / 8];
    const uint32_t QM = (1u << bitlen) - 1;
    for (int i = 0; i < RRLWR_K; i++) {
        spec_xof(B, (size_t)bitlen * RRLWR_N / 8, 1, seed, (size_t)seed_len, i, 0);
        for (int j = 0; j < RRLWR_N; j++) {
            uint32_t u = bits(B, (size_t)bitlen * j, (size_t)bitlen * (j + 1));
            /* A_i is held at x[k-1-i] of the code's window layout (ring_to_Awin) */
            aw->x[RRLWR_K - 1 - i].coeffs[j] = (uint16_t)((SPEC_A ? u : (1u << (bitlen - 1)) - 1 - u) & QM);
        }
    }
}

void spec_ring_uniform(ring_element *r, int32_t bitlen, const unsigned char *seed, int32_t seed_len)
{
    const int32_t eta = 1 << (bitlen - 1);
    spec_xof(Bs, (size_t)bitlen * RRLWR_N * RRLWR_K / 8, 2, seed, (size_t)seed_len, 0, 0);
    for (int i = 0; i < RRLWR_K; i++)
        for (int j = 0; j < RRLWR_N; j++) {
            int32_t u = (int32_t)bits(Bs, (size_t)bitlen * (i * RRLWR_N + j), (size_t)bitlen * (i * RRLWR_N + j + 1));
            int32_t v = SPEC_S ? (u >= eta ? u - 2 * eta : u) : eta - 1 - u;
            r->x[i].coeffs[j] = (uint16_t)(v & (RRLWR_PKE_Q - 1));
        }
}

static int cmp(void)
{
    static ring_element_Awin a;
    static ring_element s;
    uint8_t sa[RRLWR_PKE_SEED_A_LEN], ss[RRLWR_SEED_S_LEN], B[16 * RRLWR_N / 8];
    for (size_t i = 0; i < sizeof sa; i++) sa[i] = (uint8_t)(13 * i + 3);
    for (size_t i = 0; i < sizeof ss; i++) ss[i] = (uint8_t)(37 * i + 11);
    const int eq = RRLWR_PKE_LOGQ, th = RRLWR_PKE_LOG_ETA + 1, eta = 1 << RRLWR_PKE_LOG_ETA;
    const uint32_t QM = (1u << eq) - 1;
    long tot = 0, lit = 0, dec = 0, two = 0, inr = 0;

    ring_uniform_Awin_base(&a, eq, sa, sizeof sa);
    for (int i = 0; i < RRLWR_K; i++) {
        spec_xof(B, (size_t)eq * RRLWR_N / 8, 1, sa, sizeof sa, i, 0);
        for (int j = 0; j < RRLWR_N; j++) {
            uint32_t u = bits(B, (size_t)eq * j, (size_t)eq * (j + 1)), c = a.x[RRLWR_K - 1 - i].coeffs[j] & QM;
            tot++; lit += c == u; dec += c == (((1u << (eq - 1)) - 1 - u) & QM);
        }
    }
    printf("  A: %ld coefficients; Section 4 alpha == code: %ld; Dec_13(alpha) == code: %ld\n", tot, lit, dec);
    int okA = tot > 0 && lit == 0 && dec == tot;

    ring_uniform(&s, th, ss, sizeof ss);
    spec_xof(Bs, (size_t)th * RRLWR_N * RRLWR_K / 8, 2, ss, sizeof ss, 0, 0);
    tot = lit = dec = 0;
    for (int i = 0; i < RRLWR_K; i++)
        for (int j = 0; j < RRLWR_N; j++) {
            int32_t u = (int32_t)bits(Bs, (size_t)th * (i * RRLWR_N + j), (size_t)th * (i * RRLWR_N + j + 1));
            int32_t c = (int16_t)(uint16_t)(s.x[i].coeffs[j] << (16 - eq)) >> (16 - eq);   /* centred mod q */
            tot++; lit += c == u; dec += c == eta - 1 - u; two += c == (u >= eta ? u - 2 * eta : u);
            inr += u >= -eta && u <= eta - 1;
        }
    printf("  s: %ld coefficients; Section 4 sigma == code: %ld; sigma as two's complement == code: %ld; Dec_2(sigma) == code: %ld; sigma inside the stated [-eta, eta-1]: %ld\n",
           tot, lit, two, dec, inr);
    int okS = tot > 0 && dec == tot && two == 0;
    return okA && okS ? 0 : 1;
}

int main(int argc, char **argv)
{
    unsigned long long pl = kem_get_pk_len_bytes(), sl = kem_get_sk_len_bytes(), cl = kem_get_ct_len_bytes(), kl = kem_get_ss_len_bytes(), L;
    unsigned char *pk = malloc(pl), *sk = malloc(sl), *ct = malloc(cl), *k1 = malloc(kl), *k2 = malloc(kl), seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x3c ^ (5 * i));
    init_random_number(&drng_algorithm, seed, 48);
    if (argc > 1 && !strcmp(argv[1], "cmp")) return cmp();
    if (argc > 2 && !strcmp(argv[1], "gen")) {
        FILE *f = fopen(argv[2], "wb");
        if (!f) return 2;
        for (int t = 0; t < NREC; t++) {
            if (kem_keygen(pk, &L, sk, &L) || kem_enc(pk, pl, k1, &L, ct, &L)) return 2;
            fwrite(pk, 1, pl, f); fwrite(sk, 1, sl, f); fwrite(ct, 1, cl, f); fwrite(k1, 1, kl, f);
        }
        fclose(f);
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "dec")) {
        FILE *f = fopen(argv[2], "rb");
        int agree = 0, rc0 = 0;
        if (!f) return 2;
        for (int t = 0; t < NREC; t++) {
            if (fread(pk, 1, pl, f) != pl || fread(sk, 1, sl, f) != sl || fread(ct, 1, cl, f) != cl || fread(k1, 1, kl, f) != kl) return 3;
            rc0 += kem_dec(sk, sl, ct, cl, k2, &L) == 0;
            agree += memcmp(k1, k2, kl) == 0;
        }
        fclose(f);
        printf("%d %d %d\n", agree, rc0, NREC);
        return 0;
    }
    return 1;
}
