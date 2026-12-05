/* reproduce_sampler_map.c -- sign-16 (Octarine): D_A, D_y and D_s of Section 4
 * against the submitted samplers.
 *
 * The XOF streams are built here from the specification text (physical p. 19:
 * "AOX1" || id || lambda(2) || k(1) || o(2) || |s|(1) || s || i(1) || lane(1),
 * pseudoXOF underneath), independently of hash_domain.h.
 *   cmp      : compare the unmodified ring_uniform_public_x4 / _secret_x4 /
 *              _secret with the Section 4 formulas applied to those streams;
 *              Dec_b(field) = 2^(b-1) - 1 - field is the positive control.
 *   gen FILE : keygen and sign NREC messages with this build, write pk|sig|msg.
 *   ver FILE : verify the records with this build (and a changed-message control).
 * Linked into a "spec" build, spec_ring_uniform_public_x4 implements D_A as
 * written (alpha = 24-bit little-endian value of each 3-byte group, stored as
 * its centred representative mod q); the unmodified sign.c is then compiled
 * with -Dring_uniform_public_x4=spec_ring_uniform_public_x4.  With SPEC_A=0
 * the same replacement applies Dec_24 instead (plumbing control).            */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "parameters.h"
#include "ring.h"
#include "uniform.h"
#include "sign.h"
#include "drng.h"
#include "auxfunc.h"

#ifndef SPEC_A
#define SPEC_A 1
#endif
DRNG_ctx drng_algorithm;
#define NREC 12

void spec_ring_uniform_public_x4(ring_element *r, int32_t bitlen, const unsigned char *seed, int32_t seed_len);

/* Section 4 compact XOF input; id 1 = XOF_A, 2 = XOF_S */
static void spec_xof(uint8_t *out, size_t outlen, int id, const uint8_t *s, size_t slen, int i, int lane)
{
    uint8_t in[16 + 256];
    size_t p = 0;
    memcpy(in, "AOX1", 4); p = 4;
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

void spec_ring_uniform_public_x4(ring_element *r, int32_t bitlen, const unsigned char *seed, int32_t seed_len)
{
    uint8_t B[768];
    (void)bitlen;
    for (int i = 0; i < RRLWR_K; i++)
        for (int l = 0; l < 4; l++) {
            spec_xof(B, sizeof B, 1, seed, (size_t)seed_len, i, l);
            for (int j = 0; j < 256; j++) {
                int32_t a = (int32_t)(B[3 * j] | ((uint32_t)B[3 * j + 1] << 8) | ((uint32_t)B[3 * j + 2] << 16));
                if (!SPEC_A) a = 0x7fffff - a;                    /* Dec_24, as the code does */
                else if (a >= (1 << 23)) a -= 1 << 24;            /* centred representative mod q = 2^24 */
                r->x[i].coeffs[256 * l + j] = a;
            }
        }
}

static int cmp(void)
{
    static ring_element a, s, y;
    uint8_t rho[RRLWR_SIGN_RHO_LEN], rp[RRLWR_SIGN_RHOPRIME_LEN], rk[RRLWR_SIGN_RHOPRIMEPRIME_LEN + 4];
    static uint8_t B[4096];
    for (size_t i = 0; i < sizeof rho; i++) rho[i] = (uint8_t)(17 * i + 1);
    for (size_t i = 0; i < sizeof rp; i++) rp[i] = (uint8_t)(29 * i + 5);
    for (size_t i = 0; i < sizeof rk; i++) rk[i] = (uint8_t)(43 * i + 9);
    const uint32_t QM = (1u << RRLWR_SIGN_LOGQ) - 1;
    long tot, lit, dec, inr;

    ring_uniform_public_x4(&a, RRLWR_SIGN_LOGQ, rho, RRLWR_SIGN_RHO_LEN);   /* D_A: 24-bit, 4 lanes */
    tot = lit = dec = 0;
    for (int i = 0; i < RRLWR_K; i++)
        for (int l = 0; l < 4; l++) {
            spec_xof(B, 768, 1, rho, sizeof rho, i, l);
            for (int j = 0; j < 256; j++) {
                uint32_t al = B[3 * j] | ((uint32_t)B[3 * j + 1] << 8) | ((uint32_t)B[3 * j + 2] << 16);
                uint32_t c = (uint32_t)a.x[i].coeffs[256 * l + j] & QM;
                tot++; lit += c == al; dec += c == ((0x7fffffu - al) & QM);
            }
        }
    printf("  A : %ld coefficients; Section 4 alpha == code (mod q): %ld; Dec_24(alpha) == code: %ld\n", tot, lit, dec);
    int okA = tot > 0 && lit == 0 && dec == tot;

    const int by = RRLWR_SIGN_LOG_GAMMA1 + 1, g1 = 1 << RRLWR_SIGN_LOG_GAMMA1;  /* D_y */
    ring_uniform_secret_x4(&y, by, rk, sizeof rk);
    tot = lit = dec = inr = 0;
    for (int i = 0; i < RRLWR_K; i++)
        for (int l = 0; l < 4; l++) {
            spec_xof(B, (size_t)by * 256 / 8, 2, rk, sizeof rk, i, l);
            for (int j = 0; j < 256; j++) {
                int32_t xi = (int32_t)bits(B, (size_t)by * j, (size_t)by * (j + 1)), c = y.x[i].coeffs[256 * l + j];
                tot++; lit += c == xi; dec += c == g1 - 1 - xi; inr += xi >= -g1 && xi <= g1 - 1;
            }
        }
    printf("  y : %ld coefficients (b = %d); Section 4 xi == code: %ld; Dec_b(xi) == code: %ld; xi inside the stated [-gamma1, gamma1-1]: %ld\n",
           tot, by, lit, dec, inr);
    int okY = tot > 0 && dec == tot;

    const int th = RRLWR_SIGN_LOG_ETA + 1, eta = 1 << RRLWR_SIGN_LOG_ETA;      /* D_s */
    ring_uniform_secret(&s, th, rp, sizeof rp);
    tot = lit = dec = inr = 0;
    for (int i = 0; i < RRLWR_K; i++) {
        spec_xof(B, (size_t)th * RRLWR_N / 8, 2, rp, sizeof rp, i, 0);
        for (int j = 0; j < RRLWR_N; j++) {
            int32_t sg = (int32_t)bits(B, (size_t)th * j, (size_t)th * (j + 1)), c = s.x[i].coeffs[j];
            tot++; lit += c == sg; dec += c == eta - 1 - sg; inr += sg >= -eta && sg <= eta - 1;
        }
    }
    printf("  s1: %ld coefficients (theta = %d); Section 4 sigma == code: %ld; Dec_theta(sigma) == code: %ld; sigma inside the stated [-eta, eta-1]: %ld\n",
           tot, th, lit, dec, inr);
    int okS = tot > 0 && dec == tot;
    return okA && okY && okS ? 0 : 1;
}

int main(int argc, char **argv)
{
    unsigned long long pl = sig_get_pk_len_bytes(), sl = sig_get_sk_len_bytes(), nl = sig_get_sn_len_bytes(), L;
    unsigned char *pk = malloc(pl), *sk = malloc(sl), *sn = malloc(nl), m[33], seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0xa5 ^ (7 * i));
    init_random_number(&drng_algorithm, seed, 48);
    if (argc > 1 && !strcmp(argv[1], "cmp")) return cmp();
    if (argc > 2 && !strcmp(argv[1], "gen")) {
        FILE *f = fopen(argv[2], "wb");
        if (!f || sig_keygen(pk, &L, sk, &L)) return 2;
        for (int t = 0; t < NREC; t++) {
            for (int i = 0; i < 33; i++) m[i] = (unsigned char)(t * 31 + i);
            if (sig_sign(sk, sl, m, 33, sn, &L)) return 2;
            fwrite(pk, 1, pl, f); fwrite(sn, 1, nl, f); fwrite(m, 1, 33, f);
        }
        fclose(f);
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "ver")) {
        FILE *f = fopen(argv[2], "rb");
        int ok = 0, bad = 0;
        if (!f) return 2;
        for (int t = 0; t < NREC; t++) {
            if (fread(pk, 1, pl, f) != pl || fread(sn, 1, nl, f) != nl || fread(m, 1, 33, f) != 33) return 3;
            ok += sig_verify(pk, pl, sn, nl, m, 33) == 0;
            m[0] ^= 1; bad += sig_verify(pk, pl, sn, nl, m, 33) == 0;
        }
        fclose(f);
        printf("%d %d %d\n", ok, bad, NREC);
        return 0;
    }
    return 1;
}
