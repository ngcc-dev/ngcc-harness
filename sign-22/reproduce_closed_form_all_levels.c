/* sign-22-4 at every Rhyme-SHAKE level.
 *
 * -DNGCC_COLLECT (built against a temporary copy whose Sample_Z uses the
 *   Appendix A closed-form M and a central-first order, or the shipped
 *   sampler as a control; both copies restart attempts that overrun the
 *   encoder table):  collect OUT KEYID NSIG
 *   generates a key from the ICCS DRBG, signs NSIG chosen messages, decodes
 *   only the public fields (c_tilde, z_rest) and accumulates the negacyclic
 *   normal equations Acc_r = sum z_rest_r * c(x^-1), G = sum c * c(x^-1).
 *   Writes OUT.pk, OUT.acc, OUT.sigs (the first 16 signatures) and, for
 *   scoring only, OUT.truth (the signer's tail).
 *
 * otherwise (built against the untouched sources):  attack OUT KEYID
 *   solves s_r * G = -Acc_r over R[x]/(x^N+1), rounds, checks the public
 *   relation b = Agen*sgen + egen (mod q), forges a zero-commitment signature
 *   (z1 = c, z_rest = s*c) on a fresh message and verifies it, a changed
 *   message, and the stored signatures with the untouched verifier. */
#include <complex.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "sign.h"
#include "packing.h"
#include "poly.h"
#include "sampler.h"
#include "rhyme_xof.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static FILE *xopen(const char *pre, const char *ext, const char *mode) {
    char fn[1024];
    snprintf(fn, sizeof fn, "%s.%s", pre, ext);
    FILE *f = fopen(fn, mode);
    if (!f) { printf("cannot open %s\n", fn); exit(2); }
    return f;
}

static void msg_of(uint8_t m[20], long t, unsigned id) {
    memcpy(m, "sign-22-", 8); memcpy(m + 8, &t, 8); memcpy(m + 16, &id, 4);
}

#ifdef NGCC_COLLECT
static void corr_acc(double *acc, const int32_t *z, const int *pos, int np) {
    static int32_t zz[2 * N];       /* acc_k += (z * c(x^-1))_k = sum_a z[k+a], negacyclic */
    for (int k = 0; k < N; k++) { zz[k] = z[k]; zz[k + N] = -z[k]; }
    for (int a = 0; a < np; a++)
        for (int k = 0; k < N; k++) acc[k] += zz[pos[a] + k];
}

int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: %s OUT KEYID NSIG\n", argv[0]); return 2; }
    unsigned id = (unsigned)atoi(argv[2]);
    long nsig = atol(argv[3]), fails = 0;
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_BYTES];
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x5A ^ (17 * i) ^ (id * 97));
    init_random_number(&drng_algorithm, seed, 48);
    if (crypto_sign_keypair(pk, sk)) { puts("keygen failed"); return 2; }
    FILE *f = xopen(argv[1], "pk", "wb"); fwrite(pk, 1, sizeof pk, f); fclose(f);
    {
        static secret_basis B; uint8_t pk2[CRYPTO_PUBLICKEYBYTES], key[SEEDBYTES];
        unpack_sk(pk2, &B, key, sk);
        f = xopen(argv[1], "truth", "w");
        for (int r = 0; r < D_REST; r++)
            for (int k = 0; k < N; k++) fprintf(f, "%d\n", (int)B.row_small[r][0].coeffs[k]);
        fclose(f);
    }
    FILE *fs = xopen(argv[1], "sigs", "wb");
    static double G[N], Acc[D_REST][N];
    for (long t = 0; t < nsig; t++) {
        uint8_t m[20], ct[CTILDEBYTES]; size_t siglen; poly z1, zr[D_REST], c;
        msg_of(m, t, id);
        if (crypto_sign_signature(sig, &siglen, m, sizeof m, sk)) { fails++; continue; }
        if (t < 16) { uint32_t sl = (uint32_t)siglen; fwrite(&t, 8, 1, fs); fwrite(&sl, 4, 1, fs); fwrite(sig, 1, siglen, fs); }
        if (unpack_sig(ct, &z1, zr, sig, siglen)) { puts("unpack failed"); return 2; }
        SampleChallenge(&c, ct);
        int pos[N], np = 0;
        for (int i = 0; i < N; i++) if (c.coeffs[i]) pos[np++] = i;
        corr_acc(G, c.coeffs, pos, np);
        for (int r = 0; r < D_REST; r++) corr_acc(Acc[r], zr[r].coeffs, pos, np);
    }
    fclose(fs);
    f = xopen(argv[1], "acc", "w");
    fprintf(f, "%ld %ld\n", nsig, fails);
    for (int k = 0; k < N; k++) fprintf(f, "%.17g\n", G[k]);
    for (int r = 0; r < D_REST; r++) for (int k = 0; k < N; k++) fprintf(f, "%.17g\n", Acc[r][k]);
    fclose(f);
    return 0;
}
#else
static void negmul(int32_t *out, const int32_t *a, const int32_t *b) {
    static int64_t t[N];
    memset(t, 0, sizeof t);
    for (int i = 0; i < N; i++) if (a[i])
        for (int j = 0; j < N; j++) {
            if (i + j < N) t[i + j] += (int64_t)a[i] * b[j]; else t[i + j - N] -= (int64_t)a[i] * b[j];
        }
    for (int k = 0; k < N; k++) out[k] = (int32_t)t[k];
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s OUT KEYID\n", argv[0]); return 2; }
    unsigned id = (unsigned)atoi(argv[2]);
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sig[CRYPTO_BYTES];
    static double G[N], Acc[D_REST][N];
    static int truth[D_REST][N];
    static poly s[D_REST];
    long nsig, fails;
    FILE *f = xopen(argv[1], "pk", "rb");
    if (fread(pk, 1, sizeof pk, f) != sizeof pk) return 2;
    fclose(f);
    f = xopen(argv[1], "acc", "r");
    if (fscanf(f, "%ld %ld", &nsig, &fails) != 2) return 2;
    for (int k = 0; k < N; k++) if (fscanf(f, "%lf", &G[k]) != 1) return 2;
    for (int r = 0; r < D_REST; r++) for (int k = 0; k < N; k++) if (fscanf(f, "%lf", &Acc[r][k]) != 1) return 2;
    fclose(f);
    /* least squares in R[x]/(x^N+1): evaluate at the odd powers of exp(i pi/N) */
    static double complex W[2 * N], Gh[N], X[N];
    for (int i = 0; i < 2 * N; i++) W[i] = cexp(I * 3.14159265358979323846 * i / N);
    for (int j = 0; j < N; j++) {
        double complex a = 0;
        for (int k = 0; k < N; k++) a += G[k] * W[((long)(2 * j + 1) * k) % (2 * N)];
        Gh[j] = a;
    }
    double margin = 1;
    for (int r = 0; r < D_REST; r++) {
        for (int j = 0; j < N; j++) {
            double complex a = 0;
            for (int k = 0; k < N; k++) a += Acc[r][k] * W[((long)(2 * j + 1) * k) % (2 * N)];
            X[j] = -a / Gh[j];
        }
        for (int k = 0; k < N; k++) {
            double complex a = 0;
            for (int j = 0; j < N; j++) a += X[j] * conj(W[((long)(2 * j + 1) * k) % (2 * N)]);
            double e = creal(a) / N; long v = lround(e);
            if (0.5 - fabs(e - v) < margin) margin = 0.5 - fabs(e - v);
            s[r].coeffs[k] = (int32_t)v;
        }
    }
    /* scoring only */
    long wrong = 0;
    f = xopen(argv[1], "truth", "r");
    for (int r = 0; r < D_REST; r++) for (int k = 0; k < N; k++) {
        if (fscanf(f, "%d", &truth[r][k]) != 1) return 2;
        if (truth[r][k] != s[r].coeffs[k]) wrong++;
    }
    fclose(f);
    /* public relation b = Agen*sgen + egen (mod q) for the recovered tail */
    uint8_t seedA[SEEDBYTES]; poly b[K];
    unpack_pk(seedA, b, pk);
    long rel = 0;
    for (int i = 0; i < K; i++) {
        poly acc, t; poly_zero(&acc);
        for (int j = 0; j < M_SGEN; j++) {
            poly A, sj = s[j];
            poly_uniform_ntt(&A, seedA, (uint16_t)((i << 8) | j));
            poly_ntt(&sj); poly_basemul_acc(&acc, &A, &sj);
        }
        poly_invntt_tomont(&acc); poly_add(&acc, &acc, &s[M_SGEN + i]); poly_sub(&t, &acc, &b[i]); poly_freeze(&t);
        for (int k = 0; k < N; k++) if (t.coeffs[k] % Q) rel++;
    }
    /* stored signatures from the collecting signer, untouched verifier */
    f = xopen(argv[1], "sigs", "rb");
    long t; uint32_t sl; int nv = 0, nok = 0;
    while (fread(&t, 8, 1, f) == 1 && fread(&sl, 4, 1, f) == 1 && sl <= sizeof sig && fread(sig, 1, sl, f) == sl) {
        uint8_t m[20]; msg_of(m, t, id); nv++;
        if (crypto_sign_verify(sig, sl, m, sizeof m, pk) == 0) nok++;
    }
    fclose(f);
    /* zero-commitment forgery: w = 0, c = H(w, mu), z1 = c, z_rest = s*c */
    int acc = -1, ctl = -1; size_t siglen = 0;
    if (rel == 0) {
        static const uint8_t msg[] = "sign-22-4: fresh message signed with the recovered tail";
        uint8_t mu[CRHBYTES], wbuf[W_PACKEDBYTES], ct[CTILDEBYTES], msg2[sizeof msg];
        keccak_state ks; poly w[K], c, z1, zr[D_REST];
        rhyme_shake256_init(&ks); rhyme_shake256_absorb(&ks, pk, CRYPTO_PUBLICKEYBYTES);
        rhyme_shake256_absorb(&ks, msg, sizeof msg - 1); rhyme_shake256_finalize(&ks);
        rhyme_shake256_squeeze(mu, CRHBYTES, &ks);
        for (int i = 0; i < K; i++) poly_zero(&w[i]);
        pack_w(wbuf, w);
        rhyme_shake256_init(&ks); rhyme_shake256_absorb(&ks, wbuf, W_PACKEDBYTES);
        rhyme_shake256_absorb(&ks, mu, CRHBYTES); rhyme_shake256_finalize(&ks);
        rhyme_shake256_squeeze(ct, CTILDEBYTES, &ks);
        SampleChallenge(&c, ct);
        z1 = c;
        for (int r = 0; r < D_REST; r++) negmul(zr[r].coeffs, s[r].coeffs, c.coeffs);
        if (pack_sig(sig, &siglen, ct, &z1, zr) == 0) {
            acc = crypto_sign_verify(sig, siglen, msg, sizeof msg - 1, pk);
            memcpy(msg2, msg, sizeof msg); msg2[0] ^= 1;
            ctl = crypto_sign_verify(sig, siglen, msg2, sizeof msg - 1, pk);
        }
    }
    printf("level=%d signatures=%ld sign_failures=%ld tail=%d wrong=%ld margin=%.3f relation_mismatch=%ld "
           "stored_ok=%d/%d forgery=%s changed=%s\n", RHYME_MODE, nsig, fails, D_REST * N, wrong, margin, rel,
           nok, nv, acc == 0 ? "accepted" : "none", ctl == 0 ? "accepted" : "rejected");
    return (wrong == 0 && rel == 0 && nok == nv && nv > 0 && acc == 0 && ctl != 0) ? 0 : 1;
}
#endif
