/* CreTAKE (kex-03) K2S with the embedded BiT signer: one failed allocation inside
 * pseudoXOF while the responder signs pass 2, or while kex_init_b generates the
 * long-term BiT key. Own driver for evaluating GitHub issue #129; calls the
 * unmodified CreTAKE KEX API. Link with -Wl,--wrap=malloc,--wrap=bit_sig_sign,--wrap=bit_sig_keygen.
 *
 * modes
 *  sampler R  R sessions; in the responder's signing call the j-th allocation of the y1
 *             sampler's output size fails (j = 1, 2 alternating). The initiator runs
 *             kex_derive_ss_a on m2. Public test on the signature in m2: z1[1+j]-z1[j] = c*d
 *             with |d| <= 2. Compared with the key.
 *  seed R     R rounds: honest session, then a session whose signing call fails the
 *             mask-seed allocation (pseudoXOF's copy of seed||rnd||mu). Public test: if
 *             z0 - y0 = +-c for y expanded from the all-zero seed, solve s0 = (z1 - y1)/(+-c).
 *  keygen     kex_init_b with the i-th S1-sampler allocation failing, i = 0..5; equal secret
 *             polynomials; and whether a session with that key completes.
 * A third argument "none" runs sampler or seed mode without any failure (control). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "packing.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
unsigned long long kex_get_pk_len_bytes_initiator(void), kex_get_pk_len_bytes_responder(void),
    kex_get_sk_len_bytes_initiator(void), kex_get_sk_len_bytes_responder(void),
    kex_get_sta_len_bytes(void), kex_get_stb_len_bytes(void), kex_get_ss_len_bytes(void), kex_get_total_msg_len_bytes(void);
int kex_init_a(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kex_init_b(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kex_generate_pass1_msg_a(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kex_generate_pass2_msg_b(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kex_derive_ss_a(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);

void *__real_malloc(size_t);
static size_t f_size, want_size; static int f_idx = -1, f_seen, f_hit, want_idx = -1;
void *__wrap_malloc(size_t n)
{
    if (f_size && n == f_size) { if (f_seen++ == f_idx) { f_hit++; return NULL; } }
    return __real_malloc(n);
}
static void arm(size_t sz, int idx) { f_size = sz; f_idx = idx; f_seen = 0; f_hit = 0; }
static void disarm(void) { f_size = 0; f_idx = -1; }
/* arm the requested failure only inside the BiT signing / key generation call */
int __real_bit_sig_sign(unsigned char *, unsigned long long, const unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
int __wrap_bit_sig_sign(unsigned char *sk, unsigned long long skl, const unsigned char *m, unsigned long long ml, unsigned char *s, unsigned long long *sl)
{
    if (want_size) arm(want_size, want_idx);
    int r = __real_bit_sig_sign(sk, skl, m, ml, s, sl); int h = f_hit; disarm(); f_hit = h; return r;
}
int __real_bit_sig_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int __wrap_bit_sig_keygen(unsigned char *pk, unsigned long long *pl, unsigned char *sk, unsigned long long *sl)
{
    if (want_size) arm(want_size, want_idx);
    int r = __real_bit_sig_keygen(pk, pl, sk, sl); int h = f_hit; disarm(); f_hit = h; return r;
}

#define NN BIT_N
static int64_t pm(int64_t a, int64_t p) { a %= p; return a < 0 ? a + p : a; }
static int64_t pp(int64_t b, int64_t e, int64_t p) { int64_t r = 1; b = pm(b, p); while (e) { if (e & 1) r = r * b % p; b = b * b % p; e >>= 1; } return r; }
/* exact division c*d = r over Z[x]/(x^NN+1) for short d, by evaluation mod 12289 or 40961 */
static int exact_div(const int64_t *c, const int64_t *r, int64_t *d, int bound)
{
    static const int64_t P[2] = {12289, 40961};
    static int64_t ch[NN], rh[NN], dh[NN];
    for (int t = 0; t < 2; t++) {
        int64_t p = P[t], g;
        for (g = 2; g < p; g++)
            if (pp(g, (p - 1) / 2, p) != 1 && pp(g, (p - 1) / 3, p) != 1 && ((p - 1) % 5 || pp(g, (p - 1) / 5, p) != 1)) break;
        int64_t w = pp(g, (p - 1) / (2 * NN), p); int ok = 1;
        for (int k = 0; k < NN && ok; k++) {
            int64_t x = pp(w, 2 * k + 1, p), xp = 1, a = 0, b = 0;
            for (int j = 0; j < NN; j++) { a = (a + pm(c[j], p) * xp) % p; b = (b + pm(r[j], p) * xp) % p; xp = xp * x % p; }
            ch[k] = a; rh[k] = b; if (!a) ok = 0;
        }
        if (!ok) continue;
        for (int k = 0; k < NN; k++) dh[k] = rh[k] * pp(ch[k], p - 2, p) % p;
        int64_t ninv = pp(NN, p - 2, p), wi = pp(w, p - 2, p);
        for (int j = 0; j < NN; j++) {
            int64_t wj = pp(wi, j, p), wj2 = wj * wj % p, acc = 0, pw = 1;
            for (int k = 0; k < NN; k++) { acc = (acc + dh[k] * pw) % p; pw = pw * wj2 % p; }
            int64_t s = acc * wj % p * ninv % p; d[j] = s > p / 2 ? s - p : s;
            if (d[j] < -bound || d[j] > bound) return 0;
        }
        return 1;
    }
    return 0;
}

static unsigned char *pka, *ska, *sta, *pkb, *skb, *stb, *m1, *m2, *ssa;
static unsigned long long pal, sal, stal, pbl, sbl, stbl, m1l, m2l, ssl;
static polyvecl s0; static polyveck e_, b1_, b0_;

static void load_key(void)
{
    unsigned char sA[BIT_SEEDBYTES], ss[BIT_SEEDBYTES], tr[BIT_TRBYTES];
    unpack_sk(sA, &b1_, ss, tr, &s0, &e_, &b0_, skb);
}
/* one honest-initiator session; returns kex_derive_ss_a status (0 = initiator accepts) */
static int session(void)
{
    kex_generate_pass1_msg_a(ska, sal, pkb, pbl, sta, &stal, m1, &m1l);
    kex_generate_pass2_msg_b(skb, sbl, pka, pal, m1, m1l, stb, &stbl, m2, &m2l);
    return kex_derive_ss_a(ska, sal, pkb, pbl, m2, m2l, sta, stal, ssa, &ssl);
}
static void sig_parts(polyvecm1 *z1, int64_t *c)
{
    polyveck h; unsigned char ch[BIT_CHALLENGEBYTES]; poly cp;
    unpack_sig(z1, &h, ch, m2 + m2l - BIT_SIGNBYTES); poly_challenge(&cp, ch);
    for (int i = 0; i < NN; i++) c[i] = cp.coeffs[i];
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "sampler";
    int rounds = argc > 2 ? atoi(argv[2]) : 20;
    int nofault = argc > 3 && !strcmp(argv[3], "none");
    unsigned char seed[48]; for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(3 * i + 7);
    init_random_number(&drng_algorithm, seed, 48);
    pal = kex_get_pk_len_bytes_initiator(); sal = kex_get_sk_len_bytes_initiator();
    pbl = kex_get_pk_len_bytes_responder(); sbl = kex_get_sk_len_bytes_responder();
    pka = calloc(1, pal); ska = calloc(1, sal); pkb = calloc(1, pbl); skb = calloc(1, sbl);
    sta = calloc(1, 1 << 16); stb = calloc(1, 1 << 16); m1 = calloc(1, 1 << 16); m2 = calloc(1, 1 << 16); ssa = calloc(1, 4096);
    kex_init_a(pka, &pal, ska, &sal, sta, &stal);
    static int64_t c[NN], r[NN], d[NN];
    if (!strcmp(mode, "keygen")) {
        int weak = 0, ctrl_eq = -1;
        for (int i = -1; i < 6; i++) {
            want_size = i >= 0 ? BIT_SAMPLE_S1_BUFLEN + 31 : 0; want_idx = i;
            kex_init_b(pkb, &pbl, skb, &sbl, stb, &stbl); int hit = f_hit; want_size = 0;
            load_key();
            const poly *P[6] = { &s0.vec[0], &s0.vec[1], &s0.vec[2], &e_.vec[0], &e_.vec[1], &e_.vec[2] };
            int eq = 0; for (int a = 0; a < 6; a++) for (int b = a + 1; b < 6; b++) eq += !memcmp(P[a], P[b], sizeof(poly));
            int rs = session();
            if (i < 0) ctrl_eq = eq;
            weak += i >= 0 && eq && rs == 0;
        }
        printf("mode=keygen faults=6 weak_working_long_term_keys=%d control_equal_pairs=%d\n", weak, ctrl_eq);
        return 0;
    }
    kex_init_b(pkb, &pbl, skb, &sbl, stb, &stbl); load_key();
    if (!strcmp(mode, "sampler")) {
        /* y1 sampler output-buffer size: 10-bit triangular, 2.5*N bytes, + 31 (BiT-128) */
        int acc = 0, leak = 0, exact = 0;
        for (int t = 0; t < rounds; t++) {
            int j = 1 + (t & 1);
            want_size = nofault ? 0 : 10 * 2 * BIT_N / 8 + 31; want_idx = j;
            int rs = session(); int hit = f_hit; want_size = 0;
            if (!hit && !nofault) { printf("t=%d allocation not reached\n", t); continue; }
            acc += rs == 0;
            if (rs) continue;
            polyvecm1 z1; sig_parts(&z1, c);
            for (int jj = 1; jj < BIT_L; jj++) {
                for (int i = 0; i < NN; i++) r[i] = (int64_t)z1.vec[1 + jj].coeffs[i] - z1.vec[jj].coeffs[i];
                if (!exact_div(c, r, d, 2)) continue;
                int okp = 1, okn = 1;
                for (int i = 0; i < NN; i++) { int64_t sd = (int64_t)s0.vec[jj].coeffs[i] - s0.vec[jj - 1].coeffs[i]; okp &= d[i] == sd; okn &= d[i] == -sd; }
                leak++; exact += okp || okn;

            }
        }
        printf("mode=sampler%s sessions=%d accepted=%d public_secret_differences=%d exact=%d\n", nofault ? "-none" : "", rounds, acc, leak, exact);
        return 0;
    }
    if (!strcmp(mode, "seed")) {
        int acc = 0, rec = 0, nf = 0; static polyvecm1 Z[64];
        for (int t = 0; t < rounds; t++) {
            session();
            want_size = nofault ? 0 : 2 * BIT_SEEDBYTES + BIT_MESSAGEBYTES + 4; want_idx = 0;
            int rs = session(); int hit = f_hit; want_size = 0;
            if ((!hit && !nofault) || rs) { printf("t=%d hit=%d initiator rc=%d\n", t, hit, rs); continue; }
            acc++;
            polyvecm1 z1; sig_parts(&z1, c);
            if (nf < 64) Z[nf++] = z1;
            uint8_t zs[BIT_SEEDBYTES] = {0}; uint16_t nonce = 0; polyvecy y; polyvecy_sample_triangular(&y, zs, &nonce);
            int sg = 0, okp = 1, okn = 1;
            for (int i = 0; i < NN; i++) { int64_t x = (int64_t)z1.vec[0].coeffs[i] - y.vec[0].coeffs[i]; okp &= x == c[i]; okn &= x == -c[i]; }
            if (okp) sg = 1; else if (okn) sg = -1;
            if (!sg) continue;
            int ok = 1;
            for (int jj = 0; jj < BIT_L && ok; jj++) {
                for (int i = 0; i < NN; i++) { r[i] = (int64_t)z1.vec[1 + jj].coeffs[i] - y.vec[1 + jj].coeffs[i]; }
                static int64_t cs[NN]; for (int i = 0; i < NN; i++) cs[i] = sg * c[i];
                if (!exact_div(cs, r, d, 1)) { ok = 0; break; }
                for (int i = 0; i < NN; i++) ok &= d[i] == s0.vec[jj].coeffs[i];
            }
            rec += ok;

        }
        int pairs = 0, prec = 0;
        for (int a = 0; a < nf; a++) for (int b = a + 1; b < nf; b++) {
            int sh = 1; for (int i = 0; i < NN; i++) { c[i] = (int64_t)Z[b].vec[0].coeffs[i] - Z[a].vec[0].coeffs[i]; if (c[i] < -2 || c[i] > 2) sh = 0; }
            if (!sh) continue;
            pairs++; int ok = 1;
            for (int jj = 0; jj < BIT_L && ok; jj++) {
                for (int i = 0; i < NN; i++) r[i] = (int64_t)Z[b].vec[1 + jj].coeffs[i] - Z[a].vec[1 + jj].coeffs[i];
                if (!exact_div(c, r, d, 1)) { ok = 0; break; }
                for (int i = 0; i < NN; i++) ok &= d[i] == s0.vec[jj].coeffs[i];
            }
            prec += ok;

        }
        printf("mode=seed%s rounds=%d accepted=%d zero_seed_s0_recovered=%d same_mask_pairs=%d pair_s0_recovered=%d\n", nofault ? "-none" : "", rounds, acc, rec, pairs, prec);
        return 0;
    }
    return 2;
}
