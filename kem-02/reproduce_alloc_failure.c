/* kem-02 (Amoeba): failed allocations whose status is dropped give public keys or key pairs.
 * Link with -Wl,--wrap=malloc,--wrap=pseudoXOF,--wrap=PolyMul. Candidate sources are unmodified:
 * the two non-malloc wrappers only select the call whose first malloc returns NULL.
 *   ./w kdf                    session-key KDF (ccakem.c:51, :82, :85) fails in kem_enc, kem_dec (accept),
 *                              kem_dec (implicit rejection); caller buffers pre-filled with 0xA5.
 *   ./w seed <s> <out> [<in>]  fresh process: the pseudoXOF that derives the s/e seed (cpapke.c:196) fails
 *                              in kem_keygen. Writes the CPA secret key to <out>; with <in> (the CPA secret
 *                              key of another such run with a different DRBG seed) it decapsulates fresh
 *                              encapsulations to this run's public key with (<in> || pk || 0).
 *   ./w mul <s>                fresh process: PolyMul's own malloc (poly.c:43) fails in kem_keygen; the key
 *                              (s = 0 || pk || 0) must decapsulate fresh encapsulations to the public key.
 *   ./w none <s> <out> [<in>]  unfaulted control for the seed and mul attacks.
 * Built with -DAMOEBA_ENC and also -Wl,--wrap=ForwardNussbamuer (a separate binary, so that the stack
 * layout of the modes above is unchanged):
 *   ./we gen <s> <pk> <sk>     writes a key pair (the enc mode must run in a fresh process).
 *   ./we enc <s> <m> <pk> <sk> fresh process whose first KEM call is kem_enc; m = fwd: the own malloc of
 *                              ForwardNussbamuer(b, pk->b) (cpapke.c:223) fails; m = mul: that of PolyMul(v, r, b)
 *                              (:225) fails; m = none: control; m = +mul: one unfaulted kem_enc first (control).
 *                              An outsider decrypts ct with s = 0 and rebuilds the session key from pk and ct.
 * Prints one line; exit 0 iff the check holds. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"
#ifdef AMOEBA_ENC
#include "cpapke.h"
#include "auxfunc.h"
void ID(uint8_t id[RLWE_SEED_LEN], const uint8_t pk[RLWE_CCA_PK_LEN]); /* ccakem.c:13 */
#endif
extern DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
void __real_PolyMul(int16_t *, const int16_t *, const int16_t *);
enum { A_NONE, A_KDF, A_SEED, A_MUL };
static int armed, nseedxof, fail_next, nfail;
void *__wrap_malloc(size_t n) { if (fail_next) { fail_next = 0; nfail++; return NULL; } return __real_malloc(n); }
int __wrap_pseudoXOF(unsigned long long ob, const unsigned char *m, unsigned long long mb, unsigned char *o) {
    if (armed == A_KDF && mb == 8ULL * (RLWE_CCA_CT_LEN + RLWE_SEED_LEN)) { armed = A_NONE; fail_next = 1; }
    if (mb == 8ULL * (RLWE_SEED_LEN + 1) && ob == 8ULL * RLWE_SEED_LEN && ++nseedxof == 2 && armed == A_SEED) { armed = A_NONE; fail_next = 1; }
    int r = __real_pseudoXOF(ob, m, mb, o); fail_next = 0; return r;
}
#ifdef AMOEBA_ENC
static int nmul, nfwd, encmode;   /* 1: fail ForwardNussbamuer #2, 2: fail PolyMul #2 */
#endif
void __wrap_PolyMul(int16_t *r, const int16_t *a, const int16_t *b) {
    if (armed == A_MUL) { armed = A_NONE; fail_next = 1; }
#ifdef AMOEBA_ENC
    if (encmode == 2 && ++nmul == 2) { encmode = 0; fail_next = 1; }
#endif
    __real_PolyMul(r, a, b); fail_next = 0;
}
#ifdef AMOEBA_ENC
void __real_ForwardNussbamuer(int16_t *, const int16_t *);
void __wrap_ForwardNussbamuer(int16_t *F, const int16_t *f) {
    if (encmode == 1 && ++nfwd == 2) { encmode = 0; fail_next = 1; }
    __real_ForwardNussbamuer(F, f); fail_next = 0;
}
#endif
static unsigned char pk[RLWE_CCA_PK_LEN], sk[RLWE_CCA_SK_LEN], fsk[RLWE_CCA_SK_LEN], ct[RLWE_CCA_CT_LEN];
static unsigned char k1[RLWE_KEY_LEN], k2[RLWE_KEY_LEN], k3[RLWE_KEY_LEN];
static int all(const unsigned char *p, size_t n, unsigned char v) { for (size_t i = 0; i < n; i++) if (p[i] != v) return 0; return 1; }
static void seed_drng(int s) { unsigned char x[48]; for (int i = 0; i < 48; i++) x[i] = (unsigned char)(s * 59 + i * 5 + 3); init_random_number(&drng_algorithm, x, 48); }
/* number of 4 fresh encapsulations to pk that key k decapsulates to the sender's key */
static int decaps_with(const unsigned char *key) {
    unsigned long long a, b; int ok = 0;
    for (int t = 0; t < 4; t++) { kem_enc(pk, sizeof pk, k1, &a, ct, &b); ok += kem_dec((unsigned char *)key, RLWE_CCA_SK_LEN, ct, sizeof ct, k2, &a) == 0 && !memcmp(k1, k2, sizeof k1); }
    return ok;
}
#ifdef AMOEBA_ENC
/* outsider: m from c2 alone (s = 0), then the CCAKEM_Encaps key schedule (ccakem.c:35-51) */
static int outsider(unsigned char *key, const unsigned char *p, const unsigned char *c) {
    static uint8_t zsk[RLWE_CPA_SK_LEN];
    uint8_t m[RLWE_MSG_LEN + 1 + RLWE_SEED_LEN] = {0}, Kr[RLWE_SEED_LEN * 2], st[RLWE_CCA_CT_LEN + RLWE_SEED_LEN];
    if (CPAPKE_Decrypt(m, zsk, c) != 0) return 0;
    ID(m + RLWE_MSG_LEN + 1, p);
    for (size_t o = 0; o < sizeof Kr; o += 32) { sm3hash(256, m, (RLWE_MSG_LEN + 1 + RLWE_SEED_LEN) << 3, Kr + o); m[RLWE_MSG_LEN]++; }
    memcpy(st, c, RLWE_CCA_CT_LEN); memcpy(st + RLWE_CCA_CT_LEN, Kr, RLWE_SEED_LEN);
    return pseudoXOF(RLWE_KEY_LEN << 3, st, (RLWE_CCA_CT_LEN + RLWE_SEED_LEN) << 3, key) == 0;
}
static int rdf(const char *f, unsigned char *x, size_t n) { FILE *h = fopen(f, "rb"); if (!h) return 0; size_t r = fread(x, 1, n, h); fclose(h); return r == n; }
static int wrf(const char *f, const unsigned char *x, size_t n) { FILE *h = fopen(f, "wb"); if (!h) return 0; size_t r = fwrite(x, 1, n, h); return fclose(h) == 0 && r == n; }
int main(int argc, char **argv) {
    unsigned long long a, b;
    if (argc == 5 && !strcmp(argv[1], "gen")) {
        seed_drng(atoi(argv[2])); kem_keygen(pk, &a, sk, &b);
        return !(wrf(argv[3], pk, sizeof pk) && wrf(argv[4], sk, sizeof sk));
    }
    if (argc != 6 || strcmp(argv[1], "enc")) return 2;
    if (!rdf(argv[4], pk, sizeof pk) || !rdf(argv[5], sk, sizeof sk)) return 2;
    seed_drng(atoi(argv[2]));
    int pre = argv[3][0] == '+'; const char *w = argv[3] + pre;
    if (pre) kem_enc(pk, sizeof pk, k1, &a, ct, &b);          /* control: an earlier KEM call */
    nfail = 0; encmode = !strcmp(w, "fwd") ? 1 : !strcmp(w, "mul") ? 2 : 0;
    int want = encmode != 0;
    memset(k1, 0xA5, sizeof k1);
    int re = kem_enc(pk, sizeof pk, k1, &a, ct, &b); encmode = 0;
    int faults = nfail, out = outsider(k3, pk, ct) && !memcmp(k3, k1, sizeof k1);
    int rd = kem_dec(sk, sizeof sk, ct, sizeof ct, k2, &a), agree = rd == 0 && !memcmp(k1, k2, sizeof k1);
    printf("enc %s: kem_enc rc=%d after %d failed allocation; outsider key == sender key %s; recipient agrees %s\n",
           argv[3], re, faults, out ? "YES" : "no", agree ? "yes" : "no");
    if (pre) return out;                                       /* control: exit 0 iff the outsider fails */
    return want ? !(re == 0 && faults == 1 && out) : !(re == 0 && faults == 0 && !out && agree);
}
#else
int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "kdf"; unsigned long long a, b;
    if (!strcmp(mode, "kdf")) {
        seed_drng(1); kem_keygen(pk, &a, sk, &b);
        int c1 = kem_enc(pk, sizeof pk, k1, &a, ct, &b), c2 = kem_dec(sk, sizeof sk, ct, sizeof ct, k2, &a);
        int ctl = c1 == 0 && c2 == 0 && !memcmp(k1, k2, sizeof k1) && !all(k1, sizeof k1, 0);
        memset(k1, 0xA5, sizeof k1); nfail = 0; armed = A_KDF;
        int re = kem_enc(pk, sizeof pk, k1, &a, ct, &b); int ne = nfail;
        int rr = kem_dec(sk, sizeof sk, ct, sizeof ct, k2, &a);             /* honest recipient, no fault */
        memset(k3, 0xA5, sizeof k3); nfail = 0; armed = A_KDF;
        int rd = kem_dec(sk, sizeof sk, ct, sizeof ct, k3, &a); int nd = nfail;
        int enc_ok = re == 0 && ne == 1 && all(k1, sizeof k1, 0) && rr == 0 && !all(k2, sizeof k2, 0);
        int acc_ok = rd == 0 && nd == 1 && all(k3, sizeof k3, 0);
        ct[0] ^= 1; int r0 = kem_dec(sk, sizeof sk, ct, sizeof ct, k2, &a);  /* rejection key, no fault */
        memset(k3, 0xA5, sizeof k3); nfail = 0; armed = A_KDF;
        int rj = kem_dec(sk, sizeof sk, ct, sizeof ct, k3, &a); int nj = nfail;
        int rej_ok = r0 == 0 && !all(k2, sizeof k2, 0) && rj == 0 && nj == 1 && all(k3, sizeof k3, 0);
        printf("kdf: control %s; kem_enc rc=%d ss all-zero %s; kem_dec accept rc=%d all-zero %s; kem_dec reject rc=%d all-zero %s\n",
               ctl ? "ok" : "FAILED", re, enc_ok ? "YES" : "no", rd, acc_ok ? "YES" : "no", rj, rej_ok ? "YES" : "no");
        return !(ctl && enc_ok && acc_ok && rej_ok);
    }
    int s = argc > 2 ? atoi(argv[2]) : 1;
    seed_drng(s); nfail = 0; nseedxof = 0;
    armed = !strcmp(mode, "seed") ? A_SEED : !strcmp(mode, "mul") ? A_MUL : A_NONE;
    int rk = kem_keygen(pk, &a, sk, &b); armed = A_NONE;
    int faults = nfail;
    memcpy(fsk, sk, sizeof sk); int own = decaps_with(fsk);                   /* the owner's own key */
    if (!strcmp(mode, "mul")) {
        memset(fsk, 0, sizeof fsk); memcpy(fsk + RLWE_CPA_SK_LEN, pk, RLWE_CPA_PK_LEN);
        int att = decaps_with(fsk);
        printf("mul: kem_keygen rc=%d after %d failed allocation; owner decapsulates %d/4; key (s = 0) decapsulates %d/4\n", rk, faults, own, att);
        return !(rk == 0 && faults == 1 && att == 4);
    }
    /* seed / none: export CPA secret key, optionally test the other run's */
    if (argc > 3) { FILE *f = fopen(argv[3], "wb"); if (!f) return 2; fwrite(sk, 1, RLWE_CPA_SK_LEN, f); fclose(f); }
    int att = -1;
    if (argc > 4) {
        FILE *f = fopen(argv[4], "rb"); if (!f) return 2;
        memset(fsk, 0, sizeof fsk); if (fread(fsk, 1, RLWE_CPA_SK_LEN, f) != RLWE_CPA_SK_LEN) return 2; fclose(f);
        memcpy(fsk + RLWE_CPA_SK_LEN, pk, RLWE_CPA_PK_LEN);
        att = decaps_with(fsk);
    }
    printf("%s: kem_keygen rc=%d after %d failed allocation; owner decapsulates %d/4; other run's secret key decapsulates %d/4\n", mode, rk, faults, own, att);
    if (!strcmp(mode, "seed")) return !(rk == 0 && faults == 1 && own == 4 && (att < 0 || att == 4));
    return !(rk == 0 && faults == 0 && own == 4 && (att < 0 || att == 0));
}
#endif
