/* kem-04 (BAG-Piglet): a failed pseudoXOF allocation leaves XOF(pk_seed) in the reused `output`
 * buffer, so key generation samples the decryption key, or encapsulation the encryption coins,
 * from the public seed; a failed session-key KDF returns the caller's buffer.
 * Link with -Wl,--wrap=malloc,--wrap=pseudoXOF,--wrap=bag_piglet_pke_keygen. Candidate sources are
 * unmodified: the pseudoXOF wrapper only picks the call and makes the next malloc (the helper's
 * message buffer) return NULL; in attacker mode it feeds the public seed to the two seed expansions.
 * The attacker uses only pk and ct: the candidate's keygen and encrypt are called as public functions,
 * and the KEM key derivation (ccakem.c:21-72) is recomputed with pseudoXOF.
 * Usage: ./w <mode> with mode keygen | enc | kdf | none. Exit 0 iff the mode's check holds. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "KEM_AlgorithmInstance.h"
#include "parameters.h"
#include "drng.h"
#include "bag_piglet.h"
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
void __real_bag_piglet_pke_keygen(unsigned char *, unsigned char *, const unsigned char *);
enum { A_NONE, A_KEYGEN, A_ENC, A_KDF };
static int armed, nseed, fail_next, nfail, attacker; static const unsigned char *rho;
void *__wrap_malloc(size_t n) { if (fail_next) { fail_next = 0; nfail++; return NULL; } return __real_malloc(n); }
int __wrap_pseudoXOF(unsigned long long ob, const unsigned char *m, unsigned long long mb, unsigned char *o) {
    if (mb == 8ULL * SEEDEXPANDER_SEED_BYTES && ob == 8ULL * SEEDEXPANDER_MAX_LENGTH) {
        ++nseed;                                   /* keygen: coin, pk_seed, sk_seed; encrypt: pk_seed, coin */
        if ((armed == A_KEYGEN && nseed == 3) || (armed == A_ENC && nseed == 2)) { armed = A_NONE; fail_next = 1; }
        if (attacker && (nseed == 2 || nseed == 3)) m = rho;
    }
    if (armed == A_KDF && mb == 8ULL * (PARAMS_PREKEY_SIZE + CPAPKE_CT_SIZE + 1)) { armed = A_NONE; fail_next = 1; }
    int r = __real_pseudoXOF(ob, m, mb, o); fail_next = 0; return r;
}
void __wrap_bag_piglet_pke_keygen(unsigned char *pk, unsigned char *sk, const unsigned char *seed) { nseed = 0; __real_bag_piglet_pke_keygen(pk, sk, seed); }
static void xof_domain(unsigned char *out, size_t olen, const unsigned char *in, size_t ilen, unsigned char d) {
    unsigned char *t = __real_malloc(ilen + 1); memcpy(t, in, ilen); t[ilen] = d;
    __real_pseudoXOF(8ULL * olen, t, 8ULL * (ilen + 1), out); free(t);
}
/* KEM key from pk, message and ct, as ccakem.c derives it */
static void kem_key(unsigned char *key, const unsigned char *pk, const unsigned char *msg, const unsigned char *ct) {
    unsigned char id[PARAMS_ID_SIZE], in[PARAMS_ID_SIZE + CPAPKE_PT_SIZE + PARAMS_SALT_SIZE], kr[PARAMS_PREKEY_SIZE + PARAMS_RAND_SIZE];
    unsigned char in2[PARAMS_PREKEY_SIZE + CPAPKE_CT_SIZE];
    xof_domain(id, sizeof id, pk, CCAKEM_PK_SIZE, 0x02);
    memcpy(in, id, sizeof id); memcpy(in + sizeof id, msg, CPAPKE_PT_SIZE); memcpy(in + sizeof id + CPAPKE_PT_SIZE, ct + CPAPKE_CT_SIZE, PARAMS_SALT_SIZE);
    xof_domain(kr, sizeof kr, in, sizeof in, 0x03);
    memcpy(in2, kr, PARAMS_PREKEY_SIZE); memcpy(in2 + PARAMS_PREKEY_SIZE, ct, CPAPKE_CT_SIZE);
    xof_domain(key, CCAKEM_KEY_SIZE, in2, sizeof in2, 0x04);
}
/* Attacker 1: decryption key from pk alone (both seed expansions fed rho = pk's first field). */
static void attacker_sk(unsigned char *sk2, const unsigned char *pk) {
    static unsigned char tpk[CCAKEM_PK_SIZE]; unsigned char dummy[SEEDEXPANDER_SEED_BYTES] = {0};
    rho = pk; attacker = 1; __wrap_bag_piglet_pke_keygen(tpk, sk2, dummy); attacker = 0;
    memcpy(sk2, pk, SEEDEXPANDER_SEED_BYTES);       /* PKE sk = (pk_seed || x) */
}
/* Attacker 2: the message of a ciphertext encrypted with coin = rho, by GF(2) linear algebra over
 * Enc(pk, m; rho), which is affine in the message bits. Returns 0 if the system is inconsistent. */
#define MB (8 * (CPAPKE_PT_SIZE))
#define W ((MB + 63) / 64)
static int recover_msg(unsigned char *msg, const unsigned char *pk, const unsigned char *ct) {
    static unsigned char c0[CPAPKE_CT_SIZE], cols[MB][CPAPKE_CT_SIZE]; static uint64_t piv[MB][W]; static int prhs[MB], have[MB];
    unsigned char m[CPAPKE_PT_SIZE] = {0};
    bag_piglet_pke_encrypt(m, c0, pk, pk);
    /* u = h.r2 + r1 (second half, parsing.c:52-72) does not depend on m: if it differs, ct was not
       encrypted with coin = rho */
    const size_t uo = ((size_t)PARAM_N_1 * PARAM_N * PARAM_M + 7) / 8;
    if (memcmp(ct + uo, c0 + uo, (CPAPKE_CT_SIZE) - uo)) return 0;
    for (int i = 0; i < MB; i++) { memset(m, 0, sizeof m); m[i / 8] = (unsigned char)(1 << (i % 8)); bag_piglet_pke_encrypt(m, cols[i], pk, pk); }
    memset(have, 0, sizeof have);
    for (size_t r = 0; r < 8 * (size_t)(CPAPKE_CT_SIZE); r++) {
        uint64_t row[W] = {0}; int rhs = ((ct[r / 8] ^ c0[r / 8]) >> (r % 8)) & 1;
        for (int i = 0; i < MB; i++) if (((cols[i][r / 8] ^ c0[r / 8]) >> (r % 8)) & 1) row[i / 64] |= 1ULL << (i % 64);
        for (int i = 0; i < MB; i++) if ((row[i / 64] >> (i % 64)) & 1) {
            if (!have[i]) { memcpy(piv[i], row, sizeof row); prhs[i] = rhs; have[i] = 1; goto next; }
            for (int w = 0; w < W; w++) row[w] ^= piv[i][w]; rhs ^= prhs[i];
        }
        if (rhs) return 0;                           /* inconsistent: not encrypted with coin = rho */
    next:;
    }
    int x[MB] = {0};
    for (int i = MB - 1; i >= 0; i--) if (have[i]) {
        int v = prhs[i]; for (int j = i + 1; j < MB; j++) if ((piv[i][j / 64] >> (j % 64)) & 1) v ^= x[j]; x[i] = v;
    }
    memset(msg, 0, CPAPKE_PT_SIZE); for (int i = 0; i < MB; i++) if (x[i]) msg[i / 8] |= (unsigned char)(1 << (i % 8));
    return 1;
}
static unsigned char pk[CCAKEM_PK_SIZE], sk[CCAKEM_SK_SIZE], ct[CCAKEM_CT_SIZE], sk2[CPAPKE_SK_SIZE], msg[CPAPKE_PT_SIZE];
static unsigned char ss[CCAKEM_KEY_SIZE], ss2[CCAKEM_KEY_SIZE], ka[CCAKEM_KEY_SIZE];
int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "none"; unsigned long long a, b; int ok = 0, ctl = 0, owner = 0, K = argc > 2 ? atoi(argv[2]) : 4;
    for (int s = 0; s < K; s++) {
        unsigned char seed[48]; for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(s * 53 + i * 3 + 1);
        init_random_number(&drng_algorithm, seed, 48);
        if (!strcmp(mode, "keygen")) {
            for (int f = 1; f >= 0; f--) {             /* faulted, then unfaulted control */
                nfail = 0; armed = f ? A_KEYGEN : A_NONE; int rk = kem_keygen(pk, &a, sk, &b); armed = A_NONE; int nf = nfail;
                attacker_sk(sk2, pk); int hit = 0;
                for (int t = 0; t < 2; t++) {
                    kem_enc(pk, sizeof pk, ss, &a, ct, &b);
                    bag_piglet_pke_decrypt(msg, ct, sk2); kem_key(ka, pk, msg, ct); hit += !memcmp(ka, ss, sizeof ss);
                    if (f) { kem_dec(sk, sizeof sk, ct, sizeof ct, ss2, &a); owner += !memcmp(ss2, ss, sizeof ss); }
                }
                if (f) ok += rk == 0 && nf == 1 && hit == 2; else ctl += hit != 0;
            }
        } else if (!strcmp(mode, "enc")) {
            kem_keygen(pk, &a, sk, &b);
            for (int f = 1; f >= 0; f--) {
                nfail = 0; nseed = 0; armed = f ? A_ENC : A_NONE; int re = kem_enc(pk, sizeof pk, ss, &a, ct, &b); armed = A_NONE; int nf = nfail;
                int hit = recover_msg(msg, pk, ct); if (hit) { kem_key(ka, pk, msg, ct); hit = !memcmp(ka, ss, sizeof ss); }
                if (f) ok += re == 0 && nf == 1 && hit; else ctl += hit;
            }
        } else if (!strcmp(mode, "kdf")) {
            kem_keygen(pk, &a, sk, &b);
            memset(ss, 0xA5, sizeof ss); nfail = 0; armed = A_KDF; int re = kem_enc(pk, sizeof pk, ss, &a, ct, &b); int nf = nfail;
            int ue = 1; for (size_t i = 0; i < sizeof ss; i++) ue &= ss[i] == 0xA5;
            memset(ss2, 0x5A, sizeof ss2); nfail = 0; armed = A_KDF; int rd = kem_dec(sk, sizeof sk, ct, sizeof ct, ss2, &a); nf += nfail;
            int ud = 1; for (size_t i = 0; i < sizeof ss2; i++) ud &= ss2[i] == 0x5A;
            ok += re == 0 && rd == 0 && nf == 2 && ue && ud;
            kem_enc(pk, sizeof pk, ss, &a, ct, &b); kem_dec(sk, sizeof sk, ct, sizeof ct, ss2, &a); ctl += memcmp(ss, ss2, sizeof ss) != 0;
        } else {
            kem_keygen(pk, &a, sk, &b); kem_enc(pk, sizeof pk, ss, &a, ct, &b); kem_dec(sk, sizeof sk, ct, sizeof ct, ss2, &a);
            ok += !memcmp(ss, ss2, sizeof ss) && nfail == 0;
        }
    }
    if (strcmp(mode, "keygen") && strcmp(mode, "enc") && strcmp(mode, "kdf"))
        printf("control: unfaulted encapsulation and decapsulation agree in %d/%d runs\n", ok, K);
    else
        printf("%s: %d/%d faulted runs confirmed, %d/%d unfaulted controls matched the attack%s\n", mode, ok, K, ctl, K,
               !strcmp(mode, "keygen") ? (owner ? "; the owner decapsulated some" : "; the owner's own decapsulations all disagree") : "");
    return !(ok == K && ctl == 0);
}
