/* kem-02-10: kem_enc ignores pk_len_bytes and kem_dec ignores ct_len_bytes;
 * both parse their input at its fixed size. The tested input is copied into a
 * heap buffer of exactly the declared length.
 * usage: ./t {full|pk|ct}
 *   full: public key and ciphertext at their advertised lengths (control)
 *   pk:   kem_enc with pk_len_bytes = PK-1 in a PK-1 byte buffer
 *   ct:   kem_dec with ct_len_bytes = CT-1 in a CT-1 byte buffer
 *   oob:  kem_dec with ct_len_bytes = CT-1 in a CT-byte buffer whose last byte
 *         stands for the memory after the caller's buffer (set to secret
 *         values); the sender, who knows its message m, computes the key for
 *         each of the 256 values of that byte and reports which match
 *   pkoob: kem_enc with pk_len_bytes = PK-1 in a PK-byte buffer whose last
 *         byte stands for the memory after the caller's buffer; the key
 *         owner decrypts the ciphertext with its secret key and re-encrypts
 *         under the public key completed with each of the 256 values
 * Prints the return codes and whether the two parties' keys agree. Link with
 * -Wl,--wrap=get_random_number (records the sender's message m). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "auxfunc.h"
#include "params.h"

extern DRNG_ctx drng_algorithm;
void CPAPKE_Encrypt(uint8_t *ct, const uint8_t *pk, const uint8_t *msg, const uint8_t *coin);
int CPAPKE_Decrypt(uint8_t *msg, const uint8_t *sk, const uint8_t *ct);
int __real_get_random_number(DRNG_ctx *, unsigned char *, unsigned long long);
static int record;
static unsigned char msg[RLWE_MSG_LEN];
int __wrap_get_random_number(DRNG_ctx *c, unsigned char *out, unsigned long long bits)
{
    int r = __real_get_random_number(c, out, bits);
    if (record && bits == RLWE_MSG_LEN * 8) { memcpy(msg, out, RLWE_MSG_LEN); record = 0; }
    return r;
}

/* The sender's view of CCAKEM_Encaps (backend/ccakem.c:30-51): Kr from m and
 * ID(pk), then K = XOF(ct || Kr[0..SEED)). */
static void sender_key(unsigned char *key, const unsigned char *ct, const unsigned char *pk)
{
    uint8_t m[RLWE_MSG_LEN + 1 + RLWE_SEED_LEN] = {0}, Kr[RLWE_SEED_LEN * 2], state[RLWE_CCA_CT_LEN + RLWE_SEED_LEN];
    memcpy(m, msg, RLWE_MSG_LEN);
    memcpy(m + RLWE_MSG_LEN + 1, pk + RLWE_SEED_LEN, RLWE_SEED_LEN);
    for (size_t o = 0; o < RLWE_SEED_LEN * 2; o += 32) { sm3hash(256, m, (RLWE_MSG_LEN + 1 + RLWE_SEED_LEN) << 3, Kr + o); m[RLWE_MSG_LEN]++; }
    memcpy(state, ct, RLWE_CCA_CT_LEN);
    memcpy(state + RLWE_CCA_CT_LEN, Kr, RLWE_SEED_LEN);
    pseudoXOF(RLWE_KEY_LEN << 3, state, (RLWE_CCA_CT_LEN + RLWE_SEED_LEN) << 3, key);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "full";
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes();
    unsigned long long SS = kem_get_ss_len_bytes(), CT = kem_get_ct_len_bytes(), a, b, c, d;
    unsigned char seed[48], *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), *k1 = malloc(SS), *k2 = malloc(SS);
    unsigned long long pd = PK - !strcmp(mode, "pk"), cd = CT - !strcmp(mode, "ct");
    unsigned char *p, *q;
    int re, rd;

    memset(seed, 9, sizeof seed);
    init_random_number(&drng_algorithm, seed, 48);
    if (kem_keygen(pk, &a, sk, &b)) { puts("keygen failed"); return 2; }
    if (!strcmp(mode, "pkoob")) {
        unsigned char *buf = malloc(PK), *ct2 = malloc(CT);
        int sessions = 0, unique = 0, right = 0;
        for (int t = 0; t < 16; t++) {
            unsigned char secret = (unsigned char)(29 * t + 5), guess = 0;
            uint8_t m[RLWE_MSG_LEN + 1 + RLWE_SEED_LEN] = {0}, Kr[RLWE_SEED_LEN * 2];
            int matches = 0;
            memcpy(buf, pk, PK); buf[PK - 1] = secret;      /* the byte after a PK-1 byte buffer */
            kem_enc(buf, PK - 1, k1, &c, ct, &d);
            sessions++;
            if (CPAPKE_Decrypt(m, sk, ct) != 0) continue;
            memcpy(m + RLWE_MSG_LEN + 1, pk + RLWE_SEED_LEN, RLWE_SEED_LEN);
            for (size_t o = 0; o < RLWE_SEED_LEN * 2; o += 32) { sm3hash(256, m, (RLWE_MSG_LEN + 1 + RLWE_SEED_LEN) << 3, Kr + o); m[RLWE_MSG_LEN]++; }
            for (int x = 0; x < 256; x++) {
                memcpy(buf, pk, PK); buf[PK - 1] = (unsigned char)x;
                CPAPKE_Encrypt(ct2, buf, m, Kr + RLWE_SEED_LEN);
                if (!memcmp(ct2, ct, RLWE_CPA_CT_LEN)) { matches++; guess = (unsigned char)x; }
            }
            unique += matches == 1; right += matches == 1 && guess == secret;
        }
        printf("pkoob: PK=%llu sessions=%d unique_match=%d recovered_byte=%d\n", PK, sessions, unique, right);
        return 0;
    }
    p = malloc(pd); memcpy(p, pk, pd);
    record = 1;
    re = kem_enc(p, pd, k1, &c, ct, &d);
    if (!strcmp(mode, "oob")) {
        unsigned char *cand = malloc(SS), *buf = malloc(CT);
        int sessions = 0, unique = 0, right = 0;
        sender_key(cand, ct, pk);
        if (memcmp(cand, k1, SS)) { puts("oob: sender model does not reproduce kem_enc"); return 2; }
        for (int t = 0; t < 16; t++) {
            unsigned char secret = (unsigned char)(37 * t + 11), guess = 0;
            int matches = 0;
            if (t) { record = 1; kem_enc(pk, PK, k1, &c, ct, &d); }
            memcpy(buf, ct, CT);
            buf[CT - 1] = secret;               /* the byte after a CT-1 byte buffer */
            rd = kem_dec(sk, SK, buf, CT - 1, k2, &c);
            for (int x = 0; x < 256; x++) {
                memcpy(buf, ct, CT); buf[CT - 1] = (unsigned char)x;
                sender_key(cand, buf, pk);
                if (!memcmp(cand, k2, SS)) { matches++; guess = (unsigned char)x; }
            }
            sessions++; unique += matches == 1; right += matches == 1 && guess == secret;
        }
        printf("oob: CT=%llu sessions=%d unique_match=%d recovered_byte=%d\n", CT, sessions, unique, right);
        return 0;
    }
    q = malloc(cd); memcpy(q, ct, cd);
    rd = kem_dec(sk, SK, q, cd, k2, &c);
    printf("%s: PK=%llu CT=%llu declared pk=%llu ct=%llu enc=%d dec=%d agree=%d\n", mode, PK, CT, pd, cd, re, rd, !memcmp(k1, k2, SS));
    return 0;
}
