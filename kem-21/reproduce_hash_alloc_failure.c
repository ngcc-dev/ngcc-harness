/* kem-21 (new): MAMBA-Viper's hash wrappers (viper_api_hash.c) return void
 * and drop the pseudoXOF status; crypto_kem_enc and crypto_kem_dec return 0.
 *
 * Linked with -Wl,--wrap=malloc. When armed, the wrapper fails one allocation
 * of a given size, at a given occurrence within the call:
 *   KDF   the message buffer pseudoXOF allocates for the final
 *         hbytes(ss, ..., kdfin) (kem.c:46 and :64): label (14) + SSBYTES + 32 + 4
 *         bytes, its last occurrence in the call; the caller's ss is pre-filled
 *         with 0xA5 (enc) or 0x5A (dec);
 *   FIRST the message buffer of hbytes(mh, m) (kem.c:34): label + MSGBYTES + 4
 *         bytes, first allocation of kem_enc.
 * Scenario for FIRST: Alice encapsulates to Mallory, then to Bob with the
 * failure. Mallory, holding her own secret key, Bob's public key and both
 * ciphertexts, decrypts her ciphertext to m and computes
 * K = H(G(m || H(pk_B))[0:SS] || H(ct_B)) with the tree's own hash functions.
 * Controls: no failure; failure after the stack is overwritten between the two
 * sessions. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "viper.h"
#include "viper_api_hash.h"
#include "api.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);

#define LABEL 14 /* strlen("Viper-shake128") */
#define KDF_SZ (LABEL + VIPER_SSBYTES + 32 + 4)
#define FIRST_SZ (LABEL + VIPER_MSGBYTES + 4)
static size_t want_size;
static int count_mode, n_size, fail_at, first_size, n_alloc, failed;

void *__wrap_malloc(size_t n)
{
    n_alloc++;
    if (n_alloc == 1) first_size = (int)n;
    if (want_size && n == want_size) {
        n_size++;
        if (!count_mode && n_size == fail_at) { failed++; return NULL; }
    }
    return __real_malloc(n);
}

static unsigned char pkM[CRYPTO_PUBLICKEYBYTES], skM[CRYPTO_SECRETKEYBYTES];
static unsigned char pkB[CRYPTO_PUBLICKEYBYTES], skB[CRYPTO_SECRETKEYBYTES];
static unsigned char ctM[CRYPTO_CIPHERTEXTBYTES], ctB[CRYPTO_CIPHERTEXTBYTES];
static unsigned long long pkl, skl, ssl, ctl;

static void arm(size_t size, int at, int count) { want_size = size; fail_at = at; count_mode = count; n_size = n_alloc = failed = 0; }
static void disarm(void) { want_size = 0; }

__attribute__((noinline)) static void scrub_stack(void)
{
    volatile unsigned char junk[1 << 16];
    for (size_t i = 0; i < sizeof junk; i++) junk[i] = (unsigned char)(0x3C ^ i);
}

__attribute__((noinline)) static int alice_session(unsigned char *pk, unsigned char *ct, unsigned char *ss)
{
    return kem_enc(pk, CRYPTO_PUBLICKEYBYTES, ss, &ssl, ct, &ctl);
}

static int all_bytes(const unsigned char *b, size_t n, unsigned char v)
{
    for (size_t i = 0; i < n; i++) if (b[i] != v) return 0;
    return 1;
}

static void kdf_cases(void)
{
    unsigned char ss[CRYPTO_BYTES], sd[CRYPTO_BYTES];
    arm(KDF_SZ, 0, 1); alice_session(pkB, ctB, ss); int ne = n_size; disarm();
    memset(ss, 0xA5, sizeof ss);
    arm(KDF_SZ, ne, 0); int re = alice_session(pkB, ctB, ss); int fe = failed; disarm();
    kem_dec(skB, CRYPTO_SECRETKEYBYTES, ctB, CRYPTO_CIPHERTEXTBYTES, sd, &ssl);
    printf("enc KDF fault: rc=%d failed=%d ss_unwritten=%d receiver_agrees=%d\n", re, fe,
           all_bytes(ss, sizeof ss, 0xA5), !memcmp(ss, sd, sizeof ss));
    alice_session(pkB, ctB, ss);
    arm(KDF_SZ, 0, 1); kem_dec(skB, CRYPTO_SECRETKEYBYTES, ctB, CRYPTO_CIPHERTEXTBYTES, sd, &ssl); int nd = n_size; disarm();
    memset(sd, 0x5A, sizeof sd);
    arm(KDF_SZ, nd, 0); int rd = kem_dec(skB, CRYPTO_SECRETKEYBYTES, ctB, CRYPTO_CIPHERTEXTBYTES, sd, &ssl); int fd = failed; disarm();
    printf("dec KDF fault: rc=%d failed=%d ss_unwritten=%d\n", rd, fd, all_bytes(sd, sizeof sd, 0x5A));
}

/* Mallory: decrypt her own ciphertext, then derive the key of Bob's session. */
static void mallory_predicts(unsigned char *k)
{
    unsigned char m[VIPER_MSGBYTES], hpk[32], buf[VIPER_MSGBYTES + 32], kr[VIPER_SSBYTES + VIPER_FALLBACK_KEY_BYTES];
    unsigned char hct[32], kdfin[VIPER_SSBYTES + 32];
    viper_pke_dec(m, skM, ctM);
    shake128(hpk, 32, pkB, CRYPTO_PUBLICKEYBYTES);
    memcpy(buf, m, VIPER_MSGBYTES);
    memcpy(buf + VIPER_MSGBYTES, hpk, 32);
    shake128(kr, sizeof kr, buf, sizeof buf);
    shake128(hct, 32, ctB, CRYPTO_CIPHERTEXTBYTES);
    memcpy(kdfin, kr, VIPER_SSBYTES);
    memcpy(kdfin + VIPER_SSBYTES, hct, 32);
    shake128(k, VIPER_SSBYTES, kdfin, sizeof kdfin);
}

static void first_case(const char *name, int fault, int scrub)
{
    unsigned char ssM[CRYPTO_BYTES], ssB[CRYPTO_BYTES], bob[CRYPTO_BYTES], mal[CRYPTO_BYTES];
    int r1 = alice_session(pkM, ctM, ssM);
    if (scrub) scrub_stack();
    arm(fault ? FIRST_SZ : 0, 1, 0);
    int r2 = alice_session(pkB, ctB, ssB);
    int fs = first_size, f = failed;
    disarm();
    kem_dec(skB, CRYPTO_SECRETKEYBYTES, ctB, CRYPTO_CIPHERTEXTBYTES, bob, &ssl);
    mallory_predicts(mal);
    printf("%s: rc=%d,%d first_alloc_size=%d expected=%d failed=%d bob_agrees=%d mallory_has_key=%d\n", name, r1, r2,
           fs, FIRST_SZ, f, !memcmp(ssB, bob, sizeof ssB), !memcmp(ssB, mal, sizeof ssB));
}

int main(void)
{
    unsigned char s[48];
    for (int i = 0; i < 48; i++) s[i] = (unsigned char)(0x11 * i + 5);
    init_random_number(&drng_algorithm, s, 48);
    kem_keygen(pkM, &pkl, skM, &skl);
    kem_keygen(pkB, &pkl, skB, &skl);
    kdf_cases();
    first_case("first-hash control", 0, 0);
    first_case("first-hash fault", 1, 0);
    first_case("first-hash scrubbed", 1, 1);
    return 0;
}
