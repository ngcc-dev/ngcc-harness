/* sign-32-2 witness driver: UVW signature-header over-read and k = 0 crash.
 *
 * Calls the unmodified sig_verify. uvw_verify is wrapped at link time
 * (-Wl,--wrap=uvw_verify) only to record the internal decision that
 * sig_verify discards (sign-32-1).
 *
 * Usage: driver MODE PLACE
 *   MODE  ctl    header with w + 1 (a field that sets no length), nonzero body (control)
 *         lambda header lambda = 0xffff (r length 8191 bytes)
 *         k      header k = 0xffff (e length 2 x 8192 bytes)
 *         zero   all-zero signature (k = 0)
 *         honest honest key and signature (slow); then lambda = 0xffff on it
 *   PLACE heap   exactly sized malloc copy (for AddressSanitizer)
 *         guard  signature ends at an inaccessible page
 *         slack  32 KiB of zero bytes follow the signature
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>
#include "SIG_AlgorithmInstance.h"
#include "uvw.h"

DRNG_ctx drng_algorithm;

static int g_internal = -2; /* -2: uvw_verify not reached */
bool __real_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign);
bool __wrap_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign)
{
    bool r = __real_uvw_verify(pk, ctx, sign);
    g_internal = r ? 1 : 0;
    return r;
}

static void put16(unsigned char *p, unsigned v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }

static void put_hdr(unsigned char *p, uvw_param q)
{
    put16(p + 0, q.lambda); put16(p + 2, q.n); put16(p + 4, q.k);
    put16(p + 6, q.k1); put16(p + 8, q.k2); put16(p + 10, q.w);
}

static unsigned char *place_sig(const char *place, const unsigned char *src, size_t len)
{
    unsigned char *sn;
    long pg = sysconf(_SC_PAGESIZE);
    if (!strcmp(place, "heap")) {
        sn = malloc(len);
    } else {
        size_t span = ((len + pg - 1) / pg) * pg;
        size_t slack = !strcmp(place, "slack") ? 32768 : 0;
        size_t tot = span + slack + pg;
        unsigned char *m = mmap(NULL, tot, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) exit(3);
        mprotect(m + tot - pg, pg, PROT_NONE);
        sn = m + span - len;
    }
    memcpy(sn, src, len);
    return sn;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "ctl";
    const char *place = argc > 2 ? argv[2] : "heap";
    unsigned long long pk_l = sig_get_pk_len_bytes();
    unsigned long long sn_l = sig_get_sn_len_bytes();
    unsigned char msg[] = "sign-32-2 header check";
    unsigned long long ml = sizeof msg - 1;
    uvw_param q = {0};
    int lvl;
    for (lvl = 1; lvl <= 3; lvl++) {
        q = uvw_param_from_level(lvl);
        if (12 + q.lambda / 8 + 16 * (1 + (q.k - 1) / 64) == sn_l) break;
    }
    if (lvl > 3) { fprintf(stderr, "level not found\n"); return 3; }

    if (!strcmp(mode, "honest")) {
        unsigned char seed[SEED_LEN_BYTES] = {0x32, 0x02};
        init_random_number(&drng_algorithm, seed, SEED_LEN_BYTES);
        unsigned long long sk_l = sig_get_sk_len_bytes(), pl = pk_l, nl = sn_l;
        unsigned char *pk = calloc(1, pk_l), *sk = calloc(1, sk_l), *tmp = calloc(1, sn_l);
        if (sig_keygen(pk, &pl, sk, &sk_l) || sig_sign(sk, sk_l, msg, ml, tmp, &nl)) return 3;
        unsigned char *sn = place_sig("guard", tmp, sn_l);
        int rc = sig_verify(pk, pl, sn, nl, msg, ml);
        printf("honest sig_verify=%d internal_uvw_verify=%d\n", rc, g_internal);
        msg[0] ^= 1; g_internal = -2;
        rc = sig_verify(pk, pl, sn, nl, msg, ml);
        printf("changed-message sig_verify=%d internal_uvw_verify=%d\n", rc, g_internal);
        msg[0] ^= 1; g_internal = -2;
        put16(sn, 0xffff);
        printf("honest signature with lambda 0xffff at a guard page:\n");
        fflush(stdout);
        rc = sig_verify(pk, pl, sn, nl, msg, ml);
        printf("sig_verify=%d internal_uvw_verify=%d (no fault)\n", rc, g_internal);
        return 0;
    }

    unsigned char *pk = calloc(1, pk_l);
    put_hdr(pk, q);                      /* well-formed public-key header, zero matrix */
    unsigned char *tmp = calloc(1, sn_l);
    put_hdr(tmp, q);
    memset(tmp + 12, 0x5a, sn_l - 12);
    if (!strcmp(mode, "ctl")) put16(tmp + 10, q.w + 1);       /* same rejection, no length change */
    else if (!strcmp(mode, "lambda")) put16(tmp + 0, 0xffff);
    else if (!strcmp(mode, "k")) put16(tmp + 4, 0xffff);
    else if (!strcmp(mode, "zero")) memset(tmp, 0, sn_l);
    else { fprintf(stderr, "bad mode\n"); return 3; }
    unsigned char *sn = place_sig(place, tmp, sn_l);
    printf("level=%d sn_len=%llu mode=%s place=%s\n", lvl, sn_l, mode, place);
    fflush(stdout);
    int rc = sig_verify(pk, pk_l, sn, sn_l, msg, ml);
    printf("sig_verify=%d internal_uvw_verify=%d\n", rc, g_internal);
    return 0;
}
