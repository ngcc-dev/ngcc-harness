#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "poly.h"
#include "mod.h"

#ifdef INTEROP_MODE
#include "drng.h"
#include "KEM_Cheetah.h"

DRNG_ctx drng_algorithm;

static int parse_hex(const char *hex, uint8_t *out, size_t n) {
    if (strlen(hex) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static int write_bin(const char *path, const uint8_t *buf, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t w = fwrite(buf, 1, n, f);
    fclose(f);
    return (w == n) ? 0 : -1;
}

static int read_bin(const char *path, uint8_t *buf, size_t n) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t r = fread(buf, 1, n, f);
    fclose(f);
    return (r == n) ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();

    if (strcmp(argv[1], "keygen") == 0 && argc == 5) {
        uint8_t seed[64];
        if (parse_hex(argv[2], seed, 64) != 0) return 2;
        init_random_number(&drng_algorithm, seed, 64);
        uint8_t *pk = calloc(pk_len, 1);
        uint8_t *sk = calloc(sk_len, 1);
        if (!pk || !sk) return 2;
        int rc = kem_keygen(pk, &pk_len, sk, &sk_len);
        if (rc != 0 || write_bin(argv[3], pk, pk_len) != 0 || write_bin(argv[4], sk, sk_len) != 0) {
            free(pk); free(sk); return 1;
        }
        free(pk); free(sk);
        return 0;
    } else if (strcmp(argv[1], "enc") == 0 && argc == 6) {
        uint8_t seed[64];
        if (parse_hex(argv[2], seed, 64) != 0) return 2;
        init_random_number(&drng_algorithm, seed, 64);
        uint8_t *pk = calloc(pk_len, 1);
        uint8_t *ct = calloc(ct_len, 1);
        uint8_t *ss = calloc(ss_len, 1);
        if (!pk || !ct || !ss) return 2;
        if (read_bin(argv[3], pk, pk_len) != 0) { free(pk); free(ct); free(ss); return 2; }
        int rc = kem_enc(pk, pk_len, ss, &ss_len, ct, &ct_len);
        if (rc != 0 || write_bin(argv[4], ct, ct_len) != 0 || write_bin(argv[5], ss, ss_len) != 0) {
            free(pk); free(ct); free(ss); return 1;
        }
        free(pk); free(ct); free(ss);
        return 0;
    } else if (strcmp(argv[1], "dec") == 0 && argc == 5) {
        uint8_t *sk = calloc(sk_len, 1);
        uint8_t *ct = calloc(ct_len, 1);
        uint8_t *ss = calloc(ss_len, 1);
        if (!sk || !ct || !ss) return 2;
        if (read_bin(argv[2], sk, sk_len) != 0 || read_bin(argv[3], ct, ct_len) != 0) {
            free(sk); free(ct); free(ss); return 2;
        }
        int rc = kem_dec(sk, sk_len, ct, ct_len, ss, &ss_len);
        if (rc != 0 || write_bin(argv[4], ss, ss_len) != 0) {
            free(sk); free(ct); free(ss); return 1;
        }
        free(sk); free(ct); free(ss);
        return 0;
    }
    return 2;
}

#else

int main(int argc, char **argv) {
    const char *label = (argc > 1) ? argv[1] : "Cheetah";

    /* 1. Positive test: non-symmetric pairs including exact threshold 61448 = 0xF008.
     * Pair 0: {0x01, 0x00} -> LE=1,     BE=256    (both < 61448)
     * Pair 1: {0x34, 0x12} -> LE=4660,  BE=13330  (13330 % 7681 = 5649)
     * Pair 2: {0xF0, 0x08} -> LE=2288 (acc), BE=61448 (REJ!)
     * Pair 3: {0x08, 0xF0} -> LE=61448 (REJ!), BE=2288 (acc)
     * Pair 4..5: padding so buffer has 3*len = 12 bytes for len=4 (actually test len=3, 3*3=9 bytes -> 4 pairs, wait 3*len for len=4 is 12 bytes = 6 pairs) */
    uint8_t buf_pos[12] = {
        0x01, 0x00,
        0x34, 0x12,
        0xF0, 0x08,
        0x08, 0xF0,
        0x02, 0x00,
        0x03, 0x00
    };
    int16_t out_pos[4] = {-1, -1, -1, -1};
    sample_vector(buf_pos, out_pos, 4);

    int16_t exp_le[4] = {1, 4660, 2288, 2};          /* skips pair 3 (0xF008) */
    int16_t exp_be[4] = {256, 5649, 2288, 512};      /* skips pair 2 (0xF008), accepts pair 3 (0x08F0=2288) and pair 4 (0x0200=512) */

    /* 2. Control: symmetric byte pairs where LE == BE */
    uint8_t buf_sym[12] = {
        0x01, 0x01,
        0x02, 0x02,
        0x1E, 0x1E,
        0x20, 0x20,
        0x00, 0x00,
        0x00, 0x00
    };
    int16_t out_sym[4] = {-1, -1, -1, -1};
    sample_vector(buf_sym, out_sym, 4);
    int16_t exp_sym[4] = {
        (int16_t)(0x0101 % Q),
        (int16_t)(0x0202 % Q),
        (int16_t)(0x1E1E % Q),
        (int16_t)(0x2020 % Q)
    };

    /* 3. Exhaustive 16-bit uniformity audit via unmodified sample_vector:
     * Feed every (b0, b1) in [0..255]^2 as a 1-element call with sentinel -1. */
    uint32_t cnt_be[Q];
    uint32_t cnt_le[Q];
    memset(cnt_be, 0, sizeof(cnt_be));
    memset(cnt_le, 0, sizeof(cnt_le));
    uint32_t acc_be = 0, acc_le = 0;

    for (unsigned int b0 = 0; b0 < 256; b0++) {
        for (unsigned int b1 = 0; b1 < 256; b1++) {
            uint8_t b[3] = {(uint8_t)b0, (uint8_t)b1, 0xFF};
            int16_t v = -1;
            /* Note: for len=1, 3*len=3, loop runs i=0 (reads b[0],b[1]) and if rejected runs i=2 (reads b[2],b[3]!).
             * Avoid OOB on odd len by passing len=2 with 6 bytes where pairs 1,2 are 0xFFFF (rejected). */
            uint8_t b6[6] = {(uint8_t)b0, (uint8_t)b1, 0xFF, 0xFF, 0xFF, 0xFF};
            int16_t out2[2] = {-1, -1};
            sample_vector(b6, out2, 2);
            (void)b;
            (void)v;
            if (out2[0] >= 0) {
                cnt_be[out2[0]]++;
                acc_be++;
            }
            uint16_t x_le = (uint16_t)(b0 | (b1 << 8));
            if (x_le < REJECT_THRESHOLD) {
                cnt_le[x_le % Q]++;
                acc_le++;
            }
        }
    }

    uint32_t min_be = cnt_be[0], max_be = cnt_be[0];
    uint32_t min_le = cnt_le[0], max_le = cnt_le[0];
    for (int r = 0; r < Q; r++) {
        if (cnt_be[r] < min_be) min_be = cnt_be[r];
        if (cnt_be[r] > max_be) max_be = cnt_be[r];
        if (cnt_le[r] < min_le) min_le = cnt_le[r];
        if (cnt_le[r] > max_le) max_le = cnt_le[r];
    }

    int ok_pos = (memcmp(out_pos, exp_be, sizeof(exp_be)) == 0) &&
                 (memcmp(out_pos, exp_le, sizeof(exp_le)) != 0);
    int ok_sym = (memcmp(out_sym, exp_sym, sizeof(exp_sym)) == 0);
    int ok_unif = (acc_be == REJECT_THRESHOLD && acc_le == REJECT_THRESHOLD &&
                   min_be == 8 && max_be == 8 && min_le == 8 && max_le == 8);

    printf("UNIT %s pos=[%d,%d,%d,%d] (BE=[%d,%d,%d,%d] LE=[%d,%d,%d,%d]) sym_ok=%d acc=%u/%u preimages=%u..%u\n",
           label,
           out_pos[0], out_pos[1], out_pos[2], out_pos[3],
           exp_be[0], exp_be[1], exp_be[2], exp_be[3],
           exp_le[0], exp_le[1], exp_le[2], exp_le[3],
           ok_sym, acc_be, acc_le, min_be, max_be);

    return (ok_pos && ok_sym && ok_unif) ? 0 : 1;
}
#endif
