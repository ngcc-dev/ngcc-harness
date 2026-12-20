/* hash-11 Garnet: the Additional_Implementation's CryptHash (hash_garnet_universal.c:1327-1369) pads the
 * caller's buffer and then reverses all byte_len bytes (garnet_port_reverse_buffer, :1313-1322, called at
 * :1344) before the forward-reading engine hash_garnet_universal_st (:1115) absorbs them.
 * Driver for reproduce_additional_reversal.sh. Loads the reference library (CryptHash_Garnet.c + Garnet_512.c
 * + Garnet_768.c + Garnet_1024.c) and the additional library (hash_garnet_universal.c) with dlopen.
 *   core: the additional engine called as its own demo and board programs call it (pad_message,
 *         initialize_state_st, hash_garnet_universal_st, no reversal) against the reference
 *   wrap: the additional CryptHash against the reference
 *   byte0: for byte lengths L, two messages that differ only in byte 0 (and, as a control, only in byte 1),
 *          hashed with the additional CryptHash
 * Output lines start with "R ". */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int (*hash_t)(int, unsigned char *, unsigned long long, unsigned char *);
typedef void (*pad_t)(unsigned char *, uint64_t);
typedef void (*init_t)(void *, uint64_t, uint64_t);
typedef void (*core_t)(const uint8_t *, uint64_t, uint8_t *, void *, uint64_t);

#define C512 0x04000e0a0e0aULL   /* SUBMISSION_VARIANT_512, garnet_config.h */
#define C768 0x02000f0b0f0bULL   /* SUBMISSION_VARIANT_768 */
#define C1024 0x8800100c100cULL  /* SUBMISSION_VARIANT_1024 */

static hash_t ref, add;
static pad_t pad;
static init_t init;
static core_t core;

static void msg(unsigned char *m, size_t n, unsigned tag)
{
    for (size_t i = 0; i < n; i++) m[i] = (unsigned char)(i * 37 + tag * 101 + 5);
}

static int H(hash_t f, int d, const unsigned char *m, unsigned long long bits, unsigned char *out)
{
    size_t n = (size_t)((bits + 7) / 8);
    unsigned char *b = calloc(1, n + 64);   /* the additional code pads in place and reads one byte on */
    memcpy(b, m, n);
    int r = f(d, b, bits, out);
    free(b);
    return r;
}

static void C(int d, uint64_t ctr, const unsigned char *m, unsigned long long bits, unsigned char *out)
{
    size_t n = (size_t)((bits + 7) / 8);
    unsigned char *b = calloc(1, n + 64);
    _Alignas(16) unsigned char st[25 * 16];
    memcpy(b, m, n);
    pad(b, bits);
    memset(st, 0, sizeof st);
    init(st, (uint64_t)d, ctr);
    core(b, bits, out, st, ctr);
    free(b);
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    void *hr = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL), *ha = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    if (!hr || !ha) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    ref = (hash_t)dlsym(hr, "CryptHash"); add = (hash_t)dlsym(ha, "CryptHash");
    pad = (pad_t)dlsym(ha, "pad_message"); init = (init_t)dlsym(ha, "initialize_state_st");
    core = (core_t)dlsym(ha, "hash_garnet_universal_st");
    if (!ref || !add || !pad || !init || !core) return 2;

    static const unsigned long long lens[] = {0, 1, 7, 8, 16, 24, 477, 504, 512, 520, 1016, 1024, 1032, 2048, 4096, 10000};
    const int nl = sizeof lens / sizeof lens[0];
    struct { int d; uint64_t c; } v[3] = {{512, C512}, {768, C768}, {1024, C1024}};
    unsigned char m[2048], m2[2048], r[128], a[128], b[128];
    for (int k = 0; k < 3; k++) {
        int db = v[k].d / 8, ceq = 0, weq = 0;
        char weqs[512] = "";
        for (int i = 0; i < nl; i++) {
            msg(m, sizeof m, (unsigned)i);
            if (H(ref, v[k].d, m, lens[i], r)) return 3;
            C(v[k].d, v[k].c, m, lens[i], a);
            if (H(add, v[k].d, m, lens[i], b)) return 3;
            ceq += memcmp(r, a, db) == 0;
            if (memcmp(r, b, db) == 0) { weq++; snprintf(weqs + strlen(weqs), sizeof weqs - strlen(weqs), " %llu", lens[i]); }
        }
        printf("R cmp d=%d lengths=%d core_equal_ref=%d wrapper_equal_ref=%d wrapper_equal_at_bits:%s\n",
               v[k].d, nl, ceq, weq, weqs);
    }
    /* byte-0 collisions in the additional CryptHash */
    for (int k = 0; k < 3; k++) {
        int db = v[k].d / 8;
        char out[4096] = "";
        int n0 = 0, n1 = 0, nr = 0, n16 = 0;
        for (size_t L = 1; L <= 300; L++) {
            msg(m, L, 7);
            memcpy(m2, m, L); m2[0] ^= 0xA5;
            H(add, v[k].d, m, 8ULL * L, a);
            H(add, v[k].d, m2, 8ULL * L, b);
            int col0 = memcmp(a, b, db) == 0, col1 = 0;
            if (L > 1) {
                memcpy(m2, m, L); m2[1] ^= 0xA5;
                H(add, v[k].d, m2, 8ULL * L, b);
                col1 = memcmp(a, b, db) == 0;
            }
            int rc0 = 0;
            {   /* the reference on the byte-0 pair */
                memcpy(m2, m, L); m2[0] ^= 0xA5;
                H(ref, v[k].d, m, 8ULL * L, a);
                H(ref, v[k].d, m2, 8ULL * L, b);
                rc0 = memcmp(a, b, db) == 0;
            }
            n0 += col0; n1 += col1; nr += rc0; n16 += L % 16 == 0;
            if (col0 != (L % 16 == 0) || col1 || rc0)
                snprintf(out + strlen(out), sizeof out - strlen(out), " L=%zu:%s%s%s", L, col0 ? "b0" : "-",
                         col1 ? "b1" : "", rc0 ? "ref" : "");
        }
        printf("R byte0 d=%d lengths=1..300 byte0_collisions=%d multiples_of_16=%d byte1_collisions=%d "
               "ref_byte0_collisions=%d exceptions:%s\n", v[k].d, n0, n16, n1, nr, out[0] ? out : " none");
    }
    return 0;
}
