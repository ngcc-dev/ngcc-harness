/* sign-32 (UVW): the bit-sliced F3 decoder accepts the unused trit code (0,1) and padding bits.
 *
 * UVW stores each F3 vector as two 64-bit bit planes (r0, r1); the encoder writes 0 = (0,0), 1 = (1,0),
 * 2 = (1,1) and zero padding past the vector length. deserialize_sn and deserialize_pk copy the words
 * unchecked; vf3_get_element returns r0 + r1 and vf3_hamming_weight counts r0 | r1 masked to the length.
 * This driver gives sig_verify byte-distinct encodings of one signature and one public key: the two
 * planes of e swapped (every 1 recoded as (0,1)), the padding bits of e set, and every row of R with its
 * planes swapped and its padding bits set. Controls: a changed message, one trit of e changed, and R
 * negated (a canonical encoding of a different key).
 *
 * sig_verify returns 0 for every input (it discards uvw_verify's result), so uvw_verify is wrapped at link
 * time (-Wl,--wrap=uvw_verify) only to record the decision. Modes:
 *   built LEVEL  a public key R and signature (e, r) constructed to satisfy the verification equation:
 *                R has no trapdoor, so each row is random except one coordinate solved for the target
 *                syndrome; uvw_verify accepts it like an honest pair. Fast at all three levels.
 *   keygen       an honest key pair and signature from sig_keygen and sig_sign (minutes at UVW-128). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "uvw.h"
DRNG_ctx drng_algorithm;
uvw_param uvw_param_from_level(const size_t level);
void hash_to_vf3(shake256_ctx *ctx, vf3_e **out, const size_t len);
static int g_dec = -2;
bool __real_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign);
bool __wrap_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign) {
    bool r = __real_uvw_verify(pk, ctx, sign); g_dec = r; return r;
}
static uint64_t rs = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) { uint64_t z = (rs += 0x9e3779b97f4a7c15ull); z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull; z = (z ^ (z >> 27)) * 0x94d049bb133111ebull; return z ^ (z >> 31); }
static unsigned long long PL, NL;
static int ver(const char *tag, unsigned char *pk, unsigned char *sn, const unsigned char *msg, size_t ml, int differs) {
    g_dec = -2;
    int rc = sig_verify(pk, PL, sn, NL, (unsigned char *)msg, ml);
    printf("R %-44s bytes-differ=%d sig_verify=%d uvw_verify=%d\n", tag, differs, rc, g_dec);
    fflush(stdout);
    return g_dec;
}
static void put16(unsigned char *b, size_t v) { b[0] = (unsigned char)v; b[1] = (unsigned char)(v >> 8); }
static void header(unsigned char *b, const uvw_param *p) {
    put16(b, p->lambda); put16(b + 2, p->n); put16(b + 4, p->k); put16(b + 6, p->k1); put16(b + 8, p->k2); put16(b + 10, p->w);
}
static void trit_set(uint64_t *r0, uint64_t *r1, size_t j, int a) {   /* canonical trit write */
    uint64_t z = (uint64_t)1 << (j % 64);
    r0[j / 64] &= ~z; r1[j / 64] &= ~z;
    if (a > 0) r0[j / 64] |= z;
    if (a > 1) r1[j / 64] |= z;
}
static int trit_at(const uint64_t *r0, const uint64_t *r1, size_t j) { return ((r0[j / 64] >> (j % 64)) & 1) + ((r1[j / 64] >> (j % 64)) & 1); }
static const unsigned char MSG[] = "uvw encoding", MSGX[] = "uvw encodinG";

/* build (pk, sn) over the given parameters with e R^T - H(m, r) of weight w - wt(e) */
static void build(const uvw_param *p, unsigned char *pk, unsigned char *sn) {
    size_t k = p->k, rows = p->n - p->k, alloc = 1 + (k - 1) / 64, rb = p->lambda / 8;
    memset(pk, 0, PL); memset(sn, 0, NL);
    header(pk, p); header(sn, p);
    unsigned char *r = sn + 12;
    for (size_t i = 0; i < rb; i++) r[i] = (unsigned char)rnd();
    uint64_t *e0 = (uint64_t *)(sn + 12 + rb), *e1 = e0 + alloc;
    size_t ew = 0;
    for (size_t j = 0; j < k; j++) { int a = (rnd() % 10) ? 1 + (int)(rnd() & 1) : 0; trit_set(e0, e1, j, a); ew += a != 0; }
    size_t j0 = 0; while (!trit_at(e0, e1, j0)) j0++;
    int inv = trit_at(e0, e1, j0);                    /* 1^-1 = 1, 2^-1 = 2 in F3 */
    shake256_ctx ctx; vf3_e *s;
    uvw_hash_init(&ctx); uvw_hash_update(&ctx, MSG, sizeof MSG - 1); uvw_hash_update(&ctx, r, rb);
    hash_to_vf3(&ctx, &s, rows); uvw_hash_free(&ctx);
    size_t tw = p->w - ew, *perm = malloc(rows * sizeof *perm);
    uint8_t *t = calloc(rows, 1);
    for (size_t i = 0; i < rows; i++) perm[i] = i;
    for (size_t i = 0; i < tw; i++) { size_t q = i + rnd() % (rows - i), x = perm[i]; perm[i] = perm[q]; perm[q] = x; t[perm[i]] = 1 + (uint8_t)(rnd() & 1); }
    for (size_t i = 0; i < rows; i++) {
        uint64_t *q0 = (uint64_t *)(pk + 12 + i * 16 * alloc), *q1 = q0 + alloc;
        unsigned acc = 0;
        for (size_t j = 0; j < k; j++) { int a = (int)(rnd() % 3); trit_set(q0, q1, j, a); if (j != j0) acc += a * trit_at(e0, e1, j); }
        int target = (vf3_get_element(i, s) + t[i]) % 3;
        int need = ((target - (int)(acc % 3)) % 3 + 3) % 3;
        trit_set(q0, q1, j0, (need * inv) % 3);
    }
    vf3_free(s); free(perm); free(t);
}
int main(int argc, char **argv) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(3 * i + 5);
    init_random_number(&drng_algorithm, seed, 48);
    PL = sig_get_pk_len_bytes(); NL = sig_get_sn_len_bytes();
    unsigned char *pk = malloc(PL), *pk2 = malloc(PL), *sn = malloc(NL), *sn2 = malloc(NL);
    if (argc > 2 && !strcmp(argv[1], "built")) {
        uvw_param p = uvw_param_from_level((size_t)atoi(argv[2]));
        build(&p, pk, sn);
    } else {
        unsigned long long SL = sig_get_sk_len_bytes(), pl = PL, sl = SL, nl = NL;
        unsigned char *sk = malloc(SL);
        if (sig_keygen(pk, &pl, sk, &sl)) { puts("keygen failed"); return 2; }
        if (sig_sign(sk, sl, (unsigned char *)MSG, sizeof MSG - 1, sn, &nl)) { puts("sign failed"); return 2; }
    }
    unsigned lambda = sn[0] | (sn[1] << 8), n = sn[2] | (sn[3] << 8), k = sn[4] | (sn[5] << 8);
    size_t alloc = 1 + (k - 1) / 64, o0 = 12 + lambda / 8, o1 = o0 + alloc * 8, rows = n - k;
    uint64_t pad = (k % 64) ? ~(((uint64_t)1 << (k % 64)) - 1) : 0;
    #define W0(b) ((uint64_t *)((b) + o0))
    #define W1(b) ((uint64_t *)((b) + o1))
    size_t ones = 0, bad = 0;
    for (size_t w = 0; w < alloc; w++) { ones += __builtin_popcountll(W0(sn)[w] & ~W1(sn)[w]); bad += __builtin_popcountll(~W0(sn)[w] & W1(sn)[w]); }
    bad += __builtin_popcountll((W0(sn)[alloc - 1] | W1(sn)[alloc - 1]) & pad);
    printf("R params lambda=%u n=%u k=%u sn_len=%llu pk_len=%llu padding_bits_per_plane=%d ones_in_e=%zu noncanonical_bits=%zu\n",
           lambda, n, k, NL, PL, __builtin_popcountll(pad), ones, bad);
    ver("honest pair", pk, sn, MSG, sizeof MSG - 1, 0);
    ver("control: changed message", pk, sn, MSGX, sizeof MSGX - 1, 0);
    memcpy(sn2, sn, NL);
    for (size_t w = 0; w < alloc; w++) { uint64_t x = W0(sn2)[w]; W0(sn2)[w] = W1(sn2)[w]; W1(sn2)[w] = x; }
    ver("e planes swapped (every 1 coded (0,1))", pk, sn2, MSG, sizeof MSG - 1, memcmp(sn, sn2, NL) != 0);
    ver("control: e planes swapped, changed message", pk, sn2, MSGX, sizeof MSGX - 1, 1);
    memcpy(sn2, sn, NL); W0(sn2)[alloc - 1] |= pad; W1(sn2)[alloc - 1] |= pad;
    ver("e padding bits set", pk, sn2, MSG, sizeof MSG - 1, memcmp(sn, sn2, NL) != 0);
    memcpy(sn2, sn, NL);
    for (size_t w = 0; w < alloc; w++) { uint64_t one = W0(sn2)[w] & ~W1(sn2)[w]; if (one) { W1(sn2)[w] |= one & -one; break; } }
    ver("control: one trit of e changed 1 -> 2", pk, sn2, MSG, sizeof MSG - 1, 1);
    memcpy(pk2, pk, PL);
    for (size_t i = 0; i < rows; i++) {
        uint64_t *p0 = (uint64_t *)(pk2 + 12 + i * 16 * alloc), *p1 = p0 + alloc;
        for (size_t w = 0; w < alloc; w++) { uint64_t x = p0[w]; p0[w] = p1[w]; p1[w] = x; }
        p0[alloc - 1] |= pad; p1[alloc - 1] |= pad;
    }
    ver("pk: R rows planes swapped, padding set", pk2, sn, MSG, sizeof MSG - 1, memcmp(pk, pk2, PL) != 0);
    ver("control: pk alias, changed message", pk2, sn, MSGX, sizeof MSGX - 1, 1);
    memcpy(pk2, pk, PL);
    for (size_t i = 0; i < rows; i++) {
        uint64_t *p0 = (uint64_t *)(pk2 + 12 + i * 16 * alloc), *p1 = p0 + alloc;
        for (size_t w = 0; w < alloc; w++) p1[w] = p0[w] & ~p1[w];
    }
    ver("control: pk with R negated (canonical)", pk2, sn, MSG, sizeof MSG - 1, 1);
    return 0;
}
