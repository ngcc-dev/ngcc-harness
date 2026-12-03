/* Neulaser: second preimages of short messages through the shifted-out word s0.
 *
 * Compiled with the unmodified submitted CryptHash_AlgorithmInstance.c included
 * (for its static round helpers); every claimed second preimage is checked with
 * the submitted CryptHash() itself.
 *
 * In nl_update, S[i][0] is read only by the local feedback phi[i] (linear core,
 * coefficient 8193, and input r3 of nl_F) and is then shifted out. A message
 * word loaded into S[i][0] can therefore be replaced by any x with the same
 * phi[i]: the states are equal after round 0. nl_F splits b = r2 ^ r3 into two
 * 16-bit halves that reach separate S-box branches, and 2^32 = 5 (mod p), so
 * phi(x) = A(x_hi) + B(x_lo) - 5*carry (mod p) and all such x are found by a
 * meet-in-the-middle over the halves: 2^16 + 2^16 half evaluations.
 *
 * usage: reproduce_feedback_second_preimage <targets> <msg_bytes> [seed]
 *   random targets of msg_bytes bytes; prints per-word statistics. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "CryptHash_AlgorithmInstance.c"

static uint64_t rs = 1;
static uint64_t rnd(void) { uint64_t z = (rs += 0x9E3779B97F4A7C15ULL); z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
                            z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL; return z ^ (z >> 31); }

static uint32_t phi_of(const uint32_t M[NL_WORDS_PER_MODULE], uint32_t x)
{
    uint32_t L[NL_WORDS_PER_MODULE];
    memcpy(L, M, sizeof L);
    L[0] = x;
    return nl_redp64((uint64_t)nl_linear_core(L) + (uint64_t)nl_F(L[15], L[10], L[5], L[0]));
}

/* table of B(l) for the low half, sorted */
typedef struct { uint32_t b; uint32_t l; } ent;
static ent tab[1 << 16];
static int cmp_ent(const void *p, const void *q) { uint32_t a = ((const ent *)p)->b, b = ((const ent *)q)->b; return (a > b) - (a < b); }
static unsigned long long halfevals;

/* all x != w with phi(x) == phi(w) for the module contents M (M[0] = w); returns count, stores up to 8 */
static int mitm(const uint32_t M[NL_WORDS_PER_MODULE], uint32_t *out)
{
    const uint64_t P = NL_P;
    uint32_t w = M[0], t = phi_of(M, w);
    uint32_t a = M[15] + M[10], s5 = M[5], R = nl_rotl32(M[10], 8);
    uint64_t C = 16777217ULL * M[4] + 4194304ULL * M[9] + 9ULL * M[13] + 524288ULL * M[15];
    C %= P;
    for (uint32_t l = 0; l < 65536; l++) {
        uint32_t blo = (s5 & 0xFFFFu) ^ l;
        uint32_t v = (blo << 16) | (a >> 16);
        uint32_t Q = nl_sbox_word(nl_linear_layer(v, 1));
        tab[l].b = (uint32_t)((8193ULL * l + Q) % P);
        tab[l].l = l;
        halfevals++;
    }
    qsort(tab, 65536, sizeof(ent), cmp_ent);
    int n = 0;
    for (uint32_t h = 0; h < 65536; h++) {
        uint32_t bhi = (s5 >> 16) ^ h;
        uint32_t u = (a << 16) | bhi;
        uint32_t Pv = nl_sbox_word(nl_linear_layer(u, 0)) ^ R;
        uint64_t A = (C + 8193ULL * 65536ULL * h + Pv) % P;
        halfevals++;
        for (int carry = 0; carry < 2; carry++) {
            uint32_t want = (uint32_t)(((uint64_t)t + 2 * P - A + 5ULL * carry) % P);
            /* binary search for want */
            int lo = 0, hi = 65536;
            while (lo < hi) { int mid = (lo + hi) / 2; if (tab[mid].b < want) lo = mid + 1; else hi = mid; }
            for (int k = lo; k < 65536 && tab[k].b == want; k++) {
                uint32_t x = (h << 16) | tab[k].l;
                if (x != w && phi_of(M, x) == t) {
                    int dup = 0;
                    for (int j = 0; j < n && j < 8; j++) dup |= out[j] == x;
                    if (!dup) { if (n < 8) out[n] = x; n++; }
                }
            }
        }
    }
    return n;
}

int main(int argc, char **argv)
{
    int targets = argc > 1 ? atoi(argv[1]) : 10;
    size_t mbytes = argc > 2 ? (size_t)atol(argv[2]) : 64;
    rs = argc > 3 ? strtoull(argv[3], 0, 0) : 1;
    NL_Params p;
    nl_params_from_digest(DIGEST_BIT_LENGTH, &p);
    size_t vb = p.v / 8, kb = p.k / 8, nb = p.n / 8;
    unsigned char *msg = malloc(mbytes ? mbytes : 1), *m2 = malloc(mbytes ? mbytes : 1);
    unsigned char D[NL_MAX_OUTPUT_BYTES], D2[NL_MAX_OUTPUT_BYTES];
    long words = 0, words_hit = 0, sp_total = 0, sp_tried = 0, sp_verified = 0, ctrl_ok = 0, ctrl_n = 0, targets_hit = 0;
    long rnd_n = 0, rnd_same = 0;
    double secs = 0;
    /* usable positions: state words w with w % 16 == 0 that lie in K */
    int offs[NL_MAX_MU], nuse = 0;
    for (int w = 0; w < p.mu * 16; w += 16)
        if ((size_t)(4 * w) >= vb) offs[nuse++] = 4 * w - (int)vb;
    printf("Neulaser-%d: k=%zu bytes/block, usable s0 byte offsets in each block:", p.n, kb);
    for (int j = 0; j < nuse; j++) printf(" %d-%d", offs[j], offs[j] + 3);
    printf("; message %zu bytes\n", mbytes);

    for (int tgt = 0; tgt < targets; tgt++) {
        for (size_t i = 0; i < mbytes; i++) msg[i] = (unsigned char)rnd();
        unsigned long long bits = 8ULL * mbytes;
        if (CryptHash(p.n, msg, bits, D) != 0) return 3;
        /* walk the chain as CryptHash does */
        uint8_t V[NL_MAX_V_BYTES], K[NL_MAX_K_BYTES], st[NL_MAX_OUTPUT_BYTES];
        unsigned long long zb = nl_padding_zero_bits(bits, p.k);
        unsigned long long nblk = (bits + 1 + zb + NL_LENGTH_FIELD_BITS) / p.k;
        nl_make_iv(&p, V);
        nl_xor_block_constant(V, vb, 0);
        int hit_this = 0;
        for (unsigned long long b = 0; b < nblk; b++) {
            nl_build_padded_block(&p, msg, bits, zb, b, K);
            uint32_t S[NL_MAX_MU][NL_WORDS_PER_MODULE];
            nl_init_state(S, &p, V, K);
            for (int j = 0; j < nuse; j++) {
                size_t pos = b * kb + offs[j];
                if (pos + 4 > mbytes) continue;            /* word not entirely message bytes */
                int mod = (int)((vb + offs[j]) / 64);
                if (S[mod][0] != nl_load32_be(msg + pos)) return 4;
                uint32_t xs[8];
                struct timespec t0, t1;
                clock_gettime(CLOCK_MONOTONIC, &t0);
                int n = mitm(S[mod], xs);
                clock_gettime(CLOCK_MONOTONIC, &t1);
                secs += (t1.tv_sec - t0.tv_sec) + 1e-9 * (t1.tv_nsec - t0.tv_nsec);
                words++;
                if (n) { words_hit++; hit_this = 1; }
                sp_total += n;
                for (int q = 0; q < 4; q++) {   /* control: random replacement words do not collide */
                    memcpy(m2, msg, mbytes);
                    nl_store32_be(m2 + pos, (uint32_t)rnd());
                    if (memcmp(m2, msg, mbytes) == 0) continue;
                    CryptHash(p.n, m2, bits, D2);
                    rnd_n++; rnd_same += memcmp(D, D2, nb) == 0;
                }
                for (int q = 0; q < n && q < 8; q++) {
                    sp_tried++;
                    memcpy(m2, msg, mbytes);
                    nl_store32_be(m2 + pos, xs[q]);
                    CryptHash(p.n, m2, bits, D2);
                    sp_verified += memcmp(m2, msg, mbytes) != 0 && memcmp(D, D2, nb) == 0;
                    if (q == 0) {   /* control: the same word with one other bit flipped elsewhere */
                        m2[(pos + 4) % mbytes] ^= 0x01;
                        CryptHash(p.n, m2, bits, D2);
                        ctrl_n++; ctrl_ok += memcmp(D, D2, nb) != 0;
                    }
                }
                if (tgt == 0 && n) {
                    printf("  target 0, block %llu, bytes %zu-%zu: %08x -> %08x\n", b, pos, pos + 3,
                           nl_load32_be(msg + pos), xs[0]);
                }
            }
            if (b + 1 < nblk) {
                nl_prng(&p, V, K, st, vb);
                memcpy(V, st, vb);
                nl_xor_block_constant(V, vb, b + 1);
            }
        }
        targets_hit += hit_this;
    }
    double rate = words ? (double)words_hit / words : 0.0;
    int ok = words > 0 && sp_tried > 0 && sp_verified == sp_tried && ctrl_ok == ctrl_n && rnd_same == 0
             && (words < 100 || (rate > 0.45 && rate < 0.80));
    printf("Neulaser-%d: %d targets of %zu bytes, %ld usable words, %ld (%.1f%%) with a second preimage, "
           "%ld second preimages found, %ld/%ld checked equal by CryptHash, %ld/%d targets hit; "
           "one-bit-changed controls differ %ld/%ld, random replacement words equal %ld/%ld; "
           "%.0f half-evaluations per word (2^%.2f), %.1f ms per word; ok=%d\n",
           p.n, targets, mbytes, words, words_hit, 100.0 * rate, sp_total, sp_verified, sp_tried,
           targets_hit, targets, ctrl_ok, ctrl_n, rnd_same, rnd_n, words ? (double)halfevals / words : 0.0,
           words ? __builtin_log2((double)halfevals / words) : 0.0, words ? 1e3 * secs / words : 0.0, ok);
    return !ok;
}
