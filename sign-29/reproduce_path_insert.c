/* sign-29-3 extension: Tins256 ignores whole nodes inserted at the end of the opening path.
 * sig_verify sets path_size = (sn_len_bytes - NTemp) / NODE_SIZE and parses proof, p_mid and aux
 * after NODE_SIZE * path_size path bytes; bavc_rec takes only the revealed nodes it needs from
 * path and never compares that count with path_size. An honest signature with fewer than T_OPEN
 * path nodes therefore verifies with NODE_SIZE junk bytes inserted where its path ends and
 * sn_len_bytes raised by NODE_SIZE.
 * Built inside one Tins256 tree with that tree's sources. For each of <nsig> signatures:
 *   honest      the signature as returned (must verify)
 *   INSERT      junk node inserted at the end of the path (the alias)
 *   INSERT x2   two junk nodes, when two slots are free
 *   control 1   last real path byte flipped (must reject)
 *   control 2   the same junk node appended at the end instead (must reject)
 *   control 3   inserted-node signature verified for another message (must reject) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "drng.h"
#include "bavc_commit.h"
#include "SIG_TINS256.h"

DRNG_ctx drng_algorithm;
#define MLEN 33
#define HDR (SALT_SIZE + (int)sizeof(long long) + (int)sizeof(hash_t))
#define NTEMP (SALT_SIZE + (int)sizeof(long long) + (int)sizeof(hash_t) + (int)sizeof(commitment) * TAU + ((N_TUPLE - 2) * TAU * 2 + K * TAU + 7) / 8)

static unsigned char *pk;
static unsigned long long PL, SL, SNMAX;

static int ver(const unsigned char *s, unsigned long long l, const unsigned char *m)
{
    unsigned char *pc = malloc(PL), *sc = calloc(1, SNMAX + 4 * NODE_SIZE), mc[MLEN];
    memcpy(pc, pk, PL); memcpy(sc, s, l); memcpy(mc, m, MLEN);
    int r = sig_verify(pc, PL, sc, l, mc, MLEN);
    free(pc); free(sc);
    return r;
}

int main(int argc, char **argv)
{
    int nsig = argc > 1 ? atoi(argv[1]) : 6;
    PL = sig_get_pk_len_bytes(); SL = sig_get_sk_len_bytes(); SNMAX = sig_get_sn_len_bytes();
    pk = calloc(1, PL);
    unsigned char *sk = calloc(1, SL), *sn = calloc(1, SNMAX + 4 * NODE_SIZE), *v = calloc(1, SNMAX + 4 * NODE_SIZE);
    unsigned char seed[48], m[MLEN], m2[MLEN];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(5 * i + 9);
    init_random_number(&drng_algorithm, seed, 48);
    unsigned long long pl = PL, sl = SL;
    if (sig_keygen(pk, &pl, sk, &sl)) { puts("keygen failed"); return 2; }
    int alias = 0, alias2 = 0, spare = 0, bad = 0;
    for (int s = 0; s < nsig; s++) {
        for (int i = 0; i < MLEN; i++) { m[i] = (unsigned char)(13 * i + s); m2[i] = m[i] ^ (i == 0); }
        unsigned long long nl = SNMAX;
        unsigned char mm[MLEN]; memcpy(mm, m, MLEN);
        if (sig_sign(sk, SL, mm, MLEN, sn, &nl)) { puts("sign failed"); return 2; }
        long path = ((long)nl - NTEMP) / NODE_SIZE, off = HDR + path * NODE_SIZE;
        int h = ver(sn, nl, m);
        printf("signature %d: %llu of %llu bytes, %ld path nodes (T_OPEN %d), honest verify=%d\n", s, nl, SNMAX, path, T_OPEN, h);
        if (h) { bad = 1; continue; }
        if (path >= T_OPEN) { printf("  no free path slot\n"); continue; }
        spare++;
        unsigned char junk[NODE_SIZE];
        for (int i = 0; i < NODE_SIZE; i++) junk[i] = (unsigned char)(0xA5 ^ (37 * i + s));
        memcpy(v, sn, off); memcpy(v + off, junk, NODE_SIZE); memcpy(v + off + NODE_SIZE, sn + off, nl - off);
        int r1 = ver(v, nl + NODE_SIZE, m), r3 = ver(v, nl + NODE_SIZE, m2);
        int r2 = -1;
        if (path + 2 <= T_OPEN) {
            unsigned char *w = calloc(1, SNMAX + 4 * NODE_SIZE);
            memcpy(w, sn, off); memcpy(w + off, junk, NODE_SIZE); memcpy(w + off + NODE_SIZE, junk, NODE_SIZE);
            memcpy(w + off + 2 * NODE_SIZE, sn + off, nl - off);
            r2 = ver(w, nl + 2 * NODE_SIZE, m);
            free(w);
            alias2 += r2 == 0;
        }
        memcpy(v, sn, nl); v[off - 1] ^= 1;
        int c1 = ver(v, nl, m);
        memcpy(v, sn, nl); memcpy(v + nl, junk, NODE_SIZE);
        int c2 = ver(v, nl + NODE_SIZE, m);
        printf("  INSERT one junk node at byte %ld: verify=%d; two nodes: verify=%d; controls: last path byte flipped %d, "
               "node appended at the end %d, inserted-node signature on another message %d\n", off, r1, r2, c1, c2, r3);
        alias += r1 == 0;
        if (c1 == 0 || c2 == 0 || r3 == 0) bad = 1;
    }
    printf("SUMMARY %s: %d of %d signatures had a free path slot; %d accepted with one inserted junk node, %d with two%s\n",
           ALGORITHM_INSTANCE, spare, nsig, alias, alias2, bad ? "; A CONTROL FAILED" : "");
    return bad ? 1 : (alias > 0 ? 0 : 3);
}
