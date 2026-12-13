/* sign-04-2 follow-up: rebuild one FORC instance from its signatures.
 *
 * fors_sign() writes the chain address i*2^a + j into one address byte
 * (address.c, set_chain_addr), so every FORC instance (one complete bottom
 * address) has only 256 distinct chains.  Each signature on that instance
 * discloses, for every tree i, one node of chain (i*2^a + j_i) mod 256 at
 * position L_i.  Once all 256 chains have been seen, a public observer knows
 * every leaf of every tree, recomputes all roots and the instance's FORC public
 * key, and signs a fresh digest whose lengths are not below the positions seen.
 *
 * The signer side is the submitted fors_sign() at one fixed address with
 * random digests (what H_msg gives an instance).  The attacker side uses only
 * the signatures, their digests, PK.seed and the address, and the result is
 * checked with the submitted fors_pk_from_sig().  Control: the same rebuild
 * one signature before full coverage gives a different key and a rejected
 * forgery.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "address.h"
#include "fors.h"
#include "hash.h"
#include "params.h"
#include "thash.h"

#define A SPX_FORS_HEIGHT
#define K SPX_FORS_TREES
#define W SPX_FORS_W
#define LOGW SPX_FORS_LOGW
#define LEAVES (1u << A)
#define NODE_STRIDE ((A + 1) * SPX_N)
#define MAXSIG 1000

static uint64_t rs;
static uint64_t next64(void)
{
    uint64_t z = (rs += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}
static void fill(unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)next64();
}

/* Same bit order as message_to_indices() in fors.c. */
static void fields(uint32_t idx[K], uint32_t len[K], const unsigned char *m)
{
    unsigned off = 0;
    for (unsigned i = 0; i < K; i++) {
        idx[i] = len[i] = 0;
        for (unsigned j = 0; j < A; j++, off++)
            idx[i] ^= ((m[off >> 3] >> (off & 7)) & 1u) << j;
        for (unsigned j = 0; j < LOGW; j++, off++)
            len[i] ^= ((m[off >> 3] >> (off & 7)) & 1u) << j;
    }
}

struct view {               /* what the observer knows about one instance */
    int have[256];
    uint32_t minpos[256];
    unsigned char node[256][SPX_N];
    int seen;
};

static void observe(struct view *v, const unsigned char *sig, const unsigned char *m)
{
    uint32_t idx[K], len[K];
    fields(idx, len, m);
    for (unsigned i = 0; i < K; i++) {
        unsigned r = (i * LEAVES + idx[i]) & 255u;
        if (!v->have[r] || len[i] < v->minpos[r]) {
            if (!v->have[r]) v->seen++;
            v->have[r] = 1;
            v->minpos[r] = len[i];
            memcpy(v->node[r], sig + i * NODE_STRIDE, SPX_N);
        }
    }
}

/* Chain steps from..to (inclusive) under the FORC chain address of chain r. */
static void advance(unsigned char *x, unsigned r, uint32_t from, uint32_t to,
                    const unsigned char *pub_seed, const uint32_t fors_addr[8])
{
    uint32_t addr[8] = {0};
    copy_keypair_addr(addr, fors_addr);
    set_type(addr, SPX_ADDR_TYPE_FORSCHAIN);
    set_chain_addr(addr, r);
    for (uint32_t s = from; s <= to; s++) {
        set_hash_addr(addr, s);
        thash(x, x, 1, pub_seed, addr);
    }
}

static unsigned char lev[2][LEAVES * SPX_N];

/* Rebuild every root and assemble a FORC signature on digest m. Missing chains
 * get a placeholder leaf.  Returns the rebuilt FORC public key in pk. */
static void rebuild_and_sign(unsigned char *pk, unsigned char *sig, const unsigned char *m,
                             const struct view *v, const unsigned char *pub_seed,
                             const uint32_t fors_addr[8])
{
    static unsigned char leaf[256][SPX_N];
    unsigned char roots[K * SPX_N];
    uint32_t idx[K], len[K], taddr[8] = {0}, pkaddr[8] = {0};

    for (unsigned r = 0; r < 256; r++) {
        if (v->have[r]) {
            memcpy(leaf[r], v->node[r], SPX_N);
            advance(leaf[r], r, v->minpos[r] + 1, W, pub_seed, fors_addr);
        } else {
            memset(leaf[r], 0, SPX_N);
        }
    }
    fields(idx, len, m);
    copy_keypair_addr(taddr, fors_addr);
    set_type(taddr, SPX_ADDR_TYPE_FORSTREE);
    for (unsigned i = 0; i < K; i++) {
        uint32_t off = i * LEAVES;
        unsigned r = (off + idx[i]) & 255u;
        unsigned char *out = sig + i * NODE_STRIDE;
        memcpy(out, v->node[r], SPX_N);          /* chain node at length L_i */
        if (v->have[r] && len[i] > v->minpos[r])
            advance(out, r, v->minpos[r] + 1, len[i], pub_seed, fors_addr);
        for (uint32_t j = 0; j < LEAVES; j++)
            memcpy(lev[0] + j * SPX_N, leaf[(off + j) & 255u], SPX_N);
        for (unsigned t = 0; t < A; t++) {
            unsigned char *cur = lev[t & 1], *up = lev[(t + 1) & 1];
            uint32_t sib = (idx[i] >> t) ^ 1u;
            memcpy(out + (1 + t) * SPX_N, cur + sib * SPX_N, SPX_N);
            set_tree_height(taddr, t + 1);
            for (uint32_t x = 0; x < (LEAVES >> (t + 1)); x++) {
                set_tree_index(taddr, x + (off >> (t + 1)));
                thash(up + x * SPX_N, cur + 2 * x * SPX_N, 2, pub_seed, taddr);
            }
        }
        memcpy(roots + i * SPX_N, lev[A & 1], SPX_N);
    }
    copy_keypair_addr(pkaddr, fors_addr);
    set_type(pkaddr, SPX_ADDR_TYPE_FORSPK);
    thash(pk, roots, K, pub_seed, pkaddr);
}

/* Draw fresh digests until one is signable from the view; returns draws. */
static long fresh_digest(unsigned char *m, const struct view *v)
{
    uint32_t idx[K], len[K];
    for (long d = 1;; d++) {
        int ok = 1;
        fill(m, SPX_FORS_MSG_BYTES);
        fields(idx, len, m);
        for (unsigned i = 0; i < K && ok; i++) {
            unsigned r = (i * LEAVES + idx[i]) & 255u;
            ok = v->have[r] && len[i] >= v->minpos[r];
        }
        if (ok) return d;
    }
}

int main(int argc, char **argv)
{
    unsigned keys = argc > 1 ? (unsigned)atoi(argv[1]) : 1;
    unsigned char sk_seed[SPX_N], pub_seed[SPX_N];
    unsigned char pk_true[SPX_N], pk_chk[SPX_N], pk_reb[SPX_N], pk_ver[SPX_N];
    static unsigned char sig[SPX_FORS_BYTES], fsig[SPX_FORS_BYTES];
    static unsigned char msgs[MAXSIG][SPX_FORS_MSG_BYTES];
    unsigned char m[SPX_FORS_MSG_BYTES];
    static struct view v, before;
    int fail = 0;

    for (unsigned key = 0; key < keys; key++) {
        uint32_t fors_addr[8] = {0};
        unsigned n = 0;
        rs = UINT64_C(0x5ce0d2a1f00d0000) + key;
        fill(sk_seed, SPX_N);
        fill(pub_seed, SPX_N);
        initialize_hash_function(pub_seed, sk_seed);
        set_layer_addr(fors_addr, 0);
        set_tree_addr(fors_addr, next64() & ((UINT64_C(1) << 40) - 1));
        set_keypair_addr(fors_addr, (uint32_t)next64() & 7u);
        memset(&v, 0, sizeof v);

        /* Signer: FORC signatures at this instance until all 256 chains are seen. */
        while (v.seen < 256 && n < MAXSIG) {
            fill(msgs[n], SPX_FORS_MSG_BYTES);
            fors_sign(sig, pk_true, msgs[n], sk_seed, pub_seed, fors_addr);
            fors_pk_from_sig(pk_chk, sig, msgs[n], pub_seed, fors_addr);
            if (memcmp(pk_chk, pk_true, SPX_N) != 0) { puts("honest FORC signature does not verify"); return 2; }
            before = v;
            observe(&v, sig, msgs[n]);
            n++;
        }
        if (v.seen < 256) { puts("coverage not reached"); return 2; }

        /* Attacker: rebuild the key and sign a fresh digest. */
        long draws;
        int fresh;
        do {
            draws = fresh_digest(m, &v);
            fresh = 1;
            for (unsigned s = 0; s < n; s++)
                if (memcmp(m, msgs[s], SPX_FORS_MSG_BYTES) == 0) fresh = 0;
        } while (!fresh);
        rebuild_and_sign(pk_reb, fsig, m, &v, pub_seed, fors_addr);
        fors_pk_from_sig(pk_ver, fsig, m, pub_seed, fors_addr);
        int key_ok = memcmp(pk_reb, pk_true, SPX_N) == 0;
        int forge_ok = memcmp(pk_ver, pk_true, SPX_N) == 0;

        /* Control: one signature short of full coverage. */
        (void)fresh_digest(m, &before);
        rebuild_and_sign(pk_reb, fsig, m, &before, pub_seed, fors_addr);
        fors_pk_from_sig(pk_ver, fsig, m, pub_seed, fors_addr);
        int ctl_key = memcmp(pk_reb, pk_true, SPX_N) == 0;
        int ctl_forge = memcmp(pk_ver, pk_true, SPX_N) == 0;

        printf("key %u: %u signatures at one instance showed all 256 chains; rebuilt FORC key %s; "
               "fresh digest after %ld draw(s) %s by fors_pk_from_sig; "
               "control with %u signatures (%d chains): key %s, forgery %s\n",
               key, n, key_ok ? "matches" : "DIFFERS", draws, forge_ok ? "ACCEPTED" : "rejected",
               n - 1, before.seen, ctl_key ? "MATCHES" : "differs", ctl_forge ? "ACCEPTED" : "rejected");
        if (!key_ok || !forge_ok || ctl_key || ctl_forge) fail = 1;
    }
    return fail;
}
