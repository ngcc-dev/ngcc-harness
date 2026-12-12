/* sign-10 witness: Facto-DSA hash targets are projective.
 *
 * The public map P is a system of homogeneous cubic forms, so P(l*z) = l^3*P(z), and
 * l -> l^3 is a bijection of F_q^* because 3 does not divide q - 1 = 65518.  A signature z
 * on a message whose target is h therefore yields, as z' = c^(1/3)*z, a signature on any
 * message whose target is c*h.
 *
 * The file includes the unmodified submitted SIG_AlgorithmInstance.c (path in FACTO_SRC)
 * and calls its own sig_keygen, sig_sign, sig_verify, xof_field and eval_public_key.
 *
 *   scale <seed>      submitted parameter set: one honest signature, then 64 scalings
 *                     P(c^(1/3) z) == c*h checked with the verifier's eval_public_key.
 *                     Prints: S <ok> <tried> <cube_collisions> <same_msg_rejects>
 *                             <random_vector_hits> <honest_rc> <tampered_rc>
 *   collide <seed> <k> build with a reduced FACTO_N/FACTO_M (forced header, see the .sh):
 *                     hash k messages, match targets up to a scalar, sign one message of a
 *                     matched pair, scale, and verify the scaled signature on the other.
 *                     Prints: C <n> <m> <k> <proj_pairs> <equal_pairs> <a> <b> <c> <rc_forged>
 *                             <rc_unscaled_on_b> <rc_scaled_on_a> <rc_honest_a>
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include FACTO_SRC

#if !defined(FACTODSA_SO_BUILD)
DRNG_ctx drng_algorithm;
#endif

#define INV3 43679u /* 3 * 43679 = 2 * 65518 + 1 */

static void seed_drbg(uint64_t v)
{
    unsigned char s[64];
    for (int i = 0; i < 64; i++) s[i] = (unsigned char)((v >> (8 * (i & 7))) ^ (uint64_t)(7 * i + 1));
    init_random_number(&drng_algorithm, s, sizeof s);
}

static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint32_t rnd32(void)
{
    rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17;
    return (uint32_t)(rng_state >> 16);
}

static fe_t scal(fe_t a, fe_t b) { return (fe_t)(((uint32_t)a * b) % P); }

static int do_scale(uint64_t sd)
{
    static unsigned char pk[PK_BYTES], sk[SK_BYTES], sn[SN_BYTES], sn2[SN_BYTES];
    static unsigned char seen[P];
    unsigned long long pl, sl, nl;
    unsigned char msg[] = "sign-10 projective target: honest message A";
    fe_t z[FACTO_V], z2[FACTO_V], h[FACTO_M], pz[FACTO_M];
    unsigned char pkh[FACTO_PKH_BYTES];
    int ok = 0, tried = 0, coll = 0, same_rej = 0, rnd_hit = 0;

    seed_drbg(sd);
    rng_state ^= sd * 0x100000001b3ull;
    if (sig_keygen(pk, &pl, sk, &sl) != 0) { puts("E keygen failed"); return 2; }
    if (sig_sign(sk, sl, msg, sizeof msg - 1, sn, &nl) != 0) { puts("E sign failed"); return 2; }
    int honest = sig_verify(pk, pl, sn, nl, msg, sizeof msg - 1);
    if (load_fe_vec(z, sn, FACTO_V) != 0) { puts("E decode failed"); return 2; }
    sm3_digest(pk, pl, pkh);
    if (xof_field(pkh, msg, sizeof msg - 1, h) != 0) { puts("E hash failed"); return 2; }

    /* l -> l^3 on F_q^*: count repeated cubes, and check that c^INV3 is a cube root */
    for (uint32_t l = 1; l < P; l++) {
        fe_t c3 = scal(scal((fe_t)l, (fe_t)l), (fe_t)l);
        if (seen[c3]++) coll++;
        if (f_pow(c3, INV3) != (fe_t)l) coll++;
    }

    /* 64 target scalars c (c = 2 first, the rest random, never 1) */
    for (int t = 0; t < 64; t++) {
        fe_t c = t == 0 ? 2 : (fe_t)(2 + rnd32() % (P - 2));
        fe_t lam = f_pow(c, INV3);
        int eq = 1;
        for (int i = 0; i < FACTO_V; i++) z2[i] = scal(lam, z[i]);
        if (eval_public_key(pk, z2, pz) != 0) { puts("E eval failed"); return 2; }
        for (int i = 0; i < FACTO_M; i++) if (pz[i] != scal(c, h[i])) eq = 0;
        ok += eq;
        tried++;
        /* the scaled vector is not a second signature on the same message */
        store_fe_vec(sn2, z2, FACTO_V);
        if (sig_verify(pk, pl, sn2, nl, msg, sizeof msg - 1) != 0) same_rej++;
    }

    /* control: random vectors do not meet the target */
    for (int t = 0; t < 16; t++) {
        int eq = 1;
        for (int i = 0; i < FACTO_V; i++) z2[i] = (fe_t)(rnd32() % P);
        eval_public_key(pk, z2, pz);
        for (int i = 0; i < FACTO_M; i++) if (pz[i] != h[i]) eq = 0;
        rnd_hit += eq;
    }
    sn[0] ^= 1;
    int tampered = sig_verify(pk, pl, sn, nl, msg, sizeof msg - 1);
    printf("S %d %d %d %d %d %d %d\n", ok, tried, coll, same_rej, rnd_hit, honest, tampered);
    return 0;
}

typedef struct { uint64_t pkey, ekey; uint32_t idx; } ent_t;

static int cmp_ent(const void *a, const void *b)
{
    const ent_t *x = a, *y = b;
    if (x->pkey != y->pkey) return x->pkey < y->pkey ? -1 : 1;
    return (x->idx > y->idx) - (x->idx < y->idx);
}

static void make_msg(unsigned char *buf, uint32_t i)
{
    memcpy(buf, "sign-10 projective collision #", 30);
    for (int k = 0; k < 4; k++) buf[30 + k] = (unsigned char)(i >> (24 - 8 * k));
}

static int do_collide(uint64_t sd, uint32_t k)
{
#if FACTO_M > 4
    (void)sd; (void)k;
    puts("E collide needs FACTO_M <= 4");
    return 2;
#else
    static unsigned char pk[PK_BYTES], sk[SK_BYTES], sn[SN_BYTES], sn2[SN_BYTES];
    unsigned long long pl, sl, nl;
    unsigned char pkh[FACTO_PKH_BYTES], ma[34], mb[34];
    fe_t h[FACTO_M], ha[FACTO_M], hb[FACTO_M], z[FACTO_V];
    ent_t *e = malloc(sizeof *e * (size_t)k);
    uint32_t proj = 0, equal = 0, a = 0, b = 0, found = 0, pa[64], pb[64];

    if (!e) { puts("E malloc"); return 2; }
    seed_drbg(sd);
    if (sig_keygen(pk, &pl, sk, &sl) != 0) { puts("E keygen failed"); return 2; }
    sm3_digest(pk, pl, pkh);
    for (uint32_t i = 0; i < k; i++) {
        unsigned char buf[34];
        make_msg(buf, i);
        if (xof_field(pkh, buf, sizeof buf, h) != 0) { puts("E hash failed"); return 2; }
        int j = 0;
        while (j < FACTO_M && h[j] == 0) j++;
        uint64_t pkey = (uint64_t)j << 60, ekey = 0;
        if (j < FACTO_M) {
            fe_t inv = f_inv(h[j]);
            for (int r = j + 1; r < FACTO_M; r++) pkey |= (uint64_t)scal(h[r], inv) << (16 * (r - j - 1));
        }
        for (int r = 0; r < FACTO_M; r++) ekey |= (uint64_t)h[r] << (16 * r);
        e[i].pkey = pkey; e[i].ekey = ekey; e[i].idx = i;
    }
    qsort(e, k, sizeof *e, cmp_ent);
    for (uint32_t i = 0; i + 1 < k; i++) {
        for (uint32_t t = i + 1; t < k && e[t].pkey == e[i].pkey; t++) {
            proj++;
            if (e[t].ekey == e[i].ekey) equal++;
            else if (found < 64) { pa[found] = e[i].idx; pb[found] = e[t].idx; found++; }
        }
    }
    free(e);
    if (!found) { printf("C %d %d %u %u %u - - - - - - -\n", FACTO_N, FACTO_M, k, proj, equal); return 0; }

    /* ask the signer for one message of a matched pair (either one; the next pair if
       the reduced signer fails on both) */
    int rc_honest = -9;
    for (uint32_t f = 0; f < found && rc_honest != 0; f++) {
        for (int attempt = 0; attempt < 2; attempt++) {
            a = attempt ? pb[f] : pa[f];
            b = attempt ? pa[f] : pb[f];
            make_msg(ma, a);
            rc_honest = sig_sign(sk, sl, ma, sizeof ma, sn, &nl);
            if (rc_honest == 0) break;
        }
    }
    if (rc_honest != 0) { printf("C %d %d %u %u %u - - - - - - signfail\n", FACTO_N, FACTO_M, k, proj, equal); return 0; }
    make_msg(ma, a);
    make_msg(mb, b);
    rc_honest = sig_verify(pk, pl, sn, nl, ma, sizeof ma);
    xof_field(pkh, ma, sizeof ma, ha);
    xof_field(pkh, mb, sizeof mb, hb);
    int j = 0;
    while (ha[j] == 0) j++;
    fe_t c = scal(hb[j], f_inv(ha[j]));
    for (int r = 0; r < FACTO_M; r++) if (hb[r] != scal(c, ha[r])) { puts("E not proportional"); return 2; }
    /* the forger's only work: multiply the signature by c^(1/3) */
    load_fe_vec(z, sn, FACTO_V);
    fe_t lam = f_pow(c, INV3);
    for (int i = 0; i < FACTO_V; i++) z[i] = scal(lam, z[i]);
    store_fe_vec(sn2, z, FACTO_V);
    int rc_forged = sig_verify(pk, pl, sn2, nl, mb, sizeof mb);
    int rc_unscaled = sig_verify(pk, pl, sn, nl, mb, sizeof mb);
    int rc_scaled_a = sig_verify(pk, pl, sn2, nl, ma, sizeof ma);
    printf("C %d %d %u %u %u %u %u %u %d %d %d %d\n", FACTO_N, FACTO_M, k, proj, equal, a, b, (unsigned)c, rc_forged, rc_unscaled,
           rc_scaled_a, rc_honest);
    return 0;
#endif
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "scale") == 0) return do_scale(strtoull(argv[2], 0, 10));
    if (argc >= 4 && strcmp(argv[1], "collide") == 0)
        return do_collide(strtoull(argv[2], 0, 10), (uint32_t)strtoul(argv[3], 0, 10));
    puts("E usage: scale <seed> | collide <seed> <k>");
    return 2;
}
