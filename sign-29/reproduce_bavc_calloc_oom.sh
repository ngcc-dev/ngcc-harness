#!/bin/sh
# sign-29-13 (GitHub #344): Tins CommitPoly and bavc_rec ignore calloc/malloc
# failures, returning success with uninitialized stack residue in invalid
# signatures.
#
# Checks all 9 submitted Tins trees in source (working from both ngcc1 and
# ngcc-harness layouts), builds Reference Tins256 in a temporary directory
# with -Wl,--wrap=calloc, and confirms:
#   - unfaulted honest control signs (0) and verifies (0) while mutated msg
#     rejects (1);
#   - CommitPoly seeds calloc OOM and seed_expander calloc OOM return 0 from
#     sig_sign with 0/1584 nonzero p_mid, 0xA5 stack residue in aux, 0 witness
#     bytes leaked (including unpainted right after sig_keygen), and unfaulted
#     sig_verify rejects (1);
#   - bavc_rec tree and coms calloc OOM in sig_verify reject honest, wrong-msg
#     and crafted signatures (1).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-29-13
CC=${CC:-gcc}

for t in "$CC" grep; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done
fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }

# ngcc-harness keeps Reference under sign-29/Implementations and all tiers under sign-29/tins/Implementations
tree() {
    for r in sign-29/Implementations sign-29/tins/Implementations; do
        [ -d "$r/$1" ] && { echo "$r/$1"; return 0; }
    done
    return 1
}

# 1. Source verification across all 9 trees
n=0
for t in Reference_Implementation/Tins128 Reference_Implementation/Tins256 Reference_Implementation/Tins512 \
         Optimized_Implementation/Tins128_opt Optimized_Implementation/Tins256_opt Optimized_Implementation/Tins512_opt \
         Additional_Implementation/Tins128_add Additional_Implementation/Tins256_add Additional_Implementation/Tins512_add; do
    d=$(tree "$t") || fail "$t not found"
    bc="$d/bavc_commit.c"
    sig=$(ls "$d"/SIG_TINS*.c) || fail "$d/SIG_TINS*.c not found"
    grep -qF 'void CommitPoly(' "$bc" || fail "$bc: CommitPoly signature changed"
    grep -qF 'void bavc_rec(' "$bc" || fail "$bc: bavc_rec signature changed"
    grep -qF 'if (!seeds) return;' "$bc" || fail "$bc: CommitPoly seeds early return missing"
    grep -qF 'if (!seed_expander)' "$bc" || fail "$bc: CommitPoly seed_expander early return missing"
    grep -qF 'if (!tree) return;' "$bc" || fail "$bc: bavc_rec tree early return missing"
    grep -qF 'if (!coms)' "$bc" || fail "$bc: bavc_rec coms early return missing"
    grep -qF 'CommitPoly(salt, rseed, tree, comms, alpha, beta, aux, base, delta, h_sh);' "$sig" || fail "$sig: CommitPoly call changed"
    case "$t" in
        *Tins512*)
            grep -qF 'unsigned char *msg1 = malloc(N_LEAVES * COMMIT_SIZE + 1);' "$bc" || fail "$bc: Tins512 msg1 malloc missing"
            ;;
    esac
    n=$((n + 1))
done
[ "$n" = 9 ] || fail "expected 9 Tins trees, checked $n"
echo "  source: all 9 Tins trees have void CommitPoly/bavc_rec silent OOM returns (plus Tins512 bavc_commit msg1)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

# 2. Write Tins256 OOM driver
cat > "$tmp/tins_oom.c" <<'EOF'
#include "SIG_TINS256.h"
#include "bavc_commit.h"
#include "drng.h"
#include "params.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

DRNG_ctx drng_algorithm;

static int fail_mode = 0;
/* 0=off, 1=CommitPoly seeds (TAU x N*NODE_SIZE = 3145728),
   2=CommitPoly seed_expander (TAU x N*sizeof(DRNG_ctx) = 16220160),
   3=bavc_rec tree ((2*N_LEAVES-1) x NODE_SIZE = 6291424),
   4=bavc_rec coms (TAU x N*COMMIT_SIZE = 6291456) */
static int oom_hits = 0;

void *__real_calloc(size_t nmemb, size_t size);

void *__wrap_calloc(size_t nmemb, size_t size) {
    if (fail_mode == 1 && nmemb == TAU && size == sizeof(node[N])) {
        oom_hits++;
        return NULL;
    }
    if (fail_mode == 2 && nmemb == TAU && size == sizeof(DRNG_ctx[N])) {
        oom_hits++;
        return NULL;
    }
    if (fail_mode == 3 && nmemb == (size_t)(2 * N_LEAVES - 1) && size == sizeof(node)) {
        oom_hits++;
        return NULL;
    }
    if (fail_mode == 4 && nmemb == TAU && size == sizeof(commitment[N])) {
        oom_hits++;
        return NULL;
    }
    return __real_calloc(nmemb, size);
}

__attribute__((noinline))
static void paint_stack(unsigned char val) {
    volatile unsigned char buf[262144];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = val;
}

static void seed_drng(unsigned char tag) {
    unsigned char seed[SEEDLEN];
    for (size_t i = 0; i < SEEDLEN; i++) seed[i] = (unsigned char)(tag + i * 7u);
    init_random_number(&drng_algorithm, seed, SEEDLEN);
}

/* Reconstruct true (alpha, beta) from sk using the exact same loop as SIG_TINS256.c */
static void derive_witness(const unsigned char *sk, unsigned char alpha[N_TUPLE_SIZE],
                           unsigned char beta[N_TUPLE_SIZE]) {
    DRNG_ctx sk_exp, pk_exp;
    init_random_number(&pk_exp, sk + SK_SEEDLEN, PK_SEEDLEN);
    init_random_number(&sk_exp, sk, SK_SEEDLEN);
    fe v[N_TUPLE], u[N_TUPLE];
    memset(v, 0, sizeof(v));
    memset(u, 0, sizeof(u));
    unsigned char u_buf[(N_TUPLE * K + 7) / 8], v_buf[((N_TUPLE - 1) * K + 7) / 8];
    get_random_number(&pk_exp, u_buf, N_TUPLE * K);
    get_random_number(&pk_exp, v_buf, (N_TUPLE - 1) * K);
    fe_decompress(u_buf, u, N_TUPLE);
    fe_decompress(v_buf, v, N_TUPLE - 1);
    for (;;) {
        get_random_number(&sk_exp, alpha, N_TUPLE - 2);
        get_random_number(&sk_exp, beta, N_TUPLE - 2);
        fe tmp, sum[4];
        fe_f2_inner(u, alpha, N_TUPLE - 2, sum[3]);
        fe_add(sum[3], u[N_TUPLE - 2], sum[3]);
        if (deg(sum[3]) == -1) continue;
        fe_f2_inner(u, beta, N_TUPLE - 2, sum[0]);
        fe_add(sum[0], u[N_TUPLE - 1], sum[0]);
        fe_f2_inner(v, alpha, N_TUPLE - 2, sum[1]);
        fe_add(sum[1], v[N_TUPLE - 2], sum[1]);
        fe_f2_inner(v, beta, N_TUPLE - 2, sum[2]);
        fe_inv(sum[3], v[N_TUPLE - 1]);
        fe_mul(sum[0], sum[1], tmp);
        fe_mul(v[N_TUPLE - 1], tmp, v[N_TUPLE - 1]);
        fe_add(v[N_TUPLE - 1], sum[2], v[N_TUPLE - 1]);
        memset(tmp, 0, sizeof(fe));
        memset(sum, 0, sizeof(sum));
        for (int i = 0; i < N_TUPLE; i++) {
            fe_add(u[i], v[i], tmp);
            fe_or(sum[0], tmp, sum[0]);
            fe_or(sum[1], u[i], sum[1]);
            fe_or(sum[2], v[i], sum[2]);
        }
        if (deg(sum[0]) != -1 && deg(sum[1]) != -1 && deg(sum[2]) != -1) break;
    }
}

/* Search for exact 16-byte alpha or beta slice in signature buffer */
static int witness_slice_hits(const unsigned char *sn, size_t sn_len,
                              const unsigned char *alpha, const unsigned char *beta) {
    int hits = 0;
    for (size_t i = 0; i + 16 <= sn_len; i++) {
        if (memcmp(sn + i, alpha, 16) == 0 || memcmp(sn + i, beta, 16) == 0) hits++;
    }
    return hits;
}

static void inspect_sig(const char *tag, const unsigned char *sn, unsigned long long sn_len,
                        const unsigned char *alpha, const unsigned char *beta,
                        int *out_pmid_nz, int *out_aux_a5, int *out_wit_hits) {
    const int pmid_bytes = (TAU * K) / 8; /* 24 * 528 / 8 = 1584 */
    const int aux_bytes = ((N_TUPLE - 2) * TAU * 2 + 7) / 8; /* 1596 */
    const int pmid_off = (int)sn_len - aux_bytes - pmid_bytes;
    const int aux_off = (int)sn_len - aux_bytes;
    int pmid_nz = 0, aux_a5 = 0;
    for (int i = 0; i < pmid_bytes; i++) {
        if (sn[pmid_off + i] != 0) pmid_nz++;
    }
    for (int i = 0; i < aux_bytes; i++) {
        if (sn[aux_off + i] == 0xA5) aux_a5++;
    }
    int wh = witness_slice_hits(sn, (size_t)sn_len, alpha, beta);
    /* Also check decompressed aux[e] vs alpha, beta and count 0xA5 stack residue in decompressed aux */
    unsigned char aux[TAU][N_TUPLE_SIZE * 2];
    decompress_aux((unsigned char *)(sn + aux_off), aux, TAU);
    int eq_ab = 0, decomp_a5 = 0;
    for (int e = 0; e < TAU; e++) {
        if (memcmp(aux[e], alpha, N_TUPLE_SIZE - 1) == 0) eq_ab++;
        if (memcmp(aux[e] + N_TUPLE_SIZE, beta, N_TUPLE_SIZE - 1) == 0) eq_ab++;
        for (int j = 0; j < N_TUPLE_SIZE * 2; j++) {
            if (aux[e][j] == 0xA5) decomp_a5++;
        }
    }
    *out_pmid_nz = pmid_nz;
    *out_aux_a5 = aux_a5;
    *out_wit_hits = wh + eq_ab;
    printf("  %s: sn_len=%llu p_mid_nonzero=%d/%d aux_packed_0xA5=%d/%d aux_unpacked_0xA5=%d/%d witness_matches=%d\n",
           tag, sn_len, pmid_nz, pmid_bytes, aux_a5, aux_bytes, decomp_a5, TAU * N_TUPLE_SIZE * 2, wh + eq_ab);
}

int main(void) {
    unsigned long long pk_cap = sig_get_pk_len_bytes();
    unsigned long long sk_cap = sig_get_sk_len_bytes();
    unsigned long long sn_cap = sig_get_sn_len_bytes();
    unsigned char *pk = (unsigned char *)calloc(1, pk_cap);
    unsigned char *sk = (unsigned char *)calloc(1, sk_cap);
    unsigned char *sn_honest = (unsigned char *)calloc(1, sn_cap);
    unsigned char *sn_oom1 = (unsigned char *)calloc(1, sn_cap);
    unsigned char *sn_oom2 = (unsigned char *)calloc(1, sn_cap);
    unsigned char *sn_unp = (unsigned char *)calloc(1, sn_cap);
    unsigned char msg[] = "sign-29-13 Tins256 OOM test message";
    unsigned char bad[] = "sign-29-13 Tins256 wrong message";
    unsigned long long pkl = pk_cap, skl = sk_cap, snl = sn_cap;

    seed_drng(0x11);
    if (sig_keygen(pk, &pkl, sk, &skl) != 0) return 1;
    unsigned char alpha[N_TUPLE_SIZE], beta[N_TUPLE_SIZE];
    derive_witness(sk, alpha, beta);

    /* Unpainted OOM right after sig_keygen to verify no witness residue leaks */
    fail_mode = 1; oom_hits = 0;
    unsigned long long snl_unp = sn_cap;
    int rsg_unp = sig_sign(sk, skl, msg, sizeof(msg) - 1, sn_unp, &snl_unp);
    fail_mode = 0;
    int rv_unp = sig_verify(pk, pkl, sn_unp, snl_unp, msg, sizeof(msg) - 1);
    int p_nz, a_a5, w_hits;
    inspect_sig("CommitPoly_seeds_unpainted_post_kg", sn_unp, snl_unp, alpha, beta, &p_nz, &a_a5, &w_hits);
    printf("  unpainted_post_kg: rsg=%d oom_hits=%d unfaulted_verify=%d\n", rsg_unp, oom_hits, rv_unp);
    if (rsg_unp != 0 || oom_hits != 1 || rv_unp != 1 || p_nz != 0 || w_hits != 0) return 1;

    /* Unfaulted honest control */
    fail_mode = 0;
    int rsg_h = sig_sign(sk, skl, msg, sizeof(msg) - 1, sn_honest, &snl);
    int rv_h_ok = sig_verify(pk, pkl, sn_honest, snl, msg, sizeof(msg) - 1);
    int rv_h_bad = sig_verify(pk, pkl, sn_honest, snl, bad, sizeof(bad) - 1);
    printf("  control: rsg=%d verify_ok=%d verify_wrong_msg=%d\n", rsg_h, rv_h_ok, rv_h_bad);
    if (rsg_h != 0 || rv_h_ok != 0 || rv_h_bad != 1) return 1;

    /* CommitPoly seeds calloc OOM with 0xA5-painted stack */
    fail_mode = 1; oom_hits = 0;
    unsigned long long snl1 = sn_cap;
    paint_stack(0xA5);
    int rsg1 = sig_sign(sk, skl, msg, sizeof(msg) - 1, sn_oom1, &snl1);
    fail_mode = 0;
    int rv1 = sig_verify(pk, pkl, sn_oom1, snl1, msg, sizeof(msg) - 1);
    inspect_sig("CommitPoly_seeds_0xA5", sn_oom1, snl1, alpha, beta, &p_nz, &a_a5, &w_hits);
    printf("  CommitPoly_seeds_0xA5: rsg=%d oom_hits=%d unfaulted_verify=%d\n", rsg1, oom_hits, rv1);
    if (rsg1 != 0 || oom_hits != 1 || rv1 != 1 || p_nz != 0 || a_a5 == 0 || w_hits != 0) return 1;

    /* CommitPoly seed_expander calloc OOM with 0xA5-painted stack */
    fail_mode = 2; oom_hits = 0;
    unsigned long long snl2 = sn_cap;
    paint_stack(0xA5);
    int rsg2 = sig_sign(sk, skl, msg, sizeof(msg) - 1, sn_oom2, &snl2);
    fail_mode = 0;
    int rv2 = sig_verify(pk, pkl, sn_oom2, snl2, msg, sizeof(msg) - 1);
    inspect_sig("CommitPoly_seed_expander_0xA5", sn_oom2, snl2, alpha, beta, &p_nz, &a_a5, &w_hits);
    printf("  CommitPoly_seed_expander_0xA5: rsg=%d oom_hits=%d unfaulted_verify=%d\n", rsg2, oom_hits, rv2);
    if (rsg2 != 0 || oom_hits != 1 || rv2 != 1 || p_nz != 0 || a_a5 == 0 || w_hits != 0) return 1;

    /* bavc_rec OOM (tree and coms) in sig_verify: must reject honest, wrong-msg, and crafted sigs */
    for (int fm = 3; fm <= 4; fm++) {
        fail_mode = fm; oom_hits = 0;
        int vh = sig_verify(pk, pkl, sn_honest, snl, msg, sizeof(msg) - 1);
        int vw = sig_verify(pk, pkl, sn_honest, snl, bad, sizeof(bad) - 1);
        int vc = sig_verify(pk, pkl, sn_oom1, snl1, msg, sizeof(msg) - 1);
        fail_mode = 0;
        printf("  bavc_rec_oom(mode=%d): oom_hits=%d honest=%d wrong_msg=%d crafted=%d\n",
               fm, oom_hits, vh, vw, vc);
        if (oom_hits != 3 || vh != 1 || vw != 1 || vc != 1) return 1;
    }

    free(pk); free(sk); free(sn_honest); free(sn_oom1); free(sn_oom2); free(sn_unp);
    return 0;
}
EOF

# 3. Compile and run Tins256 Reference
D256=$(tree Reference_Implementation/Tins256) || fail "Reference_Implementation/Tins256 not found"
"$CC" -O2 -w -I"$D256" -o "$tmp/tins_oom" "$tmp/tins_oom.c" \
    "$D256/SIG_TINS256.c" "$D256/bavc_commit.c" "$D256/ff_arith.c" "$D256/auxfunc.c" "$D256/drng.c" \
    -Wl,--wrap=calloc -lm >"$tmp/build.log" 2>&1 || { cat "$tmp/build.log"; fail "Tins256 build failed"; }

"$tmp/tins_oom" || fail "Tins256 OOM driver failed"
echo "ATTACK $ID Tins CommitPoly/bavc_rec calloc OOM CONFIRMED: sig_sign returns 0 with 0xA5 stack residue in aux, 0/1584 nonzero p_mid, 0 witness bytes leaked, and unfaulted sig_verify rejects (1); bavc_rec OOM only rejects"
exit 0
