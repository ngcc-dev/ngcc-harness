#!/usr/bin/env sh
# NOTE: kem-10-9 was withdrawn on 2026-12-22 because Algorithm 4 defines an
# abstract seeded matrix draw without fixing a seedexpander byte-consumption
# order; this archived script is retained for traceability only.
#
# kem-10-9: cmultiurag_pke_encrypt() in C-Multi-UR-AG samples (E, R1, R2)
# instead of Algorithm 4's tuple order [R1; E; R2] (and its own line-157
# comment) on the shared seedexpander.
#
# Checks:
#   A. Source verification and 6-tree byte-identity of src/cmultiurag.c,
#      src/kem.c, drng.c, auxfunc.c, and lib/random_source/random_source.c
#      across {Reference,Optimized}_Implementation/CMultiURAG-{128,256,512},
#      confirming the "Generate [R1; E; R2]" comment (src/cmultiurag.c:157)
#      contradicted by the (E, R1, R2) sampling calls (:160-162).
#   B. Dynamic verification (5 deterministic trials per build):
#        - Default fast mode (<12 s): CMultiURAG-128 Ref & Opt, CMultiURAG-256
#          Ref & Opt, and CMultiURAG-512 Opt (5/6 trees = 25 trials when
#          AVX2+PCLMUL are available; 128+256 Ref = 10 trials otherwise).
#        - Set NGCC_LONG=1 to also run CMultiURAG-512 Ref (all 6/6 trees =
#          30 trials, including 512 Ref == Opt digest verification).
#        - Baseline unmodified cmultiurag_keygen / cmultiurag_encaps /
#          cmultiurag_decaps round-trip: 100% shared-secret match.
#        - Control (code's (E, R1, R2) order): 100% byte-identical (U, V) to
#          unmodified cmultiurag_pke_encrypt, 100% cmultiurag_pke_decrypt
#          recovery of m, and 100% cmultiurag_decaps acceptance (exact K).
#        - Algorithm 4 order [R1; E; R2]: 100% different U and V from
#          cmultiurag_pke_encrypt, 100% clean cmultiurag_pke_decrypt recovery
#          of exact m, yet 0% cmultiurag_decaps shared-secret match (100%
#          implicit-rejection key K_bar).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-10-9
CC=${CC:-gcc}
IMPL="$ROOT/kem-10/Implementations"
TRIALS=5
LONG=${NGCC_LONG:-0}

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }
command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
for t in cmp grep sed; do
    command -v "$t" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$t"; exit 77; }
done
[ -d "$IMPL/Reference_Implementation/CMultiURAG-128" ] || { printf 'SKIP %s: sources missing\n' "$ID"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem10_9.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- A. Source check & 6-tree byte-identity ---
R128="$IMPL/Reference_Implementation/CMultiURAG-128"
REF_CM="$R128/src/cmultiurag.c"
REF_KEM="$R128/src/kem.c"
[ -f "$REF_CM" ] && [ -f "$REF_KEM" ] || bad "missing CMultiURAG-128 Reference sources"

n_trees=0
for kind in Reference_Implementation Optimized_Implementation; do
    for lvl in 128 256 512; do
        d="$IMPL/$kind/CMultiURAG-$lvl"
        for f in src/cmultiurag.c src/kem.c drng.c auxfunc.c lib/random_source/random_source.c; do
            [ -f "$d/$f" ] || bad "missing $f in $d"
            cmp -s "$R128/$f" "$d/$f" || bad "$f differs in $d"
        done
        n_trees=$((n_trees + 1))
    done
done

line157=$(sed -n '157p' "$REF_CM")
line159=$(sed -n '159p' "$REF_CM")
line160=$(sed -n '160p' "$REF_CM")
line161=$(sed -n '161p' "$REF_CM")
line162=$(sed -n '162p' "$REF_CM")

printf '%s\n' "$line157" | grep -Fq 'Generate [R1; E; R2] from S_{w2}' &&
    printf '%s\n' "$line159" | grep -Fq 'rbc_vspace_set_random_full_rank(&seedexpander, support_2, CMULTIURAG_PARAM_W2);' &&
    printf '%s\n' "$line160" | grep -Fq 'rbc_mat_set_random_from_support(&seedexpander, E, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2, support_2, CMULTIURAG_PARAM_W2, 1);' &&
    printf '%s\n' "$line161" | grep -Fq 'rbc_mat_set_random_from_support(&seedexpander, R1, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N2, support_2, CMULTIURAG_PARAM_W2, 1);' &&
    printf '%s\n' "$line162" | grep -Fq 'rbc_mat_set_random_from_support(&seedexpander, R2, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N2, support_2, CMULTIURAG_PARAM_W2, 1);' &&
    [ "$(grep -c 'cmultiurag_pke_encrypt(' "$REF_KEM")" -eq 2 ] ||
    bad "unexpected src/cmultiurag.c:157-162 or src/kem.c lines"

printf 'A. source: verified byte-identical src/cmultiurag.c and src/kem.c across %d/6 trees; src/cmultiurag.c:157 says "Generate [R1; E; R2]" while :160-162 sample (E, R1, R2)\n' "$n_trees"

# --- B. Dynamic verification ---
cat > "$tmp/harness.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cmultiurag.h"
#include "parameters.h"
#include "parsing.h"
#include "rbc_vspace.h"
#include "rbc_mat.h"
#include "augmented_gabidulin.h"
#include "random_source.h"
#include "auxfunc.h"
#include "drng.h"

extern int cmultiurag_keygen(uint8_t *pk, uint8_t *sk);
extern int cmultiurag_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
extern int cmultiurag_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

DRNG_ctx drng_algorithm;

static uint64_t fnv1a_update(uint64_t h, const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)buf[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void pke_encrypt_ordered(rbc_mat U, rbc_mat V, const rbc_vec m,
                                const uint8_t *theta, const uint8_t *pk,
                                int alg4_order) {
    random_source seedexpander;
    random_source_init(&seedexpander, RANDOM_SOURCE_SEEDEXP);

    rbc_vec g, mG;
    rbc_mat H, S, H_T, S_T, R1, R2, E, tmp;
    rbc_vspace support_2;
    rbc_augmented_gabidulin code;

    rbc_vec_init(&g, CMULTIURAG_PARAM_N1 * CMULTIURAG_PARAM_N2);
    rbc_vec_init(&mG, CMULTIURAG_PARAM_N1 * CMULTIURAG_PARAM_N2);
    rbc_mat_init(&H, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N);
    rbc_mat_init(&H_T, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N);
    rbc_mat_init(&S, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N1);
    rbc_mat_init(&S_T, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N);

    rbc_vspace_init(&support_2, CMULTIURAG_PARAM_W2);
    rbc_mat_init(&R1, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N2);
    rbc_mat_init(&R2, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N2);
    rbc_mat_init(&E, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2);
    rbc_mat_init(&tmp, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2);

    random_source_seed_with_len(&seedexpander, theta, SHA512_BYTES);
    cmultiurag_public_key_from_string(g, H, S, pk);

    rbc_vspace_set_random_full_rank(&seedexpander, support_2, CMULTIURAG_PARAM_W2);
    if (!alg4_order) {
        /* Implementation control order: (E, R1, R2) */
        rbc_mat_set_random_from_support(&seedexpander, E,  CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2, support_2, CMULTIURAG_PARAM_W2, 1);
        rbc_mat_set_random_from_support(&seedexpander, R1, CMULTIURAG_PARAM_N,  CMULTIURAG_PARAM_N2, support_2, CMULTIURAG_PARAM_W2, 1);
        rbc_mat_set_random_from_support(&seedexpander, R2, CMULTIURAG_PARAM_N,  CMULTIURAG_PARAM_N2, support_2, CMULTIURAG_PARAM_W2, 1);
    } else {
        /* Algorithm 4 specification order: [R1; E; R2] */
        rbc_mat_set_random_from_support(&seedexpander, R1, CMULTIURAG_PARAM_N,  CMULTIURAG_PARAM_N2, support_2, CMULTIURAG_PARAM_W2, 1);
        rbc_mat_set_random_from_support(&seedexpander, E,  CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2, support_2, CMULTIURAG_PARAM_W2, 1);
        rbc_mat_set_random_from_support(&seedexpander, R2, CMULTIURAG_PARAM_N,  CMULTIURAG_PARAM_N2, support_2, CMULTIURAG_PARAM_W2, 1);
    }

    rbc_mat_trans(H_T, H, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N);
    rbc_mat_mul(U, H_T, R2, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N2);
    rbc_mat_add(U, U, R1, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N2);

    rbc_augmented_gabidulin_init(&code, g, CMULTIURAG_PARAM_K, CMULTIURAG_PARAM_N1 * CMULTIURAG_PARAM_N2);
    rbc_augmented_gabidulin_encode(mG, code, m);
    rbc_mat_fold(V, mG, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2);

    rbc_mat_trans(S_T, S, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N1);
    rbc_mat_mul(tmp, S_T, R2, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N2);
    rbc_mat_add(tmp, tmp, E, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2);
    rbc_mat_add(V, V, tmp, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2);

    rbc_vec_clear(g);
    rbc_vec_clear(mG);
    rbc_mat_clear(H);
    rbc_mat_clear(H_T);
    rbc_mat_clear(S);
    rbc_mat_clear(S_T);
    rbc_vspace_clear(support_2);
    rbc_mat_clear(R1);
    rbc_mat_clear(R2);
    rbc_mat_clear(E);
    rbc_mat_clear(tmp);
    random_source_clear(&seedexpander);
}

static void compute_H(uint8_t *out, const uint8_t *pk, const uint8_t *msg_bytes,
                      const rbc_mat U, const rbc_mat V, const uint8_t *salt) {
    static uint8_t H_in[CMULTIURAG_PUBLIC_KEY_BYTES + CMULTIURAG_VEC_K_BYTES +
                        CMULTIURAG_MAT_NN2_BYTES + CMULTIURAG_MAT_N1N2_BYTES +
                        CMULTIURAG_SALT_BYTES];
    memcpy(H_in, pk, CMULTIURAG_PUBLIC_KEY_BYTES);
    memcpy(H_in + CMULTIURAG_PUBLIC_KEY_BYTES, msg_bytes, CMULTIURAG_VEC_K_BYTES);
    rbc_mat_to_string(H_in + CMULTIURAG_PUBLIC_KEY_BYTES + CMULTIURAG_VEC_K_BYTES,
                      U, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N2);
    rbc_mat_to_string(H_in + CMULTIURAG_PUBLIC_KEY_BYTES + CMULTIURAG_VEC_K_BYTES + CMULTIURAG_MAT_NN2_BYTES,
                      V, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2);
    memcpy(H_in + CMULTIURAG_PUBLIC_KEY_BYTES + CMULTIURAG_VEC_K_BYTES +
           CMULTIURAG_MAT_NN2_BYTES + CMULTIURAG_MAT_N1N2_BYTES,
           salt, CMULTIURAG_SALT_BYTES);
    pseudohash(512, H_in,
               (CMULTIURAG_PUBLIC_KEY_BYTES + CMULTIURAG_VEC_K_BYTES +
                CMULTIURAG_MAT_NN2_BYTES + CMULTIURAG_MAT_N1N2_BYTES +
                CMULTIURAG_SALT_BYTES) * 8,
               out);
}

static int vec_equal(const rbc_vec a, const rbc_vec b, uint32_t size) {
    for (uint32_t i = 0; i < size; i++) {
        if (!rbc_elt_is_equal_to(a[i], b[i])) return 0;
    }
    uint8_t sa[CMULTIURAG_VEC_K_BYTES], sb[CMULTIURAG_VEC_K_BYTES];
    rbc_vec_to_string(sa, a, size);
    rbc_vec_to_string(sb, b, size);
    return memcmp(sa, sb, CMULTIURAG_VEC_K_BYTES) == 0;
}

int main(int argc, char **argv) {
    int trials = (argc > 1) ? atoi(argv[1]) : 5;
    if (trials <= 0) return 2;

    uint8_t seed[64];
    for (int i = 0; i < 64; i++) seed[i] = (uint8_t)(0x5Au ^ (unsigned)i);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 3;

    static uint8_t pk[CMULTIURAG_PUBLIC_KEY_BYTES];
    static uint8_t sk[CMULTIURAG_SECRET_KEY_BYTES];
    static uint8_t ct_base[CMULTIURAG_CIPHERTEXT_BYTES];
    static uint8_t ct_orig[CMULTIURAG_CIPHERTEXT_BYTES];
    static uint8_t ct_ctrl[CMULTIURAG_CIPHERTEXT_BYTES];
    static uint8_t ct_spec[CMULTIURAG_CIPHERTEXT_BYTES];
    static uint8_t G_in[CMULTIURAG_PUBLIC_KEY_BYTES + CMULTIURAG_VEC_K_BYTES + CMULTIURAG_SALT_BYTES];

    uint8_t ss_base[CMULTIURAG_SHARED_SECRET_BYTES], ss_base_dec[CMULTIURAG_SHARED_SECRET_BYTES];
    uint8_t K_ctrl[CMULTIURAG_SHARED_SECRET_BYTES], Kbar_ctrl[CMULTIURAG_SHARED_SECRET_BYTES], ss_ctrl[CMULTIURAG_SHARED_SECRET_BYTES];
    uint8_t K_spec[CMULTIURAG_SHARED_SECRET_BYTES], Kbar_spec[CMULTIURAG_SHARED_SECRET_BYTES], ss_spec[CMULTIURAG_SHARED_SECRET_BYTES];
    uint8_t theta[SHA512_BYTES];
    uint8_t sigma_bytes[CMULTIURAG_VEC_K_BYTES];

    rbc_vec m, m_dec, sigma;
    rbc_mat U_orig, V_orig, U_ctrl, V_ctrl, U_spec, V_spec;
    rbc_vec_init(&m, CMULTIURAG_PARAM_K);
    rbc_vec_init(&m_dec, CMULTIURAG_PARAM_K);
    rbc_vec_init(&sigma, CMULTIURAG_PARAM_K);
    rbc_mat_init(&U_orig, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N2);
    rbc_mat_init(&V_orig, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2);
    rbc_mat_init(&U_ctrl, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N2);
    rbc_mat_init(&V_ctrl, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2);
    rbc_mat_init(&U_spec, CMULTIURAG_PARAM_N, CMULTIURAG_PARAM_N2);
    rbc_mat_init(&V_spec, CMULTIURAG_PARAM_N1, CMULTIURAG_PARAM_N2);

    int base_ok = 0;
    int ctrl_ct_eq = 0, ctrl_pke_ok = 0, ctrl_ss_ok = 0;
    int spec_u_diff = 0, spec_v_diff = 0, spec_pke_ok = 0, spec_ss_ok = 0, spec_kbar_ok = 0;
    uint64_t digest = 14695981039346656037ULL;

    random_source prng;
    random_source_init(&prng, RANDOM_SOURCE_PRNG);

    for (int t = 0; t < trials; t++) {
        cmultiurag_keygen(pk, sk);

        /* Baseline unmodified encaps -> decaps */
        cmultiurag_encaps(ct_base, ss_base, pk);
        cmultiurag_decaps(ss_base_dec, ct_base, sk);
        if (memcmp(ss_base, ss_base_dec, CMULTIURAG_SHARED_SECRET_BYTES) == 0) base_ok++;

        /* Fresh (m, salt) -> theta = G(pk, m, salt) */
        uint8_t *m_str = &G_in[CMULTIURAG_PUBLIC_KEY_BYTES];
        uint8_t *salt  = &G_in[CMULTIURAG_PUBLIC_KEY_BYTES + CMULTIURAG_VEC_K_BYTES];
        rbc_vec_set_random(&prng, m, CMULTIURAG_PARAM_K);
        get_random_number(&drng_algorithm, salt, CMULTIURAG_SALT_BYTES * 8);
        memcpy(G_in, pk, CMULTIURAG_PUBLIC_KEY_BYTES);
        rbc_vec_to_string(m_str, m, CMULTIURAG_PARAM_K);
        pseudohash(512, G_in, (CMULTIURAG_PUBLIC_KEY_BYTES + CMULTIURAG_VEC_K_BYTES + CMULTIURAG_SALT_BYTES) * 8, theta);

        /* Extract sigma identically to cmultiurag_decaps */
        rbc_vec_from_string(sigma, CMULTIURAG_PARAM_K, sk + SEEDEXPANDER_SEED_BYTES + CMULTIURAG_PUBLIC_KEY_BYTES);
        rbc_vec_to_string(sigma_bytes, sigma, CMULTIURAG_PARAM_K);

        /* Unmodified cmultiurag_pke_encrypt vs (E, R1, R2) control */
        cmultiurag_pke_encrypt(U_orig, V_orig, m, theta, pk);
        pke_encrypt_ordered(U_ctrl, V_ctrl, m, theta, pk, 0);
        cmultiurag_kem_ciphertext_to_string(ct_orig, U_orig, V_orig, salt);
        cmultiurag_kem_ciphertext_to_string(ct_ctrl, U_ctrl, V_ctrl, salt);
        if (memcmp(ct_orig, ct_ctrl, CMULTIURAG_CIPHERTEXT_BYTES) == 0) ctrl_ct_eq++;

        cmultiurag_pke_decrypt(m_dec, U_ctrl, V_ctrl, sk);
        if (vec_equal(m_dec, m, CMULTIURAG_PARAM_K)) ctrl_pke_ok++;

        compute_H(K_ctrl, pk, m_str, U_ctrl, V_ctrl, salt);
        compute_H(Kbar_ctrl, pk, sigma_bytes, U_ctrl, V_ctrl, salt);
        cmultiurag_decaps(ss_ctrl, ct_ctrl, sk);
        if (memcmp(ss_ctrl, K_ctrl, CMULTIURAG_SHARED_SECRET_BYTES) == 0 &&
            memcmp(ss_ctrl, Kbar_ctrl, CMULTIURAG_SHARED_SECRET_BYTES) != 0) ctrl_ss_ok++;

        /* Algorithm 4 spec order [R1; E; R2] */
        pke_encrypt_ordered(U_spec, V_spec, m, theta, pk, 1);
        cmultiurag_kem_ciphertext_to_string(ct_spec, U_spec, V_spec, salt);
        if (memcmp(ct_orig, ct_spec, CMULTIURAG_MAT_NN2_BYTES) != 0) spec_u_diff++;
        if (memcmp(ct_orig + CMULTIURAG_MAT_NN2_BYTES, ct_spec + CMULTIURAG_MAT_NN2_BYTES, CMULTIURAG_MAT_N1N2_BYTES) != 0) spec_v_diff++;

        cmultiurag_pke_decrypt(m_dec, U_spec, V_spec, sk);
        if (vec_equal(m_dec, m, CMULTIURAG_PARAM_K)) spec_pke_ok++;

        compute_H(K_spec, pk, m_str, U_spec, V_spec, salt);
        compute_H(Kbar_spec, pk, sigma_bytes, U_spec, V_spec, salt);
        cmultiurag_decaps(ss_spec, ct_spec, sk);
        if (memcmp(ss_spec, K_spec, CMULTIURAG_SHARED_SECRET_BYTES) == 0) spec_ss_ok++;
        if (memcmp(ss_spec, Kbar_spec, CMULTIURAG_SHARED_SECRET_BYTES) == 0 &&
            memcmp(ss_spec, K_spec, CMULTIURAG_SHARED_SECRET_BYTES) != 0) spec_kbar_ok++;

        digest = fnv1a_update(digest, ct_orig, CMULTIURAG_CIPHERTEXT_BYTES);
        digest = fnv1a_update(digest, ct_spec, CMULTIURAG_CIPHERTEXT_BYTES);
        digest = fnv1a_update(digest, ss_ctrl, CMULTIURAG_SHARED_SECRET_BYTES);
        digest = fnv1a_update(digest, ss_spec, CMULTIURAG_SHARED_SECRET_BYTES);
    }

    printf("%d %d %d %d %d %d %d %d %d %d %016llx\n",
           trials, base_ok, ctrl_ct_eq, ctrl_pke_ok, ctrl_ss_ok,
           spec_u_diff, spec_v_diff, spec_pke_ok, spec_ss_ok, spec_kbar_ok,
           (unsigned long long)digest);

    rbc_vec_clear(m); rbc_vec_clear(m_dec); rbc_vec_clear(sigma);
    rbc_mat_clear(U_orig); rbc_mat_clear(V_orig);
    rbc_mat_clear(U_ctrl); rbc_mat_clear(V_ctrl);
    rbc_mat_clear(U_spec); rbc_mat_clear(V_spec);
    random_source_clear(&prng);
    return 0;
}
EOF

# Precompile byte-identical support helpers + unused XKCP stubs once
mkdir -p "$tmp/common"
INC_COMMON="-I$R128 -I$R128/lib/random_source -I$R128/lib/XKCP -I$R128/lib/XKCP/opt64"
"$CC" -std=c99 -O2 -w $INC_COMMON -c "$R128/drng.c" -o "$tmp/common/drng.o" || bad "drng.c compile failed"
"$CC" -std=c99 -O2 -w $INC_COMMON -c "$R128/auxfunc.c" -o "$tmp/common/auxfunc.o" || bad "auxfunc.c compile failed"
"$CC" -std=c99 -O2 -w $INC_COMMON -c "$R128/lib/random_source/random_source.c" -o "$tmp/common/rs.o" || bad "random_source.c compile failed"
k=0
for s in \
    "$R128/lib/XKCP/KeccakHash.c" "$R128/lib/XKCP/KeccakSponge.c" \
    "$R128/lib/XKCP/SimpleFIPS202.c" "$R128/lib/XKCP/opt64/KeccakP-1600-opt64.c"; do
    "$CC" -std=c99 -O0 -w $INC_COMMON -c "$s" -o "$tmp/common/x$k.o" || bad "XKCP compile failed"
    k=$((k + 1))
done

HAVE_AVX2=0
if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw pclmulqdq /proc/cpuinfo 2>/dev/null; then
    HAVE_AVX2=1
fi

run_tree() { # <kind> <short_kind> <lvl> <rbc>
    kind=$1; skind=$2; lvl=$3; rbc=$4
    d="$IMPL/$kind/CMultiURAG-$lvl"
    tag="${skind}_${lvl}"
    if [ "$skind" = Opt ]; then
        flags="-O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -mpclmul -msse4.2 -maes -std=c99 -w"
        inc="-I$d -I$d/src -I$d/src/$rbc -I$d/lib/random_source -I$d/lib/XKCP -I$d/lib/XKCP/avx2 -I$d/lib/wrapper"
    else
        flags="-std=c99 -O2 -w"
        inc="-I$d -I$d/src -I$d/src/$rbc -I$d/lib/random_source -I$d/lib/XKCP -I$d/lib/XKCP/opt64 -I$d/lib/wrapper"
    fi
    bin="$tmp/cm_${tag}"
    if "$CC" $flags $inc -o "$bin" "$tmp/harness.c" \
        "$d/src/$rbc/rbc_elt.c" "$d/src/$rbc/rbc_vec.c" "$d/src/$rbc/rbc_poly.c" \
        "$d/src/$rbc/rbc_qre.c" "$d/src/$rbc/rbc_vspace.c" "$d/src/$rbc/rbc_mat.c" \
        "$d/src/parsing.c" "$d/src/qpoly.c" "$d/src/augmented_gabidulin.c" \
        "$d/src/cmultiurag.c" "$d/src/kem.c" "$tmp"/common/*.o 2>"$tmp/err_${tag}" &&
        "$bin" "$TRIALS" >"$tmp/out_${tag}" 2>>"$tmp/err_${tag}"; then
        printf '0\n' >"$tmp/rc_${tag}"
    else
        printf '1\n' >"$tmp/rc_${tag}"
    fi
}

# Launch builds/runs concurrently; skip slow CMultiURAG-512 Ref unless NGCC_LONG=1
for spec in 128:rbc-79 256:rbc-127 512:rbc-181; do
    lvl=${spec%:*}; rbc=${spec#*:}
    if [ "$lvl" != 512 ] || [ "$LONG" = 1 ]; then
        run_tree Reference_Implementation Ref "$lvl" "$rbc" &
    fi
    if [ "$HAVE_AVX2" -eq 1 ]; then
        run_tree Optimized_Implementation Opt "$lvl" "$rbc" &
    fi
done
wait

tot_trials=0
tot_base=0
tot_ctrl_ct=0
tot_ctrl_pke=0
tot_ctrl_ss=0
tot_spec_u=0
tot_spec_v=0
tot_spec_pke=0
tot_spec_ss=0
tot_spec_kbar=0
trees_run=0

for spec in 128:rbc-79 256:rbc-127 512:rbc-181; do
    lvl=${spec%:*}; rbc=${spec#*:}
    ref_dig=""
    for skind in Ref Opt; do
        if [ "$skind" = Ref ] && [ "$lvl" = 512 ] && [ "$LONG" != 1 ]; then
            printf 'B. CMultiURAG-512 Ref: [deferred] set NGCC_LONG=1 to run 512 Ref (~30 s)\n'
            continue
        fi
        if [ "$skind" = Opt ] && [ "$HAVE_AVX2" -ne 1 ]; then
            printf 'B. CMultiURAG-%s Opt: [skip] host lacks AVX2/PCLMUL\n' "$lvl"
            continue
        fi
        tag="${skind}_${lvl}"
        [ "$(cat "$tmp/rc_${tag}")" = 0 ] || { cat "$tmp/err_${tag}" >&2; bad "CMultiURAG-$lvl $skind build/run failed"; }
        set -- $(cat "$tmp/out_${tag}")
        tr=$1; b_ok=$2; c_ct=$3; c_pke=$4; c_ss=$5
        s_u=$6; s_v=$7; s_pke=$8; s_ss=$9; s_kb=${10}; dig=${11}
        printf 'B. CMultiURAG-%s %-3s (%d trials): base=%d/%d; ctrl(E,R1,R2) ct_eq=%d/%d pke=%d/%d decaps_K=%d/%d; alg4(R1,E,R2) U_diff=%d/%d V_diff=%d/%d pke=%d/%d decaps_K=%d/%d decaps_Kbar=%d/%d [fnv=%s]\n' \
            "$lvl" "$skind" "$tr" "$b_ok" "$tr" "$c_ct" "$tr" "$c_pke" "$tr" "$c_ss" "$tr" \
            "$s_u" "$tr" "$s_v" "$tr" "$s_pke" "$tr" "$s_ss" "$tr" "$s_kb" "$tr" "$dig"
        [ "$b_ok" -eq "$tr" ] && [ "$c_ct" -eq "$tr" ] && [ "$c_pke" -eq "$tr" ] && [ "$c_ss" -eq "$tr" ] && \
            [ "$s_u" -eq "$tr" ] && [ "$s_v" -eq "$tr" ] && [ "$s_pke" -eq "$tr" ] && \
            [ "$s_ss" -eq 0 ] && [ "$s_kb" -eq "$tr" ] ||
            bad "unexpected counts for CMultiURAG-$lvl $skind"
        if [ "$skind" = Ref ]; then
            ref_dig=$dig
        elif [ -n "$ref_dig" ] && [ "$dig" != "$ref_dig" ]; then
            bad "CMultiURAG-$lvl Ref ($ref_dig) != Opt ($dig) digest mismatch"
        fi
        tot_trials=$((tot_trials + tr))
        tot_base=$((tot_base + b_ok))
        tot_ctrl_ct=$((tot_ctrl_ct + c_ct))
        tot_ctrl_pke=$((tot_ctrl_pke + c_pke))
        tot_ctrl_ss=$((tot_ctrl_ss + c_ss))
        tot_spec_u=$((tot_spec_u + s_u))
        tot_spec_v=$((tot_spec_v + s_v))
        tot_spec_pke=$((tot_spec_pke + s_pke))
        tot_spec_ss=$((tot_spec_ss + s_ss))
        tot_spec_kbar=$((tot_spec_kbar + s_kb))
        trees_run=$((trees_run + 1))
    done
done

[ "$trees_run" -gt 0 ] && [ "$tot_base" -eq "$tot_trials" ] && [ "$tot_ctrl_ct" -eq "$tot_trials" ] && \
    [ "$tot_ctrl_pke" -eq "$tot_trials" ] && [ "$tot_ctrl_ss" -eq "$tot_trials" ] && \
    [ "$tot_spec_u" -eq "$tot_trials" ] && [ "$tot_spec_v" -eq "$tot_trials" ] && \
    [ "$tot_spec_pke" -eq "$tot_trials" ] && [ "$tot_spec_ss" -eq 0 ] && \
    [ "$tot_spec_kbar" -eq "$tot_trials" ] || bad "aggregate count check failed"

printf 'CONFIRMED %s C-Multi-UR-AG: %d/6 trees (%d trials): baseline=%d/%d, ctrl(E,R1,R2) ct_eq=%d/%d pke=%d/%d decaps_K=%d/%d; alg4(R1,E,R2) U_diff=%d/%d V_diff=%d/%d pke_dec=%d/%d decaps_K=%d/%d decaps_Kbar=%d/%d\n' \
    "$ID" "$trees_run" "$tot_trials" "$tot_base" "$tot_trials" "$tot_ctrl_ct" "$tot_trials" "$tot_ctrl_pke" "$tot_trials" "$tot_ctrl_ss" "$tot_trials" \
    "$tot_spec_u" "$tot_trials" "$tot_spec_v" "$tot_trials" "$tot_spec_pke" "$tot_trials" "$tot_spec_ss" "$tot_trials" "$tot_spec_kbar" "$tot_trials"
exit 0
