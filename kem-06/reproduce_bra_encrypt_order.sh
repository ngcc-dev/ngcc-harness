#!/usr/bin/env sh
# NOTE: kem-06-11 was withdrawn on 2026-12-22 because Algorithm 4 defines an
# abstract seeded tuple draw without fixing a seedexpander byte-consumption
# order; this archived script is retained for traceability only.
#
# kem-06-11: bra_pke_encrypt() in BRA samples (r1, r2, e) instead of
# Algorithm 4's tuple order (r1, e, r2) on the shared seedexpander.
#
# Checks:
#   A. Source verification and 6-tree byte-identity of src/bra.c, src/kem.c,
#      drng.c, auxfunc.c, and lib/random_source/random_source.c across
#      {Reference,Optimized}_Implementation/BRA-{128,256,512}, confirming the
#      (r1, r2, e) support split (src/bra.c:182-190) and sampling calls
#      (src/bra.c:192-194).
#   B. Dynamic verification across all six BRA builds (10 deterministic trials
#      per build = 60 trials total when AVX2+PCLMUL are available; 30 Reference
#      trials otherwise):
#        - Baseline unmodified bra_keygen / bra_encaps / bra_decaps round-trip:
#          100% shared-secret match.
#        - Control (code's (r1, r2, e) order): 100% byte-identical (u, v) to
#          unmodified bra_pke_encrypt, 100% bra_pke_decrypt recovery of m, and
#          100% bra_decaps acceptance (exact K, never K_bar).
#        - Algorithm 4 order (r1, e, r2): 100% different u and v from
#          bra_pke_encrypt, 100% clean bra_pke_decrypt recovery of exact m, yet
#          0% bra_decaps shared-secret match (100% implicit-rejection key K_bar).
#        - Cross-build consistency: Reference and Optimized produce identical
#          trial digests at every security level.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-06-11
CC=${CC:-gcc}
IMPL="$ROOT/kem-06/Implementations"
TRIALS=10

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }
command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
for t in cmp grep sed; do
    command -v "$t" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$t"; exit 77; }
done
[ -d "$IMPL/Reference_Implementation/BRA-128" ] || { printf 'SKIP %s: sources missing\n' "$ID"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem06_11.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- A. Source check & 6-tree byte-identity ---
R128="$IMPL/Reference_Implementation/BRA-128"
REF_BRA="$R128/src/bra.c"
REF_KEM="$R128/src/kem.c"
[ -f "$REF_BRA" ] && [ -f "$REF_KEM" ] || bad "missing BRA-128 Reference sources"

n_trees=0
for kind in Reference_Implementation Optimized_Implementation; do
    for lvl in 128 256 512; do
        d="$IMPL/$kind/BRA-$lvl"
        for f in src/bra.c src/kem.c drng.c auxfunc.c lib/random_source/random_source.c; do
            [ -f "$d/$f" ] || bad "missing $f in $d"
            cmp -s "$R128/$f" "$d/$f" || bad "$f differs in $d"
        done
        n_trees=$((n_trees + 1))
    done
done

line182=$(sed -n '182p' "$REF_BRA")
line183=$(sed -n '183p' "$REF_BRA")
line185=$(sed -n '185p' "$REF_BRA")
line186=$(sed -n '186p' "$REF_BRA")
line188=$(sed -n '188p' "$REF_BRA")
line189=$(sed -n '189p' "$REF_BRA")
line192=$(sed -n '192p' "$REF_BRA")
line193=$(sed -n '193p' "$REF_BRA")
line194=$(sed -n '194p' "$REF_BRA")

printf '%s\n' "$line182" | grep -Fq 'for(size_t i = 0; i < BRA_PARAM_W_r1; i++)' &&
    printf '%s\n' "$line183" | grep -Fq 'rbc_elt_set(support_r1[i], support_re[i]);' &&
    printf '%s\n' "$line185" | grep -Fq 'for(size_t i = 0; i < BRA_PARAM_W_r2; i++)' &&
    printf '%s\n' "$line186" | grep -Fq 'rbc_elt_set(support_r2[i], support_re[BRA_PARAM_W_r1 + i]);' &&
    printf '%s\n' "$line188" | grep -Fq 'for(size_t i = 0; i < BRA_PARAM_W_e; i++)' &&
    printf '%s\n' "$line189" | grep -Fq 'rbc_elt_set(support_e[i], support_re[BRA_PARAM_W_r1 + BRA_PARAM_W_r2 + i]);' &&
    printf '%s\n' "$line192" | grep -Fq 'rbc_qre_set_random_from_support(&seedexpander, r1, support_r1, BRA_PARAM_W_r1, 1);' &&
    printf '%s\n' "$line193" | grep -Fq 'rbc_qre_set_random_from_support(&seedexpander, r2, support_r2, BRA_PARAM_W_r2, 1);' &&
    printf '%s\n' "$line194" | grep -Fq 'rbc_qre_set_random_from_support(&seedexpander, e, support_e, BRA_PARAM_W_e, 1);' &&
    [ "$(grep -c 'bra_pke_encrypt(' "$REF_KEM")" -eq 2 ] ||
    bad "unexpected src/bra.c:182-194 or src/kem.c lines"

printf 'A. source: verified byte-identical src/bra.c and src/kem.c across %d/6 trees; src/bra.c:182-194 splits support_re and samples (r1, r2, e) instead of Algorithm 4 (r1, e, r2)\n' "$n_trees"

# --- B. Dynamic verification across all 6 builds ---
cat > "$tmp/harness.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bra.h"
#include "parameters.h"
#include "parsing.h"
#include "rbc_vspace.h"
#include "rbc_qre.h"
#include "augmented_gabidulin.h"
#include "random_source.h"
#include "auxfunc.h"
#include "drng.h"

extern int bra_keygen(uint8_t *pk, uint8_t *sk);
extern int bra_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
extern int bra_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

DRNG_ctx drng_algorithm;

static uint64_t fnv1a_update(uint64_t h, const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)buf[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void pke_encrypt_ordered(rbc_qre u, rbc_qre v, const rbc_vec m,
                                const uint8_t *theta, const uint8_t *pk,
                                int alg4_order) {
    random_source seedexpander;
    random_source_init(&seedexpander, RANDOM_SOURCE_SEEDEXP);
    rbc_qre g, h, s, r1, r2, e, tmp;
    rbc_vspace support_r1, support_r2, support_e, support_re;
    rbc_augmented_gabidulin code;

    rbc_field_init();
    rbc_qre_init_modulus(BRA_PARAM_N);

    rbc_qre_init(&g);
    rbc_qre_init(&h);
    rbc_qre_init(&s);
    rbc_qre_init(&r1);
    rbc_qre_init(&r2);
    rbc_qre_init(&e);
    rbc_qre_init(&tmp);

    rbc_vspace_init(&support_r1, BRA_PARAM_W_r1);
    rbc_vspace_init(&support_r2, BRA_PARAM_W_r2);
    rbc_vspace_init(&support_e, BRA_PARAM_W_e);

    random_source_seed_with_len(&seedexpander, theta, SHA512_BYTES);
    bra_public_key_from_string(g, h, s, pk);

    rbc_vspace_init(&support_re, BRA_PARAM_W_r1 + BRA_PARAM_W_r2 + BRA_PARAM_W_e);
    rbc_vspace_set_random_full_rank(&seedexpander, support_re,
                                    BRA_PARAM_W_r1 + BRA_PARAM_W_r2 + BRA_PARAM_W_e);

    if (!alg4_order) {
        /* Implementation control order: (r1, r2, e) */
        for (size_t i = 0; i < BRA_PARAM_W_r1; i++)
            rbc_elt_set(support_r1[i], support_re[i]);
        for (size_t i = 0; i < BRA_PARAM_W_r2; i++)
            rbc_elt_set(support_r2[i], support_re[BRA_PARAM_W_r1 + i]);
        for (size_t i = 0; i < BRA_PARAM_W_e; i++)
            rbc_elt_set(support_e[i], support_re[BRA_PARAM_W_r1 + BRA_PARAM_W_r2 + i]);

        rbc_qre_set_random_from_support(&seedexpander, r1, support_r1, BRA_PARAM_W_r1, 1);
        rbc_qre_set_random_from_support(&seedexpander, r2, support_r2, BRA_PARAM_W_r2, 1);
        rbc_qre_set_random_from_support(&seedexpander, e,  support_e,  BRA_PARAM_W_e,  1);
    } else {
        /* Algorithm 4 specification order: (r1, e, r2) */
        for (size_t i = 0; i < BRA_PARAM_W_r1; i++)
            rbc_elt_set(support_r1[i], support_re[i]);
        for (size_t i = 0; i < BRA_PARAM_W_e; i++)
            rbc_elt_set(support_e[i], support_re[BRA_PARAM_W_r1 + i]);
        for (size_t i = 0; i < BRA_PARAM_W_r2; i++)
            rbc_elt_set(support_r2[i], support_re[BRA_PARAM_W_r1 + BRA_PARAM_W_e + i]);

        rbc_qre_set_random_from_support(&seedexpander, r1, support_r1, BRA_PARAM_W_r1, 1);
        rbc_qre_set_random_from_support(&seedexpander, e,  support_e,  BRA_PARAM_W_e,  1);
        rbc_qre_set_random_from_support(&seedexpander, r2, support_r2, BRA_PARAM_W_r2, 1);
    }

    rbc_qre_mul(u, h, r2);
    rbc_qre_add(u, u, r1);

    rbc_augmented_gabidulin_init(&code, g->v, BRA_PARAM_K, BRA_PARAM_N);
    rbc_augmented_gabidulin_encode(v->v, code, m);

    rbc_qre_mul(tmp, s, r2);
    rbc_qre_add(tmp, tmp, e);
    rbc_qre_add(v, v, tmp);

    rbc_qre_clear(g);
    rbc_qre_clear(h);
    rbc_qre_clear(s);
    rbc_vspace_clear(support_r1);
    rbc_vspace_clear(support_r2);
    rbc_vspace_clear(support_e);
    rbc_vspace_clear(support_re);
    rbc_qre_clear(r1);
    rbc_qre_clear(r2);
    rbc_qre_clear(e);
    rbc_qre_clear(tmp);
    rbc_qre_clear_modulus();
    random_source_clear(&seedexpander);
}

static void compute_H(uint8_t *out, const uint8_t *pk, const uint8_t *msg_bytes,
                      const rbc_qre u, const rbc_qre v, const uint8_t *salt) {
    uint8_t H_in[BRA_PUBLIC_KEY_BYTES + BRA_VEC_K_BYTES + 2 * BRA_VEC_N_BYTES + BRA_SALT_BYTES] = {0};
    memcpy(H_in, pk, BRA_PUBLIC_KEY_BYTES);
    memcpy(H_in + BRA_PUBLIC_KEY_BYTES, msg_bytes, BRA_VEC_K_BYTES);
    rbc_qre_to_string(H_in + BRA_PUBLIC_KEY_BYTES + BRA_VEC_K_BYTES, u);
    rbc_qre_to_string(H_in + BRA_PUBLIC_KEY_BYTES + BRA_VEC_K_BYTES + BRA_VEC_N_BYTES, v);
    memcpy(H_in + BRA_PUBLIC_KEY_BYTES + BRA_VEC_K_BYTES + 2 * BRA_VEC_N_BYTES, salt, BRA_SALT_BYTES);
    pseudohash(512, H_in, (BRA_PUBLIC_KEY_BYTES + BRA_VEC_K_BYTES + 2 * BRA_VEC_N_BYTES + BRA_SALT_BYTES) * 8, out);
}

static int vec_equal(const rbc_vec a, const rbc_vec b, uint32_t size) {
    for (uint32_t i = 0; i < size; i++) {
        if (!rbc_elt_is_equal_to(a[i], b[i])) return 0;
    }
    uint8_t sa[BRA_VEC_K_BYTES], sb[BRA_VEC_K_BYTES];
    rbc_vec_to_string(sa, a, size);
    rbc_vec_to_string(sb, b, size);
    return memcmp(sa, sb, BRA_VEC_K_BYTES) == 0;
}

int main(int argc, char **argv) {
    int trials = (argc > 1) ? atoi(argv[1]) : 10;
    if (trials <= 0) return 2;

    uint8_t seed[64];
    for (int i = 0; i < 64; i++) seed[i] = (uint8_t)(0xA5u ^ (unsigned)i);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 3;

    rbc_field_init();
    rbc_qre_init_modulus(BRA_PARAM_N);

    uint8_t pk[BRA_PUBLIC_KEY_BYTES], sk[BRA_SECRET_KEY_BYTES];
    uint8_t ct_base[BRA_CIPHERTEXT_BYTES], ss_base[BRA_SHARED_SECRET_BYTES], ss_base_dec[BRA_SHARED_SECRET_BYTES];
    uint8_t ct_orig[BRA_CIPHERTEXT_BYTES], ct_ctrl[BRA_CIPHERTEXT_BYTES], ct_spec[BRA_CIPHERTEXT_BYTES];
    uint8_t K_ctrl[BRA_SHARED_SECRET_BYTES], Kbar_ctrl[BRA_SHARED_SECRET_BYTES], ss_ctrl[BRA_SHARED_SECRET_BYTES];
    uint8_t K_spec[BRA_SHARED_SECRET_BYTES], Kbar_spec[BRA_SHARED_SECRET_BYTES], ss_spec[BRA_SHARED_SECRET_BYTES];
    uint8_t G_in[BRA_PUBLIC_KEY_BYTES + BRA_VEC_K_BYTES + BRA_SALT_BYTES];
    uint8_t theta[SHA512_BYTES];
    uint8_t sigma_bytes[BRA_VEC_K_BYTES];

    rbc_vec m, m_dec, sigma;
    rbc_qre u_orig, v_orig, u_ctrl, v_ctrl, u_spec, v_spec;
    rbc_vec_init(&m, BRA_PARAM_K);
    rbc_vec_init(&m_dec, BRA_PARAM_K);
    rbc_vec_init(&sigma, BRA_PARAM_K);
    rbc_qre_init(&u_orig); rbc_qre_init(&v_orig);
    rbc_qre_init(&u_ctrl); rbc_qre_init(&v_ctrl);
    rbc_qre_init(&u_spec); rbc_qre_init(&v_spec);

    int base_ok = 0;
    int ctrl_ct_eq = 0, ctrl_pke_ok = 0, ctrl_ss_ok = 0;
    int spec_u_diff = 0, spec_v_diff = 0, spec_pke_ok = 0, spec_ss_ok = 0, spec_kbar_ok = 0;
    uint64_t digest = 14695981039346656037ULL;

    random_source prng;
    random_source_init(&prng, RANDOM_SOURCE_PRNG);

    for (int t = 0; t < trials; t++) {
        bra_keygen(pk, sk);

        /* Baseline unmodified encaps -> decaps */
        bra_encaps(ct_base, ss_base, pk);
        bra_decaps(ss_base_dec, ct_base, sk);
        if (memcmp(ss_base, ss_base_dec, BRA_SHARED_SECRET_BYTES) == 0) base_ok++;

        /* Fresh (m, salt) -> theta = G(pk, m, salt) */
        uint8_t *m_str = &G_in[BRA_PUBLIC_KEY_BYTES];
        uint8_t *salt  = &G_in[BRA_PUBLIC_KEY_BYTES + BRA_VEC_K_BYTES];
        rbc_vec_set_random(&prng, m, BRA_PARAM_K);
        get_random_number(&drng_algorithm, salt, BRA_SALT_BYTES * 8);
        memcpy(G_in, pk, BRA_PUBLIC_KEY_BYTES);
        rbc_vec_to_string(m_str, m, BRA_PARAM_K);
        pseudohash(512, G_in, (BRA_PUBLIC_KEY_BYTES + BRA_VEC_K_BYTES + BRA_SALT_BYTES) * 8, theta);

        /* Extract sigma identically to bra_decaps */
        rbc_vec_from_string(sigma, BRA_PARAM_K, sk + SEEDEXPANDER_SEED_BYTES);
        rbc_vec_to_string(sigma_bytes, sigma, BRA_PARAM_K);

        /* Unmodified bra_pke_encrypt vs (r1, r2, e) control */
        bra_pke_encrypt(u_orig, v_orig, m, theta, pk);
        pke_encrypt_ordered(u_ctrl, v_ctrl, m, theta, pk, 0);
        bra_kem_ciphertext_to_string(ct_orig, u_orig, v_orig, salt);
        bra_kem_ciphertext_to_string(ct_ctrl, u_ctrl, v_ctrl, salt);
        if (memcmp(ct_orig, ct_ctrl, BRA_CIPHERTEXT_BYTES) == 0) ctrl_ct_eq++;

        bra_pke_decrypt(m_dec, u_ctrl, v_ctrl, sk);
        if (vec_equal(m_dec, m, BRA_PARAM_K)) ctrl_pke_ok++;

        compute_H(K_ctrl, pk, m_str, u_ctrl, v_ctrl, salt);
        compute_H(Kbar_ctrl, pk, sigma_bytes, u_ctrl, v_ctrl, salt);
        bra_decaps(ss_ctrl, ct_ctrl, sk);
        if (memcmp(ss_ctrl, K_ctrl, BRA_SHARED_SECRET_BYTES) == 0 &&
            memcmp(ss_ctrl, Kbar_ctrl, BRA_SHARED_SECRET_BYTES) != 0) ctrl_ss_ok++;

        /* Algorithm 4 spec order (r1, e, r2) */
        pke_encrypt_ordered(u_spec, v_spec, m, theta, pk, 1);
        bra_kem_ciphertext_to_string(ct_spec, u_spec, v_spec, salt);
        if (memcmp(ct_orig, ct_spec, BRA_VEC_N_BYTES) != 0) spec_u_diff++;
        if (memcmp(ct_orig + BRA_VEC_N_BYTES, ct_spec + BRA_VEC_N_BYTES, BRA_VEC_N_BYTES) != 0) spec_v_diff++;

        bra_pke_decrypt(m_dec, u_spec, v_spec, sk);
        if (vec_equal(m_dec, m, BRA_PARAM_K)) spec_pke_ok++;

        compute_H(K_spec, pk, m_str, u_spec, v_spec, salt);
        compute_H(Kbar_spec, pk, sigma_bytes, u_spec, v_spec, salt);
        bra_decaps(ss_spec, ct_spec, sk);
        if (memcmp(ss_spec, K_spec, BRA_SHARED_SECRET_BYTES) == 0) spec_ss_ok++;
        if (memcmp(ss_spec, Kbar_spec, BRA_SHARED_SECRET_BYTES) == 0 &&
            memcmp(ss_spec, K_spec, BRA_SHARED_SECRET_BYTES) != 0) spec_kbar_ok++;

        digest = fnv1a_update(digest, ct_orig, BRA_CIPHERTEXT_BYTES);
        digest = fnv1a_update(digest, ct_spec, BRA_CIPHERTEXT_BYTES);
        digest = fnv1a_update(digest, ss_ctrl, BRA_SHARED_SECRET_BYTES);
        digest = fnv1a_update(digest, ss_spec, BRA_SHARED_SECRET_BYTES);
    }

    printf("%d %d %d %d %d %d %d %d %d %d %016llx\n",
           trials, base_ok, ctrl_ct_eq, ctrl_pke_ok, ctrl_ss_ok,
           spec_u_diff, spec_v_diff, spec_pke_ok, spec_ss_ok, spec_kbar_ok,
           (unsigned long long)digest);

    rbc_vec_clear(m); rbc_vec_clear(m_dec); rbc_vec_clear(sigma);
    rbc_qre_clear(u_orig); rbc_qre_clear(v_orig);
    rbc_qre_clear(u_ctrl); rbc_qre_clear(v_ctrl);
    rbc_qre_clear(u_spec); rbc_qre_clear(v_spec);
    rbc_qre_clear_modulus();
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
    d="$IMPL/$kind/BRA-$lvl"
    tag="${skind}_${lvl}"
    if [ "$skind" = Opt ]; then
        flags="-O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -mpclmul -msse4.2 -maes -std=c99 -w"
        inc="-I$d -I$d/src -I$d/src/$rbc -I$d/lib/random_source -I$d/lib/XKCP -I$d/lib/XKCP/avx2 -I$d/lib/wrapper"
    else
        flags="-std=c99 -O2 -w"
        inc="-I$d -I$d/src -I$d/src/$rbc -I$d/lib/random_source -I$d/lib/XKCP -I$d/lib/XKCP/opt64 -I$d/lib/wrapper"
    fi
    bin="$tmp/bra_${tag}"
    if "$CC" $flags $inc -o "$bin" "$tmp/harness.c" \
        "$d/src/$rbc/rbc_elt.c" "$d/src/$rbc/rbc_vec.c" "$d/src/$rbc/rbc_poly.c" \
        "$d/src/$rbc/rbc_qre.c" "$d/src/$rbc/rbc_vspace.c" \
        "$d/src/parsing.c" "$d/src/qpoly.c" "$d/src/augmented_gabidulin.c" \
        "$d/src/bra.c" "$d/src/kem.c" "$tmp"/common/*.o 2>"$tmp/err_${tag}" &&
        "$bin" "$TRIALS" >"$tmp/out_${tag}" 2>>"$tmp/err_${tag}"; then
        printf '0\n' >"$tmp/rc_${tag}"
    else
        printf '1\n' >"$tmp/rc_${tag}"
    fi
}

# Launch builds/runs concurrently for fast verification; collect deterministically below
for spec in 128:rbc-67 256:rbc-83 512:rbc-127; do
    lvl=${spec%:*}; rbc=${spec#*:}
    run_tree Reference_Implementation Ref "$lvl" "$rbc" &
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

for spec in 128:rbc-67 256:rbc-83 512:rbc-127; do
    lvl=${spec%:*}; rbc=${spec#*:}
    ref_dig=""
    for skind in Ref Opt; do
        if [ "$skind" = Opt ] && [ "$HAVE_AVX2" -ne 1 ]; then
            printf 'B. BRA-%s Opt: [skip] host lacks AVX2/PCLMUL\n' "$lvl"
            continue
        fi
        tag="${skind}_${lvl}"
        [ "$(cat "$tmp/rc_${tag}")" = 0 ] || { cat "$tmp/err_${tag}" >&2; bad "BRA-$lvl $skind build/run failed"; }
        set -- $(cat "$tmp/out_${tag}")
        tr=$1; b_ok=$2; c_ct=$3; c_pke=$4; c_ss=$5
        s_u=$6; s_v=$7; s_pke=$8; s_ss=$9; s_kb=${10}; dig=${11}
        printf 'B. BRA-%s %-3s (%d trials): base=%d/%d; ctrl(r1,r2,e) ct_eq=%d/%d pke=%d/%d decaps_K=%d/%d; alg4(r1,e,r2) u_diff=%d/%d v_diff=%d/%d pke=%d/%d decaps_K=%d/%d decaps_Kbar=%d/%d [fnv=%s]\n' \
            "$lvl" "$skind" "$tr" "$b_ok" "$tr" "$c_ct" "$tr" "$c_pke" "$tr" "$c_ss" "$tr" \
            "$s_u" "$tr" "$s_v" "$tr" "$s_pke" "$tr" "$s_ss" "$tr" "$s_kb" "$tr" "$dig"
        [ "$b_ok" -eq "$tr" ] && [ "$c_ct" -eq "$tr" ] && [ "$c_pke" -eq "$tr" ] && [ "$c_ss" -eq "$tr" ] && \
            [ "$s_u" -eq "$tr" ] && [ "$s_v" -eq "$tr" ] && [ "$s_pke" -eq "$tr" ] && \
            [ "$s_ss" -eq 0 ] && [ "$s_kb" -eq "$tr" ] ||
            bad "unexpected counts for BRA-$lvl $skind"
        if [ "$skind" = Ref ]; then
            ref_dig=$dig
        elif [ "$dig" != "$ref_dig" ]; then
            bad "BRA-$lvl Ref ($ref_dig) != Opt ($dig) digest mismatch"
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

printf 'CONFIRMED %s BRA: %d/6 trees (%d trials): baseline=%d/%d, ctrl(r1,r2,e) ct_eq=%d/%d pke=%d/%d decaps_K=%d/%d; alg4(r1,e,r2) u_diff=%d/%d v_diff=%d/%d pke_dec=%d/%d decaps_K=%d/%d decaps_Kbar=%d/%d\n' \
    "$ID" "$trees_run" "$tot_trials" "$tot_base" "$tot_trials" "$tot_ctrl_ct" "$tot_trials" "$tot_ctrl_pke" "$tot_trials" "$tot_ctrl_ss" "$tot_trials" \
    "$tot_spec_u" "$tot_trials" "$tot_spec_v" "$tot_trials" "$tot_spec_pke" "$tot_trials" "$tot_spec_ss" "$tot_trials" "$tot_spec_kbar" "$tot_trials"
exit 0
