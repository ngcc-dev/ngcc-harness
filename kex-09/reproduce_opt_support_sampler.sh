#!/bin/sh
# kex-09-1 (optimized trees): optimized TriQ-KEX static KEM decapsulation
# (KEX_AlgorithmInstance.c:404-463 -> src/common/kem.c:156) and ephemeral wKEM
# decapsulation (KEX_AlgorithmInstance.c:228) re-expand the secret PKE seed via
# triq_dk_pke_from_string -> vect_sample_fixed_weight1 ->
# vect_generate_random_support1 (src/opt/vector.c:70-101) with secret-dependent
# rejection and duplicate branches and conditional XOF refills.
# Checks: source call chain across all four optimized trees (128/256/384/512);
# Valgrind memcheck on TriQ-KEX-128 (and 256/384/512 when NGCC_LONG=1)
# optimized KEM (unmarked, dk_pke seed-marked, sigma-only) and full KEX session
# on TriQ-KEX-128 (unmarked vs static-seed-marked and ephemeral-wKEM-seed-marked)
# with GCC (and x86_64 Clang if present) at the submitted Makefile flags.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kex-09-1
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

impl=kex-09/TriQ-KEX/Implementations/Optimized_Implementation
for spec in "128:16" "256:32" "384:48" "512:64"; do
    L=${spec%:*}
    SB=${spec#*:}
    d=$impl/TriQ-KEX-$L
    [ -d "$d" ] || bad "$d missing"
    grep -Fq 'if (crypto_kem_dec(k_a, ct_a, skb + SK_KEM_OFF) != 0)' "$d/KEX_AlgorithmInstance.c" &&
        grep -Fq 'if (crypto_kem_dec(k_b, ct_b, ska + SK_KEM_OFF) != 0)' "$d/KEX_AlgorithmInstance.c" &&
        grep -Fq 'result = triq_pke_decrypt((uint64_t *)m_prime, dk_pke, &c_kem.c_pke);' "$d/KEX_AlgorithmInstance.c" ||
        bad "$d KEX_AlgorithmInstance.c differs"
    grep -Fq 'result = triq_pke_decrypt((uint64_t *)m_prime, dk_pke, &c_kem_t.c_pke);' "$d/src/common/kem.c" || bad "$d kem.c:156 differs"
    grep -Fq 'triq_dk_pke_from_string(y, dk_pke);' "$d/src/opt/triq_pke.c" || bad "$d triq_pke.c differs"
    grep -Fq 'xof_init(&dk_xof_ctx, dk_pke, SEED_BYTES);' "$d/src/opt/parsing.c" &&
        grep -Fq 'vect_sample_fixed_weight1(&dk_xof_ctx, y, PARAM_OMEGA);' "$d/src/opt/parsing.c" || bad "$d parsing.c:19-22 differs"
    grep -Fq 'void vect_generate_random_support1(' "$d/src/opt/vector.c" &&
        grep -Fq '} while (support[i] >= UTILS_REJECTION_THRESHOLD);' "$d/src/opt/vector.c" &&
        grep -Fq 'if (support[k] == support[i]) {' "$d/src/opt/vector.c" &&
        grep -Fq 'vect_generate_random_support1(ctx, support, weight);' "$d/src/opt/vector.c" || bad "$d vector.c:70-101/188-192 differs"
    grep -Eq "^[[:space:]]*#define[[:space:]]+SEED_BYTES[[:space:]]+${SB}\b" "$d/src/opt/triq-$L/parameters.h" || bad "$d SEED_BYTES != $SB"
done
echo "source: all four optimized TriQ-KEX trees (128/256/384/512) re-expand static and ephemeral PKE seeds through vect_generate_random_support1"

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $ID: optimized tree is x86-64 only"; exit 77 ;; esac
for f in avx2 bmi1 bmi2 pclmulqdq; do
    grep -qw "$f" /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks $f"; exit 77; }
done
command -v valgrind >/dev/null 2>&1 || { echo "SKIP $ID: valgrind unavailable"; exit 77; }
[ -f /usr/include/valgrind/memcheck.h ] || { echo "SKIP $ID: /usr/include/valgrind/memcheck.h unavailable"; exit 77; }

CL=
for c in clang-21 /usr/bin/clang clang; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
        CL=$c
        break
    fi
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-kex09-opt-sup.XXXXXX") || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

cat > "$tmp/drv.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEX_AlgorithmInstance.h"
#include "api.h"
#include "drng.h"
#include "parameters.h"
#include "symmetric.h"

DRNG_ctx drng_algorithm;

static void seed_prng_det(void) {
    unsigned char ent[48], pers[48];
    for (int i = 0; i < 48; i++) {
        ent[i] = (unsigned char)(i + 1);
        pers[i] = (unsigned char)(0x80 + i);
    }
    prng_init(ent, pers, 48, 48);
}

static int run_kem(const char *mode) {
    seed_prng_det();
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES];
    unsigned char ss1[CRYPTO_BYTES], ss2[CRYPTO_BYTES];
    if (crypto_kem_keypair(pk, sk) != 0) return 3;
    if (crypto_kem_enc(ct, ss1, pk) != 0) return 4;

    if (strcmp(mode, "seed") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + PUBLIC_KEY_BYTES, SEED_BYTES);
    } else if (strcmp(mode, "sigma") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + PUBLIC_KEY_BYTES + SEED_BYTES, PARAM_SECURITY_BYTES);
    }

    int rc = crypto_kem_dec(ss2, ct, sk);
    VALGRIND_MAKE_MEM_DEFINED(ss2, CRYPTO_BYTES);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    int eq = (rc == 0 && memcmp(ss1, ss2, CRYPTO_BYTES) == 0);
    printf("mode=%s rc=%d ss_equal=%d\n", mode, rc, eq);
    return eq ? 0 : 1;
}

static int run_kex(const char *mode) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 1);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned long long pk_len = kex_get_pk_len_bytes();
    unsigned long long sk_len = kex_get_sk_len_bytes();
    unsigned long long sta_len = kex_get_sta_len_bytes();
    unsigned long long stb_len = kex_get_stb_len_bytes();
    unsigned long long ss_len = kex_get_ss_len_bytes();
    unsigned long long m_len = kex_get_total_msg_len_bytes();

    unsigned char *pka = calloc(1, pk_len), *ska = calloc(1, sk_len), *sta = calloc(1, sta_len);
    unsigned char *pkb = calloc(1, pk_len), *skb = calloc(1, sk_len), *stb = calloc(1, stb_len);
    unsigned char *m1 = calloc(1, m_len), *m2 = calloc(1, m_len);
    unsigned char *ssa = calloc(1, ss_len), *ssb = calloc(1, ss_len);
    unsigned long long pka_l = pk_len, ska_l = sk_len, sta_l = sta_len;
    unsigned long long pkb_l = pk_len, skb_l = sk_len, stb_l = stb_len;
    unsigned long long m1_l = m_len, m2_l = m_len, ssa_l = ss_len, ssb_l = ss_len;

    if (kex_init_a(pka, &pka_l, ska, &ska_l, sta, &sta_l) != 0) return 3;
    if (kex_init_b(pkb, &pkb_l, skb, &skb_l, stb, &stb_l) != 0) return 4;
    if (kex_generate_pass1_msg_a(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l) != 0) return 5;

    if (strcmp(mode, "kex_seed") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(skb + PUBLIC_KEY_BYTES, SEED_BYTES);
    }
    if (kex_generate_pass2_msg_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l) != 1) return 6;

    if (strcmp(mode, "kex_seed") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(ska + PUBLIC_KEY_BYTES, SEED_BYTES);
    } else if (strcmp(mode, "kex_wkem") == 0) {
        /* STA layout: ct_a (CT) || pk_t (PK) || sk_t (SK_KEM = PK || dk_pke || sigma) || k_a */
        VALGRIND_MAKE_MEM_UNDEFINED(sta + CRYPTO_CIPHERTEXTBYTES + CRYPTO_PUBLICKEYBYTES + PUBLIC_KEY_BYTES, SEED_BYTES);
    }
    if (kex_derive_ss_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, sta_l, ssa, &ssa_l) != 0) return 7;
    if (kex_derive_ss_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, stb_l, ssb, &ssb_l) != 0) return 8;

    VALGRIND_MAKE_MEM_DEFINED(ssa, ss_len);
    VALGRIND_MAKE_MEM_DEFINED(ssb, ss_len);
    int eq = (ssa_l == ssb_l && memcmp(ssa, ssb, ss_len) == 0);
    printf("mode=%s kex_ss_equal=%d\n", mode, eq);
    free(pka); free(ska); free(sta); free(pkb); free(skb); free(stb);
    free(m1); free(m2); free(ssa); free(ssb);
    return eq ? 0 : 1;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "unmarked";
    if (strncmp(mode, "kex_", 4) == 0) return run_kex(mode);
    return run_kem(mode);
}
EOF

LEVELS="128"
[ "${NGCC_LONG:-0}" = 1 ] && LEVELS="128 256 384 512"

flags_for() {
    case "$1" in
        128|256) echo "-std=c99 -O3 -g -mavx2 -mpclmul -mbmi2 -w" ;;
        *)       echo "-std=c99 -O3 -g -mavx -mavx2 -mbmi -mpclmul -w" ;;
    esac
}

run_one() { # cc_label cc_cmd level
    lbl=$1 cc=$2 L=$3
    d=$impl/TriQ-KEX-$L
    fl=$(flags_for "$L")
    bin=$tmp/${lbl}_${L}
    "$cc" $fl -I"$d" -I"$d/src/common" -I"$d/src/common/triq-$L" -I"$d/src/opt" -I"$d/src/opt/triq-$L" \
        "$tmp/drv.c" "$d/KEX_AlgorithmInstance.c" "$d/drng.c" "$d/auxfunc.c" \
        "$d/src/common/code.c" "$d/src/common/crypto_memset.c" "$d/src/common/fft.c" \
        "$d/src/common/kem.c" "$d/src/common/symmetric.c" "$d/src/opt/gf.c" \
        "$d/src/opt/triq-$L/gf2x.c" "$d/src/opt/triq_pke.c" "$d/src/opt/parsing.c" \
        "$d/src/opt/reed_muller.c" "$d/src/opt/triq-$L/reed_solomon.c" "$d/src/opt/vector.c" \
        -o "$bin" || bad "TriQ-KEX-$L ($lbl) build failed"

    for mode in unmarked seed sigma; do
        log=$tmp/${lbl}_${L}_${mode}.log
        valgrind --tool=memcheck --error-limit=no --undef-value-errors=yes "$bin" "$mode" >"$log" 2>&1 ||
            { cat "$log"; bad "TriQ-KEX-$L ($lbl) $mode run failed"; }
        grep -Fq "mode=$mode rc=0 ss_equal=1" "$log" || { cat "$log"; bad "TriQ-KEX-$L ($lbl) $mode ss_equal != 1"; }
        errs=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$log" | tail -n1)
        if [ "$mode" = seed ]; then
            [ "$errs" -gt 0 ] || bad "TriQ-KEX-$L ($lbl) seed-marked reported 0 errors"
            for ln in 78 89 94 95; do
                grep -Eq "vect_generate_random_support1 .*vector\.c:${ln}\)" "$log" ||
                    bad "TriQ-KEX-$L ($lbl) seed-marked missing vector.c:$ln hit"
            done
            seed_errs=$errs
        else
            [ "$errs" -eq 0 ] || { cat "$log"; bad "TriQ-KEX-$L ($lbl) $mode control had $errs errors (expected 0)"; }
            if [ "$mode" = unmarked ]; then unm_errs=$errs; else sig_errs=$errs; fi
        fi
    done
    echo "TriQ-KEX-$L optimized KEM ($lbl): unmarked=$unm_errs seed=$seed_errs (vector.c:78/89/94/95 hit) sigma=$sig_errs ss_equal=1"

    if [ "$L" = 128 ]; then
        for mode in kex_unmarked kex_seed kex_wkem; do
            log=$tmp/${lbl}_${L}_${mode}.log
            valgrind --tool=memcheck --error-limit=no --undef-value-errors=yes "$bin" "$mode" >"$log" 2>&1 ||
                { cat "$log"; bad "TriQ-KEX-$L ($lbl) $mode run failed"; }
            grep -Fq "mode=$mode kex_ss_equal=1" "$log" || { cat "$log"; bad "TriQ-KEX-$L ($lbl) $mode kex_ss_equal != 1"; }
            errs=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$log" | tail -n1)
            if [ "$mode" = kex_unmarked ]; then
                [ "$errs" -eq 0 ] || { cat "$log"; bad "TriQ-KEX-$L ($lbl) kex_unmarked had $errs errors"; }
                ku=$errs
            elif [ "$mode" = kex_seed ]; then
                [ "$errs" -gt 0 ] || bad "TriQ-KEX-$L ($lbl) kex_seed reported 0 errors"
                grep -Eq "vect_generate_random_support1 .*vector\.c:89\)" "$log" || bad "TriQ-KEX-$L ($lbl) kex_seed missing vector.c:89 hit"
                ks=$errs
            else
                [ "$errs" -gt 0 ] || bad "TriQ-KEX-$L ($lbl) kex_wkem reported 0 errors"
                grep -Eq "vect_generate_random_support1 .*vector\.c:89\)" "$log" || bad "TriQ-KEX-$L ($lbl) kex_wkem missing vector.c:89 hit"
                kw=$errs
            fi
        done
        echo "TriQ-KEX-128 full KEX session ($lbl): unmarked=$ku static_seed=$ks ephemeral_wkem_seed=$kw kex_ss_equal=1"
    fi
}

for L in $LEVELS; do
    run_one gcc gcc "$L"
    [ -n "$CL" ] && run_one clang "$CL" "$L"
done

echo "ATTACK $ID TriQ-KEX optimized CONFIRMED: static KEM and ephemeral wKEM decapsulation re-expand secret PKE seeds via vect_generate_random_support1 (vector.c:78/89/94/95) while unmarked and sigma-only controls report 0 Valgrind errors"
exit 0
