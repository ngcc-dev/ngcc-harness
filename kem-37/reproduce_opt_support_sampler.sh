#!/bin/sh
# kem-37-1 (optimized trees): optimized TriQ-KEM decapsulation re-expands its
# persistent secret PKE seed (dk_pke) on every call via triq_dk_pke_from_string
# -> vect_sample_fixed_weight1 -> vect_generate_random_support1
# (src/opt/vector.c:70-101), which branches on secret-derived rejection and
# duplicate checks and refills XOF bytes conditionally. The masked FO selection
# (src/common/kem.c:205-211) runs afterward and does not hide this trace.
# Checks: source call chain and SEED_BYTES in all four optimized trees
# (128/256/384/512); Valgrind memcheck on optimized TriQ-KEM-128 (and
# 256/384/512 when NGCC_LONG=1) compiled with GCC (and x86_64 Clang if present)
# at the submitted -O3 AVX2 flags: unmarked control (0 errors, ss_equal=1),
# dk_pke seed-marked (>0 errors hitting vector.c:78/89/94/95, ss_equal=1), and
# sigma-only control (0 errors, ss_equal=1).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-37-1
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

impl=kem-37/Implementations/Optimized_Implementation
for spec in "128:16" "256:32" "384:48" "512:64"; do
    L=${spec%:*}
    SB=${spec#*:}
    d=$impl/TriQ-KEM-$L
    [ -d "$d" ] || bad "$d missing"
    grep -Fq 'result = triq_pke_decrypt((uint64_t *)m_prime, dk_pke, &c_kem_t.c_pke);' "$d/src/common/kem.c" || bad "$d kem.c:192 differs"
    grep -Fq 'K_prime[i] = (K_prime[i] & result) ^ (K_bar[i] & ~result);' "$d/src/common/kem.c" || bad "$d kem.c:210 differs"
    grep -Fq 'triq_dk_pke_from_string(y, dk_pke);' "$d/src/opt/triq_pke.c" || bad "$d triq_pke.c:218 differs"
    grep -Fq 'xof_init(&dk_xof_ctx, dk_pke, SEED_BYTES);' "$d/src/opt/parsing.c" &&
        grep -Fq 'vect_sample_fixed_weight1(&dk_xof_ctx, y, PARAM_OMEGA);' "$d/src/opt/parsing.c" || bad "$d parsing.c:19-22 differs"
    grep -Fq 'void vect_generate_random_support1(' "$d/src/opt/vector.c" &&
        grep -Fq '} while (support[i] >= UTILS_REJECTION_THRESHOLD);' "$d/src/opt/vector.c" &&
        grep -Fq 'if (support[k] == support[i]) {' "$d/src/opt/vector.c" &&
        grep -Fq 'vect_generate_random_support1(ctx, support, weight);' "$d/src/opt/vector.c" || bad "$d vector.c:70-101/188-192 differs"
    grep -Eq "^[[:space:]]*#define[[:space:]]+SEED_BYTES[[:space:]]+${SB}\b" "$d/src/opt/triq-$L/parameters.h" || bad "$d SEED_BYTES != $SB"
done
echo "source: all four optimized TriQ-KEM trees (128/256/384/512, SEED_BYTES=16/32/48/64) call vect_generate_random_support1 on dk_pke during decapsulation"

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $ID: optimized tree is x86-64 only"; exit 77 ;; esac
for f in avx2 bmi1 pclmulqdq; do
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

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-kem37-opt-sup.XXXXXX") || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

cat > "$tmp/drv.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "api.h"
#include "drng.h"
#include "parameters.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "unmarked";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 1);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES];
    unsigned char ss1[CRYPTO_BYTES], ss2[CRYPTO_BYTES];
    unsigned long long pk_len = 0, sk_len = 0, ct_len = 0, ss1_len = 0, ss2_len = 0;

    if (kem_keygen(pk, &pk_len, sk, &sk_len) != 0) return 3;
    if (kem_enc(pk, pk_len, ss1, &ss1_len, ct, &ct_len) != 0) return 4;

    if (strcmp(mode, "seed") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + PUBLIC_KEY_BYTES, SEED_BYTES);
    } else if (strcmp(mode, "sigma") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + PUBLIC_KEY_BYTES + SEED_BYTES, PARAM_SECURITY_BYTES);
    }

    int rc = kem_dec(sk, sk_len, ct, ct_len, ss2, &ss2_len);
    VALGRIND_MAKE_MEM_DEFINED(ss2, CRYPTO_BYTES);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    int eq = (rc == 0 && ss1_len == ss2_len && memcmp(ss1, ss2, CRYPTO_BYTES) == 0);
    printf("mode=%s rc=%d ss_equal=%d\n", mode, rc, eq);
    return eq ? 0 : 1;
}
EOF

FL='-std=c99 -O3 -g -mavx -mavx2 -mbmi -mpclmul -w'
LEVELS="128"
[ "${NGCC_LONG:-0}" = 1 ] && LEVELS="128 256 384 512"

run_one() { # cc_label cc_cmd level
    lbl=$1 cc=$2 L=$3
    d=$impl/TriQ-KEM-$L
    bin=$tmp/${lbl}_${L}
    "$cc" $FL -I"$d" -I"$d/src/opt/triq-$L" -I"$d/src/opt" -I"$d/src/common" -I"$d/src/common/triq-$L" \
        "$tmp/drv.c" "$d/KEM_AlgorithmInstance.c" "$d/drng.c" "$d/auxfunc.c" \
        "$d/src/common/code.c" "$d/src/common/crypto_memset.c" "$d/src/common/fft.c" \
        "$d/src/common/kem.c" "$d/src/common/symmetric.c" "$d/src/opt/gf.c" \
        "$d/src/opt/triq-$L/gf2x.c" "$d/src/opt/triq_pke.c" "$d/src/opt/parsing.c" \
        "$d/src/opt/reed_muller.c" "$d/src/opt/triq-$L/reed_solomon.c" "$d/src/opt/vector.c" \
        -o "$bin" || bad "TriQ-KEM-$L ($lbl) build failed"

    for mode in unmarked seed sigma; do
        log=$tmp/${lbl}_${L}_${mode}.log
        valgrind --tool=memcheck --error-limit=no --undef-value-errors=yes "$bin" "$mode" >"$log" 2>&1 ||
            { cat "$log"; bad "TriQ-KEM-$L ($lbl) $mode run failed"; }
        grep -Fq "mode=$mode rc=0 ss_equal=1" "$log" || { cat "$log"; bad "TriQ-KEM-$L ($lbl) $mode ss_equal != 1"; }
        errs=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$log" | tail -n1)
        [ -n "$errs" ] || bad "TriQ-KEM-$L ($lbl) $mode missing Valgrind ERROR SUMMARY"
        if [ "$mode" = seed ]; then
            [ "$errs" -gt 0 ] || bad "TriQ-KEM-$L ($lbl) seed-marked reported 0 errors"
            for ln in 78 89 94 95; do
                grep -Eq "vect_generate_random_support1 .*vector\.c:${ln}\)" "$log" ||
                    bad "TriQ-KEM-$L ($lbl) seed-marked missing vector.c:$ln hit"
            done
            seed_errs=$errs
        else
            [ "$errs" -eq 0 ] || { cat "$log"; bad "TriQ-KEM-$L ($lbl) $mode control had $errs errors (expected 0)"; }
            if [ "$mode" = unmarked ]; then unm_errs=$errs; else sig_errs=$errs; fi
        fi
    done
    echo "TriQ-KEM-$L optimized ($lbl): unmarked=$unm_errs seed=$seed_errs (vector.c:78/89/94/95 hit) sigma=$sig_errs ss_equal=1"
}

for L in $LEVELS; do
    run_one gcc gcc "$L"
    [ -n "$CL" ] && run_one clang "$CL" "$L"
done

echo "ATTACK $ID TriQ-KEM optimized CONFIRMED: secret PKE seed (dk_pke) triggers secret-dependent branches in vect_generate_random_support1 (vector.c:78/89/94/95) during decapsulation while unmarked and sigma-only controls report 0 Valgrind errors"
exit 0
