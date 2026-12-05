#!/bin/sh
# kex-09-6: in a session whose peer key is the initiator's own key, a
# keyless attacker reflects CT_A into the CT_B slot of M2; A's decapsulation
# gives K_B = K_A, the two G terms cancel (KEX_AlgorithmInstance.c:285-291 at
# 128), and the session key is G(KDF(s, K_T), ST) with K_T chosen by the
# attacker. Builds the unmodified reference trees (Makefile flags) and the
# optimized TriQ-KEX-128 tree with GCC; KEX_AlgorithmInstance.c is identical
# between reference and optimized at every level.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-09-6
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_self_reflection.c
[ -f "$drv" ] || bad "driver $drv missing"
impl=kex-09/TriQ-KEX/Implementations
for L in 128 256 384 512; do
    r=$impl/Reference_Implementation/TriQ-KEX-$L/KEX_AlgorithmInstance.c
    o=$impl/Optimized_Implementation/TriQ-KEX-$L/KEX_AlgorithmInstance.c
    [ -f "$r" ] && [ -f "$o" ] || bad "TriQ-KEX-$L sources not found"
    cmp -s "$r" "$o" || bad "reference and optimized KEX_AlgorithmInstance.c differ at $L"
    grep -Fq 'ss[i] = g1[i] ^ g2[i] ^ g3[i];' "$r" || bad "XOR combination not found at $L"
    [ "$(grep -Fc 'triq_fsxy_prf(g' "$r")" = 3 ] && [ "$(grep -Fc 'st, st_len, "TriQ-FSXY-G")' "$r")" = 3 ] ||
        bad "the three G calls no longer share one label and ST at $L"
    grep -Fq 'if (crypto_kem_dec(k_b, ct_b, ska + SK_KEM_OFF) != 0) return -65;' "$r" || bad "kex_derive_ss_a differs at $L"
done
echo "source: SK = G(K_A',ST) ^ G(K_B',ST) ^ G(K_T',ST) with one label and one ST; kex_derive_ss_a does not compare pkb with its own key or CT_B with CT_A (all eight trees)"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
build() { # tree level variant
    t=$impl/$1_Implementation/TriQ-KEX-$2; v=$3
    s=$(sed -n '/static const unsigned char kdf_s\[SEED_BYTES\] = {/,/};/p' "$t/KEX_AlgorithmInstance.c" | sed '1d;$d' | tr -d ' \n')
    [ -n "$s" ] || return 1
    if [ "$v" = ref ]; then
        src="src/ref/gf.c src/ref/gf2x.c src/ref/triq_pke.c src/ref/parsing.c src/ref/reed_muller.c src/ref/reed_solomon.c src/ref/vector.c"; x=""
    else
        src="src/opt/gf.c src/opt/triq-$2/gf2x.c src/opt/triq_pke.c src/opt/parsing.c src/opt/reed_muller.c src/opt/triq-$2/reed_solomon.c src/opt/vector.c"; x="-mavx2 -mpclmul -mbmi2"
    fi
    (cd "$t" && gcc -std=c99 -O3 -w $x "-DKDF_S={$s}" -I. -Isrc/common -Isrc/common/triq-$2 -Isrc/$v -Isrc/$v/triq-$2 \
        -o "$scratch/$v$2" "$drv" KEX_AlgorithmInstance.c drng.c auxfunc.c src/common/code.c src/common/crypto_memset.c \
        src/common/fft.c src/common/kem.c src/common/symmetric.c $src) >"$scratch/cc_$v$2" 2>&1
}
sets="ref128 ref256 ref384 ref512"
build Reference 128 ref & build Reference 256 ref & build Reference 384 ref & build Reference 512 ref &
if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo && grep -qw pclmulqdq /proc/cpuinfo; then
    build Optimized 128 opt & sets="$sets opt128"
else
    echo "note: CPU lacks AVX2/BMI2/PCLMUL; optimized TriQ-KEX-128 not run"
fi
wait
ok=0
for b in $sets; do
    [ -x "$scratch/$b" ] || { cat "$scratch/cc_$b"; bad "$b build failed"; }
    L=${b#???}; kind=reference; [ "${b%???}" = opt ] && kind=optimized
    "$scratch/$b" >"$scratch/out_$b"; rc=$?
    sed "s/^/TriQ-KEX-$L $kind: /" "$scratch/out_$b"
    [ $rc = 0 ] && grep -q '^RESULT reflected=3/3 bad=0' "$scratch/out_$b" || bad "TriQ-KEX-$L $kind: unexpected result (rc=$rc)"
    echo "ATTACK $id TriQ-KEX-$L $kind CONFIRMED: 3/3 reflected self-sessions return 0 with a key the attacker computed from public data and its own K_T; controls (distinct peer, fresh CT_B) 0/6; honest A-B exchanges and honest self-sessions agree"
    ok=$((ok + 1))
done
[ $ok -gt 0 ] || bad "nothing ran"
exit 0
