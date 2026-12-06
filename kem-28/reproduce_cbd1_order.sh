#!/bin/sh
# OAEP-NTRU: poly_cbd1 routes the input bits to coefficients in an interleaved order,
# while Algorithm 6 sets s[i] = t[i] - t[i+n] with t = BytesToBits(buf) (Algorithm 7).
# For the reference trees (all levels) and, with AVX2, the optimized trees, the driver
# 1. maps all 2n unit input bits through poly_cbd1 and counts those that land where
#    Algorithm 6 puts them (every bit must still reach exactly one coefficient);
# 2. rebuilds Algorithm 2 from the library's primitives: with poly_cbd1 it must equal
#    kem_enc byte for byte and decapsulate (control); with Algorithm 6 for e and inside
#    SOTPEncode, the unmodified kem_dec must reject every ciphertext;
# 3. applies Algorithm 5 as written to the (s, r) of each rebuild.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-28-6
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_cbd1_order.c
[ -f "$drv" ] || bad "driver $drv missing"
impl=kem-28/Implementations
for t in Reference Additional; do for n in 648 1296 2592; do
    f=$impl/${t}_Implementation/OAEP-NTRU-$n/poly.c
    grep -Fq 'r->coeffs[256*i + 16*l + 2*j + k] = (t1 & 0x1) - (t2 & 0x1);' "$f" || bad "$f poly_cbd1 differs"
    grep -Fq 't4 = a->coeffs[256*i + 16*l + 2*j + k] + t4;' "$f" || bad "$f poly_sotp_inv differs"
done; done
echo "source: poly_cbd1 and poly_sotp_inv use the same interleaved coefficient index in the reference and additional trees"
pdftotext -v >/dev/null 2>&1 && {
    pdftotext -f 8 -l 8 -layout kem-28/kem-28-spec.pdf - 2>/dev/null | grep -q 's\[i\] := (t\[i\]&1) − (t\[i + n\]&1)' ||
        bad "Algorithm 6 text not found on physical p. 8"
    echo "spec: Algorithm 6, physical p. 8: s[i] := (t[i]&1) - (t[i + n]&1)"
}

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
trees=Reference
grep -qw avx2 /proc/cpuinfo 2>/dev/null && trees="Reference Optimized" || echo "note: no AVX2; optimized trees not run"
for t in $trees; do for n in 648 1296 2592; do
    d=$impl/${t}_Implementation/OAEP-NTRU-$n
    if [ $t = Reference ]; then
        s='auxfunc.c drng.c poly.c ntt.c symmetric.c'; x='-O3 -fomit-frame-pointer'
    else
        s='auxfunc.c drng.c poly.c symmetric.c avx2.c ntt_asm_consts.c asm/ntt_full.s asm/invntt_full.s asm/baseinv_full.s asm/basemul_full.s asm/baseadd_full.s'
        [ $n = 648 ] || s=$(echo "$s" | sed 's/poly.c /poly.c ntt.c /')
        x='-O3 -fomit-frame-pointer -mavx2 -DOAEP_OPT'; [ $n = 2592 ] && x="$x -DOAEP2592_ASM_NTT"
    fi
    (cd "$d" && gcc $x -w -I. -o "$scratch/$t$n" "$drv" KEM_AlgorithmInstance.c $s) >"$scratch/cc$t$n" 2>&1 &
done; wait; done
for t in $trees; do for n in 648 1296 2592; do
    [ -x "$scratch/$t$n" ] || { cat "$scratch/cc$t$n"; bad "$t OAEP-NTRU-$n build failed"; }
    out=$("$scratch/$t$n" 20 2>/dev/null) || bad "$t OAEP-NTRU-$n run failed"
    echo "$out" | grep -v '^RESULT' | sed "s/^/$t OAEP-NTRU-$n: /"
    set -- $(echo "$out" | sed -n 's/^RESULT //p')
    [ $# -eq 10 ] || bad "$t OAEP-NTRU-$n: no RESULT line"
    [ "$3" -eq $((2 * n)) ] && [ "$2" -lt $((2 * n)) ] || bad "$t OAEP-NTRU-$n map"
    [ "$5" -eq "$4" ] && [ "$6" -eq "$4" ] || bad "$t OAEP-NTRU-$n control rebuild"
    [ "$7" -eq "$4" ] && [ "$8" -eq "$4" ] || bad "$t OAEP-NTRU-$n Algorithm 6 ciphertexts"
    [ "$9" -eq 0 ] && [ "${10}" -eq "$4" ] || bad "$t OAEP-NTRU-$n Algorithm 5"
    echo "ATTACK $id $t OAEP-NTRU-$n CONFIRMED: $2 of $3 input bits as in Algorithm 6; kem_dec rejects $8/$4 Algorithm 6 ciphertexts (control rebuild = kem_enc $5/$4); Algorithm 5 rejects the code's s in $(( $4 - $9 ))/$4"
done; done
exit 0
