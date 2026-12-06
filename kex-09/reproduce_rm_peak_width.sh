#!/bin/sh
# kex-09-9: the optimized TriQ-KEX-128 Reed-Muller peak search starts from
# width 1 << (5 + M/2) = 64 with M = 3 copies (src/opt/reed_muller.c:168), so it
# cannot rank Hadamard values above 64. A block at distance t (65 <= t <= 95)
# from one codeword and 192 - t from another decodes to whichever has the lower
# index, while the reference decoder returns the nearer one.
# Checks: the cited lines; a fixed block at distances 95/97 and random
# inside-radius blocks, optimized against reference, at the Makefile flags with
# GCC (and Clang if an x86-64 clang is present); TriQ-KEX-256 (M = 6) and a
# noiseless round trip as controls; honest BSC noise at the specification's
# p = 0.33746, optimized against reference; the natural DFR in the
# specification's model with the extra failures. NGCC_LONG=1: 10 million blocks.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kex-09-9
for t in gcc objcopy python3; do
    command -v $t >/dev/null 2>&1 || { echo "SKIP $ID: $t unavailable"; exit 77; }
done
for f in avx2 bmi2 pclmulqdq; do
    grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks $f"; exit 77; }
done
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
N=20000; [ "${NGCC_LONG:-0}" = 1 ] && N=240000
drv=$here/reproduce_rm_peak_width.c
T=kex-09/TriQ-KEX/Implementations/%s_Implementation/TriQ-KEX-%s
FL='-std=c99 -O3 -mavx2 -mpclmul -mbmi2'
O=$(printf $T Optimized 128)
grep -Fq 'int32_t width = 1 << (5 + MULTIPLICITY / 2);' "$O/src/opt/reed_muller.c" || bad "reed_muller.c:168 differs"
grep -Fq '#define MULTIPLICITY CEIL_DIVIDE(PARAM_N2, 128)' "$O/src/opt/reed_muller.c" || bad "reed_muller.c differs"
grep -q '#define PARAM_N2  *384' "$O/src/opt/triq-128/parameters.h" || bad "PARAM_N2 differs"
CL=
for c in clang-21 clang; do
    command -v $c >/dev/null 2>&1 && $c -dumpmachine 2>/dev/null | grep -q '^x86_64' && { CL=$c; break; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
ren='--redefine-sym reed_muller_encode=ref_reed_muller_encode --redefine-sym reed_muller_decode=ref_reed_muller_decode --redefine-sym encode=ref_encode --redefine-sym hadamard=ref_hadamard --redefine-sym expand_and_sum=ref_expand_and_sum --redefine-sym find_peaks=ref_find_peaks'
build() { # cc level out
    o=$(printf $T Optimized $2) r=$(printf $T Reference $2)
    gcc -std=c99 -O3 -w -I$r/src/common -I$r/src/common/triq-$2 -I$r/src/ref -I$r/src/ref/triq-$2 \
        -c -o "$3.ref.o" "$r/src/ref/reed_muller.c" && objcopy $ren "$3.ref.o" &&
    $1 $FL -w -DWITH_REF -I$o/src/common -I$o/src/common/triq-$2 -I$o/src/opt -I$o/src/opt/triq-$2 \
        -o "$3" "$drv" "$o/src/opt/reed_muller.c" "$3.ref.o"
}
build gcc 128 "$tmp/g128" & build gcc 256 "$tmp/g256" &
[ -n "$CL" ] && build $CL 128 "$tmp/c128" &
wait
[ -x "$tmp/g128" ] && [ -x "$tmp/g256" ] || bad "build failed"
for b in g128 g256 ${CL:+c128}; do
    case $b in g*) cc=gcc;; *) cc=$CL;; esac
    L=${b#?}
    echo "TriQ-KEX-$L optimized, $cc $FL:"
    for m in rt width sweep; do "$tmp/$b" $m | sed 's/^/  /'; done
done
"$tmp/g128" rt | grep -q ': 0/' || bad "noiseless round trip fails at the Makefile flags"
"$tmp/g128" width | grep -q 'optimized 0x10, reference 0x62' || bad "fixed block decoded correctly"
"$tmp/g256" width | grep -q 'optimized 0x62, reference 0x62' || bad "TriQ-KEX-256 control wrong"
"$tmp/g256" sweep | grep -q 'optimized wrong 0, reference wrong 0' || bad "TriQ-KEX-256 control wrong"
s=$("$tmp/g128" sweep)
w=$(echo "$s" | sed -n 's/.*optimized wrong \([0-9]*\), reference wrong \([0-9]*\)$/\1 \2/p')
[ "${w% *}" -gt 0 ] && [ "${w#* }" -eq 0 ] || bad "sweep: $s"
echo "honest noise, TriQ-KEX-128, gcc:"
m=$("$tmp/g128" bsc 0.33746 $N) || bad "bsc run failed"
echo "  $m"
echo "TriQ-KEX-128 natural DFR model:"
python3 -B "$here/reproduce_rm_peak_width.py" | sed 's/^/  /' || bad "model failed"
echo "ATTACK $ID TriQ-KEX-128 CONFIRMED: optimized decoder returns the farther codeword for $(echo "$s" | sed 's/.*: \([0-9]*\) blocks.*optimized wrong \([0-9]*\),.*/\2 of \1/') inside-radius blocks (reference: 0); honest noise: $(echo "$m" | sed 's/.*blocks; //')"
exit 0
