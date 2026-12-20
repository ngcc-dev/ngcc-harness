#!/bin/sh
# sign-16-8: Octarine poly_pack5_avx stores one byte past the 640-byte packed
# polynomial. The last .Lpack5_loop iteration (r9 = 620) writes 16 bytes at
# offset 625, so byte 640 is written; .Lpack5_last then writes 630..639 only.
#   Source: the loop bound and the 16-byte store in arith/packing_avx.S, one
#   file in all six AVX2 trees; 5-bit packing is used only for the
#   Octarine-256 commitment w1 (24 - 18 - 1 bits).
#   Runtime: every AVX2 packer and unpacker is run against the scalar packer
#   with 64 canary bytes and against a PROT_NONE page; only the 5-bit packer
#   writes past its output, by exactly one byte, always 0x00. Then
#   Octarine-256 is built with the Makefile flags from the optimized,
#   additional and reference trees: signatures verify, altered messages are
#   rejected, and the optimized keys and signatures equal the reference ones.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-16-8
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2"; exit 77; }
I=sign-16/Implementations
drv="$here/reproduce_pack5_overrun.c"
[ -f "$drv" ] || bad "driver missing"

s0="$I/Optimized_Implementation/Octarine-256/arith/packing_avx.S"
for tr in Optimized Additional; do
    for s in 128 256 512; do
        cmp -s "$s0" "$I/${tr}_Implementation/Octarine-$s/arith/packing_avx.S" || bad "$tr Octarine-$s packing_avx.S differs"
    done
done
loop=$(tr -d '\r' <"$s0" | sed -n '/^poly_pack5_avx:/,/^\.size poly_pack5_avx/p')
echo "$loop" | grep -q 'vextracti128 XMMWORD PTR \[rdi + r9 + 5\], ymm0, 1' || bad "16-byte store not found"
echo "$loop" | grep -q 'cmp r8, 4032' || bad "loop bound not found"
for s in 128 256 512; do
    p="$I/Optimized_Implementation/Octarine-$s/parameters.h"
    grep -q "RRLWR_SIGN_PACKED_POLYW1_LEN (RRLWR_N\*(RRLWR_SIGN_LOGQ-RRLWR_SIGN_LOG_GAMMA2-1)/8)" "$p" || bad "w1 length macro changed"
done
echo 'source: .Lpack5_loop runs while r8 < 4032 and stores 16 bytes at r9 + 5; one packing_avx.S in all six AVX2 trees'

t=$(mktemp -d) || exit 2
trap 'rm -rf -- "$t"' EXIT HUP INT TERM
OF='-O3 -mavx2 -mbmi2 -flto -fno-semantic-interposition -funroll-loops -fno-inline-functions-called-once -fomit-frame-pointer'
ok=1
for tr in Optimized Additional Reference; do
    d="$I/${tr}_Implementation/Octarine-256"
    if [ $tr = Reference ]; then f='-O3'; a=''; else f=$OF; a='arith/packing_avx.S'; fi
    (cd "$d" && gcc -I. -Iarith -Iutils -DRRLWR_SECURITY_LEVEL=256 $f -w -DOCT_LABEL="\"$tr-256\"" \
        -o "$t/u$tr" "$drv" arith/packing.c $a) >"$t/cc" 2>&1 || { tail -20 "$t/cc"; bad "$tr unit build failed"; }
    "$t/u$tr" unit >"$t/o$tr" || { cat "$t/o$tr"; bad "$tr: a packer disagrees with the scalar packer"; }
    grep 'bits= 5 ' "$t/o$tr"
    echo "  ($(grep -c 'canary-overwritten=0/2003 bytes-past-end=0 nonzero-tail-bytes=0 guard-pack=ok guard-unpack=ok' "$t/o$tr") of $(grep -c . "$t/o$tr") bit lengths in bounds, packed bytes equal to the scalar packer)"
    if [ $tr = Reference ]; then
        grep -v 'canary-overwritten=0/' "$t/o$tr" | grep -q . && bad "the scalar reference packer writes past its output"
    else
        grep 'bits= 5 ' "$t/o$tr" | grep -q 'canary-overwritten=2003/2003 bytes-past-end=1 nonzero-tail-bytes=0 guard-pack=SIGSEGV guard-unpack=ok' ||
            bad "$tr: the 5-bit packer does not write exactly one zero byte past its output"
        grep -v 'bits= 5 ' "$t/o$tr" | grep -v 'canary-overwritten=0/2003 bytes-past-end=0 nonzero-tail-bytes=0 guard-pack=ok guard-unpack=ok' |
            grep -q . && bad "$tr: another packer writes past its output"
    fi
done
echo 'unit: only poly_pack5_avx writes past its output, one byte, always 0x00, in the optimized and additional trees; the reference packer stays in bounds'

c='arith/fprime.c arith/poly.c arith/ring.c arith/packing.c arith/uniform.c sign_ring.c sign.c crt.c'
s='arith/ntt.S arith/intt.S arith/pointwise.S arith/poly_avx.S arith/packing_avx.S crt_avx.S'
build() { # label dir flags sources
    (cd "$2" && gcc -I. -Iarith -Iutils -Iutils/keccak4x -DRRLWR_SECURITY_LEVEL=256 $3 -w -DOCT_E2E -DOCT_LABEL="\"$1\"" \
        -o "$t/e$1" "$drv" $4) >"$t/cc" 2>&1 || { tail -20 "$t/cc"; bad "$1 build failed"; }
}
build Optimized-256 "$I/Optimized_Implementation/Octarine-256" "$OF" "$c $s utils/auxfunc.c utils/drng.c" &
build Additional-256 "$I/Additional_Implementation/Octarine-256" "$OF" \
    "$c $s utils/fips202.c utils/fips202x4.c utils/keccak4x/KeccakP-1600-times4-SIMD256.c utils/drng.c" &
build Reference-256 "$I/Reference_Implementation/Octarine-256" '-O3' "$c utils/auxfunc.c utils/drng.c" &
wait
for b in Optimized-256 Additional-256 Reference-256; do
    [ -x "$t/e$b" ] || bad "$b build failed"
    "$t/e$b" e2e 3 20 >"$t/r$b" || { cat "$t/r$b"; bad "$b: an honest signature failed or an altered message verified"; }
    cat "$t/r$b"
done
do_=$(sed 's/.*digest //' "$t/rOptimized-256"); dr=$(sed 's/.*digest //' "$t/rReference-256")
[ "$do_" = "$dr" ] || bad "optimized and reference keys or signatures differ"
echo 'e2e: Octarine-256 signs and verifies in all three trees; optimized keys and signatures equal the reference ones'
echo "ATTACK $ID: poly_pack5_avx writes one zero byte past the 640-byte Octarine-256 w1 polynomial in the optimized and additional trees: CONFIRMED"
exit 0
