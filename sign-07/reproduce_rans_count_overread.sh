#!/bin/sh
# sign-07-11: sigDecode copies each 2-byte rANS section count from the signature
# and passes it to decode_rans without a bound (encodings.c:1520/1526, 1537,
# 1544); decode_rans sets buf_end = buf + len (:1420) and the decoder reads
# while ptr < buf_end (rans.h:145-147). A signature of exactly SIGNATUREBYTES
# whose z2 count is 0xFFFF therefore makes CS_Verify read past its end.
# Checks, for the three reference and three optimized trees: an honest
# signature placed against an inaccessible page verifies; the crafted
# signature faults there; the smallest zero-filled slack that avoids the fault
# is measured (and the signature is then rejected); AddressSanitizer reports a
# heap-buffer-overflow READ in decode_rans/sigDecode on an exactly sized
# heap copy.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-07-11: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-07-11: $1"; exit 1; }
drv=$here/reproduce_rans_count_overread.c
impl=sign-07/Implementations
[ -d sign-07/patches/common ] || bad "sign-07/patches/common not found"
for d in "$impl"/Reference_Implementation/CS-* "$impl"/Optimized_Implementation/CS-*; do
    e=$d/encodings.c
    [ "$(sed -n '/^int sigDecode/,/^}/p' "$e" | grep -c 'memcpy((int32_t\*)&cnt, sig, 2);')" = 4 ] &&
        sed -n '/^int sigDecode/,/^}/p' "$e" | grep -Fq 'if (decode_rans((int32_t*)&z[l + 1], k * n, sig + 2, cnt, dsyms_z2, M_HB_Z2, symbol_z2, SCALE_BITS - 1))' &&
        grep -Fq 'const uint8_t* buf_end = buf + len;' "$e" &&
        grep -Fq 'do x = (x << 8) | *ptr++; while (x < RANS_BYTE_L);' "$d/rans.h" || bad "$d differs from the archive"
done
echo 'source: sigDecode passes the unchecked in-band counts to decode_rans in all six trees'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
asan=yes
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" || asan=
src='auxfunc.c bits-hints.c conversion.c cs.c drng.c encodings.c ntt.c sampling.c'
fl="-w -fpermissive -fcommon -I. -I$PWD/sign-07/patches/common"
for t in Reference Optimized; do for L in 128 256 512; do
    d=$impl/${t}_Implementation/CS-$L
    (cd "$d" && gcc -O2 $fl -o "$scratch/$t$L" "$drv" $src -lm) >"$scratch/c$t$L" 2>&1 &
    [ -n "$asan" ] && (cd "$d" && gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer $fl -o "$scratch/a$t$L" "$drv" $src -lm) >"$scratch/d$t$L" 2>&1 &
done; done
wait
for t in Reference Optimized; do for L in 128 256 512; do
    [ -x "$scratch/$t$L" ] || { cat "$scratch/c$t$L"; bad "$t CS-$L build failed"; }
    out=$("$scratch/$t$L") || { echo "$out"; bad "$t CS-$L run failed"; }
    echo "$t CS-$L: $out" | tr '\n' ' '; echo
    echo "$out" | grep -q 'honest signature ending at a guard page: accepted' || bad "$t CS-$L honest control failed"
    echo "$out" | grep -q 'crafted full-length signature at a guard page: FAULT; it reads [0-9]* bytes past the signature' &&
        echo "$out" | grep -q 'rejected with' || bad "$t CS-$L crafted signature did not over-read"
    if [ -n "$asan" ]; then
        [ -x "$scratch/a$t$L" ] || { cat "$scratch/d$t$L"; bad "$t CS-$L ASan build failed"; }
        ASAN_OPTIONS=detect_leaks=0 "$scratch/a$t$L" asan >"$scratch/o" 2>&1
        grep -q 'heap-buffer-overflow' "$scratch/o" && grep -q 'in decode_rans' "$scratch/o" && grep -q 'in sigDecode' "$scratch/o" &&
            grep -q "0 bytes after [0-9]*-byte region" "$scratch/o" || { tail -20 "$scratch/o"; bad "$t CS-$L: no ASan over-read"; }
        echo "  ASan: $(grep -m1 'READ of size' "$scratch/o" | sed 's/ at 0x[0-9a-f]*//') in decode_rans, $(grep -m1 'bytes after' "$scratch/o" | sed 's/^0x[0-9a-f]* //')"
    fi
done; done
echo 'ATTACK sign-07-11 CS-128/256/512 reference and optimized CONFIRMED: a full-length signature with an in-band count of 0xFFFF makes verification read past the signature'
exit 0
