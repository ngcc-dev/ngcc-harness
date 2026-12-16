#!/bin/sh
# kem-33-11: QUBE's DFR chain (Props. 2-5, Table 7) halves exact ties, but the submitted inner decoder
# resolves an exact tie by the lowest index, so whether a tie fails depends on the message.  Counting
# every tie as a failure, the same chain no longer certifies 2^-lambda for QUBE-256, -384 and -512.
#
# Default (about 15 seconds, one job): pins the cited source and specification lines; builds a copy of
# the submitted reference reed_muller.c / reed_solomon.c of QUBE-256, -384 and -512 with a driver; decodes
# 127 exactly tied error words for every sent byte (the outcome follows the low 7 bits of the byte);
# encodes the worst messages found through the submitted Reed-Solomon encoder; recomputes Table 7 and the
# count-every-tie bound in directed-rounding decimal arithmetic (python3 -B, standard library).
# NGCC_LONG=1: also a Monte Carlo of the decoder for those messages and for the a = 127 envelope
# (about 7 minutes on 2 jobs; NGCC_JOBS overrides).
# Exit 0 only if Table 7 is reproduced and the count-every-tie bound misses 2^-lambda at 256, 384 and 512.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-33-11
drv=$here/reproduce_tie_dfr.c
py=$here/reproduce_tie_dfr.py
[ -f "$drv" ] && [ -f "$py" ] || { echo "NOT CONFIRMED $id: driver files missing"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $id: python3 unavailable"; exit 77; }
R="kem-33/Implementations/Reference_Implementation"
X="kem-33/Implementations/Optimized_Implementation/src/x86"
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
need() { n=$(grep -nF -- "$2" "$1" | head -1 | cut -d: -f1); [ -n "$n" ] || { echo "NOT CONFIRMED $id: source changed: $1: $2" >&2; return 1; }; echo "$n"; }

for v in 128 192 256 384 512; do
    f=$R/qube-$v/src/ref/reed_muller.c
    a=$(need "$f" 'peak_pos = absolute > peak_abs_value ? i : peak_pos;') || exit 1
    b=$(need "$f" 'peak_pos |= 128 * (peak_value > 0);') || exit 1
    c=$(need "$f" 'transform[0] -= 64 * MULTIPLICITY;') || exit 1
    s=$(need "$R/qube-$v/src/ref/reed_solomon.c" 'memcpy(cdw_bytes + PARAM_N1 - PARAM_K, msg, PARAM_K);') || exit 1
    g=$(need "$R/qube-$v/src/common/kem.c" 'ret = qube_sym_g(g_out, m, sigma, h_pk);') || exit 1
    [ "$v" = 128 ] && echo "source: qube-*/src/ref/reed_muller.c:$a strict '>' keeps the lowest index among equal |peaks|, :$b sign to bit 7, :$c; reed_solomon.c:$s systematic (message in the last k1 symbols); kem.c:$g coins from G(m, salt, H(pk))"
done
for d in qube-1 qube-3 qube-4 qube-5; do
    a=$(need "$X/$d/reed_muller.c" 'for (int32_t i = 7; i >= 0; i--) {') || exit 1
    b=$(need "$X/$d/reed_muller.c" 'message |= _bit_scan_forward(peak_mask.u16[0] + peak_mask.u16[8]);') || exit 1
done
echo "source: optimized src/x86/qube-{1,3,4,5}/reed_muller.c:$a keeps the lowest row group with the peak, :$b the lowest column"
for v in 256:108:384 384:128:640 512:150:896; do
    set -- $(echo "$v" | tr ':' ' ')
    grep -Eq "define PARAM_N1 +$2\b" "$R/qube-$1/src/ref/parameters.h" && grep -Eq "define PARAM_N2 +$3\b" "$R/qube-$1/src/ref/parameters.h" ||
        bad "qube-$1 parameters.h does not have n1 = $2, n2 = $3 (Table 2)"
done

if command -v pdftotext >/dev/null 2>&1; then
    page() { pdftotext -layout -f "$1" -l "$1" kem-33/kem-33-spec.pdf - | tr -s ' \n\f' '   '; }
    chk() { case "$(page "$1")" in *"$2"*) ;; *) bad "specification text differs (p. $1: $2)" ;; esac; }
    chk 5 "we also follow exactly the definitions and code encod- ing/decoding algorithms given in [10"
    chk 14 "PKE scheme has a negligible DFR lower than"
    chk 15 "we directly borrow its calculations of DFR"
    chk 16 "every parameter set has its DFR level safely above the security pa- rameter"
    chk 19 "where δ is the decryption failure probability of PKE"
    chk 19 "we know QUBE.PKE also has a sufficiently low DFR"
    echo "spec: p. 5 RM decoding by reference to another specification; p. 14 FO needs a DFR below 2^-lambda; p. 15 DFR chain borrowed (Prop. 4 halves the tie term); p. 16 Table 7 'safely above'; p. 19 Theorems 2-3 take delta = the DFR"
else
    echo "note: pdftotext missing, specification text not pinned"
fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
for v in 256 384 512; do
    mkdir -p "$tmp/$v"
    cp "$R/qube-$v"/src/common/*.h "$R/qube-$v"/src/ref/*.h "$R/qube-$v/src/ref/reed_muller.c" "$R/qube-$v/src/ref/reed_solomon.c" \
       "$R/qube-$v/src/ref/gf.c" "$R/qube-$v/src/common/fft.c" "$R/qube-$v/src/common/crypto_memset.c" "$tmp/$v/" || bad "copy failed"
    cp "$drv" "$tmp/$v/driver.c"
    (cd "$tmp/$v" && gcc -std=gnu99 -O2 -I. -o w driver.c reed_solomon.c gf.c fft.c crypto_memset.c >cc.log 2>&1) ||
        { cat "$tmp/$v/cc.log"; bad "QUBE-$v build failed"; }
done

M256=7f7fffff7fffff7fff7fff7f7f7f7f7fffff7f7fffffffff7f7fffffff7fff7f
M384=e1d840c17fff841a7fff7f80e1d542ff7eff7fffa0ffff7ff8a242bb54af7f7f4fffbaffff7bb5ffeb29fc7f40d1d47f
M512=77c6ff7d1aff7ff7ffff657f2ca9ff9661ffff6771eac2f17ffd7fbb7fff838f46ffff927fac7fde7fff04ffffff38b6ff7ff2fffc1e597fdf7f7f7f61e8ffff
for v in 256 384 512; do
    out=$("$tmp/$v/w" tie) || { echo "$out"; bad "QUBE-$v tie decoding"; }
    echo "QUBE-$v $out"
    case "$out" in *"lost=16256 total=32512 rule_mismatches=0 lost_00=0 lost_40=64 lost_7f=127"*) ;; *) bad "QUBE-$v tie outcome" ;; esac
    eval m=\$M$v
    "$tmp/$v/w" rs "$m" > "$tmp/rs$v" || bad "QUBE-$v rs"
    echo "QUBE-$v worst message found $m: $(sed -n 's/.*count127=\([0-9]*\) systematic_match=1$/\1/p' "$tmp/rs$v") of $(sed -n 's/^rs n1=\([0-9]*\) .*/\1/p' "$tmp/rs$v") blocks with a = 127"
done
echo "CONFIRMED $id (tie rule) QUBE-256/384/512: for each of 127 exactly tied error words the submitted decoder returns the sent byte or the tied one by index alone; byte 0x00 loses no tie, 0x40 loses 64 and 0x7f all 127; over all 256 bytes 16256 of 32512 (the factor 1/2 of Prop. 4 is only this average)"

python3 -B "$py" bounds > "$tmp/bounds" || { cat "$tmp/bounds"; bad "Table 7 not reproduced"; }
grep -v '^RESULT' "$tmp/bounds"
for v in 128 192; do
    grep -q "^RESULT QUBE-$v table_ok=1 .* missed=0 met=1" "$tmp/bounds" || bad "QUBE-$v control: count-every-tie bound should meet 2^-$v"
done
for v in 256 384 512; do
    l=$(sed -n "s/^RESULT QUBE-$v table_ok=1 union_lo_log2=\([-0-9.]*\) target=$v missed=1 met=0 spec_log2=\([-0-9.]*\)$/\1 \2/p" "$tmp/bounds")
    [ -n "$l" ] || bad "QUBE-$v: count-every-tie bound does not miss 2^-$v"
    set -- $l
    echo "CONFIRMED $id QUBE-$v: Table 7's 2^$2 reproduced; with every tie counted as a failure the same chain bounds the failure rate only by 2^$1 (lower end of its rounding interval), above the 2^-$v target, so it no longer certifies it"
done
echo "controls: QUBE-128 and -192 stay below 2^-128 and 2^-192 with every tie counted (harvest note)"

if [ "${NGCC_LONG:-0}" = 1 ]; then
    J=${NGCC_JOBS:-2}
    : > "$tmp/jobs"
    for v in 256:151:191 384:267:319 512:384:447; do
        set -- $(echo "$v" | tr ':' ' ')
        w=$2
        while [ "$w" -le "$3" ]; do
            n=1000000; [ "$w" -lt $(($2 + 8)) ] && n=4000000
            echo "$tmp/$1/w mc $w $w $n $((7000 + w)) $tmp/mc$1_$w" >> "$tmp/jobs"; w=$((w + 1))
        done
    done
    xargs -P "$J" -L 1 sh -c '"$0" "$1" "$2" "$3" "$4" "$5" > "$6" 2>> "$6.log"' < "$tmp/jobs" || bad "Monte Carlo failed"
    cat "$tmp"/mc*.log | awk '$1 == "mccheck" { s += $2; m += $3 } END { printf "Monte Carlo: %d tie or failure samples cross-checked against the submitted decoder, %d mismatches\n", s, m; exit m != 0 }' ||
        bad "Monte Carlo disagrees with the submitted decoder"
    for v in 256 384 512; do
        low=$(sed -n 's/.*low7=\([0-9,]*\) .*/\1/p' "$tmp/rs$v")
        python3 -B "$py" estimate QUBE-$v "$low" "$tmp"/mc${v}_* | sed "s/^/QUBE-$v /"
    done
fi
exit 0
