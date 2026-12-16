#!/bin/sh
# kem-37-7: Theorem V.4 (p. 17) chooses a random codeword among equally near ones (proof, p. 30), but the
# submitted FHT decoder resolves an exact tie by the lowest index, so whether a tie fails depends on the
# message, which the density-interval attacker chooses.  Counting every tie as a failure, the Table 8
# chain no longer meets CDFR < eps = 2^-32 at TriQ-KEM-128.
#
# Default (about 5 seconds, one job): pins the cited source and specification lines; builds a copy of the
# submitted reference reed_muller.c / reed_solomon.c of TriQ-KEM-128 with a driver; decodes 127 exactly tied
# error words for every sent byte; encodes the worst message found through the submitted Reed-Solomon
# encoder; recomputes Table 6 (control) and the Table 8 attack DFR with and without the tie step in
# directed-rounding decimal arithmetic (python3 -B, standard library).
# NGCC_LONG=1: also a Monte Carlo of the decoder for that message and the a = 127 envelope (about
# 80 seconds on 2 jobs; NGCC_JOBS overrides).
# Exit 0 only if Table 6 is reproduced and the count-every-tie CDFR exceeds 2^-32 at TriQ-KEM-128 both in
# the reproduction and with the shift applied to the published Table 8 value.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-37-7
drv=$here/reproduce_tie_dfr.c
py=$here/reproduce_tie_dfr.py
[ -f "$drv" ] && [ -f "$py" ] || { echo "NOT CONFIRMED $id: driver files missing"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $id: python3 unavailable"; exit 77; }
R="kem-37/Implementations/Reference_Implementation"
O="kem-37/Implementations/Optimized_Implementation"
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
need() { n=$(grep -nF -- "$2" "$1" | head -1 | cut -d: -f1); [ -n "$n" ] || { echo "NOT CONFIRMED $id: source changed: $1: $2" >&2; return 1; }; echo "$n"; }

for v in 128 256 384 512; do
    f=$R/TriQ-KEM-$v/src/ref/reed_muller.c
    a=$(need "$f" 'peak_pos = absolute > peak_abs_value ? i : peak_pos;') || exit 1
    b=$(need "$f" 'peak_pos |= 128 * (peak_value > 0);') || exit 1
    c=$(need "$f" 'transform[0] -= 64 * MULTIPLICITY;') || exit 1
    s=$(need "$R/TriQ-KEM-$v/src/ref/reed_solomon.c" 'memcpy(cdw_bytes + PARAM_N1 - PARAM_K, msg_bytes, PARAM_K);') || exit 1
    g=$(need "$R/TriQ-KEM-$v/src/common/kem.c" 'hash_g(K_theta, hash_ek_kem, m, c_kem_t.salt);') || exit 1
    o1=$(need "$O/TriQ-KEM-$v/src/opt/reed_muller.c" 'for (int32_t i = 7; i >= 0; i--) {') || exit 1
    o2=$(need "$O/TriQ-KEM-$v/src/opt/reed_muller.c" 'message |= _bit_scan_forward(peak_mask.u16[0] + peak_mask.u16[8]);') || exit 1
done
echo "source: TriQ-KEM-*/src/ref/reed_muller.c:$a strict '>' keeps the lowest index among equal |peaks|, :$b sign to bit 7, :$c; reed_solomon.c:$s systematic (message in the last k/8 symbols); src/common/kem.c:$g coins from G(H(ek), m, salt); src/opt/reed_muller.c:$o1 lowest row group, :$o2 lowest column"
grep -Eq 'define PARAM_N1 +42\b' "$R/TriQ-KEM-128/src/ref/triq-128/parameters.h" && grep -Eq 'define PARAM_N2 +384\b' "$R/TriQ-KEM-128/src/ref/triq-128/parameters.h" &&
    grep -Eq 'define PARAM_DELTA +13\b' "$R/TriQ-KEM-128/src/ref/triq-128/parameters.h" || bad "TriQ-KEM-128 parameters.h differs from Table 3"

if command -v pdftotext >/dev/null 2>&1; then
    page() { pdftotext -layout -f "$1" -l "$1" kem-37/kem-37-spec.pdf - | tr -s ' \n\f' '   '; }
    chk() { case "$(page "$1")" in *"$2"*) ;; *) bad "specification text differs (p. $1: $2)" ;; esac; }
    chk 7 "decoding by the fast Hadamard transform (FHT)"
    chk 11 "upper bounds for the post-rejection CDFR are 2−32 , 2−64 , 2−96 , 2−128"
    chk 13 "The IND-CCA2 security follows from the FO reduction"
    chk 13 "the post-rejection CDFR gives the attack-aware density-interval failure bound used for the submitted parameter sets"
    chk 15 "CDFR < ε for the stated target"
    chk 17 "Theorem V.4 is used as the formal weight-wise RM failure upper bound"
    chk 18 "Since the DFR of the RM codes depends only on the error weight of e"
    chk 19 "TriQ-KEM-128 (384, 7) (13, 7) 32.09 ≤ 2−114.32 ≤ 2−34.32"
    chk 30 "then a codeword is randomly selected from S(e) as the decoding result"
    echo "spec: p. 7 FHT decoding, no tie rule; p. 11 targets 2^-32..2^-128; p. 13 IND-CCA2 rests on the CDFR; p. 15 CDFR < eps; p. 17 Theorem V.4; p. 18 'depends only on the error weight'; p. 19 Table 8 (13,7) 2^-114.32 / 2^-34.32; p. 30 random choice among the nearest codewords"
else
    echo "note: pdftotext missing, specification text not pinned"
fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
T=$R/TriQ-KEM-128
mkdir -p "$tmp/b"
cp "$T"/src/common/*.h "$T"/src/common/triq-128/*.h "$T"/src/ref/*.h "$T"/src/ref/triq-128/*.h \
   "$T/src/ref/reed_muller.c" "$T/src/ref/reed_solomon.c" "$T/src/ref/gf.c" "$T/src/common/fft.c" "$T/src/common/crypto_memset.c" "$tmp/b/" ||
    bad "copy failed"
cp "$drv" "$tmp/b/driver.c"
(cd "$tmp/b" && gcc -std=gnu99 -O2 -I. -o w driver.c reed_solomon.c gf.c fft.c crypto_memset.c >cc.log 2>&1) ||
    { cat "$tmp/b/cc.log"; bad "TriQ-KEM-128 build failed"; }

out=$("$tmp/b/w" tie) || { echo "$out"; bad "tie decoding"; }
echo "TriQ-KEM-128 $out"
case "$out" in *"lost=16256 total=32512 rule_mismatches=0 lost_00=0 lost_40=64 lost_7f=127"*) ;; *) bad "tie outcome" ;; esac
M=5a0afff4fa7f7fffe2fffff9e472d6ed
"$tmp/b/w" rs "$M" > "$tmp/rs" || bad "rs"
n127=$(sed -n 's/.*count127=\([0-9]*\) systematic_match=1$/\1/p' "$tmp/rs")
[ -n "$n127" ] || bad "rs output"
echo "TriQ-KEM-128 worst message found $M: $n127 of 42 blocks with a = 127"
echo "CONFIRMED $id (tie rule) TriQ-KEM-128: for each of 127 exactly tied error words the submitted decoder returns the sent byte or the tied one by index alone; byte 0x00 loses no tie, 0x40 loses 64 and 0x7f all 127; over all 256 bytes 16256 of 32512 (Theorem V.4's random choice is only this average)"

python3 -B "$py" bounds > "$tmp/bounds" || { cat "$tmp/bounds"; bad "Table 6 not reproduced"; }
grep -v '^RESULT' "$tmp/bounds"
for v in 256 384 512; do
    grep -q "^RESULT TriQ-KEM-$v nat_ok=1 .* own_meet=1 anchored_meet=1$" "$tmp/bounds" || bad "TriQ-KEM-$v control: count-every-tie CDFR should stay below its target"
done
l=$(sed -n 's/^RESULT TriQ-KEM-128 nat_ok=1 repro=\([-0-9.]*\) union=\([-0-9.]*\) shift=\([-0-9.]*\) own_cdfr=\([-0-9.]*\) anchored_cdfr=\([-0-9.]*\) eps=32 own_miss=1 anchored_miss=1 .*/\1 \2 \3 \4 \5/p' "$tmp/bounds")
[ -n "$l" ] || bad "TriQ-KEM-128: count-every-tie CDFR does not exceed 2^-32"
set -- $l
echo "CONFIRMED $id TriQ-KEM-128 (13,7): the Theorem V.4 chain gives 2^$1 here (Table 8: 2^-114.32); with every tie a failure 2^$2 (+$3 bits), so the certificate bounds the CDFR only by 2^$4 in this reproduction (2^$5 if the shift is applied to Table 8's 2^-34.32, an extrapolation), above eps = 2^-32"
python3 -B "$py" search "${NGCC_JOBS:-2}" > "$tmp/search" || { cat "$tmp/search"; bad "attack-pair search failed"; }
grep -v '^SEARCH' "$tmp/search"
grep -q '^SEARCH TriQ-KEM-128 pairs=28 spec_argmax=13,7 union_argmax=13,7 .* meet=0$' "$tmp/search" ||
    bad "TriQ-KEM-128: Table 8's pair (13,7) should stay the maximiser with every tie counted"
for v in 256 384 512; do
    grep -q "^SEARCH TriQ-KEM-$v pairs=45 spec_argmax=17,9 union_argmax=17,9 .* meet=1\$" "$tmp/search" ||
        bad "TriQ-KEM-$v: with every tie counted the CDFR bound should stay below its target over every pair"
done
echo "CONFIRMED $id: over the whole post-rejection domain (l0 <= gamma, l0 <= l1 < 2 l0; q = 2^80 for every pair) Table 8's pairs stay the maximisers with every tie counted; TriQ-KEM-256, -384 and -512 keep their targets (harvest note)"

if [ "${NGCC_LONG:-0}" = 1 ]; then
    J=${NGCC_JOBS:-2}
    : > "$tmp/jobs"
    w=151
    while [ "$w" -le 191 ]; do
        n=1000000; [ "$w" -lt 159 ] && n=4000000
        echo "$tmp/b/w mc $w $w $n $((7000 + w)) $tmp/mc_$w" >> "$tmp/jobs"; w=$((w + 1))
    done
    xargs -P "$J" -L 1 sh -c '"$0" "$1" "$2" "$3" "$4" "$5" > "$6" 2>> "$6.log"' < "$tmp/jobs" || bad "Monte Carlo failed"
    cat "$tmp"/mc_*.log | awk '$1 == "mccheck" { s += $2; m += $3 } END { printf "Monte Carlo: %d tie or failure samples cross-checked against the submitted decoder, %d mismatches\n", s, m; exit m != 0 }' ||
        bad "Monte Carlo disagrees with the submitted decoder"
    low=$(sed -n 's/.*low7=\([0-9,]*\) .*/\1/p' "$tmp/rs")
    python3 -B "$py" estimate "$low" "$tmp"/mc_[0-9]*
fi
exit 0
