#!/bin/sh
# kem-26: the inner decoder resolves exact ties by symbol index, so the decoding outcome of a
# fixed error word depends on the message, and section 2.7.3's dither does not change the
# decoder's input.  Pins the cited source and specification lines, builds the submitted
# code_layer.c of the four reference sets with a driver, decodes one error word for chosen and
# random messages, and evaluates Eq. (67) for the best, uniform and worst message from
# Monte Carlo block statistics (NSS-HQC-128 by default, all four sets with NGCC_LONG=1).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-26-8
drv=$here/reproduce_tie_rule.c
B="kem-26/Implementations and Test_Vectors/Implementations"
[ -f "$drv" ] || { echo "NOT CONFIRMED $id: missing $drv"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }

fail=0
need() { grep -qF -- "$2" "$1" || { echo "NOT CONFIRMED $id: source changed: $1: $2"; fail=1; }; }
for t in Reference_Implementation Optimized_Implementation; do
    for v in 128 256 384 512; do
        f=$B/$t/HQC-$v/code_layer.c; c=$B/$t/HQC-$v/nss_hqc_core.c
        need "$f" 'corr += (got == expected) ? 1 : -1;'
        need "$f" 'if (corr > best) {'
        need "$f" 'erased[i] = (uint8_t)(reliability * NSS_HQC_TAU_DEN < threshold);'
        need "$f" 'if (erased[i] != 0u && reliability_values[i] >= best_rel) {'
        need "$c" 'code = (sum * (NSS_HQC_Q - 1u) + NSS_HQC_MULT / 2u) / NSS_HQC_MULT;'
        need "$c" 'fill = (uint8_t)(code >= (NSS_HQC_Q / 2u));'
        need "$c" 'quant_decompress(cw, ct + NSS_HQC_N_BYTES);'
    done
done
[ $fail -eq 0 ] || exit 1
echo "source: all 8 trees maximise the signed correlation over 256 symbols with a strict '>' (ties to the lowest symbol), erase below tau, and quantise by 5-bit majority"

if command -v pdftotext >/dev/null 2>&1; then
    txt=$(pdftotext -layout kem-26/kem-26-spec.pdf - | tr -s ' \n\f' '   ' | tr -s ' ')
    for ph in "holds uniformly over all messages" "arg max" "Let 𝑃RM ( 𝑝) denote the ML decoding failure probability" \
              "Since each decapsulation query fails with probability at most DFRNSS" "where 𝛿 = DFRNSS is the cor"; do
        case "$txt" in *"$ph"*) ;; *) echo "NOT CONFIRMED $id: specification text differs ($ph)"; exit 1 ;; esac
    done
    echo "spec: 2.7.3 says the dither makes the DFR analysis hold uniformly over all messages; Eq. (11) is an arg max with no tie rule; Theorem 18 takes delta = DFR_NSS per query"
fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
for v in 128 256 384 512; do
    d=$B/Reference_Implementation/HQC-$v
    gcc -std=c99 -O2 -Wall -Wextra -I"$d" -o "$tmp/w$v" "$drv" "$d/code_layer.c" -lm >"$tmp/log" 2>&1 ||
        { cat "$tmp/log"; echo "NOT CONFIRMED $id: NSS-HQC-$v build failed"; exit 1; }
done

# 1. one error word, many messages
for v in 128 256 384 512; do
    out=$("$tmp/w$v" decode) || { echo "$out"; echo "NOT CONFIRMED $id: NSS-HQC-$v decode test"; fail=1; continue; }
    echo "$out" | sed "s/^/NSS-HQC-$v /"
done
[ $fail -eq 0 ] || exit 1
echo "CONFIRMED $id (tie rule) NSS-HQC-128/256/384/512: one error word with (n1-k1)/2 wrong blocks and one exactly tied, unerased block decodes for m = 0 and fails for m = (0xFF,0,...,0); for 64 random messages the outcome follows bit 1 of the tied RS symbol; the quantiser residue does not depend on the code or dither bit"

# 2. Eq. (67) for the best, uniform and worst message (Monte Carlo block statistics)
peff() { awk -v n="$1" -v ws="$2" -v wr="$3" -v we="$4" -v q="$5" 'BEGIN {
    t = exp(ws * wr * log(1 - 2 / n)); ps = 0.5 * (1 - t * t * (1 - 2 * we / n));
    if (q == 0) printf "%.6f", ps; else printf "%.6f", ps + q - 2 * ps * q }'; }
if [ "${NGCC_LONG:-0}" = 1 ]; then SETS="128 256 384 512"; N=10000000; else SETS=128; N=1000000; fi
for v in $SETS; do
    case $v in 128) P="29443 73 66 117"; tau=30 ;; 256) P="54493 117 106 187"; tau=28 ;;
               384) P="122579 175 159 279"; tau=26 ;; 512) P="217901 233 213 372"; tau=25 ;; esac
    "$tmp/w$v" mc 0 "$(peff $P 0)" $tau $N 11 >"$tmp/g$v" &
    "$tmp/w$v" mc 1 "$(peff $P 0.163)" $tau $N 12 >"$tmp/h$v" &
    wait
    sed "s/^/NSS-HQC-$v group model: /" "$tmp/g$v"; sed "s/^/NSS-HQC-$v Theorem 9 proxy: /" "$tmp/h$v"
    g=$(sed -n 's/^eq67_errors best=\(.*\) uniform=\(.*\) worst=\(.*\)$/\1 \2 \3/p' "$tmp/g$v")
    h=$(sed -n 's/^eq67_tau best=\(.*\) uniform=\(.*\) worst=\(.*\)$/\1 \2 \3/p' "$tmp/h$v")
    awk -v g="$g" -v h="$h" -v v=$v 'BEGIN { split(g, a, " "); split(h, b, " ");
        ok = (a[1] < a[2] && a[2] < a[3] && a[3] - a[2] >= 1 && b[1] > -60);
        printf "%s NSS-HQC-%s: group model, errors only: 2^%s (m = 0), 2^%s (uniform), 2^%s (m = 0xFF..), worst %+.2f bits over uniform; Theorem 9 proxy evaluated by ML: 2^%s (m = 0) to 2^%s (m = 0xFF..), above 2^-128 for every message\n",
            ok ? "CONFIRMED kem-26-8 (tie rule)" : "NOT CONFIRMED kem-26-8", v, a[1], a[2], a[3], a[3] - a[2], b[1], b[3];
        exit ok ? 0 : 1 }' || fail=1
done
[ $fail -eq 0 ] || exit 1
exit 0
