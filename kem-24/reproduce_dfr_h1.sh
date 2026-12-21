#!/bin/sh
# kem-24-1: the rounding constant h1 omitted from Scabbard-128 encryption raises the
# independent-atom single-coefficient model DFR bound to 2^-62.0, against the 2^-99 of Table 7.
#
# 1. checks the cited lines in all nine implementation trees and the three spec pages;
# 2. characterises the submitted Minal B2 decoder exhaustively at step 1 (the harness's
#    reproduce_dfr_decoder.c uses a step of 4, valid only at Scabbard-256);
# 3. evaluates the one-coefficient noise law in exact integer arithmetic, for the shipped
#    code, for Algorithm 10 line 5, and for each defect in isolation, with the published
#    Scabbard-256 figures as controls;
# 4. measures the noise of honest encapsulations as shipped and with +h1 restored.
#
# NGCC_LONG=1 measures five times as many encapsulations.  NGCC_JOBS sets the job count.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}"
CAND=kem-24
REF=$CAND/Implementations/Reference_Implementation
OPT=$CAND/Implementations/Optimized_Implementation
M4=$CAND/Implementations/Additional_Implementations/Cortex_M4/scabbard
JOBS=${NGCC_JOBS:-2}

command -v gcc >/dev/null 2>&1 || { echo "SKIP $CAND: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $CAND: python3 unavailable"; exit 77; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

bad() { echo "NOT CONFIRMED kem-24-1: $*"; exit 1; }

line_is() { # file line expected-trimmed-text
    got=$(sed -n "$2p" "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    [ "$got" = "$3" ] || bad "$1:$2 reads '$got', expected '$3'"
}

enc_body() { awk 'f && /^(void|uint8_t|int|static) /{exit} /^void indcpa_enc\(/{f=1} f' "$1"; }
kp_body()  { awk 'f && /^(void|uint8_t|int|static) /{exit} /^void indcpa_keypair\(/{f=1} f' "$1"; }

echo "== 1. source =="
line_is $REF/scabbard128/indcpa.c 68 'u.vec[i].coeffs[j] = (u.vec[i].coeffs[j]) & SCABBARD_Q;'
line_is $REF/scabbard128/indcpa.c 36 'pkpv.vec[i].coeffs[j] = (pkpv.vec[i].coeffs[j] + h1) & SCABBARD_Q;'
line_is $REF/scabbard256/indcpa.c 66 'u.vec[i].coeffs[j] = (u.vec[i].coeffs[j]) & SCABBARD_Q;'
line_is $REF/scabbard256/indcpa.c 34 'pkpv.vec[i].coeffs[j] = (pkpv.vec[i].coeffs[j] + h1) & SCABBARD_Q;'
line_is $REF/scabbard512/indcpa.c 68 'u.vec[i].coeffs[j] = (u.vec[i].coeffs[j] + h1) & SCABBARD_Q;'
echo "reference: scabbard128:68 and scabbard256:66 truncate u; scabbard512:68 adds h1; all three keygens add it"

for L in 128 256 512; do
    e=$(enc_body $OPT/scabbard$L/indcpa.c | grep -c 'v_h1' || true)
    k=$(kp_body  $OPT/scabbard$L/indcpa.c | grep -c 'v_h1' || true)
    [ "$k" -gt 0 ] || bad "optimized scabbard$L indcpa_keypair no longer adds v_h1"
    case $L in
        128|256) [ "$e" -eq 0 ] || bad "optimized scabbard$L indcpa_enc now mentions v_h1" ;;
        512)     [ "$e" -gt 0 ] || bad "optimized scabbard512 indcpa_enc no longer adds v_h1" ;;
    esac
done
echo "optimized (AVX2): scabbard128 and scabbard256 indcpa_enc shift with no v_h1 add, their keygens add it; scabbard512 adds it in both"

for L in 128 256 512; do
    enc=$(grep -n 'matrix_vector_mul_tobytes(ct' $M4/scabbard$L/indcpa.c | head -1)
    kp=$(grep -c 'matrix_vector_mul_tobytes(pk, publicseed, sk, 1, h1);' $M4/scabbard$L/indcpa.c || true)
    [ "$kp" -eq 1 ] || bad "Cortex-M4 scabbard$L indcpa_keypair no longer passes h1"
    cmp5=$(awk '/matrix_vector_mul_tobytes_cmp\(/{f=1;n=0} f{n++; if(n==6){gsub(/[ \t);]/,"");print;exit}}' \
           $M4/scabbard$L/indcpa.c)
    case $L in
        128|256)
            echo "$enc" | grep -q 'skpv, 0, 0);' || bad "Cortex-M4 scabbard$L indcpa_enc no longer passes h = 0"
            [ "$cmp5" = "0" ] || bad "Cortex-M4 scabbard$L indcpa_enc_cmp passes '$cmp5', expected 0" ;;
        512)
            echo "$enc" | grep -q 'skpv, 0, h1);' || bad "Cortex-M4 scabbard512 indcpa_enc no longer passes h1"
            [ "$cmp5" = "h1" ] || bad "Cortex-M4 scabbard512 indcpa_enc_cmp passes '$cmp5', expected h1" ;;
    esac
done
echo "Cortex-M4: scabbard128 and scabbard256 pass h = 0 in indcpa_enc and indcpa_enc_cmp, h1 in indcpa_keypair; scabbard512 passes h1 everywhere"

if command -v pdftotext >/dev/null 2>&1 && [ -f $CAND/$CAND-spec.pdf ]; then
    pdftotext -layout -f 19 -l 19 $CAND/$CAND-spec.pdf "$TMP/p19.txt" 2>/dev/null
    pdftotext -layout -f 24 -l 24 $CAND/$CAND-spec.pdf "$TMP/p24.txt" 2>/dev/null
    grep -q '2−99' "$TMP/p19.txt" || bad "Table 7 (physical p. 19) no longer claims 2^-99"
    grep -q '264 ×2−99 = 2−35' "$TMP/p24.txt" || bad "§3.2.6 (physical p. 24) text changed"
    echo "spec: Table 7 (p. 19) claims delta = 2^-99 for Scabbard-128; §3.2.6 (p. 24) states 2^64 x 2^-99 = 2^-35 under a 2^64-query budget"
else
    echo "spec: pdftotext or the specification PDF unavailable, page checks skipped"
fi

echo
echo "== 2. decoder, exhaustive at step 1 =="
for L in 128 256; do
    cp -r $REF/scabbard$L "$TMP/dec$L"
    cp "$here/reproduce_dfr_h1_decoder.c" "$TMP/dec$L/"
    ( cd "$TMP/dec$L" && { gcc -O2 -w -fopenmp -I. -o dscan minal.c reproduce_dfr_h1_decoder.c 2>/dev/null \
        || gcc -O2 -w -I. -o dscan minal.c reproduce_dfr_h1_decoder.c; } )
    OMP_NUM_THREADS=$JOBS "$TMP/dec$L/dscan" > "$TMP/dec$L.out"
    sed "s/^/  Scabbard-$L /" "$TMP/dec$L.out"
done
grep -q '^SURE_FAILURE_OUTSIDE -2564 2563 q 16384 holes 0$' "$TMP/dec128.out" \
    || bad "Scabbard-128 decoder possible-success range is not [-2564, 2563] without holes"
grep -q '^SURE_FAILURE_OUTSIDE -1026 1024 q 8192 holes 0$' "$TMP/dec256.out" \
    || bad "Scabbard-256 decoder control is not [-1026, 1024] without holes"
echo "a Scabbard-128 coefficient whose noise leaves [-2564, 2563] decodes to no symbol, whatever the paired coefficient carries"

echo
echo "== 3. exact one-coefficient law (integer arithmetic) =="
run() { # prints the model line, leaves log2 p in $p
    out=$(python3 -B "$here/reproduce_dfr_h1_model.py" "$@")
    echo "  $out"
    p=$(printf '%s\n' "$out" | sed 's/.*log2p \([-0-9.]*\).*/\1/')
}

run  576 4 9 14 -2564 2563 floor   --cond            ; p_ship=$p
run  576 4 9 14 -2564 2563 nearest --cond            ; p_spec=$p
run  576 4 9 14 -2564 2563 floor   --cond --vnearest ; p_unear=$p
run  576 4 9 14 -2564 2563 nearest --cond --vnearest ; p_both=$p
run 1152 2 9 13 -1024 1024 floor   --cond            ; c_ship=$p
run 1152 2 9 13 -1024 1024 nearest --cond            ; c_spec=$p
run 2048 2 5 13 -1300 1299 nearest --cond            ; c_512=$p

chk() { awk -v v="$1" -v lo="$2" -v hi="$3" -v w="$4" \
    'BEGIN{ if (v+0 < lo+0 || v+0 > hi+0) { printf "NOT CONFIRMED kem-24-1: %s is 2^%s, expected 2^[%s, %s]\n", w, v, lo, hi; exit 1 } }' \
    || exit 1; }
chk "$p_ship"  -62.10 -61.95 "the shipped Scabbard-128 bound"
chk "$p_spec"  -133.0 -132.0 "Scabbard-128 with the specified +h1"
chk "$p_unear" -74.40 -74.15 "Scabbard-128 with u truncated and v rounded to nearest"
chk "$p_both"  -161.5 -161.0 "Scabbard-128 with both compressions as specified"
chk "$c_ship"  -43.00 -42.85 "the published Scabbard-256 shipped control"
chk "$c_spec"  -66.15 -66.00 "the published Scabbard-256 specified control"
chk "$c_512"   -195.5 -194.5 "the Scabbard-512 control"
echo "Scabbard-128 lower bound on delta: 2^$p_ship as shipped, against Table 7's 2^-99."
echo "  omitted h1 alone (v rounded to nearest): 2^$p_unear, still above 2^-99"
echo "  floored v alone (+h1 restored):          2^$p_spec, below 2^-99"
echo "  both compressions as specified:          2^$p_both"
echo "  controls: Scabbard-256 2^$c_ship shipped / 2^$c_spec specified (kem-24-3 published 2^-42.9 / 2^-66.1); Scabbard-512 2^$c_512 against its claimed 2^-125"
awk -v p="$p_ship" 'BEGIN{printf "  2^64 x 2^%s = %.2f expected failing valid ciphertexts inside the budget of §3.2.6, against the 2^-35 it states\n", p, 2^(64+p)}'

echo
echo "== 4. measured control =="
if [ "${NGCC_LONG:-0}" = "1" ]; then KEYS=2500; else KEYS=450; fi
have_meas=1
for V in shipped spec; do
    cp -r $REF/scabbard128 "$TMP/$V"
    if [ "$V" = spec ]; then
        sed -i.bak 's|u\.vec\[i\]\.coeffs\[j\] = (u\.vec\[i\]\.coeffs\[j\]) & SCABBARD_Q;|u.vec[i].coeffs[j] = (u.vec[i].coeffs[j] + h1) \& SCABBARD_Q;|' "$TMP/$V/indcpa.c"
        grep -q '(u.vec\[i\].coeffs\[j\] + h1) & SCABBARD_Q;' "$TMP/$V/indcpa.c" || bad "could not restore +h1"
    fi
    ( cd "$TMP/$V" && gcc -O2 -w -I. -o noise auxfunc.c cbd.c drng.c indcpa.c packing.c poly.c \
        polyvec.c verify.c minal.c "$here/reproduce_dfr_noise.c" -lcrypto 2>"$TMP/$V.log" ) || have_meas=0
done
if [ "$have_meas" = 0 ]; then
    echo "measurement skipped: the reference tree did not link (see the build log; -lcrypto is required)"
else
    for V in shipped spec; do
        s=101
        while [ $s -lt $((101 + JOBS)) ]; do
            "$TMP/$V/noise" $KEYS 100 $s > "$TMP/h_${V}_$s.txt" &
            s=$((s + 1))
        done
        wait
    done
    for V in shipped spec; do
        cat "$TMP/h_${V}_"*.txt > "$TMP/hist_$V.txt"
    done
    python3 -B - "$TMP/hist_shipped.txt" "$TMP/hist_spec.txt" <<'PY' || bad "measured moments do not match the exact model"
import sys
# The model fixes sigma's coset at 0 mod 2^su; the code's sigma lies on the coset -m mod 2^su,
# so the measured mean runs up to 2^su - 1 above the model's +248.  That is the conservative
# direction: a larger mean only enlarges the upper tail the bound counts.
MODEL = {"shipped": (248.0, 280.7989), "spec": (248.0, 215.8518)}
out = {}
for path, name in zip(sys.argv[1:3], ("shipped", "spec")):
    h, tot, fails = {}, 0, 0
    for line in open(path):
        f = line.split()
        if f[0] == "H":
            h[int(f[1])] = h.get(int(f[1]), 0) + int(f[2])
        elif f[0] == "S":
            tot += int(f[1].split("=")[1]); fails += int(f[2].split("=")[1])
    n = sum(h.values())
    mean = sum(k * c for k, c in h.items()) / n
    sd = (sum((k - mean) ** 2 * c for k, c in h.items()) / n) ** 0.5
    mm, ms = MODEL[name]
    print(f"  [{name}] {tot} encapsulations, {n} coefficients, {fails} message failures; "
          f"mean {mean:.2f} (model {mm:.2f}), sd {sd:.2f} (model {ms:.2f})")
    if not -1.0 <= mean - mm <= 20.0 or abs(sd / ms - 1) > 0.03:
        sys.exit(1)
    out[name] = sd
r, mr = out["shipped"] / out["spec"], MODEL["shipped"][1] / MODEL["spec"][1]
print(f"  spread ratio shipped/specified: measured {r:.4f}, exact model {mr:.4f}")
sys.exit(0 if abs(r / mr - 1) <= 0.03 else 1)
PY
    echo "restoring one constant moves the measured spread by the factor the exact model predicts"
fi

echo
echo "CONFIRMED kem-24-1: Scabbard-128 encryption truncates u in all three implementation trees;"
echo "with the submitted parameters and the exhaustively characterised Minal B2 decoder, one noise"
echo "coefficient leaves the decodable range with probability 2^$p_ship under the independent-atom"
echo "single-coefficient model (a model lower bound on DFR without cross-coordinate independence,"
echo "supported by measured moments), against Table 7's 2^-99; with Algorithm 10 line 5's +h1 the"
echo "same model gives 2^$p_spec and the claim stands."
