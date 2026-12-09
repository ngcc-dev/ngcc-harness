#!/bin/sh
# kem-39 (WeaverKEM-512): polyvec_basemul_acc_montgomery adds the four base
# products of each NTT slot with poly_add in int16_t and reduces once, so each
# coefficient is a sum of eight Montgomery products that can leave int16.
#
# 1. Source: reference polyvec.c:492-498 and poly.c:252, basemul ntt.c:345-350,
#    call sites indcpa.c:302 (key generation), :375 (encryption), :413
#    (decryption); optimized polyvec.c:549-555, poly.c:285, ntt7681_avx.c:456-460.
# 2. Both trees are built outside the tree with their CMake flags and linked
#    with --wrap around polyvec_basemul_acc_montgomery: a recorder runs the
#    shipped function and an exact copy (int32 sum) on every call made by the
#    unmodified indcpa.c.
# 3. witness: in-range operands for which the shipped function is wrong mod q.
#    model: exact wrap probabilities from the shipped montgomery_reduce.
#    measure: real keys and round trips; no wrap and no failure is expected at
#    this scale, both trees and the exact copy must give identical outputs, and
#    the per-key wrap probability is computed exactly from each key.
#    deccore: with a real secret key, an in-range u_hat that wraps s^T u makes
#    the shipped decryption steps return a different message; the exact copy
#    returns the encoded one.  WV_INJECT: one wrap's error in key generation,
#    encryption or decryption fails every round trip; the control fails none.
#    NGCC_LONG=1 adds 12,000 round trips per tree, the model tails at
#    16384..28672 and 36 per-key probabilities (about 3 minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-39-12
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
r='kem-39/Implementations/Reference_Implementation/WeaverKEM-512'
o='kem-39/Implementations/Optimized_Implementation/WeaverKEM-512'
[ -d "$r" ] && [ -d "$o" ] || bad 'WeaverKEM-512 trees not found'
driver="$here/reproduce_weaver512_acc_wrap.c"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

line() { sed -n "$2p" "$1" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'; }
chk() { [ "$(line "$1" "$2")" = "$3" ] || bad "$1:$2 changed"; }
chk "$r/polyvec.c" 492 'poly_basemul_montgomery(r, &a->vec[0], &b->vec[0]);'
chk "$r/polyvec.c" 495 'poly_add(r, r, &t);'
chk "$r/polyvec.c" 498 'poly_reduce(r);'
chk "$r/poly.c" 252 'r->coeffs[i] = a->coeffs[i] + b->coeffs[i];'
chk "$r/ntt.c" 349 'r[1]  = fqmul(a[0], b[1]);'
chk "$r/ntt.c" 350 'r[1] += fqmul(a[1], b[0]);'
chk "$r/indcpa.c" 302 'polyvec_basemul_acc_montgomery(&pkpv.vec[i], &a[i], &skpv);'
chk "$r/indcpa.c" 375 'polyvec_basemul_acc_montgomery(&b.vec[i], &at[i], &sp);'
chk "$r/indcpa.c" 413 'polyvec_basemul_acc_montgomery(&mp, &skpv, &b);'
chk "$o/polyvec.c" 552 'poly_add(r, r, &t);'
chk "$o/polyvec.c" 555 'poly_reduce(r);'
chk "$o/poly.c" 285 'r->coeffs[i] = a->coeffs[i] + b->coeffs[i];'
chk "$o/ntt7681_avx.c" 459 'r[1] = fqmul_scalar(a[0], b[1]);'
chk "$o/ntt7681_avx.c" 460 'r[1] += fqmul_scalar(a[1], b[0]);'
echo 'source: polyvec_basemul_acc_montgomery adds 4 base products with int16 poly_add and reduces once (reference polyvec.c:495,498; optimized :552,555)'

# reference: CMake defaults (no optimisation flag, C99 with GNU extensions)
rf='-std=gnu99 -w -DWEAVER_MODE=5'
rs='drng auxfunc KEM_WeaverKEM-512 symmetric-iccs kem_cca indcpa polyvec poly ntt cbd reduce verify msgenc bch_high bch_low poly_invq'
# optimized: CMakeLists.txt and cmake/weaver_avx2_iccs.cmake
of='-std=gnu99 -O3 -Wall -w -fomit-frame-pointer -mavx2 -mbmi2 -mpopcnt -DWEAVER_MODE=5 -DWEAVER_USE_AVX_CBD=1 -DWEAVER_USE_AVX_NTT7681=1 -DWEAVER_USE_AVX_COMPRESS=1'
os='drng auxfunc symmetric-iccs KEM_WeaverKEM-512 indcpa kem_cca msgenc bch_high bch_low polyvec poly ntt cbd reduce verify poly_invq cbd_avx2 rejsample ntt7681_avx poly_compress_avx'
trees=ref
grep -qw avx2 /proc/cpuinfo 2>/dev/null && trees='ref opt' || echo "note: CPU lacks AVX2, optimized tree skipped"
for t in $trees; do
    if [ "$t" = ref ]; then d=$r; f=$rf; srcs=$rs; ns=weaver2048_ref; else d=$o; f=$of; srcs=$os; ns=pqcrystals_weaver2048_avx2; fi
    mkdir -p "$scratch/$t"
    for s in $srcs; do
        (cd "$d" && gcc $f -I. -c -o "$scratch/$t/$s.o" "$s.c") >"$scratch/b.log" 2>&1 || { cat "$scratch/b.log"; bad "$t build of $s.c failed"; }
    done
    gcc -O2 -w $f -I"$d" -c -o "$scratch/$t/driver.o" "$driver" >"$scratch/b.log" 2>&1 || { cat "$scratch/b.log"; bad "$t driver build failed"; }
    gcc -o "$scratch/wv_$t" "$scratch/$t"/*.o -Wl,--wrap=${ns}_polyvec_basemul_acc_montgomery -lm >"$scratch/b.log" 2>&1 ||
        { cat "$scratch/b.log"; bad "$t link failed"; }
done

val() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2=//p" | head -n 1; }
for t in $trees; do
    w=$("$scratch/wv_$t" witness) || bad "$t witness run failed"
    echo "$t: $w"
    echo "$w" | grep -q '^WITNESS_RESULT wrong=1$' || bad "$t: shipped sum not wrong on the in-range witness"
done
echo "ATTACK $id WeaverKEM-512 CONFIRMED: with a = 7633 in [0,q) and b = 3834 in [-3840,3840] in all four polynomials, coefficient 1 sums to 34272 and the shipped function returns a value that is wrong mod q in $(echo $trees | wc -w) tree(s)"

full=''; [ "${NGCC_LONG:-0}" = 1 ] && full=full
m=$("$scratch/wv_ref" model $full) || bad 'model run failed'
echo "$m"
podd=$(val "$(echo "$m" | grep '^MODEL_SUMMARY')" podd)
call=$(val "$(echo "$m" | grep '^MODEL_SUMMARY')" call)
trmax=$(val "$(echo "$m" | grep '^MODEL_SUMMARY')" tr_max)
awk -v p="$podd" -v c="$call" -v t="$trmax" 'BEGIN { exit !(p > 6.3e-23 && p < 6.5e-23 && c > 1.6e-20 && c < 1.7e-20 && t < 32768) }' ||
    bad 'model probabilities differ from the expected values'
echo "ATTACK $id WeaverKEM-512 CONFIRMED: exact wrap probability $podd per odd coefficient, $call per call (2^-65.7), so about 2^-63.7 per key generation or encapsulation and 2^-65.7 per decapsulation on average; t^T*r cannot wrap (max $trmax)"

K=20; E=50
ref_out=''
for t in $trees; do
    for x in 0 1; do
        P=0; [ "$t$x" = ref0 ] && [ "${NGCC_LONG:-0}" != 1 ] && P=4
        WV_EXACT=$x "$scratch/wv_$t" measure $K $E $P >"$scratch/m_${t}_$x" 2>&1 || { cat "$scratch/m_${t}_$x"; bad "$t measure failed"; }
    done
    res=$(grep '^RESULT' "$scratch/m_${t}_0")
    [ "$t" = ref ] && cat "$scratch/m_${t}_0" || echo "$t: $res"
    [ "$(val "$res" failures)" = 0 ] && [ "$(val "$res" bad_rc)" = 0 ] && [ "$(val "$res" wraps)" = 0 ] || bad "$t: unexpected failure or wrap in $((K * E)) honest round trips"
    [ "$(val "$res" shipped_vs_model)" = 0 ] || bad "$t: shipped function differs from barrett_reduce((int16_t)sum)"
    [ "$(val "$res" shipped_vs_exact)" = 0 ] || bad "$t: shipped and exact copy differ without a wrap"
    [ "$(val "$res" out)" = "$(val "$(grep '^RESULT' "$scratch/m_${t}_1")" out)" ] || bad "$t: exact copy gives different ciphertexts or keys"
    [ -z "$ref_out" ] && ref_out=$(val "$res" out)
    [ "$(val "$res" out)" = "$ref_out" ] || bad 'reference and optimized ciphertexts or keys differ'
done
echo "ATTACK $id WeaverKEM-512 CONFIRMED: $((K * E)) honest round trips per tree: 0 wraps, 0 failures; the exact copy and both trees give identical ciphertexts and keys"

for t in $trees; do
    for s in 0 1; do
        dc=$("$scratch/wv_$t" deccore $s) || bad "$t deccore failed"
        echo "$t: $dc" | head -n 1
        echo "$dc" | grep -q '^DECCORE_RESULT wrap=1 shipped_wrong=1 exact_ok=1$' || bad "$t: wrapped decryption product did not change the message"
    done
    for i in 0 1 2 3; do
        res=$(WV_INJECT=$i "$scratch/wv_$t" measure 5 10 0 | grep '^RESULT') || bad "$t inject $i failed"
        f=$(val "$res" failures)
        echo "$t: one wrap's error in path $i (0 control, 1 key generation, 2 encryption, 3 decryption): $f of 50 round trips fail, bad_rc=$(val "$res" bad_rc)"
        if [ $i = 0 ]; then [ "$f" = 0 ] || bad "$t: control failed"; else [ "$f" = 50 ] || bad "$t: injected wrap did not fail every round trip"; fi
    done
done
echo "ATTACK $id WeaverKEM-512 CONFIRMED: one wrapped coefficient changes the decrypted message of a real key, and one wrap's error in key generation, encryption or decryption fails every round trip with kem_dec returning 0"

if [ "${NGCC_LONG:-0}" = 1 ]; then
    for t in $trees; do
        for s in 0 100 200; do "$scratch/wv_$t" measure 100 40 0 $s >"$scratch/L_${t}_$s" 2>&1 & done
        wait
    done
    for s in 0 12 24; do "$scratch/wv_ref" measure 12 1 12 $s >"$scratch/P_$s" 2>&1 & done
    wait
    for t in $trees; do grep -h '^RESULT' "$scratch"/L_${t}_*; done
    grep -h '^SUMS' "$scratch"/L_ref_* | awk '
        { k = $2 " " $3 " " $4; n = $5; sub("n=", "", n); c[k] += n
          for (i = 6; i <= NF; i++) if ($i ~ /^P\(\|S\|>=/) {
              x = $i; sub(/^P\(\|S\|>=/, "", x); t = x; sub(/\).*/, "", t); v = x; sub(/^[0-9]+\)=/, "", v); h[k, t] += v * n } }
        END { split("16384 20480 24576 28672", T, " ")
              for (k in c) { printf "LONG %-16s n=%d", k, c[k]; for (j = 1; j <= 4; j++) printf " P(|S|>=%s)=%.3e", T[j], h[k, T[j]] / c[k]; printf "\n" } }' |
        sort | tee "$scratch/long_sums"
    p20=$(grep '^LONG enc A^T\*r odd' "$scratch/long_sums" | tr ' ' '\n' | sed -n 's/^P(|S|>=20480)=//p')
    awk -v p="$p20" 'BEGIN { exit !(p > 4.9e-4 && p < 5.5e-4) }' || bad "measured tail $p20 at 20480 does not match the model's 5.203e-04"
    grep -h '^KEY' "$scratch"/P_* | sort -k2n
    grep -h '^KEY' "$scratch"/P_* | awk '{ for (i = 1; i <= NF; i++) if ($i == "s_hat)") { d += $(i + 1); n++ } }
        END { printf "LONG per-key decapsulation wrap probability, mean over %d keys: %.3e\n", n, d / n }'
    for t in $trees; do
        cat "$scratch"/L_${t}_* | awk '/^RESULT/ { for (i = 2; i <= NF; i++) { split($i, a, "="); s[a[1]] += a[2] } }
            END { exit !(s["trials"] == 12000 && s["failures"] == 0 && s["wraps"] == 0 && s["shipped_vs_exact"] == 0) }' ||
            bad "$t: long run failed"
    done
    echo "ATTACK $id WeaverKEM-512 CONFIRMED: long run, 12,000 honest round trips per tree without wrap or failure; measured tails and per-key probabilities above"
fi
exit 0
