#!/bin/sh
# sign-02-2 at BiT-256 and BiT-512: one hidden sign per signature with coefficientwise rejection
# (Fig. 2/4; sign.c, sample.c) makes public signatures correlate with s0.
# Default (about 1.5 minutes), at both sets: the posterior of the shared sign from z_{1,0} weights the score
# of z_{1,1..L}; correlated with c(x^-1) and divided by the public E[c(x)c(x^-1)] it must correlate with
# the own s0 (Z > 8; the issue #180 statistic Z > 5; a random-sign control |Z| <= 3.5); the AVX2 tree
# must give byte-identical statistics; and the public completion of s0 must give an equivalent key whose
# fresh-message signature verifies, while one changed s0 coefficient fails the public check.
# NGCC_LONG=1 adds the public recovery at BiT-256: 1,400,000 ordinary signatures in two processes
# (reference and AVX2), estimate, search of the 28 least confident coefficients against
# A0*s0 - gamma_B*b1 = b0 - e, equivalent key and accepted forgery (about 16 minutes on two cores).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ref=sign-02/Implementations/Reference_Implementation
opt=sign-02/Implementations/Optimized_Implementation
id=sign-02-2
for f in "$here/reproduce_bimodal_higher_sets.c" "$ref/BiT-256/sign.c" "$ref/BiT-512/sign.c"; do
    [ -f "$f" ] || { echo "SKIP $id: missing $f"; exit 77; }
done
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }

fail() { echo "NOT CONFIRMED $id: $*"; exit 1; }

# cited lines: one sign per attempt, whole-challenge negation, {0,1} challenge, coefficientwise rejection
for t in "$ref/BiT-256" "$ref/BiT-512" "$opt/BiT-256-avx2" "$opt/BiT-512-avx2"; do
    grep -Fq 'uint8_t b_val = (uint8_t)((b_batch[b_bit_pos >> 3] >> (b_bit_pos & 7)) & 1U);' "$t/sign.c" &&
    grep -Fq 'poly_cneg(&c_poly, b_val);' "$t/sign.c" &&
    grep -Fq 'check_reject_sample_z0z1(&z, &c_s, &c_poly, &c_sparse, temp_seed_y, &nonce_y)' "$t/sign.c" &&
    grep -Fq 'c->coeffs[b] = 1;' "$t/poly.c" || fail "cited lines changed in $t"
done
for t in "$ref/BiT-256" "$ref/BiT-512"; do
    grep -Fq 'reject_sample_coeffs(&z->vec[i], c_s->vec[i - 1].coeffs, BIT_GAMMA1, BIT_BETA' "$t/sample.c" ||
        fail "rejection call changed in $t"
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-bit-bimodal.XXXXXX") || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

build() { # tree-dir out [avx2]: Makefile flags, unmodified sources, packing.c last; nothing written to the tree
    d=$1
    files=$(cd "$d" && ls ./*.c | grep -v -e '^\./KAT_SIG\.c$' -e '^\./SIG_AlgorithmInstance\.c$' -e '^\./packing\.c$'; echo ./packing.c)
    if [ "${3:-}" = avx2 ]; then
        # shellcheck disable=SC2086
        (cd "$d" && TMPDIR=$tmp gcc -O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -std=c99 -w \
            -DASM_ALIASES -I. -o "$tmp/$2" "$here/reproduce_bimodal_higher_sets.c" $files \
            f1600x4.S ntt.S intt.S pointwise.S -lm) > "$tmp/cc.$2" 2>&1
    else
        # shellcheck disable=SC2086
        (cd "$d" && TMPDIR=$tmp gcc -std=c99 -O2 -w -I. -o "$tmp/$2" "$here/reproduce_bimodal_higher_sets.c" \
            $files -lm) > "$tmp/cc.$2" 2>&1 || { cat "$tmp/cc.$2"; return 1; }
    fi
}

zval() { sed -n "s/^check: $1 .*Z=\([-+0-9.]*\)$/\1/p" "$2"; }
gt() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a > b) }'; }
absle() { awk -v a="$1" -v b="$2" 'BEGIN { if (a < 0) a = -a; exit !(a <= b) }'; }

for lv in 256 512; do
    build "$ref/BiT-$lv" "ref$lv" || fail "build BiT-$lv"
done

avx=0
if grep -q avx2 /proc/cpuinfo 2>/dev/null; then
    build "$opt/BiT-256-avx2" avx256 avx2 && build "$opt/BiT-512-avx2" avx512 avx2 && avx=1
fi
[ "$avx" = 1 ] || echo "SKIP $id: AVX2 comparison (no AVX2 CPU or build failed)"

for lv in 256 512; do
    if [ "$lv" = 256 ]; then nsig=20000; else nsig=6000; fi
    o="$tmp/d$lv"
    "$tmp/ref$lv" collect "$nsig" 1 0 "$o" > "$o.log" || fail "BiT-$lv signing"
    "$tmp/ref$lv" recover "$o.est" "$o.T" >> "$o.log" || fail "BiT-$lv recover"
    "$tmp/ref$lv" check "$o.est" "$o.s0" "$o.T" > "$o.chk" || fail "BiT-$lv check"
    cat "$o.log" "$o.chk"
    zp=$(zval 'posterior-sign\*psi' "$o.chk"); zr=$(zval 'random-sign\*psi (control)' "$o.chk")
    zi=$(zval 'sum-sign\*z (issue #180)' "$o.chk")
    gt "$zp" 8 && gt "$zi" 5 && absle "$zr" 3.5 || fail "BiT-$lv statistics Z=$zp/$zi, control $zr"
    # public completion: own s0 must complete and forge; one changed coefficient must fail the public check
    "$tmp/ref$lv" forge "$o.pk" "$o.s0" 0 > "$o.f1" || { cat "$o.f1"; fail "BiT-$lv completion"; }
    awk 'NR == 5 { $0 = ($0 == "0") ? "1" : "0" } { print }' "$o.s0" > "$o.bad"
    if "$tmp/ref$lv" forge "$o.pk" "$o.bad" 0 > "$o.f2"; then fail "BiT-$lv wrong s0 completed"; fi
    cat "$o.f1"; echo "control: one changed s0 coefficient: $(cat "$o.f2")"
    if [ "$avx" = 1 ]; then
        "$tmp/ref$lv" collect 1000 2 0 "$o.r" > /dev/null && "$tmp/avx$lv" collect 1000 2 0 "$o.a" > /dev/null &&
            cmp -s "$o.r.T" "$o.a.T" || fail "BiT-$lv AVX2 statistics differ"
        echo "control: BiT-$lv-avx2 gives byte-identical statistics on 1,000 signatures"
    fi
    echo "ATTACK $id BiT-$lv CONFIRMED: leak Z=$zp (issue statistic $zi, random-sign control $zr); the own s0 completes to an accepted forgery"
done

[ "${NGCC_LONG:-0}" = 1 ] || exit 0
lv=256; per=700000
o="$tmp/L$lv"
w1="$tmp/ref$lv"; [ "$avx" = 1 ] && w1="$tmp/avx$lv"
echo "long run: BiT-$lv, 2 x $per signatures (worker 0 reference tree, worker 1 $(basename "$w1"))"
"$tmp/ref$lv" collect "$per" 7 0 "$o.0" > "$o.0.log" & p0=$!
"$w1" collect "$per" 7 1 "$o.1" > "$o.1.log" & p1=$!
wait "$p0" || fail "worker 0"; wait "$p1" || fail "worker 1"
cmp -s "$o.0.pk" "$o.1.pk" || fail "workers disagree on the key"
cat "$o.0.log" "$o.1.log"
"$tmp/ref$lv" recover "$o.est" "$o.0.T" "$o.1.T" || fail "recover"
"$tmp/ref$lv" forge "$o.0.pk" "$o.est" 28 > "$o.forge"; rc=$?
cat "$o.forge"
"$tmp/ref$lv" check "$o.est" "$o.0.s0"
[ "$rc" = 0 ] || fail "BiT-$lv public recovery and forgery"
echo "ATTACK $id BiT-$lv CONFIRMED: equivalent key from $((2 * per)) public signatures; fresh-message forgery accepted, changed message rejected"
