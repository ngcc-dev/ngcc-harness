#!/bin/sh
# kex-03-9 at BiT-256 and BiT-512: the BiT signer embedded in CreTAKE draws one
# sign per signature, negates the whole challenge with it and rejects
# coefficient by coefficient, so public signatures correlate with s0.
#
# Checks the cited lines in the four higher embedded BiT trees and the
# signing call of each K2S responder, then builds the CreTAKE BiT-256 and
# BiT-512 reference copies:
#   identity  KAT_SIG of each copy and of the sign-02 tree of the same level
#             give the same keys, messages and signatures
#   leak      sign-02/reproduce_bimodal_higher_sets.c (unchanged) on the
#             CreTAKE copy: 20,000 (BiT-256) and 6,000 (BiT-512) ordinary
#             signatures; the posterior-weighted statistic must correlate with
#             the own s0 (Z > 8), a random-sign control must not (|Z| <= 3.5),
#             and the public completion of s0 must give an equivalent key whose
#             fresh-message signature verifies, while one changed s0
#             coefficient fails the public check
# About 1.5 minutes. NGCC_LONG=1 adds the public BiT-256 recovery from
# 1,400,000 signatures in two processes on the CreTAKE copy (about 13 minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-03-9
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
fail() { echo "NOT CONFIRMED $id: $*"; exit 1; }
impl=kex-03/Implementations
drv=$PWD/sign-02/reproduce_bimodal_higher_sets.c   # the sign-02-2 driver, used unchanged
[ -f "$drv" ] || fail "sign-02/reproduce_bimodal_higher_sets.c not found"
for lv in 256 512; do
    for t in "$impl/Reference_Implementation/Common/primitives/sig/BiT-$lv" "$impl/Optimized_Implementation/Common/primitives/sig/BiT-$lv"; do
        grep -Fq 'uint8_t b_val = (uint8_t)((b_batch[b_bit_pos >> 3] >> (b_bit_pos & 7)) & 1U);' "$t/sign.c" &&
        grep -Fq 'poly_cneg(&c_poly, b_val);' "$t/sign.c" &&
        grep -Fq 'check_reject_sample_z0z1(&z, &c_s, &c_poly, &c_sparse, temp_seed_y, &nonce_y)' "$t/sign.c" &&
        grep -Fq 'c->coeffs[b] = 1;' "$t/poly.c" || fail "cited lines changed in $t"
    done
    grep -Fq 'reject_sample_coeffs(&z->vec[i], c_s->vec[i - 1].coeffs, BIT_GAMMA1, BIT_BETA' \
        "$impl/Reference_Implementation/Common/primitives/sig/BiT-$lv/sample.c" || fail "rejection call changed at BiT-$lv"
    for k in "CreTAKE-K2S-PLAC$lv-BiT$lv" "CreTAKE-K2S-ZEN$lv-BiT$lv"; do
        f="$impl/Reference_Implementation/CreTAKE$lv/$k/KEX_AlgorithmInstance.c"
        grep -Fq 'sig_sign(skb, skb_len_bytes, signed_msg, sizeof(signed_msg), sig, &l_sig);' "$f" || fail "$k signing call changed"
    done
done
echo 'source: the CreTAKE BiT-256 and BiT-512 copies apply one sign bit to the whole challenge with coefficientwise rejection; the K2S responders sign with them'

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
build() { # source-dir output skip-regex [extra...]
    d=$1; o=$2; skip=$3; shift 3
    files=$(cd "$d" && ls ./*.c | grep -v -E "$skip" | grep -v '^\./packing\.c$'; echo ./packing.c)
    # shellcheck disable=SC2086
    (cd "$d" && TMPDIR=$tmp gcc -std=c99 -O2 -w -I. -o "$o" "$@" $files -lm) >"$tmp/cc" 2>&1 ||
        { cat "$tmp/cc"; fail "build failed: $d"; }
}
for lv in 256 512; do
    c="$impl/Reference_Implementation/Common/primitives/sig/BiT-$lv"
    b="sign-02/Implementations/Reference_Implementation/BiT-$lv"
    build "$c" "$tmp/katc$lv" '^\./KAT_SIG\.c$' ./KAT_SIG.c
    build "$b" "$tmp/katb$lv" '^\./KAT_SIG\.c$' ./KAT_SIG.c
    mkdir -p "$tmp/kc$lv" "$tmp/kb$lv"
    (cd "$tmp/kc$lv" && "$tmp/katc$lv" >/dev/null 2>&1) & p1=$!
    (cd "$tmp/kb$lv" && "$tmp/katb$lv" >/dev/null 2>&1) & p2=$!
    wait "$p1" && wait "$p2" || fail "BiT-$lv KAT run failed"
    grep -v '_Len' "$tmp/kc$lv"/output/*.txt >"$tmp/c.txt"; grep -v '_Len' "$tmp/kb$lv"/output/*.txt >"$tmp/b.txt"
    k=$(grep -c '^Sn = ' "$tmp/c.txt")
    [ "$k" -ge 1 ] && cmp -s "$tmp/c.txt" "$tmp/b.txt" || fail "BiT-$lv: CreTAKE copy and sign-02 tree give different KAT values"
    echo "identity: CreTAKE BiT-$lv and sign-02 BiT-$lv give the same keys, messages and signatures on all $k KAT seeds"
    build "$c" "$tmp/ref$lv" '^\./(KAT_SIG|SIG_AlgorithmInstance)\.c$' "$drv"
done

zval() { sed -n "s/^check: $1 .*Z=\([-+0-9.]*\)$/\1/p" "$2"; }
gt() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a > b) }'; }
absle() { awk -v a="$1" -v b="$2" 'BEGIN { if (a < 0) a = -a; exit !(a <= b) }'; }
for lv in 256 512; do
    if [ "$lv" = 256 ]; then nsig=20000; else nsig=6000; fi
    o="$tmp/d$lv"
    "$tmp/ref$lv" collect "$nsig" 1 0 "$o" > "$o.log" || fail "BiT-$lv signing"
    "$tmp/ref$lv" recover "$o.est" "$o.T" >> "$o.log" || fail "BiT-$lv recover"
    "$tmp/ref$lv" check "$o.est" "$o.s0" "$o.T" > "$o.chk" || fail "BiT-$lv check"
    sed "s/^/CreTAKE BiT-$lv: /" "$o.log" "$o.chk"
    zp=$(zval 'posterior-sign\*psi' "$o.chk"); zr=$(zval 'random-sign\*psi (control)' "$o.chk")
    gt "$zp" 8 && absle "$zr" 3.5 || fail "BiT-$lv statistics Z=$zp, control $zr"
    "$tmp/ref$lv" forge "$o.pk" "$o.s0" 0 > "$o.f1" || { cat "$o.f1"; fail "BiT-$lv completion"; }
    awk 'NR == 5 { $0 = ($0 == "0") ? "1" : "0" } { print }' "$o.s0" > "$o.bad"
    if "$tmp/ref$lv" forge "$o.pk" "$o.bad" 0 > "$o.f2"; then fail "BiT-$lv wrong s0 completed"; fi
    sed "s/^/CreTAKE BiT-$lv: /" "$o.f1"; echo "CreTAKE BiT-$lv: control: one changed s0 coefficient: $(cat "$o.f2")"
    echo "ATTACK $id CreTAKE BiT-$lv CONFIRMED: on the embedded BiT-$lv copy, $nsig signatures give leak Z=$zp (random-sign control $zr); the own s0 completes to an accepted forgery"
done

[ "${NGCC_LONG:-0}" = 1 ] || exit 0
lv=256; per=700000
o="$tmp/L$lv"
echo "long run: CreTAKE BiT-$lv, 2 x $per signatures"
"$tmp/ref$lv" collect "$per" 7 0 "$o.0" > "$o.0.log" & p0=$!
"$tmp/ref$lv" collect "$per" 7 1 "$o.1" > "$o.1.log" & p1=$!
wait "$p0" || fail "worker 0"; wait "$p1" || fail "worker 1"
cmp -s "$o.0.pk" "$o.1.pk" || fail "workers disagree on the key"
cat "$o.0.log" "$o.1.log"
"$tmp/ref$lv" recover "$o.est" "$o.0.T" "$o.1.T" || fail "recover"
"$tmp/ref$lv" forge "$o.0.pk" "$o.est" 28 > "$o.forge"; rc=$?
cat "$o.forge"
"$tmp/ref$lv" check "$o.est" "$o.0.s0"
[ "$rc" = 0 ] || fail "CreTAKE BiT-$lv public recovery and forgery"
echo "ATTACK $id CreTAKE BiT-$lv CONFIRMED: equivalent key from $((2 * per)) public signatures on the embedded copy; fresh-message forgery accepted, changed message rejected"
