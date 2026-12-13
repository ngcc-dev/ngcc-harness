#!/bin/sh
# kex-03 CreTAKE: the embedded BiT signer derives every mask of a signing call
# from a kappa-bit seed_y (BIT_SEEDBYTES = 16/32/64 bytes), and a call accepted
# at its first attempt publishes z_{1,0} = y_0 + (-1)^b c. An attacker who
# stores CreTAKE handshake signatures enumerates seeds offline, expands y_0
# and looks it up among the public candidates z_{1,0} -/+ c; a hit gives s0
# from that one signature, about 2^kappa/(p1*Q) trials for Q signatures.
#
# Checks the cited lines in the six embedded BiT trees and that the 18 BiT
# instances sign with them, then builds the three reference copies:
#   identity  KAT_SIG of each CreTAKE copy and of the sign-02 BiT tree of the
#             same level give the same keys, messages and signatures
#   rate      share p1 of signing calls accepted at the first attempt
#   search    seed_y cut to 12 bits (a stand-in for kappa) by a link-time
#             wrapper; all 2^12 seeds against 256 stored signatures; every hit
#             must give the key's s0 and an equivalent key whose fresh-message
#             signature verifies (sign-02/reproduce_seed_search.c, unchanged)
#   control   shipped width, same enumeration: no hit
# About 40 s; NGCC_LONG=1 uses a 16-bit stand-in and 2048 signatures.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-03-19
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kex-03/Implementations
drv=$PWD/sign-02/reproduce_seed_search.c      # the sign-02-3 driver, used unchanged
[ -f "$drv" ] || bad "sign-02/reproduce_seed_search.c not found"
for v in 128 256 512; do
    for d in "$impl/Reference_Implementation/Common/primitives/sig/BiT-$v" "$impl/Optimized_Implementation/Common/primitives/sig/BiT-$v"; do
        grep -Fq 'unsigned char temp_seed_y[BIT_SEEDBYTES];' "$d/sign.c" &&
            grep -Fq 'bit_xof256_3(temp_seed_y, BIT_SEEDBYTES' "$d/sign.c" &&
            grep -Fq 'uint16_t nonce_y = 0;' "$d/sign.c" &&
            grep -Fq 'poly_cneg(&c_poly, b_val);' "$d/sign.c" &&
            grep -Fq 'check_reject_sample_z0z1(&z, &c_s, &c_poly, &c_sparse, temp_seed_y, &nonce_y)' "$d/sign.c" &&
            grep -Eq "^#define BIT_SEEDBYTES +$((v / 8))\$" "$d/params.h" || bad "$d differs from the archive"
    done
done
n=0
for v in 128 256 512; do
    for f in "$impl"/Reference_Implementation/CreTAKE$v/CreTAKE-*BiT$v*/KEX_AlgorithmInstance.c; do
        grep -q 'sig_sign(' "$f" && n=$((n + 1))
    done
done
[ "$n" = 18 ] || bad "expected 18 BiT-signing reference instances, found $n"
grep -Fq 'sig_sign(skb, skb_len_bytes, signed_msg, sizeof(signed_msg), sig, &l_sig);' \
    "$impl/Reference_Implementation/CreTAKE256/CreTAKE-K2S-PLAC256-BiT256/KEX_AlgorithmInstance.c" || bad "K2S-PLAC256 signing call changed"
echo "source: the six embedded BiT trees squeeze a kappa-bit seed_y (16/32/64 bytes) for all masks of a signing call; 18 CreTAKE instances sign with them (6 per level)"

if [ "${NGCC_LONG:-0}" = 1 ]; then w=16; ns=2048; else w=12; ns=256; fi
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
get() { printf '%s\n' "$1" | tail -n 1 | tr ' ' '\n' | sed -n "s/^$2=//p"; }
build() { # source-dir output [extra gcc args...]: all *.c but KAT_SIG.c, packing.c last
    d=$1; o=$2; shift 2
    srcs=$(cd "$d" && ls ./*.c | grep -v '^\./KAT_SIG\.c$' | grep -v '^\./packing\.c$'; echo ./packing.c)
    # shellcheck disable=SC2086
    (cd "$d" && TMPDIR=$scratch gcc -std=c99 -O2 -w -I. -o "$o" "$@" $srcs -lm) >"$scratch/cc" 2>&1 ||
        { cat "$scratch/cc"; bad "build failed: $d"; }
}
for v in 128 256 512; do
    c="$impl/Reference_Implementation/Common/primitives/sig/BiT-$v"
    b="sign-02/Implementations/Reference_Implementation/BiT-$v"
    build "$c" "$scratch/katc$v" ./KAT_SIG.c
    build "$b" "$scratch/katb$v" ./KAT_SIG.c
    mkdir -p "$scratch/kc$v" "$scratch/kb$v"
    (cd "$scratch/kc$v" && "$scratch/katc$v" >/dev/null 2>&1) & p1=$!
    (cd "$scratch/kb$v" && "$scratch/katb$v" >/dev/null 2>&1) & p2=$!
    wait "$p1" && wait "$p2" || bad "BiT-$v KAT run failed"
    kc=$(ls "$scratch/kc$v"/output/*.txt) && kb=$(ls "$scratch/kb$v"/output/*.txt) || bad "BiT-$v KAT output missing"
    k=$(grep -c '^Sn = ' "$kc")
    grep -v '_Len' "$kc" >"$scratch/c.txt"; grep -v '_Len' "$kb" >"$scratch/b.txt"
    [ "$k" -ge 1 ] && cmp -s "$scratch/c.txt" "$scratch/b.txt" || bad "BiT-$v: CreTAKE copy and sign-02 tree give different KAT values"
    echo "identity: CreTAKE BiT-$v and sign-02 BiT-$v give the same keys, messages and signatures on all $k KAT seeds"
    build "$c" "$scratch/bit$v" -Wl,--wrap=bit_xof256_3 -Wl,--wrap=check_reject_sample_z0z1 "$drv"
done
run() { # level mode args...
    lv=$1; shift
    out=$("$scratch/bit$lv" "$@" 2>&1) || bad "BiT-$lv $1 run failed: $out"
    printf 'CreTAKE BiT-%s %s: %s\n' "$lv" "$1" "$(printf '%s\n' "$out" | tail -n 1 | sed 's/^RESULT //')"
}
for v in 128 256 512; do
    run $v rate 2000
    p1=$(get "$out" p1)
    run $v search $w $ns
    f=$(get "$out" first_attempt); h=$(get "$out" hits)
    [ "$h" -ge 1 ] && [ "$(get "$out" signatures_found)" = "$f" ] && [ "$(get "$out" true_seed)" = "$h" ] &&
        [ "$(get "$out" from_first_attempt)" = "$h" ] && [ "$(get "$out" missed_first_attempt)" = 0 ] ||
        bad "BiT-$v: the offline search did not find exactly the first-attempt signatures"
    [ "$(get "$out" solved)" = 1 ] && [ "$(get "$out" ternary)" = 1 ] && [ "$(get "$out" consistent)" = "$h" ] &&
        [ "$(get "$out" s0_equal)" = 1 ] || bad "BiT-$v: the hits did not give the key's s0"
    [ "$(get "$out" forgery)" = 0 ] && [ "$(get "$out" changed)" != 0 ] ||
        bad "BiT-$v: the equivalent key did not sign a fresh message that verifies"
    t1=$(get "$out" first_hit_trial)
    run $v control $w $ns
    [ "$(get "$out" hits)" = 0 ] && [ "$(get "$out" first_attempt)" -ge 1 ] ||
        bad "BiT-$v control: the full-width seed was found by a $w-bit enumeration"
    c80=$(awk -v k="$v" -v p="$p1" 'BEGIN { printf "%.1f", k - 80 - log(p) / log(2) }')
    c64=$(awk -v k="$v" -v p="$p1" 'BEGIN { printf "%.1f", k - 64 - log(p) / log(2) }')
    echo "ATTACK $id CreTAKE BiT-$v CONFIRMED: on the embedded BiT-$v copy, enumerating all 2^$w seeds of a $w-bit stand-in for the $v-bit seed_y found the seed of each of the $f first-attempt signatures among $ns (first hit after $t1 trials) and no other; each gave the key's s0 and an equivalent key whose fresh-message signature verified, changed message rejected; full-width control 0 hits; measured p1 = $p1, so 2^$v/(p1*Q) = 2^$c64 trials at Q = 2^64 and 2^$c80 at Q = 2^80"
done
exit 0
