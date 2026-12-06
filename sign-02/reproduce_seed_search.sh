#!/bin/sh
# sign-02-3 BiT: Sign derives every mask of a call from seed_y in {0,1}^kappa
# (Fig. 5 line 7-8; sign.c squeezes BIT_SEEDBYTES = 16/32/64 bytes). A call
# accepted at its first attempt publishes z_{1,0} = y_0 + (-1)^b c with
# y = ExpandMask(seed_y, 0), so an attacker who stores signatures can enumerate
# seeds offline, expand y_0 and look it up among the public candidates
# z_{1,0} -/+ c. A hit gives y and then s0 from that single signature.
#
# Checks the cited lines in all six trees, then builds each reference set with
# the Makefile's flags (-std=c99 -O2, plus -w) from the unmodified sources,
# linked with two observing wrappers (bit_xof256_3, check_reject_sample_z0z1).
#   rate     full width: share p1 of signing calls accepted at the first attempt
#   search   the squeezed seed_y cut to 12 bits (a stand-in for kappa); the
#            attacker enumerates all 2^12 seeds against 256 stored signatures,
#            recovers s0, completes an equivalent key from pk and signs a fresh
#            message that the unmodified verifier must accept
#   control  full width, same enumeration: no hit expected
# About 30 s; NGCC_LONG=1 uses a 16-bit stand-in and 2048 signatures.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-02-3
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=sign-02/Implementations
[ -f "$impl/Reference_Implementation/BiT-128/sign.c" ] || bad "tree not found"
for v in 128 256 512; do
    for d in "$impl/Reference_Implementation/BiT-$v" "$impl/Optimized_Implementation/BiT-$v-avx2"; do
        grep -Fq 'unsigned char temp_seed_y[BIT_SEEDBYTES];' "$d/sign.c" &&
            grep -Fq 'bit_xof256_3(temp_seed_y, BIT_SEEDBYTES' "$d/sign.c" &&
            grep -Fq 'uint16_t nonce_y = 0;' "$d/sign.c" &&
            grep -Fq 'poly_cneg(&c_poly, b_val);' "$d/sign.c" &&
            grep -Fq 'poly_add(&z.vec[0], &y.vec[0], &c_poly);' "$d/sign.c" &&
            grep -Fq 'poly_add(&z.vec[1 + i], &y.vec[1 + i], &c_s.vec[i]);' "$d/sign.c" &&
            grep -Fq 'check_reject_sample_z0z1(&z, &c_s, &c_poly, &c_sparse, temp_seed_y, &nonce_y)' "$d/sign.c" &&
            grep -Eq "^#define BIT_SEEDBYTES +$((v / 8))\$" "$d/params.h" || bad "$d differs from the archive"
    done
done
echo 'source: all six trees expand the masks of a signing call from a kappa-bit seed_y (16/32/64 bytes) and publish z_{1,0} = y_0 + (-1)^b c'

if [ "${NGCC_LONG:-0}" = 1 ]; then w=16; ns=2048; else w=12; ns=256; fi
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
get() { printf '%s\n' "$1" | tail -n 1 | tr ' ' '\n' | sed -n "s/^$2=//p"; }
for v in 128 256 512; do
    d=$impl/Reference_Implementation/BiT-$v
    srcs=$(cd "$d" && ls ./*.c | grep -v '^\./KAT_SIG\.c$' | grep -v '^\./packing\.c$'; echo ./packing.c)
    # shellcheck disable=SC2086
    (cd "$d" && TMPDIR=$scratch gcc -std=c99 -O2 -w -I. -Wl,--wrap=bit_xof256_3 \
        -Wl,--wrap=check_reject_sample_z0z1 -o "$scratch/bit$v" "$here/reproduce_seed_search.c" $srcs -lm) \
        >"$scratch/cc" 2>&1 || { cat "$scratch/cc"; bad "BiT-$v build failed"; }
done
run() { # level mode args...
    lv=$1; shift
    out=$("$scratch/bit$lv" "$@" 2>&1) || bad "BiT-$lv $1 run failed: $out"
    printf 'BiT-%s %s: %s\n' "$lv" "$1" "$(printf '%s\n' "$out" | tail -n 1 | sed 's/^RESULT //')"
}
for v in 128 256 512; do
    nr=2000
    run $v rate $nr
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
    cost=$(awk -v k="$v" -v p="$p1" 'BEGIN { printf "%.1f", k - 80 - log(p) / log(2) }')
    echo "ATTACK $id BiT-$v CONFIRMED: enumerating all 2^$w seeds of a $w-bit stand-in for the $v-bit seed_y found the seed of each of the $f first-attempt signatures among $ns (first hit after $t1 trials) and no other; each hit's response gave the key's s0 and an equivalent key whose fresh-message signature verified, changed message rejected; full-width control 0 hits; measured p1 = $p1, so 2^$v/(p1*2^80) = 2^$cost trials"
done
exit 0
