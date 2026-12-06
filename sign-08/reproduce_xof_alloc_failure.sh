#!/bin/sh
# sign-08: DARTS's SM3 XOF wrappers clear their state and return nothing when an allocation fails,
# and key generation and signing still return 0.
#
# 1. Source check: sm3_xof_absorb_twice allocates with malloc(total), clears the state on failure and
#    drops the pseudohash status in all nine SM3 trees (reference, AVX2, NEON); every sign.c derives
#    mu = H(pk, m) and the mask seed H(key, mu) through it.
# 2. For each reference set (and each AVX2 set on an AVX2 CPU), a driver linked with the unmodified
#    sources and -Wl,--wrap=malloc fails exactly one allocation per check:
#    (1) the candidate's malloc(SEEDBYTES + CRHBYTES) for key || mu in signing: from the public key and
#        that one signature the driver recovers (s0, s1, e), compares it with the secret key, and signs a
#        fresh message that the victim's public key accepts; control: an honest signature gives no key;
#    (2) the first allocation of key generation (inside pseudohash): two DRBG seeds give one key pair;
#        control: without the failure the keys differ;
#    (3) the candidate's malloc(|pk| + |m|) for the message digest, in a signer and later in a verifier:
#        the signature on one long message verifies for another; control: rejected without the failure.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-08-11
cc=${CC:-cc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }

impl=sign-08/Implementations
n=0
for d in $impl/Reference_Implementation/DARTS128 $impl/Reference_Implementation/DARTS256 \
         $impl/Reference_Implementation/DARTS512 $impl/Optimized_Implementation/DARTS_AVX2/DARTS128 \
         $impl/Optimized_Implementation/DARTS_AVX2/DARTS256 $impl/Optimized_Implementation/DARTS_AVX2/DARTS512 \
         $impl/Optimized_Implementation/DARTS_neon/DARTS128 $impl/Optimized_Implementation/DARTS_neon/DARTS256 \
         $impl/Optimized_Implementation/DARTS_neon/DARTS512; do
    grep -qF 'uint8_t *combined = (uint8_t *)malloc(total);' "$d/symmetric.c" &&
    grep -qF 'pseudohash(512, combined, (unsigned long long)total * 8, state->derived_seed);' "$d/symmetric.c" &&
    grep -qF 'void sm3_xof_absorb_twice(sm3_xof_state *state,' "$d/symmetric.c" &&
    grep -qF 'sm3_xof_absorb_twice(&state, sk, CRYPTO_PUBLICKEYBYTES, m, mlen);' "$d/sign.c" &&
    grep -qF 'sm3_xof_absorb_twice(&state, key, SEEDBYTES, mu, CRHBYTES);' "$d/sign.c" &&
    grep -qF 'sm3_xof_absorb_twice(&state, pk, CRYPTO_PUBLICKEYBYTES, m, mlen);' "$d/sign.c" &&
    n=$((n + 1))
done
if [ "$n" -ne 9 ]; then
    echo "NOT CONFIRMED $id: wrapper or call lines found in $n of 9 SM3 trees"; exit 1
fi
echo "source: void sm3_xof_absorb_twice with malloc(total) and an unchecked pseudohash, used for mu and the mask seed, in all 9 SM3 trees"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

ref="sign.c packing.c polyvec.c poly.c ntt.c reduce.c sampler.c encoding.c polyfix.c polymat.c fft.c fixpoint.c symmetric.c drng.c auxfunc.c"
avx="sign.c packing.c polyvec.c poly.c ntt.c consts.c sampler.c samplerx4.c encoding.c polyfix.c polymat.c fft.c fixpoint.c symmetric.c drng.c auxfunc.c f1600x4.S"
targets="ref:128 ref:256 ref:512"
if grep -qw avx2 /proc/cpuinfo 2>/dev/null; then
    targets="$targets avx2:128 avx2:256 avx2:512"
else
    echo "SKIP $id AVX2 trees: CPU lacks AVX2 (reference trees still tested)"
fi

build() {   # tree set -> $tmp/t_<tree><set>
    t=$1; s=$2
    if [ "$t" = ref ]; then d="$impl/Reference_Implementation/DARTS$s"; srcs=$ref; name="DARTS$s"
    else d="$impl/Optimized_Implementation/DARTS_AVX2/DARTS$s"; srcs=$avx; name="DARTS$s-AVX2"; fi
    files=""; for f in $srcs; do files="$files $d/$f"; done
    # Flags of the submitted Makefiles (-O3 -march=native -mtune=native -std=gnu99 -fcommon).
    # shellcheck disable=SC2086
    "$cc" -O3 -march=native -mtune=native -std=gnu99 -fcommon -w -I"$d" "-DDARTS_NAME=\"$name\"" \
        -Wl,--wrap=malloc -o "$tmp/t_$t$s" "$here/reproduce_xof_alloc_failure.c" $files -lm \
        > "$tmp/build_$t$s.log" 2>&1
}
# at most three compiler jobs at a time
set -- $targets
while [ $# -gt 0 ]; do
    for k in 1 2 3; do
        [ $# -gt 0 ] || break
        build "${1%%:*}" "${1#*:}" &
        shift
    done
    wait
done

status=0
for x in $targets; do
    t=${x%%:*}; s=${x#*:}
    if [ "$t" = ref ]; then label="DARTS$s"; else label="DARTS$s-AVX2"; fi
    if [ ! -x "$tmp/t_$t$s" ]; then
        cat "$tmp/build_$t$s.log"; echo "NOT CONFIRMED $id $label: build failed"; status=1; continue
    fi
    "$tmp/t_$t$s" > "$tmp/out" 2>/dev/null
    rc=$?
    sed 's/^/  /' "$tmp/out"
    if [ "$rc" -eq 0 ]; then
        echo "ATTACK $id $label CONFIRMED: one signature with the key||mu allocation failed gives the signing key and a fresh-message forgery; a failed keygen allocation gives one key pair for every seed; a failed digest allocation accepts a signature for another message"
    else
        echo "NOT CONFIRMED $id $label: see output above"; status=1
    fi
done
exit "$status"
