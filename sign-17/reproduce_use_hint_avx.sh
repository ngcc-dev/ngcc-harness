#!/bin/sh
# sign-17-6: OPSsig-128-avx2 use_hint_avx blends on the sign bit of a0, so a
# coefficient with a0 == 0 and hint 1 moves its high bits up (+1), where
# use_hint, the reference verifier and Algorithm 32 move them down (-1).
#   Source: the blend line in OPSsig-128-avx2/rounding.c; the a0 > 0 compare
#   in OPSsig-256-avx2 and -512-avx2 and in the three reference use_hint.
#   Runtime: the reference and AVX2 OPSsig-128 trees are built with their
#   Makefile flags and reproduce_use_hint_avx.c. Under a t1 = 0 public key,
#   two signatures put hint 1 on a coefficient with a0 == 0: the reference
#   accepts only the one hashed with the reference rule, the AVX2 verifier only
#   the one hashed with the AVX2 rule; a hint-free control verifies in both.
#   Honest signatures from both signers verify in both, none has hint 1 where
#   a0 == 0, and setting hint 1 on an honest a0 == 0 coefficient is rejected
#   by both (no second signature).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-17-6
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2"; exit 77; }
impl="sign-17/Implementations and Test_Vectors/Implementations"
drv="$here/reproduce_use_hint_avx.c"
[ -f "$drv" ] || bad "driver missing"
fn() { tr -d '\r' <"$1" | sed -n "/^$2(/,/^}/p"; }

fn "$impl/Optimized_Implementation/OPSsig-128-avx2/rounding.c" 'void use_hint_avx' |
    grep -q 't = _mm256_blendv_epi32(zero, h, f);' || bad "OPSsig-128-avx2 does not blend on raw a0"
for s in 256 512; do
    fn "$impl/Optimized_Implementation/OPSsig-$s-avx2/rounding.c" 'void use_hint_avx' |
        grep -q 't = _mm256_cmpgt_epi32(f, zero);' || bad "OPSsig-$s-avx2 lacks the a0 > 0 compare"
done
for s in 128 256 512; do
    fn "$impl/Reference_Implementation/OPSsig-$s/rounding.c" 'int32_t use_hint' |
        grep -q 'if(a0 > 0)' || bad "OPSsig-$s reference use_hint lacks a0 > 0"
done
echo 'source: OPSsig-128-avx2 use_hint_avx blends on the sign bit of a0 (a0 == 0 -> +1); OPSsig-256/-512-avx2 and the three reference use_hint test a0 > 0 (a0 == 0 -> -1)'

t=$(mktemp -d) || exit 2
trap 'rm -rf -- "$t"' EXIT HUP INT TERM
ref="$impl/Reference_Implementation/OPSsig-128"
avx="$impl/Optimized_Implementation/OPSsig-128-avx2"
# Makefile CFLAGS: reference -O2 -std=c99; AVX2 -O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99
(cd "$ref" && gcc -O2 -std=c99 -w -I. -DOPS_REF -DOPS_LABEL='"OPSsig-128"' -o "$t/ref" "$drv" \
    sign.c mult.c packing.c polyvec.c poly.c ntt.c reduce.c rounding.c auxfunc.c drng.c SIG_AlgorithmInstance.c) \
    >"$t/cc" 2>&1 || { tail -20 "$t/cc"; bad "reference build failed"; }
(cd "$avx" && gcc -O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -w -I. -DOPS_LABEL='"OPSsig-128-avx2"' \
    -o "$t/avx" "$drv" sign.c packing.c polyvec.c poly.c rejsample.c ntt.c pointwise.S consts.c reduce.c rounding.c \
    sm3x4.c auxfunc.c drng.c SIG_AlgorithmInstance.c) >"$t/cc" 2>&1 || { tail -20 "$t/cc"; bad "AVX2 build failed"; }

"$t/ref" craft "$t/c.bin" || bad "crafting failed"
r=$("$t/ref" verify "$t/c.bin") && echo "$r" || bad "reference verify failed"
a=$("$t/avx" verify "$t/c.bin") && echo "$a" || bad "AVX2 verify failed"
echo "$r" | grep -q ': 0 -1 0 accepted=2/3$' || bad "reference verdicts differ from accept/reject/accept"
echo "$a" | grep -q ': -1 0 0 accepted=2/3$' || bad "AVX2 verdicts differ from reject/accept/accept"
echo 'split: the reference accepts the reference-rule signature and rejects the AVX2-rule one; the AVX2 verifier does the opposite; the control verifies in both'

"$t/ref" honest "$t/h1.bin" 11 5 1000 >/dev/null || bad "reference signing failed"
"$t/avx" honest "$t/h2.bin" 12 5 1000 >/dev/null || bad "AVX2 signing failed"
cat "$t/h1.bin" "$t/h2.bin" >"$t/h.bin"
for b in ref avx; do
    v=$("$t/$b" verify "$t/h.bin") && echo "$v" || bad "$b verify failed"
    echo "$v" | grep -q 'accepted=10000/10000$' || bad "$b rejected an honest signature"
done
au=$("$t/ref" audit "$t/h.bin") && echo "$au" || bad "audit failed"
echo "$au" | grep -q ', 0 with both$' || bad "an honest signature has hint 1 where a0 == 0"
fl=$("$t/ref" flip "$t/h.bin" "$t/f.bin") && echo "$fl" || bad "flip failed"
echo "$fl" | grep -q '^FLIP: 0 ' && bad "no honest a0 == 0 coefficient to flip (choose other seeds)"
for b in ref avx; do
    v=$("$t/$b" verify "$t/f.bin") && echo "$v" || bad "$b verify failed"
    echo "$v" | grep -q ' accepted=0/' || bad "$b accepted an honest signature with an added hint"
done
echo "ATTACK $ID: the OPSsig-128 reference and AVX2 verifiers disagree on signatures with hint 1 at a0 == 0; honest signatures are unaffected: CONFIRMED"
exit 0
