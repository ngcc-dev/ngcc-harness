#!/bin/sh
# sign-23-8: every Shuttle tree stages tag || tr || M in a fixed stack
# buffer before a one-shot XOF absorb, and sign_internal and
# crypto_sign_verify return -4 for any message longer than MU_STAGE_CAP = 8192
# bytes (sign.c:360, :418-419, :707-710; sign.c is identical in all nine
# trees). Builds the three reference sets at their Makefile flags (-std=c99
# -O2), and the same sources with only the cap raised to 2^17 in a scratch
# copy, which computes mu = Hmsg(tr || M) of the specification (physical p. 12)
# for longer M. Requires: messages of 0 and 8192 bytes sign and verify; 8193
# and 65536 bytes are refused by sig_sign; the raised-cap copy signs both
# lengths, its verifier accepts them, and the submitted verifier rejects the
# same signatures with -4; it also still verifies the submitted signer's
# 8192-byte signature. About 15 seconds; never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-23-8
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl="sign-23/Implementation codes and test vectors/Shuttle 算法实现源代码及测试向量/Implementations"
for d in "$impl"/*_Implementation/SHUTTLE-*; do
    grep -Fq '#define MU_STAGE_CAP 8192' "$d/sign.c" &&
        [ "$(grep -c 'if (mlen > MU_STAGE_CAP)' "$d/sign.c")" = 2 ] &&
        cmp -s "$d/sign.c" "$impl/Reference_Implementation/SHUTTLE-128/sign.c" || bad "$d/sign.c differs from the archive"
done
echo 'source: all nine sign.c copies are identical and refuse messages longer than MU_STAGE_CAP = 8192 bytes in signing and verification'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
build() { # set qset dir out
    src="SIG_AlgorithmInstance.c sign.c polyvec.c sampler.c sampler_u.c irs.c rounding.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c symmetric.c drng.c auxfunc.c ntt/$2/ntt_ref.c"
    (cd "$3" && gcc -std=c99 -O2 -w -I. -Intt/$2 -DSHUTTLE_MODE=$1 -o "$4" "$here/reproduce_message_cap.c" $src -lm) 2>"$4.cc"
}
for s in 128:q15361n256 256:q61441n512 512:q59393n1024; do
    v=${s%%:*}; q=${s#*:}; d="$impl/Reference_Implementation/SHUTTLE-$v"
    cp -R "$d" "$scratch/fix$v" || bad "copy failed"
    sed -i 's/^#define MU_STAGE_CAP 8192$/#define MU_STAGE_CAP (1 << 17)/' "$scratch/fix$v/sign.c"
    grep -Fq '#define MU_STAGE_CAP (1 << 17)' "$scratch/fix$v/sign.c" || bad "could not raise the cap"
    build $v $q "$d" "$scratch/sub$v" & a=$!; build $v $q "$scratch/fix$v" "$scratch/big$v" & b=$!
    wait $a || { cat "$scratch/sub$v.cc"; bad "SHUTTLE-$v build failed"; }
    wait $b || { cat "$scratch/big$v.cc"; bad "SHUTTLE-$v raised-cap build failed"; }
done
for v in 128 256 512; do
    S=$scratch/sub$v; B=$scratch/big$v; g=$scratch/g$v
    for n in 0 8192; do
        "$S" sign $n "$g.$n" | grep -q 'rc=0$' && "$S" verify $n "$g.$n" | grep -q 'rc=0$' &&
            "$B" verify $n "$g.$n" | grep -q 'rc=0$' || bad "SHUTTLE-$v: $n-byte control failed"
    done
    out="SHUTTLE-$v: 0 and 8192 bytes sign and verify (also under the raised-cap verifier);"
    for n in 8193 65536; do
        r=$("$S" sign $n "$g.s$n"); [ "$r" = "sign len=$n rc=-4" ] || bad "SHUTTLE-$v: submitted signer on $n bytes: $r"
        "$B" sign $n "$g.$n" | grep -q 'rc=0$' && "$B" verify $n "$g.$n" | grep -q 'rc=0$' ||
            bad "SHUTTLE-$v: raised-cap copy cannot sign and verify $n bytes"
        r=$("$S" verify $n "$g.$n"); [ "$r" = "verify len=$n rc=-4" ] || bad "SHUTTLE-$v: submitted verifier on $n bytes: $r"
        out="$out $n bytes: sig_sign -4, raised-cap signature accepted by its verifier and rejected by the submitted one (-4);"
    done
    echo "$out"
done
echo "ATTACK $id all-three-sets CONFIRMED: the submitted signer refuses and the submitted verifier rejects every message longer than 8192 bytes, including signatures that verify under the same code with the staging cap raised"
exit 0
