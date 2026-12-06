#!/bin/sh
# sign-23 Shuttle: SampleY branches on each candidate's accept decision.
# gauss_finalize computes keep = accept & !(cand == 0 & sgn) without branches
# (sampler.c:272-283 reference), but the caller branches on it and stores to
# dst[coefcnt++] (reference polyvec.c:574 and :610-615; optimized
# polyvec.c:1006-1007 and :1078-1079; AVX-512 polyvec.c:994, :1066). sgn is
# the sign bit of the output being drawn and stays fixed across its retries,
# so the number of rejections before each output depends on that output's
# sign.
#
# 1. Checks the cited lines in all nine trees.
# 2. With Valgrind: builds reference and AVX2 optimized SHUTTLE-256 with the
#    Makefile flags (plus -g) under GCC and, if present, Clang 21; signs with
#    only the master seed K marked undefined (seed_y = H(K||rnd||mu||kappa));
#    requires memcheck reports in gauss_stream_chunk / gs_consume_minibatch
#    under sample_y, and verifying signatures.
# 3. Trace: a replica of gauss_stream_chunk made from the tree's exported
#    sampler functions must equal sample_y; over NGCC_DRAWS (default 8000)
#    SampleY draws it records the rejections R before each output. Requires
#    P(R>=1) to differ between sign bits 1 and 0 (z >= 3), matching the exact
#    eps from the RCDT table, and no difference between even and odd output
#    indices (null control). Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-23-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl="sign-23/Implementation codes and test vectors/Shuttle 算法实现源代码及测试向量/Implementations"
[ -d "$impl/Reference_Implementation" ] || bad "$impl missing"
for L in 128 256 512; do
    r="$impl/Reference_Implementation/SHUTTLE-$L"; o="$impl/Optimized_Implementation/SHUTTLE-$L"; a="$impl/Additional_Implementation/SHUTTLE-$L"
    sed -n 280p "$r/sampler.c" | grep -Fq 'uint32_t keep = accept & (1u ^ (z0 & (sign_bit & 1u)));' &&
    sed -n 574p "$r/polyvec.c" | grep -Fq 'if (gauss_finalize(' && sed -n 610p "$r/polyvec.c" | grep -Fq 'if (gauss_finalize(' &&
    sed -n 577p "$r/polyvec.c" | grep -Fq 'dst[coefcnt++] = r;' || bad "Reference SHUTTLE-$L sampler lines changed"
    for f in "$o/polyvec.c:1006" "$o/polyvec.c:1078" "$a/polyvec.c:994" "$a/polyvec.c:1066"; do
        p=${f%:*}; n=${f##*:}
        sed -n "${n}p" "$p" | grep -Fq 'if (keep)' &&
        sed -n "$((n + 1))p" "$p" | grep -Fq 'dst[(*coefcnt)++] = sgn ? negcand[j] : cand[j];' || bad "$f changed"
    done
done
echo 'source: keep = accept & !(cand==0 & sgn) is computed branch-free (sampler.c:280), then branched on per candidate (reference polyvec.c:574, :610; optimized :1006, :1078; AVX-512 :994, :1066) in all nine trees'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ln -s "$PWD/$impl/Reference_Implementation/SHUTTLE-256" "$scratch/ref" || exit 2      # the tree path contains spaces
ln -s "$PWD/$impl/Optimized_Implementation/SHUTTLE-256" "$scratch/opt" || exit 2
RS='SIG_AlgorithmInstance.c sign.c polyvec.c sampler.c sampler_u.c irs.c rounding.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c symmetric.c drng.c auxfunc.c ntt/q61441n512/ntt_ref.c'
OS="$RS q61441n512/ntt.S q61441n512/ntt_consts.c symmetric_avx2.c drng_avx2.c auxfunc_avx2.c"
# Makefile CFLAGS (hard-coded: the harness lacks the optimized Makefiles)
RF='-std=c99 -Wpedantic -Wall -Wextra -O2'
OF='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -Wpedantic -Wall -Wextra -mbmi2 -mpopcnt -mno-avx512f -DUSE_AVX2_NTT -DUSE_AVX2_SAMPLER -DUSE_AVX2_SHAKE4X -DUSE_AVX2_XOF_NWAY'
build() { # out compiler tree flags sources
    s=""; for f in $5; do s="$s $scratch/$3/$f"; done
    # shellcheck disable=SC2086
    $2 $4 -g -w -DSHUTTLE_MODE=256 -I"$scratch/$3" -I"$scratch/$3/ntt/q61441n512" -o "$scratch/$1" \
        "$here/reproduce_gauss_accept_branch.c" $s -lm >"$scratch/$1.log" 2>&1
}
avx2=0; grep -qw avx2 /proc/cpuinfo 2>/dev/null && avx2=1
ccs=gcc; [ -x /usr/bin/clang-21 ] && ccs="gcc /usr/bin/clang-21"
for cc in $ccs; do build "ref.$(basename "$cc")" "$cc" ref "$RF" "$RS" & done
wait
if [ $avx2 = 1 ]; then for cc in $ccs; do build "opt.$(basename "$cc")" "$cc" opt "$OF" "$OS" & done; wait; fi
for cc in $ccs; do n=$(basename "$cc"); [ -x "$scratch/ref.$n" ] || { tail "$scratch/ref.$n.log"; bad "reference build ($n) failed"; }
    [ $avx2 = 0 ] || [ -x "$scratch/opt.$n" ] || { tail "$scratch/opt.$n.log"; bad "optimized build ($n) failed"; }; done
[ $avx2 = 1 ] || echo "SKIP $id optimized: no AVX2 on this CPU"
[ -x /usr/bin/clang-21 ] || echo "SKIP $id clang: /usr/bin/clang-21 not found"

if command -v valgrind >/dev/null 2>&1; then
    for b in "$scratch"/ref.* "$scratch"/opt.*; do
        case $b in *.log) continue;; esac
        [ -x "$b" ] || continue
        lab=$(basename "$b")
        valgrind --error-limit=no --num-callers=3 "$b" memcheck 2 >"$b.out" 2>"$b.vg" || bad "$lab memcheck run failed"
        grep -q '^RESULT memcheck sign+verify ok=2 n=2$' "$b.out" || bad "$lab: signatures did not verify"
        hits=$(awk '/Conditional jump or move|Use of uninitialised value of size/ { k = ($0 ~ /Conditional/) ? "CJ" : "ADDR"; n = 0; t = ""; next }
            /(at|by) 0x/ && k != "" { s = $0; sub(/.*: /, "", s); sub(/\(.*\//, "(", s); t = (n == 0) ? s : t " <- " s; n++;
                if (n == 2) { if (t ~ /(gauss_stream_chunk|gs_consume_minibatch).*(gauss_stream_chunk|sample_y)/) { c[k " " t]++ } k = "" } }
            END { for (x in c) print c[x], x }' "$b.vg" | sort)
        [ -n "$hits" ] || bad "$lab: no memcheck report in the SampleY accept branch"
        echo "$hits" | sed "s/^/$lab memcheck (K undefined):   /"
        echo "ATTACK $id $lab CONFIRMED: SampleY's accept branch/store depends on data derived from the secret master seed K"
    done
else
    echo "SKIP $id memcheck: valgrind not installed (source and trace checks only)"
fi

draws=${NGCC_DRAWS:-8000}
"$scratch/ref.gcc" trace "$draws" >"$scratch/trace" 2>&1 || { cat "$scratch/trace"; bad "trace run failed"; }
grep -v RESULT "$scratch/trace"
res=$(grep '^RESULT trace' "$scratch/trace")
m=$(echo "$res" | sed -n 's/.*match=\([0-9]*\).*/\1/p'); c=$(echo "$res" | sed -n 's/.*ncmp=\([0-9]*\).*/\1/p')
z=$(echo "$res" | sed -n 's/.* z=\([-0-9.]*\).*/\1/p'); zn=$(echo "$res" | sed -n 's/.*znull=\([-0-9.]*\).*/\1/p')
[ "$m" = "$c" ] || bad "replica differs from sample_y ($m/$c)"
awk -v z="$z" -v zn="$zn" 'BEGIN { exit !(z >= 3 && zn < 3 && zn > -3) }' ||
    bad "rejection counts do not separate by sign (z=$z, null z=$zn)"
echo "ATTACK $id CONFIRMED: the per-output rejection count revealed by the branch depends on the output's sign bit (z=$z over $draws SampleY draws; null control z=$zn)"
exit 0
