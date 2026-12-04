#!/bin/sh
# sign-13-7: GreatWall512f/512s optimized PRG copies 32-byte-aligned keys
# into a malloc buffer.
#   At SECURITY_PARAM 512, prg_tree_gen/prg_vole_gen (DEFINE_PRG_AES_CTR,
#   prgs.h:38-53) allocate block_secpar* keys with malloc (prgs.h:44) and copy
#   keys[i] = prgs[i].key (prgs.h:47). block_secpar is block512, two __m256i
#   (block_impl.h:18-21), so the compilers use aligned 256-bit stores, while
#   glibc malloc only guarantees 16-byte alignment.
# Checks: (1) cited lines in both 512 trees. (2) Builds of the unmodified
# sources with the Makefile flags (GCC; and x86-64 Clang if present): signing
# under four heap layouts must die with SIGSEGV at least once per build; a
# copy with aligned_alloc(32, ...) at prgs.h:44 must sign and verify under all
# four. (3) An honest GreatWall512f signature from the aligned copy kills the
# unmodified GCC verifier.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-13-7
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw pclmulqdq /proc/cpuinfo ||
    { echo "SKIP $id: CPU lacks AVX2/PCLMULQDQ"; exit 77; }
opt=sign-13/Implementations/Optimized_Implementation
old='block_secpar* keys = (block_secpar*)malloc(n * sizeof(*keys)); \'
new='block_secpar* keys = (block_secpar*)aligned_alloc(32, n * sizeof(*keys)); \'
for s in 512f 512s; do
    d=$opt/GreatWall$s
    [ -f "$d/prgs.h" ] || { echo "SKIP $id: $d not found (optimized tree not unpacked)"; exit 77; }
    [ "$(sed -n 44p "$d/prgs.h" | sed 's/^[[:space:]]*//')" = "$old" ] &&
        grep -Fq 'keys[i] = prgs[i].key; \' "$d/prgs.h" &&
        grep -Fq '#if SECURITY_PARAM == 512' "$d/prgs.h" &&
        grep -Fq 'block256 data[2];' "$d/block_impl.h" &&
        grep -Fq 'typedef block512 block_secpar;' "$d/block.h" &&
        grep -Fq '#define SECURITY_PARAM 512' "$d/config.h" || bad "$d differs from the archive"
done
echo 'source: prgs.h:44 mallocs block_secpar (block512, two __m256i) keys and copies prgs[i].key into them'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
cl=
for c in "${CLANG:-}" clang-21 /usr/bin/clang-21 clang-22 clang; do
    [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64' && { cl=$c; break; }
done
flags='-O3 -march=x86-64 -mavx2 -maes -mpclmul -mtune=native -flto -fomit-frame-pointer'
src='SIG_AlgorithmInstance.c drng.c api.c block.c block_impl.c faest.c greatwall.c greatwall-512-matrix.c
greatwall_impl.c hash.c KeccakHash.c KeccakHashtimes4.c KeccakP-1600-times2-SIMD128.c
KeccakP-1600-times4-SIMD256.c KeccakP-1600-times8-on4.c KeccakSponge.c KeccakSpongetimes4.c owf_proof.c
polynomials.c polynomials_impl.c prgs.c quicksilver.c randomness_randombytes.c small_vole.c transpose.c
universal_hash.c util.c vector_com.c vole_check.c vole_commit.c'
build() {  # build <out> <compiler> <tree>; per-file jobs in parallel inside one subshell
    out=$1; c=$2; t=$3
    mkdir -p "$scratch/o_$out"
    for f in $src KeccakP-1600-AVX2.s "$here/reproduce_opt_memory.c"; do
        case $f in /*) s=$f ;; *) s=$t/$f ;; esac
        "$c" $flags -std=c11 -w -Wno-error=implicit-function-declaration -I"$t" -c "$s" \
            -o "$scratch/o_$out/$(basename "$f").o" 2>>"$scratch/o_$out/log" &
    done
    wait
    "$c" $flags -o "$scratch/$out" "$scratch/o_$out"/*.o 2>>"$scratch/o_$out/log"
}
builds=
for s in 512f 512s; do
    mkdir -p "$scratch/fix"
    cp -r "$opt/GreatWall$s" "$scratch/fix/"
    rm -f "$scratch/fix/GreatWall$s"/*.o
    sed -i "44s/malloc(n \* sizeof(\*keys))/aligned_alloc(32, n * sizeof(*keys))/" "$scratch/fix/GreatWall$s/prgs.h"
    [ "$(sed -n 44p "$scratch/fix/GreatWall$s/prgs.h" | sed 's/^[[:space:]]*//')" = "$new" ] || bad "patched copy not made"
    (build g$s gcc "$opt/GreatWall$s") & (build gfix$s gcc "$scratch/fix/GreatWall$s") &
    builds="$builds g$s:gfix$s"
    if [ -n "$cl" ]; then
        (build c$s "$cl" "$opt/GreatWall$s") & (build cfix$s "$cl" "$scratch/fix/GreatWall$s") &
        builds="$builds c$s:cfix$s"
    fi
done
wait
for p in $builds; do
    b=${p%%:*}; f=${p#*:}
    for x in $b $f; do [ -x "$scratch/$x" ] || { head -20 "$scratch/o_$x/log"; bad "build $x failed"; }; done
    cc=GCC; case $b in c*) cc=$cl ;; esac
    crashes=0
    for pads in 0 1 2 3; do
        "$scratch/$b" run $pads 1 >"$scratch/out" 2>&1; rc=$?
        [ $rc -eq 139 ] && crashes=$((crashes + 1))
        [ $rc -eq 0 ] || [ $rc -eq 139 ] || { cat "$scratch/out"; bad "$b: unexpected rc=$rc"; }
        grep -q '^keygen ok' "$scratch/out" || bad "$b: key generation did not complete"
        "$scratch/$f" run $pads 1 >"$scratch/out" 2>&1 || { cat "$scratch/out"; bad "$f: aligned copy failed (pads=$pads)"; }
    done
    [ $crashes -ge 1 ] || bad "$b: no crash in 4 heap layouts"
    echo "GreatWall${b#?} $cc Makefile flags: sig_sign killed by SIGSEGV in $crashes of 4 heap layouts; aligned_alloc copy signs and verifies in 4 of 4"
done
"$scratch/gfix512f" sign "$scratch/sig" >/dev/null 2>&1 || bad "aligned copy could not sign"
"$scratch/gfix512f" verify "$scratch/sig" >"$scratch/out" 2>&1 || { cat "$scratch/out"; bad "aligned copy rejected its signature"; }
"$scratch/g512f" verify "$scratch/sig" >"$scratch/out" 2>&1; rc=$?
[ $rc -eq 139 ] || { cat "$scratch/out"; bad "unmodified verifier: expected SIGSEGV, got rc=$rc"; }
echo "GreatWall512f GCC: the unmodified sig_verify is killed by SIGSEGV on an honest signature that the aligned copy accepts"
[ -n "$cl" ] || echo "SKIP $id clang part: no x86-64 clang found (set CLANG=...)"
echo "ATTACK $id GreatWall512f,GreatWall512s CONFIRMED: aligned 256-bit stores into a 16-byte-aligned malloc buffer crash signing and verification"
exit 0
