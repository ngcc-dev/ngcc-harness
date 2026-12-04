#!/bin/sh
# sign-13-8: GreatWall128f/128s optimized GF(2^137) arithmetic reads and
# writes 32 bytes of 24-byte block137 operands.
#   block137 is uint64_t data[3] (block.h:10-13). block137_sqr/_mul
#   (block_impl.h:290-300) pass the operands as __m128i[2]; sqr137 and
#   clmul_schoolbook137 load a[1]/b[1] (block_impl.h:273, 206), and
#   reduce_clmul137 stores out[1] = _mm_set_epi64x(0, ...) (block_impl.h:258):
#   16-byte accesses at offset 16, 8 bytes past each operand.
# Checks: (1) cited lines in both trees. (2) GCC AddressSanitizer builds with
# the Makefile flags: a 16-byte READ in sqr137 and a 16-byte WRITE in
# reduce_clmul137, stack-buffer-overflow, under sig_keygen and sig_sign and
# not under sig_verify; a copy with block137 padded to four words is clean.
# (3) Uninstrumented GCC builds with the Makefile flags: the candidate's
# KAT_SIG output equals the reference implementation's for both sets.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-13-8
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw pclmulqdq /proc/cpuinfo ||
    { echo "SKIP $id: CPU lacks AVX2/PCLMULQDQ"; exit 77; }
impl=sign-13/Implementations
for s in 128f 128s; do
    d=$impl/Optimized_Implementation/GreatWall$s
    [ -f "$d/block_impl.h" ] || { echo "SKIP $id: $d not found (optimized tree not unpacked)"; exit 77; }
    [ "$(sed -n 10,13p "$d/block.h" | tr -d '[:space:]')" = 'typedefstruct{uint64_tdata[3];}block137;' ] &&
        grep -Fq 'gf137sqr((__m128i*)out->data, (const __m128i*)in->data);' "$d/block_impl.h" &&
        grep -Fq 'gf137mul((__m128i*)out->data, (const __m128i*)a->data, (const __m128i*)b->data);' "$d/block_impl.h" &&
        grep -Fq 'tmp[0] = _mm_and_si128(a[1], mask);' "$d/block_impl.h" &&
        grep -Fq 'out[2] = _mm_clmulepi64_si128(a[1], b[1], 0x00);' "$d/block_impl.h" &&
        grep -Fq 'out[1] = _mm_set_epi64x(0, t[2] & 0x1FFULL);' "$d/block_impl.h" &&
        grep -Fq '#define SECURITY_PARAM 128' "$d/config.h" || bad "$d differs from the archive"
    [ -f "$impl/Reference_Implementation/GreatWall$s/KAT_SIG.c" ] || { echo "SKIP $id: reference GreatWall$s not found"; exit 77; }
done
echo 'source: block137 is 24 bytes; block137_sqr/_mul access it as two __m128i (loads of a[1]/b[1], store of out[1])'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo "SKIP $id: gcc AddressSanitizer unavailable"; exit 77; }
flags='-O3 -march=x86-64 -mavx2 -maes -mpclmul -mtune=native -flto -fomit-frame-pointer'
osrc='SIG_AlgorithmInstance.c drng.c api.c aes.c aes_impl.c block.c block_impl.c faest.c greatwall.c
greatwall-128-matrix.c greatwall_impl.c hash.c KeccakHash.c KeccakHashtimes4.c KeccakP-1600-times2-SIMD128.c
KeccakP-1600-times4-SIMD256.c KeccakP-1600-times8-on4.c KeccakSponge.c KeccakSpongetimes4.c owf_proof.c
polynomials.c polynomials_impl.c prgs.c quicksilver.c randomness_randombytes.c small_vole.c transpose.c
universal_hash.c util.c vector_com.c vole_check.c vole_commit.c KeccakP-1600-AVX2.s'
rsrc='KAT_SIG.c SIG_AlgorithmInstance.c drng.c api.c aes.c aes_impl.c block.c block_impl.c faest.c greatwall.c
greatwall-128-matrix.c greatwall_impl.c hash.c KeccakHash.c KeccakP-1600-reference.c KeccakSponge.c owf_proof.c
polynomials.c polynomials_impl.c prgs.c quicksilver.c randomness_randombytes.c small_vole.c transpose.c
universal_hash.c util.c vector_com.c vole_check.c vole_commit.c'
build() {  # build <out> <tree> <main> <flags...>
    out=$1; t=$2; m=$3; shift 3
    mkdir -p "$scratch/o_$out"
    for f in $osrc "$m"; do
        case $f in /*) s=$f ;; *) s=$t/$f ;; esac
        gcc "$@" -std=c11 -w -Wno-error=implicit-function-declaration -I"$t" -c "$s" \
            -o "$scratch/o_$out/$(basename "$f").o" 2>>"$scratch/o_$out/log" &
    done
    wait
    gcc "$@" -o "$scratch/$out" "$scratch/o_$out"/*.o 2>>"$scratch/o_$out/log"
}
asanf="$flags -g -fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer"
drv=$here/reproduce_opt_memory.c
mkdir -p "$scratch/pad"
cp -r "$impl/Optimized_Implementation/GreatWall128f" "$scratch/pad/"
rm -f "$scratch/pad/GreatWall128f"/*.o
sed -i '12s/uint64_t data\[3\];/uint64_t data[4];/' "$scratch/pad/GreatWall128f/block.h"
[ "$(sed -n 10,13p "$scratch/pad/GreatWall128f/block.h" | tr -d '[:space:]')" = 'typedefstruct{uint64_tdata[4];}block137;' ] ||
    bad "padded copy not made"
for s in 128f 128s; do
    o=$impl/Optimized_Implementation/GreatWall$s; r=$impl/Reference_Implementation/GreatWall$s
    (build a$s "$o" "$drv" $asanf) &
    (build k$s "$o" KAT_SIG.c $flags) &
    (cd "$r" && gcc -O2 -march=x86-64 -std=c11 -w -Wno-error=implicit-function-declaration -I. \
        -o "$scratch/r$s" $rsrc 2>"$scratch/r$s.log") &
done
(build apad "$scratch/pad/GreatWall128f" "$drv" $asanf) &
wait
for x in a128f a128s apad k128f k128s; do [ -x "$scratch/$x" ] || { head -20 "$scratch/o_$x/log"; bad "build $x failed"; }; done
for x in r128f r128s; do [ -x "$scratch/$x" ] || { head -20 "$scratch/$x.log"; bad "reference build $x failed"; }; done

for s in 128f 128s; do
    ASAN_OPTIONS=halt_on_error=0:detect_leaks=0:suppress_equal_pcs=0 "$scratch/a$s" run 0 1 >"$scratch/log$s" 2>&1 ||
        { tail -20 "$scratch/log$s"; bad "GreatWall$s ASan run failed"; }
    grep -q '^sign ok, verify=accept, tampered=reject' "$scratch/log$s" || bad "GreatWall$s: round trip failed"
    grep -q 'stack-buffer-overflow' "$scratch/log$s" || bad "GreatWall$s: no stack-buffer-overflow report"
    rd=$(grep -A1 '^READ of size 16' "$scratch/log$s" | grep -c 'in sqr137[ .]')
    wr=$(grep -A1 '^WRITE of size 16' "$scratch/log$s" | grep -c 'in reduce_clmul137[ .]')
    kg=$(grep -c 'in sig_keygen[ .]' "$scratch/log$s"); sg=$(grep -c 'in sig_sign[ .]' "$scratch/log$s")
    vf=$(grep -c 'in sig_verify[ .]' "$scratch/log$s")
    [ "$rd" -gt 0 ] && [ "$wr" -gt 0 ] && [ "$kg" -gt 0 ] && [ "$sg" -gt 0 ] && [ "$vf" -eq 0 ] ||
        bad "GreatWall$s: reports read=$rd write=$wr keygen=$kg sign=$sg verify=$vf"
    echo "GreatWall$s ASan: 16-byte stack READs in sqr137 ($rd) and WRITEs in reduce_clmul137 ($wr); reports under sig_keygen ($kg) and sig_sign ($sg), none under sig_verify"
done
ASAN_OPTIONS=detect_leaks=0 "$scratch/apad" run 0 1 >"$scratch/logpad" 2>&1 || { tail -20 "$scratch/logpad"; bad "padded copy failed"; }
grep -q 'AddressSanitizer' "$scratch/logpad" && bad "padded copy still reports"
grep -q '^sign ok, verify=accept, tampered=reject' "$scratch/logpad" || bad "padded copy round trip failed"
echo "GreatWall128f ASan, block137 padded to four words: no report, round trip correct"
for s in 128f 128s; do
    for x in k$s r$s; do
        mkdir -p "$scratch/run_$x"
        (cd "$scratch/run_$x" && "$scratch/$x" >/dev/null 2>&1) || bad "$x KAT run failed"
    done
    cmp -s "$scratch/run_k$s/output/KAT_SIG_GreatWall$s.txt" "$scratch/run_r$s/output/KAT_SIG_GreatWall$s.txt" ||
        bad "GreatWall$s optimized KAT differs from reference"
    echo "GreatWall$s GCC Makefile flags, uninstrumented: KAT_SIG output ($(grep -c '^Count' "$scratch/run_k$s/output/KAT_SIG_GreatWall$s.txt") records) identical to the reference"
done
echo "ATTACK $id GreatWall128f,GreatWall128s CONFIRMED: key generation and signing read and write 8 bytes past 24-byte block137 stack operands; no output effect in the GCC build"
exit 0
