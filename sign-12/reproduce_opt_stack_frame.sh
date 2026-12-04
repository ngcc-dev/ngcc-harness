#!/bin/sh
# sign-12-6: the Galas optimized implementation builds each 512-bit
# Frobenius table in a 16 MiB stack temporary.
#   gala_map_coeffs_frob<S, MAP_ID>() (galas_qs_gadgets.hpp:412-427) fills a
#   function-local static n x n table of poly_secpar<S> through a lambda that
#   returns a local std::array by value. At n = 512 that array is
#   512*512*64 bytes = 16 MiB. Clang materializes it in the lambda's frame.
# Checks: (1) the cited lines are present in both 512 trees. (2) An x86-64
# Clang build with the archive's meson.build options (-O3 -std=c++23 -flto
# -march=x86-64 -mavx2 -maes -mpclmul -mtune=native -fomit-frame-pointer)
# reserves at least 16 MiB in each of the three Galas-512 lambdas. (3) Under
# an 8 MiB stack limit, signing at Galas-512F and Galas-512S and verifying an
# honest Galas-512F signature die with SIGSEGV; with a 64 MiB limit Galas-512F
# signs and verifies (controls), and Galas-256F runs at 8 MiB.
# NGCC_LONG=1 adds the Galas-512S control at 64 MiB and a GCC build (no large
# frame, Galas-512F runs at 8 MiB).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-12-6
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw aes /proc/cpuinfo && grep -qw pclmulqdq /proc/cpuinfo ||
    { echo "SKIP $id: CPU lacks AVX2/AES-NI/PCLMULQDQ"; exit 77; }
opt=sign-12/Implementations/Optimized_Implementation
d=$opt/Galas-512F
for t in Galas-512F Galas-512S; do
    f=$opt/$t/galas_qs_gadgets.hpp
    [ -f "$f" ] || { echo "SKIP $id: $f not found (optimized tree not unpacked)"; exit 77; }
    grep -Fq 'static const std::array<std::array<poly_secpar<S>, n>, n> table = [](){' "$f" &&
        grep -Fq 'std::array<std::array<poly_secpar<S>, n>, n> out{};' "$f" &&
        grep -Fq 'out[i][j] = frob_2j<S>(coeffs[j], i);' "$f" || bad "$f differs from the archive"
done
echo 'source: gala_map_coeffs_frob initializes its static table from a lambda returning a local n x n std::array by value'

# x86-64 Clang; on hosts whose newest GCC lacks C++ headers, point Clang at g++'s install
cxx=
for c in "${CLANGXX:-}" clang++-21 /usr/bin/clang++-21 clang++-22 clang++; do
    [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64' && { cxx=$c; break; }
done
[ -n "$cxx" ] || { echo "SKIP $id: no x86-64 clang++ found (set CLANGXX=...)"; exit 77; }
cc=$(echo "$cxx" | sed 's/clang++/clang/')
command -v "$cc" >/dev/null 2>&1 || bad "C compiler $cc for $cxx not found"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
printf '#include <cstdint>\nint main(){return 0;}\n' >"$scratch/t.cpp"
gi=
if ! "$cxx" -std=c++23 -c "$scratch/t.cpp" -o "$scratch/t.o" 2>/dev/null; then
    gi="--gcc-install-dir=$(dirname "$(g++ -print-libgcc-file-name 2>/dev/null)")"
    "$cxx" $gi -std=c++23 -c "$scratch/t.cpp" -o "$scratch/t.o" 2>/dev/null || { echo "SKIP $id: $cxx cannot find C++ headers"; exit 77; }
fi
flags='-O3 -flto -march=x86-64 -mavx2 -maes -mpclmul -mtune=native -fomit-frame-pointer'
cxxsrc='avx2/aes_impl.cpp faest.cpp owf_proof.cpp polynomials_constants.cpp small_vole.cpp vector_com.cpp vole_commit.cpp'
csrc='auxfunc.c drng.c randomness_randombytes.c'

build() {  # build <tag> <c-compiler> <c++-compiler...>
    tag=$1; ccc=$2; shift 2
    mkdir -p "$scratch/$tag"
    for f in $cxxsrc "$here/reproduce_opt_stack_frame.cpp"; do
        case $f in /*) s=$f ;; *) s=$d/$f ;; esac
        "$@" $flags -std=c++23 -w -I"$d" -c "$s" -o "$scratch/$tag/$(basename "$f").o" >"$scratch/$tag/$(basename "$f").log" 2>&1 &
    done
    for f in $csrc; do
        $ccc $flags -std=c99 -w -I"$d" -c "$d/$f" -o "$scratch/$tag/$f.o" >"$scratch/$tag/$f.log" 2>&1 &
    done
    wait
    "$@" $flags "$scratch/$tag"/*.o -o "$scratch/$tag/drv" >"$scratch/$tag/link.log" 2>&1 ||
        { cat "$scratch/$tag"/*.log | head -20; bad "$tag build failed"; }
}
build clang "$cc" "$cxx" $gi
bin=$scratch/clang/drv

# (2) frame sizes of the three Galas-512 initializer lambdas
objdump -d -C --no-show-raw-insn "$bin" | awk '
    /^[0-9a-f]+ </ { fn = $0; next }
    fn ~ /gala_map_coeffs_frob<\(faest::secpar\)512, [012]>\(\)::\{lambda\(\)#1\}::operator\(\)/ &&
    $0 ~ /sub +\$0x[0-9a-f]+,%rsp/ {
        match($0, /\$0x[0-9a-f]+/); h = substr($0, RSTART + 3, RLENGTH - 3)
        v = 0; for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1
        m = fn; sub(/.*secpar\)512, /, "", m); sub(/>.*/, "", m)
        print m, v; fn = "" }' >"$scratch/frames"
n=$(awk '$2 >= 16777216' "$scratch/frames" | wc -l)
[ "$n" -eq 3 ] || { cat "$scratch/frames"; bad "expected three Galas-512 lambdas with >= 16 MiB frames, found $n"; }
echo "clang build: gala_map_coeffs_frob<512, MAP_ID> lambdas reserve $(awk '{printf "%s%d", (NR>1?", ":""), $2}' "$scratch/frames") bytes of stack"

# (3) runs; rc >= 128 means killed by a signal
run() {  # run <stack-KiB> <args...>; prints the exit status
    (ulimit -s "$1" 2>/dev/null || exit 99; shift; exec "$bin" "$@") >"$scratch/out" 2>&1
    echo $?
}
for s in Galas-512F Galas-512S; do
    rc=$(run 8192 $s sign)
    [ "$rc" -eq 139 ] || { cat "$scratch/out"; bad "$s sign at 8 MiB: expected SIGSEGV, got rc=$rc"; }
    echo "$s sign, 8 MiB stack: killed by SIGSEGV after: $(head -1 "$scratch/out")"
done
rc=$(run 65536 Galas-512F sign "$scratch/sig")
[ "$rc" -eq 99 ] && { echo "SKIP $id: cannot raise the stack limit to 64 MiB"; exit 77; }
[ "$rc" -eq 0 ] || { cat "$scratch/out"; bad "Galas-512F control at 64 MiB failed (rc=$rc)"; }
echo "control, 64 MiB stack: $(tail -1 "$scratch/out")"
rc=$(run 8192 Galas-512F verify "$scratch/sig")
[ "$rc" -eq 139 ] || { cat "$scratch/out"; bad "Galas-512F verify at 8 MiB: expected SIGSEGV, got rc=$rc"; }
echo "Galas-512F verify of the honest signature, 8 MiB stack: killed by SIGSEGV"
rc=$(run 8192 Galas-256F sign)
[ "$rc" -eq 0 ] || { cat "$scratch/out"; bad "Galas-256F control at 8 MiB failed (rc=$rc)"; }
echo "control, 8 MiB stack: $(tail -1 "$scratch/out")"
if [ "${NGCC_LONG:-0}" = 1 ]; then
    rc=$(run 65536 Galas-512S sign)
    [ "$rc" -eq 0 ] || { cat "$scratch/out"; bad "Galas-512S control at 64 MiB failed (rc=$rc)"; }
    echo "control, 64 MiB stack: $(tail -1 "$scratch/out")"
    if command -v g++ >/dev/null 2>&1; then
        build gcc gcc g++
        big=$(objdump -d --no-show-raw-insn "$scratch/gcc/drv" | grep -cE 'sub +\$0x[0-9a-f]{6,7},%rsp' || true)
        bin=$scratch/gcc/drv
        rc=$(run 8192 Galas-512F sign)
        [ "$rc" -eq 0 ] || { cat "$scratch/out"; bad "GCC Galas-512F at 8 MiB failed (rc=$rc)"; }
        echo "GCC build: $big stack reservations of 1 MiB or more; Galas-512F at 8 MiB: $(tail -1 "$scratch/out")"
    fi
fi
echo "ATTACK $id Galas-512F,Galas-512S CONFIRMED: clang build reserves 16 MiB per table initializer; signing and verification die with SIGSEGV under the default 8 MiB stack"
exit 0
