#!/bin/sh
# kem-27-4: NTRE's sample_psi1/hash_H wrappers (src/symmetric.c) drop pseudoXOF's status. When
# the allocation in the g' sample fails, the inlined sample buffer still holds f', so g = f - 1 and
# f = (1 - h)^-1 follows from the public key. Builds the six trees with the Makefiles' flags (GCC and
# Clang; the optimized Makefiles use -flto) and malloc wrapped, recovers f from pk, decapsulates fresh
# encapsulations with it, and checks the encapsulation path (previous session's key). Unfaulted
# controls must not match. Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-27-4
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -q avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: optimized trees need AVX2"; exit 77; }
clang=; for c in clang-21 /usr/bin/clang-21; do command -v "$c" >/dev/null 2>&1 && { clang=$c; break; }; done
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kem-27/Implementations
for T in Reference Optimized; do for L in 128 256 512; do
    d=$impl/${T}_Implementation/NTRE-$L
    grep -Fq '    pseudoXOF(BITS(NTRE_SAMPLEBYTES), data, BITS(sizeof data), buf);' "$d/src/symmetric.c" &&
    grep -Fq '    pseudoXOF(BITS(HASH_H_OUTBYTES), data, BITS(sizeof data), out);' "$d/src/symmetric.c" &&
    grep -Fq '    sample_g(&ghat, seed);' "$d/KEM_AlgorithmInstance.c" &&
    grep -Fq '    memcpy(ss, key, NTRE_SSBYTES);' "$d/KEM_AlgorithmInstance.c" &&
    grep -Fq '		return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" || bad "$d differs from the archive"
done; done
echo 'source: six NTRE trees call pseudoXOF through void wrappers that discard the status'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
build() {  # tree level compiler
    d=$impl/$1_Implementation/NTRE-$2; x=
    if [ "$1" = Reference ]; then f="-O2 -std=c99"
    else f="-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99"; x=$d/asm/add.s; fi
    # shellcheck disable=SC2086
    "$3" $f -w -I"$d" -I"$d/src" -Wl,--wrap=malloc -o "$scratch/w$1$2$(basename "$3")" "$here/reproduce_keygen_alloc_failure.c" \
        "$d/src/poly.c" "$d/src/ntt.c" "$d/src/symmetric.c" "$d/KEM_AlgorithmInstance.c" "$d/auxfunc.c" "$d/drng.c" $x \
        2>"$scratch/cc$1$2$(basename "$3")"
}
ccs=gcc; [ -n "$clang" ] && ccs="gcc $clang"
for cc in $ccs; do for L in 128 256 512; do
    build Reference $L "$cc" & p1=$!; build Optimized $L "$cc" & p2=$!
    wait $p1 || { cat "$scratch/ccReference$L$(basename "$cc")"; bad "Reference NTRE-$L $cc build failed"; }
    wait $p2 || { cat "$scratch/ccOptimized$L$(basename "$cc")"; bad "Optimized NTRE-$L $cc build failed"; }
done; done
[ -n "$clang" ] || echo "NOTE: clang-21 not found; GCC builds only"
fail=0
for cc in $ccs; do b=$(basename "$cc"); for T in Reference Optimized; do for L in 128 256 512; do
    out=$("$scratch/w$T$L$b" 8 2>/dev/null); rc=$?
    printf '%s\n' "$out" | sed "s/^/$T NTRE-$L $b: /"
    if [ $rc -eq 0 ] && printf '%s\n' "$out" | grep -Fq 'encaps: 8/8 encapsulations'; then
        echo "ATTACK $id $T-NTRE-$L-$b CONFIRMED: one failed helper allocation in key generation gives a key pair whose f = (1 - h)^-1 decapsulates from pk alone"
    else
        echo "NOT CONFIRMED $id: $T NTRE-$L $b"; fail=1
    fi
done; done; done
exit $fail
