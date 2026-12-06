#!/bin/sh
# kem-15-9: FLIT's hash_g, prf and kdf macros (symmetric.h) drop the status of the contest
# pseudohash/pseudoXOF, and crypto_kem_keypair/_enc/_dec return 0. One failed allocation inside
# the helper leaves the output unwritten. Builds the six reference and optimized trees with the
# Makefiles' flags (GCC) and malloc wrapped, and checks: key generation returns a working key pair
# not derived from the PRF; the final kdf returns the caller's buffer; a failed hash_g in a second
# encapsulation returns a key the first encapsulation's recipient computes. Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-15-9
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -q avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: optimized trees need AVX2"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kem-15/Implementations
for T in Reference Optimized; do for L in 128 256 512; do
    d=$impl/${T}_Implementation/FLIT$L
    grep -Fq '        pseudoXOF((unsigned long long)(OUTBYTES) * 8, \' "$d/symmetric.h" &&
    grep -Fq '    pseudoXOF((unsigned long long)(SEEDBYTES) * 8, \' "$d/symmetric.h" &&
    grep -Fq '        prf(buf, sizeof(buf), seed, nonce);' "$d/poly.c" &&
    grep -Fq '    hash_g(kr, buf, 2*SEEDBYTES);' "$d/kem.c" &&
    grep -Fq '    kdf(ss, kr, 2*SEEDBYTES);' "$d/kem.c" &&
    grep -Fq '		return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" || bad "$d differs from the archive"
done; done
echo 'source: six FLIT trees call pseudohash/pseudoXOF through macros that discard the status'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
build() {
    d=$impl/$1_Implementation/FLIT$2
    if [ "$1" = Reference ]; then f="-O3 -march=native -fomit-frame-pointer -std=c11"
    else f="-mavx2 -mbmi2 -mpopcnt -mpclmul -march=native -mtune=native -O2 -fomit-frame-pointer -std=c11"; fi
    srcs=$(ls "$d"/*.c | grep -v '/KAT_KEM\.c$')
    # shellcheck disable=SC2086
    gcc $f -w -DKEM_MODE="$2" -I"$d" -Wl,--wrap=malloc,--wrap=pseudoXOF,--wrap=pseudohash \
        -o "$scratch/w$1$2" "$here/reproduce_hash_alloc_failure.c" $srcs 2>"$scratch/cc$1$2"
}
for L in 128 256 512; do
    build Reference $L & p1=$!; build Optimized $L & p2=$!
    wait $p1 || { cat "$scratch/ccReference$L"; bad "Reference FLIT$L build failed"; }
    wait $p2 || { cat "$scratch/ccOptimized$L"; bad "Optimized FLIT$L build failed"; }
done
fail=0
for T in Reference Optimized; do for L in 128 256 512; do
    out=$("$scratch/w$T$L" 4 2>/dev/null); rc=$?
    printf '%s\n' "$out" | sed "s/^/$T FLIT$L: /"
    if [ $rc -eq 0 ] && printf '%s\n' "$out" | grep -Fq 'G: 4/4 encapsulations'; then
        echo "ATTACK $id $T-FLIT$L CONFIRMED: one failed helper allocation returns 0 with a PRF-independent key pair, the caller's unwritten ss, or the previous recipient's key"
    else
        echo "NOT CONFIRMED $id: $T FLIT$L"; fail=1
    fi
done; done
exit $fail
