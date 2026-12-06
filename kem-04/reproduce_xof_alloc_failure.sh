#!/bin/sh
# kem-04-7: BAG-Piglet's sm3_xof wrappers (bag_piglet.c:16-19, ccakem.c:16-19) drop pseudoXOF's
# status. Key generation and encryption expand the public seed and then their secret seed into the
# same `output` buffer, so one failed allocation in the second expansion samples the decryption key
# (keygen) or the encryption coins (encaps) from XOF(pk_seed). Builds the eight trees with the CMake
# flags (-O3 -mpclmul, KAT DRBG) and checks, from pk and ct alone: the sender's session key after a
# faulted key generation, the sender's session key after a faulted encapsulation, and (Low part) the
# caller's unwritten buffer after a failed session-key KDF. Unfaulted controls must not match.
# Never writes into the tree. About 60 s, mostly the BAG-Piglet-512 message recovery.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-04-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kem-04/Implementations
for T in Reference Optimized; do for L in 128 256 384 512; do
    d=$impl/${T}_Implementation/bag_piglet$L
    grep -Fq '  pseudoXOF(8ULL * output_len, input, 8ULL * input_len, output);' "$d/src/scheme/bag_piglet.c" &&
    grep -Fq '  pseudoXOF(8ULL * output_len, input, 8ULL * input_len, output);' "$d/src/common/ccakem.c" &&
    grep -Fq '  sm3_xof(output, sk_seed, SEEDEXPANDER_SEED_BYTES,' "$d/src/scheme/bag_piglet.c" &&
    grep -Fq '  sm3_xof(output, coin, SEEDEXPANDER_SEED_BYTES,' "$d/src/scheme/bag_piglet.c" &&
    grep -Fq '  derive_session_key(key, kr, ct);' "$d/src/common/ccakem.c" &&
    grep -Fq 'MEMORY_ALLOCATION_FAILED;' "$d/lib/api_pkc/auxfunc.c" || bad "$d differs from the archive"
done; done
echo 'source: eight BAG-Piglet trees call pseudoXOF through void sm3_xof wrappers'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
build() {
    d=$impl/$1_Implementation/bag_piglet$2
    srcs=$(ls "$d"/src/common/*.c "$d"/src/scheme/*.c "$d"/src/ffi/*.c "$d"/src/rbc/*.c "$d"/lib/api_pkc/*.c \
              "$d"/lib/randombytes/randombytes.c "$d"/src/kat/KEM_AlgorithmInstance.c | grep -v '/kem_bag_piglet\.c$')
    # shellcheck disable=SC2086
    gcc -O3 -mpclmul -std=gnu11 -w -DBAG_PIGLET_KAT=1 -I"$d/src/common" -I"$d/src/scheme" -I"$d/src/ffi" \
        -I"$d/src/rbc" -I"$d/src/kat" -I"$d/lib/api_pkc" -I"$d/lib/randombytes" \
        -Wl,--wrap=malloc,--wrap=pseudoXOF,--wrap=bag_piglet_pke_keygen -o "$scratch/w$1$2" \
        "$here/reproduce_xof_alloc_failure.c" $srcs -lpthread 2>"$scratch/cc$1$2"
}
for L in 128 256 384 512; do
    build Reference $L & p1=$!; build Optimized $L & p2=$!
    wait $p1 || { cat "$scratch/ccReference$L"; bad "Reference bag_piglet$L build failed"; }
    wait $p2 || { cat "$scratch/ccOptimized$L"; bad "Optimized bag_piglet$L build failed"; }
done
fail=0
run() {  # tree level mode runs
    out=$("$scratch/w$1$2" "$3" "$4" 2>/dev/null); rc=$?
    echo "$1 BAG-Piglet-$2: $out"; return $rc
}
for T in Reference Optimized; do for L in 128 256 384 512; do
    ok=1
    run $T $L none 2 || ok=0
    run $T $L keygen 4 || ok=0
    run $T $L enc 1 || ok=0
    run $T $L kdf 4 || ok=0
    if [ $ok = 1 ]; then
        echo "ATTACK $id $T-BAG-Piglet-$L CONFIRMED: after one failed helper allocation the sender's key follows from pk (faulted keygen) or from pk and ct (faulted encaps); a failed KDF returns the caller's buffer"
    else
        echo "NOT CONFIRMED $id: $T BAG-Piglet-$L"; fail=1
    fi
done; done
exit $fail
