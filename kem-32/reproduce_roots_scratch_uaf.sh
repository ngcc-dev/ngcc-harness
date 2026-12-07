#!/bin/sh
# kem-32-7: the optimized root finder frees its level scratch polynomials
# when a locator of higher degree arrives but keeps the pointers, so a
# low-degree ciphertext decapsulated before any honest one makes later
# decapsulations write through freed pointers and free them again.
#
# Checks the cited lines in all three optimized roots.c files, then builds
# kem-32/reproduce_roots_scratch_uaf.c against the unmodified Optimized and
# Reference QCTM128 trees (gcc -O3 -fcommon as in the reference Makefile; the
# optimized tree ships no Makefile) with the official api/drng.c. Each
# scenario runs in a forked child of a process that has generated one key
# pair and not yet decapsulated. Crafted ciphertexts have their first d bits
# set (the sum of d identity columns of the public matrix).
#   - optimized: d=40 then one honest round trip; d=8,16,32,64; the sweep
#     d=5..141, each followed by one honest round trip; the same with
#     QCTM_LOCATE_BERL=1; control: an honest round trip first;
#   - AddressSanitizer build of the optimized tree: d=40 then honest;
#   - reference QCTM128 (control): the same crafted sequences.
# About 1-2 minutes. NGCC_LONG=1 adds optimized QCTM256 and QCTM512
# (d=40 then honest; key generation takes 2-10 minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-32-7
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
drv=$here/reproduce_roots_scratch_uaf.c
[ -f "$drv" ] || bad "driver $drv missing"
[ -f api/drng.c ] && [ -f api/drng.h ] || bad 'api/drng.c missing'

opt=kem-32/Implementations/Optimized_Implementation
ref=kem-32/Implementations/Reference_Implementation
for s in 128 256 512; do
    r=$opt/QCTM$s/roots.c
    grep -Fq 'poly_t * tr, * aux1, * aux2, * aux3, * tr_aux, * sq_aux ;' "$r" &&
    grep -Fq 'void roots_precomp_clear() {' "$r" &&
    grep -Fq '				poly_free(tr[i]);' "$r" &&
    grep -Fq '				poly_free(aux3[i]);' "$r" &&
    grep -Fq '	if (roots_precomp_init_done < t) {' "$r" &&
    grep -Fq '			roots_precomp_clear();' "$r" &&
    grep -Fq '		if (tr[e] == NULL) {' "$r" &&
    grep -Fq '			poly_set_to_zero(tr[e]);' "$r" &&
    grep -Fq '	roots_precomp_init(t);' "$r" || bad "QCTM$s optimized roots.c differs from the archive"
    ! grep -Eq '(tr|aux[123])\[i\] *= *NULL' "$r" || bad "QCTM$s roots.c now resets the freed pointers"
    grep -Fq 'd = roots_berl(sigma, roots);' "$opt/QCTM$s/decode.c" &&
    grep -Fq 'if (poly_deg(w_cur) < 0 || poly_deg(w_cur) > target) {' "$opt/QCTM$s/decode.c" || bad "QCTM$s optimized decode.c differs from the archive"
done
echo 'source: roots_precomp_clear frees tr[i], aux1..aux3[i] without clearing them; roots_precomp_init_level reuses tr[e] when it is not NULL; roots_berl regrows the scratch whenever deg(sigma) exceeds every earlier degree (up to w)'

scratch=$(mktemp -d) || exit 2
[ -n "$scratch" ] && [ -d "$scratch" ] || exit 2
trap 'rm -rf "$scratch"' EXIT HUP INT TERM

printf '#include <openssl/evp.h>\nint main(void){return EVP_aes_256_ecb()==0;}\n' > "$scratch/t.c"
gcc "$scratch/t.c" -lcrypto -o "$scratch/t" 2>/dev/null || { echo "SKIP $id: OpenSSL 3 libcrypto headers unavailable"; exit 77; }

FLAGS='-O3 -fcommon -w -DAPI_PKC_KAT_DRNG_BRIDGE'
build() {  # tree set out [extra flags]
    T=$1/QCTM$2
    if [ "$1" = "$opt" ]; then
        src="$T/kem.c $T/m2e.c $T/seeded_keygen.c $T/goppa.c $T/poly.c $T/gf.c $T/keccak.c $T/decode.c $T/roots.c $T/permutation.c $T/rng.c $T/CryptHash_AlgorithmInstance.c $T/KEM_AlgorithmInstance.c"
        [ "$2" = 128 ] && src="$src $T/libkeccak.a.headers/SimpleFIPS202.c"
    else
        src="$T/keccak.c $T/kem.c $T/m2e.c $T/permutation.c $T/gf.c $T/poly.c $T/goppa.c $T/seeded_keygen.c $T/qctm$2_kem_api.c $T/decode.c $T/roots.c $T/rng.c $T/KEM_AlgorithmInstance.c"
    fi
    gcc $FLAGS ${4:-} -I"$T" -Iapi "$drv" $src api/drng.c -lcrypto -o "$3"
}
build "$opt" 128 "$scratch/opt128" & p1=$!
build "$ref" 128 "$scratch/ref128" & p2=$!
asan=0
printf 'int main(void){return 0;}\n' > "$scratch/a.c"
if gcc -fsanitize=address "$scratch/a.c" -o "$scratch/a" 2>/dev/null && "$scratch/a"; then
    asan=1
    build "$opt" 128 "$scratch/asan128" '-g -fsanitize=address -fno-omit-frame-pointer' & p3=$!
fi
wait $p1 || bad 'optimized QCTM128 failed to build'
wait $p2 || bad 'reference QCTM128 failed to build'
if [ $asan = 1 ]; then wait $p3 || bad 'optimized QCTM128 AddressSanitizer build failed'; fi

"$scratch/ref128" 40,h 8,16,32,64,h > "$scratch/ref.out" 2>&1 & pr=$!
if [ $asan = 1 ]; then
    ASAN_OPTIONS=detect_leaks=0 "$scratch/asan128" 40,h > "$scratch/asan.out" 2>&1 & pa=$!
fi
"$scratch/opt128" 40,h 8,16,32,64 h,40,8,16,32,64,h > "$scratch/opt.out" 2>&1
"$scratch/opt128" sweep 5 141 >> "$scratch/opt.out" 2>&1
QCTM_LOCATE_BERL=1 "$scratch/opt128" 40,h > "$scratch/berl.out" 2>&1
wait $pr
[ $asan = 1 ] && wait $pa
echo '== optimized QCTM128'; cat "$scratch/opt.out"
echo '== optimized QCTM128, QCTM_LOCATE_BERL=1'; cat "$scratch/berl.out"
echo '== reference QCTM128 (control)'; cat "$scratch/ref.out"

o=$scratch/opt.out
grep -q '^RESULT h,40,8,16,32,64,h: completed' "$o" || bad 'optimized control (honest decapsulation first) did not complete'
grep -q '^RESULT 40,h: completed' "$scratch/ref.out" && grep -q '^RESULT 8,16,32,64,h: completed' "$scratch/ref.out" ||
    bad 'reference control did not complete the crafted sequences'
k1=$(grep -c '^RESULT 40,h: killed' "$o"); k2=$(grep -c '^RESULT 8,16,32,64: killed' "$o")
sw=$(sed -n 's/^SWEEP d=5..141 then one honest round trip: killed=\([0-9]*\) .*/\1/p' "$o")
kb=$(grep -c '^RESULT 40,h: killed' "$scratch/berl.out")
[ "${sw:-0}" -gt 0 ] || [ "$k1" -gt 0 ] || [ "$k2" -gt 0 ] || bad 'no crafted-first sequence terminated the optimized process'
echo "ATTACK $id QCTM128 CONFIRMED: decapsulations before the first honest one terminated the process in the release build (d=40 then honest: $( [ "$k1" -gt 0 ] && echo killed || echo survived ); d=8,16,32,64: $( [ "$k2" -gt 0 ] && echo killed || echo survived ); one crafted d in 5..141 then honest: ${sw:-0} of 137 killed; with QCTM_LOCATE_BERL=1: $( [ "$kb" -gt 0 ] && echo killed || echo survived )); an honest decapsulation first prevents it"
if [ $asan = 1 ]; then
    echo '== optimized QCTM128, AddressSanitizer'
    grep -E 'call [0-9]|ERROR: AddressSanitizer|^    #[0-4] |freed by|previously allocated' "$scratch/asan.out" | head -20
    grep -q 'ERROR: AddressSanitizer: heap-use-after-free' "$scratch/asan.out" &&
    grep -q 'roots_precomp_init_level' "$scratch/asan.out" &&
    grep -q 'roots_precomp_clear' "$scratch/asan.out" || bad 'AddressSanitizer did not report the use after free'
    echo "ATTACK $id QCTM128 CONFIRMED: AddressSanitizer reports heap-use-after-free in roots_precomp_init_level on the honest decapsulation that follows one crafted ciphertext (freed in roots_precomp_clear)"
else
    echo "SKIP $id: AddressSanitizer unavailable; release-build results only"
fi
echo "CONTROL $id: the reference QCTM128 tree completes the same crafted sequences and the honest round trip"

[ "${NGCC_LONG:-0}" = 1 ] || exit 0
build "$opt" 256 "$scratch/opt256" & p1=$!
build "$opt" 512 "$scratch/opt512" & p2=$!
wait $p1 || bad 'optimized QCTM256 failed to build'
wait $p2 || bad 'optimized QCTM512 failed to build'
"$scratch/opt256" 40,h h,40,h > "$scratch/o256.out" 2>&1 & p1=$!
"$scratch/opt512" 40,h h,40,h > "$scratch/o512.out" 2>&1 & p2=$!
wait $p1; wait $p2
for s in 256 512; do
    echo "== optimized QCTM$s"; cat "$scratch/o$s.out"
    grep -q '^RESULT h,40,h: completed' "$scratch/o$s.out" || bad "QCTM$s control (honest first) did not complete"
    grep -q '^RESULT 40,h: killed' "$scratch/o$s.out" || bad "QCTM$s: d=40 then honest did not terminate"
    echo "ATTACK $id QCTM$s CONFIRMED: one crafted ciphertext (d=40) followed by an honest round trip terminated the process; honest first completed"
done
