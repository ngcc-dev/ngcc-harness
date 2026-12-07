#!/bin/sh
# sign-03 CEDRUS+C: sig_sign and sig_verify discard sk_len_bytes and
# pk_len_bytes; hash_message copies a full-size public key.
#
# Checks the cited lines in all 16 trees, then builds the four f sets of both
# trees and CEDRUSC-160s (all 16 with NGCC_LONG=1) with AddressSanitizer,
# using each tree's Makefile source list. Keys live in heap buffers of exactly
# the declared length. The full-length key pair must sign and verify cleanly;
# a public key one byte short must be read past its end in hash_message from
# crypto_sign_verify, and a secret key one byte short in hash_message from
# crypto_sign_signature. Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-03-6
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
ASAN_OPTIONS=detect_leaks=0; export ASAN_OPTIONS

impl=sign-03/Implementations
all='160f 160s 256f 256s 384f 384s 512f 512s'
for tree in Reference Optimized; do
    for s in $all; do
        d=$impl/${tree}_Implementation/CEDRUSC-$s
        [ "$(sed -n '53p;71p' "$d/SIG_AlgorithmInstance.c" | tr -d ' \t\r' | tr '\n' ' ')" = \
          '(void)sk_len_bytes; (void)pk_len_bytes; ' ] &&
            [ "$(sed -n '101p' "$d/sign.c" | tr -d '\r')" = '    const unsigned char *pk = sk + 2*SPX_N;' ] &&
            [ "$(sed -n '198p' "$d/sign.c" | tr -d '\r')" = '    if (siglen != SPX_BYTES) {' ] &&
            [ "$(sed -n '132p;217p' "$d/sign.c" | tr -d ' \r' | tr '\n' ' ')" = \
              'if(hash_message(mhash,&tree,&idx_leaf,sig,pk,m,mlen,&ctx,&counter)==-1) if(hash_message(mhash,&tree,&idx_leaf,sig,pk,m,mlen,&ctx,&counter)==-1) ' ] &&
            [ "$(sed -n '124p' "$d/hash_sm3.c" | tr -d '\r')" = '    memcpy(hash_in + SPX_N, pk, SPX_PK_BYTES);' ] ||
            bad "$tree CEDRUSC-$s differs from the archive"
    done
done
echo 'source: all 16 wrappers discard sk_len_bytes and pk_len_bytes (SIG_AlgorithmInstance.c:53,71); hash_message copies SPX_PK_BYTES of pk (hash_sm3.c:124)'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }

if [ "${NGCC_LONG:-0}" = 1 ]; then
    jobs_list=$(for t in Reference Optimized; do for s in $all; do echo "$t $s"; done; done)
else
    jobs_list=$(printf '%s\n' 'Reference 160f' 'Reference 256f' 'Reference 384f' 'Reference 512f' 'Reference 160s' \
        'Optimized 160f' 'Optimized 256f' 'Optimized 384f' 'Optimized 512f')
fi
ref_srcs='address.c auxfunc.c counters.c drng.c hash_sm3.c merkle.c fors.c randombytes.c SIG_AlgorithmInstance.c thash_sm3_simple.c utils.c utilsx1.c wots.c wotsx1.c sign.c'
opt_srcs='address.c auxfunc.c counters.c drng.c hash_sm3.c hash_sm3x8.c merkle.c fors.c randombytes.c SIG_AlgorithmInstance.c sm3x8.c thash_sm3_simple.c thash_sm3_simplex8.c utils.c utils_avx2.c utilsx1.c wots.c wotsx1.c sign.c'
export here scratch impl ref_srcs opt_srcs
echo "$jobs_list" | xargs -P 3 -L 1 sh -c '
    tree=$1; s=$2; d=$impl/${tree}_Implementation/CEDRUSC-$s; o=$scratch/$tree-$s
    if [ "$tree" = Optimized ]; then srcs=$opt_srcs; extra=-mavx2; else srcs=$ref_srcs; extra=; fi
    (cd "$d" && gcc -std=gnu99 -g -O1 -U_FORTIFY_SOURCE -fno-builtin-memcpy $extra -w -fsanitize=address -fno-omit-frame-pointer -I. -o "$o.bin" \
        "$here/reproduce_short_key.c" $srcs -lm) 2>"$o.cc" || { echo build >"$o.st"; exit 0; }
    "$o.bin" >"$o.out" 2>"$o.err" || { echo control >"$o.st"; exit 0; }
    echo ok >"$o.st"' sh

echo "$jobs_list" | while read -r tree s; do
    o=$scratch/$tree-$s
    st=$(cat "$o.st" 2>/dev/null)
    [ "$st" = ok ] || { cat "$o.cc" "$o.out" "$o.err" 2>/dev/null; bad "$tree CEDRUSC-$s: ${st:-job} failed"; }
    grep -q '^control: .* sign_rc=0 verify_rc=0$' "$o.out" || { cat "$o.out"; bad "$tree CEDRUSC-$s control did not verify"; }
    grep -q '^pk short by one (declared [0-9]*): child stopped' "$o.out" &&
        grep -q '^sk short by one (declared [0-9]*): child stopped' "$o.out" ||
        { cat "$o.out" "$o.err"; bad "$tree CEDRUSC-$s short key ran to completion"; }
    [ "$(grep -c 'ERROR: AddressSanitizer: heap-buffer-overflow' "$o.err")" = 2 ] &&
        [ "$(grep -c ' in hash_message .*hash_sm3.c:124' "$o.err")" = 2 ] &&
        grep -q ' in crypto_sign_verify ' "$o.err" && grep -q ' in crypto_sign_signature ' "$o.err" &&
        [ "$(grep -c 'located 0 bytes after [0-9]*-byte region' "$o.err")" = 2 ] ||
        { cat "$o.err"; bad "$tree CEDRUSC-$s report differs"; }
    pkr=$(grep -o 'located 0 bytes after [0-9]*-byte region' "$o.err" | sed -n 1p)
    skr=$(grep -o 'located 0 bytes after [0-9]*-byte region' "$o.err" | sed -n 2p)
    echo "ATTACK $id $tree CEDRUSC-$s CONFIRMED: full keys clean; short pk -> READ in hash_message from verify ($pkr); short sk -> READ in hash_message from sign ($skr)"
done || exit 1
exit 0
