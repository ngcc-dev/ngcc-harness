#!/bin/sh
# sign-11-10: FlexTree's sig_verify and sig_sign discard pk_len_bytes and
# sk_len_bytes; hash_message_digest copies a full-size public key.
#
# Checks the cited lines in all 16 trees, then builds the f sets of both trees
# and Flextree-160s (all 16 with NGCC_LONG=1, about three minutes in all) with
# AddressSanitizer: the reference with its Makefile source list, the optimized
# with its x8 sources and feature defines. Keys live in heap buffers of exactly
# the declared length. The full-length key pair must sign and verify cleanly; a
# public key one byte short must be read past its end in hash_message_digest
# from crypto_sign_verify, and a secret key one byte short in
# hash_message_digest from crypto_sign_signature. About one minute.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-11-10: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-11-10: $1"; exit 1; }
ASAN_OPTIONS=detect_leaks=0; export ASAN_OPTIONS

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo 'SKIP sign-11-10: AddressSanitizer unavailable'; exit 77; }

impl=sign-11/Implementations
all='160f 160s 256f 256s 384f 384s 512f 512s'
for tree in Reference Optimized; do
    for s in $all; do
        d=$impl/${tree}_Implementation/Flextree-$s
        grep -Fq '(void)sk_len_bytes;' "$d/SIG_AlgorithmInstance.c" &&
            grep -Fq '(void)pk_len_bytes;' "$d/SIG_AlgorithmInstance.c" &&
            grep -Fq 'if (siglen != SPX_BYTES) {' "$d/sign.c" &&
            grep -Fq 'if (hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen, &ctx) == -1)' "$d/sign.c" &&
            grep -Fq 'memcpy(buf + SPX_N, pk, SPX_PK_BYTES);' "$d/hash_sm3.c" ||
            bad "$tree Flextree-$s differs from the archive"
    done
done
echo 'source: all 16 wrappers discard pk_len_bytes and sk_len_bytes; hash_message_digest copies SPX_PK_BYTES of pk'

if [ "${NGCC_LONG:-0}" = 1 ]; then
    jobs_list=$(for t in Reference Optimized; do for s in 512s 384s 512f 256s 384f 160s 256f 160f; do echo "$t $s"; done; done)
else
    jobs_list=$(printf '%s\n' 'Reference 512f' 'Optimized 512f' 'Reference 384f' 'Optimized 384f' \
        'Reference 160s' 'Reference 256f' 'Optimized 256f' 'Reference 160f' 'Optimized 160f')
fi
ref_srcs='address.c auxfunc.c counters.c drng.c hash_sm3.c merkle.c pors_fp.c randombytes.c SIG_AlgorithmInstance.c thash_sm3_simple.c utils.c utilsx1.c wots.c wotsx1.c sign.c'
opt_srcs='address.c auxfunc.c counters.c drng.c hash_sm3.c hash_sm3x8.c merkle.c pors_fp.c randombytes.c SIG_AlgorithmInstance.c sm3x8.c thash_sm3_simple.c thash_sm3_simplex8.c utils.c utils_avx2.c utilsx1.c wots.c wotsx1.c sign.c'
export here scratch impl ref_srcs opt_srcs
echo "$jobs_list" | xargs -P 3 -L 1 sh -c '
    tree=$1; s=$2; d=$impl/${tree}_Implementation/Flextree-$s; o=$scratch/$tree-$s
    if [ "$tree" = Optimized ]; then srcs=$opt_srcs; extra="-mavx2 -DSPX_ENABLE_X8_WOTS -DSPX_ENABLE_X8_PORS"; else srcs=$ref_srcs; extra=; fi
    (cd "$d" && gcc -std=gnu99 -g -O1 $extra -w -fsanitize=address -fno-omit-frame-pointer -I. -o "$o.bin" \
        "$here/reproduce_short_key.c" $srcs -lm) 2>"$o.cc" || { echo build >"$o.st"; exit 0; }
    "$o.bin" >"$o.out" 2>"$o.err" || { echo control >"$o.st"; exit 0; }
    echo ok >"$o.st"' sh

echo "$jobs_list" | while read -r tree s; do
    o=$scratch/$tree-$s
    st=$(cat "$o.st" 2>/dev/null)
    [ "$st" = ok ] || { cat "$o.cc" "$o.out" "$o.err" 2>/dev/null; bad "$tree Flextree-$s: ${st:-job} failed"; }
    grep -q '^control: .* sign_rc=0 verify_rc=0$' "$o.out" || { cat "$o.out"; bad "$tree Flextree-$s control did not verify"; }
    grep -q '^pk short by one (declared [0-9]*): child stopped' "$o.out" &&
        grep -q '^sk short by one (declared [0-9]*): child stopped' "$o.out" ||
        { cat "$o.out" "$o.err"; bad "$tree Flextree-$s short key ran to completion"; }
    [ "$(grep -c 'ERROR: AddressSanitizer' "$o.err")" = 2 ] &&
        [ "$(grep -c ' in hash_message_digest ' "$o.err")" = 2 ] &&
        grep -q ' in crypto_sign_verify ' "$o.err" && grep -q ' in crypto_sign_signature ' "$o.err" &&
        [ "$(grep -c 'located 0 bytes after [0-9]*-byte region' "$o.err")" = 2 ] ||
        { cat "$o.err"; bad "$tree Flextree-$s report differs"; }
    pkr=$(grep -o 'located 0 bytes after [0-9]*-byte region' "$o.err" | sed -n 1p)
    skr=$(grep -o 'located 0 bytes after [0-9]*-byte region' "$o.err" | sed -n 2p)
    echo "ATTACK sign-11-10 $tree Flextree-$s CONFIRMED: full keys clean; short pk -> READ in hash_message_digest from verify ($pkr); short sk -> READ in hash_message_digest from sign ($skr)"
done || exit 1
exit 0
