#!/bin/sh
# sign-20-6: Qing Luan's sig_verify and sig_sign discard pk_len_bytes and
# sk_len_bytes and read fixed-size keys.
#
# Builds the four reference sets (the api_pkc/Makefile source list) with
# AddressSanitizer. Keys live in heap buffers of exactly the declared length.
# The full-length key pair must sign and verify cleanly; a public key one byte
# short must give a heap-buffer-overflow read in rsdp_unpack_fp from
# crypto_sign_verify, and a secret key one byte short a heap-buffer-overflow
# read in xof_absorb from rsdp_keypair_seeds. About 10 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-20-6: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-20-6: $1"; exit 1; }
ASAN_OPTIONS=detect_leaks=0; export ASAN_OPTIONS

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo 'SKIP sign-20-6: AddressSanitizer unavailable'; exit 77; }

ref='sign-20/Implementations and Test_Vectors/Implementations/Reference_Implementation'
for s in 128 256 384 512; do
    d="$ref/QingLuan-$s"
    grep -Fxq '    (void)sk_len_bytes;' "$d/api_pkc/SIG_AlgorithmInstance.c" &&
        grep -Fxq '    (void)pk_len_bytes;' "$d/api_pkc/SIG_AlgorithmInstance.c" &&
        grep -Fq 'int rc = crypto_sign_verify(sn, (size_t)sn_len_bytes, m, (size_t)m_len_bytes, pk);' "$d/api_pkc/SIG_AlgorithmInstance.c" &&
        grep -Fq 'if (siglen != (size_t)QINGLUAN_SIG_BYTES) return -1;' "$d/src/verify.c" &&
        grep -Fq 'if (rsdp_unpack_fp(s, pk + PARAM_KEYSEED_BYTES, PARAM_R) != 0) goto cleanup;' "$d/src/verify.c" &&
        grep -Fq 'rsdp_keypair_seeds(seed_e, seed_pk, sk);' "$d/src/sign.c" ||
        bad "QingLuan-$s differs from the archive"
done
echo 'source: all four wrappers discard pk_len_bytes and sk_len_bytes; only the signature length is checked'

for s in 128 256 384 512; do
    d="$ref/QingLuan-$s"
    o="$scratch/q$s"
    (cd "$d" && gcc -g -O1 -w -fsanitize=address -fno-omit-frame-pointer -Iapi_pkc -Iinclude -DQINGLUAN_$s -o "$o" \
        "$here/reproduce_short_key.c" src/fq_arith.c src/rsdp.c src/restr.c src/mpc.c src/keygen.c src/sign.c \
        src/verify.c api_pkc/drng.c api_pkc/auxfunc.c api_pkc/SIG_AlgorithmInstance.c api_pkc/utils_adapter.c \
        api_pkc/hash_adapter.c) 2>"$scratch/cc" || { cat "$scratch/cc"; bad "QingLuan-$s ASan build failed"; }
    "$o" >"$o.out" 2>"$o.err" || { cat "$o.out" "$o.err"; bad "QingLuan-$s control failed"; }
    grep -q '^control: .* sign_rc=0 verify_rc=0$' "$o.out" || { cat "$o.out"; bad "QingLuan-$s control did not verify"; }
    grep -q '^pk short by one (declared [0-9]*): child stopped' "$o.out" &&
        grep -q '^sk short by one (declared [0-9]*): child stopped' "$o.out" ||
        { cat "$o.out" "$o.err"; bad "QingLuan-$s short key ran to completion"; }
    [ "$(grep -c 'ERROR: AddressSanitizer: heap-buffer-overflow' "$o.err")" = 2 ] &&
        grep -q ' in rsdp_unpack_fp ' "$o.err" && grep -q ' in crypto_sign_verify ' "$o.err" &&
        grep -q ' in xof_absorb ' "$o.err" && grep -q ' in rsdp_keypair_seeds ' "$o.err" ||
        { cat "$o.err"; bad "QingLuan-$s report differs"; }
    pkr=$(grep -o 'located 0 bytes after [0-9]*-byte region' "$o.err" | sed -n 1p)
    skr=$(grep -o 'located 0 bytes after [0-9]*-byte region' "$o.err" | sed -n 2p)
    echo "ATTACK sign-20-6 QingLuan-$s CONFIRMED: full keys clean; short pk -> heap-buffer-overflow READ in rsdp_unpack_fp ($pkr); short sk -> heap-buffer-overflow READ in xof_absorb ($skr)"
done
exit 0
