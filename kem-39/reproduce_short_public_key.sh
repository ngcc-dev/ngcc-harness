#!/bin/sh
# kem-39-9 (extension): all six kem_enc wrappers cast pk_len_bytes to void
# (KEM_WeaverKEM-128.c:83, -256/-512.c:82), and crypto_kem_enc_derand hashes
# the public key at its fixed size (kem_cca.c:112) before indcpa_enc unpacks
# it. Builds the three reference sets with recoverable AddressSanitizer
# (honest WeaverKEM-256/-512 decapsulation already reports the separately
# filed error-locator stack read, so only reports on the caller's public-key
# buffer count). A full-length key in an exactly sized heap buffer must
# encapsulate and decapsulate to equal keys with no heap report; a key one
# byte short, declared at that length, must be read past its end from
# kem_enc, which returns 0. ASan names the wide memcpy reads that cross the
# end "unknown-crash"; both names count. About 10 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-39-9
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kem-39/Implementations
for d in "$impl"/Reference_Implementation/WeaverKEM-* "$impl"/Optimized_Implementation/WeaverKEM-*; do
    grep -Fq '(void)pk_len_bytes;' "$d"/KEM_WeaverKEM-*.c &&
        grep -Fq 'ret = crypto_kem_enc_derand(ct, ss, pk, coins);' "$d"/KEM_WeaverKEM-*.c &&
        grep -Fq 'hash_h(buf + WEAVER_INDCPA_MSGBYTES, pk, WEAVER_PUBLICKEYBYTES);' "$d/kem_cca.c" || bad "$d differs from the archive"
done
echo 'source: all six kem_enc wrappers discard pk_len_bytes; encapsulation hashes the fixed-size key'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
src='drng.c auxfunc.c symmetric-iccs.c kem_cca.c indcpa.c polyvec.c poly.c ntt.c cbd.c reduce.c verify.c msgenc.c bch_high.c bch_low.c poly_invq.c'
build() { # set mode
    (cd "$impl/Reference_Implementation/WeaverKEM-$1" && gcc -O1 -g -w -fsanitize=address -fsanitize-recover=address \
        -fno-omit-frame-pointer -DWEAVER_MODE=$2 -I. -o "$scratch/t$1" "$here/reproduce_short_public_key.c" $src \
        KEM_WeaverKEM-$1.c -lm) 2>"$scratch/cc$1"
}
build 128 1 & a=$!; build 256 3 & b=$!
wait $a || { cat "$scratch/cc128"; bad "WeaverKEM-128 build failed"; }
wait $b || { cat "$scratch/cc256"; bad "WeaverKEM-256 build failed"; }
build 512 5 || { cat "$scratch/cc512"; bad "WeaverKEM-512 build failed"; }
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0; export ASAN_OPTIONS
for n in 128 256 512; do
    t=$scratch/t$n
    "$t" full >"$scratch/full" 2>&1
    pk=$(sed -n 's/^full: PK=\([0-9]*\) .*/\1/p' "$scratch/full")
    grep -q '^full: .* kem_enc=0 kem_dec=0 agree=1$' "$scratch/full" && ! grep -q 'heap-buffer-overflow' "$scratch/full" &&
        ! grep -q "located 0 bytes after $pk-byte region" "$scratch/full" ||
        { cat "$scratch/full"; bad "WeaverKEM-$n full-length control failed"; }
    "$t" short >"$scratch/short" 2>&1
    grep -q '^short: .* kem_enc=0$' "$scratch/short" &&
        grep -Eq 'ERROR: AddressSanitizer: (heap-buffer-overflow|unknown-crash)' "$scratch/short" &&
        grep -q "located 0 bytes after $((pk - 1))-byte region" "$scratch/short" &&
        grep -q 'in kem_enc ' "$scratch/short" && grep -q 'kem_cca.c:112' "$scratch/short" ||
        { cat "$scratch/short"; bad "WeaverKEM-$n short public key not read past its end"; }
    echo "WeaverKEM-$n: full-length key clean, keys agree; $((pk - 1))-byte key: $(grep -m1 -o 'READ of size [0-9]*' "$scratch/short") from the H(pk) call (kem_cca.c:112), 0 bytes after the buffer; kem_enc returned 0"
done
echo "ATTACK $id kem_enc CONFIRMED: at all three reference levels a public key one byte short, in a heap buffer of the declared length, is read past its end and kem_enc returns 0"
exit 0
