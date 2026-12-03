#!/bin/sh
# kem-40: Algorithm 6 (and kem.c) locates a single overflow by a containment test and applies
# a wrong index when a second shift passes. Runs the submitted YuanYang.KEM-512 decryption on a
# constructed key with crafted single-overflow ciphertexts at all 256 positions.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-40-8
R=kem-40/Implementations/Reference_Implementation/yuanyang-512

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc not found"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 not found"; exit 77; }

for t in Reference_Implementation Optimized_Implementation; do
	for s in 512 1024 2048; do
		f=kem-40/Implementations/$t/yuanyang-$s/kem.c
		grep -qF 'int ok=dotp==hamming;' "$f" && grep -qF 'overflow|=ok*i;' "$f" \
			&& grep -qF 'b^=(mul*(sk->finvint[(i-overflow+h)%h])%2)&1;' "$f" || {
			echo "NOT CONFIRMED $ID: locator lines not found in $f"; exit 1; }
	done
done
pdftotext -v >/dev/null 2>&1 && {
	pdftotext -f 11 -l 11 -layout kem-40/kem-40-spec.pdf - 2>/dev/null | grep -q 'Hamming(u)' || {
		echo "NOT CONFIRMED $ID: Algorithm 6 not found on spec p. 11"; exit 1; }
}

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
TMPDIR=$tmp gcc -std=c99 -O2 -w -I"$R" kem-40/reproduce_overflow_locator_code.c \
	"$R/kem.c" "$R/kem-keygen.c" "$R/prng.c" "$R/auxfunc.c" "$R/drng.c" "$R/drng_algorithm.c" \
	"$R/ntt.c" "$R/codec.c" "$R/poly_inv_ntt.c" -o "$tmp/drv" -lm || {
	echo "NOT CONFIRMED $ID: build failed"; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B kem-40/reproduce_overflow_locator_code.py > "$tmp/in.txt" || {
	echo "NOT CONFIRMED $ID: input generation failed"; exit 1; }
"$tmp/drv" < "$tmp/in.txt"
