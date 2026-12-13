#!/bin/sh
# kem-24-2 (extension): kem_enc never checks pk_len_bytes. It hashes the key
# over the declared length (KEM_scabbard<n>.c:84, :85 in scabbard256) and
# indcpa_enc then unpacks the fixed-size key (packing.c:29-30). Builds the
# three reference and three optimized trees (optimized: round.S, -D__AVX2
# -mavx2) with AddressSanitizer. A full-length public key in an exactly sized
# heap buffer must round-trip cleanly; one a byte short, declared at that
# length, must be read past its end in unpack_pk while kem_enc returns 0. A
# key declared 16 bytes long (zero-padded buffer) is reported for information:
# both calls return 0 and the keys differ. About 15 seconds; never writes into
# the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-24-2
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kem-24/Implementations
for T in Reference Optimized; do for s in 128 256 512; do
    d=$impl/${T}_Implementation/scabbard$s
    grep -Fq 'pseudoXOF(SCABBARD_SYMBYTES * 8, pk, pk_len_bytes * 8, buf + SCABBARD_SYMBYTES);' "$d/KEM_scabbard$s.c" &&
        grep -Fq 'indcpa_enc(ct, buf, pk, kr + SCABBARD_SYMBYTES);' "$d/KEM_scabbard$s.c" &&
        ! grep -Eq 'pk_len_bytes *(!=|==|<|>)' "$d/KEM_scabbard$s.c" &&
        grep -Fq 'seed[i] = pk[SCABBARD_POLYVECCOMPRESSEDBYTES + i];' "$d/packing.c" || bad "$d differs from the archive"
done; done
echo 'source: no kem_enc compares pk_len_bytes; it hashes the declared length and unpacks the fixed-size key'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
build() { # tree set
    d=$impl/$1_Implementation/scabbard$2
    if [ "$1" = Reference ]; then x=''; f=''; else x=round.S; f='-D__AVX2 -mavx2'; fi
    (cd "$d" && gcc -O1 -g -w $f -fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer -I. \
        -o "$scratch/$1$2" "$here/reproduce_short_public_key.c" auxfunc.c cbd.c drng.c indcpa.c KEM_scabbard$2.c \
        packing.c poly.c polyvec.c verify.c $x minal.c) 2>"$scratch/cc$1$2"
}
if ! grep -qw avx2 /proc/cpuinfo 2>/dev/null; then trees=Reference; echo 'CPU lacks AVX2: optimized trees skipped'; else trees='Reference Optimized'; fi
for T in $trees; do
    build "$T" 128 & a=$!; build "$T" 256 & b=$!
    wait $a || { cat "$scratch/cc${T}128"; bad "$T scabbard128 build failed"; }
    wait $b || { cat "$scratch/cc${T}256"; bad "$T scabbard256 build failed"; }
    build "$T" 512 || { cat "$scratch/cc${T}512"; bad "$T scabbard512 build failed"; }
done
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0; export ASAN_OPTIONS
for T in $trees; do for s in 128 256 512; do
    t=$scratch/$T$s
    "$t" full >"$scratch/full" 2>&1
    grep -q '^full: .* kem_enc=0 kem_dec=0 agree=1$' "$scratch/full" && ! grep -q 'ERROR: AddressSanitizer' "$scratch/full" ||
        { cat "$scratch/full"; bad "$T scabbard$s full-length control failed"; }
    pk=$(sed -n 's/^full: PK=\([0-9]*\) .*/\1/p' "$scratch/full")
    "$t" short >"$scratch/short" 2>&1
    grep -q '^short: .* kem_enc=0 ' "$scratch/short" &&
        grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' "$scratch/short" &&
        grep -q 'in unpack_pk ' "$scratch/short" && grep -q 'in kem_enc ' "$scratch/short" &&
        grep -q "located 0 bytes after $((pk - 1))-byte region" "$scratch/short" ||
        { cat "$scratch/short"; bad "$T scabbard$s short public key not read past its end"; }
    "$t" long >"$scratch/long" 2>&1
    echo "$T scabbard$s: full key clean; $((pk - 1))-byte key read past its end in unpack_pk, kem_enc returned 0; declared $((pk + 16)) (information): $(sed -n 's/^long: .* \(kem_enc=.*\)/\1/p' "$scratch/long")"
done; done
echo "ATTACK $id kem_enc CONFIRMED: a public key one byte short, in a heap buffer of the declared length, is read past its end by kem_enc and the call returns 0"
exit 0
