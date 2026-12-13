#!/bin/sh
# kem-02-10: kem_enc ignores pk_len_bytes and kem_dec ignores ct_len_bytes
# (src/api/KEM_AlgorithmInstance.c:49-71, identical in all ten trees), and
# Decompress_PK / Decompress_CT read the fixed-size input (backend/cpapke.c:381,
# :393). Builds the five reference sets with recoverable AddressSanitizer:
# honest operations already trip the separately filed one-byte encode_MSB /
# decode_MSB stack overrun, so only heap-buffer-overflow reports on the
# caller's buffer count. The full-length control must round-trip with no heap
# report; a public key or ciphertext one byte short, in a heap buffer of exactly
# the declared length, must be read past its end in Decompress_PK (kem_enc) or
# Decompress_CT (kem_dec). Then the disclosure check: with ct_len_bytes = CT-1
# and the byte after the declared ciphertext set to 16 secret values, the
# sender, who knows its own message, computes the key for each of the 256
# values of that byte. At Amoeba-576 and -2304, where decapsulation does not
# compare the last ciphertext byte, exactly one candidate must match the
# receiver's key and it must be the secret byte, in 16 of 16 sessions; at
# Amoeba-864, -1152 and -1728 decapsulation rejects and nothing matches.
# Likewise for a public key declared one byte short: the key owner decrypts
# the ciphertext and re-encrypts under each completion of its key; every
# unique match must be the secret byte, and at least one session per set
# must give one.
# About 20 seconds; never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-02-10
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kem-02/Implementations
for T in Reference Optimized; do for n in 576 864 1152 1728 2304; do
    s=$impl/${T}_Implementation/Amoeba-$n/src
    grep -Fq '    CCAKEM_Encaps(ct, ss, pk);' "$s/api/KEM_AlgorithmInstance.c" &&
    grep -Fq '    return CCAKEM_Decaps(ss, sk, ct);' "$s/api/KEM_AlgorithmInstance.c" &&
    ! grep -Eq 'len_bytes *(!=|==|<|>)' "$s/api/KEM_AlgorithmInstance.c" &&
    grep -Fq '    Decompress_PK(&p, pk);' "$s/backend/cpapke.c" &&
    grep -Fq '    Decompress_CT(&c, ct);' "$s/backend/cpapke.c" || bad "$s differs from the archive"
done; done
echo 'source: no kem_enc or kem_dec of the ten trees compares a declared length'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
build() {
    s=$impl/Reference_Implementation/Amoeba-$1/src
    gcc -O1 -g -fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer -w -DSECURITY_LEVEL="$2" \
        -Wl,--wrap=get_random_number \
        -I"$s/api" -I"$s/backend" -I"$s/symmetric" -o "$scratch/t$1" "$here/reproduce_short_inputs.c" \
        "$s/api/KEM_AlgorithmInstance.c" "$s/backend/ccakem.c" "$s/backend/cpapke.c" "$s/backend/hamming.c" \
        kem-02/patches/common/ntt_2s3t.c "$s/backend/poly.c" "$s/backend/randombytes.c" "$s/backend/zetas.c" \
        "$s/symmetric/auxfunc.c" "$s/symmetric/drng.c" -lm 2>"$scratch/cc$1"
}
set -- 576:128 864:192 1152:256 1728:384 2304:512
for pair in '576:128 864:192' '1152:256 1728:384' '2304:512'; do   # two builds at a time
    pids=''
    for p in $pair; do build "${p%%:*}" "${p##*:}" & pids="$pids $!:${p%%:*}"; done
    for q in $pids; do wait "${q%%:*}" || { cat "$scratch/cc${q##*:}"; bad "Amoeba-${q##*:} build failed"; }; done
done
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0; export ASAN_OPTIONS
for p; do
    n=${p%%:*}; t=$scratch/t$n
    "$t" full >"$scratch/full" 2>&1
    grep -q '^full: .* enc=0 dec=0 agree=1$' "$scratch/full" && ! grep -q 'heap-buffer-overflow' "$scratch/full" ||
        { cat "$scratch/full"; bad "Amoeba-$n full-length control failed"; }
    PK=$(sed -n 's/^full: PK=\([0-9]*\) .*/\1/p' "$scratch/full"); CT=$(sed -n 's/^full: .* CT=\([0-9]*\) .*/\1/p' "$scratch/full")
    "$t" pk >"$scratch/pk" 2>&1; "$t" ct >"$scratch/ct" 2>&1
    grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' "$scratch/pk" && grep -q 'in Decompress_PK' "$scratch/pk" &&
        grep -q 'in kem_enc' "$scratch/pk" && grep -q "located 0 bytes after $((PK - 1))-byte region" "$scratch/pk" ||
        { cat "$scratch/pk"; bad "Amoeba-$n short public key not read past its end"; }
    grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' "$scratch/ct" && grep -q 'in Decompress_CT' "$scratch/ct" &&
        grep -q 'in kem_dec' "$scratch/ct" && grep -q "located 0 bytes after $((CT - 1))-byte region" "$scratch/ct" ||
        { cat "$scratch/ct"; bad "Amoeba-$n short ciphertext not read past its end"; }
    echo "Amoeba-$n: full-length round trip clean; $((PK - 1))-byte public key read past its end in Decompress_PK ($(sed -n 's/^pk: .* \(enc=[-0-9]*\) .*/kem_enc \1/p' "$scratch/pk")); $((CT - 1))-byte ciphertext read past its end in Decompress_CT ($(sed -n 's/^ct: .* \(dec=[-0-9]*\) .*/kem_dec \1/p' "$scratch/ct"))"
    "$t" oob >"$scratch/oob" 2>&1
    case $n in 576|2304) want='sessions=16 unique_match=16 recovered_byte=16' ;; *) want='sessions=16 unique_match=0 recovered_byte=0' ;; esac
    grep -q "^oob: CT=$CT $want$" "$scratch/oob" || { cat "$scratch/oob"; bad "Amoeba-$n disclosure check differs"; }
    case $n in 576|2304) disc="the sender recovered the byte after the declared ciphertext from the receiver's key in 16 of 16 sessions" ;;
        *) disc="decapsulation rejected the 16 short ciphertexts, no candidate matched" ;; esac
    echo "Amoeba-$n: $disc"
    "$t" pkoob >"$scratch/pkoob" 2>&1
    u=$(sed -n "s/^pkoob: PK=$PK sessions=16 unique_match=\([0-9]*\) recovered_byte=\([0-9]*\)$/\1 \2/p" "$scratch/pkoob")
    [ -n "$u" ] && [ "${u% *}" = "${u#* }" ] && [ "${u% *}" -ge 1 ] || { cat "$scratch/pkoob"; bad "Amoeba-$n public-key disclosure check differs"; }
    echo "Amoeba-$n: the key owner recovered the byte after a short public key from the ciphertext in ${u% *} of 16 sessions"
done
echo "ATTACK $id all-five-sets CONFIRMED: kem_enc and kem_dec read a public key or ciphertext one byte short, in a heap buffer of the declared length, past its end and return 0"
echo "ATTACK $id Amoeba-576,Amoeba-2304 CONFIRMED: the byte read past a ciphertext one byte short enters the receiver's key, and the sender recovers it with 256 key computations"
echo "ATTACK $id all-five-sets CONFIRMED: the owner of a public key declared one byte short recovers the byte read past the encapsulator's buffer from the ciphertext in some sessions"
exit 0
