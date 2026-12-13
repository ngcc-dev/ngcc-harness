#!/bin/sh
# kex-07-2: every NEV-AKE KEX wrapper casts its incoming lengths to void
# (kat_test/KEX_AlgorithmInstance.c:109-110 in kex_generate_pass2_msg_b, :170
# in kex_derive_ss_a; the same lines in all 18 reference and AVX2 trees), and
# ake.c splits M1 and M2 at fixed offsets (ake.c:146-147, :177-207). Builds the
# nine reference sets with AddressSanitizer. An honest session must complete
# with equal keys and no report; the initiator message M1 one byte short or
# of a single byte, the initiator's public key one byte short (all in
# the responder's pass 2) and the responder message M2 one byte short (in the
# initiator's derivation), each in a heap buffer of exactly the declared
# length, must be read past its end. About 20 seconds; never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-07-2
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl='kex-07/Implementations and Test_Vectors/Implementations'
n=0
for f in "$impl"/Reference_Implementation/NEV-AKE-*/kat_test/KEX_AlgorithmInstance.c \
         "$impl"/Optimized_Implementation/avx2/NEV-AKE-*/kat_test/KEX_AlgorithmInstance.c; do
    grep -Fq '(void)m1_len_bytes;' "$f" && grep -Fq '(void)mb_len_bytes;' "$f" && grep -Fq '(void)pka_len_bytes;' "$f" &&
        grep -Fq 'ake_der_response(m2, stb, idi, idj, skb, pka, m1);' "$f" &&
        grep -Fq 'ake_der_init(ssa, idi, idj, ska, pkb, sta, mb);' "$f" || bad "$f differs from the archive"
    grep -Fq 'const uint8_t *pk_tilde = M + PKE_OW_CT_BYTES;' "${f%/kat_test/*}/ake.c" || bad "${f%/kat_test/*}/ake.c differs"
    n=$((n + 1))
done
[ $n = 18 ] || bad "expected 18 wrappers, found $n"
echo 'source: all 18 reference and AVX2 wrappers discard m1_len_bytes, pka_len_bytes and mb_len_bytes'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
src='poly.c ntt.c owpke.c owkem.c verify.c sample.c pack.c cca.c cpa.c ake.c symmetrics/hashkdf.c symmetrics/fips202.c
     symmetrics/auxfunc.c kat_test/rng.c kat_test/drng.c kat_test/KEX_AlgorithmInstance.c'
build() { # dir PARAMS
    (cd "$impl/Reference_Implementation/NEV-AKE-$1" && gcc -O1 -g -w -fsanitize=address -fsanitize-recover=address \
        -fno-omit-frame-pointer -I. -Isymmetrics -Ikat_test -DPARAMS=$2 -DUSE_ICCS -o "$scratch/t$1" \
        "$here/reproduce_short_messages.c" $src) 2>"$scratch/cc$1"
}
sets='C1:7 C2:8 C3:9 C1-c:1 C2-c:2 C3-c:3 R1:4 R2:5 R3:6'
pids=''
for p in $sets; do
    build "${p%%:*}" "${p##*:}" & pids="$pids $!:${p%%:*}"
    [ "$(echo $pids | wc -w)" -ge 2 ] && { for q in $pids; do wait "${q%%:*}" || { cat "$scratch/cc${q#*:}"; bad "NEV-AKE-${q#*:} build failed"; }; done; pids=''; }
done
for q in $pids; do wait "${q%%:*}" || { cat "$scratch/cc${q#*:}"; bad "NEV-AKE-${q#*:} build failed"; }; done
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0; export ASAN_OPTIONS
for p in $sets; do
    s=${p%%:*}; t=$scratch/t$s
    "$t" full >"$scratch/full" 2>&1
    grep -q '^full: .* derive_a=0 keys_equal=1$' "$scratch/full" && ! grep -q 'ERROR: AddressSanitizer' "$scratch/full" ||
        { cat "$scratch/full"; bad "NEV-AKE-$s honest session failed"; }
    line=$(grep '^full: ' "$scratch/full")
    pk=$(echo "$line" | sed -n 's/.* PK=\([0-9]*\) .*/\1/p'); m1=$(echo "$line" | sed -n 's/.* M1=\([0-9]*\) .*/\1/p')
    m2=$(echo "$line" | sed -n 's/.* M2=\([0-9]*\) .*/\1/p')
    out="NEV-AKE-$s: honest session clean, keys equal;"
    for m in m1:$((m1 - 1)):ake_der_response m1one:1:ake_der_response pka:$((pk - 1)):ake_der_response mb:$((m2 - 1)):ake_der_init; do
        mode=${m%%:*}; r=${m#*:}; len=${r%%:*}; fn=${r#*:}
        "$t" $mode >"$scratch/$mode" 2>&1
        grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' "$scratch/$mode" &&
            grep -q "located 0 bytes after $len-byte region" "$scratch/$mode" && grep -q "in $fn " "$scratch/$mode" ||
            { cat "$scratch/$mode"; bad "NEV-AKE-$s: $mode ($len bytes) not read past its end"; }
        out="$out $mode $len"
    done
    echo "$out bytes: each read past its end"
done
echo "ATTACK $id all-nine-sets CONFIRMED: the responder reads a short M1 or initiator public key, and the initiator a short M2, past the end of a heap buffer of the declared length"
exit 0
