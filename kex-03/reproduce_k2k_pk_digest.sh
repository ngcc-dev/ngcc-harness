#!/bin/sh
# kex-03-7 (extension): K2K-PLAC512 and K2K-PLAC512Star also compute the
# public-key digest H(pk, pk') of Figure 9 as
#   pseudohash(SEED_BYTES*8, buf, sizeof(buf), buf2)
# where buf = pk || pk' and the third argument is a bit length: 4,232 and
# 5,044 bits, so only the first 529 or 630.5 bytes of pk are hashed and pk'
# not at all. In the submitted code the next call already drops that digest
# (sizeof(buf3) = 128 bits of m only), so correcting sizeof(buf3) alone still
# leaves the key independent of pk' and of the rest of pk.
#
# Checks the eight calls in the reference and optimized trees, then builds the
# reference K2K-PLAC512 and K2K-PLAC512Star sources three ways in a temporary
# directory: twokem.c as submitted, a copy with only sizeof(buf3)*8, and a copy
# with both lengths in bits. Required: every build decapsulates its honest
# ciphertexts; as submitted the key ignores pk', the last hashed byte and the
# unread bytes of pk; with only sizeof(buf3) corrected it changes with the last
# hashed byte of pk but still ignores pk' and the unread bytes; with both
# corrected it changes with each. About 5 seconds. Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-03-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kex-03/Implementations
for tree in Reference Optimized; do
    for v in CreTAKE-K2K-PLAC512 CreTAKE-K2K-PLAC512Star; do
        f=$impl/${tree}_Implementation/CreTAKE512/$v/twokem.c
        [ "$(grep -c 'pseudohash(SEED_BYTES\*8, buf, sizeof(buf), buf2)' "$f")" = 2 ] &&
        [ "$(grep -c 'pseudoXOF((2\*SEED_BYTES+SS_KEY_BYTES)\*8, buf3, sizeof(buf3), buf4)' "$f")" = 2 ] &&
        [ "$(grep -c 'unsigned char buf\[2\*PKE_PUBLIC_KEY_BYTES\], buf2\[SEED_BYTES\];' "$f")" = 2 ] ||
            bad "$tree $v twokem.c differs from the archive"
    done
done
echo 'source: twokem_enc and twokem_dec in the four K2K-PLAC512/PLAC512Star trees pass sizeof(buf) = 2*PKE_PUBLIC_KEY_BYTES to pseudohash as a bit length'

ref=$impl/Reference_Implementation
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for v in PLAC512:POLARLAC-512 PLAC512Star:POLARLAC-512-Star; do
    inst=${v%%:*}; d=$ref/CreTAKE512/CreTAKE-K2K-$inst; k=$ref/Common/primitives/kem/${v##*:}
    for var in 0 1 2; do
        w="$scratch/$inst-$var"; mkdir -p "$w"
        case $var in
            0) cp "$d/twokem.c" "$w/twokem.c" ;;
            1) sed 's/buf3, sizeof(buf3), buf4)/buf3, sizeof(buf3) * 8, buf4)/' "$d/twokem.c" >"$w/twokem.c" ;;
            2) sed 's/buf3, sizeof(buf3), buf4)/buf3, sizeof(buf3) * 8, buf4)/; s/buf, sizeof(buf), buf2)/buf, sizeof(buf) * 8, buf2)/' "$d/twokem.c" >"$w/twokem.c" ;;
        esac
        n=$(grep -c 'sizeof(buf[3]\{0,1\}) \* 8' "$w/twokem.c")
        [ "$n" = $((var * 2)) ] || bad "$inst variant $var: $n edited calls"
    done
    (   # one job per instance, its three variants in turn
        for var in 0 1 2; do
            w="$scratch/$inst-$var"
            gcc -std=c99 -O2 -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0 -DVARIANT=$var -I"$d" -I"$k" -o "$w/t" \
                "$here/reproduce_k2k_pk_digest.c" "$w/twokem.c" "$d/twopke.c" "$d/auxfunc.c" "$d/drng.c" \
                "$d/secure_bzero.c" "$k/KEM_AlgorithmInstance.c" "$k/pke.c" "$k/polar.c" "$k/poly.c" "$k/ntt.c" \
                "$k/fft.c" "$k/sample.c" "$k/symmetric.c" -lm 2>"$w/cc" || { cat "$w/cc"; exit 1; }
        done
    ) &
done
wait
for v in PLAC512 PLAC512Star; do
    for var in 0 1 2; do
        [ -x "$scratch/$v-$var/t" ] || bad "K2K-$v variant $var build failed"
        out=$("$scratch/$v-$var/t") || bad "K2K-$v variant $var run failed"
        echo "K2K-$v: $out"
        case $var in
            0) want='decaps_ok=1 pk2_changes_key=0 pk1_byte[0-9]*_changes_key=0 pk1_bytes[0-9]*_to_end_change_key=0' ;;
            1) want='decaps_ok=1 pk2_changes_key=0 pk1_byte[0-9]*_changes_key=1 pk1_bytes[0-9]*_to_end_change_key=0' ;;
            2) want='decaps_ok=1 pk2_changes_key=1 pk1_byte[0-9]*_changes_key=1 pk1_bytes[0-9]*_to_end_change_key=1' ;;
        esac
        echo "$out" | grep -q "$want\$" || bad "K2K-$v variant $var differs"
    done
done
echo "CONFIRMED $id: in K2K-PLAC512 and K2K-PLAC512Star the encapsulated key does not change with pk' or with pk as submitted; with only sizeof(buf3) corrected it changes with byte 528 or 629 of pk but still not with pk' or with the bytes of pk after the first 529 (PLAC512) or 630.5 (PLAC512Star); with both lengths in bits it changes with each"
exit 0
