#!/bin/sh
# DARTS FIPS202 additional implementation: the reference and AVX2 DARTS512 trees
# expand different public matrices (sign-08-3).
#
# Builds the FIPS202 reference and AVX2 trees at all three levels with the
# Makefiles' flags and a driver whose randombytes() is a fixed stream (no
# OpenSSL). Each tree signs fresh keys; every tree must verify its own
# signatures and reject them with one byte flipped. At DARTS512 each tree must
# reject every signature from the other, while DARTS128 and DARTS256 cross-verify.
# When the submitted FIPS202 KAT files are present, both verifiers also run over
# PQCsignKAT_*.rsp. Control: a copy of the reference with the AVX2 squeeze
# schedule (7 initial blocks, refills parsed from bit 0) must accept the AVX2
# signatures (and the submitted DARTS512 KAT). About 40 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-08-3
F=sign-08/Implementations/Additional_Implementation/DARTS_FIPS202
D=$F/Implementations
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
grep -q avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: AVX2 CPU required"; exit 77; }
[ -d "$D" ] || { echo "SKIP $ID: $D missing"; exit 77; }

ref512=$D/Reference_Implementation/DARTS512
opt512=$D/Optimized_Implementation/DARTS512
grep -qF 'unsigned int blocks_numbers = 14;' "$ref512/poly.c" &&
grep -qF 'buf[i] = buf[buflen - off + i];' "$ref512/poly.c" &&
grep -qF 'off = ((8 * buflen) % Q_BITS + 7) / 8;' "$ref512/poly.c" &&
grep -qF 'ctr0 += rej_uniform(a0->coeffs + ctr0, N - ctr0, buf[0], STREAM128_BLOCKBYTES);' "$opt512/poly.c" &&
grep -qF 'poly_uniform_4x(p[0], p[1], p[2], p[3], ' "$opt512/polymat.c" &&
grep -qF '#define SIGN_MODE 512' "$ref512/config.h" || {
    echo "NOT CONFIRMED $ID: FIPS202 DARTS512 poly_uniform source lines changed"; exit 1; }
printf 'source: reference poly_uniform 14 initial blocks with carry (poly.c:%s), AVX2 poly_uniform_4x 7 blocks, refills from bit 0 (poly.c:%s)\n' \
    "$(grep -nF 'unsigned int blocks_numbers = 14;' "$ref512/poly.c" | cut -d: -f1)" \
    "$(grep -nF 'ctr0 += rej_uniform(a0->coeffs + ctr0' "$opt512/poly.c" | cut -d: -f1)"

tmp=$(mktemp -d) || exit 2
case "$tmp" in /?*) [ -d "$tmp" ] ;; *) echo 'unexpected temporary path' >&2; exit 2 ;; esac
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
CFLAGS="-O3 -march=native -mtune=native -std=gnu99"
REFSRC="sign.c packing.c polyvec.c poly.c ntt.c reduce.c sampler.c encoding.c polyfix.c polymat.c fft.c fixpoint.c fips202.c symmetric-shake.c"
OPTSRC="sign.c packing.c polyvec.c poly.c ntt.c sampler.c samplerx4.c encoding.c polyfix.c polymat.c fft.c fixpoint.c fips202.c fips202x4.c f1600x4.S symmetric-shake.c consts.c"
drv=$here/reproduce_fips202_expanda.c
[ -f "$drv" ] || drv=sign-08/reproduce_fips202_expanda.c
drv=$(cd "$(dirname "$drv")" && pwd)/$(basename "$drv")

build() { # name dir srclist
    (cd "$2" && gcc $CFLAGS -I. -o "$tmp/$1" "$drv" $3 -lm) >"$tmp/$1.log" 2>&1
}
for n in 128 256 512; do
    build ref$n "$D/Reference_Implementation/DARTS$n" "$REFSRC" &
    build opt$n "$D/Optimized_Implementation/DARTS$n" "$OPTSRC" &
    wait
done
mkdir "$tmp/src512" && cp "$ref512"/*.c "$ref512"/*.h "$tmp/src512/" || exit 2
sed -i 's/unsigned int blocks_numbers = 14;/unsigned int blocks_numbers = 7;/; s|off = ((8 \* buflen) % Q_BITS + 7) / 8;|off = 0;|' "$tmp/src512/poly.c"
grep -qF 'blocks_numbers = 7;' "$tmp/src512/poly.c" && grep -qF 'off = 0;' "$tmp/src512/poly.c" || {
    echo "NOT CONFIRMED $ID: control patch did not apply"; exit 1; }
build fix512 "$tmp/src512" "$REFSRC"
for b in ref128 opt128 ref256 opt256 ref512 opt512 fix512; do
    [ -x "$tmp/$b" ] || { echo "SKIP $ID: build of $b failed"; sed -n 1,20p "$tmp/$b.log"; exit 77; }
done

NREC=20
rc=0
ok() { "$tmp/$1" open "$2" ${3:-} | sed -n 's/.*open_ok=\([0-9]*\).*/\1/p'; }
for n in 128 256 512; do
    "$tmp/ref$n" gen $NREC 1$n "$tmp/ref$n.rsp" && "$tmp/opt$n" gen $NREC 2$n "$tmp/opt$n.rsp" || {
        echo "NOT CONFIRMED $ID: DARTS$n key generation or signing failed"; exit 1; }
    rr=$(ok ref$n "$tmp/ref$n.rsp"); oo=$(ok opt$n "$tmp/opt$n.rsp")
    rf=$(ok ref$n "$tmp/ref$n.rsp" flip); of=$(ok opt$n "$tmp/opt$n.rsp" flip)
    ro=$(ok ref$n "$tmp/opt$n.rsp"); or=$(ok opt$n "$tmp/ref$n.rsp")
    echo "DARTS$n: own ref $rr/$NREC, own AVX2 $oo/$NREC, flipped $rf+$of, ref verifies AVX2 $ro/$NREC, AVX2 verifies ref $or/$NREC"
    [ "$rr" = $NREC ] && [ "$oo" = $NREC ] && [ "$rf" = 0 ] && [ "$of" = 0 ] || rc=1
    if [ $n = 512 ]; then [ "$ro" = 0 ] && [ "$or" = 0 ] || rc=1
    else [ "$ro" = $NREC ] && [ "$or" = $NREC ] || rc=1; fi
done
fo=$(ok fix512 "$tmp/opt512.rsp")
echo "control: reference DARTS512 with the AVX2 schedule verifies AVX2 signatures $fo/$NREC"
[ "$fo" = $NREC ] || rc=1
kat=""
if [ -f "$F/KAT/PQCsignKAT_6016.rsp" ]; then
    for n in 128 256 512; do
        case $n in 128) s=1536 ;; 256) s=2880 ;; 512) s=6016 ;; esac
        k=$F/KAT/PQCsignKAT_$s.rsp
        a=$(ok ref$n "$k"); b=$(ok opt$n "$k")
        echo "submitted PQCsignKAT_$s.rsp: reference verifies $a/100, AVX2 verifies $b/100"
        [ "$b" = 100 ] || rc=1
        if [ $n = 512 ]; then [ "$a" = 0 ] || rc=1; else [ "$a" = 100 ] || rc=1; fi
    done
    c=$(ok fix512 "$F/KAT/PQCsignKAT_6016.rsp")
    echo "control: reference DARTS512 with the AVX2 schedule verifies the submitted KAT $c/100"
    [ "$c" = 100 ] || rc=1
    kat="; reference verifier rejects all 100 submitted PQCsignKAT_6016.rsp records"
else
    echo "note: $F/KAT absent, submitted-KAT check skipped"
fi
if [ $rc -eq 0 ]; then
    echo "ATTACK $ID DARTS512-FIPS202 CONFIRMED: reference and AVX2 reject each other's honest signatures (0/$NREC both ways)$kat; DARTS128/256 cross-verify; AVX2-schedule control restores verification"
    exit 0
fi
echo "NOT CONFIRMED $ID: FIPS202 DARTS512 cross-tree rejection not reproduced as expected"
exit 1
