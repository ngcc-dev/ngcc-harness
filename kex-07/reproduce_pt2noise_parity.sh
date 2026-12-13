#!/bin/sh
# kex-07 (Pt2noise parity block): Section 4.1 / Fig. 6 of the NEV-AKE
# specification parse the random string as s_0 .. s_{2k*eta-2} and put the
# parity s_{2k*eta-1} = M xor (xor of the others) in the last block. The
# submitted get_noisem_cbd* write the KDF output to blocks 1 .. 2k*eta-1 and
# the parity to block 0 (sample.c, all ten samplers).
#   1. Layout probe (reproduce_pt2noise_parity_layout.c): with the KDF replaced
#      by a buffer copy, every bit of every block is traced to its coefficient;
#      read in the Section 6.1 storage order, block b lands where Fig. 6 puts
#      s_b, so the parity position is the only difference.
#   2. Sessions between the submitted code and a copy whose sample.c puts the
#      parity last (reproduce_pt2noise_parity.py), linked into one driver.
# Default: NEV-AKE-C1-c, -R1 and -C3 (cbd2, cbd3 with NTT_DIM 64, cbd1), 20
# sessions per pairing, about 10 seconds; NGCC_LONG=1: all nine sets, 50 sessions.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kex-07-7
for t in gcc ld objcopy nm python3; do command -v $t >/dev/null 2>&1 || { echo "SKIP $ID: $t unavailable"; exit 77; }; done
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
drv=$here/reproduce_pt2noise_parity.c; tr_py=$here/reproduce_pt2noise_parity.py; probe=$here/reproduce_pt2noise_parity_layout.c
[ -f "$drv" ] && [ -f "$tr_py" ] && [ -f "$probe" ] || bad "driver files missing"
I="kex-07/Implementations and Test_Vectors/Implementations"
n=0
for f in "$I"/Reference_Implementation/NEV-AKE-*/sample.c; do
    k=$(grep -cF 'KDF(buf + SEED_BYTES,' "$f"); p=$(grep -cF 'buf[i] = msg[i];' "$f")
    [ "$k" = 10 ] && [ "$p" = 10 ] || bad "$f differs from the archive ($k, $p)"
    n=$((n + 1))
done
[ "$n" = 9 ] || bad "expected 9 reference sample.c files, found $n"
grep -Fq 'v[0] = _mm256_loadu_si256((__m256i*) & msg[32 * j]);' "$I/Optimized_Implementation/avx2/NEV-AKE-C1/sample.c" ||
    bad "AVX2 sample.c differs from the archive"
echo 'source: all 9 reference sample.c write the KDF output from block 1 and the parity to block 0 (10 samplers each)'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
sets="NEV-AKE-C1-c:1 NEV-AKE-R1:4 NEV-AKE-C3:9"; T=20
[ "${NGCC_LONG:-0}" = 1 ] && { sets="NEV-AKE-C1-c:1 NEV-AKE-C2-c:2 NEV-AKE-C3-c:3 NEV-AKE-R1:4 NEV-AKE-R2:5 NEV-AKE-R3:6 NEV-AKE-C1:7 NEV-AKE-C2:8 NEV-AKE-C3:9"; T=50; }
status=0
for s in $sets; do
    D=${s%:*}; P=${s#*:}; S="$I/Reference_Implementation/$D"; B="$scratch/$D"
    mkdir -p "$B/A" "$B/B" "$B/c"
    F="-O2 -w -DPARAMS=$P -DUSE_ICCS -I. -Isymmetrics -Ikat_test"
    PYTHONDONTWRITEBYTECODE=1 python3 -I -B "$tr_py" "$S/sample.c" "$B/sample_parity_last.c" || bad "$D: transform failed"
    (
        cd "$S" || exit 1
        gcc $F "$probe" poly.c ntt.c symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c -o "$B/probe" || exit 1
        for f in symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c kat_test/drng.c kat_test/rng.c; do
            gcc $F -c "$f" -o "$B/c/$(basename "$f" .c).o" || exit 1; done
        for f in poly.c ntt.c owpke.c owkem.c verify.c sample.c pack.c cca.c cpa.c ake.c kat_test/KEX_AlgorithmInstance.c; do
            gcc $F -c "$f" -o "$B/A/$(basename "$f" .c).o" || exit 1
            [ "$f" = sample.c ] && continue
            cp "$B/A/$(basename "$f" .c).o" "$B/B/"; done
        gcc $F -c "$B/sample_parity_last.c" -o "$B/B/sample.o" || exit 1
        ld -r "$B"/B/*.o -o "$B/specB.o" || exit 1
        nm -g --defined-only "$B/specB.o" | awk '{print $3" spec_"$3}' >"$B/ren.txt"
        objcopy --redefine-syms="$B/ren.txt" "$B/specB.o" || exit 1
        gcc $F "$drv" "$B"/A/*.o "$B/specB.o" "$B"/c/*.o -o "$B/run" || exit 1
    ) >"$B/cc" 2>&1 || { cat "$B/cc"; bad "$D build failed"; }
    lay=$("$B/probe" | tail -1) || { echo "$lay"; echo "NOT CONFIRMED $ID $D: layout probe failed"; status=1; continue; }
    echo "$D (PARAMS=$P) layout: $lay"
    out=$("$B/run" $T) || bad "$D run failed"
    echo "$out" | sed "s/^/  $D: /"
    ok=1
    echo "$out" | grep -Fq "initiator=submitted responder=submitted agree=$T/$T" || ok=0
    echo "$out" | grep -Fq "initiator=parity-last responder=parity-last agree=$T/$T" || ok=0
    echo "$out" | grep -Fq "initiator=submitted responder=parity-last agree=0/$T" || ok=0
    echo "$out" | grep -Fq "initiator=parity-last responder=submitted agree=0/$T" || ok=0
    if [ "$ok" = 1 ]; then
        echo "ATTACK $ID $D CONFIRMED: a peer whose Pt2noise follows Fig. 6 agrees with the submitted code in 0 of $T sessions in each role; both builds agree with themselves in $T of $T"
    else echo "NOT CONFIRMED $ID $D: session counts differ"; status=1; fi
done
exit "$status"
