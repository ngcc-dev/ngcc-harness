#!/bin/sh
# sign-01-15: the Aigis-Sig+ AVX2 vector loops also run past internal stack buffers on every
# honest call.  polyw1_pack stores 16 bytes per 12-byte step (poly.c:2169), and challenge() packs
# the last w1 polynomial at the end of buf[CRHBYTES + PARAM_K * POLW1_SIZE_PACKED] (sample.c:931,
# :1000), so signing and verification write 4 bytes past buf at sets I and II.  polyz_unpack loads
# 32 bytes per step (poly.c:2062) and reads past the KDF output buffer of polyvecl_uniform_gamma1
# (polyvec.c:372) at all three sets; pack4bits_avx2 loads 32 bytes from a 16-byte array
# (packing.c:347) at set I.  The NEON tree has the same packing code.
# Check: AddressSanitizer (recoverable) builds of the three AVX2 sets with 64 bytes of slack on
# keys and signatures; signing and verification run in separate processes and must report the
# stack accesses above and still produce a signature that verifies.  Set III's recoverable build overflows the stack in hmac
# under AddressSanitizer, so set III halts at its first report.  About 20 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-01-15
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
for f in avx2 bmi2 popcnt; do
    grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks $f"; exit 77; }
done
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_avx2_stack_tails.c
[ -f "$drv" ] || drv=$(pwd)/sign-01/reproduce_avx2_stack_tails.c
[ -f "$drv" ] || { echo "SKIP $id: driver missing"; exit 77; }
avx=sign-01/Implementations/Implementations/Optimized_Implementation/avx2
neon=sign-01/Implementations/Implementations/Additional_Implementation/neon
for n in I II III; do
    for d in $avx/Aigis-Sig+-$n $neon/Aigis-Sig+-$n; do
        grep -Fq '_mm_storeu_si128((__m128i *)&r[12 * i], _mm256_castsi256_si128(d0));' "$d/poly.c" &&
        grep -Fq 'ALIGN(32) uint8_t buf[CRHBYTES + PARAM_K * POLW1_SIZE_PACKED];' "$d/sample.c" &&
        grep -Fq 'polyw1_pack(buf + CRHBYTES + i * POLW1_SIZE_PACKED, w1->vec + i);' "$d/sample.c" ||
        bad "$d differs from the archive"
    done
done
echo 'source: 16-byte tail store in polyw1_pack into challenge buf[CRHBYTES + PARAM_K * POLW1_SIZE_PACKED] (AVX2 and NEON trees)'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" || { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
src='sign.c polyvec.c packing.c poly.c ntt.c fips202.c hashkdf.c pspm.c fips202x4.c keccak4x/KeccakP-1600-times4-SIMD256.c auxfunc.c SIG_AlgorithmInstance.c drng.c sample.c rng.c'
for s in 1:I 2:II 3:III; do
    p=${s%%:*}; n=${s#*:}; rec=-fsanitize-recover=address
    [ $n = III ] && rec=    # set III: halt at the first report (its recoverable build overflows the stack in hmac)
    (cd "$avx/Aigis-Sig+-$n" && gcc -O1 -g -march=native -mpopcnt -fsanitize=address $rec \
        -fno-omit-frame-pointer -w -Wno-incompatible-pointer-types -DPARAMS=$p -DUSE_ICCS -I. \
        -o "$scratch/a$n" "$drv" $src) >"$scratch/c$n" 2>&1 &
done
wait
sites() { # distinct "<access> <function> <variable>" triples from an ASan log
    awk '/^(READ|WRITE) of size/ {acc=$1" "$4; fn=""; next}
         acc && fn=="" && / #1 / {for (i=1;i<=NF;i++) if ($i=="in") {fn=$(i+1); break}}
         acc && /overflows this variable/ {v=$0; sub(/^[^'\'']*'\''/, "", v); sub(/'\''.*/, "", v); print acc, fn, v; acc=""}' "$1" | sort -u
}
for n in I II III; do
    [ -x "$scratch/a$n" ] || { cat "$scratch/c$n"; bad "set $n build failed"; }
    mkdir "$scratch/d$n"
    ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 "$scratch/a$n" sign "$scratch/d$n" >"$scratch/s$n" 2>&1
    rs=$?
    gs=$(sites "$scratch/s$n" | sed 's/\.[0-9]*$//' | sort -u | paste -sd'|' -)
    echo "Aigis-Sig+-$n AVX2 signing stack accesses: ${gs:-none}"
    case $n in
    III) echo "$gs" | grep -Fq 'READ 32 polyz_unpack outbuf' || bad "set III: polyz_unpack read not reported"
         continue ;;
    esac
    [ $rs = 0 ] || { cat "$scratch/s$n"; bad "set $n signing failed"; }
    ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 "$scratch/a$n" verify "$scratch/d$n" >"$scratch/v$n" 2>&1 || { cat "$scratch/v$n"; bad "set $n verification failed"; }
    gv=$(sites "$scratch/v$n" | sed 's/\.[0-9]*$//' | sort -u | paste -sd'|' -)
    echo "  $(grep -h '^sign:' "$scratch/s$n"); $(grep -h '^verify:' "$scratch/v$n"); verification stack accesses: ${gv:-none}"
    for e in 'WRITE 16 polyw1_pack buf' 'READ 32 polyz_unpack outbuf'; do
        echo "$gs" | tr '|' '\n' | grep -Fqx "$e" || bad "set $n signing: $e not reported"
    done
    [ $n = I ] && { echo "$gs" | tr '|' '\n' | grep -Fqx 'READ 32 pack4bits_avx2 t' || bad "set I signing: pack4bits_avx2 read not reported"; }
    echo "$gv" | tr '|' '\n' | grep -Fqx 'WRITE 16 polyw1_pack buf' || bad "set $n verification: polyw1_pack write not reported"
done
echo "ATTACK $id Aigis-Sig+ I,II,III CONFIRMED: honest AVX2 signing writes 4 bytes past the challenge buffer (I, II), as does verification, and reads past internal stack buffers (I, II, III)"
exit 0
