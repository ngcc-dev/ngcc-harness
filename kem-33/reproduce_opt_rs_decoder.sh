#!/bin/sh
# kem-33-7: the optimized QUBE-256, -384 and -512 Reed-Solomon decoders overrun
# their stack arrays and fail on honest ciphertexts.
#
# Checks the source lines, then copies the submitted Optimized_Implementation
# twice into a temporary directory: as shipped, and with three local fixes
# (sigma enlarged to 64 entries, PARAM_FFT raised from 4 to 6 so the FFT reads
# all delta+1 coefficients, one spare syndromes256 entry). For qube-1/3/4/5 it
# builds the witness with the candidate's -O3 flags and checks:
#   - every single-symbol error position, and delta random errors;
#   - an AddressSanitizer build decoding an error-free codeword;
#   - honest KEM round trips under one key: QUBE-512, 4 x 5,000 by default;
#     NGCC_LONG=1 runs QUBE-256, -384 and -512 with 12 seeds each
#     (1,200,000 / 480,000 / 240,000 round trips, about 7 minutes on 12 cores).
# Controls: qube-1 (delta = 9 fits the arrays) and the fixed copies.
set -u
cd "$(dirname "$0")/.." || exit 2
bad() { echo "NOT CONFIRMED kem-33-7: $1"; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-33-7: gcc unavailable'; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo 'SKIP kem-33-7: optimized tree is x86-64/AVX2 only'; exit 77 ;; esac
grep -q '\bavx2\b' /proc/cpuinfo 2>/dev/null || { echo 'SKIP kem-33-7: AVX2 unavailable'; exit 77; }

opt=kem-33/Implementations/Optimized_Implementation
for p in 1 3 4 5; do
    rs=$opt/src/x86/qube-$p/reed_solomon.c
    grep -Fq 'uint16_t sigma[1 << PARAM_FFT] = {0};' "$rs" &&
        grep -Fq 'memcpy(sigma_copy, sigma, 2 * (PARAM_DELTA));' "$rs" &&
        grep -Fq 'fft(w, sigma, PARAM_DELTA + 1);' "$rs" &&
        grep -Fq '__m256i syndromes256[SYND_SIZE_256];' "$rs" &&
        grep -Eq 'define PARAM_FFT +4 ' "$opt/src/x86/qube-$p/parameters.h" || bad "qube-$p decoder differs from the archive"
done
grep -Fq 'radix(f0, f1, f, PARAM_FFT);' "$opt/src/common/fft.c" || bad 'fft.c differs from the archive'
grep -Fq 'syndromes256[3] = _mm256_set1_epi16(cdw[0]);' "$opt/src/x86/qube-4/reed_solomon.c" || bad 'qube-4 syndromes differ'
echo 'source: sigma has 2^PARAM_FFT = 16 entries and the FFT reads 16 coefficients; delta is 9, 17, 24 and 39 for qube-1/3/4/5; qube-4 writes 4 syndrome vectors into an array of CEIL(48/16) = 3'

scratch=$(mktemp -d) || exit 2
case "$scratch" in /tmp/tmp.*) ;; *) echo 'unexpected temporary path' >&2; exit 2 ;; esac
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
cp -rL "$opt" "$scratch/ship" && cp -rL "$opt" "$scratch/fix" || exit 2
cp kem-33/reproduce_opt_rs_decoder.c "$scratch/" || exit 2
for p in 3 4 5; do
    sed -i -e 's/uint16_t sigma\[1 << PARAM_FFT\] = {0};/uint16_t sigma[64] = {0};/' \
        -e 's/__m256i syndromes256\[SYND_SIZE_256\];/__m256i syndromes256[SYND_SIZE_256 + 1];/' \
        "$scratch/fix/src/x86/qube-$p/reed_solomon.c"
    sed -i -E 's/(define PARAM_FFT +)4 /\16 /' "$scratch/fix/src/x86/qube-$p/parameters.h"
done

FLAGS='-O3 -march=x86-64 -mavx2 -mavx -mbmi -mpclmul -fomit-frame-pointer -std=c99 -D_GNU_SOURCE -w -Wno-error=incompatible-pointer-types'
build_rs() {  # tree set out [extra flags]
    ( cd "$scratch/$1" && P=src/x86/qube-$2 &&
      gcc $FLAGS ${4:-} -I"$P" -Isrc/common -Isrc/x86 -Ilib/fips202 -Ilib/api_pkc "$scratch/reproduce_opt_rs_decoder.c" \
          "$P/reed_solomon.c" src/common/fft.c src/common/crypto_memset.c src/x86/gf.c -o "$3" ) || bad "$1 qube-$2 failed to build"
}
build_kem() {  # tree set out
    ( cd "$scratch/$1" && P=src/x86/qube-$2 &&
      gcc $FLAGS -DWITH_KEM -I"$P" -Isrc/common -Isrc/x86 -Ilib/fips202 -Ilib/api_pkc -Ilib/bitpolymul_x86 -Ibenchmark \
          "$scratch/reproduce_opt_rs_decoder.c" src/common/*.c src/x86/*.c lib/api_pkc/*.c lib/bitpolymul_x86/*.c \
          lib/fips202/fips202.c "$P"/*.c -o "$3" ) || bad "$1 qube-$2 KEM failed to build"
}

for p in 1 3 4 5; do
    delta=$(( ($(grep -E 'define PARAM_N1 ' "$opt/src/x86/qube-$p/parameters.h" | awk '{print $3}') - \
               $(grep -E 'define PARAM_SECURITY_BYTES' "$opt/src/x86/qube-$p/parameters.h" | awk '{print $3}')) / 2 ))
    build_rs ship $p "$scratch/rs-$p"
    pos=$("$scratch/rs-$p" pos) || bad "qube-$p run failed"
    full=$("$scratch/rs-$p" rs "$delta" 100) || bad "qube-$p run failed"
    build_rs ship $p "$scratch/asan-$p" '-O1 -g -fsanitize=address -fno-omit-frame-pointer'
    ASAN_OPTIONS=detect_leaks=0 "$scratch/asan-$p" rs 0 1 >/dev/null 2>"$scratch/asan-$p.err"
    asan=$(grep -o -m1 'AddressSanitizer: stack-buffer-overflow' "$scratch/asan-$p.err")
    where=$(grep -o -m1 'in compute_[a-z]*' "$scratch/asan-$p.err")
    echo "qube-$p shipped: $pos; $full at delta; ASan on an error-free codeword: ${asan:-clean} ${where:-}"
    if [ "$p" = 1 ]; then
        case "$pos $full" in *'positions=0/'*'decoded=100/100') ;; *) bad 'qube-1 control differs' ;; esac
        [ -z "$asan" ] || bad 'qube-1 ASan control reported an error'
        continue
    fi
    case "$pos" in *'positions=0/'*) bad "qube-$p corrects every single error" ;; esac
    case "$full" in *'decoded=0/100') ;; *) bad "qube-$p corrects delta errors" ;; esac
    [ -n "$asan" ] || bad "qube-$p ASan reported no overflow"
    build_rs fix $p "$scratch/rsfix-$p"
    fpos=$("$scratch/rsfix-$p" pos); ffull=$("$scratch/rsfix-$p" rs "$delta" 100)
    echo "qube-$p fixed:   $fpos; $ffull at delta"
    case "$fpos $ffull" in *'positions=0/'*'decoded=100/100') ;; *) bad "qube-$p fixed copy still fails" ;; esac
done

if [ "${NGCC_LONG:-0}" = 1 ]; then runs='3:100000 4:40000 5:20000'; seeds='1 2 3 4 5 6 7 8 9 10 11 12'
else runs='5:5000'; seeds='1 2 3 4'; fi
for r in $runs; do
    p=${r%%:*}; n=${r#*:}
    build_kem ship $p "$scratch/kem-$p"
    build_kem fix $p "$scratch/kemfix-$p"
    for s in $seeds; do "$scratch/kem-$p" kem "$n" "$s" > "$scratch/k-$p-$s" & done; wait
    for s in $seeds; do "$scratch/kemfix-$p" kem "$n" "$s" > "$scratch/kf-$p-$s" & done; wait
    sf=$(cat "$scratch"/k-$p-* | sed 's/.*failures=//' | awk '{t+=$1} END {print t+0}')
    ff=$(cat "$scratch"/kf-$p-* | sed 's/.*failures=//' | awk '{t+=$1} END {print t+0}')
    tot=$(( n * $(echo $seeds | wc -w) ))
    echo "qube-$p honest round trips: shipped $sf failures in $tot; fixed $ff failures in $tot"
    [ "$sf" -gt 0 ] || bad "qube-$p shipped had no honest failure"
    [ "$ff" -eq 0 ] || bad "qube-$p fixed copy had honest failures"
done
echo 'ATTACK kem-33-7: optimized QUBE-256/384/512 decoding overruns its stack arrays, misses single-symbol errors and fails honest decapsulations: CONFIRMED'
exit 0
