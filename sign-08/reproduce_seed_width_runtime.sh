#!/bin/sh
# sign-08-4: the AVX2 stream256_init absorbs 32 seed bytes (symmetric.h:65)
# although its callers pass 64-byte (CRHBYTES) seeds: poly_ternary_p in key
# generation (poly.c:1388) and sample_gauss_N (sampler.c:366), which signing
# uses for the fifth hyperball component y2[1] when K == 2 && L == 3
# (polyfix.c:461; DARTS256 and DARTS512). The reference absorbs all 64 bytes.
# Runtime check through sig_keygen/sig_sign for the three AVX2 and the three
# reference trees: each intercepted sampler call is repeated with seed bytes
# 32..63 changed. AVX2: every call's output is unchanged; reference control:
# every call's output changes. Four signatures per tree must verify.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-08-4: gcc unavailable'; exit 77; }
for f in avx2 bmi2; do grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP sign-08-4: CPU lacks $f"; exit 77; }; done
bad() { echo "NOT CONFIRMED sign-08-4: $1"; exit 1; }
drv=$here/reproduce_seed_width_runtime.c
impl=sign-08/Implementations
for L in 128 256 512; do
    a=$impl/Optimized_Implementation/DARTS_AVX2/DARTS$L; r=$impl/Reference_Implementation/DARTS$L
    grep -Fq 'sm3_xof_stream_init(state, seed, 32, nonce);' "$a/symmetric.h" &&
        grep -Fq 'stream256_init(&state, seed, nonce);' "$a/poly.c" && grep -Fq 'stream256_init(&state, seed, nonce);' "$a/sampler.c" &&
        grep -Fq 'sample_gauss_N(&samples[4*N], &signs[4*N/8], &sqsum, seed, ni+4, N);' "$a/polyfix.c" &&
        grep -Fq 'sm3_xof_stream_init(&state, seed, CRHBYTES, nonce);' "$r/poly.c" || bad "DARTS$L sources differ from the archive"
done
echo 'source: AVX2 stream256_init absorbs 32 bytes; poly_ternary_p and sample_gauss_N pass it CRHBYTES seeds; the reference absorbs CRHBYTES'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
AS='sign.c packing.c polyvec.c poly.c ntt.c consts.c sampler.c samplerx4.c encoding.c polyfix.c polymat.c fft.c fixpoint.c symmetric.c f1600x4.S drng.c auxfunc.c SIG_AlgorithmInstance.c'
RS='sign.c packing.c polyvec.c poly.c ntt.c reduce.c sampler.c encoding.c polyfix.c polymat.c fft.c fixpoint.c symmetric.c drng.c auxfunc.c SIG_AlgorithmInstance.c'
for L in 128 256 512; do for t in avx ref; do
    if [ $t = avx ]; then d=$impl/Optimized_Implementation/DARTS_AVX2/DARTS$L; s=$AS; else d=$impl/Reference_Implementation/DARTS$L; s=$RS; fi
    ( cd "$d" && pre=$(printf '#include "config.h"\nDARTS_NAMESPACE(x)\n' | gcc -E -P -I. - | tail -n 1 | sed 's/x$//') &&
      gcc -O3 -march=native -mtune=native -std=gnu99 -fcommon -w -I. -Wl,--wrap=${pre}poly_ternary_p,--wrap=${pre}sample_gauss_N \
          -o "$scratch/$t$L" "$drv" $s -lm ) >"$scratch/c$t$L" 2>&1 &
done; done
wait
g() { echo "$o" | sed -n "s/$1/\\1/p"; }
for L in 128 256 512; do for t in ref avx; do
    [ -x "$scratch/$t$L" ] || { cat "$scratch/c$t$L"; bad "$t DARTS$L build failed"; }
    o=$("$scratch/$t$L") || bad "$t DARTS$L run failed"
    echo "$( [ $t = avx ] && echo AVX2 || echo reference ) $o"
    kg=$(g '.*keygen rc=\(-*[0-9]*\),.*'); sc=$(g '.*secret-sampler calls \([0-9]*\),.*')
    su=$(g '.*unchanged by seed\[32\.\.63\] \([0-9]*\);.*'); vf=$(g '.*4 signatures: \([0-9]*\) verified.*')
    mc=$(g '.*mask-sampler calls \([0-9]*\),.*'); mu=$(g '.*, unchanged \([0-9]*\)$')
    [ "$kg" = 0 ] && [ "$vf" = 4 ] && [ "${sc:-0}" -gt 0 ] || bad "$t DARTS$L control failed"
    if [ $t = avx ]; then
        [ "$su" = "$sc" ] && [ "$mu" = "$mc" ] || bad "AVX2 DARTS$L sampler output depends on seed bytes 32..63"
        [ $L = 128 ] || [ "$mc" -gt 0 ] || bad "AVX2 DARTS$L signing did not reach sample_gauss_N"
    else
        [ "$su" = 0 ] && [ "$mu" = 0 ] && [ "$mc" -gt 0 ] || bad "reference DARTS$L ignores seed bytes"
    fi
done; done
echo 'ATTACK sign-08-4 DARTS512 AVX2 CONFIRMED: secret polynomials and the y2[1] component of every signing mask depend on 32 of the 64 seed bytes'
echo 'NOTE sign-08: DARTS128 and DARTS256 AVX2 truncate the same way; their specified seed length is 32 bytes'
exit 0
