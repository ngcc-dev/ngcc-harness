#!/bin/sh
# kex-04-8: DKEX ML-DSA key generation passes coins through unsynchronized
# file-scope globals g_coin_buf and g_coin_remaining in adkex_sig_mldsa.c.
# Concurrent kex_init_a / kex_init_b calls in one process race on this hook
# and return byte-identical long-term ML-DSA key pairs (pk, sk) to two
# distinct callers, letting the second caller impersonate the first in a full
# authenticated three-pass DKEX handshake against an honest peer.
#   Source: checks byte-identical adkex_sig_mldsa.c and randombytes.c across
#   all 12 submitted trees (Reference, Optimized, AArch64_NEON, Cortex-M4 at
#   DKEX-128/256/512) and KEX_AlgorithmInstance.c in the 9 KEX trees.
#   Runtime (shipped build.sh flags, NO sanitizer, ICCS DRBG strictly
#   serialised with a mutex via -Dget_random_number=iccs_get_random_number so
#   LTO cannot bypass it):
#     - Serial control and _Thread_local-hook control must produce 0 duplicates
#       and exact 1:1 DRNG calls;
#     - Concurrent kex_init_a/b on DKEX-256 Ref, DKEX-512 Ref, DKEX-512 Opt,
#       and DKEX-128 Opt must return identical (pk, sk) pairs to distinct
#       threads and pass full 3-pass impersonation (with independent-key
#       rejection control);
#     - Concurrent 3-pass sessions control (non-keygen calls) must stay clean.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kex-04-8
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
[ "$(nproc 2>/dev/null || echo 1)" -ge 2 ] || { echo "SKIP $ID: needs >= 2 CPUs"; exit 77; }
drv="$here/reproduce_concurrent_coin_hook.c"
[ -f "$drv" ] || bad "driver missing: $drv"
I=kex-04/Implementations

# 1. Source verification across all 12 submitted trees
m0="$I/Reference_Implementation/DKEX-128/adkex_sig_mldsa.c"
r0="$I/Reference_Implementation/DKEX-128/randombytes.c"
k0="$I/Reference_Implementation/DKEX-128/KEX_AlgorithmInstance.c"
for fam in Reference_Implementation Optimized_Implementation Additional_Implementation/AArch64_NEON Additional_Implementation/Cortex-M4; do
    for n in 128 256 512; do
        d="$I/$fam/DKEX-$n"
        cmp -s "$m0" "$d/adkex_sig_mldsa.c" || bad "$fam/DKEX-$n adkex_sig_mldsa.c differs"
        cmp -s "$r0" "$d/randombytes.c" || bad "$fam/DKEX-$n randombytes.c differs"
        if [ "$fam" != "Additional_Implementation/Cortex-M4" ]; then
            cmp -s "$k0" "$d/KEX_AlgorithmInstance.c" || bad "$fam/DKEX-$n KEX_AlgorithmInstance.c differs"
        fi
    done
done
grep -Fq 'static const uint8_t *g_coin_buf = NULL;' "$m0" &&
grep -Fq 'static unsigned long long g_coin_remaining = 0;' "$m0" &&
grep -Fq '    memcpy(out, g_coin_buf, (size_t)outlen);' "$m0" &&
grep -Fq '    if (adkex_sig_random_hook(out, (unsigned long long)outlen) == 0) return;' "$r0" ||
    bad "expected coin-injection hook lines not found"
echo "source: byte-identical adkex_sig_mldsa.c (g_coin_buf/g_coin_remaining) and randombytes.c across all 12 trees; KEX_AlgorithmInstance.c identical across all 9 KEX trees"

t=$(mktemp -d) || exit 2
trap 'rm -rf -- "$t"' EXIT HUP INT TERM

build_ref() { # <mode> <mldsa_lvl> <out_bin> <tls_patch:0|1> <label>
    n=$1; lv=$2; out=$3; tls=$4; lbl=$5
    D="$I/Reference_Implementation/DKEX-$n"
    o="$t/o_${lbl}"; mkdir -p "$o"
    CF="-std=c11 -O2 -w -fcommon -pthread -DDKE_FORCE_SCALAR -DADKEX_MODE=$n -DDKE_MODE=$n -DDKE_HASH=0 -DDKE_RANDOM=0 -DADKEX_SIG_BACKEND_MLDSA -DADKEX_SIG_MLDSA_LEVEL=$lv -DDILITHIUM_MODE=$lv"
    for f in sm3 dke_sm3 dke_hash reduce ntt poly polyvec random_sampling dke_utils packing verify dkecpa auxfunc; do
        gcc $CF -c "$D/$f.c" -o "$o/c_$f.o" || exit 1
    done
    gcc $CF -Dget_random_number=iccs_get_random_number -c "$D/drng.c" -o "$o/c_drng.o" || exit 1
    for f in fips202 ntt packing poly polyvec reduce rounding sign symmetric-shake; do
        gcc $CF -I"$D/dilithium" -c "$D/dilithium/$f.c" -o "$o/d_$f.o" || exit 1
    done
    src_sig="$D/adkex_sig_mldsa.c"
    if [ "$tls" = 1 ]; then
        sed -e 's/^static const uint8_t \*g_coin_buf/static _Thread_local const uint8_t *g_coin_buf/' \
            -e 's/^static unsigned long long g_coin_remaining/static _Thread_local unsigned long long g_coin_remaining/' \
            "$src_sig" >"$o/adkex_sig_mldsa_tls.c"
        src_sig="$o/adkex_sig_mldsa_tls.c"
    fi
    gcc $CF -I"$D" -I"$D/dilithium" -c "$src_sig" -o "$o/l_sig.o" || exit 1
    for f in adkex_derand KEX_AlgorithmInstance randombytes; do
        gcc $CF -I"$D" -I"$D/dilithium" -c "$D/$f.c" -o "$o/l_$f.o" || exit 1
    done
    gcc $CF -DLABEL="\"$lbl\"" -I"$D" -I"$D/dilithium" -c "$drv" -o "$o/drv.o" || exit 1
    gcc -pthread "$o"/*.o -o "$out" -lm
}

build_opt() { # <mode> <mldsa_lvl> <out_bin> <label>
    n=$1; lv=$2; out=$3; lbl=$4
    D="$I/Optimized_Implementation/DKEX-$n"
    o="$t/o_${lbl}"; mkdir -p "$o"
    CF="-O3 -mavx2 -fcommon -pthread -DDKM_LINUX -DDKE_AVX2_NTT256_ASM -DDKE_NTT512_PACKED -DADKEX_MODE=$n -DDKE_MODE=$n -DDKE_HASH=0 -DDKE_RANDOM=0 -DADKEX_SIG_BACKEND_MLDSA -DADKEX_SIG_MLDSA_LEVEL=$lv -DDILITHIUM_MODE=$lv -std=c11 -w -flto -fomit-frame-pointer -march=x86-64 -mtune=native"
    AIF="-I$D/avx2-linux -I$D/avx2 -I$D/avx2-dkek -I$D/avx2-512p -DDKEK_K=3"
    for f in sm3 dke_sm3 dke_hash reduce ntt poly polyvec random_sampling dke_utils packing verify dkecpa auxfunc; do
        gcc $CF -c "$D/$f.c" -o "$o/c_$f.o" || exit 1
    done
    gcc $CF -Dget_random_number=iccs_get_random_number -c "$D/drng.c" -o "$o/c_drng.o" || exit 1
    for s in avx2/ntt_avx2.c avx2/poly_avx2.c avx2/consts_avx2.c avx2/consts512_avx2.c avx2/verify_avx2.c avx2/rejsample_avx2.c avx2-512p/consts.c avx2-dkek/consts.c; do
        gcc $CF -c "$D/$s" -o "$o/x_$(printf '%s' "$s" | tr '/.' '__').o" || exit 1
    done
    for s in avx2-linux/ntt256_avx2.S avx2-linux/ntt_dkek_avx2.S avx2-linux/ntt_tobytes_avx2.S avx2-linux/invntt256_avx2.S avx2-linux/invntt_dkek_avx2.S avx2-linux/ntt512_avx2.S avx2-linux/invntt512_avx2.S avx2-linux/basemul_avx2.S avx2-linux/basemul_dkek_avx2.S avx2-linux/basemul512_avx2.S avx2-512/ntt512.S avx2-512p/ntt.S avx2-512p/invntt.S avx2-512p/basemul.S avx2-512p/shuffle.S avx2-512p/fq.S avx2-linux/poly_ops_avx2.S avx2-linux/ntt_large_avx2.S avx2-linux/ntt_large512_avx2.S avx2-linux/ntt_unrolled_avx2.S avx2-dkek/ntt.S avx2-dkek/invntt.S avx2-dkek/basemul.S avx2-dkek/shuffle.S avx2-dkek/fq.S; do
        gcc $CF $AIF -c "$D/$s" -o "$o/a_$(printf '%s' "$s" | tr '/.' '__').o" || exit 1
    done
    for f in fips202 ntt packing poly polyvec reduce rounding sign symmetric-shake; do
        gcc $CF -I"$D/dilithium" -c "$D/dilithium/$f.c" -o "$o/d_$f.o" || exit 1
    done
    for f in adkex_derand adkex_sig_mldsa KEX_AlgorithmInstance randombytes; do
        gcc $CF -I"$D" -I"$D/dilithium" -c "$D/$f.c" -o "$o/l_$f.o" || exit 1
    done
    gcc $CF -DLABEL="\"$lbl\"" -I"$D" -I"$D/dilithium" -c "$drv" -o "$o/drv.o" || exit 1
    gcc -O3 -flto -fomit-frame-pointer -pthread "$o"/*.o -o "$out" -lm
}

build_ref 256 5 "$t/tls_256" 1 "TLS-DKEX-256" >"$t/b_tls" 2>&1 &
build_ref 256 5 "$t/ref_256" 0 "REF-DKEX-256" >"$t/b_r256" 2>&1 &
build_ref 512 5 "$t/ref_512" 0 "REF-DKEX-512" >"$t/b_r512" 2>&1 &
if grep -qw avx2 /proc/cpuinfo 2>/dev/null; then
    build_opt 128 2 "$t/opt_128" "OPT-DKEX-128" >"$t/b_o128" 2>&1 &
    build_opt 512 5 "$t/opt_512" "OPT-DKEX-512" >"$t/b_o512" 2>&1 &
fi
if [ "${NGCC_LONG:-0}" = 1 ]; then
    build_ref 128 2 "$t/ref_128" 0 "REF-DKEX-128" >"$t/b_r128" 2>&1 &
fi
wait

for f in "$t/tls_256" "$t/ref_256" "$t/ref_512"; do
    [ -x "$f" ] || { cat "$t"/b_*; bad "build failed ($f)"; }
done

ncpu=$(nproc 2>/dev/null || echo 4)
NT=$(( ncpu * 2 ))
[ "$NT" -lt 16 ] && NT=16
[ "$NT" -gt 48 ] && NT=48
IT=300
[ "${NGCC_LONG:-0}" = 1 ] && IT=600

# 2. Controls: _Thread_local hook (must yield 0 duplicates and exact drng calls)
"$t/tls_256" control "$NT" "$IT" || bad "TLS control failed"

# 3. Reference DKEX-256 and DKEX-512 (serial control + concurrent duplicate-key impersonation + session control)
"$t/ref_256" attack "$NT" "$IT" || bad "REF-DKEX-256 failed to confirm duplicate key + impersonation"
"$t/ref_512" attack "$NT" "$IT" || bad "REF-DKEX-512 failed to confirm duplicate key + impersonation"

# 4. Optimized DKEX-512 and DKEX-128 (when AVX2 is available)
if [ -x "$t/opt_512" ]; then
    "$t/opt_512" attack "$NT" "$IT" || bad "OPT-DKEX-512 failed to confirm duplicate key + impersonation"
fi
if [ -x "$t/opt_128" ]; then
    "$t/opt_128" attack "$NT" "$((IT * 2))" || bad "OPT-DKEX-128 failed to confirm duplicate key + impersonation"
fi
if [ "${NGCC_LONG:-0}" = 1 ] && [ -x "$t/ref_128" ]; then
    "$t/ref_128" attack "$NT" "$((IT * 2))" || bad "REF-DKEX-128 failed to confirm duplicate key + impersonation"
fi

echo "ATTACK $ID: concurrent kex_init_a/kex_init_b calls race on g_coin_buf/g_coin_remaining and return identical (pk, sk) key pairs that impersonate the victim in full 3-pass DKEX sessions: CONFIRMED"
exit 0
