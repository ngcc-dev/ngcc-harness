#!/bin/sh
# kem-33: concurrent calls to the optimized QUBE API share the global SHAKE PRNG context and the
# function-static PKE workspaces.  Builds the four optimized sets with the CMake flags, seeds
# the PRNG once through prng_init (the API never calls the ICCS DRBG), and counts encapsulations
# whose key any eavesdropper decodes, wrong keys, shared key pairs and crashes, with
# single-thread controls.  Counts depend on thread scheduling.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-33-9
drv=$here/reproduce_concurrent_state.c
O=kem-33/Implementations/Optimized_Implementation
[ -f "$drv" ] || { echo "NOT CONFIRMED $id: missing $drv"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: optimized tree is x86-64 only"; exit 77 ;; esac
grep -q avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: no AVX2"; exit 77; }
[ "$(nproc 2>/dev/null || echo 1)" -ge 2 ] || { echo "SKIP $id: needs at least two CPUs"; exit 77; }

fail=0
need() { grep -qF "$2" "$1" || { echo "NOT CONFIRMED $id: source changed: $1: $2"; fail=1; }; }
need $O/src/common/symmetric.c 'shake256incctx shake256_prng_ctx;'
need $O/src/common/symmetric.c 'shake256_inc_squeeze(output, outlen, &shake256_prng_ctx);'
need $O/src/common/kem.c 'prng_get_bytes(seed_kem, SEED_BYTES);'
need $O/src/common/kem.c 'prng_get_bytes(m, PARAM_SECURITY_BYTES);'
for p in 1 3 4 5; do
    q=$O/src/x86/qube-$p/qube.c
    need "$q" 'static __m256i h1[VEC_N_256_NUM_WORDS];static __m256i h2[VEC_N_256_NUM_WORDS];'
    need "$q" 'static __m256i s1[VEC_N_256_NUM_WORDS];static __m256i s2[VEC_N_256_NUM_WORDS];'
    need "$q" 'static __m256i r2_1[VEC_N_256_NUM_WORDS];static __m256i r2_2[VEC_N_256_NUM_WORDS];'
    need "$q" 'static __m256i y[VEC_N_256_NUM_WORDS] = {0};'
done
[ $fail -eq 0 ] || exit 1
echo "source: global SHAKE PRNG context and static PKE workspaces in the optimized QUBE-128/256/384/512 (qube-1/3/4/5)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
ulimit -c 0 2>/dev/null
# CMakeLists.txt flags; -D_GNU_SOURCE declares syscall() for src/common/randombytes.c under -std=c99
build() {
    P=src/x86/qube-$1
    (cd "$O" && gcc -O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -D_GNU_SOURCE \
        -Wpedantic -Wall -Wextra -mavx -mavx2 -mbmi -mpclmul -Wno-incompatible-pointer-types \
        -I$P -Isrc/common -Isrc/x86 -Ilib/fips202 -Ilib/api_pkc -Ilib/bitpolymul_x86 -Ibenchmark \
        -o "$tmp/q$1" "$drv" src/common/*.c src/x86/*.c lib/api_pkc/*.c lib/bitpolymul_x86/*.c \
        lib/fips202/fips202.c $P/*.c -lpthread) >"$tmp/log$1" 2>&1
}
build 1 & build 3 & wait
build 4 & build 5 & wait
for p in 1 3 4 5; do
    [ -x "$tmp/q$p" ] || { tail -20 "$tmp/log$p"; echo "NOT CONFIRMED $id: build of qube-$p failed"; exit 1; }
done

sum() {
    awk '{for (i = 1; i <= NF; i++) if (split($i, a, "=") == 2) { if (!(a[1] in v)) o[++n] = a[1]; v[a[1]] = (a[1] == "T" ? a[2] : v[a[1]] + a[2]) } }
        END {for (i = 1; i <= n; i++) printf "%s=%d%s", o[i], v[o[i]], (i < n ? " " : "\n")}'
}
get() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }
runs() { # binary args... : run "$nr" processes with seeds 1..nr; crashed processes are counted
    k=1; while [ $k -le "$nr" ]; do { "$@" $k || echo "crashed=1"; } 2>/dev/null; k=$((k + 1)); done | sum
}

# 1. every set: concurrent kem_enc, keys that an eavesdropper decodes from v alone
nr=${NGCC_LONG:+4}; nr=${nr:-1}
for p in 1 3 4 5; do
    case $p in 1) s=QUBE-128;; 3) s=QUBE-256;; 4) s=QUBE-384;; 5) s=QUBE-512;; esac
    # the optimized QUBE-256/384/512 decoders fail about one honest decapsulation in 2,600 to 11,500,
    # so their serial control allows two wrong keys among its 200
    lim=0; [ $p = 1 ] || lim=2
    c=$("$tmp/q$p" enc 25 8 serial full 1)
    echo "$s enc, serial control: $c"
    if [ "$(get "$c" pub)" -ne 0 ] || [ "$(get "$c" other_sk)" -ne 0 ] || [ "$(get "$c" own_m)" -ne 0 ] ||
        [ "$(get "$c" addr_bad)" -gt $lim ]; then
        echo "NOT CONFIRMED $id: serial $s encapsulation is not clean"; exit 1
    fi
    r=$(runs "$tmp/q$p" enc 100 8 threads full)
    echo "$s enc, 8 threads x 100 iterations x $nr processes: $r"
    if [ "$(get "$r" pub)" -ge 1 ]; then
        echo "ATTACK $id $s-opt CONFIRMED: any eavesdropper decoded the sender's key of $(get "$r" pub) of $(get "$r" calls) concurrent encapsulations from the ciphertext alone, another recipient's secret opened $(get "$r" other_sk), and the addressed recipient got a wrong key for $(get "$r" addr_bad); serial 0"
    else
        echo "NOT CONFIRMED $id: no publicly decodable $s encapsulation in $(get "$r" calls) concurrent calls"; fail=1
    fi
done

# 2. QUBE-128: concurrent kem_keygen, broken and shared key pairs
c=$("$tmp/q1" keygen 50 2 serial full 1)
echo "QUBE-128 keygen, serial control: $c"
if [ "$(get "$c" owner_bad)" -ne 0 ] || [ "$(get "$c" shared)" -ne 0 ]; then
    echo "NOT CONFIRMED $id: serial QUBE-128 key generation is not clean"; exit 1
fi
r=$("$tmp/q1" keygen 200 2 threads full 1)
echo "QUBE-128 keygen, 2 threads x 200 iterations: $r"
if [ "$(get "$r" owner_bad)" -ge 1 ]; then
    echo "ATTACK $id QUBE-128-keygen CONFIRMED: $(get "$r" owner_bad) of $(get "$r" calls) concurrently generated key pairs do not decapsulate for their owner; serial 0"
else
    echo "NOT CONFIRMED $id: no broken QUBE-128 key pair in $(get "$r" calls) concurrent calls"; fail=1
fi
nr=${NGCC_LONG:+12}; nr=${nr:-4}
r=$(runs "$tmp/q1" keygen 300 8 threads quick)
echo "QUBE-128 keygen, 8 threads x 300 iterations x $nr processes (crashed processes are counted, not summed): $r"
[ $fail -eq 0 ] || exit 1
exit 0
