#!/bin/sh
# kem-37: concurrent TriQ-KEM calls share the static PRNG context (all eight trees) and the
# optimized PKE workspaces.  Builds TriQ-KEM-128 with the Makefile flags, serialises the ICCS
# get_random_number, and counts shared key pairs, other-recipient session keys and wrong keys,
# with single-thread controls.  Counts depend on thread scheduling.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-37-6
drv=$here/reproduce_concurrent_state.c
I=kem-37/Implementations
REF=$I/Reference_Implementation/TriQ-KEM-128
OPT=$I/Optimized_Implementation/TriQ-KEM-128
[ -f "$drv" ] || { echo "NOT CONFIRMED $id: missing $drv"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }
[ "$(nproc 2>/dev/null || echo 1)" -ge 2 ] || { echo "SKIP $id: needs at least two CPUs"; exit 77; }

fail=0
need() { grep -qF "$2" "$1" || { echo "NOT CONFIRMED $id: source changed: $1: $2"; fail=1; }; }
for v in 128 256 384 512; do
    for t in Reference_Implementation Optimized_Implementation; do
        d=$I/$t/TriQ-KEM-$v
        need "$d/src/common/symmetric.c" 'static triq_xof_ctx prng_ctx;'
        need "$d/src/common/symmetric.c" 'memmove(ctx->cache, ctx->cache + output_size, ctx->cached - output_size);'
        need "$d/src/common/kem.c" 'prng_get_bytes(seed_kem, SEED_BYTES);'
        need "$d/src/common/kem.c" 'prng_get_bytes(m, PARAM_SECURITY_BYTES);'
        need "$d/KEM_AlgorithmInstance.c" 'prng_init(entropy, personalization'
    done
    p=$I/Optimized_Implementation/TriQ-KEM-$v/src/opt/triq_pke.c
    need "$p" 'static __m256i h[VEC_N_256_NUM_WORDS];'
    need "$p" 'static __m256i s[VEC_N_256_NUM_WORDS];'
    need "$p" 'static __m256i y[VEC_N_256_NUM_WORDS] = {0};'
done
[ $fail -eq 0 ] || exit 1
echo "source: static prng_ctx in all 8 trees; static PKE workspaces in the 4 optimized trees"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
SR="KEM_AlgorithmInstance.c drng.c auxfunc.c src/common/code.c src/common/crypto_memset.c src/common/fft.c
    src/common/kem.c src/common/symmetric.c src/ref/gf.c src/ref/gf2x.c src/ref/triq_pke.c src/ref/parsing.c
    src/ref/reed_muller.c src/ref/reed_solomon.c src/ref/vector.c"
SO="KEM_AlgorithmInstance.c drng.c auxfunc.c src/common/code.c src/common/crypto_memset.c src/common/fft.c
    src/common/kem.c src/common/symmetric.c src/opt/gf.c src/opt/triq-128/gf2x.c src/opt/triq_pke.c
    src/opt/parsing.c src/opt/reed_muller.c src/opt/triq-128/reed_solomon.c src/opt/vector.c"
IR="-I. -Isrc/common -Isrc/common/triq-128 -Isrc/ref -Isrc/ref/triq-128"
IO="-I. -Isrc/opt/triq-128 -Isrc/opt -Isrc/common -Isrc/common/triq-128"
LNK="-Wl,--wrap=get_random_number -lpthread"
# Makefile CFLAGS: reference -std=c99 -O3 -Wall -Wextra; optimized adds -mavx -mavx2 -mbmi -mpclmul
(cd "$REF" && gcc -std=c99 -O3 -Wall -Wextra $IR -o "$tmp/ref" "$drv" $SR $LNK) >"$tmp/log" 2>&1 ||
    { cat "$tmp/log"; echo "NOT CONFIRMED $id: reference build failed"; exit 1; }

# sum the key=value counters of several driver runs
sum() {
    awk '{for (i = 1; i <= NF; i++) if (split($i, a, "=") == 2) { if (!(a[1] in v)) o[++n] = a[1]; v[a[1]] = (a[1] == "T" ? a[2] : v[a[1]] + a[2]) } }
        END {for (i = 1; i <= n; i++) printf "%s=%d%s", o[i], v[o[i]], (i < n ? " " : "\n")}'
}
get() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }

# 1. reference: two callers receive one key pair (8 threads in lockstep)
c=$("$tmp/ref" keygen 150 8 serial quick 1 | sum)
c2=$("$tmp/ref" keygen 20 2 serial full 1 | sum)
echo "reference keygen, serial control: $c | $c2"
if [ "$(get "$c" shared)" -ne 0 ] || [ "$(get "$c2" owner_bad)" -ne 0 ] || [ "$(get "$c2" other_sk)" -ne 0 ]; then
    echo "NOT CONFIRMED $id: serial reference key generation is not clean"; exit 1
fi
runs=${NGCC_LONG:+20}; runs=${runs:-6}
r=$(k=1; while [ $k -le "$runs" ]; do { "$tmp/ref" keygen 150 8 threads quick $k || echo "crashed=1"; } 2>/dev/null
    k=$((k + 1)); done | sum)
echo "reference keygen, 8 threads x 150 iterations x $runs processes (crashed processes are counted, not summed): $r"
if [ "$(get "$r" shared_other_sk_decaps)" -ge 1 ]; then
    echo "ATTACK $id TriQ-KEM-128-ref CONFIRMED: in $(get "$r" calls) concurrent kem_keygen calls, $(get "$r" shared) pairs of callers received one key pair, and the second caller's sk decapsulated for the first caller's pk in $(get "$r" shared_other_sk_decaps); serial 0"
else
    echo "NOT CONFIRMED $id: no shared reference key pair in $(get "$r" calls) concurrent calls"; fail=1
fi

# 2. reference, Clang 21: another recipient computes the session key from its own ciphertext
CL=""
for x in clang-21 /usr/bin/clang-21 clang; do
    if command -v "$x" >/dev/null 2>&1 && "$x" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then CL=$x; break; fi
done
if [ -n "$CL" ] && (cd "$REF" && "$CL" -std=c99 -O3 -Wall -Wextra $IR -o "$tmp/refc" "$drv" $SR $LNK) >"$tmp/log" 2>&1; then
    c=$("$tmp/refc" enc 150 8 serial quick 1 | sum)
    echo "reference enc ($CL), serial control: $c"
    [ "$(get "$c" own_m)" -eq 0 ] || { echo "NOT CONFIRMED $id: serial reference encapsulation is not clean"; exit 1; }
    runs=${NGCC_LONG:+10}; runs=${runs:-3}
    r=$(k=1; while [ $k -le "$runs" ]; do { "$tmp/refc" enc 150 8 threads quick $k || echo "crashed=1"; } 2>/dev/null
        k=$((k + 1)); done | sum)
    echo "reference enc ($CL), 8 threads x 150 iterations x $runs processes (crashed processes are counted, not summed): $r"
    if [ "$(get "$r" own_m)" -ge 1 ]; then
        echo "ATTACK $id TriQ-KEM-128-ref-clang CONFIRMED: for $(get "$r" own_m) of $(get "$r" calls) concurrent kem_enc calls another recipient computed the session key from its own ciphertext, and the addressed recipient also decapsulated it; serial 0"
    else
        echo "NOT CONFIRMED $id: no other-recipient session key in $(get "$r" calls) concurrent Clang encapsulations"; fail=1
    fi
else
    echo "SKIP $id TriQ-KEM-128-ref-clang: no x86-64 clang"
fi

# 3. optimized (AVX2): ciphertexts encrypted under the other recipient's public key
if grep -q avx2 /proc/cpuinfo 2>/dev/null; then
    (cd "$OPT" && gcc -std=c99 -O3 -Wall -Wextra -mavx -mavx2 -mbmi -mpclmul $IO -o "$tmp/opt" "$drv" $SO $LNK) >"$tmp/log" 2>&1 ||
        { cat "$tmp/log"; echo "NOT CONFIRMED $id: optimized build failed"; exit 1; }
    c=$("$tmp/opt" enc 1000 2 serial full 1 | sum)
    echo "optimized enc, serial control: $c"
    if [ "$(get "$c" other_sk)" -ne 0 ] || [ "$(get "$c" addr_bad)" -ne 0 ]; then
        echo "NOT CONFIRMED $id: serial optimized encapsulation is not clean"; exit 1
    fi
    r=$({ "$tmp/opt" enc 1000 2 threads full 2 || echo "crashed=1"; } 2>/dev/null | sum)
    echo "optimized enc, 2 threads x 1000 iterations: $r"
    if [ "$(get "$r" other_sk)" -ge 1 ]; then
        echo "ATTACK $id TriQ-KEM-128-opt CONFIRMED: the other recipient's secret key opened $(get "$r" other_sk) of $(get "$r" calls) concurrent encapsulations to its session key; the addressed recipient got a wrong key for $(get "$r" addr_bad); serial 0"
    else
        echo "NOT CONFIRMED $id: no cross-recipient optimized encapsulation in $(get "$r" calls) calls"; fail=1
    fi
else
    echo "SKIP $id TriQ-KEM-128-opt: no AVX2"
fi
[ $fail -eq 0 ] || exit 1
exit 0
