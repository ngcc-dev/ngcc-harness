#!/bin/sh
# kex-09: concurrent TriQ-KEX calls share the static PRNG context (all eight trees) and the
# optimized PKE workspaces.  Builds TriQ-KEX-128 with the Makefile flags, serialises the ICCS
# get_random_number, and counts shared static key pairs, static keys that open without a secret
# or under another caller's secret, and session keys that an eavesdropper computes, with
# single-thread controls.  Counts depend on thread scheduling.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-09-10
drv=$here/reproduce_concurrent_state.c
I=kex-09/TriQ-KEX/Implementations
REF=$I/Reference_Implementation/TriQ-KEX-128
OPT=$I/Optimized_Implementation/TriQ-KEX-128
[ -f "$drv" ] || { echo "NOT CONFIRMED $id: missing $drv"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }
[ "$(nproc 2>/dev/null || echo 1)" -ge 2 ] || { echo "SKIP $id: needs at least two CPUs"; exit 77; }

fail=0
need() { grep -qF "$2" "$1" || { echo "NOT CONFIRMED $id: source changed: $1: $2"; fail=1; }; }
for v in 128 256 384 512; do
    for t in Reference_Implementation Optimized_Implementation; do
        d=$I/$t/TriQ-KEX-$v
        need "$d/src/common/symmetric.c" 'static triq_xof_ctx prng_ctx;'
        need "$d/src/common/symmetric.c" 'ctx->offset += step;'
        need "$d/src/common/kem.c" 'prng_get_bytes(seed_kem, SEED_BYTES);'
        need "$d/KEX_AlgorithmInstance.c" 'prng_init(entropy, personalization, (uint32_t)sizeof(entropy), (uint32_t)sizeof(personalization));'
        need "$d/KEX_AlgorithmInstance.c" 'int ret = triq_seed_prng();'
    done
    p=$I/Optimized_Implementation/TriQ-KEX-$v/src/opt/triq_pke.c
    need "$p" 'static __m256i x[VEC_N_256_NUM_WORDS];'
    need "$p" 'static __m256i s[VEC_N_256_NUM_WORDS];'
    need "$p" 'static __m256i r2[VEC_N_256_NUM_WORDS];'
    need "$p" 'static __m256i y[VEC_N_256_NUM_WORDS] = {0};'
done
[ $fail -eq 0 ] || exit 1
echo "source: static prng_ctx reseeded by kex_init_a/b in all 8 trees; static PKE workspaces in the 4 optimized trees"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
ulimit -c 0 2>/dev/null
SC="KEX_AlgorithmInstance.c drng.c auxfunc.c src/common/code.c src/common/crypto_memset.c src/common/fft.c
    src/common/kem.c src/common/symmetric.c"
SR="src/ref/gf.c src/ref/gf2x.c src/ref/triq_pke.c src/ref/parsing.c src/ref/reed_muller.c src/ref/reed_solomon.c
    src/ref/vector.c"
SO="src/opt/gf.c src/opt/triq-128/gf2x.c src/opt/triq_pke.c src/opt/parsing.c src/opt/reed_muller.c
    src/opt/triq-128/reed_solomon.c src/opt/vector.c"
IR="-I. -Isrc/common -Isrc/common/triq-128 -Isrc/ref -Isrc/ref/triq-128"
IO="-I. -Isrc/common -Isrc/common/triq-128 -Isrc/opt -Isrc/opt/triq-128"
LNK="-Wl,--wrap=get_random_number -lpthread"
# Makefile CFLAGS: reference -std=c99 -O3 -Wall -Wextra; optimized TriQ-KEX-128 adds -mavx2 -mpclmul -mbmi2
(cd "$REF" && gcc -std=c99 -O3 -Wall -Wextra $IR -o "$tmp/ref" "$drv" $SC $SR $LNK) >"$tmp/log" 2>&1 ||
    { cat "$tmp/log"; echo "NOT CONFIRMED $id: reference build failed"; exit 1; }

# sum the key=value counters of several driver runs
sum() {
    awk '{for (i = 1; i <= NF; i++) if (split($i, a, "=") == 2) { if (!(a[1] in v)) o[++n] = a[1]; v[a[1]] = (a[1] == "T" ? a[2] : v[a[1]] + a[2]) } }
        END {for (i = 1; i <= n; i++) printf "%s=%d%s", o[i], v[o[i]], (i < n ? " " : "\n")}'
}
get() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }
runs() { # binary args... : run "$nr" processes with seeds 1..nr; crashed processes are counted
    k=1; while [ $k -le "$nr" ]; do { "$@" $k || echo "crashed=1"; } 2>/dev/null; k=$((k + 1)); done | sum
}

# 1. reference: two parties receive one static key pair (8 threads, kex_init_a and kex_init_b)
c=$("$tmp/ref" init 300 8 serial quick 1)
echo "reference init, serial control: $c"
[ "$(get "$c" shared)" -eq 0 ] || { echo "NOT CONFIRMED $id: serial reference initialisation is not clean"; exit 1; }
nr=${NGCC_LONG:+30}; nr=${nr:-10}
r=$(runs "$tmp/ref" init 300 8 threads quick)
echo "reference init, 8 threads x 300 iterations x $nr processes: $r"
if [ "$(get "$r" shared_imp)" -ge 1 ]; then
    echo "ATTACK $id TriQ-KEX-128-ref CONFIRMED: in $(get "$r" calls) concurrent kex_init calls, $(get "$r" shared) pairs of parties received one static key pair, and the second party completed a session as the first with an honest responder in $(get "$r" shared_imp); serial 0"
else
    echo "NOT CONFIRMED $id: no shared reference key pair in $(get "$r" calls) concurrent calls"; fail=1
fi

# 2. reference sessions share no state: 4 concurrent sessions stay correct (control for 4)
r=$("$tmp/ref" sess 12 4 threads quick 1)
echo "reference sessions, 4 threads x 12 iterations (control): $r"
if [ "$(get "$r" bad)" -ne 0 ] || [ "$(get "$r" passive_b)" -ne 0 ] || [ "$(get "$r" passive_a)" -ne 0 ]; then
    echo "NOT CONFIRMED $id: concurrent reference sessions are not clean"; fail=1
fi

if grep -q avx2 /proc/cpuinfo 2>/dev/null && grep -q bmi2 /proc/cpuinfo 2>/dev/null; then
    (cd "$OPT" && gcc -std=c99 -O3 -Wall -Wextra -mavx2 -mpclmul -mbmi2 $IO -o "$tmp/opt" "$drv" $SC $SO $LNK) >"$tmp/log" 2>&1 ||
        { cat "$tmp/log"; echo "NOT CONFIRMED $id: optimized build failed"; exit 1; }
    # 3. optimized: static keys that open without a secret or under the other caller's secret
    c=$("$tmp/opt" init 50 2 serial full 1)
    echo "optimized init, serial control: $c"
    if [ "$(get "$c" owner_bad)" -ne 0 ] || [ "$(get "$c" other_sk)" -ne 0 ] || [ "$(get "$c" pub_key)" -ne 0 ]; then
        echo "NOT CONFIRMED $id: serial optimized initialisation is not clean"; exit 1
    fi
    nr=${NGCC_LONG:+5}; nr=${nr:-2}
    r=$(runs "$tmp/opt" init 200 2 threads full)
    echo "optimized init, 2 threads x 200 iterations x $nr processes: $r"
    if [ "$(get "$r" pub_imp)" -ge 1 ]; then
        echo "ATTACK $id TriQ-KEX-128-opt CONFIRMED: of $(get "$r" calls) concurrently generated static keys, $(get "$r" owner_bad) fail their owner, $(get "$r" pub_key) open without any secret (an attacker with no key completed a session as the owner in $(get "$r" pub_imp)), and $(get "$r" other_sk) open under the other caller's secret ($(get "$r" other_imp) sessions as the owner); serial 0"
    else
        echo "NOT CONFIRMED $id: no publicly decapsulable optimized static key in $(get "$r" calls) calls"; fail=1
    fi
    # 4. optimized: concurrent sessions, session key computed by a passive eavesdropper
    c=$("$tmp/opt" sess 50 4 serial quick 1)
    echo "optimized sessions, serial control: $c"
    if [ "$(get "$c" bad)" -ne 0 ] || [ "$(get "$c" passive_b)" -ne 0 ] || [ "$(get "$c" passive_a)" -ne 0 ]; then
        echo "NOT CONFIRMED $id: serial optimized sessions are not clean"; exit 1
    fi
    nr=${NGCC_LONG:+6}; nr=${nr:-3}
    r=$(runs "$tmp/opt" sess 200 4 threads quick)
    echo "optimized sessions, 4 threads x 200 iterations x $nr processes: $r"
    p=$(( $(get "$r" passive_b) + $(get "$r" passive_a) ))
    if [ "$p" -ge 1 ]; then
        echo "ATTACK $id TriQ-KEX-128-opt-sessions CONFIRMED: $(get "$r" bad) of $(get "$r" sessions) concurrent sessions ended with different keys, and from the public keys and the two messages alone an eavesdropper computed the responder's key in $(get "$r" passive_b) and the initiator's key in $(get "$r" passive_a); serial 0"
    else
        echo "NOT CONFIRMED $id: no eavesdropper session key in $(get "$r" sessions) concurrent optimized sessions"; fail=1
    fi
else
    echo "SKIP $id TriQ-KEX-128-opt: no AVX2/BMI2"
fi
[ $fail -eq 0 ] || exit 1
exit 0
