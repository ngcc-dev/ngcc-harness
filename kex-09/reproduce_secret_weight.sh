#!/bin/sh
# kex-09-8: PARAM_N_MU is floor(2^32/n) + 4 at TriQ-KEX-256 and + 2 at
# TriQ-KEX-384, so barrett_reduce() returns a value near 2^32 for the top
# residues of each 24-bit block. vect_generate_random_support1() keeps it
# (src/ref/vector.c:82) and vect_write_support_to_vector() sets no bit for it,
# so x and y lose one position per such draw.
# Checks: the cited lines in the reference and optimized 256/384 trees; every
# accepted draw through the real sampler (out-of-range count, under-sampled
# positions), with TriQ-KEX-128/-512 and a copy with floor(2^32/n) as
# controls; wt(x) and wt(y) of keys from the real crypto_kem_keypair() (the
# static key generation of kex_init_a/kex_init_b; ephemeral wKEM keys use the
# same triq_pke_keygen) in the reference and optimized trees (Makefile flags),
# which must give identical keys; then the first-order ISD effect.
# NGCC_LONG=1 uses 4000 keys per tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kex-09-8
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
for f in avx2 bmi1 bmi2 pclmulqdq; do
    grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks $f"; exit 77; }
done
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
K=300; [ "${NGCC_LONG:-0}" = 1 ] && K=4000
drv=$here/reproduce_secret_weight.c
REF=kex-09/TriQ-KEX/Implementations/Reference_Implementation/TriQ-KEX
OPT=kex-09/TriQ-KEX/Implementations/Optimized_Implementation/TriQ-KEX
for L in 256 384; do
    [ $L = 256 ] && mu=85284 || mu=43984
    for T in "$REF-$L/src/ref" "$OPT-$L/src/opt"; do
        grep -Fq "#define PARAM_N_MU ${mu}ULL" "$T/triq-$L/parameters.h" || bad "$T/triq-$L/parameters.h differs"
        grep -Fq 'support[i] = barrett_reduce(support[i]);' "$T/vector.c" || bad "$T/vector.c differs"
        grep -Fq 'uint64_t q = ((uint64_t)x * PARAM_N_MU) >> 32;' "$T/vector.c" || bad "$T/vector.c differs"
    done
done
grep -Fq 'vect_sample_fixed_weight1(&dk_xof_ctx, x, PARAM_OMEGA);' "$REF-256/src/ref/triq_pke.c" || bad "triq_pke.c differs"
for L in 128 256 384 512; do
    P=$REF-$L/src/ref/triq-$L/parameters.h
    n=$(sed -n 's/^ *#define PARAM_N  *\([0-9][0-9]*\).*/\1/p' "$P")
    mu=$(sed -n 's/^ *#define PARAM_N_MU \([0-9][0-9]*\)ULL.*/\1/p' "$P")
    echo "TriQ-KEX-$L: n=$n PARAM_N_MU=$mu floor(2^32/n)=$((4294967296 / n))"
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
inc() { echo "-I$1 -I$1/src/common -I$1/src/common/triq-$2 -I$1/src/$3 -I$1/src/$3/triq-$2"; }
RS='auxfunc.c src/common/code.c src/common/crypto_memset.c src/common/fft.c src/common/kem.c src/common/symmetric.c src/ref/gf.c src/ref/gf2x.c src/ref/triq_pke.c src/ref/parsing.c src/ref/reed_muller.c src/ref/reed_solomon.c src/ref/vector.c'
srcs() { for f in $2; do printf '%s ' "$1/$f"; done; }
OSL() { echo "auxfunc.c src/common/code.c src/common/crypto_memset.c src/common/fft.c src/common/kem.c src/common/symmetric.c src/opt/gf.c src/opt/triq-$1/gf2x.c src/opt/triq_pke.c src/opt/parsing.c src/opt/reed_muller.c src/opt/triq-$1/reed_solomon.c src/opt/vector.c"; }

# 1. Every accepted draw through the real sampler; controls: 128, 512, corrected copies.
for L in 256 384; do
    mkdir -p "$tmp/fix$L"
    sed 's/^#define PARAM_N_MU [0-9]*ULL/#define PARAM_N_MU ((1ULL << 32) \/ PARAM_N)/' \
        "$REF-$L/src/ref/triq-$L/parameters.h" >"$tmp/fix$L/parameters.h"
done
mapb() { gcc -std=c99 -O2 -w -DMAP_MODE ${3:-} $(inc $REF-$1 $1 ref) -o "$2" "$drv" "$REF-$1/src/ref/vector.c"; }
mapb 128 "$tmp/map128" & mapb 256 "$tmp/map256" & mapb 384 "$tmp/map384" & wait
mapb 512 "$tmp/map512" & mapb 256 "$tmp/fix256/map" "-I$tmp/fix256" & mapb 384 "$tmp/fix384/map" "-I$tmp/fix384" & wait
for L in 128 256 384 512; do
    [ -x "$tmp/map$L" ] || bad "map build $L failed"
    "$tmp/map$L" >"$tmp/map$L.txt" || bad "map run $L failed"
    echo "TriQ-KEX-$L, every accepted draw:"; sed 's/^/  /' "$tmp/map$L.txt"
done
for L in 128 512; do
    grep -q 'out-of-range support values: 0 ' "$tmp/map$L.txt" || bad "control TriQ-KEX-$L has out-of-range values"
done
for L in 256 384; do
    "$tmp/fix$L/map" >"$tmp/fix$L.txt" || bad "corrected copy $L failed"
    grep -q 'out-of-range support values: 0 ' "$tmp/fix$L.txt" || bad "corrected copy $L still wrong"
    echo "TriQ-KEX-$L with PARAM_N_MU = floor(2^32/n): $(grep 'out-of-range' "$tmp/fix$L.txt")"
done

# 2. Keys from crypto_kem_keypair(), reference and optimized, Makefile flags.
for L in 256 384; do
    gcc -std=c99 -O3 -w $(inc $REF-$L $L ref) -o "$tmp/kr$L" "$drv" $(srcs $REF-$L "$RS") &
    gcc -std=c99 -O3 -w -mavx -mavx2 -mbmi -mbmi2 -mpclmul -DOPT $(inc $OPT-$L $L opt) -o "$tmp/ko$L" "$drv" $(srcs $OPT-$L "$(OSL $L)") &
    wait
done
for L in 256 384; do
    [ -x "$tmp/kr$L" ] && [ -x "$tmp/ko$L" ] || bad "key build $L failed"
    "$tmp/kr$L" $K "TriQ-KEX-$L reference" >"$tmp/kr$L.txt" &
    "$tmp/ko$L" $K "TriQ-KEX-$L optimized" >"$tmp/ko$L.txt" &
done
wait
for L in 256 384; do
    cat "$tmp/kr$L.txt" "$tmp/ko$L.txt"
    grep -q 'unrecovered 0' "$tmp/kr$L.txt" && grep -q 'unrecovered 0' "$tmp/ko$L.txt" || bad "x not recovered at $L"
    [ "$(grep digest "$tmp/kr$L.txt")" = "$(grep digest "$tmp/ko$L.txt")" ] || bad "reference and optimized keys differ at $L"
done

# 3. First-order ISD effect, from the counts measured above.
for L in 256 384; do
    set -- $(sed -n 's/^n=\([0-9]*\) w=\([0-9]*\) .* T=\([0-9]*\) .*/\1 \2 \3/p' "$tmp/map$L.txt")
    n=$1 w=$2 T=$3
    b=$(sed -n 's/^out-of-range support values: \([0-9]*\) of.*/\1/p' "$tmp/map$L.txt")
    echo "TriQ-KEX-$L ISD effect:"
    python3 -B "$here/reproduce_secret_weight.py" "$n" "$w" "$b" "$T" | sed 's/^/  /' || bad "model failed"
    [ "$b" -gt 0 ] || bad "no out-of-range values at $L"
    grep -q "weight $((w - 1)) (w=$w)" "$tmp/map$L.txt" || bad "out-of-range draw not dropped at $L"
    s=$(sed -n 's/.*wt(x)+wt(y)<2w \([0-9]*\) (\([0-9.]*%\)); mean deficit \([0-9.]*\), max \([0-9]*\).*/\1 of '"$K"' keys (\2), mean \3, max \4/p' "$tmp/kr$L.txt")
    case $s in 0\ of*|'') bad "no key below weight at $L";; esac
    echo "ATTACK $ID TriQ-KEX-$L CONFIRMED: $b of $T accepted draws leave [0,n); wt(x)+wt(y) < 2w in $s positions short, reference = optimized"
done
exit 0
