#!/bin/sh
# kem-20-6: the optimized MAMBA-Frost trees copy the uint16_t array E_zero
# through uint32_t pointers (frost_macrify.c:82). Built by GCC with the
# optimized Makefile flags (-O3 ... -flto), key generation drops E_zero's zero
# initialisation (kem.c:231) as a dead store, adds uninitialised stack bytes
# to B = A*S, and honest round trips derive different keys.
#
# Checks the cited lines, then builds each optimized set in a temporary
# directory with GCC and the flags of common_optimized.mk (hard-coded; the
# harness has no Makefiles). Requires that the candidate's own test_kem_api
# fails at iteration 0 for MAMBA-Frost-384 and that every honest round trip
# fails once the caller's stack holds nonzero bytes. Controls, which must all
# agree in every round trip and give the same first public key: the same GCC
# build with -fno-strict-aliasing, a copy with line 82 replaced by memcpy,
# and Clang with the Makefile flags if an x86-64 Clang is present.
# Default: all ten sets, controls for Frost-128 and Frost-384 (about 40 s).
# NGCC_LONG=1: controls for all ten sets and 100 round trips per build.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-20-6
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw aes /proc/cpuinfo 2>/dev/null ||
    { echo "SKIP $ID: AVX2 and AES-NI are required by the optimized trees"; exit 77; }

OPT=kem-20/Implementations/Optimized_Implementation
CF='-std=c99 -Wpedantic -Wall -Wextra -O3 -march=x86-64 -mavx2 -maes -mtune=native -flto -fomit-frame-pointer'
CPP='-DNIX -D_AMD64_ -D_FAST_ -D_AES128_FOR_A_ -DFROST_USE_E8_CODE'
[ ! -f $OPT/common_optimized.mk ] || grep -Fqx "CFLAGS ?= $CF" $OPT/common_optimized.mk ||
    bad 'common_optimized.mk flags differ from the hard-coded ones'
PUN='        *((uint32_t*)&out[i]) = *((uint32_t*)&e[i]);'
FIX='        memcpy(\&out[i], \&e[i], sizeof(uint32_t));'

sets='128 192 256 384 512 CC-128 CC-192 CC-256 CC-384 CC-512'
ctrl_sets='128 384'
n=10
if [ "${NGCC_LONG:-0}" = 1 ]; then ctrl_sets=$sets; n=100; fi

for s in $sets; do
    d=$OPT/MAMBA-Frost-$s
    k=$(ls "$d"/Frost*/src/kem.c) || bad "MAMBA-Frost-$s missing"
    m=$(dirname "$k")/frost_macrify.c
    [ "$(sed -n 82p "$m")" = "$PUN" ] &&
        grep -Fqx '    uint16_t E_zero[PARAMS_N*PARAMS_NBAR_R] = {0};' "$k" &&
        grep -Fqx '    frost_mul_add_as_plus_e(B_raw, S, E_zero, pk_seedA);' "$k" ||
        bad "MAMBA-Frost-$s differs from the archive"
done
echo 'source: all ten optimized trees copy the uint16_t E_zero through uint32_t pointers (frost_macrify.c:82)'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

# build <output> <tree> <compiler> <driver> [extra flags]
build() {
    o=$1; d=$2; cc=$3; drv=$4; shift 4
    core=$(ls "$d"/Frost*/src/frost*[0-9].c); src=$(dirname "$core")
    $cc -I"$d" $CPP $CF "$@" "$drv" "$d/KEM_AlgorithmInstance.c" "$d/randombytes_adapter.c" \
        "$d/drng.c" "$d/auxfunc.c" "$core" "$src/util.c" "$d/common/sha3/fips202.c" \
        "$d/common/aes/aes_ni.c" -lm -o "$o" 2>"$o.log"
}
field() { echo "$1" | sed -n "s/.* $2=\([^ ]*\).*/\1/p"; }

clang=
for c in clang-21 /usr/bin/clang-21 clang; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
        clang=$c; break
    fi
done

# The candidate's own correctness test, as `make smoke` builds it.
d=$OPT/MAMBA-Frost-384
build "$scratch/tk" "$d" gcc "$d/test_kem_api.c" || { cat "$scratch/tk.log"; bad 'test_kem_api build failed'; }
out=$("$scratch/tk" 5 2>&1); rc=$?
echo "GCC test_kem_api MAMBA-Frost-384: $out"
[ $rc != 0 ] && [ "$out" = 'KEM agreement failed at iteration 0' ] ||
    bad 'the candidate test did not fail at iteration 0'
w=$(grep -m1 -o 'frost_macrify.c:82:[0-9]*: warning: [^ ]*E_zero[^ ]* is used uninitialized' "$scratch/tk.log") &&
    echo "GCC warning: $w"
build "$scratch/tkn" "$d" gcc "$d/test_kem_api.c" -fno-strict-aliasing || bad 'control build failed'
out=$("$scratch/tkn" 5 2>&1) || bad "test_kem_api with -fno-strict-aliasing failed: $out"
echo "GCC -fno-strict-aliasing test_kem_api: $out"

drv=$here/reproduce_lto_alias.c
for s in $sets; do
    d=$OPT/MAMBA-Frost-$s
    build "$scratch/g" "$d" gcc "$drv" || { cat "$scratch/g.log"; bad "MAMBA-Frost-$s GCC build failed"; }
    clean=$("$scratch/g" "$n" clean) || bad "MAMBA-Frost-$s run failed"
    dirty=$("$scratch/g" "$n" dirty) || bad "MAMBA-Frost-$s run failed"
    echo "GCC Makefile flags: $clean"
    echo "GCC Makefile flags: $dirty"
    [ "$(field "$dirty" failures)" = "$n/$n" ] || bad "MAMBA-Frost-$s dirty-stack round trips did not all fail"
    case " $ctrl_sets " in *" $s "*) ;; *) echo "ATTACK $ID MAMBA-Frost-$s CONFIRMED: $n/$n honest round trips disagree (GCC, Makefile flags)"; continue ;; esac

    cp -R "$d" "$scratch/p" || exit 2
    pm=$(ls "$scratch"/p/Frost*/src/frost_macrify.c)
    sed "82s/.*/$FIX/" "$pm" >"$pm.new" && mv "$pm.new" "$pm"
    grep -Fq 'memcpy(&out[i], &e[i], sizeof(uint32_t));' "$pm" || bad 'patch failed'
    ref=
    for v in nsa patched clang; do
        case $v in
        nsa) build "$scratch/c" "$d" gcc "$drv" -fno-strict-aliasing ;;
        patched) build "$scratch/c" "$scratch/p" gcc "$drv" ;;
        clang) [ -n "$clang" ] || { echo "SKIP $ID Clang control: no x86-64 Clang"; continue; }
               build "$scratch/c" "$d" "$clang" "$drv" || { echo "SKIP $ID Clang control: build failed"; continue; } ;;
        esac || bad "MAMBA-Frost-$s $v control build failed"
        out=$("$scratch/c" "$n" dirty) || bad "MAMBA-Frost-$s $v control run failed"
        echo "control $v: $out"
        [ "$(field "$out" failures)" = "0/$n" ] || bad "MAMBA-Frost-$s $v control failed round trips"
        [ -z "$ref" ] && ref=$(field "$out" pk0)
        [ "$(field "$out" pk0)" = "$ref" ] || bad "MAMBA-Frost-$s controls disagree on the public key"
    done
    rm -rf "$scratch/p"
    [ "$(field "$dirty" pk0)" != "$ref" ] || bad "MAMBA-Frost-$s GCC public key equals the controls'"
    echo "ATTACK $ID MAMBA-Frost-$s CONFIRMED: $n/$n honest round trips disagree and the public key differs; controls agree $n/$n"
done
exit 0
