#!/bin/sh
# kem-20 (MAMBA-Frost): S, R, U and V are filled and serialised transposed
# against the row-major order of Sections 9 and 9.6.  Builds the driver
# reproduce_matrix_order.c against each unmodified reference tree (and, with
# NGCC_LONG=1, each optimized tree) in a temporary directory.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-20-4
cc=${CC:-gcc}
src="$here/reproduce_matrix_order.c"
impl=kem-20/Implementations
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler ($cc)"; exit 77; }
[ -f "$src" ] || { echo "NOT CONFIRMED $id: driver $src missing"; exit 1; }

# The cited lines: S read as S[j][k] = s[k*n + j], U and V written transposed.
m=$impl/Reference_Implementation/MAMBA-Frost-128/Frost/src/frost_macrify_reference.c
for line in '* (uint32_t)s[k*PARAMS_N + j]);' \
            'out[k*PARAMS_N + i] = (uint16_t)((uint32_t)out[k*PARAMS_N + i] +' \
            'out[k*PARAMS_NBAR_R + i] = e[k*PARAMS_NBAR_R + i];'; do
    grep -qF -- "$line" "$m" || { echo "NOT CONFIRMED $id: cited line not found in $m: $line"; exit 1; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

run() { # tree instance aes_source label extra_flags
    tree=$1; inst=$2; aes=$3; label=$4; shift 4
    d=$impl/$tree/MAMBA-Frost-$inst
    case $inst in CC-*) sub=Frost-CC; core=frostcc${inst#CC-}.c ;; *) sub=Frost; core=frost$inst.c ;; esac
    extra=; case $inst in *512) extra=-DFROST_U16_STREAMING_MATMUL ;; esac
    if ! "$cc" -O2 -w -DNIX -D_AMD64_ -DFROST_USE_E8_CODE -D_AES128_FOR_A_ $extra "$@" \
        "-DCORE=\"$PWD/$d/$sub/src/$core\"" -I"$d" -I"$d/$sub/src" -I"$d/common/sha3" -I"$d/common/aes" \
        "$src" "$d/$sub/src/util.c" "$d/common/sha3/fips202.c" "$d/common/aes/$aes" "$d/auxfunc.c" \
        -o "$tmp/t" 2>"$tmp/err"; then
        echo "NOT CONFIRMED $id: build failed for $tree $inst"; sed 's/^/  /' "$tmp/err" | head -5; return 1
    fi
    "$tmp/t" "$id" 2 "$label"
}

fail=0
for inst in 128 192 256 384 512 CC-128 CC-192 CC-256 CC-384 CC-512; do
    run Reference_Implementation "$inst" aes_c.c "MAMBA-Frost-$inst" -D_REFERENCE_ || fail=1
done
if [ "${NGCC_LONG:-0}" = 1 ]; then
    if grep -q avx2 /proc/cpuinfo 2>/dev/null && grep -q ' aes' /proc/cpuinfo 2>/dev/null; then
        for inst in 128 192 256 384 512 CC-128 CC-192 CC-256 CC-384 CC-512; do
            run Optimized_Implementation "$inst" aes_ni.c "MAMBA-Frost-$inst-optimized" -D_FAST_ -mavx2 -maes || fail=1
        done
    else
        echo "SKIP $id optimized trees: CPU lacks AVX2 or AES-NI"
    fi
fi
exit $fail
