#!/bin/sh
# kem-39 (new): WeaverKEM's symmetric-iccs.c wrappers drop the pseudoXOF
# status. poly_getnoise_eta1 samples each s_i from a stack buffer filled by
# prf(), so a failed helper allocation gives s_i = s_(i-1) while kem_keygen
# returns 0; a failed rkprf allocation leaves ss unwritten in kem_dec.
#
# Checks the cited lines in the six x86 trees, then builds each reference set
# (-O2) and optimized set (its CMake flags, -O3 -mavx2) with malloc wrapped.
# Per set: an unfaulted control, one failure (K-1 distinct polynomials),
# failures at calls 1..K-1 and 0..K-1 (one distinct polynomial, key pair still
# works), and an invalid ciphertext decapsulated with the rkprf allocation
# failing into a buffer holding the previous session key.
# With NGCC_LONG=1, for reference WeaverKEM-128 an attacker holding only pk
# builds the rank-1 instance with the tree's own gen_matrix and NTT, solves it
# by lattice reduction (fpylll; set NGCC_PYTHON) and decapsulates honest
# encapsulations to pk (about 16 minutes); control: the same steps on an
# unfaulted key.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-39: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-39: $1"; exit 1; }

impl=kem-39/Implementations
for tree in Reference Optimized; do
    for s in 128 256 512; do
        d=$impl/${tree}_Implementation/WeaverKEM-$s
        grep -Fq '  uint8_t buf[WEAVER_ETA1*WEAVER_N/4];' "$d/poly.c" &&
            grep -Fq '  prf(buf, sizeof(buf), seed, nonce);' "$d/poly.c" &&
            grep -Fq 'poly_getnoise_eta1(&skpv.vec[i], noiseseed, nonce++);' "$d/indcpa.c" &&
            grep -Fq '  pseudoXOF((unsigned long long)outlen * 8, extkey, (unsigned long long)sizeof(extkey) * 8, out);' "$d/symmetric-iccs.c" &&
            grep -Fq '  rkprf(ss, sk + WEAVER_SK_Z_OFFSET, ct);' "$d/kem_cca.c" &&
            grep -Fq '  cmov(ss, kr, WEAVER_SSBYTES, !fail);' "$d/kem_cca.c" &&
            grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" ||
            bad "$tree WeaverKEM-$s differs from the archive"
    done
done
echo 'source: all six x86 trees drop the pseudoXOF status in prf() and rkprf() and sample s_i through one stack buffer'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
core='drng.c auxfunc.c symmetric-iccs.c kem_cca.c indcpa.c polyvec.c poly.c ntt.c cbd.c reduce.c verify.c msgenc.c bch_high.c bch_low.c poly_invq.c'
for tree in Reference Optimized; do
    for m in 128:1 256:3 512:5; do
        s=${m%%:*}; mode=${m##*:}
        d=$impl/${tree}_Implementation/WeaverKEM-$s
        if [ $tree = Reference ]; then
            flags=-O2; extra=
        else
            flags="-O3 -fomit-frame-pointer -mavx2 -mbmi2 -mpopcnt -DWEAVER_USE_AVX_CBD=1 -DWEAVER_USE_AVX_COMPRESS=1"
            if [ $mode = 1 ]; then
                flags="$flags -DWEAVER_USE_AVX_NTT128=1"; extra="cbd_avx2.c rejsample.c ntt3329_avx128.c poly_compress_avx.c poly_compress9.c"
            else
                flags="$flags -DWEAVER_USE_AVX_NTT7681=1"; extra="cbd_avx2.c rejsample.c ntt7681_avx.c poly_compress_avx.c"
            fi
        fi
        o="$scratch/t-$tree-$s"
        (cd "$d" && gcc $flags -w -DWEAVER_MODE=$mode -I. -DKEM_HDR="\"KEM_WeaverKEM-$s.h\"" -Wl,--wrap=malloc -o "$o" \
            "$here/reproduce_rank1_keygen.c" $core $extra KEM_WeaverKEM-$s.c -lm) 2>"$scratch/cc" ||
            { cat "$scratch/cc"; bad "$tree WeaverKEM-$s build failed"; }
        out=$("$o" 2>/dev/null) || bad "$tree WeaverKEM-$s run failed"
        echo "$out" | sed "s/^/$tree WeaverKEM-$s /"
        echo "$out" | grep -Eq '^control: rc=0 prf_calls=([0-9]+) failed=0 distinct=\1/\1 owner=8/8$' || bad "$tree WeaverKEM-$s control differs"
        echo "$out" | grep -Eq '^fail call 1: rc=0 prf_calls=([0-9]+) failed=1 distinct=[0-9]+/\1 owner=8/8$' || bad "$tree WeaverKEM-$s single fault differs"
        echo "$out" | grep -Eq '^fail calls 1\.\.K-1: rc=0 prf_calls=[0-9]+ failed=[0-9]+ distinct=1/[0-9]+ owner=8/8$' || bad "$tree WeaverKEM-$s fault 1..K-1 differs"
        echo "$out" | grep -Eq '^fail calls 0\.\.K-1: rc=0 prf_calls=[0-9]+ failed=[0-9]+ distinct=1/[0-9]+ owner=8/8$' || bad "$tree WeaverKEM-$s fault 0..K-1 differs"
        echo "$out" | grep -Fqx 'dec control: rc=0 failed=0 ss_is_previous_key=0' || bad "$tree WeaverKEM-$s dec control differs"
        echo "$out" | grep -Fqx 'dec rkprf fault: rc=0 failed=1 ss_is_previous_key=1' || bad "$tree WeaverKEM-$s rkprf case differs"
        echo "ATTACK kem-39-11 $tree WeaverKEM-$s CONFIRMED: failed prf allocations give rc=0 and a working key pair with equal secret polynomials; a failed rkprf allocation returns the previous session key for an invalid ciphertext"
    done
done

[ "${NGCC_LONG:-0}" = 1 ] || exit 0
py=
for c in "${NGCC_ESTIMATOR_PYTHON:-}" "${NGCC_SAGE_PYTHON:-}" "${NGCC_PYTHON:-}" python3; do
    [ -n "$c" ] && $c -B -c 'import fpylll' 2>/dev/null && { py=$c; break; }
done
if [ -z "$py" ] && command -v mamba >/dev/null 2>&1 &&
   mamba run -n sage python -B -c 'import fpylll' 2>/dev/null; then
    py='mamba run -n sage python'
fi
[ -n "$py" ] || { echo 'SKIP kem-39-11 recovery: fpylll unavailable (set NGCC_ESTIMATOR_PYTHON)'; exit 77; }
t="$scratch/t-Reference-128"
for c in fault control; do
    w="$scratch/$c"; mkdir -p "$w"
    if [ $c = control ]; then NGCC_CONTROL=1 "$t" gen "$w"; else "$t" gen "$w"; fi >"$w/gen" 2>/dev/null || bad "WeaverKEM-128 gen failed"
    mb=$([ $c = control ] && echo 20 || echo 60)
    PYTHONDONTWRITEBYTECODE=1 $py -B "$here/reproduce_rank1_solve.py" "$w/inst.txt" "$w/s0.txt" 150 2 3 $mb >"$w/solve" 2>&1
    rs=$?
    "$t" check "$w" >"$w/check" 2>/dev/null
    echo "Reference WeaverKEM-128 $c: $(cat "$w/gen") | $(tail -n 1 "$w/solve") | $(cat "$w/check")"
    if [ $c = fault ]; then
        [ $rs = 0 ] && grep -Fqx 'check: attacker=8/8 same_as_owner=1' "$w/check" || bad "WeaverKEM-128 recovery failed"
    else
        [ $rs != 0 ] || bad "WeaverKEM-128 control unexpectedly solved"
    fi
done
echo "ATTACK kem-39-11 Reference WeaverKEM-128 CONFIRMED: the secret solved from pk alone decapsulates 8/8 honest encapsulations"
exit 0
