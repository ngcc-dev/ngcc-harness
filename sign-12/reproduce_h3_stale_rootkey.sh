#!/bin/sh
# sign-12-10: generate_hash (galas/xof.c:51-73) discards the pseudohash status,
# so a failed allocation inside the contest pseudohash leaves block[128]
# unwritten and its stack residue becomes the H3 output. In sig_sign that output
# is the VOLE root key; the signature still verifies, and with the root key
# VOLE.Commit gives u and the secret key k = d xor u.
#
# Checks the unchecked call in all eight reference trees. Then, for Galas-160F
# built with clang-21 and the harness flags: a calibration process (its own key
# and address layout) prints the faulted root key; a second process with a
# fresh key and layout signs once with the same allocation failed and once
# without; the attacker runs VOLE.Commit on the calibration value against each
# signature. Control: the unfaulted signature does not match. A GCC build of
# the same set is probed to show that its root key holds heap and code
# pointers instead. About 30 seconds. NGCC_LONG=1 adds the Clang Galas-160S
# check and the Clang and GCC probes at 256F and 512F (several minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-12-10
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
CLANG=${CLANG:-/usr/bin/clang-21}
[ -x "$CLANG" ] || { echo "SKIP $id: $CLANG unavailable"; exit 77; }
ref=sign-12/Implementations/Reference_Implementation
for d in "$ref"/Galas-*; do
    grep -Fq '        pseudohash(ph_size, tmp, (unsigned long long)(blen + 4) * 8, block);' "$d/galas/xof.c" &&
        grep -Fq '        memcpy(ctx->out + generated, block, to_copy);' "$d/galas/xof.c" &&
        grep -Fq '    hash_r_iv_pre(rootkey, iv_pre, sk_k, lb, mu, 2 * lb, lambda);' "$d/ngcc/SIG_AlgorithmInstance.c" &&
        grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/ngcc/auxfunc.c" || bad "$d differs from the archive"
done
echo "source: all eight reference trees discard the pseudohash status in generate_hash and take the VOLE root key from H3"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
SRCS="galas/gf2n.c galas/owf.c galas/bf.c galas/xof.c galas/bavc.c galas/vole.c galas/instances.c galas/universal_hashing.c galas/vole_check_ref.c galas/qs_proof_ref.c galas/quicksilver.c galas/qs_gadgets.c galas/random_oracle.c galas/sign_helpers.c galas/challenge.c galas/qs_constraint.c galas/qs_full_constraints.c ngcc/auxfunc.c ngcc/drng.c ngcc/SIG_AlgorithmInstance.c"
HFLAGS="-O2 -fPIC -std=gnu11 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE"
WRAP="-Wl,--wrap=malloc,--wrap=pseudohash,--wrap=galas_H3_final,--wrap=galas_vole_commit"
build() {   # compiler label set
    # shellcheck disable=SC2086
    (cd "$ref/Galas-$3" && "$1" $HFLAGS -w -DGALAS_INSTANCE=GALAS_$3 -DGALAS_INSTANCE_NAME="\"Galas-$3\"" -Igalas -Ingcc \
        $WRAP -o "$tmp/$2_$3" "$here/reproduce_h3_stale_rootkey.c" $SRCS -lm) >"$tmp/cc_$2_$3" 2>&1 ||
        { cat "$tmp/cc_$2_$3"; bad "$2 Galas-$3 build failed"; }
}
recover() {  # clang set
    cal=$("$tmp/clang_$1" probe 2>/dev/null) || bad "Galas-$1 calibration run failed"
    root=$(printf '%s\n' "$cal" | sed -n 's/.* root=\([0-9a-f]*\) .*/\1/p')
    echo "calibration (clang): $cal"
    out=$("$tmp/clang_$1" victim "$root" 2>/dev/null)
    printf '%s\n' "$out"
    case "$out" in *RESULT=OK*) echo "ATTACK $id Galas-$1 CONFIRMED: clang build, one faulted valid signature and the calibration root key give the secret key k";;
                   *) bad "Galas-$1: the faulted signature did not give the key, or a control differs";; esac
}
sets="160F"; probes="160F"
[ "${NGCC_LONG:-0}" = 1 ] && { sets="160F 160S"; probes="160F 256F 512F"; }
for s in $sets; do build "$CLANG" clang "$s" & done; wait
for s in $probes; do build gcc gcc "$s" & done; wait
for s in $sets; do recover "$s"; done
for s in $probes; do
    out=$("$tmp/gcc_$s" probe 2>/dev/null) || bad "gcc Galas-$s probe: the faulted signature did not verify"
    echo "gcc probe: $out"
done
[ "${NGCC_LONG:-0}" = 1 ] && for s in 256F 512F; do
    build "$CLANG" clang "$s"
    out=$("$tmp/clang_$s" probe 2>/dev/null) || bad "clang Galas-$s probe: the faulted signature did not verify"
    echo "clang probe: $out"
done
exit 0
