#!/bin/sh
# sign-32-6: init_seeded_drng_nonce drops the init_random_number status
# (SIG_AlgorithmInstance.c:113) and the matrix generators draw from the
# context anyway; a failed 55-byte seed allocation leaves the all-zero DRBG
# state, so that matrix becomes a public constant.
#
# Checks the call in all six trees, then builds UVW-128 (reference, harness
# flags) with init_random_number and malloc wrapped:
#   keygen-d: the instantiate of D in the successful key-pair build fails;
#     sig_keygen returns 0 with the same sk and a different pk, under which
#     the owner's signatures fail the intended uvw_verify; an attacker with the
#     public key and the zero-state D0 builds an equivalent key and signs a
#     fresh message that uvw_verify accepts (a changed message is rejected);
#   control: the same attacker against an unfaulted key finds no structure.
# The two runs go in parallel; about 80 seconds. NGCC_LONG=1 adds a signing
# call with every matrix instantiate failing (about 60 seconds more).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-32-6
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
impl=sign-32/Implementations
n=0
for d in "$impl"/*_Implementation/UVW-*; do
    grep -Fq '    init_random_number(drng, seeded, SEED_LEN_BYTES + 2);' "$d/SIG_AlgorithmInstance.c" &&
        grep -Fq '    generate_dp_matrix(d_raw, seed, nonce_d);' "$d/SIG_AlgorithmInstance.c" &&
        grep -Fq 'return DRNG_MEMORY_ALLOCATION_FAILED;' "$d/drng.c" && n=$((n + 1))
done
[ "$n" = 6 ] || bad "unchecked matrix DRBG instantiation found in $n of 6 trees"
echo "source: all six trees expand H_x, H_y, H_z and D from a DRBG whose instantiation status is dropped"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
d="$impl/Reference_Implementation/UVW-128"
(cd "$d" && gcc -O2 -fPIC -std=gnu11 -w -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -DUSE_API_PKC \
    -I. -Ifq_arithmetic -Wl,--wrap=init_random_number,--wrap=malloc -o "$tmp/t" "$here/reproduce_matrix_drbg_fault.c" \
    uvw.c gauss.c auxfunc.c drng.c fq_arithmetic/vf3.c fq_arithmetic/mf3.c fq_arithmetic/dp.c -lm) >"$tmp/cc" 2>&1 ||
    { cat "$tmp/cc"; bad "UVW-128 build failed"; }
"$tmp/t" keygen-d >"$tmp/k" 2>/dev/null & p1=$!
"$tmp/t" control >"$tmp/c" 2>/dev/null & p2=$!
wait $p1; wait $p2
sed 's/^/keygen-d: /' "$tmp/k"; sed 's/^/control: /' "$tmp/c"
grep -q 'RESULT=OK' "$tmp/c" || bad "control: the attacker found structure in an unfaulted key"
grep -q 'faulted keygen (instantiate [0-9]* fails): rc=0 failed=1 sk same=1 pk same=0' "$tmp/k" &&
    grep -q "owner's signature under the returned pk: intended_verify=0" "$tmp/k" &&
    grep -q 'RESULT=OK' "$tmp/k" || bad "keygen-d: faulted key pair or forgery differs"
echo "ATTACK $id UVW-128 CONFIRMED: a failed D instantiation returns 0 with a public key built from the zero-state D; the owner's signatures fail uvw_verify and a key built from the public key alone forges a fresh message"
if [ "${NGCC_LONG:-0}" = 1 ]; then
    out=$("$tmp/t" sign 2>/dev/null); printf '%s\n' "$out" | sed 's/^/sign: /'
    case "$out" in *RESULT=OK*) echo "ATTACK $id UVW-128 CONFIRMED: signing with failed instantiations returns 0 with a signature that fails uvw_verify";;
        *) bad "sign: faulted signing differs";; esac
fi
exit 0
