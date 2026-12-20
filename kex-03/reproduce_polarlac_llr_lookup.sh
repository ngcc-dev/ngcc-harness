#!/bin/sh
# kex-03: every PolarLAC decryption in CreTAKE computes each decoder
# log-likelihood ratio as llr_table[centered + RATIO - 1], where centered comes
# from a decrypted coefficient, after a range reduction that branches on it.
# The table address and the branch depend on the secret key and the
# ciphertext; ten instance pairs decrypt under a static PolarLAC key.
#
# Checks the lookup in the eight embedded PolarLAC copies (reference and
# optimized poly.c) and counts the 26 PolarLAC-based instance builds. If
# Valgrind and its memcheck.h are available, builds the unmodified reference
# K2K-PLAC128 sources (gcc -std=c99 -O2 -g, -DBIT_USE_SHAKE=0
# -DRL_KEM_USE_CONJ_NTT_REJECTION=0), marks the responder's static PolarLAC
# secret undefined before it answers an honest first message, and requires
# memcheck's "Use of uninitialised value of size 8" at the lookup line in
# Decode_m, reached from kex_generate_pass2_msg_b; the control run with the
# secret defined must report nothing. About 10 seconds. Never writes into the
# tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-03
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kex-03/Implementations
for t in Reference Optimized; do
    for s in 128 256 512 512-Star; do
        f=$impl/${t}_Implementation/Common/primitives/kem/POLARLAC-$s/poly.c
        grep -Eq 'int16_t centered = \(int16_t\)\(hatm\[i\] - half_2\);' "$f" &&
        grep -Eq 'llr\[i\] = llr_table\[centered \+ RATIO - 1\];' "$f" || bad "$f differs from the archive"
        echo "source: $t POLARLAC-$s poly.c:$(grep -n 'llr\[i\] = llr_table\[centered + RATIO - 1\]' "$f" | cut -d: -f1) llr_table[centered + RATIO - 1]"
    done
done
n=$(grep -l 'primitives/kem/POLARLAC-' "$impl"/*_Implementation/CreTAKE*/CreTAKE-*/primitive_interfaces.h | wc -l)
[ "$n" = 26 ] || bad "$n PolarLAC-based instance builds, expected 26"
echo "source: $n PolarLAC-based instance builds (13 pairs) decrypt through these copies"

if ! command -v valgrind >/dev/null 2>&1 || ! printf '#include <valgrind/memcheck.h>\n' | gcc -E - >/dev/null 2>&1; then
    echo "CONFIRMED $id (source): the eight embedded PolarLAC copies index llr_table with a decrypted coefficient; Valgrind not available, binary check skipped"
    exit 0
fi
ref=$impl/Reference_Implementation
d=$ref/CreTAKE128/CreTAKE-K2K-PLAC128
k=$ref/Common/primitives/kem/POLARLAC-128
line=$(grep -n 'llr\[i\] = llr_table\[centered + RATIO - 1\]' "$k/poly.c" | cut -d: -f1)
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
F='-std=c99 -O2 -g -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0'
(
    for f in KEX_AlgorithmInstance.c twokem.c auxfunc.c drng.c secure_bzero.c; do gcc $F -I"$d" -I"$k" -c "$d/$f" -o "$scratch/p_$f.o" || exit 1; done
    gcc $F -I"$d" -I"$k" -c "$here/reproduce_polarlac_llr_lookup.c" -o "$scratch/drv.o"
) 2>"$scratch/cc1" &
(
    for f in fips202.c symmetric.c sample.c poly.c pke.c polar.c ntt.c fft.c KEM_AlgorithmInstance.c; do gcc $F -I"$k" -c "$k/$f" -o "$scratch/k_$f.o" || exit 1; done
) 2>"$scratch/cc2" &
wait
gcc -o "$scratch/t" "$scratch"/*.o -lm 2>"$scratch/cc3" || { cat "$scratch/cc1" "$scratch/cc2" "$scratch/cc3"; bad 'build failed'; }
valgrind --error-limit=no "$scratch/t" >"$scratch/out" 2>"$scratch/vg" || bad 'valgrind run failed'
valgrind --error-limit=no "$scratch/t" control >"$scratch/outc" 2>"$scratch/vgc" || bad 'valgrind control failed'
grep -q 'pass 2 done' "$scratch/out" && grep -q 'pass 2 done' "$scratch/outc" || bad 'driver did not finish'
grep -E '^==[0-9]+== +(at|by) ' "$scratch/vg" | sed 's/^==[0-9]*== *//' | grep -E 'Decode_m|PKE_Decrypt|kem_dec|kex_generate_pass2' | sort -u | sed 's/^/memcheck: /'
grep -A1 'Use of uninitialised value of size 8' "$scratch/vg" | grep -q "Decode_m (poly.c:$line)" ||
    bad "no secret-dependent load address reported at poly.c:$line"
grep -A6 'Use of uninitialised value of size 8' "$scratch/vg" | grep -q 'kex_generate_pass2_msg_b' || bad 'report not reached from the responder pass'
grep -q 'ERROR SUMMARY: 0 errors' "$scratch/vgc" || bad 'control run reported errors'
echo "CONFIRMED $id K2K-PLAC128: with the responder's static PolarLAC secret marked undefined, memcheck reports a load address that depends on it at poly.c:$line (llr_table lookup in Decode_m) while the responder answers a first message; the control run is clean"
exit 0
