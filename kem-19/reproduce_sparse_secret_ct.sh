#!/bin/sh
# kem-19 (sparse secret addressing; fixed-weight sampler): Valgrind memcheck
# witness at the submitted flags (-O3 -fomit-frame-pointer, plus -g for line
# information). The driver marks the secret key undefined (the embedded
# public key stays defined) and decapsulates an honest and a one-bit-flipped
# ciphertext; memcheck reports every branch and address that depends on the
# secret key or on the re-encryption coins derived from the decrypted message.
#
#   kem-19-5: unpack_sk stores the T-part of s at its secret positions
#         (indcpa.c:218, all levels); Lore-L1 multiplies with a row window
#         based at each secret position (poly_sparse_mul_modt, poly.c:132);
#         Lore-L2..L4 densify at secret positions (poly_from_sparse, poly.c:66).
#   kem-19-6: sample_fixed_weight, run in re-encryption on coins derived from the
#         decrypted message, branches on its rejection test (sampler.c:69) and
#         reads positions[] at a coin-derived index (sampler.c:74).
#   kem-19-7: the q-part unpacking branches on secret-key bytes equal to 0xFF
#         (lore_poly_unpack_q_split, poly.c:905) and reads the overflow stream
#         at a position counted from them (:906).
#
# Control: the same binary without the undefined marking reports none of these.
# Default: Lore-SHAKE-L1 and -L2 reference, about 10 seconds. NGCC_LONG=1 adds
# Lore-SHAKE-L3/L4 and Lore-SM3-L1..L4.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID1=kem-19-5; ID2=kem-19-6; ID3=kem-19-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID1 $ID2 $ID3: gcc unavailable"; exit 77; }
command -v valgrind >/dev/null 2>&1 || { echo "SKIP $ID1 $ID2 $ID3: valgrind unavailable"; exit 77; }
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 ||
    { echo "SKIP $ID1 $ID2 $ID3: valgrind/memcheck.h unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID1 $ID2 $ID3: $1"; exit 1; }
drv=$here/reproduce_sparse_secret_ct.c
[ -f "$drv" ] || bad "driver $drv missing"
R="kem-19/Implementations and Test_Vectors/Implementations"
n=0
for d in "$R"/*/*/Lore-L[1-4] "$R"/*/*/*/Lore-L[1-4]; do
    [ -f "$d/sampler.c" ] || continue
    grep -Fq 't_poly.coeffs[s_t_sparse[i].pos[j]] = s_t_sparse[i].val[j];' "$d/indcpa.c" &&
        grep -Fq 'c_tmp[degree + j] += (int32_t)a_dense->coeffs[j] * value;' "$d/poly.c" &&
        grep -Fq 'r->coeffs[s->pos[i]] = s->val[i];' "$d/poly.c" &&
        grep -Fq 'if (byte == 0xFF) {' "$d/poly.c" &&
        grep -Fq '} while ((uint16_t)m < current_len);' "$d/sampler.c" &&
        grep -Fq 'uint16_t global_pos = positions[choice_idx];' "$d/sampler.c" || bad "$d differs from the archive"
    n=$((n + 1))
done
[ "$n" = 24 ] || bad "expected 24 Lore trees, found $n"
echo "source: secret-position stores, L1 sparse window, 0xFF branch and rejection sampler present in all 24 trees"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
sets="SHAKE:1 SHAKE:2"
[ "${NGCC_LONG:-0}" = 1 ] && sets="SHAKE:1 SHAKE:2 SHAKE:3 SHAKE:4 SM3:1 SM3:2 SM3:3 SM3:4"
status=0
for s in $sets; do
    h=${s%:*}; L=${s#*:}; set="Lore-$h-L$L"
    D="$R/Reference_Implementation/Lore-$h/Lore-L$L"
    srcs=$(cd "$D" && ls *.c | grep -v '^KAT_KEM.c$')
    (cd "$D" && gcc -O3 -fomit-frame-pointer -g -w -DLORE_LEVEL="$L" -DLORE_USE_API_PKC_DRNG -I. \
        "$drv" $srcs -o "$scratch/$set") >"$scratch/cc" 2>&1 || { cat "$scratch/cc"; bad "$set build failed"; }
    NGCC_VG_SECRET=1 valgrind --error-limit=no "$scratch/$set" >"$scratch/out" 2>"$scratch/vg" || bad "$set run failed"
    grep -Fq 'honest_rc=0 honest_key_ok=1 tampered_rc=0 tampered_key_differs=1' "$scratch/out" ||
        { cat "$scratch/out"; bad "$set round trip differs"; }
    # one line per report: kind and top frame
    awk '/Conditional jump/{k="BRANCH"} /Use of uninitialised value/{k="ADDRESS"}
         k && /   at 0x/{sub(/^==[0-9]+== +at 0x[0-9A-F]+: /,""); print k, $0; k=""}' "$scratch/vg" | sort -u >"$scratch/sites"
    sed "s/^/$set memcheck: /" "$scratch/sites" | grep -E 'unpack_sk|sparse_mul_modt|poly_from_sparse|unpack_q_split|sample_fixed_weight'
    has() { grep -Eq "$1" "$scratch/sites"; }
    ok1=1; ok2=1; ok3=1
    has '^ADDRESS unpack_sk ' || ok1=0
    has '^BRANCH .*unpack_q_split ' || ok3=0
    if [ "$L" = 1 ]; then has '^ADDRESS .*poly_sparse_mul_modt ' || ok1=0
    else has '^ADDRESS .*poly_from_sparse ' || ok1=0; fi
    has '^BRANCH .*sample_fixed_weight ' || ok2=0
    has '^ADDRESS .*sample_fixed_weight ' || ok2=0
    # control: nothing marked secret
    valgrind --error-limit=no "$scratch/$set" >/dev/null 2>"$scratch/vgc" || bad "$set control run failed"
    nc=$(grep -cE 'unpack_sk|sparse_mul_modt|poly_from_sparse|unpack_q_split|sample_fixed_weight' "$scratch/vgc")
    [ "$nc" = 0 ] || { echo "NOT CONFIRMED $ID1 $ID2 $ID3 $set: control reports $nc lines"; status=1; continue; }
    if [ "$ok1" = 1 ]; then
        echo "ATTACK $ID1 $set CONFIRMED: decapsulation stores and multiplies at addresses set by the secret support of s (control: 0 reports)"
    else echo "NOT CONFIRMED $ID1 $set: expected secret-key sites missing"; status=1; fi
    if [ "$ok2" = 1 ]; then
        echo "ATTACK $ID2 $set CONFIRMED: the re-encryption fixed-weight sampler branches and indexes on secret coins (control: 0 reports)"
    else echo "NOT CONFIRMED $ID2 $set: expected sampler sites missing"; status=1; fi
    if [ "$ok3" = 1 ]; then
        echo "ATTACK $ID3 $set CONFIRMED: secret-key unpacking branches on bytes equal to 0xFF (control: 0 reports)"
    else echo "NOT CONFIRMED $ID3 $set: expected unpack_q_split branch missing"; status=1; fi
done
exit "$status"
