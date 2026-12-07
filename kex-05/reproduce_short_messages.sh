#!/bin/sh
# kex-05 Loom: the KEX wrappers discard m1_len_bytes, m2_len_bytes,
# m3_len_bytes, pka_len_bytes, pkb_len_bytes, ska_len_bytes and skb_len_bytes,
# and parse fixed-size fields.
#
# Checks the casts in the six reference and optimized wrappers, builds the
# unmodified LoomKEX-128, -256 and -512 reference sources with
# AddressSanitizer (harness flags otherwise), and runs one session per case
# with the input handed over in a heap buffer of exactly the declared, short
# length: m1, m2, pka, pkb, ska (pass 3) and skb (pass 4) one byte short and
# m3 24 bytes short must each
# give a heap-buffer-overflow READ in the cited function; the unfaulted
# control and m3 23 bytes short (unused identity padding) must complete with
# agreeing keys. Then m2 is declared one byte short inside a full buffer: the
# byte after the declared end must change only the pass-3 MAC tag, and the
# result must equal a full-length m2 ending in that byte. About 15 seconds.
# Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-05-13
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl="kex-05/Implementations and Test_Vectors/Implementations"
for t in Reference_Implementation Optimized_Implementation; do
    for L in 128 256 512; do
        f="$impl/$t/LoomKEX-$L/loom/KEX_LoomKEX-$L.c"
        [ "$(sed -n '245p;286p;288p;330p;331p;332p;379p' "$f" | tr -d ' \t\r' | tr '\n' ' ')" = \
          '(void)m1_len_bytes; (void)ska_len_bytes; (void)m2_len_bytes; (void)skb_len_bytes; (void)pka_len_bytes; (void)m3_len_bytes; (void)pkb_len_bytes; ' ] ||
            bad "$t LoomKEX-$L wrapper casts changed"
    done
done
echo 'source: all six KEX wrappers cast m1/m2/m3/pka/pkb/ska/skb lengths to void (KEX_LoomKEX-N.c:245, 286, 288, 330-332, 379)'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" || { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
KEM='cbd.c indcpa.c kem_cpaf.c msgenc.c ntt.c poly.c poly_invq.c polyvec.c reduce.c verify.c'
SIG='rounding.c sign.c polyvec.c sampler.c sampler_u.c irs.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c'
for v in 128:1:q15361n256 256:3:q61441n512 512:5:q59393n1024; do
    L=${v%%:*}; r=${v#*:}; M=${r%%:*}; Qs=${r#*:}; o="$scratch/o$L"; mkdir -p "$o"
    d="$scratch/src$L"; ln -s "$PWD/$impl/Reference_Implementation/LoomKEX-$L" "$d" || exit 2   # path has spaces
    CF="-O1 -g -fsanitize=address -fno-omit-frame-pointer -std=gnu11 -fwrapv -fno-strict-aliasing -D_GNU_SOURCE -w"
    CF="$CF -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -DLOOM_MODE=$M"
    INC="-I$d/loom -I$d/kem -I$d/sig"
    (
        for f in loom.c prf_mac.c state_serialize.c drng.c auxfunc.c symmetric-iccs.c KEX_LoomKEX-$L.c; do
            gcc $CF $INC -c "$d/loom/$f" -o "$o/l_$f.o" || exit 1; done
        for f in $KEM; do gcc $CF $INC -c "$d/kem/$f" -o "$o/k_$f.o" || exit 1; done
        for f in $SIG; do gcc $CF $INC -c "$d/sig/$f" -o "$o/s_$f.o" || exit 1; done
        gcc $CF $INC -c "$d/sig/ntt/$Qs/ntt_ref.c" -o "$o/s_ntt_ref.o" &&
        gcc $CF $INC -c "$here/reproduce_short_messages.c" -o "$o/drv.o" &&
        gcc -fsanitize=address "$o"/*.o -o "$scratch/loom$L" -lm
    ) >"$scratch/b$L.log" 2>&1 &
done
wait
for L in 128 256 512; do [ -x "$scratch/loom$L" ] || { tail -20 "$scratch/b$L.log"; bad "LoomKEX-$L build failed"; }; done
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1
export ASAN_OPTIONS
for L in 128 256 512; do
    case $L in 128) n=1 ;; 256) n=3 ;; 512) n=5 ;; esac
    out=$("$scratch/loom$L" short none 0 2>&1)
    printf '%s\n' "$out" | grep -q '^pass1=0 derive_a=0 derive_b=0 keys agree 1$' || { printf '%s\n' "$out"; bad "LoomKEX-$L control failed"; }
    out=$("$scratch/loom$L" short m3 23 2>&1)
    printf '%s\n' "$out" | grep -q '^pass1=0 derive_a=0 derive_b=0 keys agree 1$' || bad "LoomKEX-$L m3 short by 23 did not complete"
    echo "LoomKEX-$L: control and m3 23 bytes short complete with agreeing keys"
    for c in "m1 1 loom${n}_ref_respond loom.c:353" "m2 1 loom${n}_ref_auth_init loom.c:414" \
             "m3 24 loom${n}_ref_mac_verify prf_mac.c:136" "pka 1 shuttle${L}_ref_bytes_to_poly packing.c:102" \
             "pkb 1 shuttle${L}_ref_bytes_to_poly packing.c:102" "ska 1 shuttle${L}_ref_bytes_to_poly packing.c:102" \
             "skb 1 shuttle${L}_ref_bytes_to_poly packing.c:102"; do
        set -- $c
        out=$("$scratch/loom$L" short "$1" "$2" 2>&1)
        rd=$(printf '%s\n' "$out" | grep -m1 '^READ of size' | sed 's/ at 0x.*//')
        printf '%s\n' "$out" | grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' &&
        printf '%s\n' "$out" | grep -A3 '^READ of size' | grep -q "in $3 .*/$4" || { printf '%s\n' "$out" | head -20; bad "LoomKEX-$L $1 short by $2: no over-read in $3"; }
        case $1 in sk?) printf '%s\n' "$out" | grep -A3 '^READ of size' | grep -q "in shuttle${L}_ref_unpack_sk " ||
            bad "LoomKEX-$L $1 short by $2: not read in unpack_sk" ;; esac
        echo "LoomKEX-$L: $1 short by $2: heap-buffer-overflow $rd in $3 ($4)"
    done
    out=$("$scratch/loom$L" canary 2>&1)
    printf '%s\n' "$out" | sed "s/^/LoomKEX-$L canary: /"
    case $L in 128) tag=16 ;; 256) tag=32 ;; 512) tag=64 ;; esac
    printf '%s\n' "$out" | grep -q "^short m2, next byte 0x11 vs 0x22: $tag m3 bytes differ" &&
    printf '%s\n' "$out" | grep -q '^short m2 with next byte 0x11 == full m2 with last byte 0x11: 1$' &&
    printf '%s\n' "$out" | grep -q 'pass3 rc 0 0 0' || bad "LoomKEX-$L canary"
    echo "ATTACK $id LoomKEX-$L CONFIRMED: short m1, m2, m3, pka, pkb, ska and skb are read out of bounds; the byte after a short m2 sets the $tag-byte pass-3 MAC tag"
done
exit 0
