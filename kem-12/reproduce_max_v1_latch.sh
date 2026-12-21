#!/bin/sh
# kem-12-6: CTL's compute_w / compute_w_i16 in keygen.c compare the file-static
# cumulative high-water mark kg_cw_max_v1_abs (rather than a per-call maximum)
# against lim1, and never reset it outside ctl_keygen_diag_reset().
# On CTL-3329-2048 (reference and optimized), passing a single malformed
# short-format private key (TAG_PRIVKEY_SHORT = 0x7B, 3105 bytes) to the public
# kem_dec (or ctl_3329_2048_decode_private_key) latches kg_cw_max_v1_abs >= lim1
# (1,065,203). Every subsequent short-format decode_private_key / kem_dec call
# fails permanently, and every subsequent kem_keygen spins indefinitely in
# api.c's retry loop. Controls: honest keygen/enc/dec (long and short) succeed
# before the malformed key; long-format kem_dec continues to succeed after it;
# and two back-to-back honest kem_keygen calls finish cleanly in an unpoisoned
# process. Needs gcc, timeout, GMP and libquadmath; takes about 15 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-12-6
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v timeout >/dev/null 2>&1 || { echo "SKIP $ID: timeout unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
drv=$here/reproduce_max_v1_latch.c
[ -f "$drv" ] || bad "driver $drv missing"

REF="kem-12/Implementations and Test_Vectors/KEM-CTL-x86-Reference_Implementation/crypto_kem/Implementations"
OPT="kem-12/Implementations and Test_Vectors/KEM-CTL-x86-Optimized_Implementation/crypto_kem/Implementations"

for base in "$REF" "$OPT"; do
    for s in 257-512 769-1024 3329-2048; do
        kf="$base/CTL-$s/keygen.c"
        [ -f "$kf" ] || bad "$kf missing"
        grep -Fq "static uint32_t kg_cw_max_v1_abs;" "$kf" || bad "$kf missing kg_cw_max_v1_abs decl"
        [ "$(grep -Fc "if (kg_cw_max_v1_abs >= (uint32_t)lim1)" "$kf")" = 2 ] || bad "$kf lim1 check differs"
    done
done
echo "source: kg_cw_max_v1_abs static watermark used in lim1 check in compute_w and compute_w_i16 across all 6 English trees"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
printf '#include <gmp.h>\n#include <quadmath.h>\nint main(void){mpz_t a; mpz_init(a); return 0;}\n' >"$tmp/t.c"
gcc "$tmp/t.c" -o "$tmp/t" -lquadmath -lgmp >/dev/null 2>&1 || { echo "SKIP $ID: GMP or libquadmath unavailable"; exit 77; }

(cd "$REF/CTL-3329-2048" && gcc -D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I. \
    -o "$tmp/ref3329" "$drv" api_3329_2048.c codec.c fft.c fnr.c kem257.c kem769.c kem3329.c \
    ntru_utils.c ng_fxp.c ng_mp31.c ng_ntru.c ng_poly.c ng_zint31.c sha3.c modqp.c prng.c \
    auxfunc.c drng.c ntru_solver.c keygen.c KEM_AlgorithmInstance.c \
    -lquadmath -lgmp -lm) >"$tmp/cc_ref" 2>&1 &
(cd "$OPT/CTL-3329-2048" && gcc -D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -std=c99 -w \
    -DCTL_AVX2=1 -DCTL_X86_ASM=1 -DNTRUGEN_PREFIX=ctlng -I. \
    -o "$tmp/opt3329" "$drv" api_3329_2048.c codec.c fft.c fnr.c kem257.c kem769.c kem3329.c \
    ntru_utils.c ng_fxp.c ng_mp31.c ng_ntru.c ng_poly.c ng_zint31.c sha3.c modqp.c prng.c \
    auxfunc.c drng.c ntru_solver.c keygen.c modq_asm.S KEM_AlgorithmInstance.c \
    -lquadmath -lgmp -lm) >"$tmp/cc_opt" 2>&1 &
wait

[ -x "$tmp/ref3329" ] || { cat "$tmp/cc_ref"; bad "Reference CTL-3329-2048 build failed"; }
[ -x "$tmp/opt3329" ] || { cat "$tmp/cc_opt"; bad "Optimized CTL-3329-2048 build failed"; }

for pair in "Ref:$tmp/ref3329" "Opt:$tmp/opt3329"; do
    lbl=${pair%:*}
    bin=${pair#*:}
    out=$("$bin" 2>&1) || { echo "$out"; bad "$lbl CTL-3329-2048 poison/decode check failed"; }
    echo "$out" | sed "s/^/$lbl: /"
    echo "$out" | grep -q "^BEFORE: kg=0 enc=0 dec_long=0 ss_long_ok=1 dec_short=0 ss_short_ok=1 d_short=3105 short_len=3105 " || bad "$lbl BEFORE mismatch"
    echo "$out" | grep -q "^AFTER: bad_tag=0x7b bad_len=3105 bad_kem_dec=-1 valid_short_decode=0 valid_short_kem_dec=-1 valid_long_kem_dec=0 ss_long_ok=1$" || bad "$lbl AFTER mismatch"

    ctrl=$(timeout 20s "$bin" control_kg 2>&1) || { echo "$ctrl"; bad "$lbl control_kg failed"; }
    echo "$lbl: $ctrl"
    echo "$ctrl" | grep -q "^CONTROL_KG: kg0=0 kg1=0$" || bad "$lbl control_kg output mismatch"

    timeout 3s "$bin" hang >"$tmp/hang_$lbl" 2>&1
    rc=$?
    [ "$rc" -eq 124 ] || { cat "$tmp/hang_$lbl"; bad "$lbl hang expected exit 124, got $rc"; }
    echo "ATTACK $ID CTL-3329-2048 ($lbl) CONFIRMED: one malformed 3105-byte TAG_PRIVKEY_SHORT passed to public kem_dec permanently breaks short-key decode/kem_dec and hangs kem_keygen (timeout exit=$rc; unpoisoned 2x kem_keygen control ok)"
done
exit 0
