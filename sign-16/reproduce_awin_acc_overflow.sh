#!/bin/sh
# sign-16-9: Octarine AVX2 ring_mul_Awin_row_avx accumulates RRLWR_K unreduced
# 64-bit products of ntt_avx outputs (in (-2p, 2p)) before a single
# montreduce_acc. At Octarine-512 (K = 5) and Octarine-256 (K = 2), the
# 64-bit accumulator or the montreduce_acc addition acc + m*p wraps signed
# int64_t by +-2^64, shifting the residue by -+(2^32 mod p) != 0.
#   Source: verifies byte-identical arith/pointwise.S and arith/ntt.S across
#   all six AVX2 trees and checks the unreduced accumulation loop and omitted
#   final NTT reduction against Reference_Implementation.
#   Runtime (shipped Makefile flags):
#     1. Octarine-512 honest end-to-end API (Opt vs Ref vs Fixed-Opt control):
#        - pinned honest keygen seed (23796): Opt returns 0 with a broken key
#          pair (0/5 own signatures verify in Opt or Ref); Ref & Fixed-Opt agree
#          and verify 5/5;
#        - pinned honest sign seed (key 0x42, s=1147): Opt returns 0 with a
#          signature rejected by Opt and Ref; Ref & Fixed-Opt accept;
#        - pinned honest verify split (key 0x42, s=33081): identical honest
#          signature accepted by Ref and Fixed-Opt, rejected by Opt.
#     2. Two-way verifier split (Opt=0/Ref=-1 and Ref=0/Opt=-1, with small-z
#        control Opt=0/Ref=0/Fix=0) through unmodified sig_verify at:
#        - Octarine-512 Optimized and Additional (SHAKE);
#        - Octarine-256 Optimized and Additional (SHAKE), proving K=2 also
#          overflows inside montreduce_acc.
#     3. Octarine-128 (K=1) negative control: no overflow, Opt == Ref.
#   NGCC_LONG=1 adds a 200,000-trial honest Octarine-512 (A, y) overflow rate
#   measurement.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-16-9
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2"; exit 77; }
drv="$here/reproduce_awin_acc_overflow.c"
[ -f "$drv" ] || bad "driver missing: $drv"
I=sign-16/Implementations

# 1. Source verification across all six AVX2 trees and reference control
pw0="$I/Optimized_Implementation/Octarine-512/arith/pointwise.S"
nt0="$I/Optimized_Implementation/Octarine-512/arith/ntt.S"
for tr in Optimized Additional; do
    for s in 128 256 512; do
        cmp -s "$pw0" "$I/${tr}_Implementation/Octarine-$s/arith/pointwise.S" || bad "$tr Octarine-$s pointwise.S differs"
        cmp -s "$nt0" "$I/${tr}_Implementation/Octarine-$s/arith/ntt.S" || bad "$tr Octarine-$s ntt.S differs"
    done
done
grep -Fq 'vpaddq ymm2, ymm2, ymm8' "$pw0" &&
grep -Fq 'vpaddq ymm\acc_e, ymm\acc_e, ymm10' "$pw0" &&
grep -Fq 'montreduce_acc 2, 2, 3' "$pw0" || bad "pointwise.S pattern changed"
grep -Fq 'fc[j] = conditional_reduce32(fc[j], prime);' "$I/Reference_Implementation/Octarine-512/arith/poly.c" ||
    bad "reference poly_ntt32 reduction changed"
echo "source: byte-identical pointwise.S and ntt.S across all 6 AVX2 trees; deferred montreduce_acc after K vpaddq terms with (-2p, 2p) NTT outputs"

t=$(mktemp -d) || exit 2
trap 'rm -rf -- "$t"' EXIT HUP INT TERM

# Create shared-library wrapper and fixed pointwise.S control (per-iteration reduction)
cat >"$t/api_wrap.c" <<'EOF'
#include "sign.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
int w_init(const unsigned char *seed, unsigned long long len) { return init_random_number(&drng_algorithm, seed, len); }
int w_keygen(unsigned char *pk, unsigned long long *pkl, unsigned char *sk, unsigned long long *skl) { return sig_keygen(pk, pkl, sk, skl); }
int w_sign(unsigned char *sk, unsigned long long skl, unsigned char *m, unsigned long long ml, unsigned char *sn, unsigned long long *snl) { return sig_sign(sk, skl, m, ml, sn, snl); }
int w_verify(unsigned char *pk, unsigned long long pkl, unsigned char *sn, unsigned long long snl, unsigned char *m, unsigned long long ml) { return sig_verify(pk, pkl, sn, snl, m, ml); }
EOF

cat >"$t/pointwise_fixed.S" <<'EOF'
.intel_syntax noprefix
#include "ntt_avx_macros.inc"
.macro pointwise_raw f, g
    vmovshdup ymm6, ymm\f
    vmovshdup ymm7, ymm\g
    vpmuldq ymm8, ymm\f, ymm\g
    vpmuldq ymm9, ymm6, ymm7
.endm
.macro montreduce_acc out, acc_e, acc_o
    vpmuldq ymm10, ymm\acc_e, ymm1
    vpmuldq ymm11, ymm\acc_o, ymm1
    vpmuldq ymm10, ymm10, ymm0
    vpmuldq ymm11, ymm11, ymm0
    vpaddq ymm\acc_e, ymm\acc_e, ymm10
    vpaddq ymm\acc_o, ymm\acc_o, ymm11
    vmovshdup ymm\acc_e, ymm\acc_e
    vpblendd ymm\out, ymm\acc_e, ymm\acc_o, 0xaa
.endm
.text
.globl ring_mul_Awin_row_avx
.type ring_mul_Awin_row_avx, @function
ring_mul_Awin_row_avx:
    vmovd xmm0, r8d
    vpbroadcastd ymm0, xmm0
    vmovd xmm1, r9d
    vpbroadcastd ymm1, xmm1
    xor eax, eax
.Lrow_block_loop:
    vpxor ymm2, ymm2, ymm2
    mov r10, rsi
    add r10, rax
    mov r11, rdx
    add r11, rax
    mov r8d, ecx
.Lrow_acc_loop:
    vmovdqu ymm4, YMMWORD PTR [r10]
    vmovdqu ymm5, YMMWORD PTR [r11]
    pointwise_raw 4, 5
    montreduce_acc 8, 8, 9
    reduce_low_oct 8, 12, 14
    vpaddd ymm2, ymm2, ymm8
    reduce_low_oct 2, 12, 14
    add r10, 4096
    add r11, 4096
    dec r8d
    jne .Lrow_acc_loop
    vmovdqu YMMWORD PTR [rdi + rax], ymm2
    add rax, 32
    cmp rax, 4096
    jb .Lrow_block_loop
    vzeroupper
    ret
.size ring_mul_Awin_row_avx, .-ring_mul_Awin_row_avx
.section .note.GNU-stack,"",@progbits
EOF

OF='-O3 -mavx2 -mbmi2 -flto -fno-semantic-interposition -funroll-loops -fno-inline-functions-called-once -fomit-frame-pointer -w'
RF='-O3 -w'
C_CORE='arith/fprime.c arith/poly.c arith/ring.c arith/packing.c arith/uniform.c sign_ring.c sign.c crt.c'
S_AVX='arith/ntt.S arith/intt.S arith/pointwise.S arith/poly_avx.S arith/packing_avx.S crt_avx.S'
S_FIX="arith/ntt.S arith/intt.S $t/pointwise_fixed.S arith/poly_avx.S arith/packing_avx.S crt_avx.S"
U_ADD='utils/fips202.c utils/fips202x4.c utils/keccak4x/KeccakP-1600-times4-SIMD256.c utils/drng.c'

# Build shared libs and drivers in parallel
for lvl in 128 256 512; do
    REF="$I/Reference_Implementation/Octarine-$lvl"
    OPT="$I/Optimized_Implementation/Octarine-$lvl"
    ADD="$I/Additional_Implementation/Octarine-$lvl"
    (cd "$REF" && gcc $RF -fPIC -shared -DRRLWR_SECURITY_LEVEL=$lvl -I. -Iarith -Iutils \
        $C_CORE utils/auxfunc.c utils/drng.c "$t/api_wrap.c" -o "$t/libref_$lvl.so") >"$t/b_r$lvl" 2>&1 &
    (cd "$OPT" && gcc $OF -fPIC -shared -DRRLWR_SECURITY_LEVEL=$lvl -I. -Iarith -Iutils \
        $C_CORE $S_AVX utils/auxfunc.c utils/drng.c "$t/api_wrap.c" -o "$t/libopt_$lvl.so") >"$t/b_o$lvl" 2>&1 &
    (cd "$OPT" && gcc $OF -fPIC -shared -DRRLWR_SECURITY_LEVEL=$lvl -I. -Iarith -Iutils \
        $C_CORE $S_FIX utils/auxfunc.c utils/drng.c "$t/api_wrap.c" -o "$t/libfix_$lvl.so") >"$t/b_f$lvl" 2>&1 &
    (cd "$OPT" && gcc $OF -pthread -DRRLWR_SECURITY_LEVEL=$lvl -I. -Iarith -Iutils \
        "$drv" $C_CORE $S_AVX utils/auxfunc.c utils/drng.c -ldl -o "$t/drv_opt_$lvl") >"$t/b_do$lvl" 2>&1 &
    if [ "$lvl" != "128" ]; then
        (cd "$ADD" && gcc $OF -fPIC -shared -DRRLWR_SECURITY_LEVEL=$lvl -I. -Iarith -Iutils -Iutils/keccak4x \
            $C_CORE $S_FIX $U_ADD "$t/api_wrap.c" -o "$t/libaddfix_$lvl.so") >"$t/b_af$lvl" 2>&1 &
        (cd "$ADD" && gcc $OF -pthread -DRRLWR_SECURITY_LEVEL=$lvl -I. -Iarith -Iutils -Iutils/keccak4x \
            "$drv" $C_CORE $S_AVX $U_ADD -ldl -o "$t/drv_add_$lvl") >"$t/b_da$lvl" 2>&1 &
    fi
done
wait

for f in "$t/libref_512.so" "$t/libopt_512.so" "$t/libfix_512.so" "$t/drv_opt_512" "$t/drv_add_512" \
         "$t/libref_256.so" "$t/libfix_256.so" "$t/drv_opt_256" "$t/drv_add_256" \
         "$t/libref_128.so" "$t/libfix_128.so" "$t/drv_opt_128"; do
    [ -f "$f" ] || { cat "$t"/b_*; bad "build failed ($f missing)"; }
done

# 2. Honest Octarine-512 end-to-end failures (keygen, sign, verify split)
"$t/drv_opt_512" honest "$t/libref_512.so" "$t/libopt_512.so" "$t/libfix_512.so" ||
    bad "Octarine-512 honest end-to-end check failed"

# 3. Two-way verifier splits across Octarine-512 (Opt & Add) and Octarine-256 (Opt & Add)
"$t/drv_opt_512" split "$t/libref_512.so" "$t/libfix_512.so" "Octarine-512-OPT" ||
    bad "Octarine-512-OPT verifier split failed"
"$t/drv_add_512" split "$t/libaddfix_512.so" "$t/libaddfix_512.so" "Octarine-512-ADD" ||
    bad "Octarine-512-ADD verifier split failed"
"$t/drv_opt_256" split "$t/libref_256.so" "$t/libfix_256.so" "Octarine-256-OPT" ||
    bad "Octarine-256-OPT verifier split failed"
"$t/drv_add_256" split "$t/libaddfix_256.so" "$t/libaddfix_256.so" "Octarine-256-ADD" ||
    bad "Octarine-256-ADD verifier split failed"

# 4. Negative control: Octarine-128 (K=1)
"$t/drv_opt_128" ctrl128 "$t/libref_128.so" "$t/libfix_128.so" ||
    bad "Octarine-128 negative control failed"

# 5. Optional long run: empirical honest (A, y) overflow rate in Octarine-512
if [ "${NGCC_LONG:-0}" = 1 ]; then
    "$t/drv_opt_512" rate 200000 || bad "honest rate check failed"
fi

echo "ATTACK $ID: ring_mul_Awin_row_avx 64-bit overflow breaks honest Octarine-512 keygen/sign/verify and splits Octarine-512 and Octarine-256 verifiers: CONFIRMED"
exit 0
