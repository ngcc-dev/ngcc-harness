#!/bin/sh
# kem-33-16: With Clang (-O2/-O3; full audit also covers Ref CMake Release -O3
# and Opt -O3 -flto), QUBE's Reed-Solomon compute_z_poly and compute_error_values
# (reed_solomon.c) compile unguarded bitmask idioms into conditional branches
# (dec %ax; js and cmpb $0x0; jne) across all 12 Reference and Optimized trees.
# Representative subset verified by this script:
#   - Static source across all 12 trees (5 Reference + 7 Optimized).
#   - Ref qube-128: Clang -O3 disassembly; standalone Valgrind Memcheck +
#     Callgrind Ir deltas (nerr=0,1,3) at Clang -O2/-O3 vs untainted and
#     GCC -O3 controls; end-to-end crypto_kem_dec at Clang -O3 (Valgrind +
#     Callgrind Ir delta on 1/3 flipped 48-byte RM blocks of v).
#   - On x86_64 AVX2+PCLMULQDQ hosts: Opt qube-1 (-O2/-O3) and qube-3/4/5 (-O3)
#     disassembly; Opt qube-1 standalone Valgrind + Callgrind (Clang -O2/-O3,
#     without -flto) vs untainted, GCC -O3, and Clang -O3 3-line value-barrier
#     controls (taint=0, d1=d3=0).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-33-16
bad() { printf 'FAIL %s: %s\n' "$ID" "$1" >&2; exit 1; }

for t in gcc objdump valgrind; do
    command -v "$t" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$t"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: /usr/include/valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

CL=
for c in ${CLANG:+"$CLANG"} /usr/bin/clang clang-21 clang; do
    if [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -Eq '^(x86_64|amd64)'; then
        CL=$c
        break
    fi
done
[ -n "$CL" ] || { printf 'SKIP %s: x86_64 clang unavailable\n' "$ID"; exit 77; }

# 1. Source verification across all 12 trees (5 Reference + 7 Optimized)
ref_base="$ROOT/kem-33/Implementations/Reference_Implementation"
opt_base="$ROOT/kem-33/Implementations/Optimized_Implementation"

r128_rs="$ref_base/qube-128/src/ref/reed_solomon.c"
for q in 128 192 256 384 512; do
    f="$ref_base/qube-$q/src/ref/reed_solomon.c"
    [ -f "$f" ] || bad "$f missing"
    cmp -s "$r128_rs" "$f" || bad "$f differs from qube-128 reed_solomon.c"
done
for q in 1 3 4 5 6 7 8; do
    f="$opt_base/src/x86/qube-$q/reed_solomon.c"
    [ -f "$f" ] || bad "$f missing"
    grep -Fq 'mask = -((uint16_t)(i - degree - 1) >> 15);' "$f" || bad "$f missing compute_z_poly mask"
    grep -Fq 'mask1 = (uint16_t)(-((int32_t)error[i]) >> 31);' "$f" || bad "$f missing compute_error_values mask1"
    grep -Fq 'mask2 = ~((uint16_t)(-((int32_t)j ^ delta_counter) >> 31));' "$f" || bad "$f missing compute_error_values mask2"
done
grep -Fq 'mask = -((uint16_t)(i - degree - 1) >> 15);' "$r128_rs" || bad "Ref reed_solomon.c missing compute_z_poly mask"
grep -Fq 'mask1 = (uint16_t)(-((int32_t)error[i]) >> 31);' "$r128_rs" || bad "Ref reed_solomon.c missing compute_error_values mask1"
printf 'source: all 5 Reference trees (byte-identical reed_solomon.c) and all 7 Optimized trees (qube-1/3/4/5/6/7/8) contain the compute_z_poly/compute_error_values mask idioms\n'

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-kem33-rs.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

vg_errs() {
    sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$1" | tail -n1
}

# 2. Standalone Ref and Opt RS drivers
cat > "$tmp/rs_ref_drv.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#ifdef USE_VALGRIND
#include <valgrind/memcheck.h>
#endif
#include "parameters.h"
#include "reed_solomon.h"

static uint8_t msg[PARAM_K];
static uint8_t cdw[PARAM_N1];
static uint8_t out[PARAM_K];

__attribute__((noinline))
static void run_rs(void) {
    reed_solomon_decode(out, cdw);
}

int main(int argc, char **argv) {
    int nerr = (argc > 1) ? atoi(argv[1]) : 0;
    int taint = (argc > 2 && strcmp(argv[2], "taint") == 0);
    for (int i = 0; i < PARAM_K; i++) msg[i] = (uint8_t)(0x25 + 7 * i);
    reed_solomon_encode(cdw, msg);
    for (int e = 0; e < nerr && e < PARAM_N1; e++) {
        cdw[e * 3] ^= (uint8_t)(0x55 + e);
    }
#ifdef USE_VALGRIND
    if (taint) VALGRIND_MAKE_MEM_UNDEFINED(cdw, PARAM_N1);
#else
    (void)taint;
#endif
    run_rs();
#ifdef USE_VALGRIND
    VALGRIND_MAKE_MEM_DEFINED(out, PARAM_K);
#endif
    int ok = (memcmp(msg, out, PARAM_K) == 0);
    printf("ref_rs nerr=%d taint=%d ok=%d\n", nerr, taint, ok);
    return ok ? 0 : 1;
}
EOF

cat > "$tmp/rs_opt_drv.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#ifdef USE_VALGRIND
#include <valgrind/memcheck.h>
#endif
#include "parameters.h"
#include "reed_solomon.h"

static uint64_t msg[64];
static uint64_t cdw[64];
static uint64_t out[64];

__attribute__((noinline))
static void run_rs(void) {
    reed_solomon_decode(out, cdw);
}

int main(int argc, char **argv) {
    int nerr = (argc > 1) ? atoi(argv[1]) : 0;
    int taint = (argc > 2 && strcmp(argv[2], "taint") == 0);
    memset(msg, 0, sizeof(msg));
    memset(cdw, 0, sizeof(cdw));
    memset(out, 0, sizeof(out));
    uint8_t *mb = (uint8_t *)msg;
    uint8_t *cb = (uint8_t *)cdw;
    for (int i = 0; i < PARAM_K; i++) mb[i] = (uint8_t)(0x25 + 7 * i);
    reed_solomon_encode(cdw, msg);
    for (int e = 0; e < nerr && e < PARAM_N1; e++) {
        cb[e * 3] ^= (uint8_t)(0x55 + e);
    }
#ifdef USE_VALGRIND
    if (taint) VALGRIND_MAKE_MEM_UNDEFINED(cb, PARAM_N1);
#else
    (void)taint;
#endif
    run_rs();
#ifdef USE_VALGRIND
    VALGRIND_MAKE_MEM_DEFINED(out, PARAM_K);
#endif
    int ok = (memcmp(msg, out, PARAM_K) == 0);
    printf("opt_rs nerr=%d taint=%d ok=%d\n", nerr, taint, ok);
    return ok ? 0 : 1;
}
EOF

measure_ir() {
    bin=$1
    nerr=$2
    tag=$3
    valgrind --tool=callgrind --callgrind-out-file="$tmp/cg_${tag}_${nerr}" \
        --toggle-collect=run_rs "$bin" "$nerr" ctrl >/dev/null 2>&1 ||
        bad "callgrind failed on $bin nerr=$nerr"
    awk '/^summary:/ {print $2}' "$tmp/cg_${tag}_${nerr}"
}

check_disasm_branches() {
    obj=$1
    label=$2
    objdump -d --disassemble=reed_solomon_decode "$obj" > "$tmp/dis_${label}.txt"
    grep -Eq 'cmpb[[:space:]]+\$0x0' "$tmp/dis_${label}.txt" &&
        grep -Eq '\b(jne|je)\b' "$tmp/dis_${label}.txt" ||
        bad "$label disassembly missing cmpb \$0x0 / jne branch"
    grep -Eq '\bjs\b' "$tmp/dis_${label}.txt" ||
        bad "$label disassembly missing js branch (compute_z_poly)"
}

# 3. Reference qube-128 standalone (Clang -O2, Clang -O3 vs GCC -O3 control)
r128="$ref_base/qube-128"
r128_inc="-I$r128/src/common -I$r128/src/ref"
r128_srcs="$r128/src/ref/reed_solomon.c $r128/src/ref/gf.c $r128/src/common/fft.c $r128/src/common/crypto_memset.c"

"$CL" -std=c99 -O3 -g -w $r128_inc -c "$r128/src/ref/reed_solomon.c" -o "$tmp/ref128_rs.o"
check_disasm_branches "$tmp/ref128_rs.o" "ref128_O3"

for opt in -O2 -O3; do
    ot=${opt#-}
    "$CL" -std=c99 "$opt" -g -w -DUSE_VALGRIND $r128_inc "$tmp/rs_ref_drv.c" $r128_srcs -o "$tmp/ref128_cl_${ot}_mc"
    "$CL" -std=c99 "$opt" -g -w $r128_inc "$tmp/rs_ref_drv.c" $r128_srcs -o "$tmp/ref128_cl_${ot}_cg"
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/ref128_cl_${ot}_mc" 3 ctrl >"$tmp/ref128_${ot}_ctrl.log" 2>&1
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/ref128_cl_${ot}_mc" 3 taint >"$tmp/ref128_${ot}_taint.log" 2>&1
    ec=$(vg_errs "$tmp/ref128_${ot}_ctrl.log")
    et=$(vg_errs "$tmp/ref128_${ot}_taint.log")
    ir0=$(measure_ir "$tmp/ref128_cl_${ot}_cg" 0 "ref128_${ot}")
    ir1=$(measure_ir "$tmp/ref128_cl_${ot}_cg" 1 "ref128_${ot}")
    ir3=$(measure_ir "$tmp/ref128_cl_${ot}_cg" 3 "ref128_${ot}")
    d1=$((ir1 - ir0))
    d3=$((ir3 - ir0))
    [ "$ec" -eq 0 ] && [ "$et" -ge 1 ] && [ "$d1" -gt 0 ] && [ "$d3" -gt 0 ] ||
        bad "Ref qube-128 Clang $opt unexpected: ctrl=$ec taint=$et d1=$d1 d3=$d3"
    printf 'Ref qube-128 (%s %s): disasm=js+cmpb/jne, Valgrind ctrl=%s taint=%s, Callgrind Ir d1=+%s d3=+%s\n' \
        "$CL" "$opt" "$ec" "$et" "$d1" "$d3"
done

# GCC -O3 control on Ref qube-128
gcc -std=c99 -O3 -g -w -DUSE_VALGRIND $r128_inc "$tmp/rs_ref_drv.c" $r128_srcs -o "$tmp/ref128_gcc_mc"
gcc -std=c99 -O3 -g -w $r128_inc "$tmp/rs_ref_drv.c" $r128_srcs -o "$tmp/ref128_gcc_cg"
valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/ref128_gcc_mc" 3 taint >"$tmp/ref128_gcc_taint.log" 2>&1
ge=$(vg_errs "$tmp/ref128_gcc_taint.log")
gir0=$(measure_ir "$tmp/ref128_gcc_cg" 0 "ref128_gcc")
gir1=$(measure_ir "$tmp/ref128_gcc_cg" 1 "ref128_gcc")
gir3=$(measure_ir "$tmp/ref128_gcc_cg" 3 "ref128_gcc")
gd1=$((gir1 - gir0))
gd3=$((gir3 - gir0))
[ "$ge" -eq 0 ] && [ "$gd1" -eq 0 ] && [ "$gd3" -eq 0 ] ||
    bad "Ref qube-128 GCC -O3 control unexpected: taint=$ge d1=$gd1 d3=$gd3"
printf 'control Ref qube-128 (gcc -O3): Valgrind taint=%s, Callgrind Ir d1=%s d3=%s\n' "$ge" "$gd1" "$gd3"

# 4. End-to-end Reference qube-128 crypto_kem_dec under Clang -O3 (Valgrind + Callgrind Ir delta on 1/3 flipped RM blocks)
cat > "$tmp/kem_ref_drv.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#ifdef USE_VALGRIND
#include <valgrind/memcheck.h>
#endif
#include "api.h"
#include "drng.h"
#include "parameters.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    int flip_blocks = (argc > 1) ? atoi(argv[1]) : 0;
    int taint = (argc > 2 && strcmp(argv[2], "taint") == 0);
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x13 + 9 * i);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    uint8_t pk[PUBLIC_KEY_BYTES], sk[SECRET_KEY_BYTES], ct[CIPHERTEXT_BYTES];
    uint8_t ss1[SHARED_SECRET_BYTES], ss2[SHARED_SECRET_BYTES];
    if (crypto_kem_keypair(pk, sk) != 0) return 2;
    if (crypto_kem_enc(ct, ss1, pk) != 0) return 3;

    /* Flip flip_blocks complete 48-byte RM(1,7) blocks in v (offset VEC_N_SIZE_BYTES) */
    for (int b = 0; b < flip_blocks; b++) {
        for (int k = 0; k < PARAM_N2 / 8; k++) {
            ct[VEC_N_SIZE_BYTES + b * (PARAM_N2 / 8) + k] ^= 0xff;
        }
    }
#ifdef USE_VALGRIND
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk, SEED_BYTES);
        VALGRIND_MAKE_MEM_UNDEFINED(sk + SEED_BYTES + PUBLIC_KEY_BYTES, SEED_BYTES);
    }
#else
    (void)taint;
#endif
    int rc = crypto_kem_dec(ss2, ct, sk);
#ifdef USE_VALGRIND
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss2, SHARED_SECRET_BYTES);
#endif
    int match = (rc == 0 && memcmp(ss1, ss2, SHARED_SECRET_BYTES) == 0);
    printf("e2e flip_blocks=%d taint=%d rc=%d match=%d\n", flip_blocks, taint, rc, match);
    return (rc == 0) ? 0 : 1;
}
EOF

r128_kem_srcs="$r128/src/common/code.c $r128/src/common/crypto_memset.c $r128/src/common/fft.c \
$r128/src/common/kem.c $r128/src/common/kem_qube.c $r128/src/common/symmetric.c \
$r128/src/ref/gf.c $r128/src/ref/gf2x.c $r128/src/ref/parsing.c $r128/src/ref/qube.c \
$r128/src/ref/reed_muller.c $r128/src/ref/reed_solomon.c $r128/src/ref/vector.c \
$r128/lib/api_pkc/auxfunc.c $r128/lib/api_pkc/drng.c"

"$CL" -std=c99 -O3 -g -w -DUSE_VALGRIND $r128_inc -I"$r128/lib/api_pkc" "$tmp/kem_ref_drv.c" $r128_kem_srcs -o "$tmp/e2e_ref128_mc" -lm
"$CL" -std=c99 -O3 -g -w $r128_inc -I"$r128/lib/api_pkc" "$tmp/kem_ref_drv.c" $r128_kem_srcs -o "$tmp/e2e_ref128_cg" -lm

valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/e2e_ref128_mc" 0 ctrl >"$tmp/e2e_ctrl.log" 2>&1
valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/e2e_ref128_mc" 0 taint >"$tmp/e2e_taint.log" 2>&1
grep -Fq 'e2e flip_blocks=0 taint=0 rc=0 match=1' "$tmp/e2e_ctrl.log" || bad "E2E Ref qube-128 ctrl mismatch"
grep -Fq 'e2e flip_blocks=0 taint=1 rc=0 match=1' "$tmp/e2e_taint.log" || bad "E2E Ref qube-128 taint mismatch"
e2e_c=$(vg_errs "$tmp/e2e_ctrl.log")
[ "$e2e_c" -eq 0 ] || bad "E2E Ref qube-128 untainted control had $e2e_c errors"
grep -Eq 'compute_z_poly \(.*reed_solomon\.c:' "$tmp/e2e_taint.log" ||
    bad "E2E Ref qube-128 missing compute_z_poly Valgrind hit"
grep -Eq 'compute_error_values \(.*reed_solomon\.c:' "$tmp/e2e_taint.log" ||
    bad "E2E Ref qube-128 missing compute_error_values Valgrind hit"

e2e_ir() {
    fb=$1
    valgrind --tool=callgrind --callgrind-out-file="$tmp/cg_e2e_$fb" \
        --toggle-collect=reed_solomon_decode "$tmp/e2e_ref128_cg" "$fb" ctrl >/dev/null 2>&1 ||
        bad "E2E callgrind failed fb=$fb"
    awk '/^summary:/ {print $2}' "$tmp/cg_e2e_$fb"
}
eir0=$(e2e_ir 0)
eir1=$(e2e_ir 1)
eir3=$(e2e_ir 3)
ed1=$((eir1 - eir0))
ed3=$((eir3 - eir0))
[ "$ed1" -gt 0 ] && [ "$ed3" -gt "$ed1" ] ||
    bad "E2E Ref qube-128 reed_solomon_decode Callgrind Ir did not rise: d1=$ed1 d3=$ed3"
printf 'E2E Ref qube-128 crypto_kem_dec (%s -O3): ctrl=%s errors, taint hits compute_z_poly + compute_error_values (match=1), reed_solomon_decode Ir=%s -> +%s (1 RM block) -> +%s (3 RM blocks)\n' \
    "$CL" "$e2e_c" "$eir0" "$ed1" "$ed3"

# 5. Optimized x86 trees (disassembly on qube-1/3/4/5 + standalone Valgrind/Callgrind + value-barrier control on qube-1)
opt_summary="Opt AVX2 checks skipped (CPU lacks x86_64+avx2+pclmulqdq)"
if [ "$(uname -m)" = x86_64 ] && grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw pclmulqdq /proc/cpuinfo 2>/dev/null; then
    FL='-O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -mavx -mbmi -mpclmul'
    FL2='-O2 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -mavx -mbmi -mpclmul'
    q1="$opt_base/src/x86/qube-1"
    "$CL" $FL2 -g -w -I"$q1" -I"$opt_base/src/common" -I"$opt_base/src/x86" \
        -c "$q1/reed_solomon.c" -o "$tmp/opt_q1_o2.o"
    check_disasm_branches "$tmp/opt_q1_o2.o" "opt_q1_O2"
    "$CL" $FL -g -w -I"$q1" -I"$opt_base/src/common" -I"$opt_base/src/x86" \
        -c "$q1/reed_solomon.c" -o "$tmp/opt_q1_o3.o"
    objdump -d --disassemble=reed_solomon_decode "$tmp/opt_q1_o3.o" > "$tmp/dis_opt_q1_o3.txt"
    n_cmpb=$(grep -Ec 'cmpb[[:space:]]+\$0x0' "$tmp/dis_opt_q1_o3.txt" || true)
    [ "$n_cmpb" -ge 2 ] || bad "opt_q1 -O3 disassembly missing both cmpb \$0x0 branches"
    for q in 3 4 5; do
        qd="$opt_base/src/x86/qube-$q"
        "$CL" $FL -g -w -I"$qd" -I"$opt_base/src/common" -I"$opt_base/src/x86" \
            -c "$qd/reed_solomon.c" -o "$tmp/opt_q${q}.o"
        check_disasm_branches "$tmp/opt_q${q}.o" "opt_q${q}"
    done
    printf 'disasm Opt qube-1 (-O2: js+cmpb; -O3: 2x cmpb $0x0/jne) and qube-3/4/5 (-O3: js + 2x cmpb $0x0/jne) confirmed under %s\n' "$CL"

    q1_inc="-I$q1 -I$opt_base/src/common -I$opt_base/src/x86"
    q1_srcs="$q1/reed_solomon.c $opt_base/src/x86/gf.c $opt_base/src/common/fft.c $opt_base/src/common/crypto_memset.c"

    "$CL" $FL2 -g -w -DUSE_VALGRIND $q1_inc "$tmp/rs_opt_drv.c" $q1_srcs -o "$tmp/opt1_cl_o2_mc"
    "$CL" $FL2 -g -w $q1_inc "$tmp/rs_opt_drv.c" $q1_srcs -o "$tmp/opt1_cl_o2_cg"
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/opt1_cl_o2_mc" 3 ctrl >"$tmp/opt1_o2_ctrl.log" 2>&1
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/opt1_cl_o2_mc" 3 taint >"$tmp/opt1_o2_taint.log" 2>&1
    oc2=$(vg_errs "$tmp/opt1_o2_ctrl.log")
    ot2=$(vg_errs "$tmp/opt1_o2_taint.log")
    o2ir0=$(measure_ir "$tmp/opt1_cl_o2_cg" 0 "opt1_cl_o2")
    o2ir1=$(measure_ir "$tmp/opt1_cl_o2_cg" 1 "opt1_cl_o2")
    o2ir3=$(measure_ir "$tmp/opt1_cl_o2_cg" 3 "opt1_cl_o2")
    o2d1=$((o2ir1 - o2ir0))
    o2d3=$((o2ir3 - o2ir0))
    [ "$oc2" -eq 0 ] && [ "$ot2" -ge 1 ] && [ "$o2d1" -gt 0 ] && [ "$o2d3" -gt 0 ] ||
        bad "Opt qube-1 Clang -O2 unexpected: ctrl=$oc2 taint=$ot2 d1=$o2d1 d3=$o2d3"
    printf 'Opt qube-1 (%s -O2 AVX2): Valgrind ctrl=%s taint=%s, Callgrind Ir d1=+%s d3=+%s\n' \
        "$CL" "$oc2" "$ot2" "$o2d1" "$o2d3"

    "$CL" $FL -g -w -DUSE_VALGRIND $q1_inc "$tmp/rs_opt_drv.c" $q1_srcs -o "$tmp/opt1_cl_mc"
    "$CL" $FL -g -w $q1_inc "$tmp/rs_opt_drv.c" $q1_srcs -o "$tmp/opt1_cl_cg"
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/opt1_cl_mc" 3 ctrl >"$tmp/opt1_ctrl.log" 2>&1
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/opt1_cl_mc" 3 taint >"$tmp/opt1_taint.log" 2>&1
    oc=$(vg_errs "$tmp/opt1_ctrl.log")
    ot=$(vg_errs "$tmp/opt1_taint.log")
    oir0=$(measure_ir "$tmp/opt1_cl_cg" 0 "opt1_cl")
    oir1=$(measure_ir "$tmp/opt1_cl_cg" 1 "opt1_cl")
    oir3=$(measure_ir "$tmp/opt1_cl_cg" 3 "opt1_cl")
    od1=$((oir1 - oir0))
    od3=$((oir3 - oir0))
    [ "$oc" -eq 0 ] && [ "$ot" -eq 68 ] && [ "$od1" -gt 0 ] && [ "$od3" -gt "$od1" ] ||
        bad "Opt qube-1 Clang -O3 unexpected: ctrl=$oc taint=$ot d1=$od1 d3=$od3"
    printf 'Opt qube-1 (%s -O3 AVX2): Valgrind ctrl=%s taint=%s, Callgrind Ir d1=+%s d3=+%s\n' \
        "$CL" "$oc" "$ot" "$od1" "$od3"

    # GCC -O3 control on Opt qube-1
    gcc $FL -g -w -DUSE_VALGRIND $q1_inc "$tmp/rs_opt_drv.c" $q1_srcs -o "$tmp/opt1_gcc_mc"
    gcc $FL -g -w $q1_inc "$tmp/rs_opt_drv.c" $q1_srcs -o "$tmp/opt1_gcc_cg"
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/opt1_gcc_mc" 3 taint >"$tmp/opt1_gcc_taint.log" 2>&1
    oge=$(vg_errs "$tmp/opt1_gcc_taint.log")
    og0=$(measure_ir "$tmp/opt1_gcc_cg" 0 "opt1_gcc")
    og1=$(measure_ir "$tmp/opt1_gcc_cg" 1 "opt1_gcc")
    og3=$(measure_ir "$tmp/opt1_gcc_cg" 3 "opt1_gcc")
    [ "$oge" -eq 0 ] && [ "$((og1 - og0))" -eq 0 ] && [ "$((og3 - og0))" -eq 0 ] ||
        bad "Opt qube-1 GCC -O3 control unexpected: taint=$oge d1=$((og1 - og0)) d3=$((og3 - og0))"
    printf 'control Opt qube-1 (gcc -O3 AVX2): Valgrind taint=%s, Callgrind Ir d1=0 d3=0\n' "$oge"

    # 3-line value-barrier fix control on Opt qube-1 under Clang -O3
    cp "$q1/reed_solomon.c" "$tmp/rs_opt1_fixed.c"
    python3 -B - "$tmp/rs_opt1_fixed.c" << 'PYEOF'
import sys
from pathlib import Path

p = Path(sys.argv[1])
s = p.read_text(encoding="utf-8")
repls = [
    (
        "mask = -((uint16_t)(i - degree - 1) >> 15);",
        "mask = -((uint16_t)(i - degree - 1) >> 15); __asm__ volatile(\"\" : \"+r\"(mask));",
    ),
    (
        "mask1 = (uint16_t)(-((int32_t)error[i]) >> 31);",
        "mask1 = (uint16_t)(-((int32_t)error[i]) >> 31); __asm__ volatile(\"\" : \"+r\"(mask1));",
    ),
    (
        "mask2 = ~((uint16_t)(-((int32_t)j ^ delta_counter) >> 31));",
        "mask2 = ~((uint16_t)(-((int32_t)j ^ delta_counter) >> 31)); __asm__ volatile(\"\" : \"+r\"(mask2));",
    ),
]
for old, new in repls:
    assert old in s, f"missing {old!r}"
    s = s.replace(old, new)
p.write_text(s, encoding="utf-8")
PYEOF
    q1_fix_srcs="$tmp/rs_opt1_fixed.c $opt_base/src/x86/gf.c $opt_base/src/common/fft.c $opt_base/src/common/crypto_memset.c"
    "$CL" $FL -g -w -DUSE_VALGRIND $q1_inc "$tmp/rs_opt_drv.c" $q1_fix_srcs -o "$tmp/opt1_fix_mc"
    "$CL" $FL -g -w $q1_inc "$tmp/rs_opt_drv.c" $q1_fix_srcs -o "$tmp/opt1_fix_cg"
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/opt1_fix_mc" 3 taint >"$tmp/opt1_fix_taint.log" 2>&1
    fe=$(vg_errs "$tmp/opt1_fix_taint.log")
    fg0=$(measure_ir "$tmp/opt1_fix_cg" 0 "opt1_fix")
    fg1=$(measure_ir "$tmp/opt1_fix_cg" 1 "opt1_fix")
    fg3=$(measure_ir "$tmp/opt1_fix_cg" 3 "opt1_fix")
    fd1=$((fg1 - fg0))
    fd3=$((fg3 - fg0))
    [ "$fe" -eq 0 ] && [ "$fd1" -eq 0 ] && [ "$fd3" -eq 0 ] ||
        bad "Opt qube-1 value-barrier control unexpected: taint=$fe d1=$fd1 d3=$fd3"
    printf 'control Opt qube-1 (%s -O3 + value barriers): Valgrind taint=%s, Callgrind Ir d1=%s d3=%s\n' \
        "$CL" "$fe" "$fd1" "$fd3"
    opt_summary="Opt qube-1/3/4/5 disasm + Opt qube-1 standalone ($CL -O2/-O3 vs gcc -O3 and $CL -O3 value-barrier controls clean)"
fi

printf 'CONFIRMED %s: 12-tree source audit passed; Ref qube-128 standalone (%s -O2/-O3 vs untainted and gcc -O3 controls clean) and E2E crypto_kem_dec (%s -O3, Ir +%s/+%s) confirm secret-dependent branches in compute_z_poly/compute_error_values; %s\n' \
    "$ID" "$CL" "$CL" "$ed1" "$ed3" "$opt_summary"
exit 0
