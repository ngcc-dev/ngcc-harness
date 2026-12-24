#!/bin/sh
# kem-37-9: GCC at the submitted -O3 AVX2 flags compiles the optimized
# Reed-Muller find_peaks mask loop (src/opt/reed_muller.c:186-190) into
# conditional jumps on bits 4-6 of every decoded symbol.
# Checks: cited source lines in all four optimized trees (128/256/384/512);
# disassembly (vptest + sete + test + je/jne), Valgrind memcheck across all
# 256 byte values (hitting find_peaks at reed_muller.c:189) and inside full
# kem_dec, and Callgrind Ir deltas per block across bits 4-6 values 0..7 on
# TriQ-KEM-128 (and 256/384/512 with NGCC_LONG=1); controls: reference build,
# GCC -O2 build, 1-line __asm__("" : "+r"(message_mask)) value-barrier fix,
# and x86_64 Clang build if present.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-37-9
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

opt=kem-37/Implementations/Optimized_Implementation
ref=kem-37/Implementations/Reference_Implementation
for L in 128 256 384 512; do
    d=$opt/TriQ-KEM-$L
    [ -d "$d" ] || bad "$d missing"
    grep -Fq 'result = triq_pke_decrypt((uint64_t *)m_prime, dk_pke, &c_kem_t.c_pke);' "$d/src/common/kem.c" || bad "$d kem.c:192 differs"
    grep -Fq 'code_decode(m, tmp2);' "$d/src/opt/triq_pke.c" || bad "$d triq_pke.c:241 differs"
    grep -Fq 'reed_muller_decode(tmp, em);' "$d/src/common/code.c" || bad "$d code.c:52 differs"
    grep -Fq 'int message_mask = (-(int16_t)(_mm256_testz_si256(bitmap, bitmap) == 0)) >> 15;' "$d/src/opt/reed_muller.c" &&
        grep -Fq 'message ^= message_mask & (message ^ (unsigned)i << 4);' "$d/src/opt/reed_muller.c" ||
        bad "$d reed_muller.c:186-190 differs"
done
echo "source: all four optimized TriQ-KEM trees (128/256/384/512) share the find_peaks loop (src/opt/reed_muller.c:186-190)"

for t in gcc objdump valgrind; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t unavailable"; exit 77; }
done
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $ID: optimized tree is x86-64 only"; exit 77 ;; esac
for f in avx2 bmi1 pclmulqdq; do
    grep -qw "$f" /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks $f"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { echo "SKIP $ID: /usr/include/valgrind/memcheck.h unavailable"; exit 77; }

CL=
for c in clang-21 /usr/bin/clang clang; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
        CL=$c
        break
    fi
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-kem37-rm-branch.XXXXXX") || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

cat > "$tmp/rm_drv.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef USE_VALGRIND
#include <valgrind/memcheck.h>
#endif
#include "parameters.h"
#include "reed_muller.h"

#ifdef VEC_N1N2_256_SIZE_64
#define CDW_WORDS (VEC_N1N2_256_SIZE_64 + 8)
#else
#define CDW_WORDS (VEC_N1N2_SIZE_64 + 8)
#endif

static uint64_t msg[VEC_N1_SIZE_64 + 8];
static uint64_t out[VEC_N1_SIZE_64 + 8];
static uint64_t cdw[CDW_WORDS];

__attribute__((noinline))
static void run_decode(void) {
    reed_muller_decode(out, cdw);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "sym") == 0) {
        int hi = argc > 2 ? atoi(argv[2]) : 0;
        memset(msg, 0, sizeof(msg));
        memset(msg, (hi & 7) << 4, PARAM_N1);
        memset(cdw, 0, sizeof(cdw));
        reed_muller_encode(cdw, msg);
        run_decode();
        if (memcmp(msg, out, PARAM_N1) != 0) return 2;
        return 0;
    }
    for (int b = 0; b < 256; b++) {
        memset(msg, 0, sizeof(msg));
        memset(msg, b, PARAM_N1);
        memset(cdw, 0, sizeof(cdw));
        reed_muller_encode(cdw, msg);
#ifdef USE_VALGRIND
        VALGRIND_MAKE_MEM_UNDEFINED(cdw, VEC_N1N2_SIZE_BYTES);
#endif
        run_decode();
#ifdef USE_VALGRIND
        VALGRIND_MAKE_MEM_DEFINED(out, VEC_N1_SIZE_BYTES);
#endif
        if (memcmp(msg, out, PARAM_N1) != 0) return 2;
    }
    printf("ok PARAM_N1=%d\n", PARAM_N1);
    return 0;
}
EOF

cat > "$tmp/kem_drv.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "api.h"
#include "drng.h"
#include "parameters.h"

DRNG_ctx drng_algorithm;

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 1);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;
    unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES], ss1[CRYPTO_BYTES], ss2[CRYPTO_BYTES];
    unsigned long long a = 0, b = 0, c = 0, d = 0, e = 0;
    if (kem_keygen(pk, &a, sk, &b) != 0) return 3;
    if (kem_enc(pk, a, ss1, &c, ct, &d) != 0) return 4;
    VALGRIND_MAKE_MEM_UNDEFINED(sk + PUBLIC_KEY_BYTES, SEED_BYTES);
    int rc = kem_dec(sk, b, ct, d, ss2, &e);
    VALGRIND_MAKE_MEM_DEFINED(ss2, CRYPTO_BYTES);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    int eq = (rc == 0 && memcmp(ss1, ss2, CRYPTO_BYTES) == 0);
    printf("kem_dec ss_equal=%d\n", eq);
    return eq ? 0 : 1;
}
EOF

FL='-std=c99 -O3 -mavx -mavx2 -mbmi -mpclmul'
LEVELS="128"
[ "${NGCC_LONG:-0}" = 1 ] && LEVELS="128 256 384 512"

measure_ir() { # bin n1
    bin=$1 n1=$2
    base=
    deltas=""
    for hi in 0 1 2 3 4 5 6 7; do
        valgrind --tool=callgrind --callgrind-out-file="$tmp/cg_out_$hi" --toggle-collect=run_decode "$bin" sym "$hi" >/dev/null 2>&1 ||
            bad "callgrind failed on $bin hi=$hi"
        ir=$(awk '/^summary:/ {print $2}' "$tmp/cg_out_$hi")
        [ -n "$ir" ] || bad "callgrind missing summary for $bin hi=$hi"
        [ -z "$base" ] && base=$ir
        diff_total=$((ir - base))
        per_blk=$((diff_total / n1))
        deltas="$deltas $hi:$per_blk"
    done
    echo "$deltas"
}

for L in $LEVELS; do
    d=$opt/TriQ-KEM-$L
    inc="-I$d/src/common -I$d/src/common/triq-$L -I$d/src/opt -I$d/src/opt/triq-$L"
    n1=$(awk '$1 == "#define" && $2 == "PARAM_N1" {print $3; exit}' "$d/src/opt/triq-$L/parameters.h" | tr -d '\r')
    [ -n "$n1" ] && [ "$n1" -gt 0 ] || bad "TriQ-KEM-$L failed to parse PARAM_N1"

    # 1. Disassembly check
    gcc $FL -w $inc -c "$d/src/opt/reed_muller.c" -o "$tmp/opt_${L}.o" || bad "TriQ-KEM-$L obj compile failed"
    objdump -d --disassemble=reed_muller_decode "$tmp/opt_${L}.o" >"$tmp/dis_${L}.txt"
    grep -q 'vptest' "$tmp/dis_${L}.txt" &&
        grep -q 'sete' "$tmp/dis_${L}.txt" &&
        awk '/test[[:space:]]+%/ {t=1; next} t && /(je|jne)[[:space:]]+/ {c++; t=0; next} {t=0} END {exit (c>=3 ? 0 : 1)}' "$tmp/dis_${L}.txt" ||
        bad "TriQ-KEM-$L GCC -O3 disassembly missing expected vptest/sete/test/je|jne branches"

    # 2. Memcheck across all 256 byte values
    gcc $FL -g -w -DUSE_VALGRIND $inc "$tmp/rm_drv.c" "$d/src/opt/reed_muller.c" -o "$tmp/mc_${L}" || bad "TriQ-KEM-$L mc build failed"
    valgrind --tool=memcheck --error-limit=no "$tmp/mc_${L}" >"$tmp/mc_${L}.log" 2>&1 ||
        { cat "$tmp/mc_${L}.log"; bad "TriQ-KEM-$L memcheck run failed"; }
    grep -Fq "ok PARAM_N1=$n1" "$tmp/mc_${L}.log" || bad "TriQ-KEM-$L decode mismatch"
    errs=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/mc_${L}.log" | tail -n1)
    [ "$errs" -gt 0 ] || bad "TriQ-KEM-$L memcheck reported 0 errors"
    grep -Eq 'find_peaks \(.*reed_muller\.c:189\)' "$tmp/mc_${L}.log" || bad "TriQ-KEM-$L memcheck did not hit find_peaks (reed_muller.c:189)"

    # 3. Callgrind Ir delta per block
    gcc $FL -g -w $inc "$tmp/rm_drv.c" "$d/src/opt/reed_muller.c" -o "$tmp/cg_${L}" || bad "TriQ-KEM-$L cg build failed"
    deltas=$(measure_ir "$tmp/cg_${L}" "$n1")
    if [ "$L" = 128 ]; then
        echo "$deltas" | grep -Fq ' 2:-13 3:-11 4:-8 ' || bad "TriQ-KEM-$L unexpected Ir deltas:$deltas"
    else
        echo "$deltas" | grep -Fq ' 2:-10 3:-7 4:-5 ' || bad "TriQ-KEM-$L unexpected Ir deltas:$deltas"
    fi
    echo "TriQ-KEM-$L optimized (GCC -O3): disasm=vptest+sete+test+jcc(>=3), memcheck=$errs errors (find_peaks reed_muller.c:189), callgrind Ir/block deltas:$deltas"
done

# 4. Full kem_dec end-to-end check on TriQ-KEM-128
d128=$opt/TriQ-KEM-128
gcc $FL -g -w -I"$d128" -I"$d128/src/opt/triq-128" -I"$d128/src/opt" -I"$d128/src/common" -I"$d128/src/common/triq-128" \
    "$tmp/kem_drv.c" "$d128/KEM_AlgorithmInstance.c" "$d128/drng.c" "$d128/auxfunc.c" \
    "$d128/src/common/code.c" "$d128/src/common/crypto_memset.c" "$d128/src/common/fft.c" \
    "$d128/src/common/kem.c" "$d128/src/common/symmetric.c" "$d128/src/opt/gf.c" \
    "$d128/src/opt/triq-128/gf2x.c" "$d128/src/opt/triq_pke.c" "$d128/src/opt/parsing.c" \
    "$d128/src/opt/reed_muller.c" "$d128/src/opt/triq-128/reed_solomon.c" "$d128/src/opt/vector.c" \
    -o "$tmp/kem128" || bad "TriQ-KEM-128 full kem_dec build failed"
valgrind --tool=memcheck --error-limit=no "$tmp/kem128" >"$tmp/kem128.log" 2>&1 ||
    { cat "$tmp/kem128.log"; bad "TriQ-KEM-128 full kem_dec failed"; }
grep -Fq 'kem_dec ss_equal=1' "$tmp/kem128.log" &&
    grep -Eq 'find_peaks \(.*reed_muller\.c:189\)' "$tmp/kem128.log" ||
    bad "TriQ-KEM-128 full kem_dec did not hit find_peaks (reed_muller.c:189)"
echo "TriQ-KEM-128 full kem_dec (GCC -O3): ss_equal=1, Valgrind hits find_peaks (reed_muller.c:189)"

# 5. Controls on TriQ-KEM-128: Reference, GCC -O2, 1-line value-barrier fix, and x86_64 Clang
inc128="-I$d128/src/common -I$d128/src/common/triq-128 -I$d128/src/opt -I$d128/src/opt/triq-128"

# Reference control
r128=$ref/TriQ-KEM-128
gcc -std=c99 -O3 -g -w -DUSE_VALGRIND -I"$r128/src/common" -I"$r128/src/common/triq-128" -I"$r128/src/ref" -I"$r128/src/ref/triq-128" \
    "$tmp/rm_drv.c" "$r128/src/ref/reed_muller.c" -o "$tmp/ref128_mc" || bad "ref control build failed"
valgrind --tool=memcheck --error-limit=no "$tmp/ref128_mc" >"$tmp/ref128.log" 2>&1 || bad "ref control failed"
ref_e=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/ref128.log" | tail -n1)
[ "$ref_e" -eq 0 ] || bad "reference control had $ref_e errors"
echo "control reference TriQ-KEM-128 (GCC -O3): memcheck=$ref_e errors"

# GCC -O2 control (-fno-strict-aliasing avoids separate strict-aliasing UB on (uint16_t*)&tmp at reed_muller.c:231)
gcc -std=c99 -O2 -fno-strict-aliasing -g -mavx -mavx2 -mbmi -mpclmul -w -DUSE_VALGRIND $inc128 "$tmp/rm_drv.c" "$d128/src/opt/reed_muller.c" -o "$tmp/o2_mc" || bad "GCC -O2 control build failed"
valgrind --tool=memcheck --error-limit=no "$tmp/o2_mc" >"$tmp/o2.log" 2>&1 || bad "GCC -O2 control failed"
o2_e=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/o2.log" | tail -n1)
[ "$o2_e" -eq 0 ] || bad "GCC -O2 control had $o2_e errors"
echo "control optimized TriQ-KEM-128 (GCC -O2): memcheck=$o2_e errors"

# 1-line value-barrier fix control
cp "$d128/src/opt/reed_muller.c" "$tmp/rm_fixed.c"
awk '{print} /int message_mask = \(-\(int16_t\)\(_mm256_testz_si256/ {print "        __asm__(\"\" : \"+r\"(message_mask));"}' "$tmp/rm_fixed.c" >"$tmp/rm_fixed2.c"
mv "$tmp/rm_fixed2.c" "$tmp/rm_fixed.c"
gcc $FL -g -w -DUSE_VALGRIND $inc128 "$tmp/rm_drv.c" "$tmp/rm_fixed.c" -o "$tmp/fix_mc" || bad "patched control build failed"
valgrind --tool=memcheck --error-limit=no "$tmp/fix_mc" >"$tmp/fix.log" 2>&1 || bad "patched control failed"
fix_e=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/fix.log" | tail -n1)
[ "$fix_e" -eq 0 ] || bad "patched control had $fix_e errors"
gcc $FL -g -w $inc128 "$tmp/rm_drv.c" "$tmp/rm_fixed.c" -o "$tmp/fix_cg" || bad "patched cg build failed"
fix_d=$(measure_ir "$tmp/fix_cg" 42)
echo "$fix_d" | grep -Fq ' 0:0 1:0 2:0 3:0 4:0 5:0 6:0 7:0' || bad "patched control Ir not constant:$fix_d"
echo "control optimized TriQ-KEM-128 (GCC -O3 + value barrier): memcheck=$fix_e errors, callgrind Ir/block deltas:$fix_d"

# x86_64 Clang control
if [ -n "$CL" ]; then
    "$CL" $FL -g -w -DUSE_VALGRIND $inc128 "$tmp/rm_drv.c" "$d128/src/opt/reed_muller.c" -o "$tmp/cl_mc" || bad "Clang control build failed"
    valgrind --tool=memcheck --error-limit=no "$tmp/cl_mc" >"$tmp/cl.log" 2>&1 || bad "Clang control failed"
    cl_e=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/cl.log" | tail -n1)
    [ "$cl_e" -eq 0 ] || bad "Clang control had $cl_e errors"
    "$CL" $FL -g -w $inc128 "$tmp/rm_drv.c" "$d128/src/opt/reed_muller.c" -o "$tmp/cl_cg" || bad "Clang cg build failed"
    cl_d=$(measure_ir "$tmp/cl_cg" 42)
    echo "$cl_d" | grep -Fq ' 0:0 1:0 2:0 3:0 4:0 5:0 6:0 7:0' || bad "Clang control Ir not constant:$cl_d"
    echo "control optimized TriQ-KEM-128 ($CL -O3): memcheck=$cl_e errors, callgrind Ir/block deltas:$cl_d"
fi

echo "ATTACK $ID TriQ-KEM optimized CONFIRMED: GCC -O3 emits secret-dependent branches in Reed-Muller find_peaks (reed_muller.c:189) with instruction-count variation on bits 4-6; reference, GCC -O2, Clang and value-barrier controls have 0 errors and constant Ir"
exit 0
