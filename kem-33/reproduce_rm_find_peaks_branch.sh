#!/bin/sh
# kem-33-13: GCC at the submitted CMake flags compiles the optimized QUBE
# Reed-Muller find_peaks mask loop (src/x86/qube-*/reed_muller.c:225-229) into
# conditional jumps on bits 4-6 of every decoded symbol during decapsulation
# (src/common/kem.c:223 -> src/x86/qube-*/qube.c:265 -> src/common/code.c:52).
# Checks: cited source lines across all seven optimized parameter trees
# (qube-1/3/4/5 built by CMake plus unbuilt qube-6/7/8); disassembly
# (vptest + sete + test + je/jne), Valgrind memcheck across all 256 byte values
# (hitting find_peaks at reed_muller.c:228) and inside full crypto_kem_dec, and
# Callgrind Ir deltas per block (-13/-11/-8 for values 2/3/4) on qube-1 (and
# qube-3/4/5/6/7/8 plus -flto with NGCC_LONG=1); controls: reference qube-128,
# GCC -O2, 1-line __asm__("" : "+r"(message_mask)) value-barrier fix, and
# x86_64 Clang build if present.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-33-13
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

opt=kem-33/Implementations/Optimized_Implementation
ref=kem-33/Implementations/Reference_Implementation
grep -Fq 'result = qube_pke_decrypt((uint64_t *)m_prime, dk_pke, &c_kem_t.c_pke);' "$opt/src/common/kem.c" || bad "kem.c:223 differs"
grep -Fq 'reed_muller_decode(tmp, em);' "$opt/src/common/code.c" || bad "code.c:52 differs"
for q in 1 3 4 5 6 7 8; do
    qd=$opt/src/x86/qube-$q
    [ -d "$qd" ] || bad "$qd missing"
    grep -Fq 'code_decode(m, tmp2);' "$qd/qube.c" || bad "$qd/qube.c:265 differs"
    grep -Fq 'int message_mask = (-(int16_t)(_mm256_testz_si256(bitmap, bitmap) == 0)) >> 15;' "$qd/reed_muller.c" &&
        grep -Fq 'message ^= message_mask & (message ^ (unsigned)i << 4);' "$qd/reed_muller.c" ||
        bad "$qd/reed_muller.c:225-229 differs"
done
echo "source: all seven optimized QUBE trees (qube-1/3/4/5/6/7/8) share the find_peaks loop (reed_muller.c:225-229)"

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

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-kem33-rm-branch.XXXXXX") || exit 2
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
#include "api.h"
#include "drng.h"
#include "parameters.h"
#include "symmetric.h"

DRNG_ctx drng_algorithm;

int main(void) {
    uint8_t seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(i + 1);
    prng_init(seed, NULL, sizeof(seed), 0);

    unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES], ss1[CRYPTO_BYTES], ss2[CRYPTO_BYTES];
    if (crypto_kem_keypair(pk, sk) != 0) return 2;
    if (crypto_kem_enc(ct, ss1, pk) != 0) return 3;
    VALGRIND_MAKE_MEM_UNDEFINED(sk + PUBLIC_KEY_BYTES, SEED_BYTES);
    int rc = crypto_kem_dec(ss2, ct, sk);
    VALGRIND_MAKE_MEM_DEFINED(ss2, CRYPTO_BYTES);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    int eq = (rc == 0 && memcmp(ss1, ss2, CRYPTO_BYTES) == 0);
    printf("crypto_kem_dec ss_equal=%d\n", eq);
    return eq ? 0 : 1;
}
EOF

FL='-O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -mavx -mbmi -mpclmul'
QUBES="1"
[ "${NGCC_LONG:-0}" = 1 ] && QUBES="1 3 4 5 6 7 8"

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

for q in $QUBES; do
    qd=$opt/src/x86/qube-$q
    inc="-I$qd -I$opt/src/common -I$opt/src/x86"
    n1=$(awk '$1 == "#define" && $2 == "PARAM_N1" {print $3; exit}' "$qd/parameters.h" | tr -d '\r')
    [ -n "$n1" ] && [ "$n1" -gt 0 ] || bad "qube-$q failed to parse PARAM_N1"

    # 1. Disassembly check
    gcc $FL -w $inc -c "$qd/reed_muller.c" -o "$tmp/q${q}.o" || bad "qube-$q obj compile failed"
    objdump -d --disassemble=reed_muller_decode "$tmp/q${q}.o" >"$tmp/dis_${q}.txt"
    grep -q 'vptest' "$tmp/dis_${q}.txt" &&
        grep -q 'sete' "$tmp/dis_${q}.txt" &&
        awk '/test[[:space:]]+%/ {t=1; next} t && /(je|jne)[[:space:]]+/ {c++; t=0; next} {t=0} END {exit (c>=3 ? 0 : 1)}' "$tmp/dis_${q}.txt" ||
        bad "qube-$q GCC -O3 disassembly missing expected vptest/sete/test/je|jne branches"

    # 2. Memcheck across all 256 byte values (submitted CMake flags without and with -flto)
    gcc $FL -g -w -DUSE_VALGRIND $inc "$tmp/rm_drv.c" "$qd/reed_muller.c" -o "$tmp/mc_${q}" || bad "qube-$q mc build failed"
    valgrind --tool=memcheck --error-limit=no "$tmp/mc_${q}" >"$tmp/mc_${q}.log" 2>&1 ||
        { cat "$tmp/mc_${q}.log"; bad "qube-$q memcheck run failed"; }
    grep -Fq "ok PARAM_N1=$n1" "$tmp/mc_${q}.log" || bad "qube-$q decode mismatch"
    errs=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/mc_${q}.log" | tail -n1)
    [ "$errs" -gt 0 ] || bad "qube-$q memcheck reported 0 errors"
    grep -Eq 'find_peaks \(.*reed_muller\.c:228\)' "$tmp/mc_${q}.log" || bad "qube-$q memcheck did not hit find_peaks (reed_muller.c:228)"

    gcc $FL -flto -g -w -DUSE_VALGRIND $inc "$tmp/rm_drv.c" "$qd/reed_muller.c" -o "$tmp/mc_lto_${q}" || bad "qube-$q lto build failed"
    valgrind --tool=memcheck --error-limit=no "$tmp/mc_lto_${q}" >"$tmp/mc_lto_${q}.log" 2>&1 ||
        { cat "$tmp/mc_lto_${q}.log"; bad "qube-$q lto memcheck run failed"; }
    lto_errs=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/mc_lto_${q}.log" | tail -n1)
    [ "$lto_errs" -gt 0 ] || bad "qube-$q lto memcheck reported 0 errors"
    grep -Eq 'find_peaks \(.*reed_muller\.c:228\)' "$tmp/mc_lto_${q}.log" || bad "qube-$q lto memcheck did not hit find_peaks (reed_muller.c:228)"

    # 3. Callgrind Ir delta per block
    gcc $FL -g -w $inc "$tmp/rm_drv.c" "$qd/reed_muller.c" -o "$tmp/cg_${q}" || bad "qube-$q cg build failed"
    deltas=$(measure_ir "$tmp/cg_${q}" "$n1")
    echo "$deltas" | grep -Fq ' 2:-13 3:-11 4:-8 ' || bad "qube-$q unexpected Ir deltas:$deltas"
    echo "qube-$q optimized (GCC -O3): disasm=vptest+sete+test+jcc(>=3), memcheck=$errs errors (-flto=$lto_errs, find_peaks reed_muller.c:228), callgrind Ir/block deltas:$deltas"
done

# 4. Full crypto_kem_dec end-to-end check on qube-1 (and qube-3/4/5 with NGCC_LONG=1)
KEM_QUBES="1"
[ "${NGCC_LONG:-0}" = 1 ] && KEM_QUBES="1 3 4 5"
for q in $KEM_QUBES; do
    qd=$opt/src/x86/qube-$q
    gcc $FL -Wno-incompatible-pointer-types -D_GNU_SOURCE -g -w \
        -I"$qd" -I"$opt/src/common" -I"$opt/src/x86" -I"$opt/lib/fips202" \
        -I"$opt/lib/api_pkc" -I"$opt/lib/bitpolymul_x86" -I"$opt/benchmark" \
        "$tmp/kem_drv.c" "$opt"/src/common/*.c "$opt"/src/x86/*.c "$qd"/*.c \
        "$opt"/lib/api_pkc/*.c "$opt"/lib/bitpolymul_x86/*.c "$opt/lib/fips202/fips202.c" \
        -o "$tmp/kem_${q}" || bad "qube-$q full crypto_kem_dec build failed"
    valgrind --tool=memcheck --error-limit=no "$tmp/kem_${q}" >"$tmp/kem_${q}.log" 2>&1 ||
        { cat "$tmp/kem_${q}.log"; bad "qube-$q full crypto_kem_dec failed"; }
    grep -Fq 'crypto_kem_dec ss_equal=1' "$tmp/kem_${q}.log" &&
        grep -Eq 'find_peaks \(.*reed_muller\.c:228\)' "$tmp/kem_${q}.log" ||
        bad "qube-$q full crypto_kem_dec did not hit find_peaks (reed_muller.c:228)"
    echo "qube-$q full crypto_kem_dec (GCC -O3): ss_equal=1, Valgrind hits find_peaks (reed_muller.c:228)"
done

# 5. Controls on qube-1 / reference qube-128
q1=$opt/src/x86/qube-1
inc1="-I$q1 -I$opt/src/common -I$opt/src/x86"

# Reference qube-128 control
r128=$ref/qube-128
gcc -std=c99 -O3 -g -w -DUSE_VALGRIND -I"$r128/src/common" -I"$r128/src/ref" \
    "$tmp/rm_drv.c" "$r128/src/ref/reed_muller.c" -o "$tmp/ref128_mc" || bad "ref qube-128 control build failed"
valgrind --tool=memcheck --error-limit=no "$tmp/ref128_mc" >"$tmp/ref128.log" 2>&1 || bad "ref qube-128 control failed"
ref_e=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/ref128.log" | tail -n1)
[ "$ref_e" -eq 0 ] || bad "reference qube-128 control had $ref_e errors"
echo "control reference qube-128 (GCC -O3): memcheck=$ref_e errors"

# GCC -O2 control
gcc -O2 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -mavx -mbmi -mpclmul -g -w -DUSE_VALGRIND \
    $inc1 "$tmp/rm_drv.c" "$q1/reed_muller.c" -o "$tmp/o2_mc" || bad "GCC -O2 control build failed"
valgrind --tool=memcheck --error-limit=no "$tmp/o2_mc" >"$tmp/o2.log" 2>&1 || bad "GCC -O2 control failed"
o2_e=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/o2.log" | tail -n1)
[ "$o2_e" -eq 0 ] || bad "GCC -O2 control had $o2_e errors"
echo "control optimized qube-1 (GCC -O2): memcheck=$o2_e errors"

# 1-line value-barrier fix control
cp "$q1/reed_muller.c" "$tmp/rm_fixed.c"
awk '{print} /int message_mask = \(-\(int16_t\)\(_mm256_testz_si256/ {print "        __asm__(\"\" : \"+r\"(message_mask));"}' "$tmp/rm_fixed.c" >"$tmp/rm_fixed2.c"
mv "$tmp/rm_fixed2.c" "$tmp/rm_fixed.c"
gcc $FL -g -w -DUSE_VALGRIND $inc1 "$tmp/rm_drv.c" "$tmp/rm_fixed.c" -o "$tmp/fix_mc" || bad "patched control build failed"
valgrind --tool=memcheck --error-limit=no "$tmp/fix_mc" >"$tmp/fix.log" 2>&1 || bad "patched control failed"
fix_e=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/fix.log" | tail -n1)
[ "$fix_e" -eq 0 ] || bad "patched control had $fix_e errors"
gcc $FL -g -w $inc1 "$tmp/rm_drv.c" "$tmp/rm_fixed.c" -o "$tmp/fix_cg" || bad "patched cg build failed"
fix_d=$(measure_ir "$tmp/fix_cg" 34)
echo "$fix_d" | grep -Fq ' 0:0 1:0 2:0 3:0 4:0 5:0 6:0 7:0' || bad "patched control Ir not constant:$fix_d"
echo "control optimized qube-1 (GCC -O3 + value barrier): memcheck=$fix_e errors, callgrind Ir/block deltas:$fix_d"

# x86_64 Clang control
if [ -n "$CL" ]; then
    "$CL" $FL -g -w -DUSE_VALGRIND $inc1 "$tmp/rm_drv.c" "$q1/reed_muller.c" -o "$tmp/cl_mc" || bad "Clang control build failed"
    valgrind --tool=memcheck --error-limit=no "$tmp/cl_mc" >"$tmp/cl.log" 2>&1 || bad "Clang control failed"
    cl_e=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$tmp/cl.log" | tail -n1)
    [ "$cl_e" -eq 0 ] || bad "Clang control had $cl_e errors"
    "$CL" $FL -g -w $inc1 "$tmp/rm_drv.c" "$q1/reed_muller.c" -o "$tmp/cl_cg" || bad "Clang cg build failed"
    cl_d=$(measure_ir "$tmp/cl_cg" 34)
    echo "$cl_d" | grep -Fq ' 0:0 1:0 2:0 3:0 4:0 5:0 6:0 7:0' || bad "Clang control Ir not constant:$cl_d"
    echo "control optimized qube-1 ($CL -O3): memcheck=$cl_e errors, callgrind Ir/block deltas:$cl_d"
fi

echo "ATTACK $ID QUBE optimized CONFIRMED: GCC -O3 emits secret-dependent branches in Reed-Muller find_peaks (reed_muller.c:228) with -13/-11/-8 Ir/block variation on bits 4-6; reference, GCC -O2, Clang and value-barrier controls have 0 errors and constant Ir"
exit 0
