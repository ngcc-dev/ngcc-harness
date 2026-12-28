#!/bin/sh
# sign-01-17: AVX2 and NEON signing norm checks in poly_emulate_z (pspm.c:108-111)
# and poly_emulate_w0_cs2 (pspm.c:303-304 Set I; :441-444 Sets II-III), plus
# per-polynomial short-circuits in sign.c:118-132, abort mid-polynomial on
# secret-dependent blocks across Sets I-III under both -DUSE_ICCS and -DUSE_SHA3
# and GCC/Clang, contradicting sign-01-spec.pdf §9 (physical p. 49) and regressing
# from branchless poly_chknorm (poly.c:316-336). Reference and AArch64 lack these
# functions and use branchless poly_chknorm.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
IMPL="$ROOT/sign-01/Implementations/Implementations"
ID="sign-01-17"

bad() { printf 'FAIL %s: %s\n' "$ID" "$1" >&2; exit 1; }
skip() { printf 'SKIP %s: %s\n' "$ID" "$1"; exit 77; }

for tool in gcc valgrind objdump; do
    command -v "$tool" >/dev/null 2>&1 || skip "$tool unavailable"
done
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 ||
    skip "valgrind/memcheck.h unavailable"
grep -qw avx2 /proc/cpuinfo 2>/dev/null || skip "CPU lacks AVX2"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. Source verification across all 12 trees (3 AVX2, 3 NEON, 3 Ref, 3 AArch64).
avx1="$IMPL/Optimized_Implementation/avx2/Aigis-Sig+-I"
neon1="$IMPL/Additional_Implementation/neon/Aigis-Sig+-I"
for s in I II III; do
    ad="$IMPL/Optimized_Implementation/avx2/Aigis-Sig+-$s"
    nd="$IMPL/Additional_Implementation/neon/Aigis-Sig+-$s"
    rd="$IMPL/Reference_Implementation/Aigis-Sig+-$s"
    a64="$IMPL/Additional_Implementation/aarch64/Aigis-Sig+-$s"
    [ -f "$ad/pspm.c" ] && [ -f "$nd/pspm.c" ] && [ -f "$rd/pspm.c" ] && [ -f "$a64/pspm.c" ] ||
        bad "missing Aigis-Sig+-$s sources"
    cmp -s "$avx1/pspm.c" "$ad/pspm.c" || bad "AVX2 Aigis-Sig+-$s pspm.c differs from Set I"
    cmp -s "$avx1/sign.c" "$ad/sign.c" || bad "AVX2 Aigis-Sig+-$s sign.c differs from Set I"
    cmp -s "$neon1/pspm.c" "$nd/pspm.c" || bad "NEON Aigis-Sig+-$s pspm.c differs from Set I"
    cmp -s "$avx1/sign.c" "$nd/sign.c" || bad "NEON Aigis-Sig+-$s sign.c differs from AVX2"
    grep -Fq 'poly_emulate_z' "$rd/pspm.c" && bad "Reference Aigis-Sig+-$s unexpectedly defines poly_emulate_z"
    grep -Fq 'poly_emulate_z' "$a64/pspm.c" && bad "AArch64 Aigis-Sig+-$s unexpectedly defines poly_emulate_z"
done

diff_lines=$(diff -u "$avx1/pspm.c" "$neon1/pspm.c" | grep -E '^[+-][^+-]' | wc -l)
[ "$diff_lines" -eq 2 ] || bad "unexpected diff between AVX2 and NEON pspm.c ($diff_lines lines)"
grep -Fq '#include "neon_compat.h"' "$neon1/pspm.c" || bad "NEON pspm.c missing neon_compat.h include"

grep -Fq 'if (check_norm(f0, GAMMA1 - BETA1)) return 1;' "$avx1/pspm.c" ||
    bad "poly_emulate_z early return not found in pspm.c"
grep -Fq 'if (check_norm(s256, GAMMA2 - BETA2 - ETA1)) return 1;' "$avx1/pspm.c" ||
    bad "Set I poly_emulate_w0_cs2 early return not found in pspm.c"
grep -Fq 'if (check_norm(f0, GAMMA2 - BETA2 - ETA1)) return 1;' "$avx1/pspm.c" ||
    bad "Set II/III poly_emulate_w0_cs2 early return not found in pspm.c"
grep -Fq 'uint32_t res = 0;' "$avx1/pspm.c" || bad "unused res = 0 not found in pspm.c"
grep -Fq 'if (poly_emulate_z(&z.vec[i],&y.vec[i], &c, s1_table[i]))' "$avx1/sign.c" ||
    bad "per-poly short-circuit not found in sign.c"
grep -Fq 'r = _mm256_or_si256(r, b);' "$avx1/poly.c" ||
    bad "branchless poly_chknorm not found in poly.c"

spec_note="spec=not-checked"
if command -v pdftotext >/dev/null 2>&1 && [ -f "$ROOT/sign-01/sign-01-spec.pdf" ]; then
    if pdftotext -f 49 -l 49 -layout "$ROOT/sign-01/sign-01-spec.pdf" - 2>/dev/null |
       grep -Fq 'follow a constant-time design paradigm'; then
        spec_note="spec=p49-ct-claim-verified"
    else
        bad "sign-01-spec.pdf p.49 CT claim missing"
    fi
fi
echo "source: 3/3 AVX2 and 3/3 NEON trees share early-return poly_emulate_z/poly_emulate_w0_cs2 and sign.c short-circuits; 6/6 Ref/AArch64 unaffected ($spec_note)"

# Locate native x86-64 Clang if available (skip cross-compilers).
CLANG_BIN=""
printf 'int main(void){return 0;}\n' > "$tmp/probe.c"
for cand in "${CLANG:-}" /usr/bin/clang clang clang-21 clang-20 clang-19 clang-18; do
    [ -n "$cand" ] || continue
    command -v "$cand" >/dev/null 2>&1 || continue
    if "$cand" -O3 -march=x86-64 -mavx2 -mbmi2 -mpopcnt -mno-avx512f -o "$tmp/probe" "$tmp/probe.c" >/dev/null 2>&1 &&
       "$tmp/probe" >/dev/null 2>&1; then
        CLANG_BIN="$cand"
        break
    fi
done
echo "compilers: gcc=$(gcc --version | head -n1); clang=${CLANG_BIN:-unavailable}"

# 2. Standalone driver for Valgrind Memcheck and Callgrind.
cat <<'EOF' > "$tmp/drv_standalone.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "poly.h"
#include "pspm.h"

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "taint-z";
    ALIGN(32) poly r, y, w0, c;
    ALIGN(32) uint8_t s1_table[PARAM_N * 3];
    ALIGN(32) s2Word s2_table[PARAM_N * 3];
    int i, ret = 0;

    memset(&r, 0, sizeof r);
    memset(&y, 0, sizeof y);
    memset(&w0, 0, sizeof w0);
    memset(&c, 0, sizeof c);
    memset(s1_table, 0, sizeof s1_table);
    memset(s2_table, 0, sizeof s2_table);

    for (i = 0; i < PARAM_C; i++)
        c.coeffs[i * 7] = (i & 1) ? -1 : 1;

    for (i = 0; i < PARAM_N; i++) {
        y.coeffs[i] = (i & 7) - 3;
        w0.coeffs[i] = (i & 15) - 7;
    }

    if (strcmp(mode, "clean") == 0) {
        ret |= poly_chknorm(&y, GAMMA1 - BETA1);
        ret |= poly_emulate_z(&r, &y, &c, s1_table);
        ret |= poly_emulate_w0_cs2(&r, &w0, &c, s2_table);
        printf("clean ret=%d\n", ret);
        return ret == 0 ? 0 : 1;
    }
    if (strcmp(mode, "taint-chknorm") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(&y, sizeof y);
        ret = poly_chknorm(&y, GAMMA1 - BETA1);
        VALGRIND_MAKE_MEM_DEFINED(&ret, sizeof ret);
        printf("taint-chknorm ret=%d\n", ret);
        return ret == 0 ? 0 : 1;
    }
    if (strcmp(mode, "taint-z") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(&y, sizeof y);
        VALGRIND_MAKE_MEM_UNDEFINED(s1_table, sizeof s1_table);
        ret = poly_emulate_z(&r, &y, &c, s1_table);
        VALGRIND_MAKE_MEM_DEFINED(&ret, sizeof ret);
        printf("taint-z ret=%d\n", ret);
        return ret == 0 ? 0 : 1;
    }
    if (strcmp(mode, "taint-w0") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(&w0, sizeof w0);
        VALGRIND_MAKE_MEM_UNDEFINED(s2_table, sizeof s2_table);
        ret = poly_emulate_w0_cs2(&r, &w0, &c, s2_table);
        VALGRIND_MAKE_MEM_DEFINED(&ret, sizeof ret);
        printf("taint-w0 ret=%d\n", ret);
        return ret == 0 ? 0 : 1;
    }
    if (strcmp(mode, "check-fail") == 0) {
        y.coeffs[0] = GAMMA1 - BETA1 + 5;
        w0.coeffs[511] = GAMMA2 - BETA2 - ETA1 + 5;
        int rz = poly_emulate_z(&r, &y, &c, s1_table);
        int rw = poly_emulate_w0_cs2(&r, &w0, &c, s2_table);
        printf("check-fail rz=%d rw=%d\n", rz ? 1 : 0, rw ? 1 : 0);
        return (rz != 0 && rw != 0) ? 0 : 1;
    }
    if (strncmp(mode, "cg-", 3) == 0) {
        int idx = (argc > 2) ? atoi(argv[2]) : 0;
        int iters = 1000;
        volatile int sink = 0;
        if (strcmp(mode, "cg-chknorm") == 0) {
            y.coeffs[idx] = GAMMA1 - BETA1 + 5;
            for (i = 0; i < iters; i++)
                sink ^= poly_chknorm(&y, GAMMA1 - BETA1);
        } else if (strcmp(mode, "cg-z") == 0) {
            y.coeffs[idx] = GAMMA1 - BETA1 + 5;
            for (i = 0; i < iters; i++)
                sink ^= poly_emulate_z(&r, &y, &c, s1_table);
        } else if (strcmp(mode, "cg-w0") == 0) {
            w0.coeffs[idx] = GAMMA2 - BETA2 - ETA1 + 5;
            for (i = 0; i < iters; i++)
                sink ^= poly_emulate_w0_cs2(&r, &w0, &c, s2_table);
        } else {
            return 2;
        }
        printf("%s idx=%d sink=%d\n", mode, idx, (int)sink);
        return 0;
    }
    return 2;
}
EOF

# 3. End-to-end msig_sign driver (Set I AVX2 -DUSE_ICCS; taint only s1/s2/t0).
cat <<'EOF' > "$tmp/drv_e2e.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "sign.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    int do_taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    uint8_t seed[48];
    uint8_t pk[PK_SIZE_PACKED + 64];
    uint8_t sk[SK_SIZE_PACKED + 64];
    uint8_t sig[SIG_MAX_SIZE_PACKED + 64];
    uint8_t msg[32] = "sign-01-17 e2e norm-check test!";
    int32_t smlen = 0;
    size_t pub_prefix = 2 * SEEDBYTES + CRHBYTES;
    size_t sec_len = PARAM_L * POLETA1_SIZE_PACKED + PARAM_K * POLETA2_SIZE_PACKED
                   + PARAM_K * POLT0_SIZE_PACKED;

    memset(seed, 0x37, sizeof seed);
    memset(pk, 0, sizeof pk);
    memset(sk, 0, sizeof sk);
    memset(sig, 0, sizeof sig);

    init_random_number(&drng_algorithm, seed, sizeof seed);
    if (msig_keygen(pk, sk) != 0)
        return 2;

    if (do_taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + pub_prefix, sec_len);
    }

    if (msig_sign(sk, msg, (int32_t)sizeof msg, sig, &smlen) != 0)
        return 3;

    VALGRIND_MAKE_MEM_DEFINED(sig, (size_t)smlen);
    VALGRIND_MAKE_MEM_DEFINED(&smlen, sizeof smlen);
    int v = msig_verf(pk, sig, smlen, msg, (int32_t)sizeof msg);
    printf("e2e mode=%s smlen=%d verf=%d\n", do_taint ? "taint" : "clean", (int)smlen, v);
    return v == 0 ? 0 : 4;
}
EOF

# 4. Patched branchless copy of pspm.c (accumulate check_norm masks with |=).
python3 -B - "$avx1/pspm.c" "$tmp/pspm_patched.c" <<'PY'
import sys
src = open(sys.argv[1], encoding="utf-8").read()
old_z = (
    "        if (check_norm(f0, GAMMA1 - BETA1)) return 1;\n"
    "        if (check_norm(f1, GAMMA1 - BETA1)) return 1;\n"
    "        if (check_norm(f2, GAMMA1 - BETA1)) return 1;\n"
    "        if (check_norm(f3, GAMMA1 - BETA1)) return 1;"
)
new_z = (
    "        res |= check_norm(f0, GAMMA1 - BETA1);\n"
    "        res |= check_norm(f1, GAMMA1 - BETA1);\n"
    "        res |= check_norm(f2, GAMMA1 - BETA1);\n"
    "        res |= check_norm(f3, GAMMA1 - BETA1);"
)
old_w1 = (
    "        if (check_norm(s256, GAMMA2 - BETA2 - ETA1)) return 1;\n"
    "        if (check_norm(w256, GAMMA2 - BETA2 - ETA1)) return 1;"
)
new_w1 = (
    "        res |= check_norm(s256, GAMMA2 - BETA2 - ETA1);\n"
    "        res |= check_norm(w256, GAMMA2 - BETA2 - ETA1);"
)
old_w2 = (
    "        if (check_norm(f0, GAMMA2 - BETA2 - ETA1)) return 1;\n"
    "        if (check_norm(f1, GAMMA2 - BETA2 - ETA1)) return 1;\n"
    "        if (check_norm(f2, GAMMA2 - BETA2 - ETA1)) return 1;\n"
    "        if (check_norm(f3, GAMMA2 - BETA2 - ETA1)) return 1;"
)
new_w2 = (
    "        res |= check_norm(f0, GAMMA2 - BETA2 - ETA1);\n"
    "        res |= check_norm(f1, GAMMA2 - BETA2 - ETA1);\n"
    "        res |= check_norm(f2, GAMMA2 - BETA2 - ETA1);\n"
    "        res |= check_norm(f3, GAMMA2 - BETA2 - ETA1);"
)
assert old_z in src and old_w1 in src and old_w2 in src
src = src.replace(old_z, new_z, 1).replace(old_w1, new_w1, 1).replace(old_w2, new_w2, 1)
marker = "int poly_emulate_w0_cs2(poly *r, const poly *w0, const poly *c, const uint8_t s2_table[PARAM_N * 3])"
idx = src.index(marker)
head, tail = src[:idx], src[idx:]
head = head.replace("    return 0;\n}\n\nint emulate_ct", "    return res != 0;\n}\n\nint emulate_ct", 1)
head = head.replace("    return 0;\n}\n\n#else", "    return res != 0;\n}\n\n#else", 1)
tail = tail.replace("__m256i g0,g1,g2,g3;", "__m256i g0,g1,g2,g3;\n    uint32_t res = 0;", 1)
tail = tail.replace("    return 0;\n}\n\n#endif", "    return res != 0;\n}\n\n#endif", 1)
out = head + tail
assert out.count("return res != 0;") == 3
open(sys.argv[2], "w", encoding="utf-8").write(out)
PY

vg_err_count() {
    awk '/ERROR SUMMARY:/ { gsub(/,/, "", $4); print $4; exit }' "$1"
}

cg_ir_count() {
    awk '/I   refs:/ { gsub(/,/, "", $4); print $4; exit }' "$1"
}

check_disasm() {
    obj="$1"; setnum="$2"; tag="$3"
    [ -f "$obj" ] || bad "$tag object build failed"
    objdump -d "$obj" > "$obj.asm"
    z_jne=$(awk '/<poly_emulate_z>:/,/^$/' "$obj.asm" | grep -Ec '(vpmovmskb|vtestps|vptest|call.*check_norm)')
    w_jne=$(awk '/<poly_emulate_w0_cs2>:/,/^$/' "$obj.asm" | grep -Ec '(vpmovmskb|vtestps|vptest|call.*check_norm)')
    z_br=$(awk '/<poly_emulate_z>:/,/^$/' "$obj.asm" | grep -Ec '\b(jne|je)\b')
    w_br=$(awk '/<poly_emulate_w0_cs2>:/,/^$/' "$obj.asm" | grep -Ec '\b(jne|je)\b')
    exp_w=4
    [ "$setnum" -eq 1 ] && exp_w=2
    [ "$z_jne" -ge 4 ] && [ "$z_br" -ge 4 ] || bad "$tag poly_emulate_z missing mid-loop norm branches (masks=$z_jne br=$z_br)"
    [ "$w_jne" -ge "$exp_w" ] && [ "$w_br" -ge "$exp_w" ] || bad "$tag poly_emulate_w0_cs2 missing mid-loop norm branches (masks=$w_jne br=$w_br)"
    echo "disasm $tag: poly_emulate_z(checks=$z_jne,br=$z_br) poly_emulate_w0_cs2(checks=$w_jne,br=$w_br)"
}

SHIPPED_CFLAGS="-O3 -march=native -mtune=native -fomit-frame-pointer -mpopcnt -Wno-incompatible-pointer-types -g -w"
VG_CFLAGS="-O3 -march=x86-64 -mavx2 -mbmi2 -mpopcnt -mno-avx512f -fomit-frame-pointer -Wno-incompatible-pointer-types -g -w"

# 5. Parallel builds: all disasm objects, standalone binaries (Sets I-III GCC/Clang), patched controls, and E2E Set I.
for pair in "I 1" "II 2" "III 3"; do
    set -- $pair
    s=$1; p=$2
    d="$IMPL/Optimized_Implementation/avx2/Aigis-Sig+-$s"
    for macro in USE_ICCS USE_SHA3; do
        gcc $SHIPPED_CFLAGS -DPARAMS=$p -D$macro -I"$d" -c "$d/pspm.c" -o "$tmp/pspm_${s}_${macro}_gcc.o" &
    done
    gcc $VG_CFLAGS -DPARAMS=$p -DUSE_ICCS -I"$d" "$tmp/drv_standalone.c" \
        "$d/pspm.c" "$d/poly.c" "$d/ntt.c" "$d/fips202.c" "$d/hashkdf.c" "$d/auxfunc.c" "$d/drng.c" \
        -o "$tmp/st_${s}_USE_ICCS_gcc" &
    if [ "$p" -eq 1 ]; then
        gcc $VG_CFLAGS -DPARAMS=1 -DUSE_SHA3 -I"$d" -I"$d/keccak4x" "$tmp/drv_standalone.c" \
            "$d/pspm.c" "$d/poly.c" "$d/ntt.c" "$d/fips202.c" "$d/fips202x4.c" \
            "$d/keccak4x/KeccakP-1600-times4-SIMD256.c" "$d/hashkdf.c" "$d/auxfunc.c" "$d/drng.c" \
            -o "$tmp/st_I_USE_SHA3_gcc" &
        gcc $VG_CFLAGS -DPARAMS=1 -DUSE_ICCS -I"$d" -I"$d/keccak4x" \
            "$tmp/drv_e2e.c" "$d/sign.c" "$d/polyvec.c" "$d/packing.c" "$d/poly.c" \
            "$d/ntt.c" "$d/fips202.c" "$d/hashkdf.c" "$d/pspm.c" "$d/fips202x4.c" \
            "$d/keccak4x/KeccakP-1600-times4-SIMD256.c" "$d/auxfunc.c" \
            "$d/SIG_AlgorithmInstance.c" "$d/drng.c" "$d/sample.c" "$d/rng.c" \
            -o "$tmp/e2e_set1" &
    fi
    if [ "$p" -le 2 ]; then
        gcc $VG_CFLAGS -DPARAMS=$p -DUSE_ICCS -I"$d" "$tmp/drv_standalone.c" \
            "$tmp/pspm_patched.c" "$d/poly.c" "$d/ntt.c" "$d/fips202.c" "$d/hashkdf.c" "$d/auxfunc.c" "$d/drng.c" \
            -o "$tmp/pat_${s}_gcc" &
    fi
    if [ -n "$CLANG_BIN" ]; then
        "$CLANG_BIN" $SHIPPED_CFLAGS -DPARAMS=$p -DUSE_ICCS -I"$d" -c "$d/pspm.c" -o "$tmp/pspm_${s}_clang.o" &
        "$CLANG_BIN" $VG_CFLAGS -DPARAMS=$p -DUSE_ICCS -I"$d" "$tmp/drv_standalone.c" \
            "$d/pspm.c" "$d/poly.c" "$d/ntt.c" "$d/fips202.c" "$d/hashkdf.c" "$d/auxfunc.c" "$d/drng.c" \
            -o "$tmp/st_${s}_clang" &
    fi
done
wait

# Verify disasm across all sets, macros, and compilers.
for pair in "I 1" "II 2" "III 3"; do
    set -- $pair
    s=$1; p=$2
    check_disasm "$tmp/pspm_${s}_USE_ICCS_gcc.o" "$p" "Set-$s/gcc/USE_ICCS"
    check_disasm "$tmp/pspm_${s}_USE_SHA3_gcc.o" "$p" "Set-$s/gcc/USE_SHA3"
    if [ -n "$CLANG_BIN" ]; then
        check_disasm "$tmp/pspm_${s}_clang.o" "$p" "Set-$s/clang/USE_ICCS"
    fi
done

# 6. Parallel Valgrind Memcheck + Callgrind + E2E runs.
run_vg() {
    tag="$1"; bin="$2"; arg="$3"
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$bin" "$arg" >"$tmp/out_$tag" 2>"$tmp/vg_$tag"
}

for tag_bin in \
    "I_ICCS_gcc:$tmp/st_I_USE_ICCS_gcc" \
    "I_SHA3_gcc:$tmp/st_I_USE_SHA3_gcc" \
    "II_ICCS_gcc:$tmp/st_II_USE_ICCS_gcc" \
    "III_ICCS_gcc:$tmp/st_III_USE_ICCS_gcc"; do
    tag=${tag_bin%%:*}; bin=${tag_bin#*:}
    [ -x "$bin" ] || bad "$tag build failed"
    run_vg "${tag}_clean" "$bin" clean &
    run_vg "${tag}_chk" "$bin" taint-chknorm &
    run_vg "${tag}_z" "$bin" taint-z &
    run_vg "${tag}_w0" "$bin" taint-w0 &
done
if [ -n "$CLANG_BIN" ]; then
    for s in I II III; do
        bin="$tmp/st_${s}_clang"
        [ -x "$bin" ] || bad "Set-$s clang build failed"
        run_vg "${s}_cl_chk" "$bin" taint-chknorm &
        run_vg "${s}_cl_z" "$bin" taint-z &
        run_vg "${s}_cl_w0" "$bin" taint-w0 &
    done
fi
for s in I II; do
    [ -x "$tmp/pat_${s}_gcc" ] || bad "patched Set-$s build failed"
    "$tmp/pat_${s}_gcc" check-fail >/dev/null || bad "Set-$s patched check-fail failed"
    run_vg "pat_${s}_z" "$tmp/pat_${s}_gcc" taint-z &
    run_vg "pat_${s}_w0" "$tmp/pat_${s}_gcc" taint-w0 &
done
[ -x "$tmp/e2e_set1" ] || bad "e2e Set-I build failed"
run_vg "e2e_clean" "$tmp/e2e_set1" clean &
run_vg "e2e_taint" "$tmp/e2e_set1" taint &

for s in I II; do
    bin="$tmp/st_${s}_USE_ICCS_gcc"
    for fn in chknorm z w0; do
        valgrind --tool=callgrind --callgrind-out-file="$tmp/cg_${s}_${fn}_0.out" "$bin" "cg-$fn" 0 >/dev/null 2>"$tmp/cg_${s}_${fn}_0.err" &
        valgrind --tool=callgrind --callgrind-out-file="$tmp/cg_${s}_${fn}_1.out" "$bin" "cg-$fn" 511 >/dev/null 2>"$tmp/cg_${s}_${fn}_1.err" &
    done
done
wait

# 7. Assert every Valgrind Memcheck, patched, Callgrind, and E2E result.
for tag in I_ICCS_gcc I_SHA3_gcc II_ICCS_gcc III_ICCS_gcc; do
    ec=$(vg_err_count "$tmp/vg_${tag}_clean")
    en=$(vg_err_count "$tmp/vg_${tag}_chk")
    ez=$(vg_err_count "$tmp/vg_${tag}_z")
    ew=$(vg_err_count "$tmp/vg_${tag}_w0")
    [ "$ec" -eq 0 ] && [ "$en" -eq 0 ] && [ "$ez" -eq 64 ] && [ "$ew" -eq 64 ] ||
        bad "$tag unexpected Memcheck counts: clean=$ec chknorm=$en z=$ez w0=$ew"
    echo "memcheck $tag: clean=$ec poly_chknorm=$en poly_emulate_z=$ez poly_emulate_w0_cs2=$ew"
done
if [ -n "$CLANG_BIN" ]; then
    for s in I II III; do
        en=$(vg_err_count "$tmp/vg_${s}_cl_chk")
        ez=$(vg_err_count "$tmp/vg_${s}_cl_z")
        ew=$(vg_err_count "$tmp/vg_${s}_cl_w0")
        [ "$en" -eq 0 ] && [ "$ez" -eq 64 ] && [ "$ew" -eq 64 ] ||
            bad "Set-$s clang unexpected Memcheck counts: chknorm=$en z=$ez w0=$ew"
        echo "memcheck Set-${s}_clang_USE_ICCS: poly_chknorm=$en poly_emulate_z=$ez poly_emulate_w0_cs2=$ew"
    done
fi
for s in I II; do
    pz=$(vg_err_count "$tmp/vg_pat_${s}_z")
    pw=$(vg_err_count "$tmp/vg_pat_${s}_w0")
    [ "$pz" -eq 0 ] && [ "$pw" -eq 0 ] || bad "patched Set-$s had z=$pz w0=$pw errors"
    echo "patched Set-$s/gcc: taint-z=$pz taint-w0=$pw check-fail=ok"
done
for s in I II; do
    for fn in chknorm z w0; do
        ir0=$(cg_ir_count "$tmp/cg_${s}_${fn}_0.err")
        ir1=$(cg_ir_count "$tmp/cg_${s}_${fn}_1.err")
        eval "d_${fn}=$((ir1 - ir0))"
    done
    abs_chk=$d_chknorm
    [ "$abs_chk" -lt 0 ] && abs_chk=$((-abs_chk))
    [ "$abs_chk" -le 150 ] || bad "Set-$s Callgrind poly_chknorm delta too large ($d_chknorm Ir)"
    [ "$d_z" -ge 700000 ] || bad "Set-$s Callgrind poly_emulate_z delta too small ($d_z Ir)"
    [ "$d_w0" -ge 700000 ] || bad "Set-$s Callgrind poly_emulate_w0_cs2 delta too small ($d_w0 Ir)"
    eval "d_z_${s}=$d_z; d_w0_${s}=$d_w0"
    echo "callgrind Set-$s/gcc (1000 calls, idx 0 vs 511): poly_chknorm=${d_chknorm}Ir poly_emulate_z=+${d_z}Ir poly_emulate_w0_cs2=+${d_w0}Ir"
done

grep -Fq 'verf=0' "$tmp/out_e2e_clean" || bad "E2E clean sign/verify failed"
grep -Fq 'verf=0' "$tmp/out_e2e_taint" || bad "E2E tainted sign/verify failed"
e2e_c=$(vg_err_count "$tmp/vg_e2e_clean")
e2e_t=$(vg_err_count "$tmp/vg_e2e_taint")
[ "$e2e_c" -eq 0 ] || bad "E2E clean control had $e2e_c errors"
[ "$e2e_t" -gt 0 ] || bad "E2E tainted msig_sign reported 0 Memcheck errors"
grep -Fq 'poly_emulate_z' "$tmp/vg_e2e_taint" || bad "E2E Memcheck did not hit poly_emulate_z"
grep -Fq 'poly_emulate_w0_cs2' "$tmp/vg_e2e_taint" || bad "E2E Memcheck did not hit poly_emulate_w0_cs2"
echo "e2e Set-I/gcc/USE_ICCS (only s1|s2|t0 tainted): clean=$e2e_c taint=$e2e_t (hit poly_emulate_z and poly_emulate_w0_cs2, signature verified)"

echo "CONFIRMED $ID: AVX2 runtime (Sets I-III -DUSE_ICCS + Set I -DUSE_SHA3, GCC${CLANG_BIN:+ + Sets I-III -DUSE_ICCS Clang}) and source-identical NEON (not run on ARM) poly_emulate_z/poly_emulate_w0_cs2 abort mid-polynomial on secret-dependent blocks (64/64 Memcheck hits vs 0 for poly_chknorm and Sets I-II OR-accumulated control; Callgrind Set I +${d_z_I}/+${d_w0_I} Ir, Set II +${d_z_II}/+${d_w0_II} Ir over 1000 calls; Set I E2E msig_sign clean=$e2e_c taint=$e2e_t)"
exit 0
