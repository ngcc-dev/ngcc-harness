#!/bin/sh
# kem-38-13: Field inversion indexes gf_inv_table (gf_math.c:101; 866/1714/3418 B
# >= 14/27/54 cache lines, lower bounds as an unaligned table can span one extra
# line) on every decapsulation, and gf_vec_mat_mul skips zero scalars
# (gf_math.c:126) on decapsulations passing initial RS decode, across all 6
# Reference and Optimized trees (Ref/Opt src/ and include/ are byte-identical at
# each level; gf_math.c has 2 unique hashes across 6 trees: 128/256 uint32_t vs
# 512 uint64_t). Representative standalone witness: 6-tree source checks, GCC
# -O3 -funroll-all-loops table sizes/disassembly/0-div check (vs non-shipped GCC
# -Os) across 128/256/512, GCC -O2 isolated Valgrind across 128/256/512,
# optional Clang -O3 isolated UVW-KEM-128, and GCC -O2 full UVW-KEM-128 honest
# (rc=0) kem_dec reaching all 3 gf_inv call sites and gf_vec_mat_mul vs 0
# untainted controls.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-38-13
bad() { printf 'FAIL %s: %s\n' "$ID" "$1" >&2; exit 1; }

for t in gcc nm objdump valgrind; do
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

# 1. Source verification across all 6 trees
for L in 128 256 512; do
    ref="$ROOT/kem-38/Implementations/Reference_Implementation/UVW-KEM-$L"
    opt="$ROOT/kem-38/Implementations/Optimized_Implementation/UVW-KEM-$L"
    diff -rq "$ref/src" "$opt/src" >/dev/null 2>&1 || bad "UVW-KEM-$L Ref/Opt src/ differ"
    diff -rq "$ref/include" "$opt/include" >/dev/null 2>&1 || bad "UVW-KEM-$L Ref/Opt include/ differ"
    if diff -q "$ref/CMakeLists.txt" "$opt/CMakeLists.txt" >/dev/null 2>&1; then
        bad "UVW-KEM-$L Ref/Opt CMakeLists.txt unexpectedly identical"
    fi
    l101=$(sed -n '101p' "$ref/src/gf_math.c" | tr -d '\r')
    l126=$(sed -n '126p' "$ref/src/gf_math.c" | tr -d '\r')
    printf '%s\n' "$l101" | grep -Fq 'return gf_inv_table[a];' || bad "UVW-KEM-$L gf_math.c:101 differs"
    printf '%s\n' "$l126" | grep -Fq 'if (scalar == 0) continue;' || bad "UVW-KEM-$L gf_math.c:126 differs"
done
ref128_gf="$ROOT/kem-38/Implementations/Reference_Implementation/UVW-KEM-128/src/gf_math.c"
ref256_gf="$ROOT/kem-38/Implementations/Reference_Implementation/UVW-KEM-256/src/gf_math.c"
ref512_gf="$ROOT/kem-38/Implementations/Reference_Implementation/UVW-KEM-512/src/gf_math.c"
cmp -s "$ref128_gf" "$ref256_gf" || bad "UVW-KEM-128 and -256 gf_math.c unexpectedly differ"
if cmp -s "$ref128_gf" "$ref512_gf"; then
    bad "UVW-KEM-128 and -512 gf_math.c unexpectedly identical"
fi
grep -Fq 'uint32_t accum[n];' "$ref128_gf" || bad "UVW-KEM-128/256 gf_math.c missing uint32_t accum"
grep -Fq 'uint64_t accum[n];' "$ref512_gf" || bad "UVW-KEM-512 gf_math.c missing uint64_t accum"
printf 'source: all 6 trees have gf_math.c:101 (gf_inv_table[a]) and :126 (if (scalar == 0) continue;); Ref/Opt src/ and include/ byte-identical at each level (2 unique gf_math.c hashes across 6 trees: 128/256 uint32_t vs 512 uint64_t) while CMakeLists.txt differs\n'

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-kem38-gfinv.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

# 2. Isolated Valgrind driver + nm table size + objdump checks across all 3 levels
cat > "$tmp/iso_drv.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "gf_math.h"

int main(int argc, char **argv) {
    int mode = (argc > 1) ? atoi(argv[1]) : 0; /* 0=ctrl, 1=inv_taint, 2=vmm_taint */
    volatile gf_elem_t a = 7;
    if (mode == 1) {
        gf_elem_t s = a;
        VALGRIND_MAKE_MEM_UNDEFINED(&s, sizeof(s));
        gf_elem_t inv = gf_inv(s);
        VALGRIND_MAKE_MEM_DEFINED(&inv, sizeof(inv));
        printf("inv=%u\n", (unsigned)inv);
        return 0;
    }
    gf_elem_t vec[64], mat[64 * 8], out[8];
    for (int i = 0; i < 64; i++) vec[i] = (gf_elem_t)((i * 13 + 1) % UVW_Q);
    for (int i = 0; i < 64 * 8; i++) mat[i] = (gf_elem_t)((i * 7 + 3) % UVW_Q);
    if (mode == 2) {
        VALGRIND_MAKE_MEM_UNDEFINED(vec, sizeof(vec));
    }
    gf_elem_t inv0 = gf_inv(a);
    gf_vec_mat_mul(out, vec, mat, 64, 8);
    VALGRIND_MAKE_MEM_DEFINED(out, sizeof(out));
    printf("ok inv=%u out0=%u\n", (unsigned)inv0, (unsigned)out[0]);
    return 0;
}
EOF

vg_errs() {
    sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$1" | tail -n1
}

for spec in "128:866:14" "256:1714:27" "512:3418:54"; do
    L=${spec%%:*}
    rest=${spec#*:}
    exp_sz=${rest%%:*}
    exp_cl=${rest#*:}
    d="$ROOT/kem-38/Implementations/Reference_Implementation/UVW-KEM-$L"

    # Table size & disassembly under shipped GCC -O3 -funroll-all-loops
    gcc -std=c99 -O3 -funroll-all-loops -g -w -I"$d/include" -c "$d/src/gf_math.c" -o "$tmp/gf_$L.o"
    gcc -std=c99 -O3 -funroll-all-loops -g -w -I"$d/include" -c "$d/src/uvw_constants.c" -o "$tmp/const_$L.o"
    sz_hex=$(nm -S "$tmp/const_$L.o" | awk '$4 == "gf_inv_table" {print $2; exit}')
    [ -n "$sz_hex" ] || bad "UVW-KEM-$L missing gf_inv_table symbol"
    sz_dec=$(printf '%d' "0x$sz_hex")
    cl=$(( (sz_dec + 63) / 64 ))
    [ "$sz_dec" -eq "$exp_sz" ] && [ "$cl" -eq "$exp_cl" ] ||
        bad "UVW-KEM-$L gf_inv_table size=$sz_dec cl=$cl expected $exp_sz/$exp_cl"

    objdump -d --disassemble=gf_inv "$tmp/gf_$L.o" > "$tmp/dis_inv_$L.txt"
    grep -Eq 'movzwl[[:space:]].*,2\)' "$tmp/dis_inv_$L.txt" ||
        bad "UVW-KEM-$L gf_inv disassembly missing table load"

    objdump -d --disassemble=gf_vec_mat_mul "$tmp/gf_$L.o" > "$tmp/dis_vmm_$L.txt"
    grep -Eq '\b(je|jne|jz|jnz)\b' "$tmp/dis_vmm_$L.txt" ||
        bad "UVW-KEM-$L gf_vec_mat_mul disassembly missing scalar==0 branch"

    # Check hardware divides for % UVW_Q: 0 at GCC -O3 -funroll-all-loops, >=1 at non-shipped GCC -Os
    div_o3=$(objdump -d "$tmp/gf_$L.o" | grep -Ec '\bdivl?\b' || true)
    [ "$div_o3" -eq 0 ] || bad "UVW-KEM-$L unexpected hardware div at GCC -O3 ($div_o3)"
    gcc -std=c99 -Os -w -I"$d/include" -c "$d/src/gf_math.c" -o "$tmp/gf_os_$L.o"
    div_os=$(objdump -d "$tmp/gf_os_$L.o" | grep -Ec '\bdivl?\b' || true)
    [ "$div_os" -ge 1 ] || bad "UVW-KEM-$L expected hardware div at non-shipped GCC -Os"

    # Isolated Valgrind Memcheck at GCC -O2 (matches harness flags)
    gcc -std=c99 -O2 -g -w -I"$d/include" "$tmp/iso_drv.c" "$d/src/gf_math.c" "$d/src/uvw_constants.c" -o "$tmp/iso_$L"
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/iso_$L" 0 >"$tmp/iso_${L}_0.log" 2>&1
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/iso_$L" 1 >"$tmp/iso_${L}_1.log" 2>&1
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/iso_$L" 2 >"$tmp/iso_${L}_2.log" 2>&1
    e0=$(vg_errs "$tmp/iso_${L}_0.log")
    e1=$(vg_errs "$tmp/iso_${L}_1.log")
    e2=$(vg_errs "$tmp/iso_${L}_2.log")
    [ "$e0" -eq 0 ] && [ "$e1" -eq 1 ] && [ "$e2" -eq 64 ] ||
        bad "UVW-KEM-$L isolated Valgrind unexpected: ctrl=$e0 inv=$e1 vmm=$e2"
    printf 'UVW-KEM-%s: gf_inv_table=%s B (>=%s cache lines, alignment lower bound), disasm(GCC -O3)=movzwl+jcc, div(O3/Os)=%s/%s, isolated Valgrind(GCC -O2) ctrl=%s gf_inv=%s gf_vec_mat_mul=%s\n' \
        "$L" "$sz_dec" "$cl" "$div_o3" "$div_os" "$e0" "$e1" "$e2"
done

# 3. Full UVW-KEM-128 kem_dec end-to-end Valgrind Memcheck (tainting ONLY 35-byte sk after warming COMB_TABLE)
cat > "$tmp/kem_drv.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *vec_path = argv[2];
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x17 + 5 * i);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned long long pkl = kem_get_pk_len_bytes();
    unsigned long long skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes();
    unsigned long long ssl = kem_get_ss_len_bytes();

    unsigned char *pk = malloc(pkl);
    unsigned char *sk = malloc(skl);
    unsigned char *ct = malloc(ctl);
    unsigned char *ss1 = malloc(ssl);
    unsigned char *ss2 = malloc(ssl);
    if (!pk || !sk || !ct || !ss1 || !ss2) return 2;

    if (strcmp(mode, "gen") == 0) {
        if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 3;
        if (kem_enc(pk, pkl, ss1, &ssl, ct, &ctl) != 0) return 4;
        FILE *fp = fopen(vec_path, "wb");
        if (!fp) return 5;
        if (fwrite(sk, 1, skl, fp) != skl ||
            fwrite(ct, 1, ctl, fp) != ctl ||
            fwrite(ss1, 1, ssl, fp) != ssl) return 6;
        fclose(fp);
        return 0;
    }

    FILE *fp = fopen(vec_path, "rb");
    if (!fp) return 5;
    if (fread(sk, 1, skl, fp) != skl ||
        fread(ct, 1, ctl, fp) != ctl ||
        fread(ss1, 1, ssl, fp) != ssl) return 6;
    fclose(fp);

    int taint = (strcmp(mode, "taint") == 0);
    if (taint) {
        /* Warm COMB_TABLE untainted using a dummy random ct (0 retries, fast) */
        unsigned char *dummy_ct = malloc(ctl);
        if (!dummy_ct) return 2;
        for (unsigned long long i = 0; i < ctl; i++) dummy_ct[i] = (unsigned char)(i * 131u + 0x5au);
        (void)kem_dec(sk, skl, dummy_ct, ctl, ss2, &ssl);
        free(dummy_ct);
        VALGRIND_MAKE_MEM_UNDEFINED(sk, skl);
    }
    int rc = kem_dec(sk, skl, ct, ctl, ss2, &ssl);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss2, ssl);
    int match = (rc == 0 && memcmp(ss1, ss2, ssl) == 0);
    printf("kem_dec taint=%d sk_len=%llu rc=%d match=%d\n", taint, skl, rc, match);
    free(pk); free(sk); free(ct); free(ss1); free(ss2);
    return match ? 0 : 1;
}
EOF

d128="$ROOT/kem-38/Implementations/Reference_Implementation/UVW-KEM-128"
gcc -std=c99 -O2 -g -w -I"$d128/include" "$tmp/kem_drv.c" \
    "$d128/src/KEM_AlgorithmInstance.c" "$d128/src/drng.c" "$d128/src/auxfunc.c" \
    "$d128/src/gf_math.c" "$d128/src/list_decoding.c" "$d128/src/uvw_constants.c" \
    -o "$tmp/kem128_o2" -lm

"$tmp/kem128_o2" gen "$tmp/vec.bin" || bad "UVW-KEM-128 native keygen/enc failed"

valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/kem128_o2" ctrl "$tmp/vec.bin" >"$tmp/kem_ctrl.log" 2>&1
grep -Fq 'kem_dec taint=0 sk_len=35 rc=0 match=1' "$tmp/kem_ctrl.log" ||
    { cat "$tmp/kem_ctrl.log"; bad "UVW-KEM-128 untainted kem_dec failed"; }
ctrl_e=$(vg_errs "$tmp/kem_ctrl.log")
[ "$ctrl_e" -eq 0 ] || { cat "$tmp/kem_ctrl.log"; bad "UVW-KEM-128 untainted control had $ctrl_e errors"; }

valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/kem128_o2" taint "$tmp/vec.bin" >"$tmp/kem_taint.log" 2>&1
grep -Fq 'kem_dec taint=1 sk_len=35 rc=0 match=1' "$tmp/kem_taint.log" ||
    { cat "$tmp/kem_taint.log"; bad "UVW-KEM-128 tainted kem_dec failed"; }
taint_e=$(vg_errs "$tmp/kem_taint.log")
[ "$taint_e" -gt 100000 ] || bad "UVW-KEM-128 tainted kem_dec unexpectedly few errors ($taint_e)"

grep -Eq 'gf_inv \(.*gf_math\.c:101\)' "$tmp/kem_taint.log" || bad "missing gf_inv (gf_math.c:101) hit in kem_dec"
grep -Fq 'uvw_pke_dec' "$tmp/kem_taint.log" || bad "missing uvw_pke_dec call site into gf_inv"
grep -Fq 'gf_mat_inverse' "$tmp/kem_taint.log" || bad "missing gf_mat_inverse call site into gf_inv"
grep -Fq 'systematic_gaussian_elimination' "$tmp/kem_taint.log" || bad "missing systematic_gaussian_elimination call site into gf_inv"
grep -Eq 'gf_vec_mat_mul \(.*gf_math\.c:126\)' "$tmp/kem_taint.log" || bad "missing gf_vec_mat_mul (gf_math.c:126) hit in kem_dec"

# Verify all 3 specific gf_inv call sites in stack traces
python3 -B - "$tmp/kem_taint.log" << 'PYEOF'
import re, sys
from pathlib import Path

log = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
# Check that gf_inv (gf_math.c:101) appears in a stack containing each of the 3 callers
blocks = re.split(r"(?:^|\n)==\d+==\s*\n", log)
callers = {"uvw_pke_dec": False, "gf_mat_inverse": False, "systematic_gaussian_elimination": False}
vmm_ctx = 0
for b in blocks:
    if re.search(r"gf_inv \(.*gf_math\.c:101\)", b):
        for c in callers:
            if c in b:
                callers[c] = True
    if re.search(r"gf_vec_mat_mul \(.*gf_math\.c:126\)", b):
        vmm_ctx += 1
missing = [c for c, ok in callers.items() if not ok]
if missing:
    sys.stderr.write(f"missing gf_inv caller contexts: {missing}\n")
    sys.exit(1)
if vmm_ctx < 1:
    sys.stderr.write("missing gf_vec_mat_mul context\n")
    sys.exit(1)
print(f"UVW-KEM-128 full kem_dec (GCC -O2): gf_inv(gf_math.c:101) active from all 3 callers (uvw_pke_dec, gf_mat_inverse, systematic_gaussian_elimination); gf_vec_mat_mul(gf_math.c:126) active contexts={vmm_ctx}")
PYEOF

printf 'UVW-KEM-128 full kem_dec Valgrind (35 B sk): untainted control=%s errors, tainted=%s errors (rc=0, match=1)\n' "$ctrl_e" "$taint_e"

clang_status="skipped (clang unavailable)"
if [ -n "$CL" ]; then
    "$CL" -std=c99 -O3 -g -w -I"$d128/include" "$tmp/iso_drv.c" "$d128/src/gf_math.c" "$d128/src/uvw_constants.c" -o "$tmp/iso_cl128"
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/iso_cl128" 0 >"$tmp/iso_cl_0.log" 2>&1
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/iso_cl128" 1 >"$tmp/iso_cl_1.log" 2>&1
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$tmp/iso_cl128" 2 >"$tmp/iso_cl_2.log" 2>&1
    ce0=$(vg_errs "$tmp/iso_cl_0.log"); ce1=$(vg_errs "$tmp/iso_cl_1.log"); ce2=$(vg_errs "$tmp/iso_cl_2.log")
    [ "$ce0" -eq 0 ] && [ "$ce1" -eq 1 ] && [ "$ce2" -eq 64 ] ||
        bad "Clang -O3 isolated UVW-KEM-128 unexpected: ctrl=$ce0 inv=$ce1 vmm=$ce2"
    printf 'UVW-KEM-128 (%s -O3): isolated Valgrind ctrl=%s gf_inv=%s gf_vec_mat_mul=%s\n' "$CL" "$ce0" "$ce1" "$ce2"
    clang_status="passed ($CL -O3)"
fi

printf 'PASS %s: 6-tree source verified (2 gf_math.c hashes); GCC -O3 table sizes (866/1714/3418 B, >=14/27/54 cache lines), disasm, and 0 div (vs Os); GCC -O2 isolated Valgrind (128/256/512) and full UVW-KEM-128 honest rc=0 kem_dec (3 gf_inv callers + gf_vec_mat_mul) confirmed vs 0 untainted controls [Clang -O3 isolated 128: %s]\n' "$ID" "$clang_status"
exit 0
