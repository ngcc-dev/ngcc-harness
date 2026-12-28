#!/bin/sh
# kem-40-12: With Clang (-O2/-O3/-Ofast/-Os, including Makefile flags with
# -fopenmp=libgomp), yy_encrypt (kem.c:125) compiles the blindmessage bit
# extraction to a conditional branch (bt + jb) across all 6 Reference and
# Optimized YuanYang.KEM trees, reached in both yy_encapsulate_API and
# yy_decapsulate_API (256/512/1024 Valgrind Memcheck hits).
# Representative subset verified by this script (full 48-build audit matrix was
# run separately):
#   - 6-tree source check (byte-identical kem.c line 125 and CC ?= gcc).
#   - Ref yuanyang-512 disasm under Clang (-O2/-O3/-Ofast/-Os + optional
#     -Ofast -fopenmp=libgomp) vs GCC -O2 (branchless cmova).
#   - Ref yuanyang-512/-1024/-2048 Clang -O2 Valgrind (dec_honest: 256/512/1024
#     hits at kem.c:125; residual errors come from existing kem-40-2 at
#     kem.c:224 [128/256/512] and provisional contest drng.c [33/65/130]), plus
#     Ref yuanyang-512 kem_enc and dec_tampered (256 hits each).
#   - Controls on Ref yuanyang-512: untainted (0 errors), GCC -O2 (0 at
#     kem.c:125), and local value-barrier patch under Clang -O2 (0 at kem.c:125,
#     total matching GCC -O2).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-40-12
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

# 1. Source verification across all 6 trees
ref512="$ROOT/kem-40/Implementations/Reference_Implementation/yuanyang-512"
for tree in Reference_Implementation Optimized_Implementation; do
    for L in 512 1024 2048; do
        d="$ROOT/kem-40/Implementations/$tree/yuanyang-$L"
        [ -d "$d" ] || bad "$d missing"
        cmp -s "$ref512/kem.c" "$d/kem.c" || bad "$d/kem.c differs"
        if [ -f "$d/Makefile" ]; then
            grep -Fq 'CC ?= gcc' "$d/Makefile" || bad "$d/Makefile lacks CC ?= gcc"
        fi
    done
done
sed -n '125p' "$ref512/kem.c" | tr -d '\r' |
    grep -Fq 'int t=i&(half/2) ? 0 : ((blindmessage[(i%half)/64]>>(i%64))&1)*(q/2+1)*(1-(i>=half)*2);' ||
    bad "kem.c:125 differs from expected expression"
printf 'source: all 6 YuanYang.KEM trees share byte-identical kem.c with blindmessage expression at line 125 (CC ?= gcc in Makefiles)\n'

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-kem40-clang.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

# 2. Disassembly check across Clang -O2/-O3/-Ofast/-Os (and -fopenmp=libgomp) vs GCC -O2
for opt in -O2 -O3 -Ofast -Os; do
    "$CL" -std=c99 "$opt" -g -w -I"$ref512" -c "$ref512/kem.c" -o "$tmp/cl_${opt#-}.o"
    objdump -d -l --no-show-raw-insn "$tmp/cl_${opt#-}.o" > "$tmp/dis_cl_${opt#-}.txt"
    awk '/kem\.c:125/{p=1;next} /^\/.*:[0-9]+/{p=0} p' "$tmp/dis_cl_${opt#-}.txt" |
        grep -Eq '\bbt[a-z]?\b' &&
    awk '/kem\.c:125/{p=1;next} /^\/.*:[0-9]+/{p=0} p' "$tmp/dis_cl_${opt#-}.txt" |
        grep -Eq '\b(jb|jae|jc|jnc)\b' ||
        bad "Clang $opt kem.c:125 disassembly missing bt/jb secret-bit branch"
done
gcc -std=c99 -O2 -g -w -I"$ref512" -c "$ref512/kem.c" -o "$tmp/gcc_o2.o"
objdump -d -l --no-show-raw-insn "$tmp/gcc_o2.o" > "$tmp/dis_gcc_o2.txt"
if awk '/kem\.c:125/{p=1;next} /^\/.*:[0-9]+/{p=0} p' "$tmp/dis_gcc_o2.txt" | grep -Eq '\bbt[a-z]?\b'; then
    bad "GCC -O2 unexpectedly emitted bt branch at kem.c:125"
fi
awk '/kem\.c:125/{p=1;next} /^\/.*:[0-9]+/{p=0} p' "$tmp/dis_gcc_o2.txt" | grep -Eq '\bcmova\b' ||
    bad "GCC -O2 missing cmova at kem.c:125"

# Also check shipped Makefile flags with -fopenmp=libgomp if supported
if printf 'int main(void){return 0;}\n' | "$CL" -Ofast -fopenmp=libgomp -x c - -o /dev/null 2>/dev/null; then
    "$CL" -std=c99 -Ofast -fopenmp=libgomp -g -w -I"$ref512" -c "$ref512/kem.c" -o "$tmp/cl_omp.o"
    objdump -d -l --no-show-raw-insn "$tmp/cl_omp.o" > "$tmp/dis_cl_omp.txt"
    awk '/kem\.c:125/{p=1;next} /^\/.*:[0-9]+/{p=0} p' "$tmp/dis_cl_omp.txt" |
        grep -Eq '\bbt[a-z]?\b' &&
    awk '/kem\.c:125/{p=1;next} /^\/.*:[0-9]+/{p=0} p' "$tmp/dis_cl_omp.txt" |
        grep -Eq '\b(jb|jae|jc|jnc)\b' ||
        bad "Clang -Ofast -fopenmp=libgomp kem.c:125 missing bt/jb secret-bit branch"
    omp_note=" + -Ofast -fopenmp=libgomp"
else
    omp_note=""
fi
printf 'disasm (yuanyang-512 kem.c:125): %s (-O2/-O3/-Ofast/-Os%s) emits secret-bit bt/jb branch; gcc -O2 emits branchless cmova\n' "$CL" "$omp_note"

# 3. Driver supporting modes: ctrl, dec_honest, dec_tampered, enc
cat > "$tmp/drv.c" << 'EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
static int g_taint_enc = 0;

extern int __real_get_random_number(DRNG_ctx *ctx, unsigned char *out, unsigned long long bits);
int __wrap_get_random_number(DRNG_ctx *ctx, unsigned char *out, unsigned long long bits) {
    int rc = __real_get_random_number(ctx, out, bits);
    if (g_taint_enc && ctx == &drng_algorithm) {
        VALGRIND_MAKE_MEM_UNDEFINED(out, (size_t)(bits / 8));
    }
    return rc;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "ctrl";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(3 * i + 17);
    init_random_number(&drng_algorithm, seed, 48);

    unsigned long long pkl = kem_get_pk_len_bytes();
    unsigned long long skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes();
    unsigned long long ssl = kem_get_ss_len_bytes();
    unsigned char *pk = calloc(1, pkl);
    unsigned char *sk = calloc(1, skl);
    unsigned char *ct = calloc(1, ctl);
    unsigned char *ss = calloc(1, ssl);
    unsigned char *ss2 = calloc(1, ssl);
    if (!pk || !sk || !ct || !ss || !ss2) return 2;

    unsigned long long n = pkl, m = skl, c = ctl, k = ssl;
    if (kem_keygen(pk, &n, sk, &m) != 0) return 3;

    if (strcmp(mode, "enc") == 0) {
        g_taint_enc = 1;
        int rc = kem_enc(pk, pkl, ss, &k, ct, &c);
        g_taint_enc = 0;
        VALGRIND_MAKE_MEM_DEFINED(ct, ctl);
        VALGRIND_MAKE_MEM_DEFINED(ss, ssl);
        if (rc != 0 || kem_dec(sk, skl, ct, ctl, ss2, &k) != 0) return 4;
        int ok = (memcmp(ss, ss2, ssl) == 0);
        printf("mode=enc match=%d\n", ok);
        return ok ? 0 : 1;
    }

    if (kem_enc(pk, pkl, ss, &k, ct, &c) != 0) return 4;
    if (strcmp(mode, "dec_tampered") == 0) {
        ct[ctl / 2] ^= 1;
    }
    unsigned char *p = memmem(sk, skl, pk, pkl);
    if (strcmp(mode, "dec_honest") == 0 || strcmp(mode, "dec_tampered") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk, skl);
        if (p) VALGRIND_MAKE_MEM_DEFINED(p, pkl);
    }
    int rc = kem_dec(sk, skl, ct, ctl, ss2, &k);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss2, ssl);
    int eq = (memcmp(ss, ss2, ssl) == 0);
    printf("mode=%s rc=%d match=%d\n", mode, rc, eq);
    return (rc == 0) ? 0 : 1;
}
EOF

SRCS="prng.c auxfunc.c drng.c ntt.c codec.c poly_inv_ntt.c KEM_AlgorithmInstance.c kem-keygen.c"

vg_total() {
    sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$1" | tail -n1
}

count_site_hits() {
    python3 -B - "$1" "$2" << 'PYEOF'
import re, sys
from pathlib import Path

lines = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").splitlines()
pat = re.compile(sys.argv[2])
total = 0
for i, line in enumerate(lines):
    m = re.search(r"(\d+) errors? in context \d+ of \d+:", line)
    if m:
        cnt = int(m.group(1))
        block = "\n".join(lines[i:i+8])
        if pat.search(block):
            total += cnt
print(total)
PYEOF
}

count_kem125_hits() {
    count_site_hits "$1" '\(.*kem\.c:125\)'
}

build_bin() {
    cc=$1
    cflags=$2
    dir=$3
    kem_c=$4
    out=$5
    "$cc" -std=gnu11 -O1 -g -w -I"$dir" -c "$tmp/drv.c" -o "$tmp/drv_$(basename "$out").o"
    (
        cd "$dir"
        "$cc" -std=c99 $cflags -g -w -I. $SRCS "$kem_c" "$tmp/drv_$(basename "$out").o" \
            -Wl,--wrap=get_random_number -o "$out" -lm
    )
}

# 4. Live Valgrind checks across Reference yuanyang-512, -1024, -2048 under Clang -O2
for spec in "512:256" "1024:512" "2048:1024"; do
    L=${spec%%:*}
    exp=${spec#*:}
    d="$ROOT/kem-40/Implementations/Reference_Implementation/yuanyang-$L"
    build_bin "$CL" "-O2" "$d" "$d/kem.c" "$tmp/cl_$L"

    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/cl_$L" ctrl >"$tmp/cl_${L}_ctrl.log" 2>&1
    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/cl_$L" dec_honest >"$tmp/cl_${L}_dec.log" 2>&1
    grep -Fq 'mode=ctrl rc=0 match=1' "$tmp/cl_${L}_ctrl.log" || bad "yuanyang-$L ctrl failed"
    grep -Fq 'mode=dec_honest rc=0 match=1' "$tmp/cl_${L}_dec.log" || bad "yuanyang-$L dec_honest failed"
    c0=$(vg_total "$tmp/cl_${L}_ctrl.log")
    h125=$(count_kem125_hits "$tmp/cl_${L}_dec.log")
    h224=$(count_site_hits "$tmp/cl_${L}_dec.log" '\(.*kem\.c:224\)')
    hdrng=$(count_site_hits "$tmp/cl_${L}_dec.log" '\(.*drng\.c:[0-9]+\)')
    tot=$(vg_total "$tmp/cl_${L}_dec.log")
    [ "$c0" -eq 0 ] && [ "$h125" -eq "$exp" ] ||
        bad "Ref yuanyang-$L Clang -O2 unexpected: ctrl=$c0 kem.c:125=$h125 (expected $exp)"
    printf 'Ref yuanyang-%s (%s -O2): dec_honest ctrl=%s, kem.c:125=%s (kem-40-2 kem.c:224=%s, contest drng.c=%s, total=%s)\n' \
        "$L" "$CL" "$c0" "$h125" "$h224" "$hdrng" "$tot"
done

# 5. Encapsulation + tampered-ct decapsulation on Ref yuanyang-512 (Clang -O2)
valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
    "$tmp/cl_512" enc >"$tmp/cl_512_enc.log" 2>&1
valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
    "$tmp/cl_512" dec_tampered >"$tmp/cl_512_tamp.log" 2>&1
grep -Fq 'mode=enc match=1' "$tmp/cl_512_enc.log" || bad "yuanyang-512 enc failed"
grep -Fq 'mode=dec_tampered rc=0 match=0' "$tmp/cl_512_tamp.log" || bad "yuanyang-512 dec_tampered failed"
e512=$(count_kem125_hits "$tmp/cl_512_enc.log")
t512=$(count_kem125_hits "$tmp/cl_512_tamp.log")
[ "$e512" -eq 256 ] && [ "$t512" -eq 256 ] ||
    bad "yuanyang-512 enc/tampered unexpected: enc=$e512 tampered=$t512"
printf 'Ref yuanyang-512 (%s -O2): kem_enc kem.c:125=%s, dec_tampered kem.c:125=%s\n' "$CL" "$e512" "$t512"

# 6. GCC -O2 control on Ref yuanyang-512 (branchless cmov -> 0 hits at kem.c:125)
build_bin gcc "-O2" "$ref512" "$ref512/kem.c" "$tmp/gcc_512"
valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
    "$tmp/gcc_512" dec_honest >"$tmp/gcc_512_dec.log" 2>&1
grep -Fq 'mode=dec_honest rc=0 match=1' "$tmp/gcc_512_dec.log" || bad "GCC -O2 dec_honest failed"
g125=$(count_kem125_hits "$tmp/gcc_512_dec.log")
gtot=$(vg_total "$tmp/gcc_512_dec.log")
[ "$g125" -eq 0 ] || bad "GCC -O2 control had $g125 hits at kem.c:125"
printf 'control Ref yuanyang-512 (gcc -O2): kem.c:125=%s (total=%s)\n' "$g125" "$gtot"

# 7. Local value-barrier fix control on Ref yuanyang-512 under Clang -O2
cp "$ref512/kem.c" "$tmp/kem_barrier.c"
python3 -B - "$tmp/kem_barrier.c" << 'PYEOF'
import sys
from pathlib import Path

p = Path(sys.argv[1])
s = p.read_text(encoding="utf-8")
old = "int t=i&(half/2) ? 0 : ((blindmessage[(i%half)/64]>>(i%64))&1)*(q/2+1)*(1-(i>=half)*2);"
new = (
    "unsigned _m=(unsigned)((blindmessage[(i%half)/64]>>(i%64))&1);"
    " __asm__ volatile(\"\" : \"+r\"(_m));"
    " int t=i&(half/2) ? 0 : (int)_m*(q/2+1)*(1-(i>=half)*2);"
)
assert old in s, "missing kem.c:125 target line"
p.write_text(s.replace(old, new, 1), encoding="utf-8")
PYEOF
build_bin "$CL" "-O2" "$ref512" "$tmp/kem_barrier.c" "$tmp/cl_512_fix"
valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
    "$tmp/cl_512_fix" dec_honest >"$tmp/cl_512_fix_dec.log" 2>&1
grep -Fq 'mode=dec_honest rc=0 match=1' "$tmp/cl_512_fix_dec.log" || bad "barrier control dec_honest failed"
f125=$(count_kem125_hits "$tmp/cl_512_fix_dec.log")
ftot=$(vg_total "$tmp/cl_512_fix_dec.log")
[ "$f125" -eq 0 ] && [ "$ftot" -eq "$gtot" ] ||
    bad "barrier control unexpected: kem.c:125=$f125 total=$ftot (expected 0 / $gtot)"
printf 'control Ref yuanyang-512 (%s -O2 + value barrier): kem.c:125=%s (total=%s, matching gcc -O2; residual=kem-40-2 + contest drng.c)\n' "$CL" "$f125" "$ftot"

printf 'CONFIRMED %s: 6-tree source audit passed; Ref yuanyang-512 disasm (%s -O2/-O3/-Ofast/-Os%s bt/jb vs gcc -O2 cmova) and Ref yuanyang-512/1024/2048 %s -O2 Valgrind confirm 256/512/1024 hits at kem.c:125 (plus 256 in 512 kem_enc and dec_tampered); untainted, Ref-512 gcc -O2, and Ref-512 value-barrier controls have 0 hits at kem.c:125 (residual %s = kem-40-2 + contest drng.c)\n' \
    "$ID" "$CL" "$omp_note" "$CL" "$ftot"
exit 0
