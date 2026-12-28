#!/bin/sh
# kem-12-9: CTL-3329-2048 exact decryption (ctl_decrypt_3329_exact, reached
# unconditionally before the FO re-encryption check from kem_dec at
# KEM_AlgorithmInstance.c:132 -> api.c:735) executes secret-dependent branches
# in center_mod_i64 (Ref kem3329.c:19-32, Opt kem3329.c:27-40; GCC -Os also
# emits 2 hardware idiv instructions) and in poly_mul_negacyclic_i64's
# maxa/maxb <= 32767 AVX2 magnitude-threshold dispatch (Opt kem3329.c:127-149,
# enabled by default in shipped Optimized CTL-3329-2048/Makefile via
# -DCTL_AVX2=1). Byte-identical in 中文资料 copies; kem257.c and kem769.c lack
# both helpers.
#
# Checks:
#   1. Source and Makefile verification across Ref, Opt, and 中文资料 trees,
#      plus negative check that kem257.c and kem769.c lack both helpers.
#   2. Disassembly (objdump) on Ref (GCC -O2 and -Os -> jcc and 2 idiv) and
#      shipped Opt (GCC -O3 -mavx2 -DCTL_AVX2=1, plus Clang -O3 if present ->
#      center_mod_i64 jcc and poly_mul_negacyclic_i64 cmp $0x7fff / jcc).
#   3. Live Opt AVX2 dispatch threshold check on an honest key (max|w| > 32767
#      uses 6/10 AVX2 calls vs 8/10 when w is clamped to <= 32767).
#   4. Valgrind Memcheck (ctgrind) on Ref -O2 and shipped Opt -O3 -mavx2
#      -DCTL_AVX2=1 -DCTL_X86_ASM=1 (tainting ONLY sk.{f,g,F,G,w} vs untainted
#      0-error control), confirming exact decapsulation parity (rc=0, match=1)
#      and secret-dependent branch sites in center_mod_i64 and
#      poly_mul_negacyclic_i64:141.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-12-9
CC="${CC:-gcc}"

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
command -v objdump >/dev/null 2>&1 || { printf 'SKIP %s: objdump unavailable\n' "$ID"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { printf 'SKIP %s: CPU lacks AVX2\n' "$ID"; exit 77; }

CLANG_BIN="${CLANG:-}"
if [ -z "$CLANG_BIN" ]; then
    if [ -x /usr/bin/clang ]; then
        CLANG_BIN=/usr/bin/clang
    elif command -v clang >/dev/null 2>&1; then
        CLANG_BIN=$(command -v clang)
    fi
fi

REF_BASE="$ROOT/kem-12/Implementations and Test_Vectors/KEM-CTL-x86-Reference_Implementation/crypto_kem/Implementations"
OPT_BASE="$ROOT/kem-12/Implementations and Test_Vectors/KEM-CTL-x86-Optimized_Implementation/crypto_kem/Implementations"
CN_REF_BASE="$ROOT/kem-12/中文资料/密钥封装-CTL-x86-参考实现版/算法源代码/Implementations"
CN_OPT_BASE="$ROOT/kem-12/中文资料/密钥封装-CTL-x86-优化实现版/算法源代码/Implementations"

REF3329="$REF_BASE/CTL-3329-2048"
OPT3329="$OPT_BASE/CTL-3329-2048"
[ -f "$REF3329/kem3329.c" ] && [ -f "$OPT3329/kem3329.c" ] || bad "CTL-3329-2048 sources missing"

# 1. Source and Makefile verification
for base in "$REF_BASE" "$OPT_BASE"; do
    for pair in "CTL-257-512:kem257.c" "CTL-769-1024:kem769.c"; do
        f="$base/${pair%:*}/${pair#*:}"
        [ -f "$f" ] || bad "$f missing"
        if grep -Eq 'center_mod_i64|poly_mul_negacyclic_i64' "$f"; then
            bad "$f unexpectedly contains center_mod_i64 or poly_mul_negacyclic_i64"
        fi
    done
done

tr -d '\r' <"$REF3329/kem3329.c" | awk '
    NR == 20 && /^center_mod_i64\(/ { ok1 = 1 }
    NR == 26 && /if \(y <= -h\)/ { ok2 = 1 }
    NR == 28 && /else if \(y > h\)/ { ok3 = 1 }
    NR == 346 && /center_mod_i64\(cp\[u\] - t1\[u\] - t2\[u\], 6658\)/ { ok4 = 1 }
    NR == 360 && /center_mod_i64\(cs\[u\] - t1\[u\], 429527554\)/ { ok5 = 1 }
    NR == 514 && /if \(ctl_decrypt_3329_exact\(/ { ok6 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4 && ok5 && ok6) ? 0 : 1 }
' || bad "Ref kem3329.c lines differ from archive"

tr -d '\r' <"$OPT3329/kem3329.c" | awk '
    NR == 28 && /^center_mod_i64\(/ { ok1 = 1 }
    NR == 34 && /if \(y <= -h\)/ { ok2 = 1 }
    NR == 36 && /else if \(y > h\)/ { ok3 = 1 }
    NR == 141 && /if \(maxa <= 32767 && maxb <= 32767/ { ok4 = 1 }
    NR == 504 && /center_mod_i64\(cp\[u\] - t1\[u\] - t2\[u\], 6658\)/ { ok5 = 1 }
    NR == 518 && /center_mod_i64\(cs\[u\] - t1\[u\], 429527554\)/ { ok6 = 1 }
    NR == 672 && /if \(ctl_decrypt_3329_exact\(/ { ok7 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) ? 0 : 1 }
' || bad "Opt kem3329.c lines differ from archive"

grep -Fq -- '-DCTL_AVX2=1' "$OPT3329/Makefile" || bad "Opt CTL-3329-2048/Makefile missing default -DCTL_AVX2=1"
tr -d '\r' <"$REF3329/KEM_AlgorithmInstance.c" | awk '
    NR == 132 && /ctl_3329_2048_decapsulate\(/ { ok = 1 }
    END { exit ok ? 0 : 1 }
' || bad "KEM_AlgorithmInstance.c:132 mismatch"
tr -d '\r' <"$REF3329/api.c" | awk '
    NR == 735 && /XCAT\(ctl_decrypt_, Q\)\(/ { ok1 = 1 }
    NR == 764 && /XCAT\(ctl_encrypt_, Q\)\(/ { ok2 = 1 }
    END { exit (ok1 && ok2) ? 0 : 1 }
' || bad "api.c:735/764 mismatch"

cn_note=""
if [ -d "$CN_REF_BASE/CTL-3329-2048" ] && [ -d "$CN_OPT_BASE/CTL-3329-2048" ]; then
    cmp -s "$REF3329/kem3329.c" "$CN_REF_BASE/CTL-3329-2048/kem3329.c" || bad "中文资料 Ref kem3329.c differs"
    cmp -s "$OPT3329/kem3329.c" "$CN_OPT_BASE/CTL-3329-2048/kem3329.c" || bad "中文资料 Opt kem3329.c differs"
    grep -Fq -- '-DCTL_AVX2=1' "$CN_OPT_BASE/CTL-3329-2048/Makefile" || bad "中文资料 Opt Makefile missing -DCTL_AVX2=1"
    cn_note=" (plus byte-identical 中文资料 copies)"
fi
printf 'source: verified CTL-3329-2048 center_mod_i64 & Opt default -DCTL_AVX2=1 poly_mul_negacyclic_i64 threshold in Ref/Opt%s; kem257.c/kem769.c unaffected\n' "$cn_note"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem12_ctl3329_branches.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# 2. Disassembly checks (objdump)
"$CC" -D_GNU_SOURCE -std=c99 -O2 -g -w -I"$REF3329" -c "$REF3329/kem3329.c" -o "$tmp/ref_O2.o"
"$CC" -D_GNU_SOURCE -std=c99 -Os -g -w -I"$REF3329" -c "$REF3329/kem3329.c" -o "$tmp/ref_Os.o"
"$CC" -D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -std=c99 -g -w -DCTL_AVX2=1 -DCTL_X86_ASM=1 \
    -I"$OPT3329" -c "$OPT3329/kem3329.c" -o "$tmp/opt_gcc_O3.o"

# Ref -Os: confirm 2 hardware 64-bit idiv instructions for x % m in center_mod_i64 (inlined into ctl_decrypt_3329)
ref_os_dis=$(objdump -d -l --disassemble=ctl_decrypt_3329 "$tmp/ref_Os.o")
ref_os_idiv=$(printf '%s\n' "$ref_os_dis" | awk '/kem3329\.c:25$/,/kem3329\.c:(26|346|360)$/' | grep -Ec '[[:space:]]idiv' || true)
[ "$ref_os_idiv" -ge 2 ] || bad "Ref GCC -Os expected >=2 idiv instructions in center_mod_i64, got $ref_os_idiv"

# Ref -O2: confirm conditional branches in center_mod_i64 (inlined into ctl_decrypt_3329)
ref_o2_cm=$(objdump -d -l --disassemble=ctl_decrypt_3329 "$tmp/ref_O2.o" |
    awk '/kem3329\.c:(26|27|28|29)$/{in_cm=1} /^[^ \t]/ && !/kem3329\.c:(2[6-9]|30|31)$/{in_cm=0} in_cm && /[ \t]j(e|ne|g|ge|l|le|a|ae|b|be|s|ns)[ \t]/{n++} END{print n+0}')
[ "$ref_o2_cm" -ge 2 ] || bad "Ref GCC -O2 expected >=2 conditional jumps in center_mod_i64, got $ref_o2_cm"

# Opt GCC -O3 -DCTL_AVX2=1: confirm center_mod_i64 branches + poly_mul_negacyclic_i64 0x7fff compare & branch
opt_gcc_pm_sym=$(nm "$tmp/opt_gcc_O3.o" | awk '/poly_mul_negacyclic_i64/ { print $3; exit }')
[ -n "$opt_gcc_pm_sym" ] || bad "Opt GCC -O3 missing poly_mul_negacyclic_i64 symbol"
opt_gcc_pm=$(objdump -d --disassemble="$opt_gcc_pm_sym" "$tmp/opt_gcc_O3.o")
printf '%s\n' "$opt_gcc_pm" | grep -Fq '$0x7fff' || bad "Opt GCC -O3 $opt_gcc_pm_sym missing 0x7fff threshold compare"
opt_gcc_pm_jcc=$(printf '%s\n' "$opt_gcc_pm" | grep -A3 '$0x7fff' | grep -Ec '[[:space:]]j(e|ne|g|ge|l|le|a|ae|b|be)[[:space:]]' || true)
[ "$opt_gcc_pm_jcc" -ge 2 ] || bad "Opt GCC -O3 $opt_gcc_pm_sym expected >=2 conditional jumps at 0x7fff, got $opt_gcc_pm_jcc"
opt_gcc_cm=$(objdump -d -l --disassemble=ctl_decrypt_3329 "$tmp/opt_gcc_O3.o" |
    awk '/kem3329\.c:(34|35|36|37)$/{in_cm=1} /^[^ \t]/ && !/kem3329\.c:(3[4-9])$/{in_cm=0} in_cm && /[ \t]j(e|ne|g|ge|l|le|a|ae|b|be|s|ns)[ \t]/{n++} END{print n+0}')
[ "$opt_gcc_cm" -ge 2 ] || bad "Opt GCC -O3 expected >=2 conditional jumps in center_mod_i64, got $opt_gcc_cm"

printf 'disasm (GCC): Ref -Os idiv=%s; Ref -O2 center_mod_i64 jcc=%s; Opt -O3 -DCTL_AVX2=1 center_mod_i64 jcc=%s, %s cmp $0x7fff jcc=%s\n' \
    "$ref_os_idiv" "$ref_o2_cm" "$opt_gcc_cm" "$opt_gcc_pm_sym" "$opt_gcc_pm_jcc"

if [ -n "$CLANG_BIN" ] && [ -x "$CLANG_BIN" ]; then
    "$CLANG_BIN" -D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -std=c99 -g -w -DCTL_AVX2=1 -DCTL_X86_ASM=1 \
        -I"$OPT3329" -c "$OPT3329/kem3329.c" -o "$tmp/opt_clang_O3.o"
    opt_cl_pm_sym=$(nm "$tmp/opt_clang_O3.o" | awk '/poly_mul_negacyclic_i64/ { print $3; exit }')
    if [ -n "$opt_cl_pm_sym" ]; then
        opt_cl_pm=$(objdump -d --disassemble="$opt_cl_pm_sym" "$tmp/opt_clang_O3.o")
    else
        opt_cl_pm=$(objdump -d --disassemble=ctl_decrypt_3329 "$tmp/opt_clang_O3.o")
    fi
    printf '%s\n' "$opt_cl_pm" | grep -Fq '$0x7fff' || bad "Opt Clang -O3 missing 0x7fff threshold compare"
    opt_cl_cm=$(objdump -d -l --disassemble=ctl_decrypt_3329 "$tmp/opt_clang_O3.o" |
        awk '/kem3329\.c:(34|35|36|37)$/{in_cm=1} /^[^ \t]/ && !/kem3329\.c:(3[4-9])$/{in_cm=0} in_cm && /[ \t]j(e|ne|g|ge|l|le|a|ae|b|be|s|ns)[ \t]/{n++} END{print n+0}')
    [ "$opt_cl_cm" -ge 2 ] || bad "Opt Clang -O3 expected >=2 conditional jumps in center_mod_i64, got $opt_cl_cm"
    printf 'disasm (%s -O3 -DCTL_AVX2=1): center_mod_i64 jcc=%s, 0x7fff threshold compare present\n' "$(basename "$CLANG_BIN")" "$opt_cl_cm"
fi

# Check GMP/quadmath for building keygen fixture generator
cat >"$tmp/chk_gmp.c" <<'EOF'
#include <gmp.h>
#include <quadmath.h>
int main(void) { mpz_t a; mpz_init(a); mpz_clear(a); return 0; }
EOF
"$CC" "$tmp/chk_gmp.c" -lquadmath -lgmp -o "$tmp/chk_gmp" 2>/dev/null || {
    printf 'SKIP %s: GMP or libquadmath unavailable (source/disasm checks passed)\n' "$ID"
    exit 77
}

# 3. Fixture generator (runs keygen + encaps once natively, verifies max|w| > 32767)
cat >"$tmp/gen_fix.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ctl.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

typedef struct {
    ctl_3329_2048_private_key sk;
    ctl_3329_2048_ciphertext ct;
    uint8_t ss[48];
} Fixture;

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    uint8_t seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x21 + i);
    init_random_number(&drng_algorithm, seed, sizeof seed);

    Fixture *fx = (Fixture *)calloc(1, sizeof *fx);
    ctl_3329_2048_public_key pk;
    uint8_t *tmp_kg = (uint8_t *)malloc(CTL_3329_2048_TMP_KEYGEN);
    uint8_t *tmp_en = (uint8_t *)malloc(CTL_3329_2048_TMP_ENCAPS);
    uint8_t *tmp_de = (uint8_t *)malloc(CTL_3329_2048_TMP_DECAPS);
    uint8_t ss_chk[48];
    if (!fx || !tmp_kg || !tmp_en || !tmp_de) return 2;

    if (ctl_3329_2048_keygen(&fx->sk, tmp_kg, CTL_3329_2048_TMP_KEYGEN) != 0) return 3;
    ctl_3329_2048_get_public_key(&pk, &fx->sk);
    if (ctl_3329_2048_encapsulate(fx->ss, sizeof fx->ss, &fx->ct, &pk, tmp_en, CTL_3329_2048_TMP_ENCAPS) != 0) return 4;
    if (ctl_3329_2048_decapsulate(ss_chk, sizeof ss_chk, &fx->ct, &fx->sk, tmp_de, CTL_3329_2048_TMP_DECAPS) != 0) return 5;
    if (memcmp(ss_chk, fx->ss, sizeof fx->ss) != 0) return 6;

    int32_t maxw = 0;
    for (int i = 0; i < 2048; i++) {
        int32_t v = fx->sk.w[i] < 0 ? -fx->sk.w[i] : fx->sk.w[i];
        if (v > maxw) maxw = v;
    }
    printf("FIXTURE max_abs_w=%d\n", maxw);

    FILE *fp = fopen(argv[1], "wb");
    if (!fp || fwrite(fx, sizeof *fx, 1, fp) != 1) return 7;
    fclose(fp);
    free(fx); free(tmp_kg); free(tmp_en); free(tmp_de);
    return (maxw > 32767) ? 0 : 8;
}
EOF

# 4. Opt live AVX2 dispatch counter (counts malloc(2*2048*4 = 16384) in poly_mul_negacyclic_i64_avx2_small)
cat >"$tmp/drv_thresh.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ctl.h"
#include "inner.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

typedef struct {
    ctl_3329_2048_private_key sk;
    ctl_3329_2048_ciphertext ct;
    uint8_t ss[48];
} Fixture;

static int g_watch = 0;
static unsigned long g_avx2_calls = 0;

void *__real_malloc(size_t sz);
void *__wrap_malloc(size_t sz)
{
    if (g_watch && sz == 2u * 2048u * sizeof(int32_t)) {
        g_avx2_calls++;
    }
    return __real_malloc(sz);
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    Fixture *fx = (Fixture *)calloc(1, sizeof *fx);
    FILE *fp = fopen(argv[1], "rb");
    if (!fx || !fp || fread(fx, sizeof *fx, 1, fp) != 1) return 2;
    fclose(fp);

    uint8_t sbuf[256];
    uint8_t *tmp = (uint8_t *)malloc(CTL_3329_2048_TMP_DECAPS);
    if (!tmp) return 2;

    g_avx2_calls = 0;
    g_watch = 1;
    ctl_decrypt_3329(sbuf, fx->ct.c, fx->sk.f, fx->sk.g, fx->sk.F, fx->sk.G, fx->sk.w, 11, (uint32_t *)tmp);
    g_watch = 0;
    /* ctl_decrypt_3329_exact allocates 12 fixed 16384-byte int64[2048] buffers;
       each additional 16384-byte malloc is poly_mul_negacyclic_i64_avx2_small (2*2048*int32). */
    if (g_avx2_calls < 12) return 4;
    unsigned long avx2_honest = g_avx2_calls - 12;

    /* Control: clamp w to <= 32767 to cross the kem3329.c:141 threshold */
    for (int i = 0; i < 2048; i++) {
        if (fx->sk.w[i] > 32767) fx->sk.w[i] = 32767;
        if (fx->sk.w[i] < -32767) fx->sk.w[i] = -32767;
    }
    g_avx2_calls = 0;
    g_watch = 1;
    ctl_decrypt_3329(sbuf, fx->ct.c, fx->sk.f, fx->sk.g, fx->sk.F, fx->sk.G, fx->sk.w, 11, (uint32_t *)tmp);
    g_watch = 0;
    if (g_avx2_calls < 12) return 4;
    unsigned long avx2_clamped = g_avx2_calls - 12;

    printf("THRESH avx2_honest=%lu/10 avx2_clamped_le_32767=%lu/10\n", avx2_honest, avx2_clamped);
    free(tmp);
    free(fx);
    return (avx2_honest == 6 && avx2_clamped == 8) ? 0 : 3;
}
EOF

# 5. Valgrind Memcheck ctgrind driver (runs direct ctl_decrypt_3329 or full ctl_3329_2048_decapsulate)
cat >"$tmp/drv_vg.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "ctl.h"
#include "inner.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

typedef struct {
    ctl_3329_2048_private_key sk;
    ctl_3329_2048_ciphertext ct;
    uint8_t ss[48];
} Fixture;

static uint32_t fnv1a(const uint8_t *p, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

int main(int argc, char **argv)
{
    if (argc < 4) return 2;
    const char *path = argv[1];
    const char *op = argv[2];   /* "decaps" or "decrypt" */
    int taint = atoi(argv[3]);  /* 0 = control, 1 = taint f,g,F,G,w */

    Fixture *fx = (Fixture *)calloc(1, sizeof *fx);
    FILE *fp = fopen(path, "rb");
    if (!fx || !fp || fread(fx, sizeof *fx, 1, fp) != 1) return 2;
    fclose(fp);

    uint8_t *tmp = (uint8_t *)calloc(1, CTL_3329_2048_TMP_DECAPS);
    if (!tmp) return 2;

    VALGRIND_MAKE_MEM_DEFINED(fx, sizeof *fx);
    VALGRIND_MAKE_MEM_DEFINED(tmp, CTL_3329_2048_TMP_DECAPS);
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(fx->sk.f, sizeof fx->sk.f);
        VALGRIND_MAKE_MEM_UNDEFINED(fx->sk.g, sizeof fx->sk.g);
        VALGRIND_MAKE_MEM_UNDEFINED(fx->sk.F, sizeof fx->sk.F);
        VALGRIND_MAKE_MEM_UNDEFINED(fx->sk.G, sizeof fx->sk.G);
        VALGRIND_MAKE_MEM_UNDEFINED(fx->sk.w, sizeof fx->sk.w);
    }

    if (strcmp(op, "decaps") == 0) {
        uint8_t ss_out[48];
        int rc = ctl_3329_2048_decapsulate(ss_out, sizeof ss_out, &fx->ct, &fx->sk, tmp, CTL_3329_2048_TMP_DECAPS);
        VALGRIND_MAKE_MEM_DEFINED(ss_out, sizeof ss_out);
        int match = (rc == 0 && memcmp(ss_out, fx->ss, sizeof fx->ss) == 0);
        printf("VG op=decaps taint=%d rc=%d match=%d\n", taint, rc, match);
        free(tmp); free(fx);
        return (rc == 0 && match == 1) ? 0 : 3;
    } else {
        uint8_t sbuf[256];
        memset(sbuf, 0, sizeof sbuf);
        ctl_decrypt_3329(sbuf, fx->ct.c, fx->sk.f, fx->sk.g, fx->sk.F, fx->sk.G, fx->sk.w, 11, (uint32_t *)tmp);
        VALGRIND_MAKE_MEM_DEFINED(sbuf, sizeof sbuf);
        printf("VG op=decrypt taint=%d sbuf_cksum=0x%08x\n", taint, fnv1a(sbuf, sizeof sbuf));
        free(tmp); free(fx);
        return 0;
    }
}
EOF

# Build fixture generator (Opt), Ref decaps/decrypt binary, and Opt decaps/thresh binaries in parallel
mkdir -p "$tmp/obj_opt" "$tmp/obj_ref"
DEC_SRCS="codec.c fft.c fnr.c kem3329.c kem257.c kem769.c ntru_utils.c ng_fxp.c ng_mp31.c ng_ntru.c ng_poly.c ng_zint31.c sha3.c modqp.c prng.c auxfunc.c drng.c ntru_solver.c api_3329_2048.c"

(cd "$OPT3329" &&
    for f in $DEC_SRCS modq_asm.S; do
        "$CC" -D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -g -std=c99 -w -DCTL_AVX2=1 -DCTL_X86_ASM=1 -DNTRUGEN_PREFIX=ctlng -I. -c "$f" -o "$tmp/obj_opt/$f.o" || exit 1
    done &&
    "$CC" -D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -g -std=c99 -w -DCTL_AVX2=1 -DCTL_X86_ASM=1 -DNTRUGEN_PREFIX=ctlng -I. -c "$tmp/gen_fix.c" -o "$tmp/obj_opt/gen_fix.c.o" &&
    "$CC" -D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -g -std=c99 -w -DCTL_AVX2=1 -DCTL_X86_ASM=1 -DNTRUGEN_PREFIX=ctlng -I. -c "$tmp/drv_thresh.c" -o "$tmp/obj_opt/drv_thresh.c.o" &&
    "$CC" -D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -g -std=c99 -w -DCTL_AVX2=1 -DCTL_X86_ASM=1 -DNTRUGEN_PREFIX=ctlng -I. -c "$tmp/drv_vg.c" -o "$tmp/obj_opt/drv_vg.c.o"
) >"$tmp/cc_opt.log" 2>&1 &
pid_oc=$!

(cd "$OPT3329" &&
    "$CC" -D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -std=c99 -w -DCTL_AVX2=1 -DCTL_X86_ASM=1 -DNTRUGEN_PREFIX=ctlng -I. -c keygen.c -o "$tmp/obj_opt/keygen.c.o"
) >"$tmp/cc_okg.log" 2>&1 &
pid_okg=$!

(cd "$REF3329" &&
    for f in $DEC_SRCS; do
        "$CC" -D_GNU_SOURCE -std=c99 -O2 -g -w -DNTRUGEN_PREFIX=ctlng -I. -c "$f" -o "$tmp/obj_ref/$f.o" || exit 1
    done &&
    "$CC" -D_GNU_SOURCE -std=c99 -O2 -g -w -DNTRUGEN_PREFIX=ctlng -I. -c "$tmp/drv_vg.c" -o "$tmp/obj_ref/drv_vg.c.o"
) >"$tmp/cc_ref.log" 2>&1 &
pid_rc=$!

(cd "$REF3329" &&
    "$CC" -D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I. -c keygen.c -o "$tmp/obj_ref/keygen.c.o"
) >"$tmp/cc_rkg.log" 2>&1 &
pid_rkg=$!

wait "$pid_oc" || { cat "$tmp/cc_opt.log"; bad "Opt compile failed"; }
wait "$pid_okg" || { cat "$tmp/cc_okg.log"; bad "Opt keygen compile failed"; }
wait "$pid_rc" || { cat "$tmp/cc_ref.log"; bad "Ref compile failed"; }
wait "$pid_rkg" || { cat "$tmp/cc_rkg.log"; bad "Ref keygen compile failed"; }

OPT_DEC_OBJS=""
for f in $DEC_SRCS modq_asm.S keygen.c; do OPT_DEC_OBJS="$OPT_DEC_OBJS $tmp/obj_opt/$f.o"; done
REF_DEC_OBJS=""
for f in $DEC_SRCS keygen.c; do REF_DEC_OBJS="$REF_DEC_OBJS $tmp/obj_ref/$f.o"; done

# shellcheck disable=SC2086
"$CC" -o "$tmp/gen_fix" "$tmp/obj_opt/gen_fix.c.o" $OPT_DEC_OBJS -lquadmath -lgmp -lm || bad "gen_fix link failed"
# shellcheck disable=SC2086
"$CC" -Wl,--wrap=malloc -o "$tmp/drv_thresh" "$tmp/obj_opt/drv_thresh.c.o" $OPT_DEC_OBJS -lquadmath -lgmp -lm || bad "drv_thresh link failed"
# shellcheck disable=SC2086
"$CC" -o "$tmp/vg_opt" "$tmp/obj_opt/drv_vg.c.o" $OPT_DEC_OBJS -lquadmath -lgmp -lm || bad "vg_opt link failed"
# shellcheck disable=SC2086
"$CC" -o "$tmp/vg_ref" "$tmp/obj_ref/drv_vg.c.o" $REF_DEC_OBJS -lquadmath -lgmp -lm || bad "vg_ref link failed"

"$tmp/gen_fix" "$tmp/fix.bin" >"$tmp/fix.out" || { cat "$tmp/fix.out"; bad "fixture generation failed"; }
"$tmp/drv_thresh" "$tmp/fix.bin" >"$tmp/thresh.out" || { cat "$tmp/thresh.out"; bad "AVX2 threshold check failed"; }
printf 'runtime: %s; %s\n' "$(cat "$tmp/fix.out")" "$(cat "$tmp/thresh.out")"

# 6. Valgrind Memcheck ctgrind checks
if ! command -v valgrind >/dev/null 2>&1 || [ ! -f /usr/include/valgrind/memcheck.h ]; then
    printf 'SKIP %s: valgrind or <valgrind/memcheck.h> unavailable (source/disasm/threshold checks passed)\n' "$ID"
    exit 77
fi

valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_ref" "$tmp/fix.bin" decaps 0 >"$tmp/vg_ref_dec0.out" 2>"$tmp/vg_ref_dec0.err" & p1=$!
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_ref" "$tmp/fix.bin" decrypt 1 >"$tmp/vg_ref_d1.out" 2>"$tmp/vg_ref_d1.err" & p2=$!
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_ref" "$tmp/fix.bin" decaps 1 >"$tmp/vg_ref_dec1.out" 2>"$tmp/vg_ref_dec1.err" & p3=$!
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_opt" "$tmp/fix.bin" decaps 0 >"$tmp/vg_opt_dec0.out" 2>"$tmp/vg_opt_dec0.err" & p4=$!
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_opt" "$tmp/fix.bin" decaps 1 >"$tmp/vg_opt_dec1.out" 2>"$tmp/vg_opt_dec1.err" & p5=$!

wait "$p1" || { cat "$tmp/vg_ref_dec0.err"; bad "Ref untainted decaps failed"; }
wait "$p2" || { cat "$tmp/vg_ref_d1.err"; bad "Ref tainted decrypt failed"; }
wait "$p3" || { cat "$tmp/vg_ref_dec1.err"; bad "Ref tainted decaps failed"; }
wait "$p4" || { cat "$tmp/vg_opt_dec0.err"; bad "Opt untainted decaps failed"; }
wait "$p5" || { cat "$tmp/vg_opt_dec1.err"; bad "Opt tainted decaps failed"; }

vg_errs() { sed -n 's/.*ERROR SUMMARY: \([0-9][0-9,]*\) errors from \([0-9][0-9,]*\) contexts.*/\1\/\2/p' "$1" | tr -d ','; }

r0=$(vg_errs "$tmp/vg_ref_dec0.err")
rd1=$(vg_errs "$tmp/vg_ref_d1.err")
r1=$(vg_errs "$tmp/vg_ref_dec1.err")
o0=$(vg_errs "$tmp/vg_opt_dec0.err")
o1=$(vg_errs "$tmp/vg_opt_dec1.err")

printf 'valgrind Ref -O2: decaps untainted=%s (%s); decrypt tainted=%s (%s); decaps tainted=%s (%s)\n' \
    "$r0" "$(cat "$tmp/vg_ref_dec0.out")" "$rd1" "$(cat "$tmp/vg_ref_d1.out")" "$r1" "$(cat "$tmp/vg_ref_dec1.out")"
printf 'valgrind Opt -O3 -mavx2 -DCTL_AVX2=1: decaps untainted=%s (%s); decaps tainted=%s (%s)\n' \
    "$o0" "$(cat "$tmp/vg_opt_dec0.out")" "$o1" "$(cat "$tmp/vg_opt_dec1.out")"

[ "$r0" = "0/0" ] || bad "Ref untainted decaps control expected 0/0, got $r0"
[ "$o0" = "0/0" ] || bad "Opt untainted decaps control expected 0/0, got $o0"
[ "${rd1%/*}" -ge 4096 ] || bad "Ref tainted decrypt expected >=4096 errors, got $rd1"
grep -Eq 'kem3329\.c:(26|28)|center_mod_i64' "$tmp/vg_ref_d1.err" || bad "Ref tainted decrypt missing center_mod_i64"
grep -Eq 'kem3329\.c:(26|28)|center_mod_i64' "$tmp/vg_ref_dec1.err" || bad "Ref tainted full decaps missing center_mod_i64"
[ "${o1%/*}" -ge 4109 ] || bad "Opt tainted full decaps expected >=4109 errors, got $o1"
grep -Eq 'kem3329\.c:(34|36)|center_mod_i64' "$tmp/vg_opt_dec1.err" || bad "Opt tainted full decaps missing center_mod_i64"
grep -Eq 'kem3329\.c:141|poly_mul_negacyclic_i64' "$tmp/vg_opt_dec1.err" || bad "Opt tainted full decaps missing poly_mul_negacyclic_i64:141"

printf 'CONFIRMED %s: CTL-3329-2048 Ref -O2 (%s direct / %s decaps) and shipped Opt -O3 -mavx2 -DCTL_AVX2=1 (%s decaps) branch on secret polynomial magnitudes and centered remainders vs 0/0 untainted controls\n' \
    "$ID" "$rd1" "$r1" "$o1"
exit 0
