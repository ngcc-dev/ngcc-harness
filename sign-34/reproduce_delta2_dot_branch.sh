#!/usr/bin/env sh
# sign-34-10: YuanYang.DSA's Delta2 weight dot product (dot_add_i32_i64 /
# dot_add_i64_i64 in sign_ntt.c, included by sign_ntt_avx2.c) branches on
# whether each secret operand is zero and on the sign of the product on every
# signing attempt.
#
# Checks:
# 1. Source audit across all six submitted trees (exact helper names, zero-check
#    and sign-branch line numbers, call sites, sign_ntt_avx2.c:35 include, and
#    public err = (-s1, -s2) dataflow in sign.c / vrfy.c).
# 2. Native disassembly (objdump -d -l) of Optimized yuanyang-512 compiled at
#    submitted flags (-Ofast -march=native -flto, -DYUANYANG_HAVE_AVX2_IMPL=1),
#    confirming conditional jumps at sign_ntt.c:134 and :141.
# 3. Valgrind memcheck on Optimized yuanyang-512 built at -Ofast -march=x86-64-v3
#    -flto (AVX2; Valgrind 3.26 rejects host AVX-512 %zmm from -march=native):
#    - mode 0 (unmarked sk): 0 errors, valid 561-byte signature
#    - mode 9 (planted 1-byte undefined branch control): 1 error
#    - mode 1 (Sigma_delta tail of sk marked undefined, 5,632 / 15,584 B):
#      2,040 errors (1,019 zero-check + 1,019 sign + 2 u128_cmp)
#    - patched copy (branch-free dot_add_i32_i64 + borrow-based u128_cmp +
#      masked weight clamp): 0 errors in dot_add_i32_i64 / u128_cmp / sign_ntt.c
#      and byte-identical verifying 561-byte signature.
# 4. NGCC_LONG=1: repeats Optimized yuanyang-512 (unmodified & patched) with
#    x86-64 Clang if available, plus Reference yuanyang-512 at -O2 with GCC and
#    Clang.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
S34="$ROOT/sign-34/Implementations"
REF="$S34/Reference_Implementation"
OPT="$S34/Optimized_Implementation/SIG-YuanYang_DSA-x86-Performance Optimization Version"
ID="sign-34-10"

fail() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc not found"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $ID: objdump not found"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 not found"; exit 77; }
[ "$(uname -m)" = "x86_64" ] || { echo "SKIP $ID: x86_64 host required"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign34_delta2_dot_branch.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- 1. Source audit across all 6 trees ---
python3 -B - "$REF" "$OPT" <<'PYEOF'
import sys
from pathlib import Path

ref, opt = Path(sys.argv[1]), Path(sys.argv[2])
specs = [
    ("Ref 512",  ref / "yuanyang-512",  "dot_add_i32_i64", 133, 145, 152, 1250, 1251, False),
    ("Ref 1024", ref / "yuanyang-1024", "dot_add_i32_i64", 135, 147, 154, 1227, 1228, False),
    ("Ref 2048", ref / "yuanyang-2048", "dot_add_i64_i64", 135, 147, 154, 1205, 1206, False),
    ("Opt 512",  opt / "yuanyang-512",  "dot_add_i32_i64", 127, 134, 141, 1217, 1218, True),
    ("Opt 1024", opt / "yuanyang-1024", "dot_add_i32_i64", 129, 136, 143, 1206, 1207, True),
    ("Opt 2048", opt / "yuanyang-2048", "dot_add_i32_i64", 129, 136, 143, 1193, 1194, True),
]

for label, tree, fn, l_def, l_zero, l_sign, l_c0, l_c1, has_avx2 in specs:
    sn = (tree / "sign_ntt.c").read_text(encoding="utf-8").splitlines()
    assert fn + "(" in sn[l_def - 1], f"{label}: expected {fn} at :{l_def}, got {sn[l_def - 1]!r}"
    assert "if (a == 0 || b == 0)" in sn[l_zero - 1], f"{label}: zero check missing at :{l_zero}"
    assert "if (sign)" in sn[l_sign - 1], f"{label}: sign branch missing at :{l_sign}"
    assert f"{fn}(&dot_pos, &dot_neg, err0[i], action0[i]);" in sn[l_c0 - 1], f"{label}: call0 missing at :{l_c0}"
    assert f"{fn}(&dot_pos, &dot_neg, err1[i], action1[i]);" in sn[l_c1 - 1], f"{label}: call1 missing at :{l_c1}"
    if has_avx2:
        avx = (tree / "sign_ntt_avx2.c").read_text(encoding="utf-8").splitlines()
        assert avx[34].strip() == '#include "sign_ntt.c"', f"{label}: sign_ntt_avx2.c:35 changed"

opt512_sign = (opt / "yuanyang-512/sign.c").read_text(encoding="utf-8").splitlines()
assert "s1[u] = (int16_t)(-v0[u]);" in opt512_sign[515], "Opt 512 sign.c:516 changed"
assert "s2[u] = (int32_t)challenge[u] - v1[u];" in opt512_sign[516], "Opt 512 sign.c:517 changed"
opt512_vrfy = (opt / "yuanyang-512/vrfy.c").read_text(encoding="utf-8").splitlines()
vrfy_slice = "\n".join(opt512_vrfy[68:79])
assert "yuanyang_mul_mod_xn_plus_1(hs1, h, s1);" in vrfy_slice and "yuanyang_center_lift_q" in vrfy_slice, "Opt 512 vrfy.c:69-79 changed"

print("source: 6/6 trees verified (Ref 2048 uses dot_add_i64_i64 :135; other 5 trees including Opt 2048 use dot_add_i32_i64; all 3 Opt sign_ntt_avx2.c:35 include sign_ntt.c)")
PYEOF

# --- Shared Valgrind/signing driver ---
cat > "$tmp/driver.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#ifdef USE_VALGRIND
#include <valgrind/memcheck.h>
#endif
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "yuanyang_params.h"

extern DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    int mode = argc > 1 ? atoi(argv[1]) : 0;
    const char *sig_out = argc > 2 ? argv[2] : NULL;
    unsigned char seed[64];
    unsigned char m[32];
    memset(seed, 0x0b, sizeof seed);
    for (int i = 0; i < 32; i++) {
        m[i] = (unsigned char)i;
    }
    init_random_number(&drng_algorithm, seed, sizeof seed);

    unsigned long long pk_len = sig_get_pk_len_bytes();
    unsigned long long sk_len = sig_get_sk_len_bytes();
    unsigned long long sn_len = sig_get_sn_len_bytes();
    unsigned char *pk = calloc(1, (size_t)pk_len);
    unsigned char *sk = calloc(1, (size_t)sk_len);
    unsigned char *sn = calloc(1, (size_t)sn_len);
    if (!pk || !sk || !sn) {
        return 2;
    }

    if (sig_keygen(pk, &pk_len, sk, &sk_len) != 0) {
        fprintf(stderr, "sig_keygen failed\n");
        return 3;
    }

#ifdef USE_VALGRIND
    if (mode == 9) {
        volatile uint8_t secret_byte = 1;
        VALGRIND_MAKE_MEM_UNDEFINED(&secret_byte, 1);
        if (secret_byte) {
            volatile int sink = 1;
            (void)sink;
        }
        printf("mode=9 planted_control=ok\n");
        free(pk); free(sk); free(sn);
        return 0;
    }

    size_t sd_len = YUANYANG_SIGMA_DELTA_MATRIX2X2_BYTES;
    size_t sd_off = (size_t)sk_len - sd_len;
    if (mode == 1) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + sd_off, sd_len);
    }
#endif

    if (sig_sign(sk, sk_len, m, sizeof m, sn, &sn_len) != 0) {
        fprintf(stderr, "sig_sign failed\n");
        return 4;
    }
#ifdef USE_VALGRIND
    VALGRIND_MAKE_MEM_DEFINED(sn, sn_len);
#endif
    int vrc = sig_verify(pk, pk_len, sn, sn_len, m, sizeof m);
    printf("mode=%d sk_len=%llu sd_len=%u sn_len=%llu verify=%d\n",
           mode, sk_len, (unsigned)YUANYANG_SIGMA_DELTA_MATRIX2X2_BYTES, sn_len, vrc);
    if (sig_out != NULL) {
        FILE *f = fopen(sig_out, "wb");
        if (!f || fwrite(sn, 1, (size_t)sn_len, f) != (size_t)sn_len) {
            if (f) fclose(f);
            return 6;
        }
        fclose(f);
    }
    free(pk); free(sk); free(sn);
    return vrc == 0 ? 0 : 5;
}
EOF

build_opt512() {
    # $1=cc $2=omp_flag $3=march $4=srcdir $5=out_bin $6=drv_def
    cc=$1; omp=$2; march=$3; srcdir=$4; out=$5; drv_def=$6
    odir="$tmp/obj_$(basename "$out")"
    mkdir -p "$odir"
    objs=""
    cf="-std=c99 -Ofast -g $omp -march=$march -flto -fomit-frame-pointer -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1"
    for s in SIG_AlgorithmInstance.c codec.c common.c ntt.c poly_inv_ntt.c keygen/keygen.c \
        sign.c sign_ntt.c vrfy.c keygen/pairgen.c keygen/perturbation.c sampler.c prng.c \
        fpr.c fft.c keygen/fft.c keygen/security_loss.c auxfunc.c drng.c drng_algorithm.c \
        keygen/ntrugen/src/ntrugen.c keygen/ntrugen/src/bigint.c keygen/ntrugen/src/bigintgcd.c \
        keygen/ntrugen/src/cfft.c keygen/ntrugen/src/complex.c keygen/ntrugen/src/fft.c \
        keygen/ntrugen/src/twiddles9.c; do
        o="$odir/$(echo "$s" | tr / _).o"
        # shellcheck disable=SC2086
        "$cc" $cf -I"$OPT" -I"$srcdir" -I"$srcdir/keygen" -I"$srcdir/keygen/ntrugen/src" \
            -c "$srcdir/$s" -o "$o" 2>/dev/null || fail "compile failed ($cc $march $s)"
        objs="$objs $o"
    done
    for s in ntt_avx2.c sign_ntt_avx2.c; do
        o="$odir/$s.o"
        # shellcheck disable=SC2086
        "$cc" $cf -mavx2 -I"$OPT" -I"$srcdir" -I"$srcdir/keygen" -I"$srcdir/keygen/ntrugen/src" \
            -c "$srcdir/$s" -o "$o" 2>/dev/null || fail "compile failed ($cc $march $s)"
        objs="$objs $o"
    done
    for s in sysrng.c cpu_features.c; do
        o="$odir/$s.o"
        # shellcheck disable=SC2086
        "$cc" $cf -I"$OPT" -I"$srcdir" -c "$OPT/$s" -o "$o" 2>/dev/null \
            || fail "compile failed ($cc $march $s)"
        objs="$objs $o"
    done
    # shellcheck disable=SC2086
    "$cc" -std=c99 -O2 -g $drv_def -I"$srcdir" -c "$tmp/driver.c" -o "$odir/driver.o" \
        || fail "driver compile failed ($cc)"
    # shellcheck disable=SC2086
    "$cc" $cf -o "$out" "$odir/driver.o" $objs -lm 2>/dev/null || fail "link failed ($cc $march)"
}

build_ref512() {
    # $1=cc $2=out_bin $3=drv_def
    cc=$1; out=$2; drv_def=$3
    rsrc="$REF/yuanyang-512"
    odir="$tmp/obj_$(basename "$out")"
    mkdir -p "$odir"
    objs=""
    cf="-std=c99 -O2 -g -DNGCC_KATS"
    for s in common.c prng.c fpr.c fft.c auxfunc.c drng.c ntt.c codec.c poly_inv_ntt.c \
        SIG_AlgorithmInstance.c sign.c sign_ntt.c vrfy.c sampler.c keygen/keygen.c keygen/pairgen.c \
        keygen/perturbation.c keygen/fft.c keygen/security_loss.c keygen/ntrugen/src/ntrugen.c \
        keygen/ntrugen/src/bigint.c keygen/ntrugen/src/bigintgcd.c keygen/ntrugen/src/cfft.c \
        keygen/ntrugen/src/complex.c keygen/ntrugen/src/fft.c keygen/ntrugen/src/twiddles9.c \
        drng_algorithm.c; do
        o="$odir/$(echo "$s" | tr / _).o"
        # shellcheck disable=SC2086
        "$cc" $cf -I"$rsrc" -I"$rsrc/keygen" -I"$rsrc/keygen/ntrugen/src" \
            -c "$rsrc/$s" -o "$o" 2>/dev/null || fail "ref compile failed ($cc $s)"
        objs="$objs $o"
    done
    # shellcheck disable=SC2086
    "$cc" -std=c99 -O2 -g $drv_def -I"$rsrc" -c "$tmp/driver.c" -o "$odir/driver.o" \
        || fail "ref driver compile failed ($cc)"
    # shellcheck disable=SC2086
    "$cc" $cf -o "$out" "$odir/driver.o" $objs -lm 2>/dev/null || fail "ref link failed ($cc)"
}

# --- 2. Native disassembly at submitted flags (-Ofast -march=native -flto) ---
build_opt512 gcc "-fopenmp" "native" "$OPT/yuanyang-512" "$tmp/opt512_native" ""
objdump -d -l "$tmp/opt512_native" > "$tmp/opt512_native.asm"
python3 -B - "$tmp/opt512_native.asm" <<'PYEOF'
import re, sys
lines = open(sys.argv[1], encoding="utf-8", errors="replace").read().splitlines()
hits = {134: 0, 141: 0}
jcc = re.compile(r"\b(je|jne|jz|jnz|js|jns|jl|jle|jg|jge|ja|jae|jb|jbe)\b")
in_dot = False
cur_line = None
for l in lines:
    if l.endswith("():"):
        in_dot = l.startswith("dot_add_i32_i64")
        continue
    m = re.search(r"sign_ntt\.c:(\d+)$", l)
    if m:
        cur_line = int(m.group(1))
        continue
    if in_dot and cur_line in hits and jcc.search(l):
        hits[cur_line] += 1
assert hits[134] > 0 and hits[141] > 0, f"missing conditional jumps in native build: {hits}"
print(f"native objdump (-Ofast -march=native -flto): dot_add_i32_i64 keeps conditional jumps (sign_ntt.c:134 x{hits[134]}, sign_ntt.c:141 x{hits[141]})")
PYEOF

# --- 3. Valgrind memcheck on AVX2 (-Ofast -march=x86-64-v3 -flto) ---
command -v valgrind >/dev/null 2>&1 || { echo "SKIP $ID: valgrind not found"; exit 77; }
[ -f /usr/include/valgrind/memcheck.h ] || { echo "SKIP $ID: /usr/include/valgrind/memcheck.h not found"; exit 77; }

# Prepare branch-free patched copy of Opt 512 in $tmp/opt512_patched_src
cp -R "$OPT/yuanyang-512" "$tmp/opt512_patched_src"
python3 -B - "$tmp/opt512_patched_src/sign_ntt.c" <<'PYEOF'
import sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read().replace("\r\n", "\n")

old_cmp = """static int
u128_cmp(yy_u128 a, yy_u128 b)
{
\tif (a.hi != b.hi) {
\t\treturn a.hi > b.hi ? 1 : -1;
\t}
\tif (a.lo != b.lo) {
\t\treturn a.lo > b.lo ? 1 : -1;
\t}
\treturn 0;
}"""

new_cmp = """static int
u128_cmp(yy_u128 a, yy_u128 b)
{
\tuint64_t b_ab = (uint64_t)(a.lo < b.lo);
\tuint64_t d_ab = a.hi - b.hi;
\tuint64_t lt = (uint64_t)(a.hi < b.hi) | (uint64_t)(d_ab < b_ab);
\tuint64_t b_ba = (uint64_t)(b.lo < a.lo);
\tuint64_t d_ba = b.hi - a.hi;
\tuint64_t gt = (uint64_t)(b.hi < a.hi) | (uint64_t)(d_ba < b_ba);
\treturn (int)gt - (int)lt;
}"""

old_dot = """static void
dot_add_i32_i64(yy_u128 *pos, yy_u128 *neg, int32_t a, int64_t b)
{
\tuint64_t sign;
\tuint64_t aa;
\tuint64_t bb;
\tyy_u128 prod;

\tif (a == 0 || b == 0) {
\t\treturn;
\t}
\tsign = ((uint64_t)(a < 0) ^ (uint64_t)(b < 0)) & 1u;
\taa = yy_fpr_abs_i64((int64_t)a);
\tbb = yy_fpr_abs_i64(b);
\tprod = yy_mul64_wide(aa, bb);
\tif (sign) {
\t\tu128_add_assign(neg, prod);
\t} else {
\t\tu128_add_assign(pos, prod);
\t}
}"""

new_dot = """static void
dot_add_i32_i64(yy_u128 *pos, yy_u128 *neg, int32_t a, int64_t b)
{
\tuint64_t sign;
\tuint64_t aa;
\tuint64_t bb;
\tuint64_t neg_mask;
\tyy_u128 prod;
\tyy_u128 add_pos;
\tyy_u128 add_neg;

\tsign = ((uint64_t)(a < 0) ^ (uint64_t)(b < 0)) & 1u;
\taa = yy_fpr_abs_i64((int64_t)a);
\tbb = yy_fpr_abs_i64(b);
\tprod = yy_mul64_wide(aa, bb);
\tneg_mask = (uint64_t)0 - sign;
\tadd_neg.hi = prod.hi & neg_mask;
\tadd_neg.lo = prod.lo & neg_mask;
\tadd_pos.hi = prod.hi & ~neg_mask;
\tadd_pos.lo = prod.lo & ~neg_mask;
\tu128_add_assign(neg, add_neg);
\tu128_add_assign(pos, add_pos);
}"""

old_tail = """\tdot_cmp = u128_cmp(dot_pos, dot_neg);
\tif (dot_cmp <= 0) {
#if YUANYANG_SIGN_NTT_DEBUG
\t\tuint64_t abs_weight_raw;

\t\tdot_mag = dot_cmp == 0
\t\t\t? (yy_u128){ 0, 0 }
\t\t\t: u128_sub(dot_neg, dot_pos);
\t\tabs_weight_raw = u128_pow2_scale_rne(dot_mag,
\t\t\tYUANYANG_FPR_FRAC_BITS + YUANYANG_LOGD - 1u,
\t\t\tYUANYANG_SIGN_DELTA_NTT_SCALE_BITS);
\t\tprintf("ntt_weight: nonpositive dot_abs=0x%016llx%016llx "
\t\t\t"abs_raw=%llu\\n",
\t\t\t(unsigned long long)dot_mag.hi,
\t\t\t(unsigned long long)dot_mag.lo,
\t\t\t(unsigned long long)abs_weight_raw);
#endif
\t\treturn fpr_zero;
\t}
\tdot_mag = u128_sub(dot_pos, dot_neg);
\tweight.v = u128_pow2_scale_rne(dot_mag,
\t\tYUANYANG_FPR_FRAC_BITS + YUANYANG_LOGD - 1u,
\t\tYUANYANG_SIGN_DELTA_NTT_SCALE_BITS);"""

new_tail = """\tdot_cmp = u128_cmp(dot_pos, dot_neg);
\t{
\t\tuint64_t pos_mask = (uint64_t)0 - (uint64_t)(dot_cmp > 0);
\t\tdot_mag = u128_sub(dot_pos, dot_neg);
\t\tdot_mag.hi &= pos_mask;
\t\tdot_mag.lo &= pos_mask;
\t\tweight.v = u128_pow2_scale_rne(dot_mag,
\t\t\tYUANYANG_FPR_FRAC_BITS + YUANYANG_LOGD - 1u,
\t\t\tYUANYANG_SIGN_DELTA_NTT_SCALE_BITS) & pos_mask;
\t}"""

assert old_cmp in s and old_dot in s and old_tail in s, "patch targets not found"
s = s.replace(old_cmp, new_cmp, 1).replace(old_dot, new_dot, 1).replace(old_tail, new_tail, 1)
open(p, "w", encoding="utf-8").write(s)
PYEOF

parse_vg() {
    # $1=log_file $2=label $3=expect_kind (zero|planted|opt_unp|opt_pat|ref_gcc|ref_clang)
    python3 -B - "$1" "$2" "$3" <<'PYEOF'
import re, sys
log, label, kind = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(log, encoding="utf-8", errors="replace").read()
m_sum = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", text)
assert m_sum, f"{label}: missing Valgrind ERROR SUMMARY"
total = int(m_sum.group(1))

# Parse per-context counts from -v output
by_loc = {}
cur = 0
for line in text.splitlines():
    mc = re.search(r"(\d+)\s+errors in context\s+\d+\s+of\s+\d+:", line)
    if mc:
        cur = int(mc.group(1))
        continue
    if cur:
        ml = re.search(r"at 0x[0-9A-Fa-f]+:\s+([^\s(]+)\s+\(([^)]+)\)", line)
        if ml:
            fn = ml.group(1)
            loc = ml.group(2).split("/")[-1]
            by_loc[(fn, loc)] = by_loc.get((fn, loc), 0) + cur
            cur = 0

sign_ntt_errs = sum(v for (fn, loc), v in by_loc.items() if loc.startswith("sign_ntt.c:"))
dot_errs = sum(v for (fn, loc), v in by_loc.items() if fn.startswith("dot_add_i32_i64") or (fn == "u128_add_assign" and loc.startswith("sign_ntt.c:")))
cmp_errs = sum(v for (fn, loc), v in by_loc.items() if fn == "u128_cmp" or (fn.startswith("yuanyang_sign_ntt_delta2_weight") and loc == "sign_ntt.c:0"))
div_errs = sum(v for (fn, loc), v in by_loc.items() if fn.startswith("div_pow2_i64_rne"))

if kind == "zero":
    assert total == 0, f"{label}: expected 0 errors, got {total}"
    print(f"valgrind {label}: 0 errors (unmarked control)")
elif kind == "planted":
    assert total == 1, f"{label}: expected 1 planted error, got {total}"
    print(f"valgrind {label}: 1 error (planted undefined-branch control)")
elif kind == "opt_unp":
    assert total == 2040 and dot_errs == 2038 and cmp_errs == 2, (
        f"{label}: expected 2040 (dot=2038, cmp=2), got total={total}, dot={dot_errs}, cmp={cmp_errs}, by_loc={by_loc}"
    )
    print(f"valgrind {label}: {total} errors (dot_add={dot_errs}: 1019 zero-check + 1019 sign, u128_cmp={cmp_errs})")
elif kind == "opt_pat":
    assert sign_ntt_errs == 0 and dot_errs == 0 and cmp_errs == 0, (
        f"{label}: expected 0 sign_ntt.c errors after patch, got sign_ntt={sign_ntt_errs}, by_loc={by_loc}"
    )
    other = ", ".join(f"{fn}({loc})={v}" for (fn, loc), v in sorted(by_loc.items())) or "none"
    print(f"valgrind {label}: 0 errors in sign_ntt.c (dot_add=0, u128_cmp=0; downstream outside sign_ntt.c: {other})")
elif kind == "ref_clang":
    assert total == 2040 and dot_errs == 2038 and cmp_errs == 2, (
        f"{label}: expected 2040 (dot=2038, cmp=2), got total={total}, dot={dot_errs}, cmp={cmp_errs}, by_loc={by_loc}"
    )
    print(f"valgrind {label}: {total} errors (dot_add={dot_errs} at :145/:152, u128_cmp={cmp_errs})")
elif kind == "ref_gcc":
    assert dot_errs == 2038 and cmp_errs == 2 and div_errs > 0, (
        f"{label}: expected dot=2038, cmp=2, div_pow2>0; got dot={dot_errs}, cmp={cmp_errs}, div={div_errs}, by_loc={by_loc}"
    )
    print(f"valgrind {label}: {total} errors (dot_add={dot_errs} at :145/:152, u128_cmp={cmp_errs}, div_pow2_i64_rne={div_errs} at :734)")
else:
    raise ValueError(kind)
PYEOF
}

run_opt_suite() {
    # $1=cc $2=omp $3=tag
    cc=$1; omp=$2; tag=$3
    build_opt512 "$cc" "$omp" "x86-64-v3" "$OPT/yuanyang-512" "$tmp/opt_unp_$tag" "-DUSE_VALGRIND"
    build_opt512 "$cc" "$omp" "x86-64-v3" "$tmp/opt512_patched_src" "$tmp/opt_pat_$tag" "-DUSE_VALGRIND"

    valgrind --tool=memcheck --error-limit=no -v "$tmp/opt_unp_$tag" 0 "$tmp/sig_m0_$tag.bin" >"$tmp/vg_m0_$tag.log" 2>&1
    grep -q 'sn_len=561 verify=0' "$tmp/vg_m0_$tag.log" || fail "$tag mode 0 verify failed"
    parse_vg "$tmp/vg_m0_$tag.log" "Opt 512 $tag mode 0" "zero"

    valgrind --tool=memcheck --error-limit=no -v "$tmp/opt_unp_$tag" 9 >"$tmp/vg_m9_$tag.log" 2>&1
    parse_vg "$tmp/vg_m9_$tag.log" "Opt 512 $tag mode 9" "planted"

    valgrind --tool=memcheck --error-limit=no -v "$tmp/opt_unp_$tag" 1 "$tmp/sig_m1_$tag.bin" >"$tmp/vg_m1_$tag.log" 2>&1
    grep -q 'sn_len=561 verify=0' "$tmp/vg_m1_$tag.log" || fail "$tag mode 1 verify failed"
    cmp -s "$tmp/sig_m0_$tag.bin" "$tmp/sig_m1_$tag.bin" || fail "$tag mode 1 signature differs from mode 0"
    parse_vg "$tmp/vg_m1_$tag.log" "Opt 512 $tag mode 1 (unmodified)" "opt_unp"

    valgrind --tool=memcheck --error-limit=no -v "$tmp/opt_pat_$tag" 1 "$tmp/sig_pat_$tag.bin" >"$tmp/vg_pat_$tag.log" 2>&1
    grep -q 'sn_len=561 verify=0' "$tmp/vg_pat_$tag.log" || fail "$tag patched verify failed"
    cmp -s "$tmp/sig_m0_$tag.bin" "$tmp/sig_pat_$tag.bin" || fail "$tag patched signature differs from unmodified"
    parse_vg "$tmp/vg_pat_$tag.log" "Opt 512 $tag mode 1 (patched)" "opt_pat"
    printf 'signature control Opt 512 %s: unmodified and branch-free patched produce byte-identical 561-byte verifying signatures\n' "$tag"
}

run_opt_suite gcc "-fopenmp" "gcc"

if [ "${NGCC_LONG:-0}" = "1" ]; then
    clang_bin=""
    for c in /usr/bin/clang-21 /usr/bin/clang clang-21 clang; do
        if command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
            clang_bin=$c
            break
        fi
    done
    if [ -n "$clang_bin" ]; then
        run_opt_suite "$clang_bin" "-fopenmp-simd" "clang"
    else
        echo "note: x86_64 clang not found; skipping Clang Optimized check"
    fi

    build_ref512 gcc "$tmp/ref_gcc" "-DUSE_VALGRIND"
    valgrind --tool=memcheck --error-limit=no -v "$tmp/ref_gcc" 1 >"$tmp/vg_ref_gcc.log" 2>&1
    grep -q 'sn_len=561 verify=0' "$tmp/vg_ref_gcc.log" || fail "Ref 512 GCC verify failed"
    parse_vg "$tmp/vg_ref_gcc.log" "Ref 512 gcc -O2 mode 1" "ref_gcc"

    if [ -n "$clang_bin" ]; then
        build_ref512 "$clang_bin" "$tmp/ref_clang" "-DUSE_VALGRIND"
        valgrind --tool=memcheck --error-limit=no -v "$tmp/ref_clang" 1 >"$tmp/vg_ref_clang.log" 2>&1
        grep -q 'sn_len=561 verify=0' "$tmp/vg_ref_clang.log" || fail "Ref 512 Clang verify failed"
        parse_vg "$tmp/vg_ref_clang.log" "Ref 512 clang -O2 mode 1" "ref_clang"
    fi
fi

printf 'CONFIRMED %s\n' "$ID"
