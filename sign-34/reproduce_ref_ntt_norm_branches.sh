#!/bin/sh
# sign-34-11: Reference YuanYang.DSA signing NTT normalizers qntt_norm_i32
# (ntt.c) and q2_norm_i32 (sign_ntt.c) compile to secret-dependent branches at
# shipped GCC -O2 (and Ref Clang -O2/-O3 for q2_norm_i32) across 512/1024/2048.
#
# Critical scope correction verified live: shipped Optimized Makefile flags
# (-Ofast -fopenmp -march=native -flto and GENERIC_CFLAGS -Ofast -march=x86-64)
# auto-vectorize BOTH helpers branchlessly across 512/1024/2048 (0 Valgrind
# contexts, 0 secret jumps); Optimized only branches under non-shipped -O2.
#
# Checks:
# 1. Source audit across all 6 trees ({Ref,Opt} x yuanyang-{512,1024,2048}):
#    exact line numbers for qntt_norm_i32, q2_norm_i32, branchless *_i64
#    companions, AVX2 includes, and shipped Makefile flags.
# 2. Disassembly (objdump -d -l) across all 3 sizes (512, 1024, 2048):
#    - Shipped Ref GCC -O2: conditional jumps in qntt_encode_i32 and
#      crt_precompute_i32 across all 3 sizes.
#    - Shipped Opt GCC -Ofast -fopenmp -march=native -mavx2 (and GENERIC
#      -Ofast -march=x86-64): 0 conditional jumps in both normalizers.
# 3. Valgrind Memcheck on yuanyang-512 (tainting ONLY f,g,F,G):
#    - untainted controls (Ref GCC -O2, Opt GCC -Ofast): 0 errors
#    - Ref GCC -O2 (shipped): 8 qntt_norm_i32 + 4 q2_norm_i32 contexts
#    - Ref x86_64 Clang -O2 (when available): 0 qntt_norm_i32 + 4 q2_norm_i32 contexts
#    - Opt GCC -Ofast -fopenmp -march=x86-64-v3 -flto (shipped Opt): 0 + 0
#    - Opt GCC -O2 (non-shipped): 8 + 4
# 4. Patched control on Ref GCC -O2: delegating qntt_norm_i32/q2_norm_i32 to
#    existing qntt_norm_i64/q2_norm_i64 reduces both to 0 contexts with
#    byte-identical verifying 561-byte signature.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
S34="$ROOT/sign-34/Implementations"
REF="$S34/Reference_Implementation"
OPT="$S34/Optimized_Implementation/SIG-YuanYang_DSA-x86-Performance Optimization Version"
ID="sign-34-11"

fail() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc not found"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $ID: objdump not found"; exit 77; }
command -v valgrind >/dev/null 2>&1 || { echo "SKIP $ID: valgrind not found"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 not found"; exit 77; }
[ -f /usr/include/valgrind/memcheck.h ] || { echo "SKIP $ID: /usr/include/valgrind/memcheck.h not found"; exit 77; }

clang_bin=""
for c in "${CLANG:-}" /usr/bin/clang /usr/bin/clang-21 clang; do
    [ -n "$c" ] || continue
    if command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
        clang_bin=$c
        break
    fi
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign34_ref_ntt_norm.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- 1. Source & Makefile audit across all 6 trees ---
python3 -B - "$REF" "$OPT" <<'PYEOF'
import sys
from pathlib import Path

ref, opt = Path(sys.argv[1]), Path(sys.argv[2])
specs = [
    ("Ref 512",  ref / "yuanyang-512",  106, 62, False),
    ("Ref 1024", ref / "yuanyang-1024", 101, 64, False),
    ("Ref 2048", ref / "yuanyang-2048", 106, 64, False),
    ("Opt 512",  opt / "yuanyang-512",  110, 56, True),
    ("Opt 1024", opt / "yuanyang-1024", 105, 58, True),
    ("Opt 2048", opt / "yuanyang-2048", 105, 58, True),
]
for label, d, l_q1, l_q2, is_opt in specs:
    ntt = (d / "ntt.c").read_text(encoding="utf-8", errors="replace").splitlines()
    sntt = (d / "sign_ntt.c").read_text(encoding="utf-8", errors="replace").splitlines()
    assert "qntt_norm_i32(" in ntt[l_q1 - 1], f"{label}: qntt_norm_i32 missing at :{l_q1}"
    assert "if (x >= 0)" in "\n".join(ntt[l_q1 : l_q1 + 10]), f"{label}: qntt_norm_i32 branch missing"
    assert "qntt_norm_i64(" in "\n".join(ntt), f"{label}: qntt_norm_i64 missing"
    assert "q2_norm_i32(" in sntt[l_q2 - 1], f"{label}: q2_norm_i32 missing at :{l_q2}"
    assert "if (x >= 0 && x < (int32_t)Q2NTT)" in "\n".join(sntt[l_q2 : l_q2 + 6]), f"{label}: q2_norm_i32 branch missing"
    assert "q2_norm_i64(" in "\n".join(sntt), f"{label}: q2_norm_i64 missing"
    if is_opt:
        na = (d / "ntt_avx2.c").read_text(encoding="utf-8", errors="replace").splitlines()
        sa = (d / "sign_ntt_avx2.c").read_text(encoding="utf-8", errors="replace").splitlines()
        assert na[29].strip() == '#include "ntt.c"', f"{label}: ntt_avx2.c:30 changed"
        assert sa[34].strip() == '#include "sign_ntt.c"', f"{label}: sign_ntt_avx2.c:35 changed"
    else:
        mk = (d / "Makefile").read_text(encoding="utf-8", errors="replace")
        assert "-O2" in mk, f"{label}: Ref Makefile missing -O2"

opt_mk = (opt / "Makefile").read_text(encoding="utf-8", errors="replace")
assert "-Ofast" in opt_mk and "-march=native" in opt_mk and "-flto" in opt_mk
assert "GENERIC_CFLAGS" in opt_mk and "-march=x86-64" in opt_mk
print("source: 6/6 trees verified (qntt_norm_i32/q2_norm_i32 + branchless *_i64 companions; Ref ships -O2, Opt ships -Ofast -march=native -flto)")
PYEOF

# --- 2. Disassembly across 512/1024/2048 (Ref -O2 vs Opt -Ofast) ---
for sz in 512 1024 2048; do
    rd="$REF/yuanyang-$sz"
    od="$OPT/yuanyang-$sz"
    gcc -std=c99 -O2 -g -w -I"$rd" -c "$rd/ntt.c" -o "$tmp/ref_${sz}_ntt.o"
    gcc -std=c99 -O2 -g -w -I"$rd" -c "$rd/sign_ntt.c" -o "$tmp/ref_${sz}_sntt.o"
    gcc -std=c99 -Ofast -fopenmp -march=native -mavx2 -fomit-frame-pointer -g -w \
        -DYUANYANG_HAVE_AVX2_IMPL=1 -I"$OPT" -I"$od" -c "$od/ntt_avx2.c" -o "$tmp/opt_${sz}_ntt.o"
    gcc -std=c99 -Ofast -fopenmp -march=native -mavx2 -fomit-frame-pointer -g -w \
        -DYUANYANG_HAVE_AVX2_IMPL=1 -I"$OPT" -I"$od" -c "$od/sign_ntt_avx2.c" -o "$tmp/opt_${sz}_sntt.o"
    gcc -std=c99 -Ofast -fopenmp -march=x86-64 -fomit-frame-pointer -g -w \
        -I"$OPT" -I"$od" -c "$od/ntt.c" -o "$tmp/optg_${sz}_ntt.o"
    gcc -std=c99 -Ofast -fopenmp -march=x86-64 -fomit-frame-pointer -g -w \
        -I"$OPT" -I"$od" -c "$od/sign_ntt.c" -o "$tmp/optg_${sz}_sntt.o"
done

python3 -B - "$tmp" <<'PYEOF'
import re, subprocess, sys
from pathlib import Path

tmp = Path(sys.argv[1])
jcc = re.compile(r"\b(je|jne|jz|jnz|js|jns|jl|jle|jg|jge|ja|jae|jb|jbe)\b")

def count_jcc_in_fn(obj, src_file, line_lo, line_hi):
    out = subprocess.check_output(["objdump", "-d", "-l", str(obj)], text=True, errors="replace")
    cur_f, cur_l = "", 0
    hits = 0
    for l in out.splitlines():
        m = re.search(r"([^/\s]+\.c):(\d+)(?:\s+\(discriminator \d+\))?$", l.strip())
        if m:
            cur_f, cur_l = m.group(1), int(m.group(2))
            continue
        if cur_f == src_file and line_lo <= cur_l <= line_hi and jcc.search(l):
            hits += 1
    return hits

for sz, (rq1, rq2, oq1, oq2) in [
    (512,  ((106, 130), (62, 74), (110, 134), (56, 68))),
    (1024, ((101, 125), (64, 76), (105, 129), (58, 70))),
    (2048, ((106, 130), (64, 76), (105, 129), (58, 70))),
]:
    r1 = count_jcc_in_fn(tmp / f"ref_{sz}_ntt.o", "ntt.c", *rq1)
    r2 = count_jcc_in_fn(tmp / f"ref_{sz}_sntt.o", "sign_ntt.c", *rq2)
    o1 = count_jcc_in_fn(tmp / f"opt_{sz}_ntt.o", "ntt.c", *oq1)
    o2 = count_jcc_in_fn(tmp / f"opt_{sz}_sntt.o", "sign_ntt.c", *oq2)
    g1 = count_jcc_in_fn(tmp / f"optg_{sz}_ntt.o", "ntt.c", *oq1)
    g2 = count_jcc_in_fn(tmp / f"optg_{sz}_sntt.o", "sign_ntt.c", *oq2)
    assert r1 > 0 and r2 > 0, f"Ref {sz} -O2 expected branches in both normalizers, got qntt={r1}, q2={r2}"
    assert o1 == 0 and o2 == 0, f"Opt {sz} -Ofast -march=native expected 0 branches, got qntt={o1}, q2={o2}"
    assert g1 == 0 and g2 == 0, f"Opt {sz} GENERIC -Ofast -march=x86-64 expected 0 branches, got qntt={g1}, q2={g2}"
    print(f"objdump yuanyang-{sz}: Ref -O2 jcc=(qntt:{r1}, q2:{r2}) vs Opt -Ofast -march=native=(0, 0) & GENERIC -Ofast=(0, 0)")
PYEOF

# --- 3. Valgrind Memcheck driver (taints ONLY f,g,F,G = sk + YUANYANG_H_BYTES, len 4*D) ---
cat > "$tmp/driver.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "yuanyang_params.h"

extern DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    const char *cmd = argc > 1 ? argv[1] : "0";
    const char *key_file = argc > 2 ? argv[2] : NULL;
    const char *sig_out = argc > 3 ? argv[3] : NULL;
    unsigned char seed[64], sign_seed[64], msg[32];
    memset(seed, 0x0b, sizeof(seed));
    memset(sign_seed, 0x1b, sizeof(sign_seed));
    for (int i = 0; i < 32; i++) msg[i] = (unsigned char)i;

    unsigned long long pk_len = sig_get_pk_len_bytes();
    unsigned long long sk_len = sig_get_sk_len_bytes();
    unsigned long long sn_len = sig_get_sn_len_bytes();
    unsigned char *pk = calloc(1, (size_t)pk_len);
    unsigned char *sk = calloc(1, (size_t)sk_len);
    unsigned char *sn = calloc(1, (size_t)sn_len);
    if (!pk || !sk || !sn) return 2;

    if (strcmp(cmd, "genkey") == 0) {
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        if (sig_keygen(pk, &pk_len, sk, &sk_len) != 0) return 3;
        FILE *f = fopen(key_file, "wb");
        if (!f || fwrite(pk, 1, (size_t)pk_len, f) != (size_t)pk_len ||
            fwrite(sk, 1, (size_t)sk_len, f) != (size_t)sk_len) {
            if (f) fclose(f);
            return 7;
        }
        fclose(f);
        free(pk); free(sk); free(sn);
        return 0;
    }

    int taint = atoi(cmd);
    FILE *kf = fopen(key_file, "rb");
    if (!kf || fread(pk, 1, (size_t)pk_len, kf) != (size_t)pk_len ||
        fread(sk, 1, (size_t)sk_len, kf) != (size_t)sk_len) {
        if (kf) fclose(kf);
        return 8;
    }
    fclose(kf);
    init_random_number(&drng_algorithm, sign_seed, sizeof(sign_seed));

    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + YUANYANG_H_BYTES, 4u * YUANYANG_D);
    }
    int rc = sig_sign(sk, sk_len, msg, sizeof(msg), sn, &sn_len);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(sn, (size_t)sn_len);
    int vrc = sig_verify(pk, pk_len, sn, sn_len, msg, sizeof(msg));
    printf("taint=%d rc=%d verify=%d sn_len=%llu\n", taint, rc, vrc, sn_len);
    if (sig_out != NULL) {
        FILE *f = fopen(sig_out, "wb");
        if (!f || fwrite(sn, 1, (size_t)sn_len, f) != (size_t)sn_len) {
            if (f) fclose(f);
            return 6;
        }
        fclose(f);
    }
    free(pk); free(sk); free(sn);
    return (rc == 0 && vrc == 0) ? 0 : 4;
}
EOF

build_ref512() {
    cc=$1; cf=$2; srcdir=$3; out=$4
    (
        cd "$srcdir"
        # shellcheck disable=SC2086
        "$cc" -std=c99 $cf -g -w -DNGCC_KATS -I. -Ikeygen -Ikeygen/ntrugen/src \
            "$tmp/driver.c" common.c prng.c fpr.c fft.c auxfunc.c drng.c ntt.c codec.c poly_inv_ntt.c \
            SIG_AlgorithmInstance.c sign.c sign_ntt.c vrfy.c sampler.c keygen/keygen.c keygen/pairgen.c \
            keygen/perturbation.c keygen/fft.c keygen/security_loss.c keygen/ntrugen/src/ntrugen.c \
            keygen/ntrugen/src/bigint.c keygen/ntrugen/src/bigintgcd.c keygen/ntrugen/src/cfft.c \
            keygen/ntrugen/src/complex.c keygen/ntrugen/src/fft.c keygen/ntrugen/src/twiddles9.c \
            drng_algorithm.c -lm -o "$out" 2>/dev/null
    ) || fail "ref build failed ($out)"
}

build_opt512() {
    cc=$1; cf=$2; srcdir=$3; out=$4
    odir="$tmp/obj_$(basename "$out")"
    mkdir -p "$odir"
    # shellcheck disable=SC2086
    "$cc" -std=c99 $cf -mavx2 -g -w -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1 \
        -I"$OPT" -I"$srcdir" -I"$srcdir/keygen" -I"$srcdir/keygen/ntrugen/src" \
        -c "$srcdir/ntt_avx2.c" -o "$odir/ntt_avx2.o" 2>/dev/null || fail "opt avx2 compile failed"
    # shellcheck disable=SC2086
    "$cc" -std=c99 $cf -mavx2 -g -w -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1 \
        -I"$OPT" -I"$srcdir" -I"$srcdir/keygen" -I"$srcdir/keygen/ntrugen/src" \
        -c "$srcdir/sign_ntt_avx2.c" -o "$odir/sign_ntt_avx2.o" 2>/dev/null || fail "opt avx2 compile failed"
    (
        cd "$srcdir"
        # shellcheck disable=SC2086
        "$cc" -std=c99 $cf -g -w -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1 \
            -I"$OPT" -I. -Ikeygen -Ikeygen/ntrugen/src \
            "$tmp/driver.c" "$odir/ntt_avx2.o" "$odir/sign_ntt_avx2.o" \
            "$OPT/sysrng.c" "$OPT/cpu_features.c" \
            SIG_AlgorithmInstance.c codec.c common.c ntt.c poly_inv_ntt.c keygen/keygen.c \
            sign.c sign_ntt.c vrfy.c keygen/pairgen.c keygen/perturbation.c sampler.c prng.c \
            fpr.c fft.c keygen/fft.c keygen/security_loss.c auxfunc.c drng.c drng_algorithm.c \
            keygen/ntrugen/src/ntrugen.c keygen/ntrugen/src/bigint.c keygen/ntrugen/src/bigintgcd.c \
            keygen/ntrugen/src/cfft.c keygen/ntrugen/src/complex.c keygen/ntrugen/src/fft.c \
            keygen/ntrugen/src/twiddles9.c -lm -o "$out" 2>/dev/null
    ) || fail "opt build failed ($out)"
}

parse_vg() {
    # $1=log $2=label $3=exp_q1 $4=exp_q2 $5=expect_total_zero
    python3 -B - "$1" "$2" "$3" "$4" "$5" <<'PYEOF'
import re, sys
log, label, eq1, eq2, ztot = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
text = open(log, encoding="utf-8", errors="replace").read()
ms = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", text)
assert ms, f"{label}: missing Valgrind ERROR SUMMARY"
total = int(ms.group(1))
if ztot:
    assert total == 0, f"{label}: expected 0 total errors, got {total}"
    print(f"valgrind {label}: 0 errors (untainted control)")
    sys.exit(0)

q1_ctx = 0
q2_ctx = 0
lines = text.splitlines()
for i, l in enumerate(lines):
    if "Conditional jump or move depends on uninitialised value" in l:
        window = "\n".join(lines[i : i + 8])
        if "qntt_norm_i32" in window or re.search(r"\(ntt\.c:(10[6-9]|11[0-9]|12[0-9]|13[0-4])\)", window):
            q1_ctx += 1
        elif "q2_norm_i32" in window or re.search(r"\(sign_ntt\.c:(5[6-9]|6[0-9]|7[0-4])\)", window):
            q2_ctx += 1

assert q1_ctx == eq1 and q2_ctx == eq2, f"{label}: expected (qntt_norm_i32={eq1}, q2_norm_i32={eq2}), got ({q1_ctx}, {q2_ctx})"
print(f"valgrind {label}: qntt_norm_i32={q1_ctx}, q2_norm_i32={q2_ctx} contexts")
PYEOF
}

build_ref512 gcc "-O2" "$REF/yuanyang-512" "$tmp/ref512_gcc_O2"
build_opt512 gcc "-Ofast -fopenmp -march=x86-64-v3 -flto -fomit-frame-pointer" "$OPT/yuanyang-512" "$tmp/opt512_gcc_Ofast"
build_opt512 gcc "-O2 -march=x86-64-v3" "$OPT/yuanyang-512" "$tmp/opt512_gcc_O2"

"$tmp/ref512_gcc_O2" genkey "$tmp/keypair.bin" || fail "native keygen failed"

valgrind --tool=memcheck --error-limit=no "$tmp/ref512_gcc_O2" 0 "$tmp/keypair.bin" "$tmp/sig_ref.bin" >"$tmp/vg_r_clean.log" 2>&1
grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_r_clean.log" || fail "Ref clean verify failed"
parse_vg "$tmp/vg_r_clean.log" "Ref 512 gcc -O2 clean" 0 0 1

valgrind --tool=memcheck --error-limit=no "$tmp/ref512_gcc_O2" 1 "$tmp/keypair.bin" >"$tmp/vg_r_O2.log" 2>&1
grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_r_O2.log" || fail "Ref tainted verify failed"
parse_vg "$tmp/vg_r_O2.log" "Ref 512 gcc -O2 (shipped)" 8 4 0

valgrind --tool=memcheck --error-limit=no "$tmp/opt512_gcc_Ofast" 0 "$tmp/keypair.bin" >"$tmp/vg_o_clean.log" 2>&1
parse_vg "$tmp/vg_o_clean.log" "Opt 512 gcc -Ofast clean" 0 0 1

valgrind --tool=memcheck --error-limit=no "$tmp/opt512_gcc_Ofast" 1 "$tmp/keypair.bin" >"$tmp/vg_o_Ofast.log" 2>&1
grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_o_Ofast.log" || fail "Opt -Ofast verify failed"
parse_vg "$tmp/vg_o_Ofast.log" "Opt 512 gcc -Ofast -march=x86-64-v3 -flto (shipped)" 0 0 0

valgrind --tool=memcheck --error-limit=no "$tmp/opt512_gcc_O2" 1 "$tmp/keypair.bin" >"$tmp/vg_o_O2.log" 2>&1
grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_o_O2.log" || fail "Opt -O2 verify failed"
parse_vg "$tmp/vg_o_O2.log" "Opt 512 gcc -O2 (non-shipped)" 8 4 0

if [ -n "$clang_bin" ]; then
    build_ref512 "$clang_bin" "-O2" "$REF/yuanyang-512" "$tmp/ref512_clang_O2"
    valgrind --tool=memcheck --error-limit=no "$tmp/ref512_clang_O2" 1 "$tmp/keypair.bin" >"$tmp/vg_r_cO2.log" 2>&1
    grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_r_cO2.log" || fail "Ref Clang -O2 verify failed"
    parse_vg "$tmp/vg_r_cO2.log" "Ref 512 clang -O2" 0 4 0
fi

# --- 4. Patched control on Ref GCC -O2 (delegate to existing *_i64 helpers) ---
cp -R "$REF/yuanyang-512" "$tmp/ref512_patched"
python3 -B - "$tmp/ref512_patched/ntt.c" "$tmp/ref512_patched/sign_ntt.c" <<'PYEOF'
import sys
ntt_p, sntt_p = sys.argv[1], sys.argv[2]

ns = open(ntt_p, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
old_q1 = """static inline uint32_t
qntt_norm_i32(int32_t x)
{
\t/*
\t * Same idea as Falcon's mq_conv_small(): if x < 0, add the modulus to
\t * obtain its representative in 0..QNTT-1.
\t */
\tif (x >= 0) {
\t\tuint32_t ux;

\t\tux = (uint32_t)x;
\t\treturn ux < QNTT ? ux : ux - QNTT;
\t}
\tif (x > -(int32_t)QNTT) {
\t\treturn QNTT + (uint32_t)x;
\t}
\t{
\t\tint64_t r;

\t\tr = (int64_t)x % (int64_t)QNTT;
\t\tif (r < 0) {
\t\t\tr += QNTT;
\t\t}
\t\treturn (uint32_t)r;
\t}
}"""
new_q1 = """static inline uint32_t qntt_norm_i64(int64_t x);
static inline uint32_t
qntt_norm_i32(int32_t x)
{
\treturn qntt_norm_i64((int64_t)x);
}"""
assert old_q1 in ns, "qntt_norm_i32 patch target not found"
open(ntt_p, "w", encoding="utf-8").write(ns.replace(old_q1, new_q1, 1))

ss = open(sntt_p, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
old_q2 = """static uint32_t
q2_norm_i32(int32_t x)
{
\tif (x >= 0 && x < (int32_t)Q2NTT) {
\t\treturn (uint32_t)x;
\t}
\tif (x < 0 && x > -(int32_t)Q2NTT) {
\t\treturn Q2NTT + (uint32_t)x;
\t}
\treturn q2_norm_i64(x);
}"""
new_q2 = """static uint32_t
q2_norm_i32(int32_t x)
{
\treturn q2_norm_i64((int64_t)x);
}"""
assert old_q2 in ss, "q2_norm_i32 patch target not found"
open(sntt_p, "w", encoding="utf-8").write(ss.replace(old_q2, new_q2, 1))
PYEOF

build_ref512 gcc "-O2" "$tmp/ref512_patched" "$tmp/ref512_patched_bin"
valgrind --tool=memcheck --error-limit=no "$tmp/ref512_patched_bin" 1 "$tmp/keypair.bin" "$tmp/sig_pat.bin" >"$tmp/vg_r_pat.log" 2>&1
grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_r_pat.log" || fail "Ref patched verify failed"
cmp -s "$tmp/sig_ref.bin" "$tmp/sig_pat.bin" || fail "Ref patched signature differs"
parse_vg "$tmp/vg_r_pat.log" "Ref 512 gcc -O2 patched (*_i64 delegation)" 0 0 0
echo "signature control: Ref 512 patched delegation produces byte-identical verifying 561-byte signature"

if [ -n "$clang_bin" ]; then
    CLANG_NOTE="; Ref 512 clang -O2 0+4"
else
    CLANG_NOTE=" (x86_64 clang unavailable, skipped)"
fi
printf 'CONFIRMED %s: 6/6 source/Makefile audit; 512/1024/2048 GCC objdump (Ref -O2 branches vs Opt -Ofast -march=native & GENERIC -Ofast 0/0); yuanyang-512 Valgrind Memcheck (Ref GCC -O2 clean 0, tainted 8+4; Opt GCC -Ofast clean 0, tainted 0+0; non-shipped Opt GCC -O2 8+4%s; patched Ref GCC -O2 0+0 byte-identical 561B sig)\n' "$ID" "$CLANG_NOTE"
