#!/bin/sh
# sign-22-15: Rhyme signing reductions in creduce (include/reduce.h:21, shipped
# GCC -O2/-O3 across all 16 trees, plus freeze2q at :36 via pack_w) and
# zpntt.c:17,22,25 (Clang -O2/-O3) compile to secret-dependent branches.
#
# Checks:
# 1. Source & byte-identity audit of include/reduce.h and src/zpntt.c across
#    all 16 Rhyme trees (Ref/Opt x SM3/SHAKE x 128/256/384/512).
# 2. Disassembly (objdump -d -l):
#    - Opt Rhyme-SM3-128 at exact shipped GCC -O3 -march=native -mavx2
#      -DUSE_AVX2_SM3: confirms conditional jump at reduce.h:21 in rhyme128_ntt.
#    - Ref Rhyme-SM3-128 at x86_64 Clang -O3: confirms conditional jumps at
#      zpntt.c:17,22,25 in rhyme128_zpntt_fwd.
# 3. Valgrind Memcheck taint verification on sig_sign (Rhyme-SM3-128, warmed
#    lazy init, tainting ONLY secret bytes sk + CRYPTO_PUBLICKEYBYTES):
#    - untainted controls: 0 errors on Ref GCC -O3 and Ref Clang -O3
#    - Ref GCC -O3 (shipped Ref) & Opt GCC -O3 -march=x86-64-v3 -mavx2
#      -DUSE_AVX2_SM3: 0 zpntt.c, >0 reduce.h:21, >=1 reduce.h:36
#    - Ref x86_64 Clang -O3: >0 zpntt.c:17,22,25, 0 reduce.h
#    - NGCC_LONG=1 adds Ref GCC -O2 (harness default) and Ref Clang -O2.
# 4. Local branchless patch with compiler barrier: verified 0 reduce.h and
#    0 zpntt.c Valgrind hits under BOTH GCC -O3 and Clang -O3, producing
#    byte-identical verifying signatures.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
T="$ROOT/sign-22/Implementations and Test_Vectors/Implementations"
ID="sign-22-15"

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
[ -n "$clang_bin" ] || { echo "SKIP $ID: x86_64 clang not found"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign22_creduce_zpntt.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- 1. Source & byte-identity audit across all 16 trees ---
python3 -B - "$T" <<'PYEOF'
import hashlib, sys
from pathlib import Path

base = Path(sys.argv[1])
trees = sorted(base.glob("*/*/*"))
assert len(trees) == 16, f"expected 16 trees, got {len(trees)}"
for rel, pref in [
    ("include/reduce.h", "db742e0d621ed395"),
    ("src/zpntt.c", "99d8db1d5fab0e11"),
]:
    digs = {hashlib.sha256((t / rel).read_bytes()).hexdigest()[:16] for t in trees}
    assert digs == {pref}, f"{rel}: hash mismatch {digs} != {{{pref}}}"

t0 = trees[0]
rh = (t0 / "include/reduce.h").read_text(encoding="utf-8", errors="replace").splitlines()
zp = (t0 / "src/zpntt.c").read_text(encoding="utf-8", errors="replace").splitlines()
pk = (t0 / "src/packing.c").read_text(encoding="utf-8", errors="replace").splitlines()
assert "if (t > Q / 2) t -= Q;" in rh[20]
assert "if (t < -(Q / 2)) t += Q;" in rh[21]
assert "if (t < 0) t += DQ;" in rh[35]
assert "return r >= P ? r - P : r;" in zp[16]
assert "return r >= P ? r - P : r;" in zp[21]
assert "return a >= b ? a - b : a + P - b;" in zp[24]
assert "freeze2q(w[i].coeffs[j])" in pk[81]
print("source: include/reduce.h (:21,:22,:36) and src/zpntt.c (:17,:22,:25) byte-identical across 16/16 trees")
PYEOF

ref128="$T/Reference_Implementation/Rhyme-SM3/Rhyme-SM3-128"
opt128="$T/Optimized_Implementation/Rhyme-SM3/Rhyme-SM3-128"

# --- Shared driver (warms lazy tables/zpntt_init, then taints secret tail of sk) ---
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
#include "params.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    const char *cmd = argc > 1 ? argv[1] : "0";
    const char *key_file = argc > 2 ? argv[2] : NULL;
    const char *sig_out = argc > 3 ? argv[3] : NULL;
    unsigned char seed[48], sign_seed[48], msg1[24], msg2[24];
    for (int i = 0; i < 48; i++) { seed[i] = (unsigned char)(0x10 + i); sign_seed[i] = (unsigned char)(0x60 + i); }
    for (int i = 0; i < 24; i++) { msg1[i] = (unsigned char)i; msg2[i] = (unsigned char)(0x80 + i); }

    unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    unsigned char sn1[CRYPTO_BYTES], sn2[CRYPTO_BYTES];
    unsigned long long pk_len = sizeof(pk), sk_len = sizeof(sk);
    unsigned long long sn1_len = sizeof(sn1), sn2_len = sizeof(sn2);

    if (strcmp(cmd, "genkey") == 0) {
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        if (sig_keygen(pk, &pk_len, sk, &sk_len) != 0) return 2;
        FILE *f = fopen(key_file, "wb");
        if (!f || fwrite(pk, 1, sizeof(pk), f) != sizeof(pk) || fwrite(sk, 1, sizeof(sk), f) != sizeof(sk)) {
            if (f) fclose(f);
            return 7;
        }
        fclose(f);
        return 0;
    }

    int taint = atoi(cmd);
    FILE *kf = fopen(key_file, "rb");
    if (!kf || fread(pk, 1, sizeof(pk), kf) != sizeof(pk) || fread(sk, 1, sizeof(sk), kf) != sizeof(sk)) {
        if (kf) fclose(kf);
        return 8;
    }
    fclose(kf);

    init_random_number(&drng_algorithm, sign_seed, sizeof(sign_seed));
    /* Warm up lazy zpntt_init / encoding tables with an untainted call */
    if (sig_sign(sk, sk_len, msg1, sizeof(msg1), sn1, &sn1_len) != 0) return 3;
    if (sig_verify(pk, pk_len, sn1, sn1_len, msg1, sizeof(msg1)) != 0) return 4;

#ifdef USE_VALGRIND
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + CRYPTO_PUBLICKEYBYTES,
                                    (size_t)sk_len - CRYPTO_PUBLICKEYBYTES);
    }
#endif
    int rc = sig_sign(sk, sk_len, msg2, sizeof(msg2), sn2, &sn2_len);
#ifdef USE_VALGRIND
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(&sn2_len, sizeof(sn2_len));
    VALGRIND_MAKE_MEM_DEFINED(sn2, sizeof(sn2));
#endif
    int vrc = sig_verify(pk, pk_len, sn2, sn2_len, msg2, sizeof(msg2));
    printf("taint=%d rc=%d vrc=%d sn_len=%llu\n", taint, rc, vrc, sn2_len);
    if (sig_out != NULL) {
        FILE *f = fopen(sig_out, "wb");
        if (!f || fwrite(sn2, 1, (size_t)sn2_len, f) != (size_t)sn2_len) {
            if (f) fclose(f);
            return 6;
        }
        fclose(f);
    }
    return (rc == 0 && vrc == 0) ? 0 : 5;
}
EOF

CORE_REF="src/poly.c src/ntt.c src/ntt_tables.c src/sampler.c src/encoding.c src/packing.c src/sign.c src/zpntt.c src/symmetric-shake.c sm3.c sm3_xof.c rhyme_xof.c src/keygen/kg_main.c src/keygen/kg_solver.c src/keygen/kg_zint.c src/keygen/kg_ntt.c src/keygen/kg_primes.c randombytes.c auxfunc.c drng.c SIG_AlgorithmInstance.c"
CORE_OPT="src/poly.c src/ntt.c src/ntt_tables.c src/sampler.c src/encoding.c src/packing.c src/sign.c src/zpntt.c src/symmetric-shake.c sm3.c sm3_xof.c simd/sm3_avx2.c rhyme_xof.c src/keygen/kg_main.c src/keygen/kg_solver.c src/keygen/kg_zint.c src/keygen/kg_ntt.c src/keygen/kg_primes.c randombytes.c auxfunc.c drng.c SIG_AlgorithmInstance.c"

build_rhyme() {
    # $1=cc $2=flags $3=srcdir $4=srcs $5=out_bin
    cc=$1; fl=$2; sd=$3; sc=$4; out=$5
    (
        cd "$sd"
        # shellcheck disable=SC2086
        "$cc" $fl -std=c99 -g -w -Wno-implicit-function-declaration \
            -I. -Iinclude -Isrc/keygen \
            -DRHYME_NO_AES -DRHYME_MODE=128 -DOUTPUT_BLANK_TEST_VECTORS=0 \
            '-DALGORITHM_INSTANCE="Rhyme-SM3-128"' \
            "$tmp/driver.c" $sc -lm -o "$out"
    ) || fail "build failed ($out)"
}

# --- 2. Disassembly checks ---
build_rhyme gcc "-O3 -march=native -mavx2 -DUSE_AVX2_SM3" "$opt128" "$CORE_OPT" "$tmp/opt_shipped"
objdump -d -l "$tmp/opt_shipped" > "$tmp/opt_shipped.asm"
build_rhyme "$clang_bin" "-O3" "$ref128" "$CORE_REF" "$tmp/ref_clang_asm"
objdump -d -l "$tmp/ref_clang_asm" > "$tmp/ref_clang.asm"

python3 -B - "$tmp/opt_shipped.asm" "$tmp/ref_clang.asm" <<'PYEOF'
import re, sys
jcc = re.compile(r"\b(je|jne|jz|jnz|js|jns|jl|jle|jg|jge|ja|jae|jb|jbe)\b")

def count_jcc(path, target_file, target_lines):
    counts = {ln: 0 for ln in target_lines}
    cur_f, cur_l = "", 0
    for l in open(path, encoding="utf-8", errors="replace"):
        m = re.search(r"([^/\s]+\.[ch]):(\d+)(?:\s+\(discriminator \d+\))?$", l.strip())
        if m:
            cur_f, cur_l = m.group(1), int(m.group(2))
            continue
        if cur_f == target_file and cur_l in counts and jcc.search(l):
            counts[cur_l] += 1
    return counts

c_red = count_jcc(sys.argv[1], "reduce.h", [21, 36])
c_zp = count_jcc(sys.argv[2], "zpntt.c", [17, 22, 25])
assert c_red[21] > 0, f"expected jcc at reduce.h:21 in shipped Opt GCC -O3 -mavx2, got {c_red}"
assert sum(c_zp.values()) > 0, f"expected jcc at zpntt.c:17,22,25 in Clang -O3, got {c_zp}"
print(f"objdump Opt GCC (-O3 -march=native -mavx2): reduce.h:21 jcc={c_red[21]}, :36 jcc={c_red[36]}")
print(f"objdump Ref Clang (-O3): zpntt.c jcc :17={c_zp[17]}, :22={c_zp[22]}, :25={c_zp[25]}")
PYEOF

# --- 3. Valgrind Memcheck verification ---
parse_vg() {
    # $1=log $2=label $3=expect_kind (clean|gcc|clang|patched)
    python3 -B - "$1" "$2" "$3" <<'PYEOF'
import re, sys
log, label, kind = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(log, encoding="utf-8", errors="replace").read()
ms = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", text)
assert ms, f"{label}: missing Valgrind ERROR SUMMARY"
total = int(ms.group(1))

# Count unique error headers per (file, line)
hdrs = {}
lines = text.splitlines()
for i, l in enumerate(lines):
    if "Conditional jump or move depends on uninitialised value" in l or "Use of uninitialised value" in l:
        if i + 1 < len(lines):
            ml = re.search(r"\(([^)]+)\)", lines[i + 1])
            if ml:
                loc = ml.group(1).split("/")[-1]
                hdrs[loc] = hdrs.get(loc, 0) + 1

red21 = hdrs.get("reduce.h:21", 0)
red36 = hdrs.get("reduce.h:36", 0)
red_all = sum(v for k, v in hdrs.items() if k.startswith("reduce.h:"))
zp_all = sum(v for k, v in hdrs.items() if k.startswith("zpntt.c:"))

if kind == "clean":
    assert total == 0, f"{label}: expected 0 errors, got {total}"
    print(f"valgrind {label}: 0 errors (untainted control)")
elif kind == "gcc":
    assert zp_all == 0 and red21 > 0 and red36 >= 1, (
        f"{label}: expected zpntt=0, reduce.h:21>0, reduce.h:36>=1; got zp={zp_all}, red21={red21}, red36={red36}, hdrs={hdrs}"
    )
    print(f"valgrind {label}: zpntt.c={zp_all}, reduce.h:21(creduce)={red21}, reduce.h:36(freeze2q)={red36} headers (total_errors={total})")
elif kind == "clang":
    assert zp_all > 0 and red_all == 0, (
        f"{label}: expected zpntt>0, reduce.h=0; got zp={zp_all}, red={red_all}, hdrs={hdrs}"
    )
    print(f"valgrind {label}: zpntt.c={zp_all} headers, reduce.h={red_all} (total_errors={total})")
elif kind == "patched":
    assert zp_all == 0 and red_all == 0, (
        f"{label}: expected 0 zpntt.c and 0 reduce.h headers after patch; got zp={zp_all}, red={red_all}, hdrs={hdrs}"
    )
    print(f"valgrind {label}: zpntt.c=0, reduce.h=0 headers (branchless patch verified)")
PYEOF
}

build_rhyme gcc "-O3 -DUSE_VALGRIND" "$ref128" "$CORE_REF" "$tmp/ref_gcc_O3"
build_rhyme gcc "-O3 -march=x86-64-v3 -mavx2 -DUSE_AVX2_SM3 -DUSE_VALGRIND" "$opt128" "$CORE_OPT" "$tmp/opt_gcc_O3"
build_rhyme "$clang_bin" "-O3 -DUSE_VALGRIND" "$ref128" "$CORE_REF" "$tmp/ref_clang_O3"

"$tmp/ref_gcc_O3" genkey "$tmp/keypair.bin" || fail "native keygen failed"

run_case() {
    bin=$1; taint=$2; log=$3; label=$4; kind=$5; sig=${6:-}
    if [ -n "$sig" ]; then
        valgrind --tool=memcheck --error-limit=no "$bin" "$taint" "$tmp/keypair.bin" "$sig" >"$log" 2>&1
    else
        valgrind --tool=memcheck --error-limit=no "$bin" "$taint" "$tmp/keypair.bin" >"$log" 2>&1
    fi
    grep -q 'rc=0 vrc=0' "$log" || fail "$label: sign/verify failed"
    parse_vg "$log" "$label" "$kind"
}

run_case "$tmp/ref_gcc_O3" 0 "$tmp/vg_ref_gcc_clean.log" "Ref GCC -O3 clean" clean "$tmp/sig_ref_gcc.bin"
run_case "$tmp/ref_gcc_O3" 1 "$tmp/vg_ref_gcc_O3.log" "Ref GCC -O3 (shipped)" gcc
run_case "$tmp/opt_gcc_O3" 1 "$tmp/vg_opt_gcc_O3.log" "Opt GCC -O3 -mavx2 (shipped)" gcc
run_case "$tmp/ref_clang_O3" 0 "$tmp/vg_ref_clang_clean.log" "Ref Clang -O3 clean" clean "$tmp/sig_ref_clang.bin"
run_case "$tmp/ref_clang_O3" 1 "$tmp/vg_ref_clang_O3.log" "Ref Clang -O3" clang

if [ "${NGCC_LONG:-0}" = "1" ]; then
    build_rhyme gcc "-O2 -DUSE_VALGRIND" "$ref128" "$CORE_REF" "$tmp/ref_gcc_O2"
    build_rhyme "$clang_bin" "-O2 -DUSE_VALGRIND" "$ref128" "$CORE_REF" "$tmp/ref_clang_O2"
    run_case "$tmp/ref_gcc_O2" 1 "$tmp/vg_ref_gcc_O2.log" "Ref GCC -O2 (harness)" gcc
    run_case "$tmp/ref_clang_O2" 1 "$tmp/vg_ref_clang_O2.log" "Ref Clang -O2" clang
fi

# --- 4. Local branchless patch with compiler barrier (GCC -O3 & Clang -O3) ---
cp -R "$ref128" "$tmp/ref128_patched"
python3 -B - "$tmp/ref128_patched/include/reduce.h" "$tmp/ref128_patched/src/zpntt.c" <<'PYEOF'
import sys
rh_p, zp_p = sys.argv[1], sys.argv[2]

rh = open(rh_p, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
old_rh = """/* centered reduction to (-q/2, q/2] for any int32 */
static inline int32_t creduce(int32_t a) {
    int32_t t = a % Q;
    if (t > Q / 2) t -= Q;
    if (t < -(Q / 2)) t += Q;
    return t;
}

/* to [0, q) */
static inline int32_t freeze(int32_t a) {
    int32_t t = a % Q;
    if (t < 0) t += Q;
    return t;
}

/* to [0, 2q) */
static inline int32_t freeze2q(int32_t a) {
    int32_t t = a % DQ;
    if (t < 0) t += DQ;
    return t;
}"""
new_rh = """static inline uint32_t ct_mask_neg32(int32_t v) {
    uint32_t m = (uint32_t)(v >> 31);
    __asm__ volatile("" : "+r"(m));
    return m;
}
static inline int32_t creduce(int32_t a) {
    int32_t t = a % Q;
    uint32_t m_hi = ct_mask_neg32((Q / 2) - t);
    t -= (int32_t)((uint32_t)Q & m_hi);
    uint32_t m_lo = ct_mask_neg32(t + (Q / 2));
    t += (int32_t)((uint32_t)Q & m_lo);
    return t;
}
static inline int32_t freeze(int32_t a) {
    int32_t t = a % Q;
    t += (int32_t)((uint32_t)Q & ct_mask_neg32(t));
    return t;
}
static inline int32_t freeze2q(int32_t a) {
    int32_t t = a % DQ;
    t += (int32_t)((uint32_t)DQ & ct_mask_neg32(t));
    return t;
}"""
assert old_rh in rh, "reduce.h patch target not found"
open(rh_p, "w", encoding="utf-8").write(rh.replace(old_rh, new_rh, 1))

zp = open(zp_p, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
old_zp = """uint32_t zpntt_mont_mul(uint32_t a, uint32_t b) {
    uint64_t t = (uint64_t)a * b;
    uint32_t m = (uint32_t)t * PINV;
    uint32_t r = (uint32_t)((t + (uint64_t)m * P) >> 32);
    return r >= P ? r - P : r;
}

static uint32_t addm(uint32_t a, uint32_t b) {
    uint32_t r = a + b;
    return r >= P ? r - P : r;
}
static uint32_t subm(uint32_t a, uint32_t b) {
    return a >= b ? a - b : a + P - b;
}"""
new_zp = """static inline uint32_t zp_ct_sub_ge(uint32_t r, uint32_t p) {
    uint32_t d = r - p;
    uint32_t m = (uint32_t)(-(int32_t)(d >> 31));
    __asm__ volatile("" : "+r"(m));
    return d + (p & m);
}
uint32_t zpntt_mont_mul(uint32_t a, uint32_t b) {
    uint64_t t = (uint64_t)a * b;
    uint32_t m = (uint32_t)t * PINV;
    uint32_t r = (uint32_t)((t + (uint64_t)m * P) >> 32);
    return zp_ct_sub_ge(r, P);
}
static uint32_t addm(uint32_t a, uint32_t b) {
    return zp_ct_sub_ge(a + b, P);
}
static uint32_t subm(uint32_t a, uint32_t b) {
    uint32_t d = a - b;
    uint32_t m = (uint32_t)(-(int32_t)(d >> 31));
    __asm__ volatile("" : "+r"(m));
    return d + (P & m);
}"""
assert old_zp in zp, "zpntt.c patch target not found"
open(zp_p, "w", encoding="utf-8").write(zp.replace(old_zp, new_zp, 1))
PYEOF

build_rhyme gcc "-O3 -DUSE_VALGRIND" "$tmp/ref128_patched" "$CORE_REF" "$tmp/pat_gcc_O3"
build_rhyme "$clang_bin" "-O3 -DUSE_VALGRIND" "$tmp/ref128_patched" "$CORE_REF" "$tmp/pat_clang_O3"

run_case "$tmp/pat_gcc_O3" 1 "$tmp/vg_pat_gcc.log" "Ref GCC -O3 patched" patched "$tmp/sig_pat_gcc.bin"
run_case "$tmp/pat_clang_O3" 1 "$tmp/vg_pat_clang.log" "Ref Clang -O3 patched" patched "$tmp/sig_pat_clang.bin"
cmp -s "$tmp/sig_ref_gcc.bin" "$tmp/sig_pat_gcc.bin" || fail "GCC patched signature differs"
cmp -s "$tmp/sig_ref_clang.bin" "$tmp/sig_pat_clang.bin" || fail "Clang patched signature differs"
echo "signature control: branchless patch produces byte-identical verifying signatures under both GCC -O3 and Clang -O3"

long_note=""
[ "${NGCC_LONG:-0}" = "1" ] && long_note=" + NGCC_LONG Ref GCC/Clang -O2"
printf 'CONFIRMED %s: 16/16 source byte-identity, Opt-128 GCC/Ref-128 Clang objdump, Rhyme-SM3-128 sig_sign Valgrind (Ref/Opt GCC -O3, Ref Clang -O3, Ref untainted controls%s), and Ref-128 GCC/Clang -O3 branchless barrier patch (0/0 headers, byte-identical verifying signatures)\n' "$ID" "$long_note"
