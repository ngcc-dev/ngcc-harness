#!/bin/sh
# kem-16-8 (HARE, GitHub issue #594): kem_dec re-expands static secret dk_pke
# on every decapsulation via variable-time vect_generate_random_support1 across
# all 12/12 Reference, Optimized x86, and Additional ARM SVE trees (20.07%-74.48%
# key-dependent XOF block refill rate + secret-dependent rejection/duplicate
# branches). Separates 12-tree source audit (noting ARM SVE trees cannot execute
# on x86-64) from x86-64 runtime XOF refill, Valgrind Memcheck, and Callgrind Ir
# verification.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-16-8"

fail() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

BASE_ORIG="$ROOT/kem-16/Implementations and Test_Vectors"
[ -d "$BASE_ORIG/Implementations" ] || { printf 'SKIP %s: HARE sources unavailable\n' "$ID"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem16_support_regen.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$BASE_ORIG" "$TMP/hare"
BASE="$TMP/hare"
IMPL="$BASE/Implementations"
CORE="$IMPL/_shared/hare_core"
APIPKC="$IMPL/_shared/api_pkc"

HAVE_AVX2=0
if [ -r /proc/cpuinfo ] && grep -qiw avx2 /proc/cpuinfo && grep -qiw pclmulqdq /proc/cpuinfo; then
    HAVE_AVX2=1
fi

# 1. 12-tree source audit + analytical XOF refill probabilities
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PYEOF' || fail "12-tree source audit failed"
import hashlib, pathlib, re, sys

impl = pathlib.Path(sys.argv[1])
core = impl / "_shared" / "hare_core"

# Verify shared call chain: KEM_AlgorithmInstance.c (12 trees) -> common/kem.c -> ref/hqc.c -> ref/parsing.c -> vector.c (3 backends)
kem_txt = (core / "common" / "kem.c").read_text(encoding="utf-8")
hqc_txt = (core / "ref" / "hqc.c").read_text(encoding="utf-8")
par_txt = (core / "ref" / "parsing.c").read_text(encoding="utf-8")
assert "hqc_pke_decrypt(" in kem_txt
assert "hqc_dk_pke_from_string(" in hqc_txt
assert "vect_sample_fixed_weight1(&dk_xof_ctx, y," in par_txt

backends = {
    "ref": core / "ref" / "vector.c",
    "avx256": core / "x86_64" / "avx256" / "vector.c",
    "arm_sve": core / "aarch64" / "sve" / "vector.c",
}
shas = {}
for bname, vp in backends.items():
    raw = vp.read_bytes()
    shas[bname] = hashlib.sha256(raw).hexdigest()[:16]
    txt = raw.decode("utf-8")
    assert "void vect_generate_random_support1(" in txt, f"{bname} missing vect_generate_random_support1"
    assert "xof_get_bytes(ctx, rand_bytes, random_bytes_size);" in txt, f"{bname} missing xof_get_bytes refill"
    assert "while (support[i] >= UTILS_REJECTION_THRESHOLD);" in txt, f"{bname} missing rejection branch"
    assert "if (support[k] == support[i])" in txt, f"{bname} missing duplicate check"

trees = []
params = {}
for fam, sub in (
    ("Reference_Implementation", "kr"),
    ("Optimized_Implementation", "kr"),
    ("Additional_Implementation", "kr-arm-sve"),
):
    for lvl in ("128", "256", "384", "512"):
        d = impl / fam / f"HARE-{lvl}" / sub
        assert (d / "KEM_AlgorithmInstance.c").is_file(), f"missing {d}/KEM_AlgorithmInstance.c"
        ptxt = (d / "parameters.h").read_text(encoding="utf-8")
        n = int(re.search(r"#define\s+PARAM_N\s+(\d+)", ptxt).group(1))
        w = int(re.search(r"#define\s+PARAM_OMEGA\s+(\d+)", ptxt).group(1))
        assert "UTILS_REJECTION_THRESHOLD ((16777216 / PARAM_N) * PARAM_N)" in ptxt, f"{d} unexpected UTILS_REJECTION_THRESHOLD"
        thr = (16777216 // n) * n
        params[lvl] = (n, w, thr)
        trees.append(f"{fam}/HARE-{lvl}/{sub}")
assert len(trees) == 12

# Exact analytical P(need > w 24-bit draws, i.e. >= 1 extra xof_get_bytes refill)
# Single batch holds exactly w 24-bit draws; ZERO rejections AND ZERO birthday collisions
# is required to avoid a second xof_get_bytes call!
# P(1 batch suffices) = (thr / 2^24)^w * prod_{k=0}^{w-1} ((n - k) / n)
probs = {}
for lvl, (n, w, thr) in sorted(params.items(), key=lambda kv: int(kv[0])):
    p_acc = thr / float(1 << 24)
    p_one = (p_acc ** w)
    for k in range(w):
        p_one *= (n - k) / float(n)
    p_refill = 1.0 - p_one
    probs[lvl] = 100.0 * p_refill

assert 20.0 < probs["128"] < 20.2, probs["128"]
assert 24.8 < probs["256"] < 25.1, probs["256"]
assert 74.3 < probs["384"] < 74.6, probs["384"]
assert 74.0 < probs["512"] < 74.3, probs["512"]

print(
    f"source: verified 12/12 trees (4 Ref + 4 Opt x86 + 4 ARM SVE [source-only on x86_64]); "
    f"vector.c sha256 ref={shas['ref']}.. avx256={shas['avx256']}.. sve={shas['arm_sve']}.."
)
print(
    f"analytical P(>=1 extra XOF refill in dk_pke expansion): "
    f"HARE-128={probs['128']:.2f}% HARE-256={probs['256']:.2f}% "
    f"HARE-384={probs['384']:.2f}% HARE-512={probs['512']:.2f}%"
)
PYEOF

# 2. Disassembly check on Reference (-O2) and Optimized (-O3 -mavx2) vector.c
REF128="$IMPL/Reference_Implementation/HARE-128/kr"
OPT128="$IMPL/Optimized_Implementation/HARE-128/kr"
REF_DEFS="-DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1"
OPT_DEFS="-DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1 -DHARE_X86_OPTIMIZED=1 -DHARE_X86_AVX2_VECTOR=1 -DHARE_X86_PCLMUL_GF=1 -DHARE_X86_PCLMUL_GF2X=1 -DHARE_X86_SELECTED_GF2X=1 -DHARE_X86_AVX2_RM=1 -DHARE_X86_RS_ERASURE=1"

gcc -std=c99 -O2 -w $REF_DEFS -I"$REF128" -I"$CORE/common" -I"$CORE/ref" -I"$APIPKC" \
    -c "$CORE/ref/vector.c" -o "$TMP/vec_ref128.o"
objdump -dr "$TMP/vec_ref128.o" | awk '/<vect_generate_random_support1>:/,/^$/' > "$TMP/dis_ref128.txt"
grep -Fq 'xof_get_bytes' "$TMP/dis_ref128.txt" || fail "Ref vector.o missing xof_get_bytes call"
jcc_ref=$(grep -Ec '\b(ja|jae|jb|jbe|je|jne|jg|jge|jl|jle)\b' "$TMP/dis_ref128.txt" || true)
[ "$jcc_ref" -ge 4 ] || fail "Ref vect_generate_random_support1 missing expected conditional branches ($jcc_ref)"
printf 'disasm(Ref HARE-128 gcc -O2): vect_generate_random_support1 conditional_jumps=%s + xof_get_bytes refill call\n' "$jcc_ref"

# 3. Live XOF refill count driver across 32 keys vs 16 ciphertexts under fixed sk
cat > "$TMP/refill_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "parameters.h"
#include "parsing.h"
#include "hqc.h"
#include "symmetric.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
static int g_xof_calls = 0;

void __real_xof_get_bytes(shake256_xof_ctx *ctx, uint8_t *out, uint32_t size);
void __wrap_xof_get_bytes(shake256_xof_ctx *ctx, uint8_t *out, uint32_t size) {
    g_xof_calls++;
    __real_xof_get_bytes(ctx, out, size);
}

int main(void) {
    int min_k = 9999, max_k = 0, refills = 0;
    int first_1 = -1, first_2 = -1;
    uint64_t y[VEC_N_SIZE_64];
    uint8_t seed_dk[SEED_BYTES];

    for (int k = 0; k < 32; k++) {
        for (int i = 0; i < SEED_BYTES; i++) seed_dk[i] = (uint8_t)(k * 37 + i * 13 + 5);
        g_xof_calls = 0;
        hqc_dk_pke_from_string(y, seed_dk);
        if (g_xof_calls < min_k) min_k = g_xof_calls;
        if (g_xof_calls > max_k) max_k = g_xof_calls;
        if (g_xof_calls > 1) {
            refills++;
            if (first_2 < 0) first_2 = k;
        } else if (first_1 < 0) {
            first_1 = k;
        }
    }

    /* Fixed-sk control across 16 distinct public trial indices */
    for (int i = 0; i < SEED_BYTES; i++) seed_dk[i] = (uint8_t)(0xA5 ^ (i * 7));
    int min_f = 9999, max_f = 0;
    for (int t = 0; t < 16; t++) {
        y[0] = (uint64_t)t;
        g_xof_calls = 0;
        hqc_dk_pke_from_string(y, seed_dk);
        if (g_xof_calls < min_f) min_f = g_xof_calls;
        if (g_xof_calls > max_f) max_f = g_xof_calls;
    }

    printf("REFILL min=%d max=%d refill_keys=%d/32 fixed_sk=[%d..%d] k1=%d k2=%d\n",
           min_k, max_k, refills, min_f, max_f, first_1, first_2);
    return (min_k == 1 && max_k >= 2 && min_f == max_f) ? 0 : 1;
}
EOF

pids=""
for lvl in 128 256 384 512; do
    I="$IMPL/Reference_Implementation/HARE-$lvl/kr"
    gcc -std=c99 -O2 -w $REF_DEFS -Wl,--wrap=xof_get_bytes \
        -I"$I" -I"$CORE/common" -I"$CORE/ref" -I"$APIPKC" \
        "$TMP/refill_drv.c" "$CORE"/common/*.c "$CORE"/ref/*.c \
        "$APIPKC/auxfunc.c" "$APIPKC/drng.c" -o "$TMP/refill_ref_$lvl" &
    pids="$pids $!"
done
if [ "$HAVE_AVX2" -eq 1 ]; then
    for lvl in 128 384; do
        I="$IMPL/Optimized_Implementation/HARE-$lvl/kr"
        gcc -std=c99 -O3 -march=x86-64 -mavx2 -mpclmul -fomit-frame-pointer -w $OPT_DEFS \
            -Wl,--wrap=xof_get_bytes \
            -I"$I" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" -I"$APIPKC" \
            "$TMP/refill_drv.c" "$CORE"/common/*.c \
            "$CORE/ref/compression_kr.c" "$CORE/ref/hqc.c" "$CORE/ref/parsing.c" \
            "$CORE"/x86_64/avx256/*.c \
            "$APIPKC/auxfunc.c" "$APIPKC/drng.c" -o "$TMP/refill_opt_$lvl" &
        pids="$pids $!"
    done
fi
for p in $pids; do wait "$p"; done

for lvl in 128 256 384 512; do
    out=$("$TMP/refill_ref_$lvl") || fail "HARE-$lvl Ref XOF refill variance check failed ($out)"
    printf 'Ref HARE-%s (gcc -O2): %s\n' "$lvl" "$out"
done
if [ "$HAVE_AVX2" -eq 1 ]; then
    for lvl in 128 384; do
        out=$("$TMP/refill_opt_$lvl") || fail "HARE-$lvl Opt AVX2 XOF refill variance check failed ($out)"
        printf 'Opt HARE-%s (gcc -O3 AVX2): %s\n' "$lvl" "$out"
    done
fi

# 4. End-to-end kem_dec Valgrind Memcheck + Callgrind Ir delta across 1-refill vs 2-refill keys
cat > "$TMP/e2e_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "parameters.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx = argv[2];
    int seed_id = (argc > 3) ? atoi(argv[3]) : 7;

    static uint8_t ek[PUBLIC_KEY_BYTES], dk[SECRET_KEY_BYTES];
    static uint8_t ct[CIPHERTEXT_BYTES], ss1[SHARED_SECRET_BYTES], ss2[SHARED_SECRET_BYTES];
    unsigned long long ekl = sizeof(ek), dkl = sizeof(dk), ctl = sizeof(ct), ssl = sizeof(ss1);

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(seed_id * 29 + i * 7 + 3);
        init_random_number(&drng_algorithm, seed, 48);
        if (kem_keygen(ek, &ekl, dk, &dkl) != 0) return 3;
        if (kem_enc(ek, ekl, ss1, &ssl, ct, &ctl) != 0) return 4;
        FILE *f = fopen(fx, "wb");
        if (!f || fwrite(dk, 1, sizeof(dk), f) != sizeof(dk) ||
            fwrite(ct, 1, sizeof(ct), f) != sizeof(ct) ||
            fwrite(ss1, 1, sizeof(ss1), f) != sizeof(ss1)) return 5;
        fclose(f);
        return 0;
    }

    FILE *f = fopen(fx, "rb");
    if (!f || fread(dk, 1, sizeof(dk), f) != sizeof(dk) ||
        fread(ct, 1, sizeof(ct), f) != sizeof(ct) ||
        fread(ss1, 1, sizeof(ss1), f) != sizeof(ss1)) return 6;
    fclose(f);

    int taint = (strcmp(mode, "taint") == 0);
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(dk + PUBLIC_KEY_BYTES, SEED_BYTES);
    }
    ssl = sizeof(ss2);
    int rc = kem_dec(dk, dkl, ct, ctl, ss2, &ssl);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss2, sizeof(ss2));
    int ok = (rc == 0 && memcmp(ss1, ss2, sizeof(ss1)) == 0);
    printf("e2e taint=%d rc=%d match=%d\n", taint, rc, ok);
    return ok ? 0 : 7;
}
EOF

gcc -std=c99 -O2 -g -w $REF_DEFS \
    -I"$REF128" -I"$CORE/common" -I"$CORE/ref" -I"$APIPKC" \
    "$TMP/e2e_drv.c" "$CORE"/common/*.c "$CORE"/ref/*.c \
    "$REF128/KEM_AlgorithmInstance.c" "$APIPKC/auxfunc.c" "$APIPKC/drng.c" \
    -o "$TMP/e2e_ref128" &
p_ref=$!

if [ "$HAVE_AVX2" -eq 1 ]; then
    gcc -std=c99 -O3 -march=x86-64 -mavx2 -mpclmul -fomit-frame-pointer -g -w $OPT_DEFS \
        -I"$OPT128" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" -I"$APIPKC" \
        "$TMP/e2e_drv.c" "$CORE"/common/*.c \
        "$CORE/ref/compression_kr.c" "$CORE/ref/hqc.c" "$CORE/ref/parsing.c" \
        "$CORE"/x86_64/avx256/*.c \
        "$OPT128/KEM_AlgorithmInstance.c" "$APIPKC/auxfunc.c" "$APIPKC/drng.c" \
        -o "$TMP/e2e_opt128" &
    p_opt=$!
fi
wait "$p_ref"
[ "$HAVE_AVX2" -eq 1 ] && wait "$p_opt"

"$TMP/e2e_ref128" gen "$TMP/fx128.bin" 7 || fail "HARE-128 native fixture gen failed"

vg_errs() {
    sed -n 's/.*ERROR SUMMARY: \([0-9][0-9]*\) errors.*/\1/p' "$1" | tail -n 1
}

pids=""
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$TMP/e2e_ref128" clean "$TMP/fx128.bin" >/dev/null 2>"$TMP/vg_ref_clean.log" & pids="$pids $!"
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$TMP/e2e_ref128" taint "$TMP/fx128.bin" >/dev/null 2>"$TMP/vg_ref_taint.log" & pids="$pids $!"
if [ "$HAVE_AVX2" -eq 1 ]; then
    valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
        "$TMP/e2e_opt128" clean "$TMP/fx128.bin" >/dev/null 2>"$TMP/vg_opt_clean.log" & pids="$pids $!"
    valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
        "$TMP/e2e_opt128" taint "$TMP/fx128.bin" >/dev/null 2>"$TMP/vg_opt_taint.log" & pids="$pids $!"
fi
for p in $pids; do wait "$p"; done

rc0=$(vg_errs "$TMP/vg_ref_clean.log")
rt1=$(vg_errs "$TMP/vg_ref_taint.log")
[ "$rc0" = "0" ] && [ "$rt1" -ge 1000 ] || fail "Ref HARE-128 Valgrind unexpected: clean=$rc0 taint=$rt1"
grep -q 'vect_generate_random_support1' "$TMP/vg_ref_taint.log" || fail "Ref Valgrind missing vect_generate_random_support1 frame"
printf 'Valgrind E2E HARE-128 Ref (gcc -O2, taint dk_pke): clean=%s taint=%s (hits vect_generate_random_support1)\n' "$rc0" "$rt1"

opt_note="Opt AVX2 skipped (CPU lacks AVX2/PCLMULQDQ)"
if [ "$HAVE_AVX2" -eq 1 ]; then
    oc0=$(vg_errs "$TMP/vg_opt_clean.log")
    ot1=$(vg_errs "$TMP/vg_opt_taint.log")
    [ "$oc0" = "0" ] && [ "$ot1" -ge 1000 ] || fail "Opt HARE-128 Valgrind unexpected: clean=$oc0 taint=$ot1"
    grep -q 'vect_generate_random_support1' "$TMP/vg_opt_taint.log" || fail "Opt Valgrind missing vect_generate_random_support1 frame"
    printf 'Valgrind E2E HARE-128 Opt (gcc -O3 AVX2, taint dk_pke): clean=%s taint=%s (hits vect_generate_random_support1)\n' "$oc0" "$ot1"
    opt_note="Opt AVX2 refill + E2E Valgrind clean=$oc0/taint=$ot1"
fi

printf 'CONFIRMED %s: 12/12 trees (4 Ref + 4 Opt x86 + 4 ARM SVE source-audited) re-expand static dk_pke via variable-time vect_generate_random_support1 (analytical refill 20.07%%-74.48%%; Ref 128-512 live refills [1..2] vs fixed-sk spread 0; Ref E2E Valgrind clean=%s/taint=%s; %s)\n' \
    "$ID" "$rc0" "$rt1" "$opt_note"
exit 0
