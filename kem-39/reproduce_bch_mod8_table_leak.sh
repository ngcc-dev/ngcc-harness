#!/bin/sh
# kem-39-7 (2026-12-28 extension, GH #504): Byte-identical bch_low.c and
# bch_high.c across all 6 Reference and Optimized WeaverKEM trees index the
# static lookup table mod8_tab_half[16] (64 B, modes 1/3) or [32] (128 B,
# mode 5) by secret message nibbles (bch_low.c:52,57,340,346,357;
# bch_high.c:49,54,337,343,354). Reachable in BOTH kem_enc (indcpa_enc ->
# poly_frommsg) and kem_dec (decode_bch_* + poly_tomsg re-encode + FO
# poly_frommsg). Representative standalone witness: 6-tree source checks,
# Reference WeaverKEM-128/256/512 GCC -O2 nm -S alignment/cache-line spans,
# standalone poly_frommsg (32/64/128), and E2E kem_enc (32/64/128) / kem_dec
# (68/82/272), plus optional Reference WeaverKEM-256 Clang -O2 standalone
# poly_frommsg and optional Optimized WeaverKEM-128 GCC -O3 AVX2 E2E, all vs
# 0-error untainted controls.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-39-7-mod8
bad() { printf 'FAIL %s: %s\n' "$ID" "$1" >&2; exit 1; }

for t in gcc nm valgrind; do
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
ref128="$ROOT/kem-39/Implementations/Reference_Implementation/WeaverKEM-128"
for tree in Reference_Implementation Optimized_Implementation; do
    for L in 128 256 512; do
        d="$ROOT/kem-39/Implementations/$tree/WeaverKEM-$L"
        [ -d "$d" ] || bad "$d missing"
        cmp -s "$ref128/bch_low.c" "$d/bch_low.c" || bad "$d/bch_low.c differs"
        cmp -s "$ref128/bch_high.c" "$d/bch_high.c" || bad "$d/bch_high.c differs"
    done
done
for ln in 52 57 340 346 357; do
    sed -n "${ln}p" "$ref128/bch_low.c" | grep -Fq 'mod8_tab_half' || bad "bch_low.c:$ln missing mod8_tab_half"
done
for ln in 49 54 337 343 354; do
    sed -n "${ln}p" "$ref128/bch_high.c" | grep -Fq 'mod8_tab_half' || bad "bch_high.c:$ln missing mod8_tab_half"
done
printf 'source: all 6 WeaverKEM trees share byte-identical bch_low.c and bch_high.c indexing mod8_tab_half at bch_low.c:52,57,340,346,357 and bch_high.c:49,54,337,343,354\n'

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-kem39-mod8.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

vg_total() {
    sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$1" | tail -n1
}

# Count total Valgrind error occurrences attributed to encode_bch_* (bch_low.c/bch_high.c)
count_encode_bch_hits() {
    python3 -B - "$1" << 'PYEOF'
import re, sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
# Parse both main error records and "--verbose" or individual records; Valgrind prints
# each error instance (or suppressed/grouped summary). With default memcheck output,
# parse individual error headings and their first frame.
# Better: use Valgrind --xml or parse blocks + "Use of uninitialised value" occurrences.
# Wait: Valgrind deduplicates identical stacks after first occurrence unless we parse summary
# OR run with --show-error-list=yes (Valgrind 3.26 prints exact count per context in ERROR SUMMARY!).
lines = text.splitlines()
# In Valgrind 3.26 with -v or --show-error-list=yes, summary lines are:
# ==PID== N errors in context K of M:
# ==PID== Use of uninitialised value of size 8
# ==PID==    at 0x...: encode_bch_... (bch_....c:...)
total = 0
i = 0
while i < len(lines):
    m = re.search(r"(\d+) errors? in context \d+ of \d+:", lines[i])
    if m:
        cnt = int(m.group(1))
        block = "\n".join(lines[i:i+8])
        if re.search(r"encode_bch_(?:low|high)(?:_nibbles)? \(.*bch_(?:low|high)\.c:", block):
            total += cnt
    i += 1
print(total)
PYEOF
}

# 2. Standalone poly_frommsg driver
cat > "$tmp/poly_drv.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "poly.h"
#include "msgenc.h"

int main(int argc, char **argv) {
    int taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    uint8_t msg[WEAVER_INDCPA_MSGBYTES];
    for (unsigned i = 0; i < WEAVER_INDCPA_MSGBYTES; i++) {
        msg[i] = (uint8_t)(0x5a ^ (i * 19 + 3));
    }
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(msg, sizeof(msg));
    }
    poly r;
    poly_frommsg(&r, msg);
    VALGRIND_MAKE_MEM_DEFINED(&r, sizeof(r));
    printf("poly_frommsg taint=%d c0=%d\n", taint, (int)r.coeffs[0]);
    return 0;
}
EOF

# 3. Full E2E kem_enc / kem_dec driver
cat > "$tmp/kem_drv.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "api.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "ctrl";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x21 + 5 * i);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    uint8_t pk[WEAVER_PUBLICKEYBYTES];
    uint8_t sk[WEAVER_SECRETKEYBYTES];
    uint8_t ct[WEAVER_CIPHERTEXTBYTES];
    uint8_t ss1[WEAVER_SSBYTES], ss2[WEAVER_SSBYTES];
    uint8_t coins_kg[2 * WEAVER_SYMBYTES];
    uint8_t coins_enc[WEAVER_INDCPA_MSGBYTES];

    for (unsigned i = 0; i < sizeof(coins_kg); i++) coins_kg[i] = (uint8_t)(0x11 + 3 * i);
    for (unsigned i = 0; i < sizeof(coins_enc); i++) coins_enc[i] = (uint8_t)(0x73 + 7 * i);

    if (crypto_kem_keypair_derand(pk, sk, coins_kg) != 0) return 2;

    if (strcmp(mode, "enc") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(coins_enc, sizeof(coins_enc));
        if (crypto_kem_enc_derand(ct, ss1, pk, coins_enc) != 0) return 3;
        VALGRIND_MAKE_MEM_DEFINED(ct, sizeof(ct));
        VALGRIND_MAKE_MEM_DEFINED(ss1, sizeof(ss1));
        if (crypto_kem_dec(ss2, ct, sk) != 0) return 4;
        int ok = (memcmp(ss1, ss2, WEAVER_SSBYTES) == 0);
        printf("mode=enc match=%d\n", ok);
        return ok ? 0 : 1;
    }

    if (crypto_kem_enc_derand(ct, ss1, pk, coins_enc) != 0) return 3;
    if (strcmp(mode, "dec") == 0) {
        /* Taint secret IND-CPA key and rejection secret z; keep embedded pk and H(pk) defined */
        VALGRIND_MAKE_MEM_UNDEFINED(sk, WEAVER_INDCPA_SECRETKEYBYTES);
        VALGRIND_MAKE_MEM_UNDEFINED(sk + WEAVER_SK_Z_OFFSET, WEAVER_SYMBYTES);
    }
    if (crypto_kem_dec(ss2, ct, sk) != 0) return 4;
    VALGRIND_MAKE_MEM_DEFINED(ss2, sizeof(ss2));
    int ok = (memcmp(ss1, ss2, WEAVER_SSBYTES) == 0);
    printf("mode=%s match=%d\n", mode, ok);
    return ok ? 0 : 1;
}
EOF

# 4. Run standalone poly_frommsg + E2E kem_enc/kem_dec on Reference WeaverKEM-128/256/512
for spec in "128:1:64:32:68" "256:3:64:64:82" "512:5:128:128:272"; do
    L=$(printf '%s' "$spec" | cut -d: -f1)
    M=$(printf '%s' "$spec" | cut -d: -f2)
    exp_sz=$(printf '%s' "$spec" | cut -d: -f3)
    exp_enc=$(printf '%s' "$spec" | cut -d: -f4)
    exp_dec=$(printf '%s' "$spec" | cut -d: -f5)
    d="$ROOT/kem-39/Implementations/Reference_Implementation/WeaverKEM-$L"

    # Standalone poly_frommsg (GCC -O2)
    gcc -std=c99 -O2 -g -w -DWEAVER_MODE="$M" -I"$d" \
        "$tmp/poly_drv.c" "$d/msgenc.c" "$d/bch_high.c" "$d/bch_low.c" "$d/reduce.c" \
        -o "$tmp/poly_$L"

    # Verify mod8_tab_half sizes and alignment-dependent cache-line span in compiled binary
    tab_info=$(nm -S "$tmp/poly_$L" | awk '$4 == "mod8_tab_half" {print $1 ":" $2}')
    [ -n "$tab_info" ] || bad "WeaverKEM-$L missing mod8_tab_half symbols"
    cl_summary=""
    for entry in $tab_info; do
        addr_hex=${entry%%:*}
        sz_hex=${entry#*:}
        addr_dec=$(printf '%d' "0x$addr_hex")
        sz_dec=$(printf '%d' "0x$sz_hex")
        [ "$sz_dec" -eq "$exp_sz" ] || bad "WeaverKEM-$L mod8_tab_half size=$sz_dec expected $exp_sz"
        mod64=$((addr_dec % 64))
        cl=$(( (mod64 + sz_dec + 63) / 64 ))
        cl_summary="${cl_summary}sz=${sz_dec}/mod64=${mod64}/cl=${cl} "
    done

    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/poly_$L" ctrl >"$tmp/poly_${L}_ctrl.log" 2>&1
    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/poly_$L" taint >"$tmp/poly_${L}_taint.log" 2>&1
    p_ctrl=$(vg_total "$tmp/poly_${L}_ctrl.log")
    p_taint=$(vg_total "$tmp/poly_${L}_taint.log")
    p_bch=$(count_encode_bch_hits "$tmp/poly_${L}_taint.log")
    [ "$p_ctrl" -eq 0 ] && [ "$p_taint" -eq "$exp_enc" ] && [ "$p_bch" -eq "$exp_enc" ] ||
        bad "WeaverKEM-$L standalone poly_frommsg unexpected: ctrl=$p_ctrl total=$p_taint encode_bch=$p_bch (expected $exp_enc)"

    # E2E Reference build (GCC -O2)
    gcc -std=c99 -O2 -g -w -DWEAVER_MODE="$M" -I"$d" "$tmp/kem_drv.c" \
        "$d/drng.c" "$d/auxfunc.c" "$d/symmetric-iccs.c" "$d/kem_cca.c" \
        "$d/indcpa.c" "$d/polyvec.c" "$d/poly.c" "$d/ntt.c" "$d/cbd.c" \
        "$d/reduce.c" "$d/verify.c" "$d/msgenc.c" "$d/bch_high.c" \
        "$d/bch_low.c" "$d/poly_invq.c" -o "$tmp/kem_$L" -lm

    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/kem_$L" ctrl >"$tmp/kem_${L}_ctrl.log" 2>&1
    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/kem_$L" enc >"$tmp/kem_${L}_enc.log" 2>&1
    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/kem_$L" dec >"$tmp/kem_${L}_dec.log" 2>&1

    grep -Fq 'mode=ctrl match=1' "$tmp/kem_${L}_ctrl.log" || bad "WeaverKEM-$L E2E ctrl mismatch"
    grep -Fq 'mode=enc match=1' "$tmp/kem_${L}_enc.log" || bad "WeaverKEM-$L E2E enc mismatch"
    grep -Fq 'mode=dec match=1' "$tmp/kem_${L}_dec.log" || bad "WeaverKEM-$L E2E dec mismatch"

    k_ctrl=$(vg_total "$tmp/kem_${L}_ctrl.log")
    k_enc=$(count_encode_bch_hits "$tmp/kem_${L}_enc.log")
    k_dec=$(count_encode_bch_hits "$tmp/kem_${L}_dec.log")
    [ "$k_ctrl" -eq 0 ] && [ "$k_enc" -eq "$exp_enc" ] && [ "$k_dec" -eq "$exp_dec" ] ||
        bad "WeaverKEM-$L E2E unexpected: ctrl=$k_ctrl enc_bch=$k_enc(exp $exp_enc) dec_bch=$k_dec(exp $exp_dec)"

    printf 'Ref WeaverKEM-%s (GCC -O2): tables=[%s], poly_frommsg ctrl=%s taint=%s, E2E ctrl=%s kem_enc=%s kem_dec=%s (encode_bch_* hits)\n' \
        "$L" "$(printf '%s' "$cl_summary" | sed 's/ $//')" "$p_ctrl" "$p_bch" "$k_ctrl" "$k_enc" "$k_dec"
done

# 5. Optional Clang -O2 standalone check on Reference WeaverKEM-256
clang_status="skipped (clang unavailable)"
if [ -n "$CL" ]; then
    d256="$ROOT/kem-39/Implementations/Reference_Implementation/WeaverKEM-256"
    "$CL" -std=c99 -O2 -g -w -DWEAVER_MODE=3 -I"$d256" \
        "$tmp/poly_drv.c" "$d256/msgenc.c" "$d256/bch_high.c" "$d256/bch_low.c" "$d256/reduce.c" \
        -o "$tmp/poly_cl_256"
    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/poly_cl_256" ctrl >"$tmp/poly_cl_ctrl.log" 2>&1
    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/poly_cl_256" taint >"$tmp/poly_cl_taint.log" 2>&1
    cc0=$(vg_total "$tmp/poly_cl_ctrl.log")
    cc1=$(count_encode_bch_hits "$tmp/poly_cl_taint.log")
    [ "$cc0" -eq 0 ] && [ "$cc1" -eq 64 ] || bad "Clang WeaverKEM-256 unexpected: ctrl=$cc0 taint=$cc1"
    printf 'Ref WeaverKEM-256 (%s -O2): poly_frommsg ctrl=%s taint=%s\n' "$CL" "$cc0" "$cc1"
    clang_status="passed ($CL -O2, 64 hits)"
fi

# 6. Optional Optimized WeaverKEM-128 E2E check with shipped AVX2 flags (including WEAVER_USE_AVX_CBD=1 from weaver_avx2_iccs.cmake)
opt128_status="skipped (avx2/bmi2 unavailable)"
if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo 2>/dev/null; then
    opt128="$ROOT/kem-39/Implementations/Optimized_Implementation/WeaverKEM-128"
    grep -Fq 'WEAVER_USE_AVX_CBD=1' "$ROOT/kem-39/Implementations/Optimized_Implementation/cmake/weaver_avx2_iccs.cmake" ||
        bad "weaver_avx2_iccs.cmake missing WEAVER_USE_AVX_CBD=1"
    gcc -std=c99 -O3 -fomit-frame-pointer -mavx2 -mbmi2 -mpopcnt -g -w \
        -DWEAVER_MODE=1 -DWEAVER_USE_AVX_CBD=1 -DWEAVER_USE_AVX_NTT128=1 -DWEAVER_USE_AVX_COMPRESS=1 \
        -I"$opt128" "$tmp/kem_drv.c" \
        "$opt128/drng.c" "$opt128/auxfunc.c" "$opt128/symmetric-iccs.c" "$opt128/kem_cca.c" \
        "$opt128/indcpa.c" "$opt128/polyvec.c" "$opt128/poly.c" "$opt128/ntt.c" "$opt128/cbd.c" \
        "$opt128/reduce.c" "$opt128/verify.c" "$opt128/msgenc.c" "$opt128/bch_high.c" \
        "$opt128/bch_low.c" "$opt128/poly_invq.c" "$opt128/cbd_avx2.c" "$opt128/rejsample.c" \
        "$opt128/ntt3329_avx128.c" "$opt128/poly_compress_avx.c" "$opt128/poly_compress9.c" \
        -o "$tmp/opt_kem_128" -lm
    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/opt_kem_128" ctrl >"$tmp/opt_ctrl.log" 2>&1
    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/opt_kem_128" enc >"$tmp/opt_enc.log" 2>&1
    valgrind --tool=memcheck --show-error-list=yes --error-exitcode=0 --error-limit=no \
        "$tmp/opt_kem_128" dec >"$tmp/opt_dec.log" 2>&1
    oc=$(vg_total "$tmp/opt_ctrl.log")
    oe=$(count_encode_bch_hits "$tmp/opt_enc.log")
    od=$(count_encode_bch_hits "$tmp/opt_dec.log")
    [ "$oc" -eq 0 ] && [ "$oe" -eq 32 ] && [ "$od" -eq 68 ] ||
        bad "Opt WeaverKEM-128 E2E unexpected: ctrl=$oc enc=$oe dec=$od"
    printf 'Opt WeaverKEM-128 (GCC -O3 AVX2 + WEAVER_USE_AVX_CBD=1): E2E ctrl=%s kem_enc=%s kem_dec=%s (encode_bch_* hits)\n' "$oc" "$oe" "$od"
    opt128_status="passed (GCC -O3 AVX2, enc=32 dec=68)"
fi

printf 'PASS %s: 6-tree source match; Ref-128/256/512 GCC -O2 standalone poly_frommsg (32/64/128) and E2E kem_enc (32/64/128) / kem_dec (68/82/272) encode_bch_* hits confirmed vs 0 untainted controls [Ref-256 Clang standalone: %s; Opt-128 AVX2 E2E: %s]\n' "$ID" "$clang_status" "$opt128_status"
exit 0
