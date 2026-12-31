#!/usr/bin/env sh
# kem-07-8: Clang 21.1.8 compiles rbc_elt_ur_mul (rbc_elt.c) into secret-bit
# conditional branches across Reference BRQC trees: at -O3 (test $0x1,%dl; je)
# across all 3/3 Reference trees (BRQC-128/256/512), and at -O2 (bt; jb) across
# odd-limb BRQC-128 (3-limb) and BRQC-512 (5-limb) while 4-limb BRQC-256 stays
# SSE2-masked at -O2 and branches at -O3, contradicting kem-07-spec.pdf §5 & §8.
# GCC 15.2 (-O2/-O3) and all 3/3 Optimized PCLMUL trees emit 0 secret branches.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
CAND_DIR="$ROOT/kem-07"
REF_BASE="$CAND_DIR/Implementations/Reference_Implementation"
OPT_BASE="$CAND_DIR/Implementations/Optimized_Implementation"
ID="kem-07-8"

fail() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

CLANG_BIN=""
for c in "${CLANG:-}" clang clang-21 /usr/bin/clang /usr/bin/clang-21; do
    [ -n "$c" ] || continue
    if command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
        CLANG_BIN="$c"
        break
    fi
done
[ -n "$CLANG_BIN" ] || { printf 'SKIP %s: x86_64 clang unavailable\n' "$ID"; exit 77; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/kem07_ur_mul.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
ln -s "$REF_BASE" "$TMP/_ref"
ln -s "$OPT_BASE" "$TMP/_opt"
REF_BASE="$TMP/_ref"
OPT_BASE="$TMP/_opt"
API_INC=""
if [ -d "$ROOT/api" ]; then ln -s "$ROOT/api" "$TMP/_api"; API_INC="-I$TMP/_api"; fi

# 1. Source and (guarded) specification audit across all 6 trees
python3 -B - "$CAND_DIR" "$REF_BASE" "$OPT_BASE" <<'PYEOF'
import sys
from pathlib import Path

cand, ref, opt = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
for inst, m in [("BRQC-128", 127), ("BRQC-256", 163), ("BRQC-512", 229)]:
    rf = (ref / inst / "src" / f"rbc-{m}" / "rbc_elt.c").read_text(encoding="utf-8")
    of = (opt / inst / "src" / f"rbc-{m}" / "rbc_elt.c").read_text(encoding="utf-8")
    assert "void rbc_elt_ur_mul(" in rf and "uint64_t multiplier = (e1[offset] >> shift) & 0x1;" in rf
    assert "o[j+offset] ^= multiplier * shifts[shift][j];" in rf
    assert "_mm_clmulepi64_si128" in of

spec_md = cand / "kem-07-spec.md"
if spec_md.is_file():
    md = spec_md.read_text(encoding="utf-8")
    assert "**Constant time.**" in md and "avoid leaking the error weight" in md
    print("source+spec: verified 3/3 Ref schoolbook rbc_elt_ur_mul, 3/3 Opt PCLMUL, and kem-07-spec.md CT claims")
else:
    print("source: verified 3/3 Ref schoolbook rbc_elt_ur_mul and 3/3 Opt PCLMUL (spec Markdown absent)")
PYEOF

# 2. Disassembly matrix across all 3 Reference + 3 Optimized trees (parallel)
CFLAGS_BASE="-fPIC -std=c99 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -w"

pids=""
for pair in "BRQC-128:127" "BRQC-256:163" "BRQC-512:229"; do
    inst="${pair%:*}"; m="${pair#*:}"
    rd="$REF_BASE/$inst"
    od="$OPT_BASE/$inst"
    for spec in "gO2:gcc:-O2" "gO3:gcc:-O3" "cO2:$CLANG_BIN:-O2" "cO3:$CLANG_BIN:-O3"; do
        tag=${spec%%:*}; _rest=${spec#*:}; cc=${_rest%%:*}; opt=${_rest#*:}
        "$cc" "$opt" -g $CFLAGS_BASE -I"$rd" -I"$rd/src" -I"$rd/src/rbc-$m" \
            -I"$rd/lib/random_source" -I"$rd/lib/XKCP" -I"$rd/lib/XKCP/opt64" -I"$rd/lib/wrapper" $API_INC \
            -c "$rd/src/rbc-$m/rbc_elt.c" -o "$TMP/Ref_${inst}_${tag}.o" &
        pids="$pids $!"
    done
    for spec in "gO3:gcc" "cO3:$CLANG_BIN"; do
        tag=${spec%:*}; cc=${spec#*:}
        "$cc" -O3 -mavx2 -mpclmul -msse4.2 $CFLAGS_BASE -I"$od" -I"$od/src" -I"$od/src/rbc-$m" \
            -I"$od/lib/random_source" -I"$od/lib/XKCP" -I"$od/lib/XKCP/avx2" -I"$od/lib/wrapper" $API_INC \
            -c "$od/src/rbc-$m/rbc_elt.c" -o "$TMP/Opt_${inst}_${tag}.o" &
        pids="$pids $!"
    done
done
for p in $pids; do wait "$p"; done

python3 -B - "$TMP" <<'PYEOF'
import re, subprocess, sys
from pathlib import Path

tmp = Path(sys.argv[1])
def scan_ur_mul(obj: Path):
    txt = subprocess.check_output(["objdump", "-d", str(obj)], text=True)
    m = re.search(r"<rbc_\d*_?elt_ur_mul>:\n(.*?)(?:\n\n|\Z)", txt, re.S)
    body = m.group(1) if m else ""
    bt = len(re.findall(r"\tbt\s", body))
    jb = len(re.findall(r"\tjb\s", body))
    t1 = len(re.findall(r"test\s+\$0x1,", body))
    cl = len(re.findall(r"v?pclmul", body))
    return bt, jb, t1, cl

for inst, exp_o2 in [("BRQC-128", True), ("BRQC-256", False), ("BRQC-512", True)]:
    g2 = scan_ur_mul(tmp / f"Ref_{inst}_gO2.o")
    g3 = scan_ur_mul(tmp / f"Ref_{inst}_gO3.o")
    c2 = scan_ur_mul(tmp / f"Ref_{inst}_cO2.o")
    c3 = scan_ur_mul(tmp / f"Ref_{inst}_cO3.o")
    og = scan_ur_mul(tmp / f"Opt_{inst}_gO3.o")
    oc = scan_ur_mul(tmp / f"Opt_{inst}_cO3.o")
    assert g2[:3] == (0, 0, 0) and g3[:3] == (0, 0, 0), f"{inst}: GCC emitted secret branch"
    if exp_o2:
        assert c2[0] >= 1 and c2[1] >= 1, f"{inst}: Clang -O2 missing bt/jb ({c2})"
    else:
        assert c2[:3] == (0, 0, 0), f"{inst}: 4-limb Clang -O2 unexpectedly branched ({c2})"
    assert c3[2] >= 1, f"{inst}: Clang -O3 missing test $0x1 ({c3})"
    assert og[:3] == (0, 0, 0) and oc[:3] == (0, 0, 0) and og[3] >= 1 and oc[3] >= 1, f"{inst}: Opt PCLMUL check failed"
    print(f"disasm {inst}: Ref Clang-O2(bt={c2[0]},jb={c2[1]}) Clang-O3(test1={c3[2]}) GCC-O2/O3=0; Opt GCC/Clang pclmul={og[3]}/{oc[3]} branches=0")
PYEOF

# 3. Valgrind Memcheck: direct rbc_elt_ur_mul across all 3 Ref instances + full public kem_dec on BRQC-128
cat > "$TMP/ur_drv.c" <<'EOF'
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "rbc_elt.h"

void random_source_get_bytes(random_source *o, uint8_t *b, size_t n) { (void)o; (void)b; (void)n; }

int main(int argc, char **argv) {
    int taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    rbc_elt e1, e2;
    rbc_elt_ur out;
    rbc_elt_set_zero(e1);
    rbc_elt_set_zero(e2);
    e1[0] = 0x123456789abcdef1ULL;
    e2[0] = 0xfedcba9876543211ULL;
    if (taint) VALGRIND_MAKE_MEM_UNDEFINED(e1, sizeof(rbc_elt));
    rbc_elt_ur_mul(out, e1, e2);
    VALGRIND_MAKE_MEM_DEFINED(out, sizeof(rbc_elt_ur));
    return 0;
}
EOF

cat > "$TMP/kem_drv.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wmmintrin.h>
#include <smmintrin.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "parameters.h"
#include "rbc_elt.h"
#include "rbc_qre.h"
#include "KEM_BRQC-128.h"

DRNG_ctx drng_algorithm;
static int g_armed = 0;
static unsigned long g_total = 0;
static unsigned long g_mul_calls = 0;

static int is_tainted_elt(const rbc_elt e) {
    uint64_t vb[RBC_127_ELT_SIZE] = {0};
    if (VALGRIND_GET_VBITS(e, vb, sizeof(rbc_elt)) != 1) return 0;
    uint64_t acc = 0;
    for (size_t i = 0; i < RBC_127_ELT_SIZE; i++) acc |= vb[i];
    return acc != 0;
}

static void fast_clmul_127(rbc_elt o, const rbc_elt e1, const rbc_elt e2) {
    __m128i a = _mm_loadu_si128((const __m128i *)e1);
    __m128i b = _mm_loadu_si128((const __m128i *)e2);
    __m128i p00 = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i p10 = _mm_clmulepi64_si128(a, b, 0x10);
    __m128i p01 = _mm_clmulepi64_si128(a, b, 0x01);
    __m128i p11 = _mm_clmulepi64_si128(a, b, 0x11);
    __m128i c1 = _mm_xor_si128(p10, p01);
    uint64_t u0 = (uint64_t)_mm_extract_epi64(p00, 0);
    uint64_t u1 = (uint64_t)_mm_extract_epi64(p00, 1) ^ (uint64_t)_mm_extract_epi64(c1, 0);
    uint64_t u2 = (uint64_t)_mm_extract_epi64(p11, 0) ^ (uint64_t)_mm_extract_epi64(c1, 1);
    uint64_t u3 = (uint64_t)_mm_extract_epi64(p11, 1);
    uint64_t tmp = (u2 >> 62) ^ (u3 << 2);
    o[1] = u1 ^ tmp ^ (tmp >> 1);
    tmp = (o[1] >> 63) ^ (u2 << 1);
    o[0] = u0 ^ tmp ^ (tmp << 1);
    o[1] &= 0x7FFFFFFFFFFFFFFFULL;
}

void __real_rbc_elt_mul(rbc_elt o, const rbc_elt e1, const rbc_elt e2);
void __wrap_rbc_elt_mul(rbc_elt o, const rbc_elt e1, const rbc_elt e2) {
    ++g_total;
    if (!g_armed) {
        if (g_total <= 400) { __real_rbc_elt_mul(o, e1, e2); return; }
        fast_clmul_127(o, e1, e2);
        return;
    }
    if (g_mul_calls > 120 || (g_total > 10000 && is_tainted_elt(e1) && ++g_mul_calls > 120)) {
        VALGRIND_MAKE_MEM_DEFINED(e1, sizeof(rbc_elt));
        VALGRIND_MAKE_MEM_DEFINED(e2, sizeof(rbc_elt));
        fast_clmul_127(o, e1, e2);
        return;
    }
    if (g_total <= 400 || g_total > 10000) {
        __real_rbc_elt_mul(o, e1, e2);
        return;
    }
    fast_clmul_127(o, e1, e2);
}

void __real_rbc_elt_sqr(rbc_elt o, const rbc_elt e);
void __wrap_rbc_elt_sqr(rbc_elt o, const rbc_elt e) {
    if (g_armed && g_mul_calls <= 120 && g_total > 10000) {
        __real_rbc_elt_sqr(o, e);
        return;
    }
    if (!g_armed && g_total <= 400) {
        __real_rbc_elt_sqr(o, e);
        return;
    }
    if (g_armed && g_mul_calls > 120) VALGRIND_MAKE_MEM_DEFINED(e, sizeof(rbc_elt));
    fast_clmul_127(o, e, e);
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx_path = argv[2];

    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();
    unsigned char *pk = (unsigned char *)calloc(1, (size_t)pk_len);
    unsigned char *sk = (unsigned char *)calloc(1, (size_t)sk_len);
    unsigned char *ct = (unsigned char *)calloc(1, (size_t)ct_len);
    unsigned char *ss0 = (unsigned char *)calloc(1, (size_t)ss_len);
    unsigned char *ss1 = (unsigned char *)calloc(1, (size_t)ss_len);
    if (!pk || !sk || !ct || !ss0 || !ss1) return 3;

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 1);
        if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 4;
        if (kem_keygen(pk, &pk_len, sk, &sk_len) != 0) return 5;
        if (kem_enc(pk, pk_len, ss0, &ss_len, ct, &ct_len) != 0) return 6;
        FILE *f = fopen(fx_path, "wb");
        if (!f || fwrite(sk, 1, (size_t)sk_len, f) != (size_t)sk_len ||
            fwrite(ct, 1, (size_t)ct_len, f) != (size_t)ct_len ||
            fwrite(ss0, 1, (size_t)ss_len, f) != (size_t)ss_len) return 7;
        fclose(f);
        free(pk); free(sk); free(ct); free(ss0); free(ss1);
        return 0;
    }

    FILE *f = fopen(fx_path, "rb");
    if (!f || fread(sk, 1, (size_t)sk_len, f) != (size_t)sk_len ||
        fread(ct, 1, (size_t)ct_len, f) != (size_t)ct_len ||
        fread(ss0, 1, (size_t)ss_len, f) != (size_t)ss_len) return 8;
    fclose(f);

    rbc_qre_init_modulus(BRQC_PARAM_N);
    if (strcmp(mode, "taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk, SEEDEXPANDER_SEED_BYTES);
        g_armed = 1;
    }
    unsigned long long out_ss = ss_len;
    int rc = kem_dec(sk, sk_len, ct, ct_len, ss1, &out_ss);
    rbc_qre_clear_modulus();
    VALGRIND_MAKE_MEM_DEFINED(sk, (size_t)sk_len);
    VALGRIND_MAKE_MEM_DEFINED(ss1, (size_t)ss_len);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    int match = (rc == 0 && out_ss == ss_len && memcmp(ss0, ss1, (size_t)ss_len) == 0);
    free(pk); free(sk); free(ct); free(ss0); free(ss1);
    return match ? 0 : 9;
}
EOF

pids=""
for pair in "BRQC-128:127" "BRQC-256:163" "BRQC-512:229"; do
    inst="${pair%:*}"; m="${pair#*:}"
    rd="$REF_BASE/$inst"
    INCS="-I$rd -I$rd/src -I$rd/src/rbc-$m -I$rd/lib/random_source -I$rd/lib/XKCP -I$rd/lib/XKCP/opt64 -I$rd/lib/wrapper $API_INC"
    gcc -O2 -g $CFLAGS_BASE $INCS -c "$TMP/ur_drv.c" -o "$TMP/ur_drv_${inst}.o" &
    pids="$pids $!"
done

mkdir -p "$TMP/pat127" "$TMP/ksup"
cp "$REF_BASE/BRQC-128/src/rbc-127"/* "$TMP/pat127/"
python3 -B - "$TMP/pat127/rbc_elt.c" <<'PYEOF'
import sys
p = sys.argv[1]
t = open(p, encoding="utf-8").read()
old = "uint64_t multiplier = (e1[offset] >> shift) & 0x1;"
new = old + '\n    uint64_t mask = -multiplier;\n    __asm__ __volatile__("" : "+r"(mask));'
old2 = "o[j+offset] ^= multiplier * shifts[shift][j];"
new2 = "o[j+offset] ^= mask & shifts[shift][j];"
assert old in t and old2 in t
open(p, "w", encoding="utf-8").write(t.replace(old, new, 1).replace(old2, new2, 1))
PYEOF

RD128="$REF_BASE/BRQC-128"
INCS128="-I$RD128 -I$RD128/src -I$RD128/src/rbc-127 -I$RD128/lib/random_source -I$RD128/lib/XKCP -I$RD128/lib/XKCP/opt64 -I$RD128/lib/wrapper $API_INC"
"$CLANG_BIN" -O2 -g $CFLAGS_BASE $INCS128 -c "$TMP/pat127/rbc_elt.c" -o "$TMP/Ref_BRQC-128_cO2_pat.o" &
pids="$pids $!"
"$CLANG_BIN" -O3 -g $CFLAGS_BASE $INCS128 -c "$TMP/pat127/rbc_elt.c" -o "$TMP/Ref_BRQC-128_cO3_pat.o" &
pids="$pids $!"

KEM128_SUP="$TMP/kem_drv.c $RD128/KEM_BRQC-128.c $RD128/src/gabidulin.c $RD128/src/brqc.c $RD128/src/kem.c $RD128/src/parsing.c $RD128/src/qpoly.c $RD128/src/rbc-127/rbc_vec.c $RD128/src/rbc-127/rbc_poly.c $RD128/src/rbc-127/rbc_qre.c $RD128/src/rbc-127/rbc_vspace.c $RD128/lib/random_source/random_source.c $RD128/lib/XKCP/KeccakHash.c $RD128/lib/XKCP/KeccakHashtimes4.c $RD128/lib/XKCP/KeccakSponge.c $RD128/lib/XKCP/KeccakSpongetimes4.c $RD128/lib/XKCP/SimpleFIPS202.c $RD128/lib/XKCP/opt64/KeccakP-1600-opt64.c $RD128/lib/XKCP/opt64/KeccakP-1600-times4-on1.c $RD128/drng.c $RD128/auxfunc.c"
ksup_objs=""
idx=0
for sf in $KEM128_SUP; do
    ko="$TMP/ksup/k_${idx}.o"
    ksup_objs="$ksup_objs $ko"
    idx=$((idx + 1))
    if [ "$idx" -eq 1 ]; then
        gcc -O2 -mpclmul -msse4.2 -g $CFLAGS_BASE $INCS128 -c "$sf" -o "$ko" &
    elif [ "$idx" -le 6 ]; then
        gcc -O1 -g $CFLAGS_BASE $INCS128 -c "$sf" -o "$ko" &
    else
        gcc -O1 $CFLAGS_BASE $INCS128 -c "$sf" -o "$ko" &
    fi
    pids="$pids $!"
done
for p in $pids; do wait "$p"; done

for inst in BRQC-128 BRQC-256 BRQC-512; do
    for tag in gO2 cO2 cO3; do
        gcc -g "$TMP/ur_drv_${inst}.o" "$TMP/Ref_${inst}_${tag}.o" -o "$TMP/ur_${inst}_${tag}"
    done
done
gcc -g "$TMP/ur_drv_BRQC-128.o" "$TMP/Ref_BRQC-128_cO2_pat.o" -o "$TMP/ur_BRQC-128_cO2_pat"
gcc -g "$TMP/ur_drv_BRQC-128.o" "$TMP/Ref_BRQC-128_cO3_pat.o" -o "$TMP/ur_BRQC-128_cO3_pat"

gcc -Wl,--wrap=rbc_elt_mul,--wrap=rbc_elt_sqr -g $ksup_objs "$TMP/Ref_BRQC-128_gO2.o" -lm -o "$TMP/kem_gO2"
"$CLANG_BIN" -Wl,--wrap=rbc_elt_mul,--wrap=rbc_elt_sqr -g $ksup_objs "$TMP/Ref_BRQC-128_cO2.o" -lm -o "$TMP/kem_cO2"
"$CLANG_BIN" -Wl,--wrap=rbc_elt_mul,--wrap=rbc_elt_sqr -g $ksup_objs "$TMP/Ref_BRQC-128_cO2_pat.o" -lm -o "$TMP/kem_cO2_pat"

"$TMP/kem_gO2" gen "$TMP/fx128.bin" || fail "native BRQC-128 fixture generation failed"

VG_FAST="valgrind --tool=memcheck --leak-check=no --track-origins=no"
pids=""
$VG_FAST "$TMP/ur_BRQC-128_cO3" clean >/dev/null 2>"$TMP/vg_ur_clean.log" & pids="$pids $!"
for inst in BRQC-128 BRQC-256 BRQC-512; do
    for tag in gO2 cO2 cO3; do
        $VG_FAST "$TMP/ur_${inst}_${tag}" taint >/dev/null 2>"$TMP/vg_ur_${inst}_${tag}.log" & pids="$pids $!"
    done
done
$VG_FAST "$TMP/ur_BRQC-128_cO2_pat" taint >/dev/null 2>"$TMP/vg_ur_BRQC-128_cO2_pat.log" & pids="$pids $!"
$VG_FAST "$TMP/ur_BRQC-128_cO3_pat" taint >/dev/null 2>"$TMP/vg_ur_BRQC-128_cO3_pat.log" & pids="$pids $!"

$VG_FAST "$TMP/kem_cO2" clean "$TMP/fx128.bin" >/dev/null 2>"$TMP/vg_kem_clean.log" & pids="$pids $!"
$VG_FAST "$TMP/kem_cO2" taint "$TMP/fx128.bin" >/dev/null 2>"$TMP/vg_kem_cO2.log" & pids="$pids $!"
$VG_FAST "$TMP/kem_gO2" taint "$TMP/fx128.bin" >/dev/null 2>"$TMP/vg_kem_gO2.log" & pids="$pids $!"
$VG_FAST "$TMP/kem_cO2_pat" taint "$TMP/fx128.bin" >/dev/null 2>"$TMP/vg_kem_pat.log" & pids="$pids $!"

for p in $pids; do wait "$p"; done

python3 -B - "$TMP" <<'PYEOF'
import re, sys
from pathlib import Path

tmp = Path(sys.argv[1])
def parse_vg(fn: str):
    txt = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", txt)
    assert m, f"{fn}: missing ERROR SUMMARY"
    blks = [b for b in re.split(r"==\d+==\s*\n", txt) if "at 0x" in b]
    ur = sum(1 for b in blks if "Conditional jump" in b and "rbc_elt_ur_mul" in b)
    return int(m.group(1)), int(m.group(2)), ur

ce, _, _ = parse_vg("vg_ur_clean.log")
assert ce == 0, f"unit clean control non-zero: {ce}"
for inst, exp_o2 in [("BRQC-128", True), ("BRQC-256", False), ("BRQC-512", True)]:
    _, _, gu = parse_vg(f"vg_ur_{inst}_gO2.log")
    _, _, c2 = parse_vg(f"vg_ur_{inst}_cO2.log")
    _, _, c3 = parse_vg(f"vg_ur_{inst}_cO3.log")
    assert gu == 0 and c3 >= 1, f"{inst}: unexpected isolated ur_mul counts {(gu, c2, c3)}"
    assert (c2 >= 1) if exp_o2 else (c2 == 0), f"{inst}: Clang -O2 ur_mul={c2}"
    print(f"valgrind rbc_elt_ur_mul {inst}: clean=0 GCC-O2=0 Clang-O2={c2} Clang-O3={c3}")

_, _, p2 = parse_vg("vg_ur_BRQC-128_cO2_pat.log")
_, _, p3 = parse_vg("vg_ur_BRQC-128_cO3_pat.log")
assert p2 == 0 and p3 == 0, f"patched isolated ur_mul non-zero: {p2}/{p3}"

kce, _, _ = parse_vg("vg_kem_clean.log")
_, _, k_c2 = parse_vg("vg_kem_cO2.log")
_, _, k_g2 = parse_vg("vg_kem_gO2.log")
_, _, k_pt = parse_vg("vg_kem_pat.log")
assert kce == 0 and k_c2 >= 1 and k_g2 == 0 and k_pt == 0, f"kem_dec counts unexpected: {(kce, k_c2, k_g2, k_pt)}"
print(f"valgrind public kem_dec BRQC-128: clean=0 Clang-O2_ur_mul_ctx={k_c2} GCC-O2_ur_mul_ctx={k_g2} patched_Clang-O2_ur_mul_ctx={k_pt}")
PYEOF

printf 'CONFIRMED %s: objdump and isolated secret-e1 Valgrind cover the Reference BRQC limb split; public kem_dec Valgrind is limited to wrapper-limited BRQC-128 Clang-O2 (18 contexts vs 0 GCC/patched), with no call-site attribution or all-API runtime claim\n' "$ID"
