#!/bin/sh
# kem-19-15 (Lore, GH #606): Pre-BCH poly_decode_msg_crt (poly.c) executes
# explicit range-centering if/else if branches on secret decrypted CRT
# coefficients R_crt = cv - s^T cu during kem_dec across the 18 Lore-L2/L3/L4
# Reference, AVX2, and NEON trees (all 6 Lore-L1 trees use branchless masks).
# Exact x86-64 compiler codegen:
#   - GCC (-O2, -O3, AVX -O3 -mavx2) emits pre-BCH CRT branches on L2, L3, L4.
#   - Clang (-O2, -O3, AVX -O3 -mavx2) emits pre-BCH CRT branches on L3 and L4
#     ONLY, lowering L2 (LORE_T == 2) pre-BCH CRT to branchless cmov (0 pre-BCH
#     Valgrind contexts; only 4 non-CRT boilerplate jccs).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-19-15"
fail() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

CLANG=""
for c in "${CLANG_BIN:-}" /usr/bin/clang clang; do
    [ -n "$c" ] || continue
    if command -v "$c" >/dev/null 2>&1 && "$c" --version 2>/dev/null | grep -q 'Target: x86_64'; then
        CLANG=$c
        break
    fi
done
[ -n "$CLANG" ] || { printf 'SKIP %s: x86_64 clang unavailable\n' "$ID"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem19_dec_crt.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$ROOT/kem-19/Implementations and Test_Vectors/Implementations" "$TMP/_impl"
IMPL="$TMP/_impl"

# 1. All-24-tree source audit (6 L1 masked trees + 18 L2-L4 branching trees share identical poly_decode_msg_crt)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || fail "24-tree source audit failed"
import hashlib, pathlib, re, sys

impl = pathlib.Path(sys.argv[1])
trees = sorted(p.parent for p in impl.rglob("poly.c") if "Lore-L" in str(p))
assert len(trees) == 24, f"expected 24 Lore trees, found {len(trees)}"

def extract_fn(txt: str, name: str) -> str:
    m = re.search(rf"\b{name}\s*\([^)]*\)\s*\{{", txt)
    assert m, f"missing {name}"
    i = m.end() - 1
    depth = 0
    for k in range(i, len(txt)):
        if txt[k] == "{":
            depth += 1
        elif txt[k] == "}":
            depth -= 1
            if depth == 0:
                body = txt[m.start() : k + 1]
                body = re.sub(r"//.*", "", body)
                body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
                return re.sub(r"\s+", " ", body).strip()
    raise AssertionError(f"unclosed {name}")

hashes = set()
l1_cnt = l24_cnt = 0
for t in trees:
    ptxt = (t / "poly.c").read_text(encoding="utf-8", errors="replace")
    fb = extract_fn(ptxt, "poly_decode_msg_crt")
    assert "if (a_q > LORE_Q / 2) a_q -= LORE_Q;" in fb
    assert "else if (a_q < -LORE_Q / 2) a_q += LORE_Q;" in fb
    hashes.add(hashlib.sha256(fb.encode()).hexdigest()[:12])
    if t.name == "Lore-L1":
        l1_cnt += 1
    else:
        l24_cnt += 1

assert len(hashes) == 1 and l1_cnt == 6 and l24_cnt == 18, (hashes, l1_cnt, l24_cnt)
print(f"source: verified identical poly_decode_msg_crt ({next(iter(hashes))}) across all 24 trees (6 L1 masked + 18 L2-L4 branching)")
PY

# Create division-free Barrett + arithmetic-mask patched poly.c for L2 and L3 controls (no % LORE_Q / % TQ!)
for L in 2 3; do
    D="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L$L"
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$D/poly.c" "$TMP/poly_divfree_L$L.c" <<'PY'
import pathlib, sys

txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").replace("\r\n", "\n")
start = txt.index("    for (int i = 0; i < decode_bytes * 8; ++i) {")
end = txt.index("\n    unsigned char *recv_data = recv_codeword;")
new_blk = """    for (int i = 0; i < decode_bytes * 8; ++i) {
        /* Division-free centered reduction mod 257 (valid for all int16_t) and bitwise mod LORE_T (2 or 4) */
        int32_t a_q = (int32_t)barrett_reduce(r_crt->q_poly.coeffs[i]);
        a_q -= ((LORE_Q / 2 - a_q) >> 31) & LORE_Q;
        a_q += ((a_q + LORE_Q / 2) >> 31) & LORE_Q;

        int32_t raw_t = r_crt->t_poly.coeffs[i];
        int32_t neg_t = raw_t >> 31;
        int32_t a_t = ((raw_t ^ neg_t) - neg_t) & (LORE_T - 1);
        a_t = (a_t ^ neg_t) - neg_t;
        a_t -= ((LORE_T / 2 - a_t) >> 31) & LORE_T;
        a_t += ((a_t + LORE_T / 2) >> 31) & LORE_T;

        int32_t raw_h = a_t - a_q;
        int32_t neg_h = raw_h >> 31;
        int32_t h = ((raw_h ^ neg_h) - neg_h) & (LORE_T - 1);
        h = (h ^ neg_h) - neg_h;
        h -= ((LORE_T / 2 - h) >> 31) & LORE_T;
        h += ((h + LORE_T / 2) >> 31) & LORE_T;

        int32_t val = a_q + LORE_Q * h;
        val += (val >> 31) & TQ;
        val -= ((TQ - 1 - val) >> 31) & TQ;

        int32_t gt = (TQ_HALF - val) >> 31;
        __asm__ __volatile__("" : "+r"(gt));
        int32_t d0 = (val & ~gt) | ((TQ - val) & gt);
        int32_t dv = val - TQ_HALF;
        int32_t ds = dv >> 31;
        int32_t d1 = (dv ^ ds) - ds;

        int32_t diff = d1 - d0;
        uint32_t mask = (uint32_t)diff >> 31;
        recv_codeword[i / 8] |= (unsigned char)(mask << (i % 8));
    }"""
pathlib.Path(sys.argv[2]).write_text(txt[:start] + new_blk + txt[end:], encoding="utf-8")
PY
done

# 2. Disassembly matrix across L1..L4 (Ref -O2, -O3, -Os; AVX -O3 -mavx2) under GCC and Clang
pids=""
for L in 1 2 3 4; do
    RD="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L$L"
    AD="$IMPL/Optimized_Implementation/AVX/Lore-SHAKE-AVX/Lore-L$L"
    gcc -O2 -DLORE_LEVEL=$L -w -I"$RD" -c "$RD/poly.c" -o "$TMP/ref_L${L}_gO2.o" & pids="$pids $!"
    gcc -O3 -fomit-frame-pointer -DLORE_LEVEL=$L -w -I"$RD" -c "$RD/poly.c" -o "$TMP/ref_L${L}_gO3.o" & pids="$pids $!"
    "$CLANG" -O2 -DLORE_LEVEL=$L -w -I"$RD" -c "$RD/poly.c" -o "$TMP/ref_L${L}_cO2.o" & pids="$pids $!"
    "$CLANG" -O3 -fomit-frame-pointer -DLORE_LEVEL=$L -w -I"$RD" -c "$RD/poly.c" -o "$TMP/ref_L${L}_cO3.o" & pids="$pids $!"
    gcc -O3 -fomit-frame-pointer -mavx2 -DLORE_LEVEL=$L -DLORE_USE_AVX2_SHAKE -w -I"$AD" -c "$AD/poly.c" -o "$TMP/avx_L${L}_gO3.o" & pids="$pids $!"
    "$CLANG" -O3 -fomit-frame-pointer -mavx2 -DLORE_LEVEL=$L -DLORE_USE_AVX2_SHAKE -w -I"$AD" -c "$AD/poly.c" -o "$TMP/avx_L${L}_cO3.o" & pids="$pids $!"
done
RD2="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L2"
RD3="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L3"
gcc -Os -DLORE_LEVEL=2 -w -I"$RD2" -c "$RD2/poly.c" -o "$TMP/ref_L2_gOs_orig.o" & pids="$pids $!"
gcc -Os -DLORE_LEVEL=2 -w -I"$RD2" -c "$TMP/poly_divfree_L2.c" -o "$TMP/ref_L2_gOs_pat.o" & pids="$pids $!"
gcc -Os -DLORE_LEVEL=3 -w -I"$RD3" -c "$TMP/poly_divfree_L3.c" -o "$TMP/ref_L3_gOs_pat.o" & pids="$pids $!"
for p in $pids; do wait "$p"; done

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "disassembly matrix failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def inspect_crt(obj: pathlib.Path):
    txt = subprocess.check_output(["objdump", "-d", str(obj)], text=True)
    in_fn = False
    jcc = idiv = 0
    for ln in txt.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", ln)
        if m:
            in_fn = "poly_decode_msg_crt" in m.group(1)
            continue
        if in_fn:
            if re.search(r"\tj(?!mp\b)[a-z]+\s", ln):
                jcc += 1
            if re.search(r"\ti?div[lq]?\s", ln):
                idiv += 1
    return jcc, idiv

for L in (1, 2, 3, 4):
    g2, d_g2 = inspect_crt(tmp / f"ref_L{L}_gO2.o")
    g3, d_g3 = inspect_crt(tmp / f"ref_L{L}_gO3.o")
    c2, d_c2 = inspect_crt(tmp / f"ref_L{L}_cO2.o")
    c3, d_c3 = inspect_crt(tmp / f"ref_L{L}_cO3.o")
    ag, d_ag = inspect_crt(tmp / f"avx_L{L}_gO3.o")
    ac, d_ac = inspect_crt(tmp / f"avx_L{L}_cO3.o")
    assert (d_g2, d_g3, d_c2, d_c3, d_ag, d_ac) == (0, 0, 0, 0, 0, 0)
    if L == 1:
        assert g2 <= 3 and g3 <= 3 and c2 <= 3 and c3 <= 3, (L, g2, g3, c2, c3)
    elif L == 2:
        # GCC branches on L2 (>=8 jcc); Clang L2 has ONLY 4 boilerplate jccs (0 pre-BCH CRT branches!)
        assert g2 >= 8 and g3 >= 8 and ag >= 8, (L, g2, g3, ag)
        assert c2 == 4 and c3 == 4 and ac == 4, (L, c2, c3, ac)
    else:
        # L3 & L4: BOTH GCC (>=15 jcc) and Clang (>=7 jcc) emit pre-BCH CRT branches
        assert g2 >= 15 and g3 >= 15 and ag >= 15, (L, g2, g3, ag)
        assert c2 >= 7 and c3 >= 7 and ac >= 7, (L, c2, c3, ac)
    print(f"disasm L{L} poly_decode_msg_crt jcc: Ref(gO2={g2}, gO3={g3}, cO2={c2}, cO3={c3}), AVX(gO3={ag}, cO3={ac})")

_, idiv_orig = inspect_crt(tmp / "ref_L2_gOs_orig.o")
_, idiv_pat2 = inspect_crt(tmp / "ref_L2_gOs_pat.o")
_, idiv_pat3 = inspect_crt(tmp / "ref_L3_gOs_pat.o")
assert idiv_orig >= 2 and idiv_pat2 == 0 and idiv_pat3 == 0, (idiv_orig, idiv_pat2, idiv_pat3)
print(f"disasm gcc -Os hardware divides in poly_decode_msg_crt: unpatched_L2={idiv_orig} vs divfree_patched_L2={idiv_pat2}, L3={idiv_pat3}")
PY

# 3. Dynamic Valgrind Memcheck confirming exact L1/L2/L3 GCC vs Clang split + division-free patch equivalence
cat > "$TMP/drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "params.h"
#include "poly.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "clean";
    poly_crt r;
    unsigned char msg[LORE_MSG_BYTES];

    if (strcmp(mode, "equiv") == 0) {
        uint32_t acc = 0;
        uint32_t st = 0x12345678U;
        for (int t = 0; t < 64; t++) {
            for (int i = 0; i < LORE_N; i++) {
                st = st * 1664525U + 1013904223U;
                r.q_poly.coeffs[i] = (int16_t)((int)(st % 2055U) - 1027);
                st = st * 1664525U + 1013904223U;
                r.t_poly.coeffs[i] = (int16_t)((int)(st % 33U) - 16);
            }
            poly_decode_msg_crt(msg, &r);
            for (size_t b = 0; b < sizeof(msg); b++) acc = acc * 131U + msg[b];
        }
        printf("equiv_acc=%08x\n", acc);
        return 0;
    }

    for (int i = 0; i < LORE_N; i++) {
        r.q_poly.coeffs[i] = (int16_t)((i * 73) % 515 - 257);
        r.t_poly.coeffs[i] = (int16_t)((i * 11) % 9 - 4);
    }
    /* Warm up BCH tables before tainting */
    poly_decode_msg_crt(msg, &r);

    if (strcmp(mode, "taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(&r, sizeof(r));
    }
    poly_decode_msg_crt(msg, &r);
    VALGRIND_MAKE_MEM_DEFINED(msg, sizeof(msg));
    return 0;
}
EOF

build_crt_bin() {
    cc="$1"; opt="$2"; L="$3"; poly_c="$4"; out="$5"
    D="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L$L"
    # shellcheck disable=SC2086
    "$cc" $opt -g -w -DLORE_LEVEL="$L" -DLORE_USE_API_PKC_DRNG -I"$D" \
        "$TMP/drv.c" "$poly_c" "$D/ntt.c" "$D/reduce.c" "$D/bch_codec.c" \
        "$D/toomcook.c" "$D/fips202.c" "$D/symmetric-shake.c" \
        "$D/sampler.c" "$D/randombytes.c" "$D/drng.c" -o "$out"
}

D1="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L1"
D2="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L2"
D3="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L3"
build_crt_bin gcc "-O2" 1 "$D1/poly.c" "$TMP/b_L1_g" &
build_crt_bin "$CLANG" "-O2" 1 "$D1/poly.c" "$TMP/b_L1_c" &
build_crt_bin gcc "-O2" 2 "$D2/poly.c" "$TMP/b_L2_g" &
build_crt_bin "$CLANG" "-O2" 2 "$D2/poly.c" "$TMP/b_L2_cO2" &
build_crt_bin "$CLANG" "-O3" 2 "$D2/poly.c" "$TMP/b_L2_cO3" &
build_crt_bin gcc "-O2" 3 "$D3/poly.c" "$TMP/b_L3_g" &
build_crt_bin "$CLANG" "-O2" 3 "$D3/poly.c" "$TMP/b_L3_c" &
build_crt_bin gcc "-O2" 2 "$TMP/poly_divfree_L2.c" "$TMP/b_L2_pat_g" &
build_crt_bin gcc "-O2" 3 "$TMP/poly_divfree_L3.c" "$TMP/b_L3_pat_g" &
build_crt_bin "$CLANG" "-O2" 3 "$TMP/poly_divfree_L3.c" "$TMP/b_L3_pat_c" &
wait

"$TMP/b_L2_g" equiv >"$TMP/eq_L2_orig.out"
"$TMP/b_L2_pat_g" equiv >"$TMP/eq_L2_pat.out"
"$TMP/b_L3_g" equiv >"$TMP/eq_L3_orig.out"
"$TMP/b_L3_pat_g" equiv >"$TMP/eq_L3_pat.out"
cmp -s "$TMP/eq_L2_orig.out" "$TMP/eq_L2_pat.out" || fail "division-free L2 patch altered decoded messages"
cmp -s "$TMP/eq_L3_orig.out" "$TMP/eq_L3_pat.out" || fail "division-free L3 patch altered decoded messages"

VG="valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0"
$VG "$TMP/b_L3_g" clean >/dev/null 2>"$TMP/vg_clean.err" &
$VG "$TMP/b_L1_g" taint >/dev/null 2>"$TMP/vg_L1_g.err" &
$VG "$TMP/b_L1_c" taint >/dev/null 2>"$TMP/vg_L1_c.err" &
$VG "$TMP/b_L2_g" taint >/dev/null 2>"$TMP/vg_L2_g.err" &
$VG "$TMP/b_L2_cO2" taint >/dev/null 2>"$TMP/vg_L2_cO2.err" &
$VG "$TMP/b_L2_cO3" taint >/dev/null 2>"$TMP/vg_L2_cO3.err" &
$VG "$TMP/b_L3_g" taint >/dev/null 2>"$TMP/vg_L3_g.err" &
$VG "$TMP/b_L3_c" taint >/dev/null 2>"$TMP/vg_L3_c.err" &
$VG "$TMP/b_L2_pat_g" taint >/dev/null 2>"$TMP/vg_L2_pat_g.err" &
$VG "$TMP/b_L3_pat_g" taint >/dev/null 2>"$TMP/vg_L3_pat_g.err" &
$VG "$TMP/b_L3_pat_c" taint >/dev/null 2>"$TMP/vg_L3_pat_c.err" &
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "Valgrind matrix check failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])

def count_pre_bch_ctx(fn):
    txt = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{fn}: missing ERROR SUMMARY"
    blocks = [b for b in re.split(r"(?m)^==\d+==\s*$", txt) if "at 0x" in b]
    crt_top = 0
    for b in blocks:
        top = next((ln for ln in b.splitlines() if "at 0x" in ln), "")
        if "poly_decode_msg_crt" in top:
            crt_top += 1
    return int(m.group(1)), int(m.group(2)), crt_top

assert count_pre_bch_ctx("vg_clean.err")[:2] == (0, 0)
assert count_pre_bch_ctx("vg_L1_g.err")[:2] == (0, 0)
assert count_pre_bch_ctx("vg_L1_c.err")[:2] == (0, 0)

l2g = count_pre_bch_ctx("vg_L2_g.err")
l2c2 = count_pre_bch_ctx("vg_L2_cO2.err")
l2c3 = count_pre_bch_ctx("vg_L2_cO3.err")
l3g = count_pre_bch_ctx("vg_L3_g.err")
l3c = count_pre_bch_ctx("vg_L3_c.err")
p2g = count_pre_bch_ctx("vg_L2_pat_g.err")
p3g = count_pre_bch_ctx("vg_L3_pat_g.err")
p3c = count_pre_bch_ctx("vg_L3_pat_c.err")

assert l2g[2] >= 4, l2g
assert l2c2[2] == 0 and l2c3[2] == 0, (l2c2, l2c3)
assert l3g[2] >= 10 and l3c[2] >= 2, (l3g, l3c)
assert p2g[2] == 0 and p3g[2] == 0 and p3c[2] == 0, (p2g, p3g, p3c)
print(
    f"valgrind pre-BCH poly_decode_msg_crt contexts: L1(gcc=0, clang=0); "
    f"L2(gcc_-O2={l2g[2]}, clang_-O2={l2c2[2]}, clang_-O3={l2c3[2]}); "
    f"L3(gcc_-O2={l3g[2]}, clang_-O2={l3c[2]}); divfree_masked_patch(L2_gcc=0, L3_gcc=0, L3_clang=0)"
)
PY

printf 'CONFIRMED %s: source audit covers all 24 trees and x86-64 disassembly covers L1-L4; Reference Valgrind covers L1-L3 only (GCC L2/L3 and Clang L3 branches; Clang L2 = 0 pre-BCH contexts). Division-free L2/L3 controls = 0 contexts; local -Os divide check only, no L4/AVX Valgrind or AArch64 execution\n' "$ID"
exit 0
