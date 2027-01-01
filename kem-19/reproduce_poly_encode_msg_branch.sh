#!/bin/sh
# kem-19-14 (Lore, GH #605): poly_encode_msg (poly.c) and solve_parity
# (bch_codec.c) branch on every secret message / codeword bit during kem_enc
# and during kem_dec FO re-encryption in the C source across all 24/24 Reference,
# AVX2, and NEON trees. Compiled/disassembly and Valgrind coverage is limited to
# Lore-SHAKE L1/L2 (disassembly Reference+AVX2; Valgrind Reference only).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-19-14"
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

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem19_enc_msg.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$ROOT/kem-19/Implementations and Test_Vectors/Implementations" "$TMP/_impl"
IMPL="$TMP/_impl"

# 1. All-24-tree source audit (8 Reference + 8 AVX + 8 NEON)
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

enc_hashes = set()
par_hashes = set()
for t in trees:
    ptxt = (t / "poly.c").read_text(encoding="utf-8", errors="replace")
    btxt = (t / "bch_codec.c").read_text(encoding="utf-8", errors="replace")
    eb = extract_fn(ptxt, "poly_encode_msg")
    pb = extract_fn(btxt, "solve_parity")
    assert "if (bit) r->coeffs[" in eb
    assert "if (codeword[i] & (1 << j))" in eb
    assert "if (get_bit(data, pos))" in pb
    enc_hashes.add(hashlib.sha256(eb.encode()).hexdigest()[:12])
    par_hashes.add(hashlib.sha256(pb.encode()).hexdigest()[:12])

assert len(enc_hashes) == 1 and len(par_hashes) == 1, (enc_hashes, par_hashes)
print(f"source: verified identical poly_encode_msg ({next(iter(enc_hashes))}) and solve_parity ({next(iter(par_hashes))}) across all 24/24 Ref/AVX/NEON trees")
PY

# Create local branchless bitmask patched poly.c and bch_codec.c for L1 & L2 controls
for L in 1 2; do
    D="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L$L"
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$D/poly.c" "$D/bch_codec.c" "$TMP/poly_pat_L$L.c" "$TMP/bch_pat_L$L.c" <<'PY'
import pathlib, sys

ptxt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").replace("\r\n", "\n")
btxt = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").replace("\r\n", "\n")

old_l1 = """            int bit = (msg[i] & (1 << j)) ? 1 : 0;
            for (int k = 0; k < LORE_K_VEC; k++) {
                if (bit) r->coeffs[(i * 8 + j) * LORE_K_VEC + k] = (int16_t)val;
            }"""
new_l1 = """            uint32_t bit = (uint32_t)((msg[i] >> j) & 1U);
            uint32_t mask = 0U - bit;
            __asm__ __volatile__("" : "+r"(mask));
            for (int k = 0; k < LORE_K_VEC; k++) {
                r->coeffs[(i * 8 + j) * LORE_K_VEC + k] = (int16_t)(val & (int32_t)mask);
            }"""

old_l2 = """            if (codeword[i] & (1 << j)) {
                r->coeffs[8 * i + j] = (int16_t)val;
            }"""
new_l2 = """            uint32_t bit = (uint32_t)((codeword[i] >> j) & 1U);
            uint32_t mask = 0U - bit;
            __asm__ __volatile__("" : "+r"(mask));
            r->coeffs[8 * i + j] = (int16_t)(val & (int32_t)mask);"""

old_bch = """        if (get_bit(data, pos)) {
            row_xor(ecc_words,
                    &bch->encode_matrix[(size_t)pos * bch->words],
                    bch->words);
        }"""
new_bch = """        {
            uint64_t bmask = 0ULL - (uint64_t)get_bit(data, pos);
            __asm__ __volatile__("" : "+r"(bmask));
            const uint64_t *row = &bch->encode_matrix[(size_t)pos * bch->words];
            for (unsigned int w = 0; w < bch->words; w++) {
                ecc_words[w] ^= row[w] & bmask;
            }
        }"""

assert old_l1 in ptxt and old_l2 in ptxt and old_bch in btxt
pathlib.Path(sys.argv[3]).write_text(ptxt.replace(old_l1, new_l1, 1).replace(old_l2, new_l2, 1), encoding="utf-8")
pathlib.Path(sys.argv[4]).write_text(btxt.replace(old_bch, new_bch, 1), encoding="utf-8")
PY
done

# 2. Disassembly check on Reference (-O2, -O3) and AVX (-O3 -mavx2) under GCC and Clang
pids=""
for L in 1 2; do
    RDIR="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L$L"
    ADIR="$IMPL/Optimized_Implementation/AVX/Lore-SHAKE-AVX/Lore-L$L"
    gcc -O2 -DLORE_LEVEL=$L -w -I"$RDIR" -c "$RDIR/poly.c" -o "$TMP/ref_L${L}_gO2.o" & pids="$pids $!"
    gcc -O3 -fomit-frame-pointer -DLORE_LEVEL=$L -w -I"$RDIR" -c "$RDIR/poly.c" -o "$TMP/ref_L${L}_gO3.o" & pids="$pids $!"
    "$CLANG" -O2 -DLORE_LEVEL=$L -w -I"$RDIR" -c "$RDIR/poly.c" -o "$TMP/ref_L${L}_cO2.o" & pids="$pids $!"
    "$CLANG" -O3 -fomit-frame-pointer -DLORE_LEVEL=$L -w -I"$RDIR" -c "$RDIR/poly.c" -o "$TMP/ref_L${L}_cO3.o" & pids="$pids $!"
    gcc -O3 -fomit-frame-pointer -mavx2 -DLORE_LEVEL=$L -DLORE_USE_AVX2_SHAKE -w -I"$ADIR" -c "$ADIR/poly.c" -o "$TMP/avx_L${L}_gO3.o" & pids="$pids $!"
    "$CLANG" -O3 -fomit-frame-pointer -mavx2 -DLORE_LEVEL=$L -DLORE_USE_AVX2_SHAKE -w -I"$ADIR" -c "$ADIR/poly.c" -o "$TMP/avx_L${L}_cO3.o" & pids="$pids $!"
done
for p in $pids; do wait "$p"; done

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def count_jcc(obj: pathlib.Path) -> int:
    txt = subprocess.check_output(["objdump", "-d", str(obj)], text=True)
    in_fn = False
    hits = 0
    for ln in txt.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", ln)
        if m:
            in_fn = "poly_encode_msg" in m.group(1)
            continue
        if in_fn and re.search(r"\tj(?!mp\b)[a-z]+\s", ln):
            hits += 1
    return hits

for L in (1, 2):
    vals = [count_jcc(tmp / f"{p}_L{L}_{c}.o") for p, c in (("ref", "gO2"), ("ref", "gO3"), ("ref", "cO2"), ("ref", "cO3"), ("avx", "gO3"), ("avx", "cO3"))]
    assert all(v >= 4 for v in vals), (L, vals)
    print(f"disasm Lore-SHAKE-L{L} poly_encode_msg jcc: Ref(gO2={vals[0]}, gO3={vals[1]}, cO2={vals[2]}, cO3={vals[3]}), AVX(gO3={vals[4]}, cO3={vals[5]})")
PY

# 3. Dynamic Valgrind Memcheck on Lore-SHAKE-L1 & Lore-SHAKE-L2 (unit + e2e crypto_kem_dec)
cat > "$TMP/drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "api.h"
#include "drng.h"
#include "params.h"
#include "poly.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "unit_clean";
    if (strncmp(mode, "unit_", 5) == 0) {
        unsigned char msg[LORE_MSG_BYTES];
        poly r;
        for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (unsigned char)(0x5au ^ (i * 19u));
        /* Initialize BCH tables before tainting msg */
        poly_encode_msg(&r, msg);
        if (strcmp(mode, "unit_taint") == 0) {
            VALGRIND_MAKE_MEM_UNDEFINED(msg, sizeof(msg));
        }
        poly_encode_msg(&r, msg);
        VALGRIND_MAKE_MEM_DEFINED(&r, sizeof(r));
        uint32_t acc = 0;
        for (int i = 0; i < LORE_N; i++) acc = acc * 131U + (uint16_t)r.coeffs[i];
        printf("acc=%08x\n", acc);
        return 0;
    }

    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x11 + i * 5);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES];
    unsigned char ss0[CRYPTO_BYTES], ss1[CRYPTO_BYTES];

    if (crypto_kem_keypair(pk, sk) != 0) return 2;
    if (crypto_kem_enc(ct, ss0, pk) != 0) return 3;

    if (strcmp(mode, "dec_taint") == 0) {
        size_t secret_prefix = CRYPTO_SECRETKEYBYTES - CRYPTO_PUBLICKEYBYTES - 2 * LORE_SYMBYTES;
        VALGRIND_MAKE_MEM_UNDEFINED(sk, secret_prefix);
    }
    int rc = crypto_kem_dec(ss1, ct, sk);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss1, sizeof(ss1));
    return (rc == 0 && memcmp(ss0, ss1, sizeof(ss0)) == 0) ? 0 : 4;
}
EOF

build_lore() {
    cc="$1"; opt="$2"; L="$3"; poly_c="$4"; bch_c="$5"; out="$6"
    D="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L$L"
    # shellcheck disable=SC2086
    "$cc" $opt -g -w -DLORE_LEVEL="$L" -DLORE_USE_API_PKC_DRNG -I"$D" \
        "$TMP/drv.c" "$D/kem.c" "$D/pke.c" "$D/indcpa.c" "$D/polyvec.c" \
        "$poly_c" "$D/ntt.c" "$D/sampler.c" "$D/reduce.c" "$D/symmetric-shake.c" \
        "$D/fips202.c" "$D/toomcook.c" "$D/verify.c" "$bch_c" "$D/randombytes.c" \
        "$D/drng.c" -o "$out"
}

for L in 1 2; do
    D="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L$L"
    build_lore gcc "-O3 -fomit-frame-pointer" "$L" "$D/poly.c" "$D/bch_codec.c" "$TMP/bin_L${L}_g" &
    build_lore "$CLANG" "-O2" "$L" "$D/poly.c" "$D/bch_codec.c" "$TMP/bin_L${L}_c" &
    build_lore gcc "-O3 -fomit-frame-pointer" "$L" "$TMP/poly_pat_L$L.c" "$TMP/bch_pat_L$L.c" "$TMP/bin_L${L}_pat" &
done
wait

VG="valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0"
for L in 1 2; do
    $VG "$TMP/bin_L${L}_g" unit_clean >"$TMP/u_L${L}_clean.out" 2>"$TMP/u_L${L}_clean.err" &
    $VG "$TMP/bin_L${L}_g" unit_taint >"$TMP/u_L${L}_g.out" 2>"$TMP/u_L${L}_g.err" &
    $VG "$TMP/bin_L${L}_c" unit_taint >"$TMP/u_L${L}_c.out" 2>"$TMP/u_L${L}_c.err" &
    $VG "$TMP/bin_L${L}_pat" unit_taint >"$TMP/u_L${L}_pat.out" 2>"$TMP/u_L${L}_pat.err" &
    $VG "$TMP/bin_L${L}_g" dec_clean >"$TMP/d_L${L}_clean.out" 2>"$TMP/d_L${L}_clean.err" &
    $VG "$TMP/bin_L${L}_g" dec_taint >"$TMP/d_L${L}_g.out" 2>"$TMP/d_L${L}_g.err" &
done
wait

for L in 1 2; do
    cmp -s "$TMP/u_L${L}_clean.out" "$TMP/u_L${L}_pat.out" || fail "L$L patched poly_encode_msg output differs"
done

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "Valgrind verification failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])

def parse_vg(fn):
    txt = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{fn}: missing ERROR SUMMARY"
    return int(m.group(1)), int(m.group(2)), txt

for L, exp_min in ((1, 128), (2, 512)):
    assert parse_vg(f"u_L{L}_clean.err")[:2] == (0, 0)
    assert parse_vg(f"u_L{L}_pat.err")[:2] == (0, 0)
    assert parse_vg(f"d_L{L}_clean.err")[:2] == (0, 0)
    ug = parse_vg(f"u_L{L}_g.err")
    uc = parse_vg(f"u_L{L}_c.err")
    dg = parse_vg(f"d_L{L}_g.err")
    assert ug[0] >= exp_min and "poly_encode_msg" in ug[2], (L, ug[:2])
    assert uc[0] >= exp_min and "poly_encode_msg" in uc[2], (L, uc[:2])
    assert dg[0] > 0 and "poly_encode_msg" in dg[2], (L, dg[:2])
    print(
        f"valgrind Lore-SHAKE-L{L}: unit(clean=0/0, gcc_-O3={ug[0]}/{ug[1]}, clang_-O2={uc[0]}/{uc[1]}, patched=0/0); "
        f"e2e_crypto_kem_dec(clean=0/0, sk_taint hits poly_encode_msg)"
    )
PY

printf 'CONFIRMED %s: C-source audit covers all 24/24 Lore trees; representative Lore-SHAKE L1/L2 Reference/AVX disassembly and Reference Valgrind confirm poly_encode_msg branches (L3/L4, NEON, AVX Valgrind, full KATs, and solve_parity-specific dynamic counts not tested; branchless unit control = 0/0)\n' "$ID"
exit 0
