#!/bin/sh
# kem-03-11 (BAG-Loong, GH #598): rbc_elt_mul, xor_shifted, and modular
# reduction in lib/rbc-{47,67,83,97}/rbc_elt.c branch on secret bits and limbs
# during kem_dec across all 4/4 Reference_Implementation trees
# (Optimized_Implementation and Additional_Implementation are empty).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-03-11"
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

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem03_rbc_mul.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$ROOT/kem-03/Implementations" "$TMP/_impl"
IMPL="$TMP/_impl"
REF="$IMPL/Reference_Implementation"

# 1. Source audit across all 4 Reference trees (+ empty Opt/Add)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || fail "source check failed"
import hashlib, pathlib, sys

impl = pathlib.Path(sys.argv[1])
ref = impl / "Reference_Implementation"
pairs = [
    ("Loong-Block-ms-128", 47),
    ("Loong-Block-ms-256", 67),
    ("Loong-Block-ms-384", 83),
    ("Loong-Block-ms-512", 97),
]

for empty_dir in ("Optimized_Implementation", "Additional_Implementation"):
    d = impl / empty_dir
    if d.is_dir():
        c_files = list(d.rglob("*.c"))
        assert not c_files, f"unexpected C files in {d}: {c_files}"

digests = set()
for s, m in pairs:
    p = ref / s / f"lib/rbc-{m}/rbc_elt.c"
    assert p.is_file(), f"missing {p}"
    digests.add(hashlib.sha256(p.read_bytes()).hexdigest())
assert len(digests) == 1, f"rbc_elt.c differs across 4 Reference trees: {digests}"

lines = (ref / "Loong-Block-ms-128/lib/rbc-47/rbc_elt.c").read_text(encoding="utf-8").splitlines()
assert "if (limb == 0 || out_word >= RBC_PRODUCT_WORDS) {" in lines[31], lines[31]
assert "if (rbc_elt_get_coefficient(a, i) != 0) {" in lines[185], lines[185]
assert "if (raw_get_bit(product, (unsigned int)d) != 0) {" in lines[191], lines[191]
assert "if (rbc_elt_is_zero(a)) {" in lines[248], lines[248]
print("source: verified byte-identical rbc_elt.c (:32, :186, :192, :249) across all 4/4 Reference trees (Opt/Add empty)")
PY

# Create local branchless masked rbc_elt.c patch in $TMP for control check
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$REF/Loong-Block-ms-128/lib/rbc-47/rbc_elt.c" "$TMP/rbc_elt_patched.c" <<'PY'
import pathlib, sys

txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
old_xor = """\t\tif (limb == 0 || out_word >= RBC_PRODUCT_WORDS) {
\t\t\tcontinue;
\t\t}"""
new_xor = """\t\tif (out_word >= RBC_PRODUCT_WORDS) {
\t\t\tcontinue;
\t\t}"""
old_mul = """\tfor (i = 0; i < RBC_FIELD_M; i++) {
\t\tif (rbc_elt_get_coefficient(a, i) != 0) {
\t\t\txor_shifted(product, b, i);
\t\t}
\t}

\tfor (d = (int)(2U * RBC_FIELD_M - 2U); d >= (int)RBC_FIELD_M; d--) {
\t\tif (raw_get_bit(product, (unsigned int)d) != 0) {
\t\t\tunsigned int j;
\t\t\traw_toggle_bit(product, (unsigned int)d);
\t\t\tfor (j = 0; j < RBC_FIELD_POLY_TERMS_COUNT; j++) {
\t\t\t\traw_toggle_bit(product,
\t\t\t\t               (unsigned int)d - RBC_FIELD_M + rbc_field_poly_terms[j]);
\t\t\t}
\t\t}
\t}"""
new_mul = """\tfor (i = 0; i < RBC_FIELD_M; i++) {
\t\tuint64_t bit = (uint64_t)raw_get_bit(a->v, i);
\t\tuint64_t mask = 0ULL - bit;
\t\t__asm__ __volatile__("" : "+r"(mask));
\t\trbc_elt masked_b;
\t\tunsigned int w;
\t\tfor (w = 0; w < RBC_ELT_WORDS; w++) {
\t\t\tmasked_b.v[w] = b->v[w] & mask;
\t\t}
\t\txor_shifted(product, &masked_b, i);
\t}

\tfor (d = (int)(2U * RBC_FIELD_M - 2U); d >= (int)RBC_FIELD_M; d--) {
\t\tuint64_t bit = (uint64_t)raw_get_bit(product, (unsigned int)d);
\t\t__asm__ __volatile__("" : "+r"(bit));
\t\tunsigned int j;
\t\tproduct[(unsigned int)d / 64U] ^= bit << ((unsigned int)d % 64U);
\t\tfor (j = 0; j < RBC_FIELD_POLY_TERMS_COUNT; j++) {
\t\t\tunsigned int ppos = (unsigned int)d - RBC_FIELD_M + rbc_field_poly_terms[j];
\t\t\tproduct[ppos / 64U] ^= bit << (ppos % 64U);
\t\t}
\t}"""
assert old_xor in txt and old_mul in txt
pathlib.Path(sys.argv[2]).write_text(txt.replace(old_xor, new_xor, 1).replace(old_mul, new_mul, 1), encoding="utf-8")
PY

# 2. Disassembly check across all 4 Reference trees under GCC -O2 and Clang -O2
CFLAGS_COMMON="-std=c99 -O2 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -w"
pids=""
for pair in "Loong-Block-ms-128:47" "Loong-Block-ms-256:67" "Loong-Block-ms-384:83" "Loong-Block-ms-512:97"; do
    DIR=${pair%:*}
    M=${pair#*:}
    B="$REF/$DIR"
    INCS="-I$B -I$B/src -I$B/lib/api_pkc -I$B/lib/rbc-$M"
    gcc $CFLAGS_COMMON $INCS -c "$B/lib/rbc-$M/rbc_elt.c" -o "$TMP/${DIR}_gcc.o" &
    pids="$pids $!"
    "$CLANG" $CFLAGS_COMMON $INCS -c "$B/lib/rbc-$M/rbc_elt.c" -o "$TMP/${DIR}_clang.o" &
    pids="$pids $!"
done
B128="$REF/Loong-Block-ms-128"
INCS128="-I$B128 -I$B128/src -I$B128/lib/api_pkc -I$B128/lib/rbc-47"
gcc $CFLAGS_COMMON $INCS128 -c "$TMP/rbc_elt_patched.c" -o "$TMP/patched_gcc.o" &
pids="$pids $!"
"$CLANG" $CFLAGS_COMMON $INCS128 -c "$TMP/rbc_elt_patched.c" -o "$TMP/patched_clang.o" &
pids="$pids $!"
for p in $pids; do wait "$p"; done

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def fn_jccs(obj: pathlib.Path, prefixes):
    out = subprocess.check_output(["objdump", "-d", str(obj)], text=True)
    total = 0
    in_fn = False
    for ln in out.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", ln)
        if m:
            sym = m.group(1)
            in_fn = any(sym == p or sym.startswith(p + ".") for p in prefixes)
            continue
        if in_fn and re.search(r"\tj(?!mp\b)[a-z]+\s", ln):
            total += 1
    return total

for d in ("Loong-Block-ms-128", "Loong-Block-ms-256", "Loong-Block-ms-384", "Loong-Block-ms-512"):
    gm = fn_jccs(tmp / f"{d}_gcc.o", ("rbc_elt_mul", "xor_shifted"))
    gi = fn_jccs(tmp / f"{d}_gcc.o", ("rbc_elt_inv",))
    cm = fn_jccs(tmp / f"{d}_clang.o", ("rbc_elt_mul", "xor_shifted"))
    ci = fn_jccs(tmp / f"{d}_clang.o", ("rbc_elt_inv",))
    assert gm >= 4 and gi >= 3 and cm >= 4 and ci >= 3, (d, gm, gi, cm, ci)
print(f"disasm(all 4 trees, -O2): gcc mul+xor_jcc={gm} inv_jcc={gi}; clang mul+xor_jcc={cm} inv_jcc={ci}")
PY

# 3. Dynamic Valgrind Memcheck: isolated rbc_elt_mul (GCC & Clang + patched controls) + end-to-end kem_dec (GCC -O2)
cat > "$TMP/unit_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "rbc_elt.h"

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "clean";
    rbc_elt a, b, o;
    rbc_elt_set_zero(&a);
    rbc_elt_set_zero(&b);
    a.v[0] = 0x55aa12345678ULL;
    b.v[0] = 0x33cc9abcdef1ULL;
    rbc_elt_normalize(&a);
    rbc_elt_normalize(&b);
    if (strcmp(mode, "taint_ab") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(&a, sizeof(a));
        VALGRIND_MAKE_MEM_UNDEFINED(&b, sizeof(b));
    } else if (strcmp(mode, "taint_b") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(&b, sizeof(b));
    }
    rbc_elt_mul(&o, &a, &b);
    VALGRIND_MAKE_MEM_DEFINED(&o, sizeof(o));
    printf("o0=%016llx\n", (unsigned long long)o.v[0]);
    return 0;
}
EOF

cat > "$TMP/kem_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "src/KEM_AlgorithmInstance.h"
#include "src/loong_parameters.h"
#include "src/parsing.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    int taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    unsigned char seed[48];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (unsigned char)(0x31u + i * 7u);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();
    unsigned char *pk = calloc(1, (size_t)pk_len);
    unsigned char *sk = calloc(1, (size_t)sk_len);
    unsigned char *ct = calloc(1, (size_t)ct_len);
    unsigned char *ss0 = calloc(1, (size_t)ss_len);
    unsigned char *ss1 = calloc(1, (size_t)ss_len);
    if (!pk || !sk || !ct || !ss0 || !ss1) return 3;

    unsigned long long lpk = pk_len, lsk = sk_len, lct = ct_len, lss0 = ss_len, lss1 = ss_len;
    if (kem_keygen(pk, &lpk, sk, &lsk) != 0) return 4;
    if (kem_enc(pk, lpk, ss0, &lss0, ct, &lct) != 0) return 5;

    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + LOONG_SK_X_OFFSET, LOONG_X_OR_S_BYTES);
    }
    int rc = kem_dec(sk, lsk, ct, lct, ss1, &lss1);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss1, (size_t)ss_len);
    int ok = (rc == 0 && memcmp(ss0, ss1, (size_t)ss_len) == 0);
    free(pk); free(sk); free(ct); free(ss0); free(ss1);
    return ok ? 0 : 6;
}
EOF

SRCS128="$B128/src/KEM_AlgorithmInstance.c $B128/src/augabidulin.c $B128/src/ct_util.c \
$B128/src/gabidulin.c $B128/src/loong_api_random.c $B128/src/loong_hash.c \
$B128/src/loong_kem.c $B128/src/loong_pke.c $B128/src/loong_support.c \
$B128/src/loong_xof_reader.c $B128/src/parsing.c $B128/src/qpoly.c \
$B128/lib/rbc-47/rbc_vec.c $B128/lib/api_pkc/auxfunc.c $B128/lib/api_pkc/drng.c"

gcc -g $CFLAGS_COMMON $INCS128 "$TMP/unit_drv.c" "$B128/lib/rbc-47/rbc_elt.c" -o "$TMP/unit_gcc" &
"$CLANG" -g $CFLAGS_COMMON $INCS128 "$TMP/unit_drv.c" "$B128/lib/rbc-47/rbc_elt.c" -o "$TMP/unit_clang" &
gcc -g $CFLAGS_COMMON $INCS128 "$TMP/unit_drv.c" "$TMP/rbc_elt_patched.c" -o "$TMP/unit_gcc_pat" &
"$CLANG" -g $CFLAGS_COMMON $INCS128 "$TMP/unit_drv.c" "$TMP/rbc_elt_patched.c" -o "$TMP/unit_clang_pat" &
gcc -g $CFLAGS_COMMON $INCS128 "$TMP/kem_drv.c" "$B128/lib/rbc-47/rbc_elt.c" $SRCS128 -lm -o "$TMP/kem_gcc" &
wait

VG="valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0"
$VG "$TMP/unit_gcc" clean >"$TMP/u_clean.out" 2>"$TMP/u_clean.err" &
$VG "$TMP/unit_gcc" taint_ab >"$TMP/u_gcc.out" 2>"$TMP/u_gcc.err" &
$VG "$TMP/unit_gcc" taint_b >"$TMP/u_gcc_b.out" 2>"$TMP/u_gcc_b.err" &
$VG "$TMP/unit_clang" taint_ab >"$TMP/u_clang.out" 2>"$TMP/u_clang.err" &
$VG "$TMP/unit_gcc_pat" taint_ab >"$TMP/u_gcc_pat.out" 2>"$TMP/u_gcc_pat.err" &
$VG "$TMP/unit_clang_pat" taint_ab >"$TMP/u_clang_pat.out" 2>"$TMP/u_clang_pat.err" &
$VG "$TMP/kem_gcc" clean >"$TMP/k_clean.out" 2>"$TMP/k_clean.err" &
$VG "$TMP/kem_gcc" taint >"$TMP/k_taint.out" 2>"$TMP/k_taint.err" &
wait

cmp -s "$TMP/u_clean.out" "$TMP/u_gcc_pat.out" || fail "patched GCC product differs"
cmp -s "$TMP/u_clean.out" "$TMP/u_clang_pat.out" || fail "patched Clang product differs"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "Valgrind check failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])

def summary(name):
    txt = (tmp / name).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{name}: missing ERROR SUMMARY"
    return int(m.group(1)), int(m.group(2)), txt

assert summary("u_clean.err")[:2] == (0, 0)
assert summary("u_gcc_pat.err")[:2] == (0, 0)
assert summary("u_clang_pat.err")[:2] == (0, 0)
ug = summary("u_gcc.err")
ugb = summary("u_gcc_b.err")
uc = summary("u_clang.err")
assert ug[0] >= 40 and ugb[0] >= 10 and uc[0] >= 40, (ug[:2], ugb[:2], uc[:2])
assert "rbc_elt_mul" in ug[2] and "rbc_elt_mul" in uc[2]

assert summary("k_clean.err")[:2] == (0, 0)
kt = summary("k_taint.err")
assert kt[0] > 100000 and ("rbc_elt_mul" in kt[2] or "xor_shifted" in kt[2]), kt[:2]
print(
    f"valgrind: unit(clean=0/0, gcc_ab={ug[0]}/{ug[1]}, gcc_b_only={ugb[0]}/{ugb[1]}, "
    f"clang_ab={uc[0]}/{uc[1]}, gcc_patched=0/0, clang_patched=0/0); "
    f"e2e_kem_dec_gcc_O2(clean=0/0, sk_x_taint={kt[0]}/{kt[1]} hitting rbc_elt_mul/xor_shifted)"
)
PY

printf 'CONFIRMED %s: rbc_elt_mul, xor_shifted, and modular reduction branch on secret bits across all 4/4 BAG-Loong Reference trees (GCC/Clang -O2 disasm + Valgrind unit & e2e kem_dec confirmed; branchless masked patch = 0/0)\n' "$ID"
exit 0
