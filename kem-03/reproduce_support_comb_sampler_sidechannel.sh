#!/bin/sh
# kem-03-12 (BAG-Loong, GH #599): sample_from_support, read_position, and
# random_combination (src/loong_pke.c:420-528) execute secret-indexed
# occupied[pos] and out[pos] memory accesses, hardware unsigned div (x % size),
# variable-trip collision retry loops, and per-bit branches during kem_keygen
# and kem_dec FO re-encryption across all 4/4 Reference_Implementation trees.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-03-12"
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

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem03_supp_comb.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$ROOT/kem-03/Implementations" "$TMP/_impl"
IMPL="$TMP/_impl"
REF="$IMPL/Reference_Implementation"

# 1. Source audit across all 4 Reference trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || fail "source check failed"
import hashlib, pathlib, sys

impl = pathlib.Path(sys.argv[1])
ref = impl / "Reference_Implementation"
sets = ("Loong-Block-ms-128", "Loong-Block-ms-256", "Loong-Block-ms-384", "Loong-Block-ms-512")

for empty_dir in ("Optimized_Implementation", "Additional_Implementation"):
    d = impl / empty_dir
    if d.is_dir():
        assert not list(d.rglob("*.c"))

digests = {hashlib.sha256((ref / s / "src/loong_pke.c").read_bytes()).hexdigest() for s in sets}
assert len(digests) == 1, f"src/loong_pke.c differs across 4 Reference trees: {digests}"

txt = (ref / sets[0] / "src/loong_pke.c").read_text(encoding="utf-8")
lines = txt.splitlines()
assert "*position = x % size;" in lines[434], lines[434]
assert "if (((mask[i / 8U] >> (i % 8U)) & 1U) != 0) {" in lines[458], lines[458]
assert "while (!placed && attempts < LOONG_PKE_POSITION_ATTEMPTS) {" in lines[490], lines[490]
assert "if (occupied[pos] == 0) {" in lines[501], lines[501]
assert "rbc_elt_set(&out[pos], &support[i]);" in lines[502], lines[502]
assert "if (occupied[i] != 0 || (force_one_last && i == size - 1U)) {" in lines[515], lines[515]
# Verify static sk stores pre-expanded x_bytes (decoded via logical_vec_decode in decrypt, not re-sampled)
assert "memcpy(sk_prime + LOONG_SK_X_OFFSET, x_bytes, LOONG_X_OR_S_BYTES);" in txt
dec_sec = txt.split("pke_decrypt_internal", 1)[1]
assert "logical_vec_decode" in dec_sec and "sample_from_support" not in dec_sec
print("source: verified byte-identical src/loong_pke.c (:436, :459, :492, :502-504, :515) across all 4/4 Reference trees (sk stores pre-expanded x)")
PY

# 2. Disassembly check across all 4 Reference trees under GCC -O2 and Clang -O2
CFLAGS_COMMON="-std=c99 -O2 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -w"
pids=""
for pair in "Loong-Block-ms-128:47" "Loong-Block-ms-256:67" "Loong-Block-ms-384:83" "Loong-Block-ms-512:97"; do
    DIR=${pair%:*}
    M=${pair#*:}
    B="$REF/$DIR"
    INCS="-I$B -I$B/src -I$B/lib/api_pkc -I$B/lib/rbc-$M"
    gcc $CFLAGS_COMMON $INCS -c "$B/src/loong_pke.c" -o "$TMP/${DIR}_gcc.o" &
    pids="$pids $!"
    "$CLANG" $CFLAGS_COMMON $INCS -c "$B/src/loong_pke.c" -o "$TMP/${DIR}_clang.o" &
    pids="$pids $!"
done
for p in $pids; do wait "$p"; done

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def count_divs(obj: pathlib.Path) -> int:
    out = subprocess.check_output(["objdump", "-d", str(obj)], text=True)
    return len(re.findall(r"\tdiv[lq]?\s", out))

g_divs = {}
c_divs = {}
for d in ("Loong-Block-ms-128", "Loong-Block-ms-256", "Loong-Block-ms-384", "Loong-Block-ms-512"):
    gd = count_divs(tmp / f"{d}_gcc.o")
    cd = count_divs(tmp / f"{d}_clang.o")
    assert gd >= 1 and cd >= 1, (d, gd, cd)
    g_divs[d] = gd
    c_divs[d] = cd
assert c_divs["Loong-Block-ms-128"] >= 5, c_divs
print(f"disasm(all 4 trees, loong_pke.o -O2): gcc hardware_div={list(g_divs.values())}; clang hardware_div={list(c_divs.values())}")
PY

# 3. Dynamic Valgrind Memcheck on Loong-Block-ms-128 (kem_keygen keygen_seed taint + kem_dec FO re-encryption theta taint)
cat > "$TMP/drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "src/KEM_AlgorithmInstance.h"
#include "src/loong_pke.h"

DRNG_ctx drng_algorithm;
static int g_taint_kg = 0;
static int g_taint_fo = 0;

extern int __real_loong_pke_keygen_derandomized(
    unsigned char *pk, unsigned long long pk_len_bytes,
    unsigned char *sk_prime, unsigned long long sk_prime_len_bytes,
    const unsigned char *public_seed, unsigned long long public_seed_len_bytes,
    const unsigned char *keygen_seed, unsigned long long keygen_seed_len_bytes);

int __wrap_loong_pke_keygen_derandomized(
    unsigned char *pk, unsigned long long pk_len_bytes,
    unsigned char *sk_prime, unsigned long long sk_prime_len_bytes,
    const unsigned char *public_seed, unsigned long long public_seed_len_bytes,
    const unsigned char *keygen_seed, unsigned long long keygen_seed_len_bytes)
{
    unsigned char *ks = malloc((size_t)keygen_seed_len_bytes);
    if (!ks) return -1;
    memcpy(ks, keygen_seed, (size_t)keygen_seed_len_bytes);
    if (g_taint_kg) {
        VALGRIND_MAKE_MEM_UNDEFINED(ks, (size_t)keygen_seed_len_bytes);
    }
    int rc = __real_loong_pke_keygen_derandomized(
        pk, pk_len_bytes, sk_prime, sk_prime_len_bytes,
        public_seed, public_seed_len_bytes, ks, keygen_seed_len_bytes);
    if (g_taint_kg) {
        VALGRIND_MAKE_MEM_DEFINED(pk, (size_t)pk_len_bytes);
        VALGRIND_MAKE_MEM_DEFINED(sk_prime, (size_t)sk_prime_len_bytes);
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    }
    free(ks);
    return rc;
}

extern int __real_loong_pke_encrypt_derandomized(
    unsigned char *ct_core, unsigned long long ct_core_len_bytes,
    const unsigned char *pk, unsigned long long pk_len_bytes,
    const unsigned char *message, unsigned long long message_len_bytes,
    const unsigned char *theta, unsigned long long theta_len_bytes);

int __wrap_loong_pke_encrypt_derandomized(
    unsigned char *ct_core, unsigned long long ct_core_len_bytes,
    const unsigned char *pk, unsigned long long pk_len_bytes,
    const unsigned char *message, unsigned long long message_len_bytes,
    const unsigned char *theta, unsigned long long theta_len_bytes)
{
    unsigned char *th = malloc((size_t)theta_len_bytes);
    if (!th) return -1;
    memcpy(th, theta, (size_t)theta_len_bytes);
    if (g_taint_fo) {
        VALGRIND_MAKE_MEM_UNDEFINED(th, (size_t)theta_len_bytes);
    }
    int rc = __real_loong_pke_encrypt_derandomized(
        ct_core, ct_core_len_bytes, pk, pk_len_bytes,
        message, message_len_bytes, th, theta_len_bytes);
    if (g_taint_fo) {
        VALGRIND_MAKE_MEM_DEFINED(ct_core, (size_t)ct_core_len_bytes);
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    }
    free(th);
    return rc;
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "clean";
    unsigned char seed[48];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (unsigned char)(0x42u + i * 5u);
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
    g_taint_kg = (strcmp(mode, "keygen") == 0);
    if (kem_keygen(pk, &lpk, sk, &lsk) != 0) return 4;
    g_taint_kg = 0;

    if (kem_enc(pk, lpk, ss0, &lss0, ct, &lct) != 0) return 5;

    if (strcmp(mode, "dec_fo") == 0) {
        ct[0] ^= 0x01u;
        g_taint_fo = 1;
    }
    int rc = kem_dec(sk, lsk, ct, lct, ss1, &lss1);
    g_taint_fo = 0;
    if (strcmp(mode, "clean") == 0) {
        if (rc != 0 || memcmp(ss0, ss1, (size_t)ss_len) != 0) return 6;
    }
    free(pk); free(sk); free(ct); free(ss0); free(ss1);
    return 0;
}
EOF

B128="$REF/Loong-Block-ms-128"
INCS128="-I$B128 -I$B128/src -I$B128/lib/api_pkc -I$B128/lib/rbc-47"
SRCS128="$B128/src/KEM_AlgorithmInstance.c $B128/src/augabidulin.c $B128/src/ct_util.c \
$B128/src/gabidulin.c $B128/src/loong_api_random.c $B128/src/loong_hash.c \
$B128/src/loong_kem.c $B128/src/loong_pke.c $B128/src/loong_support.c \
$B128/src/loong_xof_reader.c $B128/src/parsing.c $B128/src/qpoly.c \
$B128/lib/rbc-47/rbc_elt.c $B128/lib/rbc-47/rbc_vec.c \
$B128/lib/api_pkc/auxfunc.c $B128/lib/api_pkc/drng.c"
WRAPS="-Wl,--wrap=loong_pke_keygen_derandomized,--wrap=loong_pke_encrypt_derandomized"

gcc -g $CFLAGS_COMMON $INCS128 "$TMP/drv.c" $SRCS128 $WRAPS -lm -o "$TMP/bin_gcc" &
"$CLANG" -g $CFLAGS_COMMON $INCS128 "$TMP/drv.c" $SRCS128 $WRAPS -lm -o "$TMP/bin_clang" &
wait

VG="valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0"
$VG "$TMP/bin_gcc" clean >"$TMP/g_clean.out" 2>"$TMP/g_clean.err" &
$VG "$TMP/bin_gcc" keygen >"$TMP/g_kg.out" 2>"$TMP/g_kg.err" &
$VG "$TMP/bin_gcc" dec_fo >"$TMP/g_fo.out" 2>"$TMP/g_fo.err" &
$VG "$TMP/bin_clang" clean >"$TMP/c_clean.out" 2>"$TMP/c_clean.err" &
$VG "$TMP/bin_clang" dec_fo >"$TMP/c_fo.out" 2>"$TMP/c_fo.err" &
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "Valgrind check failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])

def parse_err(name):
    txt = (tmp / name).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{name}: missing ERROR SUMMARY"
    has_jmp = "Conditional jump or move depends on uninitialised" in txt
    has_addr = "Use of uninitialised value" in txt
    has_pke = "loong_pke.c:" in txt
    return int(m.group(1)), int(m.group(2)), has_jmp, has_addr, has_pke

assert parse_err("g_clean.err")[:2] == (0, 0)
assert parse_err("c_clean.err")[:2] == (0, 0)
gkg = parse_err("g_kg.err")
gfo = parse_err("g_fo.err")
cfo = parse_err("c_fo.err")
for res in (gkg, gfo, cfo):
    assert res[0] >= 1000 and res[2] and res[3] and res[4], res
print(
    f"valgrind(Loong-Block-ms-128 -O2): clean=0/0; gcc keygen={gkg[0]}/{gkg[1]}, "
    f"gcc kem_dec_FO={gfo[0]}/{gfo[1]}, clang kem_dec_FO={cfo[0]}/{cfo[1]} "
    "(loong_pke.c taint/branches confirmed dynamically; occupied[pos]/out[pos] indexes are source-audited, not line-attributed)"
)
PY

printf 'CONFIRMED %s: source audit covers all 4/4 BAG-Loong Reference trees; representative builds/runs confirm hardware div and loong_pke.c taint/branches in kem_keygen and kem_dec FO re-encryption (occupied[pos]/out[pos] indexes source-confirmed only, not dynamic line-attributed)\n' "$ID"
exit 0
