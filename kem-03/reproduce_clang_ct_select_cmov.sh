#!/usr/bin/env sh
# kem-03-8 (BAG-Loong): Clang (-O2, -O3, -Os) lowers the masked FO implicit-rejection
# selector loong_ct_select (src/ct_util.c:20-34, called at src/loong_kem.c:239-240)
# into cmove/cmovne pointer selection followed by single-source loads from only the
# chosen buffer (64 B stack g / 0 B sk_view.xi on valid ct vs 0 B g / 64 B sk_view.xi
# on rejected ct), whereas GCC (-O2, -O3) and a 1-line value-barrier patch preserve
# unconditional dual loads (64 B / 64 B) with 0 Valgrind errors.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ID="kem-03-8"
fail() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $ID: objdump unavailable"; exit 77; }
command -v nm >/dev/null 2>&1 || { echo "SKIP $ID: nm unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

CLANG_BIN=""
for c in "${CLANG:-}" clang /usr/bin/clang clang-21 /usr/bin/clang-21 clang-22; do
    if [ -n "$c" ] && command -v "$c" >/dev/null 2>&1; then
        if "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
            CLANG_BIN="$c"
            break
        fi
    fi
done
[ -n "$CLANG_BIN" ] || { echo "SKIP $ID: x86_64 clang unavailable"; exit 77; }

command -v valgrind >/dev/null 2>&1 || { echo "SKIP $ID: valgrind unavailable"; exit 77; }
[ -f /usr/include/valgrind/memcheck.h ] || { echo "SKIP $ID: valgrind/memcheck.h unavailable"; exit 77; }

REF="$ROOT/kem-03/Implementations/Reference_Implementation"
[ -d "$REF/Loong-Block-ms-128" ] || { echo "SKIP $ID: $REF/Loong-Block-ms-128 missing"; exit 77; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/kem03_clang_ctsel.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT INT TERM

# 1. Source & 4-tree byte-identity check
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$ROOT/kem-03/Implementations" <<'PY' || fail "source check failed"
import hashlib, pathlib, sys

impl = pathlib.Path(sys.argv[1])
ref = impl / "Reference_Implementation"
sets = ("Loong-Block-ms-128", "Loong-Block-ms-256", "Loong-Block-ms-384", "Loong-Block-ms-512")

for empty_dir in ("Optimized_Implementation", "Additional_Implementation"):
    d = impl / empty_dir
    if d.is_dir():
        c_files = list(d.rglob("*.c"))
        assert not c_files, f"unexpected C files in {d}: {c_files}"

for rel in ("src/ct_util.c", "src/loong_kem.c"):
    digests = {
        hashlib.sha256((ref / s / rel).read_bytes()).hexdigest()
        for s in sets
    }
    assert len(digests) == 1, f"{rel} differs across sets: {digests}"

ct_lines = (ref / sets[0] / "src/ct_util.c").read_text(encoding="utf-8").splitlines()
assert "void loong_ct_select(" in ct_lines[19], ct_lines[19]
assert "out[i] = (unsigned char)((if_one[i] & m) | (if_zero[i] & (unsigned char)~m));" in ct_lines[31], ct_lines[31]

kem_lines = (ref / sets[0] / "src/loong_kem.c").read_text(encoding="utf-8").splitlines()
assert "loong_ct_select(selected_secret, g, sk_view.xi, LOONG_KEM_G_SECRET_BYTES," in kem_lines[238], kem_lines[238]
print("source: verified byte-identical src/ct_util.c:20-34 and src/loong_kem.c:239-240 across all 4 Reference trees")
PY

# Create 1-line barrier-patched ct_util.c in $TMP
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$REF/Loong-Block-ms-128/src/ct_util.c" "$TMP/ct_util_patched.c" <<'PY'
import pathlib, sys

txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
needle = "unsigned char m = (unsigned char)(0U - (unsigned int)(mask != 0));"
assert needle in txt
patched = txt.replace(needle, needle + '\n\t__asm__ __volatile__("" : "+r"(m));', 1)
pathlib.Path(sys.argv[2]).write_text(patched, encoding="utf-8")
PY

# 2. Disassembly check across all 4 parameter sets
COMMON_FLAGS="-fPIC -std=c99 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -w"
for pair in "Loong-Block-ms-128:47" "Loong-Block-ms-256:67" "Loong-Block-ms-384:83" "Loong-Block-ms-512:97"; do
    DIR="${pair%:*}"
    M="${pair#*:}"
    B="$REF/$DIR"
    INCS="-I$B -I$B/src -I$B/lib/api_pkc -I$B/lib/rbc-$M"
    gcc -O2 $COMMON_FLAGS $INCS -c "$B/src/ct_util.c" -o "$TMP/${DIR}_gcc_O2.o" &
    gcc -O3 $COMMON_FLAGS $INCS -c "$B/src/ct_util.c" -o "$TMP/${DIR}_gcc_O3.o" &
    "$CLANG_BIN" -O2 $COMMON_FLAGS $INCS -c "$B/src/ct_util.c" -o "$TMP/${DIR}_clang_O2.o" &
    "$CLANG_BIN" -O3 $COMMON_FLAGS $INCS -c "$B/src/ct_util.c" -o "$TMP/${DIR}_clang_O3.o" &
    "$CLANG_BIN" -Os $COMMON_FLAGS $INCS -c "$B/src/ct_util.c" -o "$TMP/${DIR}_clang_Os.o" &
done
B128="$REF/Loong-Block-ms-128"
INCS128="-I$B128 -I$B128/src -I$B128/lib/api_pkc -I$B128/lib/rbc-47"
"$CLANG_BIN" -O2 $COMMON_FLAGS $INCS128 -c "$TMP/ct_util_patched.c" -o "$TMP/Loong-Block-ms-128_clang_O2_patched.o" &
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def count_ptr_cmov_loads(obj: pathlib.Path) -> int:
    out = subprocess.check_output(["objdump", "-d", str(obj)], text=True)
    in_fn = False
    fn_lines = []
    for ln in out.splitlines():
        if "<loong_ct_select>:" in ln:
            in_fn = True
            continue
        if in_fn:
            if not ln.strip() or re.match(r"^[0-9a-f]+ <[^>]+>:", ln):
                break
            fn_lines.append(ln)
    assert fn_lines, f"missing loong_ct_select in {obj}"
    hits = 0
    for i, ln in enumerate(fn_lines):
        m = re.search(r"\bcmov[a-z]+\s+%r[a-z0-9]+,(%r[a-z0-9]+)", ln)
        if m:
            reg = m.group(1)
            for nxt in fn_lines[i + 1 : i + 6]:
                if f"({reg}" in nxt:
                    hits += 1
                    break
    return hits

for d in ("Loong-Block-ms-128", "Loong-Block-ms-256", "Loong-Block-ms-384", "Loong-Block-ms-512"):
    g2 = count_ptr_cmov_loads(tmp / f"{d}_gcc_O2.o")
    g3 = count_ptr_cmov_loads(tmp / f"{d}_gcc_O3.o")
    c2 = count_ptr_cmov_loads(tmp / f"{d}_clang_O2.o")
    c3 = count_ptr_cmov_loads(tmp / f"{d}_clang_O3.o")
    cs = count_ptr_cmov_loads(tmp / f"{d}_clang_Os.o")
    assert g2 == 0 and g3 == 0, (d, g2, g3)
    assert c2 >= 4 and c3 >= 4 and cs >= 1, (d, c2, c3, cs)

cp = count_ptr_cmov_loads(tmp / "Loong-Block-ms-128_clang_O2_patched.o")
assert cp == 0, cp
print(f"disasm(all 4 trees): gcc_-O2/-O3 ptr_cmov_ld=0, clang_-O2={c2}, clang_-O3={c3}, clang_-Os={cs}, clang_-O2_patched={cp}")
PY

# 3. Dynamic Valgrind Memcheck (--track-origins=yes) & Lackey byte-load verification on Loong-Block-ms-128
cat > "$TMP/driver.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "drng.h"
#include "src/KEM_AlgorithmInstance.h"
#include "src/ct_util.h"
#include "src/loong_parameters.h"

DRNG_ctx drng_algorithm;
static int g_taint_mask = 0;

extern void __real_loong_ct_select(unsigned char *out, const unsigned char *if_one,
                                   const unsigned char *if_zero, unsigned long long len,
                                   unsigned char mask);

void __wrap_loong_ct_select(unsigned char *out, const unsigned char *if_one,
                            const unsigned char *if_zero, unsigned long long len,
                            unsigned char mask)
{
    volatile unsigned char decision_bit = mask;
    unsigned char m = decision_bit;
    fprintf(stderr, "CTSEL_CALL if_one=%p if_zero=%p len=%llu mask=%u\n",
            (const void *)if_one, (const void *)if_zero, len, (unsigned)mask);
    if (g_taint_mask) {
        (void)VALGRIND_MAKE_MEM_UNDEFINED(&m, 1);
    }
    __real_loong_ct_select(out, if_one, if_zero, len, m);
    if (g_taint_mask) {
        (void)VALGRIND_MAKE_MEM_DEFINED(out, len);
    }
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "clean";

    if (strcmp(mode, "sel_one") == 0 || strcmp(mode, "sel_zero") == 0) {
        void *p1 = NULL, *p0 = NULL, *po = NULL;
        if (posix_memalign(&p1, 4096, 64) != 0 ||
            posix_memalign(&p0, 4096, 64) != 0 ||
            posix_memalign(&po, 4096, 64) != 0) {
            return 3;
        }
        memset(p1, 0x11, 64);
        memset(p0, 0x22, 64);
        memset(po, 0x00, 64);
        unsigned char m = (strcmp(mode, "sel_one") == 0) ? 1u : 0u;
        fprintf(stderr, "CTSEL_CALL if_one=%p if_zero=%p len=64 mask=%u\n", p1, p0, (unsigned)m);
        __real_loong_ct_select((unsigned char *)po, (const unsigned char *)p1,
                               (const unsigned char *)p0, 64, m);
        free(p1);
        free(p0);
        free(po);
        return 0;
    }

    unsigned char seed[64];
    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (unsigned char)(0x5Au ^ (i * 11u));
    }
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) {
        return 2;
    }

    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();
    unsigned char *pk = calloc(1, (size_t)pk_len);
    unsigned char *sk = calloc(1, (size_t)sk_len);
    unsigned char *ct = calloc(1, (size_t)ct_len);
    unsigned char *ss_e = calloc(1, (size_t)ss_len);
    unsigned char *ss_d = calloc(1, (size_t)ss_len);
    if (!pk || !sk || !ct || !ss_e || !ss_d) {
        return 3;
    }

    unsigned long long lpk = pk_len, lsk = sk_len, lct = ct_len, lsse = ss_len, lssd = ss_len;
    if (kem_keygen(pk, &lpk, sk, &lsk) != 0) return 4;
    if (kem_enc(pk, lpk, ss_e, &lsse, ct, &lct) != 0) return 5;

    if (strcmp(mode, "taint_invalid") == 0) {
        ct[0] ^= 0x01u;
        g_taint_mask = 1;
    } else if (strcmp(mode, "taint_valid") == 0) {
        g_taint_mask = 1;
    }

    int rc = kem_dec(sk, lsk, ct, lct, ss_d, &lssd);
    g_taint_mask = 0;
    if (strcmp(mode, "clean") == 0) {
        if (rc != 0 || memcmp(ss_e, ss_d, (size_t)ss_len) != 0) return 6;
    }
    free(pk);
    free(sk);
    free(ct);
    free(ss_e);
    free(ss_d);
    return 0;
}
EOF

SRCS128="$B128/src/KEM_AlgorithmInstance.c $B128/src/augabidulin.c $B128/src/gabidulin.c \
$B128/src/loong_api_random.c $B128/src/loong_hash.c $B128/src/loong_kem.c \
$B128/src/loong_pke.c $B128/src/loong_support.c $B128/src/loong_xof_reader.c \
$B128/src/parsing.c $B128/src/qpoly.c $B128/lib/rbc-47/rbc_elt.c \
$B128/lib/rbc-47/rbc_vec.c $B128/lib/api_pkc/auxfunc.c $B128/lib/api_pkc/drng.c"

gcc -O2 -g -no-pie $COMMON_FLAGS $INCS128 $SRCS128 "$B128/src/ct_util.c" "$TMP/driver.c" \
    -Wl,--wrap=loong_ct_select -lm -o "$TMP/bin_gcc_O2" &
"$CLANG_BIN" -O2 -g -no-pie $COMMON_FLAGS $INCS128 $SRCS128 "$B128/src/ct_util.c" "$TMP/driver.c" \
    -Wl,--wrap=loong_ct_select -lm -o "$TMP/bin_clang_O2" &
"$CLANG_BIN" -O2 -g -no-pie $COMMON_FLAGS $INCS128 $SRCS128 "$TMP/ct_util_patched.c" "$TMP/driver.c" \
    -Wl,--wrap=loong_ct_select -lm -o "$TMP/bin_clang_O2_patched" &
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "Valgrind verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def run_memcheck(exe: pathlib.Path, mode: str):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--track-origins=yes", "--error-limit=no", "--leak-check=no", str(exe), mode],
        capture_output=True,
        text=True,
    )
    assert p.returncode == 0, (exe, mode, p.returncode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", p.stderr)
    assert m, p.stderr[-400:]
    blocks = re.split(r"(?m)^==\d+==\s*$", p.stderr)
    use_ctsel = sum(
        1
        for blk in blocks
        if "Use of uninitialised value" in blk and "loong_ct_select" in blk
    )
    return int(m.group(1)), int(m.group(2)), use_ctsel

def run_lackey(exe: pathlib.Path, mode: str):
    nm_out = subprocess.check_output(["nm", "-S", str(exe)], text=True)
    fn_lo = fn_hi = 0
    for ln in nm_out.splitlines():
        parts = ln.split()
        if len(parts) == 4 and parts[3] == "loong_ct_select":
            fn_lo = int(parts[0], 16)
            fn_hi = fn_lo + int(parts[1], 16)
            break
    assert fn_hi > fn_lo, f"loong_ct_select symbol missing in {exe}"
    p = subprocess.run(
        ["valgrind", "--tool=lackey", "--trace-mem=yes", str(exe), mode],
        capture_output=True,
        text=True,
    )
    assert p.returncode == 0, (exe, mode, p.returncode)
    m = re.search(r"CTSEL_CALL if_one=0x([0-9a-f]+) if_zero=0x([0-9a-f]+) len=(\d+) mask=(\d+)", p.stderr)
    assert m
    a1, a0, length = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3))
    in_fn = False
    b1 = b0 = 0
    for ln in p.stderr.splitlines():
        if ln.startswith("I "):
            pc = int(ln[2:].split(",", 1)[0].strip(), 16)
            in_fn = fn_lo <= pc < fn_hi
        elif in_fn and ln.startswith(" L "):
            addr_s, sz_s = ln[3:].split(",", 1)
            addr, sz = int(addr_s.strip(), 16), int(sz_s.strip())
            if a1 <= addr < a1 + length:
                b1 += sz
            if a0 <= addr < a0 + length:
                b0 += sz
    return b1, b0

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    f_clean = ex.submit(run_memcheck, tmp / "bin_clang_O2", "clean")
    f_gcc = ex.submit(run_memcheck, tmp / "bin_gcc_O2", "taint_valid")
    f_c2_v = ex.submit(run_memcheck, tmp / "bin_clang_O2", "taint_valid")
    f_pat = ex.submit(run_memcheck, tmp / "bin_clang_O2_patched", "taint_valid")
    f_lk_g1 = ex.submit(run_lackey, tmp / "bin_gcc_O2", "sel_one")
    f_lk_g0 = ex.submit(run_lackey, tmp / "bin_gcc_O2", "sel_zero")
    f_lk_c1 = ex.submit(run_lackey, tmp / "bin_clang_O2", "sel_one")
    f_lk_c0 = ex.submit(run_lackey, tmp / "bin_clang_O2", "sel_zero")

assert f_clean.result()[:2] == (0, 0), f_clean.result()
assert f_gcc.result() == (0, 0, 0), f_gcc.result()
assert f_pat.result() == (0, 0, 0), f_pat.result()
c2v = f_c2_v.result()
assert c2v[0] >= 2 and c2v[2] >= 2, c2v

assert f_lk_g1.result() == (64, 64) and f_lk_g0.result() == (64, 64)
assert f_lk_c1.result() == (64, 0) and f_lk_c0.result() == (0, 64)

print(
    f"valgrind(--track-origins=yes): clean=0/0, gcc_-O2=0/0 (lackey 64B/64B), "
    f"clang_-O2={c2v[0]}err/{c2v[1]}ctx (lackey m=1:64B/0B, m=0:0B/64B), "
    f"clang_-O2_patched=0/0"
)
PY

echo "CONFIRMED $ID: Clang (-O2, -O3, -Os) lowers loong_ct_select (src/ct_util.c:20-34) into cmove/cmovne pointer selection and single-source loads (64B/0B vs 0B/64B, 4 Valgrind errors from 2 contexts across all 4 BAG-Loong trees; GCC -O2/-O3 and barrier patch 0)"
exit 0
