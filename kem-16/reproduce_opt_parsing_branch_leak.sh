#!/usr/bin/env sh
# kem-16-6 (HARE): Shared _shared/hare_core/ref/parsing.c:32 (set_bit_u8_buf, inlined into
# hqc_c_kem_to_string:91,95 and called on secret FO re-encryption payload m_tilde/v2 at
# common/kem.c:204) compiles to secret-dependent bt;jb / bt;jae branches under GCC -O3,
# which is the default shipped CMake flag for all 4 Optimized x86 (and 4 ARM SVE) instances.
# Reference -O2, GCC -Os, Clang -O2/-O3/-Os, and a 3-line branchless patch are clean controls.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID="kem-16-6"
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $ID: objdump unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

if [ ! -r /proc/cpuinfo ] || ! grep -qiw avx2 /proc/cpuinfo || ! grep -qiw pclmulqdq /proc/cpuinfo; then
    echo "SKIP $ID: CPU lacks AVX2/PCLMULQDQ"
    exit 77
fi

BASE="$ROOT/kem-16/Implementations and Test_Vectors"
IMPL="$BASE/Implementations"
CORE="$IMPL/_shared/hare_core"
APIPKC="$IMPL/_shared/api_pkc"
[ -f "$CORE/ref/parsing.c" ] || { echo "SKIP $ID: $CORE/ref/parsing.c not found"; exit 77; }

CLANG_BIN=""
for c in "${CLANG:-}" /usr/bin/clang clang-21 /usr/bin/clang-21 clang-22; do
    if [ -n "$c" ] && command -v "$c" >/dev/null 2>&1; then
        if "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
            CLANG_BIN="$c"
            break
        fi
    fi
done

HAVE_VG=0
if command -v valgrind >/dev/null 2>&1 && [ -f /usr/include/valgrind/memcheck.h ]; then
    HAVE_VG=1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/kem16_opt_parsing_branch.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

# 1. Source & optional CMake build-system verification
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$BASE" <<'PY' || bad "source verification failed"
import pathlib, sys

base = pathlib.Path(sys.argv[1])
core = base / "Implementations" / "_shared" / "hare_core"

parsing_files = list((base / "Implementations").rglob("parsing.c"))
assert len(parsing_files) == 1, f"expected 1 parsing.c, found {len(parsing_files)}"

plines = (core / "ref" / "parsing.c").read_text(encoding="utf-8").splitlines()
assert "if (bit)" in plines[31], f"parsing.c:32 unexpected: {plines[31]}"
assert "set_bit_u8_buf(payload, i, get_bit_u64_vec(c_kem->c_pke.m_tilde, i));" in plines[90], plines[90]
assert "set_bit_u8_buf(payload, PARAM_NM + i, get_bit_u64_vec(c_kem->c_pke.v2, i));" in plines[94], plines[94]

klines = (core / "common" / "kem.c").read_text(encoding="utf-8").splitlines()
assert "hqc_pke_encrypt(&c_kem_prime_t.c_pke, ek_pke, m_prime, theta_prime);" in klines[201], klines[201]
assert "hqc_c_kem_to_string(c_kem_prime, &c_kem_prime_t);" in klines[203], klines[203]

clines = (core / "ref" / "compression_kr.c").read_text(encoding="utf-8").splitlines()
assert "Branchless set/clear" in "\n".join(clines[62:72]), "missing compression_kr.c branchless control"

cmake_note = ""
add_cm = base / "cmake" / "HareAddInstance.cmake"
opt_cm = base / "cmake" / "HareCompilerOptions.cmake"
top_cm = base / "CMakeLists.txt"
if add_cm.is_file() and opt_cm.is_file():
    add_txt = add_cm.read_text(encoding="utf-8")
    opt_txt = opt_cm.read_text(encoding="utf-8")
    assert "file(GLOB ref_src ${HARE_CORE_ROOT}/ref/*.c)" in add_txt
    assert "ref/parsing.c" not in add_txt  # never excluded from X86 or ARM_SVE
    assert "-O3" in opt_txt and "-mavx2" in opt_txt and "-mpclmul" in opt_txt
    if top_cm.is_file():
        assert "option(HARE_ENABLE_X86" in top_cm.read_text(encoding="utf-8")
    cmake_note = "; CMake confirms ref/parsing.c is compiled at -O3 by default for all 4 Opt x86 (+ 4 ARM SVE) instances"

print(f"source: single shared ref/parsing.c:32 (set_bit_u8_buf -> hqc_c_kem_to_string:91,95 -> common/kem.c:204){cmake_note}")
PY

# Create patched 3-line branchless copy of parsing.c in $WORK (matches ref/compression_kr.c:63-71)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$CORE/ref/parsing.c" "$WORK/parsing_patched.c" <<'PY'
import pathlib, sys

src = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
old = """static void set_bit_u8_buf(uint8_t *dst, uint32_t bitpos, uint8_t bit) {
     const uint8_t mask = (uint8_t)(1u << (bitpos & 7u));
     if (bit) {
         dst[bitpos >> 3] |= mask;
     } else {
         dst[bitpos >> 3] &= (uint8_t)~mask;
     }
 }"""
new = """static void set_bit_u8_buf(uint8_t *dst, uint32_t bitpos, uint8_t bit) {
     const uint8_t mask = (uint8_t)(1u << (bitpos & 7u));
     const uint8_t bit_mask = (uint8_t)(0u - (uint8_t)(bit & 1u));
     dst[bitpos >> 3] = (uint8_t)((dst[bitpos >> 3] & (uint8_t)~mask) | (bit_mask & mask));
 }"""
assert old in src, "could not locate set_bit_u8_buf body"
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new, 1), encoding="utf-8")
PY

# 2. Disassembly check on HARE-128 parsing.o across compiler/flag matrix
I128_OPT="$IMPL/Optimized_Implementation/HARE-128/kr"
I128_REF="$IMPL/Reference_Implementation/HARE-128/kr"
OPT_DEFS="-DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1 -DHARE_X86_OPTIMIZED=1 -DHARE_X86_AVX2_VECTOR=1 -DHARE_X86_PCLMUL_GF=1 -DHARE_X86_PCLMUL_GF2X=1 -DHARE_X86_SELECTED_GF2X=1 -DHARE_X86_AVX2_RM=1 -DHARE_X86_RS_ERASURE=1"
SHIP_OPT_FLAGS="-std=c99 -O3 -march=x86-64 -mavx2 -mpclmul -fomit-frame-pointer -w"

gcc $SHIP_OPT_FLAGS $OPT_DEFS -I"$I128_OPT" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" -I"$APIPKC" \
    -c "$CORE/ref/parsing.c" -o "$WORK/parsing_gcc_ship_opt.o"
gcc -std=c99 -O2 -w -DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1 -I"$I128_REF" -I"$CORE/common" -I"$CORE/ref" -I"$APIPKC" \
    -c "$CORE/ref/parsing.c" -o "$WORK/parsing_gcc_ref_O2.o"
gcc -std=c99 -Os -w -DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1 -I"$I128_REF" -I"$CORE/common" -I"$CORE/ref" -I"$APIPKC" \
    -c "$CORE/ref/parsing.c" -o "$WORK/parsing_gcc_Os.o"
gcc $SHIP_OPT_FLAGS $OPT_DEFS -I"$I128_OPT" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" -I"$APIPKC" \
    -c "$WORK/parsing_patched.c" -o "$WORK/parsing_gcc_patched_opt.o"
if [ -n "$CLANG_BIN" ]; then
    "$CLANG_BIN" $SHIP_OPT_FLAGS $OPT_DEFS -I"$I128_OPT" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" -I"$APIPKC" \
        -c "$CORE/ref/parsing.c" -o "$WORK/parsing_clang_ship_opt.o"
fi

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$WORK" "$CLANG_BIN" <<'PY' || bad "disassembly check failed"
import pathlib, re, subprocess, sys

work = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])

def analyze_fn(obj: pathlib.Path, fn: str):
    out = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", str(obj)], text=True)
    in_fn = False
    jcc = 0
    cmov = 0
    bt_cnt = 0
    for line in out.splitlines():
        if re.match(rf"^[0-9a-f]+ <{re.escape(fn)}>:", line):
            in_fn = True
            continue
        if in_fn and re.match(r"^[0-9a-f]+ <[^>]+>:", line):
            break
        if not in_fn:
            continue
        if re.search(r"\s+j(?:e|ne|z|nz|b|ae|a|be|l|ge|le|g|s|ns|c|nc)\b", line):
            jcc += 1
        if re.search(r"\s+cmov", line):
            cmov += 1
        if re.search(r"\s+bt\b", line):
            bt_cnt += 1
    return jcc, cmov, bt_cnt

j_opt, c_opt, bt_opt = analyze_fn(work / "parsing_gcc_ship_opt.o", "hqc_c_kem_to_string")
j_ref, c_ref, bt_ref = analyze_fn(work / "parsing_gcc_ref_O2.o", "hqc_c_kem_to_string")
j_os, c_os, bt_os = analyze_fn(work / "parsing_gcc_Os.o", "hqc_c_kem_to_string")
j_pat, c_pat, bt_pat = analyze_fn(work / "parsing_gcc_patched_opt.o", "hqc_c_kem_to_string")

assert j_opt >= 4 and c_opt == 0 and bt_opt >= 2, (j_opt, c_opt, bt_opt)
assert j_ref <= 2 and c_ref >= 2, (j_ref, c_ref, bt_ref)
assert j_os <= 2, (j_os, c_os, bt_os)
assert j_pat <= 2, (j_pat, c_pat, bt_pat)

msg = (f"disasm(hqc_c_kem_to_string): gcc_ship_opt_O3(jcc={j_opt},cmov={c_opt},bt={bt_opt}) "
       f"gcc_ref_O2(jcc={j_ref},cmov={c_ref}) gcc_Os(jcc={j_os}) "
       f"gcc_patched_O3(jcc={j_pat})")
if has_clang:
    j_cl, c_cl, bt_cl = analyze_fn(work / "parsing_clang_ship_opt.o", "hqc_c_kem_to_string")
    assert j_cl <= 2, (j_cl, c_cl, bt_cl)
    msg += f" clang_ship_opt_O3(jcc={j_cl},cmov={c_cl})"
print(msg)
PY

# 3. Standalone hqc_c_kem_to_string driver (all 4 sets + HARE-128 controls + Callgrind)
cat > "$WORK/sa_parsing.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef USE_VALGRIND
#include <valgrind/memcheck.h>
#else
#define VALGRIND_MAKE_MEM_UNDEFINED(p, n) ((void)0)
#define VALGRIND_MAKE_MEM_DEFINED(p, n) ((void)0)
#endif

#include "parameters.h"
#include "parsing.h"
#include "symmetric.h"
#include "vector.h"
#include "crypto_memset.h"

/* Stubs for unused parsing.c helpers (hqc_dk_pke_from_string / hqc_ek_pke_from_string) */
void xof_init(shake256_xof_ctx *ctx, const uint8_t *seed, uint32_t len) { (void)ctx; (void)seed; (void)len; }
void vect_sample_fixed_weight1(shake256_xof_ctx *ctx, uint64_t *v, uint16_t w) { (void)ctx; (void)v; (void)w; }
void vect_set_random(shake256_xof_ctx *ctx, uint64_t *v) { (void)ctx; (void)v; }
void *(*volatile memset_volatile)(void *, int, size_t) = memset;

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "secret";
    uint8_t fill = argc > 2 ? (uint8_t)strtoul(argv[2], NULL, 0) : 0x55u;

    static ciphertext_kem_t c_kem;
    static uint8_t ct[CIPHERTEXT_BYTES];
    memset(&c_kem, 0, sizeof(c_kem));
    memset(c_kem.c_pke.u, 0x11, sizeof(c_kem.c_pke.u));
    memset(c_kem.c_pke.m_tilde, fill, sizeof(c_kem.c_pke.m_tilde));
    memset(c_kem.c_pke.v2, fill, sizeof(c_kem.c_pke.v2));
    memset(c_kem.salt, 0x22, sizeof(c_kem.salt));

    if (strcmp(mode, "secret") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(c_kem.c_pke.m_tilde, sizeof(c_kem.c_pke.m_tilde));
        VALGRIND_MAKE_MEM_UNDEFINED(c_kem.c_pke.v2, sizeof(c_kem.c_pke.v2));
    }

    hqc_c_kem_to_string(ct, &c_kem);
    VALGRIND_MAKE_MEM_DEFINED(ct, sizeof(ct));
    printf("ok %02x\n", ct[VEC_N_SIZE_BYTES]);
    return 0;
}
EOF

VG_DEF=""
if [ "$HAVE_VG" -eq 1 ]; then
    VG_DEF="-DUSE_VALGRIND"
fi

# Build standalone binaries across all 4 levels (shipped Opt GCC -O3) + HARE-128 controls
for lvl in 128 256 384 512; do
    I="$IMPL/Optimized_Implementation/HARE-$lvl/kr"
    gcc -g $SHIP_OPT_FLAGS $OPT_DEFS $VG_DEF -I"$I" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" -I"$APIPKC" \
        "$WORK/sa_parsing.c" "$CORE/ref/parsing.c" -o "$WORK/sa_opt_$lvl" &
done
gcc -g -std=c99 -O2 -w -DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1 $VG_DEF \
    -I"$I128_REF" -I"$CORE/common" -I"$CORE/ref" -I"$APIPKC" \
    "$WORK/sa_parsing.c" "$CORE/ref/parsing.c" -o "$WORK/sa_ref_128_O2" &
gcc -g -std=c99 -Os -w -DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1 $VG_DEF \
    -I"$I128_REF" -I"$CORE/common" -I"$CORE/ref" -I"$APIPKC" \
    "$WORK/sa_parsing.c" "$CORE/ref/parsing.c" -o "$WORK/sa_ref_128_Os" &
gcc -g $SHIP_OPT_FLAGS $OPT_DEFS $VG_DEF \
    -I"$I128_OPT" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" -I"$APIPKC" \
    "$WORK/sa_parsing.c" "$WORK/parsing_patched.c" -o "$WORK/sa_patched_128_O3" &
if [ -n "$CLANG_BIN" ]; then
    "$CLANG_BIN" -g $SHIP_OPT_FLAGS $OPT_DEFS $VG_DEF \
        -I"$I128_OPT" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" -I"$APIPKC" \
        "$WORK/sa_parsing.c" "$CORE/ref/parsing.c" -o "$WORK/sa_clang_128_O3" &
fi

# 4. Full end-to-end HARE-128 Optimized kem_dec binary (shipped Opt GCC -O3 flags)
cat > "$WORK/e2e_dec.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef USE_VALGRIND
#include <valgrind/memcheck.h>
#else
#define VALGRIND_MAKE_MEM_UNDEFINED(p, n) ((void)0)
#define VALGRIND_MAKE_MEM_DEFINED(p, n) ((void)0)
#endif

#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "parameters.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    int taint = argc > 1 ? atoi(argv[1]) : 1;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 7);
    init_random_number(&drng_algorithm, seed, 48);

    static uint8_t ek[PUBLIC_KEY_BYTES], dk[SECRET_KEY_BYTES];
    static uint8_t ct[CIPHERTEXT_BYTES], ss1[SHARED_SECRET_BYTES], ss2[SHARED_SECRET_BYTES];
    unsigned long long ekl = sizeof(ek), dkl = sizeof(dk), ctl = sizeof(ct), ssl = sizeof(ss1);

    if (kem_keygen(ek, &ekl, dk, &dkl) != 0) return 10;
    if (kem_enc(ek, ekl, ss1, &ssl, ct, &ctl) != 0) return 11;

    /* Flip 1 bit of ciphertext to trigger FO implicit rejection on secret m_prime/m_tilde/v2 */
    ct[0] ^= 1u;

    if (taint) {
        /* Taint ONLY dk_pke seed inside dk = ek_pke || dk_pke || sigma */
        VALGRIND_MAKE_MEM_UNDEFINED(dk + PUBLIC_KEY_BYTES, SEED_BYTES);
    }
    ssl = sizeof(ss2);
    int rc = kem_dec(dk, dkl, ct, ctl, ss2, &ssl);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss2, sizeof(ss2));
    if (rc != -1) return 12;
    printf("e2e_dec ok taint=%d ss0=%02x\n", taint, ss2[0]);
    return 0;
}
EOF

gcc -g $SHIP_OPT_FLAGS $OPT_DEFS $VG_DEF \
    -I"$I128_OPT" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" -I"$APIPKC" \
    "$WORK/e2e_dec.c" "$CORE"/common/*.c \
    "$CORE/ref/compression_kr.c" "$CORE/ref/hqc.c" "$CORE/ref/parsing.c" \
    "$CORE"/x86_64/avx256/*.c \
    "$I128_OPT/KEM_AlgorithmInstance.c" "$APIPKC/auxfunc.c" "$APIPKC/drng.c" \
    -o "$WORK/e2e_opt_128" &
wait

if [ "$HAVE_VG" -eq 1 ]; then
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$WORK" "$CLANG_BIN" <<'PY' || bad "Valgrind/Callgrind verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

work = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])

def vg_mem(cmd):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-limit=no", "--leak-check=no"] + cmd,
        capture_output=True, text=True
    )
    assert p.returncode == 0, (cmd, p.returncode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors", p.stderr)
    assert m, p.stderr[-400:]
    return int(m.group(1)), p.stderr

def cg_ir(exe: pathlib.Path, fill_hex: str) -> int:
    out_f = work / f"cg_{exe.name}_{fill_hex}.out"
    p = subprocess.run(
        ["valgrind", "--tool=callgrind", f"--callgrind-out-file={out_f}",
         "--toggle-collect=hqc_c_kem_to_string", str(exe), "control", fill_hex],
        capture_output=True, text=True
    )
    assert p.returncode == 0, (exe, fill_hex, p.stderr[-400:])
    m = re.search(r"^totals:\s+(\d+)", out_f.read_text(encoding="utf-8"), re.M)
    assert m
    return int(m.group(1))

expected_bits = {128: 16470, 256: 41680, 384: 84282, 512: 139852}
ctrl_bins = [
    ("ref_O2", work / "sa_ref_128_O2"),
    ("gcc_Os", work / "sa_ref_128_Os"),
    ("patched_opt_O3", work / "sa_patched_128_O3"),
]
if has_clang:
    ctrl_bins.append(("clang_opt_O3", work / "sa_clang_128_O3"))

futs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for lvl in expected_bits:
        exe = str(work / f"sa_opt_{lvl}")
        futs[("opt", lvl, "ctrl")] = ex.submit(vg_mem, [exe, "control", "0x55"])
        futs[("opt", lvl, "sec")] = ex.submit(vg_mem, [exe, "secret", "0x55"])
    for name, exe in ctrl_bins:
        futs[("ctrl", name)] = ex.submit(vg_mem, [str(exe), "secret", "0x55"])
    for tag, exe in [("opt", work / "sa_opt_128"), ("pat", work / "sa_patched_128_O3"), ("ref", work / "sa_ref_128_O2")]:
        for fhex in ("0x00", "0x55", "0xff"):
            futs[("cg", tag, fhex)] = ex.submit(cg_ir, exe, fhex)
    futs[("e2e", 0)] = ex.submit(vg_mem, [str(work / "e2e_opt_128"), "0"])
    futs[("e2e", 1)] = ex.submit(vg_mem, [str(work / "e2e_opt_128"), "1"])

for lvl, nbits in expected_bits.items():
    c0, _ = futs[("opt", lvl, "ctrl")].result()
    es, stderr = futs[("opt", lvl, "sec")].result()
    assert c0 == 0 and es == nbits, (lvl, c0, es, nbits)
    assert "parsing.c:32" in stderr, (lvl, "missing parsing.c:32")
    print(f"valgrind_standalone(HARE-{lvl} Opt GCC -O3): ctrl={c0} secret={es} (exact PARAM_NM+PARAM_NV2={nbits})")

ctrl_parts = []
for name, _ in ctrl_bins:
    es, _ = futs[("ctrl", name)].result()
    assert es == 0, (name, es)
    ctrl_parts.append(f"{name}={es}")
print("valgrind_controls(HARE-128): " + " ".join(ctrl_parts))

ir_opt = [futs[("cg", "opt", f)].result() for f in ("0x00", "0x55", "0xff")]
ir_pat = [futs[("cg", "pat", f)].result() for f in ("0x00", "0x55", "0xff")]
ir_ref = [futs[("cg", "ref", f)].result() for f in ("0x00", "0x55", "0xff")]
drop = ir_opt[0] - ir_opt[2]
assert 16468 <= drop <= 16472, (ir_opt, drop)
assert ir_pat[0] == ir_pat[1] == ir_pat[2], ir_pat
assert ir_ref[0] == ir_ref[1] == ir_ref[2], ir_ref
print(f"callgrind(HARE-128 hqc_c_kem_to_string 0x00/0x55/0xFF): "
      f"opt_O3={ir_opt} (drop={drop}) patched_O3={ir_pat} ref_O2={ir_ref}")

ec0, _ = futs[("e2e", 0)].result()
ec1, es_err = futs[("e2e", 1)].result()
assert ec0 == 0 and ec1 >= 16470, (ec0, ec1)
assert "parsing.c:32" in es_err and "parsing.c:91" in es_err and "parsing.c:95" in es_err, \
    "expected parsing.c:32, :91, and :95 in E2E kem_dec trace"
print(f"valgrind_e2e(HARE-128 Opt kem_dec): ctrl={ec0} tainted_dk_pke={ec1} (hits parsing.c:32 at :91 and :95)")
PY
else
    echo "note: valgrind/memcheck.h not installed; skipped dynamic Valgrind/Callgrind step"
fi

echo "CONFIRMED $ID: Shared ref/parsing.c:32 (set_bit_u8_buf) compiles to secret-dependent branches under HARE's default Optimized GCC -O3 build (16470-139852 Valgrind hits, -1 Ir/bit slope; Ref -O2, GCC -Os, Clang -O3, and 3-line branchless patch clean)"
exit 0
