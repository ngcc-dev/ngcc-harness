#!/usr/bin/env sh
# sign-13-5 (extension): Optimized GreatWall-{128,192,256}{f,s} reduce_clmul{137,197,263}
# in block_impl.h retain the bit-by-bit conditional reduction branch `if (t[word] & mask)`
# on secret key-derived field elements during faest_compute_witness (faest_pubkey / faest_sign),
# whereas GreatWall-512{f,s} block521_mul uses branchless masked reduction.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID="sign-13-5"
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $ID: objdump unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

if [ ! -r /proc/cpuinfo ] || ! grep -qiw avx2 /proc/cpuinfo || ! grep -qiw pclmulqdq /proc/cpuinfo; then
    echo "SKIP $ID: CPU lacks AVX2/PCLMULQDQ"
    exit 77
fi

OPT="$ROOT/sign-13/Implementations/Optimized_Implementation"
[ -d "$OPT/GreatWall128f" ] || { echo "SKIP $ID: $OPT/GreatWall128f not found"; exit 77; }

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

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sign13_opt_reduce_clmul.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

# 1. Source verification across all 8 Optimized trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$OPT" <<'PY' || bad "source verification failed"
import hashlib, pathlib, sys

opt = pathlib.Path(sys.argv[1])
trees = [f"GreatWall{l}{p}" for l in (128, 192, 256, 512) for p in ("f", "s")]
bh_hashes = set()
fc_hashes = set()
for t in trees:
    bh = opt / t / "block_impl.h"
    fc = opt / t / "faest.c"
    if not bh.is_file() or not fc.is_file():
        raise SystemExit(f"missing files in {t}")
    bh_hashes.add(hashlib.sha256(bh.read_bytes()).hexdigest())
    fc_hashes.add(hashlib.sha256(fc.read_bytes()).hexdigest())
assert len(bh_hashes) == 1, f"block_impl.h differs across Opt trees: {bh_hashes}"
assert len(fc_hashes) == 1, f"faest.c differs across Opt trees: {fc_hashes}"

lines = (opt / "GreatWall128f" / "block_impl.h").read_text(encoding="utf-8").splitlines()
assert "if (t[word] & mask)" in lines[240], f"L241 unexpected: {lines[240]}"
assert "if (t[word] & mask)" in lines[436], f"L437 unexpected: {lines[436]}"
assert "if (t[word] & mask)" in lines[762], f"L763 unexpected: {lines[762]}"
assert "const uint64_t select = UINT64_C(0) - ((product[bit >> 6] >> (bit & 63)) & 1);" in lines[630], \
    f"L631 unexpected: {lines[630]}"

flines = (opt / "GreatWall128f" / "faest.c").read_text(encoding="utf-8").splitlines()
assert "block137_mersenne_inverse1(&state);" in flines[143], flines[143]
assert "block137_mersenne_inverse2(&state);" in flines[156], flines[156]
assert "block197_mersenne_inverse1(&state);" in flines[186], flines[186]
assert "block197_mersenne_inverse2(&state);" in flines[201], flines[201]
assert "block263_mersenne_inverse1(&state);" in flines[234], flines[234]
assert "block263_mersenne_inverse2(&state);" in flines[249], flines[249]

print("source: all 8 Optimized trees share identical block_impl.h and faest.c; "
      "reduce_clmul{137,197,263} branch at block_impl.h:{241,437,763}, "
      "while block521_mul uses masked select at :631")
PY

# 2. Standalone block{137,197,263,521}_mersenne_inverse1 harness
cat > "$WORK/standalone.c" <<'EOF'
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

#include "block.h"
#include "block_impl.h"

extern inline void clmul_schoolbook137(__m128i out[3], const __m128i a[2], const __m128i b[2]);

__attribute__((noinline))
void run_inv137(block137 *x) { block137_mersenne_inverse1(x); }

__attribute__((noinline))
void run_inv197(block197 *x) { block197_mersenne_inverse1(x); }

__attribute__((noinline))
void run_inv263(block263 *x) { block263_mersenne_inverse1(x); }

__attribute__((noinline))
void run_inv521(block521 *x) { block521_mersenne_inverse1(x); }

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "128";
    int taint = argc > 2 ? atoi(argv[2]) : 1;

    if (strcmp(mode, "128") == 0) {
        /* 32-byte padded storage so sign-13-8's 8-byte over-read/write touches defined padding */
        struct { block137 b; uint64_t pad; } s;
        memset(&s, 0, sizeof(s));
        s.b.data[0] = 0x123456789abcdef1ULL;
        s.b.data[1] = 0x0fedcba987654321ULL;
        s.b.data[2] = 0x155ULL;
        if (taint) VALGRIND_MAKE_MEM_UNDEFINED(&s.b, sizeof(s.b));
        run_inv137(&s.b);
        VALGRIND_MAKE_MEM_DEFINED(&s.b, sizeof(s.b));
        printf("128:%016llx\n", (unsigned long long)s.b.data[0]);
    } else if (strcmp(mode, "192") == 0) {
        block197 b = {{0x123456789abcdef1ULL, 0x0fedcba987654321ULL, 0xa5a5a5a55a5a5a5aULL, 0x15ULL}};
        if (taint) VALGRIND_MAKE_MEM_UNDEFINED(&b, sizeof(b));
        run_inv197(&b);
        VALGRIND_MAKE_MEM_DEFINED(&b, sizeof(b));
        printf("192:%016llx\n", (unsigned long long)b.data[0]);
    } else if (strcmp(mode, "256") == 0) {
        block263 b = {{0x123456789abcdef1ULL, 0x0fedcba987654321ULL, 0xa5a5a5a55a5a5a5aULL, 0x13579bdf2468ace0ULL, 0x55ULL}};
        if (taint) VALGRIND_MAKE_MEM_UNDEFINED(&b, sizeof(b));
        run_inv263(&b);
        VALGRIND_MAKE_MEM_DEFINED(&b, sizeof(b));
        printf("256:%016llx\n", (unsigned long long)b.data[0]);
    } else if (strcmp(mode, "512") == 0) {
        block521 b = {{1, 2, 3, 4, 5, 6, 7, 8, 0x15ULL}};
        if (taint) VALGRIND_MAKE_MEM_UNDEFINED(&b, sizeof(b));
        run_inv521(&b);
        VALGRIND_MAKE_MEM_DEFINED(&b, sizeof(b));
        printf("512:%016llx\n", (unsigned long long)b.data[0]);
    } else {
        return 2;
    }
    return 0;
}
EOF

VG_DEF=""
if [ "$HAVE_VG" -eq 1 ]; then
    VG_DEF="-DUSE_VALGRIND"
fi

SHIP_FLAGS="-O3 -march=x86-64 -mavx2 -maes -mpclmul -fomit-frame-pointer -std=c11 -Wno-error=implicit-function-declaration -w"
BASE_ARCH="-march=x86-64 -mavx2 -maes -mpclmul -std=c11 -w"

# Build standalone compiler matrix
gcc -O2 -g $BASE_ARCH $VG_DEF -I"$OPT/GreatWall128f" "$WORK/standalone.c" -o "$WORK/sa_gcc_O2"
gcc -O3 -g $BASE_ARCH $VG_DEF -I"$OPT/GreatWall128f" "$WORK/standalone.c" -o "$WORK/sa_gcc_O3"
gcc -Os -g $BASE_ARCH $VG_DEF -I"$OPT/GreatWall128f" "$WORK/standalone.c" -o "$WORK/sa_gcc_Os"
gcc -g $SHIP_FLAGS $VG_DEF -I"$OPT/GreatWall128f" "$WORK/standalone.c" -o "$WORK/sa_gcc_ship"
gcc -g $SHIP_FLAGS -flto $VG_DEF -I"$OPT/GreatWall128f" "$WORK/standalone.c" -o "$WORK/sa_gcc_ship_lto"

if [ -n "$CLANG_BIN" ]; then
    "$CLANG_BIN" -O2 -g $BASE_ARCH $VG_DEF -I"$OPT/GreatWall128f" "$WORK/standalone.c" -o "$WORK/sa_clang_O2"
    "$CLANG_BIN" -O3 -g $BASE_ARCH $VG_DEF -I"$OPT/GreatWall128f" "$WORK/standalone.c" -o "$WORK/sa_clang_O3"
    "$CLANG_BIN" -Os -g $BASE_ARCH $VG_DEF -I"$OPT/GreatWall128f" "$WORK/standalone.c" -o "$WORK/sa_clang_Os"
fi

# 3. Compile real faest.o across all 4 levels (shipped GCC -O3 flags)
for lvl in 128 192 256 512; do
    gcc -g $SHIP_FLAGS -I"$OPT/GreatWall${lvl}f" -c "$OPT/GreatWall${lvl}f/faest.c" -o "$WORK/faest_${lvl}.o" &
done
wait

# Disassembly verification on standalone matrix + real faest.o objects
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$WORK" "$CLANG_BIN" <<'PY' || bad "disassembly check failed"
import pathlib, re, subprocess, sys

work = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])

JCC = re.compile(r"^\s*[0-9a-f]+:\s+(?:j(?:e|ne|z|nz|b|ae|a|be|l|ge|le|g|s|ns|c|nc))\b")

def count_jcc_at_line(obj: pathlib.Path, target_line: int) -> int:
    out = subprocess.check_output(["objdump", "-d", "-l", "--no-show-raw-insn", str(obj)], text=True)
    cur_match = False
    cnt = 0
    for line in out.splitlines():
        if line.endswith(f"block_impl.h:{target_line}") or f"block_impl.h:{target_line} " in line:
            cur_match = True
            continue
        if line.startswith("/") or (":/" not in line and re.match(r"^[0-9a-f]+ <", line)):
            cur_match = False
            continue
        if re.match(r"^[^ \t].*:\d+", line):
            cur_match = False
            continue
        if cur_match and JCC.match(line):
            cnt += 1
    return cnt

bins = ["sa_gcc_O2", "sa_gcc_O3", "sa_gcc_Os", "sa_gcc_ship", "sa_gcc_ship_lto"]
if has_clang:
    bins += ["sa_clang_O2", "sa_clang_O3", "sa_clang_Os"]

for b in bins:
    p = work / b
    c137 = count_jcc_at_line(p, 241)
    c197 = count_jcc_at_line(p, 437)
    c263 = count_jcc_at_line(p, 763)
    c521 = count_jcc_at_line(p, 631)
    assert c137 >= 1 and c197 >= 1 and c263 >= 1, (b, c137, c197, c263)
    assert c521 == 0, (b, c521)
    print(f"disasm({b}): L241={c137} L437={c197} L763={c263} L631(512ctrl)={c521}")

for lvl, ln in [(128, 241), (192, 437), (256, 763), (512, 631)]:
    c = count_jcc_at_line(work / f"faest_{lvl}.o", ln)
    if lvl == 512:
        assert c == 0, (lvl, c)
    else:
        assert c >= 1, (lvl, c)
    print(f"disasm(faest_{lvl}.o): block_impl.h:{ln} cond_jumps={c}")
PY

# 4. Build real faest_pubkey drivers for GreatWall128f, GreatWall192f, GreatWall256f
cat > "$WORK/pubkey_driver.c" <<'EOF'
#include <stdbool.h>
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
#include "faest.h"

static void mask_field(uint8_t *buf) {
    unsigned rem = GREATWALL_SECRET_KEY_BITS & 7u;
    if (rem) buf[GREATWALL_FIELD_BYTES - 1] &= (uint8_t)((1u << rem) - 1u);
}

static void make_valid_sk(uint8_t *sk, uint8_t *pk, uint32_t seed_id) {
    /* Fixed public owf_iv in second half; search deterministic valid sk in first half */
    uint8_t iv[GREATWALL_FIELD_BYTES];
    for (size_t i = 0; i < GREATWALL_FIELD_BYTES; i++)
        iv[i] = (uint8_t)(0x41u + i * 7u);
    mask_field(iv);
    memcpy(sk + GREATWALL_FIELD_BYTES, iv, GREATWALL_FIELD_BYTES);

    uint32_t found = 0;
    for (uint32_t ctr = 1; ctr < 100000u; ctr++) {
        uint32_t x = ctr * 0x9e3779b1u + 0x1234567u;
        for (size_t i = 0; i < GREATWALL_FIELD_BYTES; i++) {
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
            sk[i] = (uint8_t)(x & 0xffu);
        }
        mask_field(sk);
        if (faest_pubkey(pk, sk)) {
            found++;
            if (found == seed_id) return;
        }
    }
    fprintf(stderr, "failed to find valid key %u\n", seed_id);
    exit(2);
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "vg_ctrl";
    uint32_t key_idx = argc > 2 ? (uint32_t)atoi(argv[2]) : 1u;
    uint8_t sk[GREATWALL_SECRET_KEY_BYTES];
    uint8_t pk[GREATWALL_PUBLIC_KEY_BYTES];
    make_valid_sk(sk, pk, key_idx);

    if (strcmp(mode, "vg_ctrl") == 0) {
        if (!faest_pubkey(pk, sk)) return 3;
    } else if (strcmp(mode, "vg_taint") == 0) {
        /* Taint ONLY secret sk bytes (first half); leave public owf_iv untainted */
        VALGRIND_MAKE_MEM_UNDEFINED(sk, GREATWALL_FIELD_BYTES);
        bool ok = faest_pubkey(pk, sk);
        VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof(ok));
        VALGRIND_MAKE_MEM_DEFINED(pk, sizeof(pk));
        if (!ok) return 3;
    } else if (strcmp(mode, "cg") == 0) {
        if (!faest_pubkey(pk, sk)) return 3;
    } else {
        return 2;
    }
    printf("ok %02x%02x\n", pk[0], pk[1]);
    return 0;
}
EOF

build_pubkey() {
    lvl="$1"
    d="$OPT/GreatWall${lvl}f"
    od="$WORK/obj_$lvl"
    mkdir -p "$od"
    # Compile the exact core files needed for faest_pubkey (no KAT_SIG/drng/libcrypto needed)
    for f in faest.c block.c block_impl.c greatwall.c "greatwall-${lvl}-matrix.c" \
             greatwall_impl.c hash.c KeccakHash.c KeccakHashtimes4.c \
             KeccakP-1600-times2-SIMD128.c KeccakP-1600-times4-SIMD256.c \
             KeccakP-1600-times8-on4.c KeccakSponge.c KeccakSpongetimes4.c \
             owf_proof.c polynomials.c polynomials_impl.c prgs.c quicksilver.c \
             small_vole.c transpose.c universal_hash.c util.c vector_com.c \
             vole_check.c vole_commit.c aes.c aes_impl.c; do
        if [ -f "$d/$f" ]; then
            gcc -g $SHIP_FLAGS -I"$d" -c "$d/$f" -o "$od/$f.o" &
        fi
    done
    gcc -g $SHIP_FLAGS -I"$d" -c "$d/KeccakP-1600-AVX2.s" -o "$od/KeccakP-1600-AVX2.s.o" &
    gcc -g $SHIP_FLAGS $VG_DEF -I"$d" -c "$WORK/pubkey_driver.c" -o "$od/driver.o" &
    wait
    gcc -g $SHIP_FLAGS "$od"/*.o -o "$WORK/pubkey_$lvl"
}

for lvl in 128 192 256; do
    build_pubkey "$lvl" &
done
wait

# 5. Valgrind Memcheck + Callgrind dynamic verification (if valgrind available)
if [ "$HAVE_VG" -eq 1 ]; then
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$WORK" "$CLANG_BIN" <<'PY' || bad "dynamic Valgrind/Callgrind verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

work = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])

def vg_memcheck(cmd):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-limit=no", "--leak-check=no"] + cmd,
        capture_output=True, text=True
    )
    assert p.returncode == 0, (cmd, p.returncode, p.stderr[-500:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors", p.stderr)
    assert m, p.stderr[-500:]
    return int(m.group(1)), p.stderr

# Standalone ctgrind matrix + real faest_pubkey in parallel
sa_targets = ["sa_gcc_ship", "sa_gcc_ship_lto"] + (["sa_clang_O3"] if has_clang else [])
jobs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for b in sa_targets:
        for tag, args in [("c0", ["128", "0"]), ("128", ["128", "1"]),
                          ("192", ["192", "1"]), ("256", ["256", "1"]), ("512", ["512", "1"])]:
            jobs[("sa", b, tag)] = ex.submit(vg_memcheck, [str(work / b)] + args)
    for lvl in (128, 192, 256):
        exe = str(work / f"pubkey_{lvl}")
        jobs[("pk", lvl, "ctrl")] = ex.submit(vg_memcheck, [exe, "vg_ctrl", "1"])
        jobs[("pk", lvl, "taint")] = ex.submit(vg_memcheck, [exe, "vg_taint", "1"])

for b in sa_targets:
    c0, _ = jobs[("sa", b, "c0")].result()
    e128, _ = jobs[("sa", b, "128")].result()
    e192, _ = jobs[("sa", b, "192")].result()
    e256, _ = jobs[("sa", b, "256")].result()
    e512, _ = jobs[("sa", b, "512")].result()
    assert c0 == 0, (b, c0)
    assert e128 == 42172, (b, e128)
    assert e192 == 87983, (b, e192)
    assert e256 == 148600, (b, e256)
    assert e512 == 0, (b, e512)
    print(f"valgrind_standalone({b}): untainted={c0} 128={e128} 192={e192} 256={e256} 512_ctrl={e512}")

for lvl, exp_ln in [(128, 241), (192, 437), (256, 763)]:
    c0, _ = jobs[("pk", lvl, "ctrl")].result()
    et, stderr = jobs[("pk", lvl, "taint")].result()
    assert c0 == 0, (lvl, c0)
    assert et > 40000, (lvl, et)
    assert f"block_impl.h:{exp_ln}" in stderr, f"expected block_impl.h:{exp_ln} in Valgrind trace"
    print(f"valgrind_faest_pubkey(GreatWall{lvl}f): ctrl={c0} tainted_sk={et} (hits block_impl.h:{exp_ln})")
PY

    # Clean single-call Callgrind Ir test (precomputed valid sk passed in hex so faest_pubkey runs ONCE)
    cat > "$WORK/cg_once.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "faest.h"

static void mask_field(uint8_t *buf) {
    unsigned rem = GREATWALL_SECRET_KEY_BITS & 7u;
    if (rem) buf[GREATWALL_FIELD_BYTES - 1] &= (uint8_t)((1u << rem) - 1u);
}

static void find_keys(uint8_t out_sks[3][GREATWALL_SECRET_KEY_BYTES]) {
    uint8_t iv[GREATWALL_FIELD_BYTES], sk[GREATWALL_SECRET_KEY_BYTES], pk[GREATWALL_PUBLIC_KEY_BYTES];
    for (size_t i = 0; i < GREATWALL_FIELD_BYTES; i++) iv[i] = (uint8_t)(0x41u + i * 7u);
    mask_field(iv);
    memcpy(sk + GREATWALL_FIELD_BYTES, iv, GREATWALL_FIELD_BYTES);
    int found = 0;
    for (uint32_t ctr = 1; ctr < 100000u && found < 3; ctr++) {
        uint32_t x = ctr * 0x9e3779b1u + 0x1234567u;
        for (size_t i = 0; i < GREATWALL_FIELD_BYTES; i++) {
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
            sk[i] = (uint8_t)(x & 0xffu);
        }
        mask_field(sk);
        if (faest_pubkey(pk, sk)) {
            memcpy(out_sks[found++], sk, GREATWALL_SECRET_KEY_BYTES);
        }
    }
    if (found < 3) exit(2);
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "gen") == 0) {
        uint8_t sks[3][GREATWALL_SECRET_KEY_BYTES];
        find_keys(sks);
        for (int k = 0; k < 3; k++) {
            for (size_t i = 0; i < GREATWALL_SECRET_KEY_BYTES; i++) printf("%02x", sks[k][i]);
            printf("\n");
        }
        return 0;
    }
    if (argc == 2) {
        uint8_t sk[GREATWALL_SECRET_KEY_BYTES], pk[GREATWALL_PUBLIC_KEY_BYTES];
        for (size_t i = 0; i < GREATWALL_SECRET_KEY_BYTES; i++) {
            unsigned v = 0;
            if (sscanf(argv[1] + 2 * i, "%2x", &v) != 1) return 3;
            sk[i] = (uint8_t)v;
        }
        if (!faest_pubkey(pk, sk)) return 4;
        return 0;
    }
    return 2;
}
EOF
    for lvl in 128 192 256; do
        od="$WORK/obj_$lvl"
        rm -f "$od/driver.o"
        gcc -g $SHIP_FLAGS -I"$OPT/GreatWall${lvl}f" -c "$WORK/cg_once.c" -o "$od/cg_once.o"
        gcc -g $SHIP_FLAGS "$od"/*.o -o "$WORK/cg_once_$lvl" &
    done
    wait

    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$WORK" <<'PY' || bad "Callgrind Ir check failed"
import concurrent.futures, pathlib, re, subprocess, sys

work = pathlib.Path(sys.argv[1])

def run_cg(exe: pathlib.Path, lvl: int, idx: int, khex: str) -> int:
    out_f = work / f"cg1_{lvl}_{idx}.out"
    p = subprocess.run(
        ["valgrind", "--tool=callgrind", f"--callgrind-out-file={out_f}",
         "--toggle-collect=faest_pubkey", str(exe), khex],
        capture_output=True, text=True
    )
    assert p.returncode == 0, p.stderr[-300:]
    m = re.search(r"^totals:\s+(\d+)", out_f.read_text(encoding="utf-8"), re.M)
    assert m
    return int(m.group(1))

keys_by_lvl = {}
for lvl in (128, 192, 256):
    exe = work / f"cg_once_{lvl}"
    keys = subprocess.check_output([str(exe), "gen"], text=True).strip().splitlines()
    assert len(keys) == 3
    keys_by_lvl[lvl] = keys

futs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=9) as ex:
    for lvl in (128, 192, 256):
        exe = work / f"cg_once_{lvl}"
        for idx, khex in enumerate(keys_by_lvl[lvl]):
            futs[(lvl, idx)] = ex.submit(run_cg, exe, lvl, idx, khex)

for lvl in (128, 192, 256):
    irs = [futs[(lvl, idx)].result() for idx in range(3)]
    delta = max(irs) - min(irs)
    assert delta > 0, (lvl, irs)
    print(f"callgrind_faest_pubkey(GreatWall{lvl}f): Ir={irs} delta={delta}")
PY
else
    echo "note: valgrind/memcheck.h not installed; skipped dynamic Valgrind/Callgrind step"
fi

echo "CONFIRMED $ID (extension): Optimized GreatWall-{128,192,256}{f,s} reduce_clmul{137,197,263} branch on secret field bits (block_impl.h:{241,437,763}), while GreatWall-512{f,s} block521_mul is branchless"
exit 0
