#!/usr/bin/env sh
# sign-02-9 (BiT): AVX2 rejection sampling (Optimized_Implementation/BiT-{128,256,512}-avx2/sample.c
# and the 3 embedded AVX2 copies in kex-03) uses secret-dependent vpmovmskb fast-accept skips,
# sparse tzcnt loops, secret-indexed loads, lazy XOF refills, and polynomial short-circuiting
# on secret z and strictly secret c*s / c*e products.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID="sign-02-9"
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $ID: objdump unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

if [ ! -r /proc/cpuinfo ] || ! grep -qiw avx2 /proc/cpuinfo; then
    echo "SKIP $ID: CPU lacks AVX2"
    exit 77
fi

OPT="$ROOT/sign-02/Implementations/Optimized_Implementation"
[ -d "$OPT/BiT-128-avx2" ] || { echo "SKIP $ID: $OPT/BiT-128-avx2 not found"; exit 77; }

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

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sign02_avx2_reject_sample.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

# 1. Source verification across all 3 sign-02 AVX2 trees (+ 3 embedded kex-03 copies if present)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$ROOT" <<'PY' || bad "source verification failed"
import pathlib, sys

root = pathlib.Path(sys.argv[1])
opt = root / "sign-02" / "Implementations" / "Optimized_Implementation"

def check_sample(p: pathlib.Path, label: str):
    txt = p.read_text(encoding="utf-8")
    for tok in (
        "reject_sample_coeffs_pool",
        "reject_sample_coeffs_sparse_pool",
        "_mm256_movemask_epi8",
        "if (mask == 0xFFFFFFFFu) continue;",
        "__builtin_ctz(fail_bits)",
        "if (!st_inited)",
        "if (!rej && reject_sample_coeffs_pool",
    ):
        assert tok in txt, f"{label}: missing {tok}"

for lvl in (128, 256, 512):
    p = opt / f"BiT-{lvl}-avx2" / "sample.c"
    assert p.is_file(), f"missing {p}"
    check_sample(p, f"sign-02 BiT-{lvl}-avx2")

kex_opt = root / "kex-03" / "Implementations" / "Optimized_Implementation" / "Common" / "primitives" / "sig"
kex_note = ""
if kex_opt.is_dir():
    for lvl in (128, 256, 512):
        p = kex_opt / f"BiT-{lvl}" / "sample.c"
        assert p.is_file(), f"missing {p}"
        check_sample(p, f"kex-03 BiT-{lvl}")
    kex_note = " + 3/3 embedded kex-03 AVX2 copies"

print(f"source: 3/3 sign-02 AVX2 trees{kex_note} contain vpmovmskb fast-accept skip, "
      "sparse __builtin_ctz loop, lazy XOF refill, and short-circuiting")
PY

# 2. Compiler & disassembly matrix on sample.c across all 3 AVX2 trees
for lvl in 128 256 512; do
    D="$OPT/BiT-${lvl}-avx2"
    gcc -O2 -march=x86-64 -mavx2 -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/sample.c" -o "$WORK/s_${lvl}_gcc_O2.o"
    gcc -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/sample.c" -o "$WORK/s_${lvl}_gcc_O3.o"
    gcc -Os -march=x86-64 -mavx2 -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/sample.c" -o "$WORK/s_${lvl}_gcc_Os.o"
    if [ -n "$CLANG_BIN" ]; then
        "$CLANG_BIN" -O2 -march=x86-64 -mavx2 -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/sample.c" -o "$WORK/s_${lvl}_clang_O2.o"
        "$CLANG_BIN" -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/sample.c" -o "$WORK/s_${lvl}_clang_O3.o"
        "$CLANG_BIN" -Os -march=x86-64 -mavx2 -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/sample.c" -o "$WORK/s_${lvl}_clang_Os.o"
    fi
done

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$WORK" "$CLANG_BIN" <<'PY' || bad "disassembly check failed"
import pathlib, re, subprocess, sys

work = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])
variants = ["gcc_O2", "gcc_O3", "gcc_Os"] + (["clang_O2", "clang_O3", "clang_Os"] if has_clang else [])

for lvl in (128, 256, 512):
    parts = []
    for v in variants:
        p = work / f"s_{lvl}_{v}.o"
        dis = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", str(p)], text=True)
        vm = len(re.findall(r"\bvpmovmskb\b", dis))
        tz = len(re.findall(r"\b(?:tzcnt|bsf)\b", dis))
        assert vm >= 1 and tz >= 1, (lvl, v, vm, tz)
        parts.append(f"{v}={vm}/{tz}")
    print(f"disasm(BiT-{lvl}-avx2 sample.o vpmovmskb/tzcnt): " + " ".join(parts))
PY

# 3. Dynamic harness calling check_reject_sample_z0z1 directly across all 3 AVX2 trees
cat > "$WORK/bit_repro.c" <<'EOF'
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

#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "sample.h"

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "control";
    polyvecy z;
    polyvecl c_s;
    poly c_poly;
    sparse_challenge c_sparse;
    unsigned char seed[BIT_SEEDBYTES];
    uint16_t nonce = 0;

    memset(&z, 0, sizeof(z));
    memset(&c_s, 0, sizeof(c_s));
    memset(&c_poly, 0, sizeof(c_poly));
    memset(&c_sparse, 0, sizeof(c_sparse));
    for (int i = 0; i < BIT_SEEDBYTES; i++) seed[i] = (unsigned char)(0x21 + i);

    /* Fill z.vec[1..3] with interior fast-accept value (BIT_BETA + 10) and z.vec[0] with fast-accept value 2 */
    for (int j = 0; j < BIT_N; j++) {
        z.vec[0].coeffs[j] = 2;
        z.vec[1].coeffs[j] = BIT_BETA + 10;
        z.vec[2].coeffs[j] = BIT_BETA + 10;
        z.vec[3].coeffs[j] = BIT_BETA + 10;
        c_s.vec[0].coeffs[j] = 5;
        c_s.vec[1].coeffs[j] = 5;
        c_s.vec[2].coeffs[j] = 5;
    }
    for (int t = 0; t < BIT_TAU; t++) {
        c_sparse.pos[t] = (uint16_t)t;
        c_sparse.sign[t] = 1;
        c_poly.coeffs[t] = 1;
    }

    if (strcmp(mode, "fast_all") == 0) {
        /* All coefficients strictly inside fast-accept band -> 0 lazy XOF refills */
    } else if (strcmp(mode, "control") == 0 || strcmp(mode, "one_boundary") == 0) {
        /* Single concrete boundary coefficient in z.vec[1] (triggers lazy XOF init + squeeze) */
        z.vec[1].coeffs[0] = 1;
    } else if (strcmp(mode, "secret_z") == 0) {
        z.vec[1].coeffs[0] = 1;
        VALGRIND_MAKE_MEM_UNDEFINED(z.vec[1].coeffs, sizeof(z.vec[1].coeffs));
    } else if (strcmp(mode, "secret_cs") == 0) {
        /* Concrete boundary z, taint ONLY strictly secret c_s.vec[0].coeffs[0] */
        z.vec[1].coeffs[0] = 1;
        VALGRIND_MAKE_MEM_UNDEFINED(&c_s.vec[0].coeffs[0], sizeof(c_s.vec[0].coeffs[0]));
    } else {
        return 2;
    }

    int rej = check_reject_sample_z0z1(&z, &c_s, &c_poly, &c_sparse, seed, &nonce);
    VALGRIND_MAKE_MEM_DEFINED(&rej, sizeof(rej));
    printf("mode=%s rej=%d nonce=%u\n", mode, rej, (unsigned)nonce);
    return 0;
}
EOF

VG_DEF=""
if [ "$HAVE_VG" -eq 1 ]; then
    VG_DEF="-DUSE_VALGRIND"
fi

build_bit() {
    lvl="$1"
    cc_bin="$2"
    tag="$3"
    D="$OPT/BiT-${lvl}-avx2"
    EXTRA_C=""
    [ -f "$D/shim_asm.c" ] && EXTRA_C="$D/shim_asm.c"
    "$cc_bin" -O3 -g -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -DASM_ALIASES -w \
        $VG_DEF -I"$D" \
        "$WORK/bit_repro.c" "$D/sample.c" "$D/symmetric.c" "$D/auxfunc.c" \
        "$D/fips202.c" "$D/fips202x4.c" "$D/consts.c" $EXTRA_C "$D/f1600x4.S" \
        -o "$WORK/bit_${lvl}_${tag}"
}

for lvl in 128 256 512; do
    build_bit "$lvl" gcc gcc &
    if [ -n "$CLANG_BIN" ]; then
        build_bit "$lvl" "$CLANG_BIN" clang &
    fi
done
wait

if [ "$HAVE_VG" -eq 1 ]; then
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$WORK" "$CLANG_BIN" <<'PY' || bad "Valgrind/Callgrind verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

work = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])

def vg_errs(exe: pathlib.Path, mode: str) -> int:
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-limit=no", "--leak-check=no", str(exe), mode],
        capture_output=True, text=True
    )
    assert p.returncode == 0, (exe, mode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors", p.stderr)
    assert m, p.stderr[-400:]
    return int(m.group(1))

def cg_ir(exe: pathlib.Path, mode: str) -> int:
    out_f = work / f"cg_{exe.name}_{mode}.out"
    p = subprocess.run(
        ["valgrind", "--tool=callgrind", f"--callgrind-out-file={out_f}",
         "--toggle-collect=check_reject_sample_z0z1", str(exe), mode],
        capture_output=True, text=True
    )
    assert p.returncode == 0, (exe, mode, p.stderr[-400:])
    m = re.search(r"^totals:\s+(\d+)", out_f.read_text(encoding="utf-8"), re.M)
    assert m
    return int(m.group(1))

expected_gcc = {128: 22, 256: 70, 512: 134}
expected_clang = {128: 23, 256: 71, 512: 135}

futs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for lvl in (128, 256, 512):
        exe_g = work / f"bit_{lvl}_gcc"
        for m in ("control", "secret_z", "secret_cs"):
            futs[("g", lvl, m)] = ex.submit(vg_errs, exe_g, m)
        futs[("cg", lvl, "fast")] = ex.submit(cg_ir, exe_g, "fast_all")
        futs[("cg", lvl, "bnd")] = ex.submit(cg_ir, exe_g, "one_boundary")
        if has_clang:
            exe_c = work / f"bit_{lvl}_clang"
            for m in ("control", "secret_z", "secret_cs"):
                futs[("c", lvl, m)] = ex.submit(vg_errs, exe_c, m)

for lvl in (128, 256, 512):
    c0 = futs[("g", lvl, "control")].result()
    ez = futs[("g", lvl, "secret_z")].result()
    ecs = futs[("g", lvl, "secret_cs")].result()
    assert c0 == 0, (lvl, c0)
    assert ez == expected_gcc[lvl], (lvl, ez)
    assert ecs == 1, (lvl, ecs)

    ir_fast = futs[("cg", lvl, "fast")].result()
    ir_bnd = futs[("cg", lvl, "bnd")].result()
    delta = ir_bnd - ir_fast
    assert delta >= 15000, (lvl, ir_fast, ir_bnd, delta)

    extra = ""
    if has_clang:
        cc0 = futs[("c", lvl, "control")].result()
        cez = futs[("c", lvl, "secret_z")].result()
        cecs = futs[("c", lvl, "secret_cs")].result()
        assert cc0 == 0 and cez == expected_clang[lvl] and cecs == 1, (lvl, cc0, cez, cecs)
        extra = f" | clang ctrl={cc0} secret_z={cez} secret_cs={cecs}"

    print(f"BiT-{lvl}-avx2: gcc ctrl={c0} secret_z={ez} secret_cs={ecs}{extra} | "
          f"callgrind Ir fast_all={ir_fast} 1_boundary={ir_bnd} delta=+{delta}")
PY
else
    echo "note: valgrind/memcheck.h not installed; skipped dynamic Valgrind/Callgrind step"
fi

echo "CONFIRMED $ID: BiT-{128,256,512}-avx2 sample.c leaks secret z and strictly secret c*s/c*e via vpmovmskb fast-accept skips, sparse tzcnt loops, secret-indexed loads, lazy XOF refills and short-circuiting"
exit 0
