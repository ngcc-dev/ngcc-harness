#!/bin/sh
# sign-26-14: GCC compiles Fiat-Crypto fiat_p*_sub (fp_{13178,191118,263156,
# 527324}.c) into secret-dependent conditional borrow branches across all four
# levels under the candidate's shipped CMake Release flags (-O3 -std=c99
# -fvisibility=hidden -funroll-loops) and Level-1 static -O2, propagating into
# Level-1 xDBLMUL, xMUL, and ec_ladder3pt. By contrast, prebuilt harness .so
# builds and the Level-1 -O2 -fPIC -shared control (without -fvisibility=hidden),
# Clang, and a Level-1 1-line inline-asm barrier in fiat_p13178_cmovznz_u64
# remain branchless.
#
# Verifies:
#   1. Static source & CMake-flag audit across all 4 sqisign2d_lvl{1..4} trees
#      plus prebuilt sign-26/lib/libSQIsign2D-lvl{1..4}.so disassembly check
#      (when present).
#   2. Isolated fiat_p*_sub Valgrind memcheck (+ Level-1 objdump) across all 4
#      levels:
#        - GCC shipped CMake Release flags (-O3 -std=c99 -fPIC
#          -fvisibility=hidden -funroll-loops): clean 0, tainted >0 on lvl1..4
#          (2/4/4/9 errors), objdump confirms je jumps on lvl1 borrow bit.
#        - GCC static -O2 on lvl1: tainted >0.
#        - NGCC harness shared-library control on lvl1 (GCC -O2 -fPIC
#          -funroll-loops -shared without -fvisibility=hidden): tainted 0.
#        - x86 Clang shipped CMake Release flags (when available): tainted 0
#          on all 4 levels.
#        - Patched 1-line asm barrier in lvl1 fiat_p13178_cmovznz_u64 (GCC -O3
#          -fPIC -fvisibility=hidden -funroll-loops): objdump jcc=0, tainted 0,
#          and identical output.
#   3. Level-1 EC propagation (xDBLMUL, xMUL, ec_ladder3pt; when GMP is
#      available) tainting ONLY secret scalars: clean 0, GCC (-O2 -funroll-loops
#      -DNDEBUG) reports propagated errors in all three, Clang (when available)
#      reports 0 in all three.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-26-14

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

IMPL="$ROOT/sign-26/Implementations"
[ -d "$IMPL/sqisign2d_lvl1/src/gf/ref/lvl1" ] || bad "SQIsign2D-push implementations not found under $ROOT/sign-26"

for tool in gcc objdump valgrind python3; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 || {
    printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"
    exit 77
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. Static source, CMake flags, and prebuilt .so audit
python3 -I -B - "$IMPL" "$ROOT/sign-26/lib" "$tmp/so_checked.txt" <<'PYEOF' || bad "static audit failed"
import hashlib, re, subprocess, sys
from pathlib import Path

impl = Path(sys.argv[1])
libdir = Path(sys.argv[2])
so_flag = Path(sys.argv[3])

levels = [
    ("lvl1", "fp_13178.c",  "p13178",  908,   1871),
    ("lvl2", "fp_191118.c", "p191118", 1693,  3418),
    ("lvl3", "fp_263156.c", "p263156", 2750,  5502),
    ("lvl4", "fp_527324.c", "p527324", 11153, 21339),
]

for lvl, fname, pfx, sub_line, wrap_line in levels:
    hashes = set()
    for copy_lvl in ("lvl1", "lvl2", "lvl3", "lvl4"):
        fp = impl / f"sqisign2d_{copy_lvl}/src/gf/ref/{lvl}/{fname}"
        b = fp.read_bytes()
        hashes.add(hashlib.sha256(b).hexdigest())
    assert len(hashes) == 1, f"{fname} not byte-identical across sqisign2d_lvl1..4"
    lines = (impl / f"sqisign2d_{lvl}/src/gf/ref/{lvl}/{fname}").read_text(encoding="utf-8").splitlines()
    assert f"void fiat_{pfx}_addcarryx_u64(" in lines[61], f"{fname}:62 mismatch"
    assert f"void fiat_{pfx}_cmovznz_u64(" in lines[136], f"{fname}:137 mismatch"
    assert f"void fiat_{pfx}_sub(" in lines[sub_line - 1], f"{fname}:{sub_line} mismatch"
    assert "fp_sub(" in lines[wrap_line - 1], f"{fname}:{wrap_line} mismatch"

    fc = (impl / f"sqisign2d_{lvl}/.cmake/flags.cmake").read_text(encoding="utf-8")
    assert "-O3" in fc and "-fvisibility=hidden" in fc and "-funroll-loops" in fc, f"{lvl} flags.cmake mismatch"

    sc = (impl / f"sqisign2d_{lvl}/src/sqisigndim2/ref/sqisigndim2x/sign.c").read_text(encoding="utf-8")
    dp = (impl / f"sqisign2d_{lvl}/src/sqisigndim2/ref/sqisigndim2x/doublepath.c").read_text(encoding="utf-8")
    assert "ec_biscalar_mul_ibz(" in sc and "ec_mul_ibz(" in sc, f"{lvl} sign.c EC calls missing"
    assert "ec_biscalar_mul_ibz(" in dp, f"{lvl} doublepath.c EC calls missing"

print("source: all 4 sqisign2d_lvl{1..4} trees verified (byte-identical fp_*.c, CMake Release -O3 -fvisibility=hidden -funroll-loops, sign.c/doublepath.c EC calls)")

so_info = []
for lvl, _, pfx, _, _ in levels:
    so = libdir / f"libSQIsign2D-{lvl}.so"
    if so.is_file():
        dis = subprocess.check_output(["objdump", "-d", str(so)], text=True)
        m = re.search(rf"<fiat_{pfx}_sub>:\n(.*?)(?:\n\n|\Z)", dis, re.S)
        assert m, f"fiat_{pfx}_sub not found in {so}"
        body = m.group(1)
        calls = len(re.findall(rf"<fiat_{pfx}_cmovznz_u64>", body))
        # Exclude the single compiler-emitted stack-canary epilogue check (jne -> __stack_chk_fail)
        non_canary_body = body.split("__stack_chk_fail")[0]
        jcc_all = re.findall(r"\t(je|jne|jz|jnz)\b", non_canary_body)
        has_canary = "__stack_chk_fail" in body
        jcc_non_canary = len(jcc_all) - (1 if has_canary and jcc_all and jcc_all[-1] == "jne" else 0)
        assert calls >= 1 and jcc_non_canary == 0, f"unexpected prebuilt {so} fiat_{pfx}_sub (calls={calls}, non_canary_jcc={jcc_non_canary})"
        so_info.append(f"{lvl}:cmov_calls={calls},sub_jcc={jcc_non_canary}")
if so_info:
    print("prebuilt harness .so (no -fvisibility=hidden): " + " ".join(so_info))
so_flag.write_text(str(len(so_info)), encoding="utf-8")
PYEOF

# Locate an x86-64 Clang if available
CLANG_BIN=""
for cand in ${CLANG:-} /usr/bin/clang /usr/bin/clang-21 clang clang-21 clang-20 clang-19; do
    [ -n "$cand" ] || continue
    command -v "$cand" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' >"$tmp/probe.c"
    if "$cand" -march=x86-64 -o "$tmp/probe" "$tmp/probe.c" >/dev/null 2>&1 && "$tmp/probe" >/dev/null 2>&1; then
        CLANG_BIN="$cand"
        break
    fi
done

# 2. Isolated fiat_p*_sub driver (parameterized by -DPFX=... -DNLIMBS=...)
cat <<'EOF' >"$tmp/drv_sub.c"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

#define CAT2(a, b) a##b
#define CAT(a, b) CAT2(a, b)
#define SUB_FN CAT(CAT(fiat_, PFX), _sub)

extern void SUB_FN(uint64_t out1[NLIMBS], const uint64_t arg1[NLIMBS], const uint64_t arg2[NLIMBS]);

int main(int argc, char **argv)
{
    int taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    uint64_t a[NLIMBS], b[NLIMBS], out[NLIMBS];
    for (int i = 0; i < NLIMBS; i++) {
        a[i] = 0x1111222233334444ULL + (uint64_t)i * 0x0101010101010101ULL;
        b[i] = 0x2222333344445555ULL + (uint64_t)i * 0x0202020202020202ULL;
    }
    /* Keep top limb small so a, b < p at every level */
    a[NLIMBS - 1] &= 0x00ffffffffffffffULL;
    b[NLIMBS - 1] &= 0x00ffffffffffffffULL;

    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(a, sizeof a);
        VALGRIND_MAKE_MEM_UNDEFINED(b, sizeof b);
    }
    SUB_FN(out, a, b);
    VALGRIND_MAKE_MEM_DEFINED(out, sizeof out);

    uint64_t h = 0;
    for (int i = 0; i < NLIMBS; i++)
        h ^= out[i] + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    printf("OUT0=0x%016llx HASH=0x%016llx\n", (unsigned long long)out[0], (unsigned long long)h);
    return 0;
}
EOF

# Build helper for isolated fiat_p*_sub
build_sub() {
    cc=$1; lvl=$2; fpfile=$3; pfx=$4; nlimbs=$5; cflags=$6; out=$7
    t="$IMPL/sqisign2d_$lvl"
    inc="-I$t/include -I$t/src/common/generic/include -I$t/src/precomp/ref/$lvl/include -I$t/src/gf/ref/include"
    defs="-DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX -DPFX=$pfx -DNLIMBS=$nlimbs"
    # shellcheck disable=SC2086
    "$cc" $cflags -g -w $defs $inc "$fpfile" "$tmp/drv_sub.c" -o "$out" >"$out.build.log" 2>&1
}

CMAKE_FLAGS='-O3 -std=c99 -fPIC -fvisibility=hidden -funroll-loops'

FP1="$IMPL/sqisign2d_lvl1/src/gf/ref/lvl1/fp_13178.c"
FP2="$IMPL/sqisign2d_lvl2/src/gf/ref/lvl2/fp_191118.c"
FP3="$IMPL/sqisign2d_lvl3/src/gf/ref/lvl3/fp_263156.c"
FP4="$IMPL/sqisign2d_lvl4/src/gf/ref/lvl4/fp_527324.c"

# Create 1-line asm-barrier patched fp_13178.c in $tmp
cp "$FP1" "$tmp/fp_13178_fixed.c"
python3 -I -B - "$tmp/fp_13178_fixed.c" <<'PYEOF' || bad "patching fp_13178.c failed"
import sys
from pathlib import Path

p = Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")
old = "  x2 = ((fiat_p13178_int1)(0x0 - x1) & UINT64_C(0xffffffffffffffff));\n  x3 = ((x2 & arg3) | ((~x2) & arg2));"
new = "  x2 = ((fiat_p13178_int1)(0x0 - x1) & UINT64_C(0xffffffffffffffff));\n  __asm__ volatile(\"\" : \"+r\"(x2));\n  x3 = ((x2 & arg3) | ((~x2) & arg2));"
assert old in txt, "fiat_p13178_cmovznz_u64 body not found"
p.write_text(txt.replace(old, new, 1), encoding="utf-8")
PYEOF

# Build GCC CMake Release binaries (lvl1..4), GCC static -O2 (lvl1), GCC patched (lvl1),
# GCC harness -O2 -fPIC -shared control (lvl1), and Clang CMake Release (lvl1..4)
build_sub gcc lvl1 "$FP1" p13178  4  "$CMAKE_FLAGS" "$tmp/sub_gcc_lvl1" & p1=$!
build_sub gcc lvl2 "$FP2" p191118 6  "$CMAKE_FLAGS" "$tmp/sub_gcc_lvl2" & p2=$!
build_sub gcc lvl3 "$FP3" p263156 8  "$CMAKE_FLAGS" "$tmp/sub_gcc_lvl3" & p3=$!
build_sub gcc lvl4 "$FP4" p527324 17 "$CMAKE_FLAGS" "$tmp/sub_gcc_lvl4" & p4=$!
build_sub gcc lvl1 "$FP1" p13178  4  "-O2 -std=c99" "$tmp/sub_gcc_o2_lvl1" & p5=$!
build_sub gcc lvl1 "$tmp/fp_13178_fixed.c" p13178 4 "$CMAKE_FLAGS" "$tmp/sub_gcc_fixed_lvl1" & p6=$!

# Harness shared-library control: -O2 -fPIC -funroll-loops -shared WITHOUT -fvisibility=hidden
(
    t="$IMPL/sqisign2d_lvl1"
    inc="-I$t/include -I$t/src/common/generic/include -I$t/src/precomp/ref/lvl1/include -I$t/src/gf/ref/include"
    defs="-DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX"
    # shellcheck disable=SC2086
    gcc -O2 -fPIC -std=gnu99 -funroll-loops -g -w $defs $inc -shared "$FP1" -o "$tmp/libfp1.so" &&
    gcc -O2 -std=gnu99 -g -w -DPFX=p13178 -DNLIMBS=4 "$tmp/drv_sub.c" "$tmp/libfp1.so" \
        -Wl,-rpath,"$tmp" -o "$tmp/sub_gcc_shared_lvl1"
) >"$tmp/sub_gcc_shared_lvl1.build.log" 2>&1 & p7=$!

pc1=""; pc2=""; pc3=""; pc4=""
if [ -n "$CLANG_BIN" ]; then
    build_sub "$CLANG_BIN" lvl1 "$FP1" p13178  4  "$CMAKE_FLAGS" "$tmp/sub_clang_lvl1" & pc1=$!
    build_sub "$CLANG_BIN" lvl2 "$FP2" p191118 6  "$CMAKE_FLAGS" "$tmp/sub_clang_lvl2" & pc2=$!
    build_sub "$CLANG_BIN" lvl3 "$FP3" p263156 8  "$CMAKE_FLAGS" "$tmp/sub_clang_lvl3" & pc3=$!
    build_sub "$CLANG_BIN" lvl4 "$FP4" p527324 17 "$CMAKE_FLAGS" "$tmp/sub_clang_lvl4" & pc4=$!
fi

wait "$p1" || { cat "$tmp/sub_gcc_lvl1.build.log"; bad "GCC lvl1 build failed"; }
wait "$p2" || { cat "$tmp/sub_gcc_lvl2.build.log"; bad "GCC lvl2 build failed"; }
wait "$p3" || { cat "$tmp/sub_gcc_lvl3.build.log"; bad "GCC lvl3 build failed"; }
wait "$p4" || { cat "$tmp/sub_gcc_lvl4.build.log"; bad "GCC lvl4 build failed"; }
wait "$p5" || { cat "$tmp/sub_gcc_o2_lvl1.build.log"; bad "GCC -O2 lvl1 build failed"; }
wait "$p6" || { cat "$tmp/sub_gcc_fixed_lvl1.build.log"; bad "GCC patched lvl1 build failed"; }
wait "$p7" || { cat "$tmp/sub_gcc_shared_lvl1.build.log"; bad "GCC shared control build failed"; }
if [ -n "$CLANG_BIN" ]; then
    wait "$pc1" || { cat "$tmp/sub_clang_lvl1.build.log"; bad "Clang lvl1 build failed"; }
    wait "$pc2" || { cat "$tmp/sub_clang_lvl2.build.log"; bad "Clang lvl2 build failed"; }
    wait "$pc3" || { cat "$tmp/sub_clang_lvl3.build.log"; bad "Clang lvl3 build failed"; }
    wait "$pc4" || { cat "$tmp/sub_clang_lvl4.build.log"; bad "Clang lvl4 build failed"; }
fi

# Disassembly check of GCC CMake Release lvl1 fiat_p13178_sub
objdump -d "$tmp/sub_gcc_lvl1" >"$tmp/sub_gcc_lvl1.dis"
objdump -d "$tmp/sub_gcc_fixed_lvl1" >"$tmp/sub_gcc_fixed_lvl1.dis"

# 3. Level-1 EC propagation driver (xDBLMUL, xMUL, ec_ladder3pt), tainting ONLY scalars
cat <<'EOF' >"$tmp/drv_ec.c"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "drng.h"
#include "ec.h"
#include "endomorphism_action.h"
#include "fp_constants.h"

DRNG_ctx drng_algorithm;

extern void xMUL(ec_point_t *Q, ec_point_t const *P, digit_t const *k, ec_curve_t const *curve);
extern void xDBLMUL(ec_point_t *S, ec_point_t const *P, digit_t const *k,
                    ec_point_t const *Q, digit_t const *l, ec_point_t const *PQ,
                    const ec_curve_t *curve);

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    const char *op = argv[1];
    int taint = (strcmp(argv[2], "taint") == 0);

    ec_curve_t E = CURVE_E0;
    ec_curve_init(&E);
    ec_basis_t B = BASIS_EVEN;
    ec_point_t R;
    memset(&R, 0, sizeof R);

    digit_t k[NWORDS_ORDER], l[NWORDS_ORDER];
    for (int i = 0; i < NWORDS_ORDER; i++) {
        k[i] = 0x123456789abcdef1ULL ^ ((uint64_t)i * 0x1111111111111111ULL);
        l[i] = 0x0fedcba987654321ULL ^ ((uint64_t)i * 0x2222222222222222ULL);
    }

    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(k, sizeof k);
        VALGRIND_MAKE_MEM_UNDEFINED(l, sizeof l);
    }

    if (strcmp(op, "xdblmul") == 0) {
        xDBLMUL(&R, &B.P, k, &B.Q, l, &B.PmQ, &E);
    } else if (strcmp(op, "xmul") == 0) {
        xMUL(&R, &B.P, k, &E);
    } else if (strcmp(op, "ladder") == 0) {
        ec_ladder3pt(&R, k, &B.P, &B.Q, &B.PmQ, &E);
    } else {
        return 2;
    }

    VALGRIND_MAKE_MEM_DEFINED(&R, sizeof R);
    printf("RX0=0x%016llx\n", (unsigned long long)R.x.re[0]);
    return 0;
}
EOF

T1="$IMPL/sqisign2d_lvl1"
EC_INC="-I$T1/include -I$T1/src/iccs -I$T1/src/common/generic/include -I$T1/src/intbig/ref/generic/include -I$T1/src/quaternion/ref/generic/include -I$T1/src/precomp/ref/lvl1/include -I$T1/src/gf/ref/include -I$T1/src/ec/ref/include"
EC_DEFS='-DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX -DSQISIGN_VARIANT=lvl1 -DNDEBUG'
EC_SRCS="$T1/src/ec/ref/ecx/ec.c $T1/src/gf/ref/gfx/fp.c $T1/src/gf/ref/gfx/fp2.c $T1/src/gf/ref/gfx/mp.c $FP1 $T1/src/precomp/ref/lvl1/gf_constants.c $T1/src/precomp/ref/lvl1/torsion_constants.c $T1/src/precomp/ref/lvl1/endomorphism_action.c $T1/src/intbig/ref/generic/intbig.c $T1/src/common/generic/tools.c $T1/src/iccs/randombytes_iccs.c $T1/src/iccs/drng.c $T1/src/iccs/auxfunc.c"

build_ec() {
    cc=$1; out=$2
    # shellcheck disable=SC2086
    "$cc" -O2 -std=gnu99 -funroll-loops -Wno-error=incompatible-pointer-types -g -w $EC_DEFS $EC_INC "$tmp/drv_ec.c" $EC_SRCS -lgmp -o "$out" >"$out.build.log" 2>&1
}

has_gmp=0
printf '#include <gmp.h>\nint main(void){mpz_t a; mpz_init(a); mpz_clear(a); return 0;}\n' >"$tmp/gmp.c"
if gcc "$tmp/gmp.c" -lgmp -o "$tmp/gmp" >/dev/null 2>&1; then
    has_gmp=1
    build_ec gcc "$tmp/ec_gcc" & pe1=$!
    pe2=""
    if [ -n "$CLANG_BIN" ]; then
        build_ec "$CLANG_BIN" "$tmp/ec_clang" & pe2=$!
    fi
    wait "$pe1" || { cat "$tmp/ec_gcc.build.log"; bad "GCC EC build failed"; }
    if [ -n "$CLANG_BIN" ]; then
        wait "$pe2" || { cat "$tmp/ec_clang.build.log"; bad "Clang EC build failed"; }
    fi
fi

run_vg() {
    tag=$1; shift
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no --num-callers=8 \
        "$@" >"$tmp/$tag.out" 2>"$tmp/$tag.vg"
}

for lvl in lvl1 lvl2 lvl3 lvl4; do
    run_vg "sub_gcc_${lvl}_clean" "$tmp/sub_gcc_${lvl}" clean &
    run_vg "sub_gcc_${lvl}_taint" "$tmp/sub_gcc_${lvl}" taint &
    if [ -n "$CLANG_BIN" ]; then
        run_vg "sub_clang_${lvl}_taint" "$tmp/sub_clang_${lvl}" taint &
    fi
done
run_vg sub_gcc_o2_lvl1_taint "$tmp/sub_gcc_o2_lvl1" taint &
run_vg sub_gcc_fixed_lvl1_taint "$tmp/sub_gcc_fixed_lvl1" taint &
run_vg sub_gcc_shared_lvl1_taint "$tmp/sub_gcc_shared_lvl1" taint &

if [ "$has_gmp" = 1 ]; then
    run_vg ec_gcc_xdblmul_clean "$tmp/ec_gcc" xdblmul clean &
    run_vg ec_gcc_xdblmul_taint "$tmp/ec_gcc" xdblmul taint &
    run_vg ec_gcc_xmul_taint "$tmp/ec_gcc" xmul taint &
    run_vg ec_gcc_ladder_taint "$tmp/ec_gcc" ladder taint &
    if [ -n "$CLANG_BIN" ]; then
        run_vg ec_clang_xdblmul_taint "$tmp/ec_clang" xdblmul taint &
        run_vg ec_clang_xmul_taint "$tmp/ec_clang" xmul taint &
        run_vg ec_clang_ladder_taint "$tmp/ec_clang" ladder taint &
    fi
fi
wait

python3 -I -B - "$tmp" "${CLANG_BIN:+yes}" "$has_gmp" <<'PYEOF' || bad "Valgrind / objdump assertions failed"
import re, sys
from pathlib import Path

tmp = Path(sys.argv[1])
has_clang = bool(sys.argv[2])
has_gmp = sys.argv[3] == "1"

def parse_vg(name: str):
    txt = (tmp / f"{name}.vg").read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{name}: missing Valgrind ERROR SUMMARY"
    return int(m.group(1)), int(m.group(2)), txt

def parse_kv(name: str):
    txt = (tmp / f"{name}.out").read_text(encoding="utf-8").strip()
    return dict(tok.split("=", 1) for tok in txt.split() if "=" in tok)

def count_jcc_fn(dis_path: Path, fn: str) -> int:
    txt = dis_path.read_text(encoding="utf-8", errors="replace")
    m = re.search(rf"<{re.escape(fn)}>:\n(.*?)(?:\n\n|\Z)", txt, re.S)
    assert m, f"{fn} not found in {dis_path}"
    return len(re.findall(r"\t(je|jne|jz|jnz)\b", m.group(1)))

# Disassembly checks on lvl1
j_bug = count_jcc_fn(tmp / "sub_gcc_lvl1.dis", "fiat_p13178_sub")
j_fix = count_jcc_fn(tmp / "sub_gcc_fixed_lvl1.dis", "fiat_p13178_sub")
assert j_bug >= 2 and j_fix == 0, f"expected >=2 jcc in buggy fiat_p13178_sub and 0 in fixed, got {j_bug}/{j_fix}"
print(f"objdump lvl1 fiat_p13178_sub (GCC CMake Release): unpatched jcc={j_bug}, asm-barrier patched jcc={j_fix}")

# Isolated fiat_p*_sub across all 4 levels
gcc_summary = []
clang_summary = []
for lvl in ("lvl1", "lvl2", "lvl3", "lvl4"):
    ec, _, _ = parse_vg(f"sub_gcc_{lvl}_clean")
    et, ct, _ = parse_vg(f"sub_gcc_{lvl}_taint")
    assert ec == 0, f"{lvl} clean control had {ec} errors"
    assert et > 0, f"{lvl} GCC CMake Release expected >0 errors, got {et}"
    gcc_summary.append(f"{lvl}={et}({ct}ctx)")
    if has_clang:
        ce, _, _ = parse_vg(f"sub_clang_{lvl}_taint")
        assert ce == 0, f"{lvl} Clang expected 0 errors, got {ce}"
        clang_summary.append(f"{lvl}={ce}")

e_o2, _, _ = parse_vg("sub_gcc_o2_lvl1_taint")
e_fx, _, _ = parse_vg("sub_gcc_fixed_lvl1_taint")
e_sh, _, _ = parse_vg("sub_gcc_shared_lvl1_taint")
kv_ref = parse_kv("sub_gcc_lvl1_clean")
kv_fx = parse_kv("sub_gcc_fixed_lvl1_taint")
kv_sh = parse_kv("sub_gcc_shared_lvl1_taint")

assert e_o2 > 0, f"GCC static -O2 lvl1 expected >0 errors, got {e_o2}"
assert e_fx == 0, f"GCC asm-barrier patch expected 0 errors, got {e_fx}"
assert e_sh == 0, f"GCC -O2 -fPIC -shared (no -fvisibility=hidden) control expected 0 errors, got {e_sh}"
assert kv_ref["HASH"] == kv_fx["HASH"] == kv_sh["HASH"], f"output mismatch: {kv_ref} vs {kv_fx} vs {kv_sh}"

print("isolated fiat_p*_sub GCC CMake Release (-O3 -fvisibility=hidden -funroll-loops): " + ", ".join(gcc_summary) + " (all clean controls 0)")
print(f"controls lvl1: GCC static -O2={e_o2}; GCC -O2 -fPIC -shared (no -fvisibility=hidden)={e_sh}; GCC asm-barrier patch={e_fx} (OUT0={kv_fx['OUT0']}, identical)")
if has_clang:
    print("isolated fiat_p*_sub Clang CMake Release: " + ", ".join(clang_summary))

if has_gmp:
    ec_cl, _, _ = parse_vg("ec_gcc_xdblmul_clean")
    ec_d, cd, td = parse_vg("ec_gcc_xdblmul_taint")
    ec_m, cm, tm = parse_vg("ec_gcc_xmul_taint")
    ec_l, cl, tl = parse_vg("ec_gcc_ladder_taint")
    assert ec_cl == 0
    assert ec_d > 0 and ec_m > 0 and ec_l > 0
    assert "fp_13178.c" in td and "fp_13178.c" in tm and "fp_13178.c" in tl
    print(f"lvl1 EC scalar propagation GCC (-O2 -funroll-loops -DNDEBUG): clean={ec_cl}, xDBLMUL={ec_d} ({cd} ctx), xMUL={ec_m} ({cm} ctx), ec_ladder3pt={ec_l} ({cl} ctx)")
    if has_clang:
        cd_c, _, _ = parse_vg("ec_clang_xdblmul_taint")
        cm_c, _, _ = parse_vg("ec_clang_xmul_taint")
        cl_c, _, _ = parse_vg("ec_clang_ladder_taint")
        assert cd_c == 0 and cm_c == 0 and cl_c == 0
        print(f"lvl1 EC scalar propagation Clang: xDBLMUL={cd_c}, xMUL={cm_c}, ec_ladder3pt={cl_c}")
PYEOF

so_cnt=$(cat "$tmp/so_checked.txt" 2>/dev/null || echo 0)
extra=""
[ "$so_cnt" -gt 0 ] && extra="${extra}; $so_cnt prebuilt harness .so disassemblies clean"
[ -n "$CLANG_BIN" ] && extra="${extra}; Clang CMake Release lvl1..4 clean"
if [ "$has_gmp" = 1 ]; then
    if [ -n "$CLANG_BIN" ]; then
        extra="${extra}; lvl1 EC scalar propagation (xDBLMUL/xMUL/ec_ladder3pt) GCC -O2 tainted, Clang clean"
    else
        extra="${extra}; lvl1 EC scalar propagation (xDBLMUL/xMUL/ec_ladder3pt) GCC -O2 tainted"
    fi
fi
printf 'CONFIRMED %s: 4/4 trees audited; isolated fiat_p*_sub GCC CMake Release (-O3 -fPIC -fvisibility=hidden -funroll-loops) tainted across lvl1..4 (plus lvl1 objdump jcc>=2 and lvl1 static -O2); lvl1 -O2 -fPIC -shared (no -fvisibility=hidden) and lvl1 1-line asm barrier (fiat_p13178_cmovznz_u64) controls clean%s\n' "$ID" "$extra"
exit 0
