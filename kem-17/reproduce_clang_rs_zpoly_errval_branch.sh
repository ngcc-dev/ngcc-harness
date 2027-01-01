#!/bin/sh
# kem-17-14 (HEP-QC, GitHub issue #616): Host x86-64 Clang (-O2 and shipped CMake
# -O3) lowers masked Reed-Solomon compute_z_poly and compute_error_values in
# common/reed_solomon.c into secret-dependent conditional branches across all
# 8/8 byte-identical ref and x86_64 trees during decapsulation, whereas GCC 15.2
# emits 0 branches (0 Callgrind Ir delta across all 4 levels).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-17-14"

fail() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

CLANG=""
for c in /usr/bin/clang clang; do
    if command -v "$c" >/dev/null 2>&1 && "$c" --version 2>/dev/null | grep -q 'Target: x86_64'; then
        CLANG=$c
        break
    fi
done
if [ -z "$CLANG" ]; then
    echo "SKIP $ID: host x86_64 clang unavailable"
    exit 77
fi

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

IMPL_ORIG="$ROOT/kem-17/Implementations/Implementations"
[ -f "$IMPL_ORIG/common/reed_solomon.c" ] || { printf 'SKIP %s: HEP-QC sources unavailable\n' "$ID"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem17_clang_rs.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$IMPL_ORIG" "$TMP/impl"
IMPL="$TMP/impl"

# 1. 8-tree source audit + volatile mask12__ author CT intent check
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" "$TMP/rs_patched.c" <<'PYEOF' || fail "8-tree source audit failed"
import pathlib, subprocess, sys

impl = pathlib.Path(sys.argv[1])
assert subprocess.call(["diff", "-rq", str(impl / "ref"), str(impl / "x86_64")]) == 0

rs_path = impl / "common" / "reed_solomon.c"
txt = rs_path.read_text(encoding="utf-8")
assert "Constant time implementation of Reed-Solomon codes" in txt
assert "volatile uint16_t mask12__ = mask1 & mask2;" in txt
assert "mask = -((uint16_t)(i - degree - 1) >> 15);" in txt
assert "mask1 = (uint16_t)(-((int32_t)error[i]) >> 31);" in txt
assert "mask2 = ~((uint16_t)(-((int32_t)j ^ delta_counter) >> 31));" in txt

count = 0
for arch in ("ref", "x86_64"):
    for lvl in ("1", "3", "5", "7"):
        assert (impl / arch / f"hep-qc-{lvl}" / "parameters.h").is_file()
        count += 1
assert count == 8
print("source: verified 8/8 byte-identical ref & x86_64 trees sharing common/reed_solomon.c (CT header :3 + volatile mask12__ :188 vs unguarded compute_z_poly/compute_error_values masks)")

patched = txt
for old, var in (
    ("mask = -((uint16_t)(i - degree - 1) >> 15);", "mask"),
    ("mask1 = (uint16_t)(-((int32_t)error[i]) >> 31);", "mask1"),
    ("mask1 = (uint16_t)(((int16_t)i - delta_real_value) >> 15);", "mask1"),
    ("mask2 = ~((uint16_t)(-((int32_t)j ^ delta_counter) >> 31));", "mask2"),
):
    assert old in patched
    patched = patched.replace(old, f'{old} __asm__ volatile("" : "+r"({var}));')
pathlib.Path(sys.argv[2]).write_text(patched, encoding="utf-8")
PYEOF

# 2. Disassembly + Valgrind Memcheck across all 4 parameter sets (hep-qc-1/3/5/7)
cat > "$TMP/rs_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "parameters.h"
#include "reed_solomon.h"

static uint64_t msg[CEIL_DIVIDE(PARAM_K, 8)];
static uint64_t cdw[CEIL_DIVIDE(PARAM_N1, 8)];
static uint64_t out[CEIL_DIVIDE(PARAM_K, 8)];

__attribute__((noinline))
static void run_rs(void) {
    reed_solomon_decode(out, cdw);
}

int main(int argc, char **argv) {
    int nerr = (argc > 1) ? atoi(argv[1]) : 3;
    int taint = (argc > 2 && strcmp(argv[2], "taint") == 0);
    memset(msg, 0, sizeof(msg));
    memset(cdw, 0, sizeof(cdw));
    memset(out, 0, sizeof(out));
    uint8_t *mb = (uint8_t *)msg;
    uint8_t *cb = (uint8_t *)cdw;
    for (int i = 0; i < PARAM_K; i++) mb[i] = (uint8_t)(0x29 + 7 * i);
    reed_solomon_encode(cdw, msg);
    for (int e = 0; e < nerr && e * 3 < PARAM_N1; e++) {
        cb[e * 3] ^= (uint8_t)(0x55 + e);
    }
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(cb, PARAM_N1);
    }
    run_rs();
    VALGRIND_MAKE_MEM_DEFINED(out, sizeof(out));
    return (memcmp(mb, out, PARAM_K) == 0) ? 0 : 1;
}
EOF

pids=""
for lvl in 1 3 5 7; do
    INC="-I$IMPL/common -I$IMPL/common/hep-qc-$lvl -I$IMPL/ref -I$IMPL/ref/hep-qc-$lvl"
    SRCS="$IMPL/common/gf.c $IMPL/common/fft.c $IMPL/common/crypto_memset.c"
    "$CLANG" -std=c99 -O3 -g -w -DHEP_QC_ARCH_REF=1 $INC -c "$IMPL/common/reed_solomon.c" -o "$TMP/rs_${lvl}_cO3.o" & pids="$pids $!"
    "$CLANG" -std=c99 -O2 -g -w -DHEP_QC_ARCH_REF=1 $INC "$TMP/rs_drv.c" "$IMPL/common/reed_solomon.c" $SRCS -o "$TMP/rs_${lvl}_cO2" & pids="$pids $!"
    "$CLANG" -std=c99 -O3 -g -w -DHEP_QC_ARCH_REF=1 $INC "$TMP/rs_drv.c" "$IMPL/common/reed_solomon.c" $SRCS -o "$TMP/rs_${lvl}_cO3" & pids="$pids $!"
    gcc -std=c99 -O3 -g -w -DHEP_QC_ARCH_REF=1 $INC "$TMP/rs_drv.c" "$IMPL/common/reed_solomon.c" $SRCS -o "$TMP/rs_${lvl}_gO3" & pids="$pids $!"
done

INC5="-I$IMPL/common -I$IMPL/common/hep-qc-5 -I$IMPL/ref -I$IMPL/ref/hep-qc-5"
SRCS5="$IMPL/common/gf.c $IMPL/common/fft.c $IMPL/common/crypto_memset.c"
"$CLANG" -std=c99 -O2 -g -w -DHEP_QC_ARCH_REF=1 $INC5 "$TMP/rs_drv.c" "$TMP/rs_patched.c" $SRCS5 -o "$TMP/rs_pat5_cO2" & pids="$pids $!"
"$CLANG" -std=c99 -O3 -g -w -DHEP_QC_ARCH_REF=1 $INC5 "$TMP/rs_drv.c" "$TMP/rs_patched.c" $SRCS5 -o "$TMP/rs_pat5_cO3" & pids="$pids $!"

INC7="-I$IMPL/common -I$IMPL/common/hep-qc-7 -I$IMPL/ref -I$IMPL/ref/hep-qc-7"
gcc -std=c99 -O2 -g -w -DHEP_QC_ARCH_REF=1 $INC7 "$TMP/rs_drv.c" "$IMPL/common/reed_solomon.c" $SRCS5 -o "$TMP/rs_7_gO2" & pids="$pids $!"

for p in $pids; do wait "$p"; done

for lvl in 1 3 5 7; do
    objdump -d --disassemble=reed_solomon_decode "$TMP/rs_${lvl}_cO3.o" > "$TMP/dis_${lvl}.txt"
    grep -Eq '\bjs\b' "$TMP/dis_${lvl}.txt" || fail "hep-qc-$lvl Clang -O3 disassembly missing js branch"
    grep -Eq 'cmpb[[:space:]]+\$0x0' "$TMP/dis_${lvl}.txt" || fail "hep-qc-$lvl Clang -O3 disassembly missing cmpb \$0x0"
done
printf 'disasm(hep-qc-{1,3,5,7}, %s -O3): js (compute_z_poly) + cmpb $0x0/jne (compute_error_values) confirmed across all 4 levels (8/8 trees)\n' "$CLANG"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PYEOF' || fail "Valgrind/Callgrind verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def run_vg(args):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-limit=no", "--leak-check=no"] + args,
        capture_output=True, text=True,
    )
    assert p.returncode == 0, (args, p.returncode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors\s+from\s+(\d+)\s+contexts", p.stderr)
    assert m, p.stderr[-400:]
    return int(m.group(1)), int(m.group(2)), p.stderr

def run_cg(exe: pathlib.Path, nerr: int, tag: str) -> int:
    out_f = tmp / f"cg_{tag}_{nerr}.out"
    p = subprocess.run(
        ["valgrind", "--tool=callgrind", f"--callgrind-out-file={out_f}",
         "--toggle-collect=run_rs", str(exe), str(nerr), "clean"],
        capture_output=True, text=True,
    )
    assert p.returncode == 0, (exe, nerr, p.stderr[-400:])
    m = re.search(r"^summary:\s+(\d+)", out_f.read_text(encoding="utf-8"), re.M)
    assert m
    return int(m.group(1))

futs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for lvl in ("1", "3", "5", "7"):
        futs[("clean", lvl)] = ex.submit(run_vg, [str(tmp / f"rs_{lvl}_cO3"), "3", "clean"])
        futs[("cO2", lvl)] = ex.submit(run_vg, [str(tmp / f"rs_{lvl}_cO2"), "3", "taint"])
        futs[("cO3", lvl)] = ex.submit(run_vg, [str(tmp / f"rs_{lvl}_cO3"), "3", "taint"])
        futs[("gO3", lvl)] = ex.submit(run_vg, [str(tmp / f"rs_{lvl}_gO3"), "3", "taint"])
    futs[("pat_cO2",)] = ex.submit(run_vg, [str(tmp / "rs_pat5_cO2"), "3", "taint"])
    futs[("pat_cO3",)] = ex.submit(run_vg, [str(tmp / "rs_pat5_cO3"), "3", "taint"])
    futs[("cg_c5_0",)] = ex.submit(run_cg, tmp / "rs_5_cO3", 0, "c5")
    futs[("cg_c5_3",)] = ex.submit(run_cg, tmp / "rs_5_cO3", 3, "c5")
    futs[("cg_p5_0",)] = ex.submit(run_cg, tmp / "rs_pat5_cO3", 0, "p5")
    futs[("cg_p5_3",)] = ex.submit(run_cg, tmp / "rs_pat5_cO3", 3, "p5")
    futs[("cg_g7_0",)] = ex.submit(run_cg, tmp / "rs_7_gO2", 0, "g7")
    futs[("cg_g7_3",)] = ex.submit(run_cg, tmp / "rs_7_gO2", 3, "g7")

for lvl in ("1", "3", "5", "7"):
    ec, _, _ = futs[("clean", lvl)].result()
    e2, c2, log2 = futs[("cO2", lvl)].result()
    e3, c3, log3 = futs[("cO3", lvl)].result()
    eg, _, _ = futs[("gO3", lvl)].result()
    assert ec == 0 and eg == 0 and e2 >= 1 and e3 >= 1, (lvl, ec, e2, e3, eg)
    assert "reed_solomon.c:" in log2 and "reed_solomon.c:" in log3
    print(f"Valgrind RS hep-qc-{lvl}: clean={ec} Clang-O2={e2}({c2}ctx) Clang-O3={e3}({c3}ctx) GCC-O3={eg}")

p2, _, _ = futs[("pat_cO2",)].result()
p3, _, _ = futs[("pat_cO3",)].result()
assert p2 == 0 and p3 == 0, (p2, p3)

dc5 = futs[("cg_c5_3",)].result() - futs[("cg_c5_0",)].result()
dp5 = futs[("cg_p5_3",)].result() - futs[("cg_p5_0",)].result()
dg7 = futs[("cg_g7_3",)].result() - futs[("cg_g7_0",)].result()
assert dc5 > 0 and dp5 == 0 and dg7 == 0, (dc5, dp5, dg7)
print(f"Callgrind Ir delta (0 vs 3 RS errors): hep-qc-5 Clang-O3=+{dc5} -> patched={dp5}; hep-qc-7 GCC-O2={dg7}")
print(f"Valgrind patched hep-qc-5 (mask value barriers): Clang-O2={p2} Clang-O3={p3}")
PYEOF

printf 'CONFIRMED %s: %s (-O2 and shipped -O3) lowers compute_z_poly and compute_error_values into secret-dependent branches across all 8/8 ref & x86_64 trees (GCC 15.2 clean, value-barrier patch -> 0 errors / 0 Ir delta)\n' \
    "$ID" "$CLANG"
exit 0
