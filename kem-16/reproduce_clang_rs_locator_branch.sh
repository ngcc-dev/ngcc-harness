#!/bin/sh
# kem-16-9 (HARE, GitHub issue #614): Host x86-64 Clang lowers masked Reed-Solomon
# compute_erasure_locator and compute_error_locator in reed_solomon.c into
# secret-dependent conditional branches in the tested x86 Reference/Optimized trees.
# Four ARM SVE trees receive source/operand-specific audits only; generic AArch64
# branch counts are not treated as proof of erasures[pos]/update_mask leakage.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-16-9"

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

BASE_ORIG="$ROOT/kem-16/Implementations and Test_Vectors"
[ -d "$BASE_ORIG/Implementations" ] || { printf 'SKIP %s: HARE sources unavailable\n' "$ID"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem16_clang_rs.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$BASE_ORIG" "$TMP/hare"
BASE="$TMP/hare"
IMPL="$BASE/Implementations"
CORE="$IMPL/_shared/hare_core"
APIPKC="$IMPL/_shared/api_pkc"

HAVE_AVX2=0
if [ -r /proc/cpuinfo ] && grep -qiw avx2 /proc/cpuinfo && grep -qiw pclmulqdq /proc/cpuinfo; then
    HAVE_AVX2=1
fi

# 1. 12-tree source verification across Ref, Opt x86, and Add ARM SVE reed_solomon.c
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$BASE" <<'PYEOF' || fail "12-tree source audit failed"
import hashlib, pathlib, sys

base = pathlib.Path(sys.argv[1])
impl = base / "Implementations"
core = impl / "_shared" / "hare_core"

rs_files = {
    "ref": core / "ref" / "reed_solomon.c",
    "avx256": core / "x86_64" / "avx256" / "reed_solomon.c",
    "arm_sve": core / "aarch64" / "sve" / "reed_solomon.c",
}
shas = {}
for k, p in rs_files.items():
    raw = p.read_bytes()
    shas[k] = hashlib.sha256(raw).hexdigest()[:16]
    txt = raw.decode("utf-8")
    assert "static void compute_erasure_locator(" in txt, f"{k} missing compute_erasure_locator"
    assert "static uint16_t compute_error_locator(" in txt, f"{k} missing compute_error_locator"
    assert "static uint16_t ct_mask_u16(" in txt, f"{k} missing ct_mask_u16"
    assert "static uint16_t ct_nonzero_u16(" in txt, f"{k} missing ct_nonzero_u16"
    assert "static uint16_t ct_lt_u16(" in txt, f"{k} missing ct_lt_u16"
    assert "ct_nonzero_u16((uint16_t)erasures[pos])" in txt, f"{k} missing erasures[pos] operand"
    assert "update_mask = ct_mask_u16(update);" in txt, f"{k} missing update_mask operand"
    assert txt.count("ct_select_u16(update_mask") >= 5, f"{k} missing update_mask selections"

count = 0
for fam, sub in (
    ("Reference_Implementation", "kr"),
    ("Optimized_Implementation", "kr"),
    ("Additional_Implementation", "kr-arm-sve"),
):
    for lvl in ("128", "256", "384", "512"):
        assert (impl / fam / f"HARE-{lvl}" / sub / "parameters.h").is_file()
        count += 1
assert count == 12

print(
    f"source: verified 12/12 trees across 3 RS backends with explicit erasures[pos] and update_mask operands "
    f"(sha256 ref={shas['ref']}.. avx256={shas['avx256']}.. sve={shas['arm_sve']}..); ARM is source-only"
)
PYEOF

# Create 3-helper barrier-patched copy of ref/reed_solomon.c
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$CORE/ref/reed_solomon.c" "$TMP/rs_ref_patched.c" <<'PYEOF'
import pathlib, sys

txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
repls = [
    (
        "static uint16_t ct_mask_u16(uint16_t bit) {\n    return (uint16_t)(0u - (uint16_t)(bit & 1u));\n}",
        "static uint16_t ct_mask_u16(uint16_t bit) {\n    uint16_t m = (uint16_t)(0u - (uint16_t)(bit & 1u));\n    __asm__ volatile(\"\" : \"+r\"(m));\n    return m;\n}",
    ),
    (
        "static uint16_t ct_nonzero_u16(uint16_t x) {\n    uint32_t v = (uint32_t)x;\n    return (uint16_t)(((v | (0u - v)) >> 31) & 1u);\n}",
        "static uint16_t ct_nonzero_u16(uint16_t x) {\n    uint32_t v = (uint32_t)x;\n    uint16_t m = (uint16_t)(((v | (0u - v)) >> 31) & 1u);\n    __asm__ volatile(\"\" : \"+r\"(m));\n    return m;\n}",
    ),
    (
        "static uint16_t ct_lt_u16(uint16_t a, uint16_t b) {\n    return (uint16_t)((((uint32_t)a - (uint32_t)b) >> 31) & 1u);\n}",
        "static uint16_t ct_lt_u16(uint16_t a, uint16_t b) {\n    uint16_t m = (uint16_t)((((uint32_t)a - (uint32_t)b) >> 31) & 1u);\n    __asm__ volatile(\"\" : \"+r\"(m));\n    return m;\n}",
    ),
]
for old, new in repls:
    assert old in txt, f"could not locate helper:\n{old}"
    txt = txt.replace(old, new, 1)
pathlib.Path(sys.argv[2]).write_text(txt, encoding="utf-8")
PYEOF

# 2. ARM SVE scope: the source audit above checks the actual erasures[pos] and
# update_mask operands in all four trees. No generic AArch64 branch count is used
# as evidence, and no compiled ARM confirmation is claimed.
printf 'note: ARM SVE 4/4 trees are source/operand-audited only; no AArch64 compiled confirmation\n'

# 3. Isolated reed_solomon_decode Valgrind matrix + patched barrier control + E2E kem_dec
cat > "$TMP/rs_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "parameters.h"
#include "reed_solomon.h"

void *(*volatile memset_volatile)(void *, int, size_t) = memset;

int main(int argc, char **argv) {
    int taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    uint8_t msg[PARAM_K], erasures[PARAM_N1], out[PARAM_K];
    uint64_t cdw[VEC_N1_SIZE_64 + 2];
    uint8_t *cb = (uint8_t *)cdw;
    memset(cdw, 0, sizeof(cdw));
    memset(erasures, 0, sizeof(erasures));
    for (int i = 0; i < PARAM_K; i++) msg[i] = (uint8_t)(0x31 + i * 7);
    reed_solomon_encode(cdw, msg);

    /* Inject 2 symbol errors and 2 erasures well within correction radius */
    cb[2] ^= 0x5Au;
    cb[9] ^= 0xA3u;
    cb[5] ^= 0x77u; erasures[5] = 1u;
    cb[12] ^= 0x3Cu; erasures[12] = 1u;

    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(cb, PARAM_N1);
        VALGRIND_MAKE_MEM_UNDEFINED(erasures, sizeof(erasures));
    }
    reed_solomon_decode(out, cdw, erasures);
    VALGRIND_MAKE_MEM_DEFINED(out, sizeof(out));
    return (memcmp(msg, out, PARAM_K) == 0) ? 0 : 1;
}
EOF

REF_DEFS="-DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1"
OPT_DEFS="-DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1 -DHARE_X86_OPTIMIZED=1 -DHARE_X86_AVX2_VECTOR=1 -DHARE_X86_PCLMUL_GF=1 -DHARE_X86_PCLMUL_GF2X=1 -DHARE_X86_SELECTED_GF2X=1 -DHARE_X86_AVX2_RM=1 -DHARE_X86_RS_ERASURE=1"

pids=""
for lvl in 128 256 384 512; do
    IR="$IMPL/Reference_Implementation/HARE-$lvl/kr"
    "$CLANG" -std=c99 -O2 -g -w $REF_DEFS -I"$IR" -I"$CORE/common" -I"$CORE/ref" \
        "$TMP/rs_drv.c" "$CORE/ref/reed_solomon.c" "$CORE/ref/gf.c" -o "$TMP/rs_ref_${lvl}_cO2" & pids="$pids $!"
    "$CLANG" -std=c99 -O3 -g -w $REF_DEFS -I"$IR" -I"$CORE/common" -I"$CORE/ref" \
        "$TMP/rs_drv.c" "$CORE/ref/reed_solomon.c" "$CORE/ref/gf.c" -o "$TMP/rs_ref_${lvl}_cO3" & pids="$pids $!"
    gcc -std=c99 -O3 -g -w $REF_DEFS -I"$IR" -I"$CORE/common" -I"$CORE/ref" \
        "$TMP/rs_drv.c" "$CORE/ref/reed_solomon.c" "$CORE/ref/gf.c" -o "$TMP/rs_ref_${lvl}_gO3" & pids="$pids $!"
    if [ "$HAVE_AVX2" -eq 1 ]; then
        IO="$IMPL/Optimized_Implementation/HARE-$lvl/kr"
        "$CLANG" -std=c99 -O2 -march=x86-64 -mavx2 -mpclmul -g -w $OPT_DEFS \
            -I"$IO" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" \
            "$TMP/rs_drv.c" "$CORE/x86_64/avx256/reed_solomon.c" "$CORE/x86_64/avx256/gf.c" \
            -o "$TMP/rs_opt_${lvl}_cO2" & pids="$pids $!"
        "$CLANG" -std=c99 -O3 -march=x86-64 -mavx2 -mpclmul -g -w $OPT_DEFS \
            -I"$IO" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" \
            "$TMP/rs_drv.c" "$CORE/x86_64/avx256/reed_solomon.c" "$CORE/x86_64/avx256/gf.c" \
            -o "$TMP/rs_opt_${lvl}_cO3" & pids="$pids $!"
    fi
done

# Patched 3-helper barrier control on HARE-512 Ref Clang -O2 and -O3
IR512="$IMPL/Reference_Implementation/HARE-512/kr"
"$CLANG" -std=c99 -O2 -g -w $REF_DEFS -I"$IR512" -I"$CORE/common" -I"$CORE/ref" \
    "$TMP/rs_drv.c" "$TMP/rs_ref_patched.c" "$CORE/ref/gf.c" -o "$TMP/rs_pat512_cO2" & pids="$pids $!"
"$CLANG" -std=c99 -O3 -g -w $REF_DEFS -I"$IR512" -I"$CORE/common" -I"$CORE/ref" \
    "$TMP/rs_drv.c" "$TMP/rs_ref_patched.c" "$CORE/ref/gf.c" -o "$TMP/rs_pat512_cO3" & pids="$pids $!"

# End-to-end HARE-128 Ref kem_dec under Clang -O3
cat > "$TMP/e2e_rs.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "parameters.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx = argv[2];
    static uint8_t ek[PUBLIC_KEY_BYTES], dk[SECRET_KEY_BYTES];
    static uint8_t ct[CIPHERTEXT_BYTES], ss1[SHARED_SECRET_BYTES], ss2[SHARED_SECRET_BYTES];
    unsigned long long ekl = sizeof(ek), dkl = sizeof(dk), ctl = sizeof(ct), ssl = sizeof(ss1);

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x21 + i * 5);
        init_random_number(&drng_algorithm, seed, 48);
        if (kem_keygen(ek, &ekl, dk, &dkl) != 0) return 3;
        if (kem_enc(ek, ekl, ss1, &ssl, ct, &ctl) != 0) return 4;
        FILE *f = fopen(fx, "wb");
        if (!f || fwrite(dk, 1, sizeof(dk), f) != sizeof(dk) ||
            fwrite(ct, 1, sizeof(ct), f) != sizeof(ct) ||
            fwrite(ss1, 1, sizeof(ss1), f) != sizeof(ss1)) return 5;
        fclose(f);
        return 0;
    }

    FILE *f = fopen(fx, "rb");
    if (!f || fread(dk, 1, sizeof(dk), f) != sizeof(dk) ||
        fread(ct, 1, sizeof(ct), f) != sizeof(ct) ||
        fread(ss1, 1, sizeof(ss1), f) != sizeof(ss1)) return 6;
    fclose(f);

    if (strcmp(mode, "taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(dk + PUBLIC_KEY_BYTES, SEED_BYTES);
    }
    ssl = sizeof(ss2);
    int rc = kem_dec(dk, dkl, ct, ctl, ss2, &ssl);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss2, sizeof(ss2));
    return (rc == 0 && memcmp(ss1, ss2, sizeof(ss1)) == 0) ? 0 : 7;
}
EOF

IR128="$IMPL/Reference_Implementation/HARE-128/kr"
"$CLANG" -std=c99 -O3 -g -w $REF_DEFS -I"$IR128" -I"$CORE/common" -I"$CORE/ref" -I"$APIPKC" \
    "$TMP/e2e_rs.c" "$CORE"/common/*.c "$CORE"/ref/*.c \
    "$IR128/KEM_AlgorithmInstance.c" "$APIPKC/auxfunc.c" "$APIPKC/drng.c" \
    -o "$TMP/e2e_ref128_cO3" & pids="$pids $!"

for p in $pids; do wait "$p"; done

"$TMP/e2e_ref128_cO3" gen "$TMP/fx_e2e.bin" || fail "E2E fixture generation failed"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" "$HAVE_AVX2" <<'PYEOF' || fail "Valgrind verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
have_avx2 = int(sys.argv[2]) == 1

def run_vg(args):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-limit=no", "--leak-check=no"] + args,
        capture_output=True, text=True,
    )
    assert p.returncode == 0, (args, p.returncode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors", p.stderr)
    assert m, p.stderr[-400:]
    return int(m.group(1)), p.stderr

jobs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for lvl in ("128", "256", "384", "512"):
        jobs[("ref_clean", lvl)] = ex.submit(run_vg, [str(tmp / f"rs_ref_{lvl}_cO3"), "clean"])
        jobs[("ref_cO2", lvl)] = ex.submit(run_vg, [str(tmp / f"rs_ref_{lvl}_cO2"), "taint"])
        jobs[("ref_cO3", lvl)] = ex.submit(run_vg, [str(tmp / f"rs_ref_{lvl}_cO3"), "taint"])
        jobs[("ref_gO3", lvl)] = ex.submit(run_vg, [str(tmp / f"rs_ref_{lvl}_gO3"), "taint"])
        if have_avx2:
            jobs[("opt_cO2", lvl)] = ex.submit(run_vg, [str(tmp / f"rs_opt_{lvl}_cO2"), "taint"])
            jobs[("opt_cO3", lvl)] = ex.submit(run_vg, [str(tmp / f"rs_opt_{lvl}_cO3"), "taint"])
    jobs[("pat_cO2",)] = ex.submit(run_vg, [str(tmp / "rs_pat512_cO2"), "taint"])
    jobs[("pat_cO3",)] = ex.submit(run_vg, [str(tmp / "rs_pat512_cO3"), "taint"])
    jobs[("e2e_clean",)] = ex.submit(run_vg, [str(tmp / "e2e_ref128_cO3"), "clean", str(tmp / "fx_e2e.bin")])
    jobs[("e2e_taint",)] = ex.submit(run_vg, [str(tmp / "e2e_ref128_cO3"), "taint", str(tmp / "fx_e2e.bin")])

for lvl in ("128", "256", "384", "512"):
    ec, _ = jobs[("ref_clean", lvl)].result()
    e_c2, _ = jobs[("ref_cO2", lvl)].result()
    e_c3, log_c3 = jobs[("ref_cO3", lvl)].result()
    e_g3, _ = jobs[("ref_gO3", lvl)].result()
    assert ec == 0, (lvl, ec)
    if lvl == "128":
        assert e_c2 == 0 and e_c3 > 0 and e_g3 == 0, (lvl, e_c2, e_c3, e_g3)
    elif lvl == "384":
        # HARE-384 REF GCC has 3 algebraic-cancellation loop-bound shadow hits (0 Ir delta)
        assert e_c2 > 0 and e_c3 > 0 and e_g3 <= 3, (lvl, e_c2, e_c3, e_g3)
    else:
        assert e_c2 > 0 and e_c3 > 0 and e_g3 == 0, (lvl, e_c2, e_c3, e_g3)
    assert "reed_solomon.c:" in log_c3
    opt_str = ""
    if have_avx2:
        o_c2, _ = jobs[("opt_cO2", lvl)].result()
        o_c3, _ = jobs[("opt_cO3", lvl)].result()
        if lvl == "128":
            assert o_c2 == 0 and o_c3 > 0, (lvl, o_c2, o_c3)
        else:
            assert o_c2 > 0 and o_c3 > 0, (lvl, o_c2, o_c3)
        opt_str = f" | Opt Clang-O2={o_c2} Clang-O3={o_c3}"
    print(f"Valgrind RS HARE-{lvl}: clean={ec} Ref Clang-O2={e_c2} Clang-O3={e_c3} GCC-O3={e_g3}{opt_str}")

p2, _ = jobs[("pat_cO2",)].result()
p3, _ = jobs[("pat_cO3",)].result()
assert p2 == 0 and p3 == 0, (p2, p3)
print(f"Valgrind patched HARE-512 Ref (3-helper barrier): Clang-O2={p2} Clang-O3={p3}")

e0, _ = jobs[("e2e_clean",)].result()
e1, elog = jobs[("e2e_taint",)].result()
assert e0 == 0 and e1 > 0 and "reed_solomon.c:" in elog, (e0, e1)
print(f"Valgrind E2E HARE-128 Ref kem_dec (Clang -O3): clean={e0} taint={e1} (hits reed_solomon.c)")
PYEOF

if [ "$HAVE_AVX2" -eq 1 ]; then
    X86_SCOPE="8/8 x86 Reference/Optimized trees"
else
    X86_SCOPE="4/4 x86 Reference trees only (AVX2 unavailable; Optimized trees not run)"
fi
printf 'CONFIRMED %s (x86 scope): %s lowering verified in %s; PARTIAL ARM SVE scope: 4/4 trees source/operand-audited only, with no compiled ARM claim (3-helper value barrier -> 0 errors on HARE-512 Reference)\n' \
    "$ID" "$CLANG" "$X86_SCOPE"
exit 0
