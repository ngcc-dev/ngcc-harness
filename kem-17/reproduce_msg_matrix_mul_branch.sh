#!/bin/sh
# kem-17-5 follow-up (HEP-QC, GitHub issue #610): msg_matrix_mul() in
# common/code.c:201-215 (called at {ref,x86_64}/PKE_HEP_QC.c:220 inside
# hep_qc_pke_decrypt during kem_dec) branches on every decrypted intermediate
# bit mt (vect_get_bit(m, row) at :207) and every entry of secret t_inverse
# (t_inverse[row][col] & 1u at :209) across all 8/8 byte-identical ref and
# x86_64 trees (hep-qc-{1,3,5,7}).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-17-5"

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

for tool in gcc cmp objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

IMPL_ORIG="$ROOT/kem-17/Implementations/Implementations"
[ -f "$IMPL_ORIG/common/code.c" ] || { printf 'SKIP %s: HEP-QC sources unavailable\n' "$ID"; exit 77; }

if [ -f "$ROOT/kem-17/Implementations/Lib/auxfunc/auxfunc.c" ] &&
   [ -f "$ROOT/kem-17/Implementations/Lib/drng/drng.c" ]; then
    AUX_ORIG="$ROOT/kem-17/Implementations/Lib/auxfunc"
    DRNG_ORIG="$ROOT/kem-17/Implementations/Lib/drng"
elif [ -f "$ROOT/api/auxfunc.c" ] && [ -f "$ROOT/api/drng.c" ]; then
    AUX_ORIG="$ROOT/api"
    DRNG_ORIG="$ROOT/api"
else
    fail "auxfunc.c/drng.c not found"
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem17_msg_matmul.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$IMPL_ORIG" "$TMP/impl"
ln -s "$AUX_ORIG" "$TMP/aux"
ln -s "$DRNG_ORIG" "$TMP/drng"
IMPL="$TMP/impl"

# 1. 8-tree source verification (ref and x86_64 byte-identical across hep-qc-{1,3,5,7})
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PYEOF' || fail "8-tree source audit failed"
import pathlib, re, subprocess, sys

impl = pathlib.Path(sys.argv[1])
diff_rc = subprocess.call(["diff", "-rq", str(impl / "ref"), str(impl / "x86_64")])
assert diff_rc == 0, "ref/ and x86_64/ unexpectedly differ"

lines = (impl / "common" / "code.c").read_text(encoding="utf-8").splitlines()
assert "void msg_matrix_mul(" in lines[200], lines[200]
assert "if (vect_get_bit(m, row))" in lines[206], lines[206]
assert "if (t_inverse[row][col] & 1u)" in lines[208], lines[208]

pke = (impl / "ref" / "PKE_HEP_QC.c").read_text(encoding="utf-8").splitlines()
assert "msg_matrix_mul(m, mt, t_inverse);" in pke[219], pke[219]

expected = {"1": 128, "3": 192, "5": 256, "7": 512}
for lvl, mbit in expected.items():
    for arch in ("ref", "x86_64"):
        ptxt = (impl / arch / f"hep-qc-{lvl}" / "parameters.h").read_text(encoding="utf-8")
        got = int(re.search(r"#define\s+MSG_BIT\s+(\d+)", ptxt).group(1))
        assert got == mbit, (arch, lvl, got, mbit)

print("source: verified 8/8 byte-identical ref & x86_64 trees calling common/code.c:201-215 (msg_matrix_mul) at PKE_HEP_QC.c:220")
PYEOF

# Create 10-line branchless masked copy of msg_matrix_mul in $TMP/code_patched.c
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL/common/code.c" "$TMP/code_patched.c" <<'PYEOF'
import pathlib, sys

src = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
idx = src.index("void msg_matrix_mul(")
patched_fn = """void msg_matrix_mul(uint64_t *em, const uint64_t *m, uint8_t t_inverse[MSG_BIT][MSG_BIT]) {
    const size_t msg_words = CEIL_DIVIDE(PARAM_K, 8);
    memset(em, 0, msg_words * sizeof(uint64_t));
    for (size_t row = 0; row < MSG_BIT; ++row) {
        uint64_t rmask = 0ULL - (uint64_t)(vect_get_bit(m, row) & 1u);
        __asm__ volatile("" : "+r"(rmask));
        for (size_t col = 0; col < MSG_BIT; ++col) {
            uint64_t cmask = 0ULL - (uint64_t)(t_inverse[row][col] & 1u);
            __asm__ volatile("" : "+r"(cmask));
            em[col >> 6] ^= (1ULL << (col & 63u)) & rmask & cmask;
        }
    }
}
"""
pathlib.Path(sys.argv[2]).write_text(src[:idx] + patched_fn, encoding="utf-8")
PYEOF

# 2. Disassembly check on hep-qc-1 under gcc and host x86-64 clang (-O2 and -O3)
INC1="-I$IMPL/common -I$IMPL/common/hep-qc-1 -I$IMPL/ref -I$IMPL/ref/hep-qc-1 -I$TMP/aux -I$TMP/drng"
for cc_spec in "gcc:gcc" "clang:$CLANG"; do
    tag=${cc_spec%%:*}; bin=${cc_spec#*:}
    for opt in O2 O3; do
        "$bin" -std=c99 -"$opt" -DHEP_QC_ARCH_REF=1 -w $INC1 -c "$IMPL/common/code.c" -o "$TMP/code_${tag}_${opt}.o"
        objdump -d "$TMP/code_${tag}_${opt}.o" | awk '/<msg_matrix_mul>:/,/^$/' > "$TMP/dis_${tag}_${opt}.txt"
        jcc=$(grep -Ec '\b(je|jne|jz|jnz|jb|jae)\b' "$TMP/dis_${tag}_${opt}.txt" || true)
        [ "$jcc" -ge 3 ] || fail "$tag -$opt msg_matrix_mul expected >=3 branches, got $jcc"
    done
done
printf 'disasm(hep-qc-1 msg_matrix_mul): nested conditional branches confirmed under gcc -O2/-O3 and %s -O2/-O3\n' "$CLANG"

# 3. Isolated Valgrind Memcheck + rdtsc cycle ratio across all 4 levels (hep-qc-1/3/5/7)
cat > "$TMP/mm_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "code.h"
#include "parameters.h"

static inline uint64_t rdtsc_now(void) {
    unsigned hi, lo;
    __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "taint";
    static uint8_t t_inv[MSG_BIT][MSG_BIT];
    uint64_t m[CEIL_DIVIDE(PARAM_K, 8)];
    uint64_t out[CEIL_DIVIDE(PARAM_K, 8)];

    for (size_t r = 0; r < MSG_BIT; r++) {
        for (size_t c = 0; c < MSG_BIT; c++) {
            t_inv[r][c] = (uint8_t)(((r * 17u + c * 31u + 3u) >> 1) & 1u);
        }
    }

    if (strcmp(mode, "bench") == 0) {
        const int iters = 2000;
        memset(m, 0x00, sizeof(m));
        for (int i = 0; i < 100; i++) msg_matrix_mul(out, m, t_inv);
        uint64_t t0 = rdtsc_now();
        for (int i = 0; i < iters; i++) {
            msg_matrix_mul(out, m, t_inv);
            __asm__ volatile("" :: "r"(out), "r"(m) : "memory");
        }
        uint64_t c0 = rdtsc_now() - t0;

        memset(m, 0xFF, sizeof(m));
        for (int i = 0; i < 100; i++) msg_matrix_mul(out, m, t_inv);
        t0 = rdtsc_now();
        for (int i = 0; i < iters; i++) {
            msg_matrix_mul(out, m, t_inv);
            __asm__ volatile("" :: "r"(out), "r"(m) : "memory");
        }
        uint64_t c1 = rdtsc_now() - t0;
        double cyc0 = (double)c0 / iters, cyc1 = (double)c1 / iters;
        printf("BENCH cyc0=%.1f cyc1=%.1f ratio=%.2f out0=%016llx\n",
               cyc0, cyc1, (cyc0 > 0.0 ? cyc1 / cyc0 : 0.0), (unsigned long long)out[0]);
        return 0;
    }

    memset(m, 0x55, sizeof(m));
    if (strcmp(mode, "taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(m, sizeof(m));
        VALGRIND_MAKE_MEM_UNDEFINED(t_inv, sizeof(t_inv));
    }
    msg_matrix_mul(out, m, t_inv);
    VALGRIND_MAKE_MEM_DEFINED(out, sizeof(out));
    uint64_t h = 0;
    for (size_t i = 0; i < CEIL_DIVIDE(PARAM_K, 8); i++) h = (h * 1315423911ULL) ^ out[i];
    printf("HASH=%016llx\n", (unsigned long long)h);
    return 0;
}
EOF

COMMON_NO_CODE="$IMPL/common/crypto_memset.c $IMPL/common/fft.c $IMPL/common/gf.c \
$IMPL/common/gf2x.c $IMPL/common/parsing.c $IMPL/common/reed_muller.c \
$IMPL/common/reed_solomon.c $IMPL/common/symmetric.c $IMPL/common/vector.c \
$TMP/aux/auxfunc.c $TMP/drng/drng.c"

pids=""
for lvl in 1 3 5 7; do
    INC="-I$IMPL/common -I$IMPL/common/hep-qc-$lvl -I$IMPL/ref -I$IMPL/ref/hep-qc-$lvl -I$TMP/aux -I$TMP/drng"
    gcc -std=c99 -O3 -g -w -DHEP_QC_ARCH_REF=1 $INC \
        "$TMP/mm_drv.c" "$IMPL/common/code.c" $COMMON_NO_CODE -o "$TMP/mm_g_${lvl}" & pids="$pids $!"
    "$CLANG" -std=c99 -O3 -g -w -DHEP_QC_ARCH_REF=1 $INC \
        "$TMP/mm_drv.c" "$IMPL/common/code.c" $COMMON_NO_CODE -o "$TMP/mm_c_${lvl}" & pids="$pids $!"
    "$CLANG" -std=c99 -O3 -g -w -DHEP_QC_ARCH_REF=1 $INC \
        "$TMP/mm_drv.c" "$TMP/code_patched.c" $COMMON_NO_CODE -o "$TMP/mm_p_${lvl}" & pids="$pids $!"
done

# End-to-end hep-qc-1 hep_qc_pke_decrypt Callgrind Ir delta inside msg_matrix_mul
# (demonstrates live msg_matrix_mul instruction-count variation on valid ciphertexts
# without artificial taint; unpatched vs patched control)
cat > "$TMP/e2e_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "PKE_HEP_QC.h"
#include "drng.h"
#include "parameters.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx = argv[2];
    static uint8_t ek[PUBLIC_KEY_BYTES], dk[SEED_BYTES];
    static ciphertext_pke_t ct0, ct1;
    uint64_t m0[CEIL_DIVIDE(PARAM_K, 8)] = {0}, m1[CEIL_DIVIDE(PARAM_K, 8)] = {0};
    uint64_t m_dec[CEIL_DIVIDE(PARAM_K, 8)] = {0};
    memset(m0, 0x00, PARAM_K);
    memset(m1, 0xFF, PARAM_K);

    if (strcmp(mode, "gen") == 0) {
        uint8_t seed[SEED_BYTES], theta0[SEED_BYTES], theta1[SEED_BYTES];
        for (size_t i = 0; i < SEED_BYTES; i++) {
            seed[i] = (uint8_t)(0x37 + i * 5);
            theta0[i] = (uint8_t)(0xA1 ^ (i * 11));
            theta1[i] = (uint8_t)(0x5C ^ (i * 13));
        }
        hep_qc_pke_keygen(ek, dk, seed);
        hep_qc_pke_encrypt(&ct0, ek, m0, theta0);
        hep_qc_pke_encrypt(&ct1, ek, m1, theta1);
        FILE *f = fopen(fx, "wb");
        if (!f || fwrite(dk, 1, sizeof(dk), f) != sizeof(dk) ||
            fwrite(&ct0, 1, sizeof(ct0), f) != sizeof(ct0) ||
            fwrite(&ct1, 1, sizeof(ct1), f) != sizeof(ct1)) return 3;
        fclose(f);
        return 0;
    }

    FILE *f = fopen(fx, "rb");
    if (!f || fread(dk, 1, sizeof(dk), f) != sizeof(dk) ||
        fread(&ct0, 1, sizeof(ct0), f) != sizeof(ct0) ||
        fread(&ct1, 1, sizeof(ct1), f) != sizeof(ct1)) return 4;
    fclose(f);

    if (strcmp(mode, "hw0") == 0) {
        hep_qc_pke_decrypt(m_dec, dk, &ct0);
        return (memcmp(m_dec, m0, PARAM_K) == 0) ? 0 : 5;
    }
    hep_qc_pke_decrypt(m_dec, dk, &ct1);
    return (memcmp(m_dec, m1, PARAM_K) == 0) ? 0 : 6;
}
EOF

gcc -std=c99 -O3 -g -w -DHEP_QC_ARCH_REF=1 $INC1 \
    "$TMP/e2e_drv.c" "$IMPL/ref/PKE_HEP_QC.c" \
    "$IMPL/common/code.c" $COMMON_NO_CODE -o "$TMP/e2e_unp" & pids="$pids $!"
gcc -std=c99 -O3 -g -w -DHEP_QC_ARCH_REF=1 $INC1 \
    "$TMP/e2e_drv.c" "$IMPL/ref/PKE_HEP_QC.c" \
    "$TMP/code_patched.c" $COMMON_NO_CODE -o "$TMP/e2e_pat" & pids="$pids $!"
for p in $pids; do wait "$p"; done

"$TMP/e2e_unp" gen "$TMP/fx1.bin" || fail "hep-qc-1 fixture gen failed"

# Quick rdtsc cycle ratio check on hep-qc-1 (unpatched vs patched)
b_unp=$("$TMP/mm_c_1" bench)
b_pat=$("$TMP/mm_p_1" bench)
printf 'timing(hep-qc-1 isolated msg_matrix_mul, %s -O3): unpatched=[%s] patched=[%s]\n' "$CLANG" "$b_unp" "$b_pat"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" "$b_unp" "$b_pat" <<'PYEOF' || fail "Valgrind/timing verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
r_unp = float(re.search(r"ratio=([0-9.]+)", sys.argv[2]).group(1))
r_pat = float(re.search(r"ratio=([0-9.]+)", sys.argv[3]).group(1))
assert r_unp > 15.0 and 0.70 <= r_pat <= 1.35, (r_unp, r_pat)

def run_vg(args):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-limit=no", "--leak-check=no"] + args,
        capture_output=True, text=True,
    )
    assert p.returncode == 0, (args, p.returncode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors\s+from\s+(\d+)\s+contexts", p.stderr)
    assert m, p.stderr[-400:]
    return int(m.group(1)), int(m.group(2)), p.stdout.strip(), p.stderr

def run_cg_mm(exe: pathlib.Path, mode: str, tag: str) -> int:
    out_f = tmp / f"cg_{tag}_{mode}.out"
    p = subprocess.run(
        ["valgrind", "--tool=callgrind", f"--callgrind-out-file={out_f}",
         "--toggle-collect=msg_matrix_mul", str(exe), mode, str(tmp / "fx1.bin")],
        capture_output=True, text=True,
    )
    assert p.returncode == 0, (exe, mode, p.stderr[-400:])
    m = re.search(r"^summary:\s+(\d+)", out_f.read_text(encoding="utf-8"), re.M)
    assert m
    return int(m.group(1))

expected = {"1": 8320, "3": 18624, "5": 33024, "7": 131584}
futs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for lvl in expected:
        futs[("clean", lvl)] = ex.submit(run_vg, [str(tmp / f"mm_c_{lvl}"), "clean"])
        futs[("gcc", lvl)] = ex.submit(run_vg, [str(tmp / f"mm_g_{lvl}"), "taint"])
        futs[("clang", lvl)] = ex.submit(run_vg, [str(tmp / f"mm_c_{lvl}"), "taint"])
        futs[("pat", lvl)] = ex.submit(run_vg, [str(tmp / f"mm_p_{lvl}"), "taint"])
    futs[("cg_u0",)] = ex.submit(run_cg_mm, tmp / "e2e_unp", "hw0", "u")
    futs[("cg_u1",)] = ex.submit(run_cg_mm, tmp / "e2e_unp", "hw1", "u")
    futs[("cg_p0",)] = ex.submit(run_cg_mm, tmp / "e2e_pat", "hw0", "p")
    futs[("cg_p1",)] = ex.submit(run_cg_mm, tmp / "e2e_pat", "hw1", "p")

for lvl, exp_err in expected.items():
    ec, _, h0, _ = futs[("clean", lvl)].result()
    eg, cg, hg, log_g = futs[("gcc", lvl)].result()
    ecl, ccl, hcl, log_cl = futs[("clang", lvl)].result()
    ep, cp, hp, _ = futs[("pat", lvl)].result()
    assert ec == 0 and ep == 0, (lvl, ec, ep)
    assert eg == exp_err and ecl == exp_err, (lvl, eg, ecl, exp_err)
    assert h0 == hg == hcl == hp, (lvl, h0, hg, hcl, hp)
    assert "code.c:207" in log_g and "code.c:209" in log_g
    assert "code.c:207" in log_cl and "code.c:209" in log_cl
    print(f"Valgrind isolated hep-qc-{lvl}: clean={ec} gcc-O3={eg}({cg}ctx) clang-O3={ecl}({ccl}ctx) patched-O3={ep} ({h0})")

u0, u1 = futs[("cg_u0",)].result(), futs[("cg_u1",)].result()
p0, p1 = futs[("cg_p0",)].result(), futs[("cg_p1",)].result()
assert u0 != u1 and abs(u1 - u0) > 1000 and p0 == p1, (u0, u1, p0, p1)
print(f"Callgrind E2E hep-qc-1 hep_qc_pke_decrypt (msg_matrix_mul Ir, HW=0 vs HW=128): unpatched={u0} vs {u1} (delta={u1-u0:+d}) -> patched={p0} vs {p1} (delta=0)")
PYEOF

printf 'CONFIRMED %s: msg_matrix_mul (common/code.c:201-215 via PKE_HEP_QC.c:220 across 8/8 ref & x86_64 trees) branches on mt and t_inverse (Valgrind 8320/18624/33024/131584 -> 0 patched; E2E hep_qc_pke_decrypt Callgrind Ir delta -> 0 patched)\n' "$ID"
exit 0
