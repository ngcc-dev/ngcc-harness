#!/bin/sh
# sign-02-10 (BiT): AVX2 key generation (Optimized_Implementation/BiT-{128,256,512}-avx2/poly.c,
# consts.c) indexes 2-4 KiB rej_s1_vals (32/64 cache lines) and 256 B rej_s1_cnt tables
# (plus secret-dependent store offset a+ctr and tail branches) with secret-derived keygen bytes.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="sign-02-10"
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $ID: objdump unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
command -v valgrind >/dev/null 2>&1 || { echo "SKIP $ID: valgrind unavailable"; exit 77; }
printf '#include <valgrind/memcheck.h>\n' | gcc -E - >/dev/null 2>&1 || {
    echo "SKIP $ID: valgrind/memcheck.h unavailable"; exit 77;
}

if [ ! -r /proc/cpuinfo ] || ! grep -qiw avx2 /proc/cpuinfo; then
    echo "SKIP $ID: CPU lacks AVX2"
    exit 77
fi

OPT="$ROOT/sign-02/Implementations/Optimized_Implementation"
REF="$ROOT/sign-02/Implementations/Reference_Implementation"
[ -d "$OPT/BiT-128-avx2" ] || { echo "SKIP $ID: $OPT/BiT-128-avx2 not found"; exit 77; }

CLANG_BIN=""
for c in "${CLANG:-}" /usr/bin/clang clang-21 /usr/bin/clang-21 clang-22 clang; do
    if [ -n "$c" ] && command -v "$c" >/dev/null 2>&1; then
        if "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
            CLANG_BIN="$c"
            break
        fi
    fi
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign02_avx2_keygen_s1.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. Source & scope audit across sign-02 Opt, Ref, and (if present) kex-03 embedded BiT
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$ROOT" <<'PY' || bad "source audit failed"
import pathlib, sys

root = pathlib.Path(sys.argv[1])
opt = root / "sign-02" / "Implementations" / "Optimized_Implementation"
ref = root / "sign-02" / "Implementations" / "Reference_Implementation"

expected = {
    128: ("const int16_t rej_s1_vals[256][4]", 2048, 32, 603, 734, 20, 21, 42, 136),
    256: ("const int32_t rej_s1_vals[256][4]", 4096, 64, 672, 803, 22, 23, 38, 256),
    512: ("const int32_t rej_s1_vals[256][4]", 4096, 64, 949, 1080, 22, 23, 42, 512),
}

for lvl, (decl, sz, lines_cnt, cl_vals, cl_cnt, pl_vals, pl_cnt, sl_kg, buflen) in expected.items():
    d = opt / f"BiT-{lvl}-avx2"
    poly = (d / "poly.c").read_text(encoding="utf-8").splitlines()
    consts = (d / "consts.c").read_text(encoding="utf-8").splitlines()
    polyvec = (d / "polyvec.c").read_text(encoding="utf-8")
    sign = (d / "sign.c").read_text(encoding="utf-8").splitlines()
    params = (d / "params.h").read_text(encoding="utf-8")

    assert "rej_s1_vals[b]" in poly[pl_vals - 1] and "a + ctr" in poly[pl_vals - 1], (lvl, poly[pl_vals - 1])
    assert "rej_s1_cnt[b]" in poly[pl_cnt - 1], (lvl, poly[pl_cnt - 1])
    assert "if (t0 < 3 && ctr < len)" in "\n".join(poly[pl_cnt:pl_cnt + 12]), lvl
    assert decl in consts[cl_vals - 1], (lvl, consts[cl_vals - 1])
    assert "const uint8_t rej_s1_cnt[256]" in consts[cl_cnt - 1], (lvl, consts[cl_cnt - 1])
    assert "#if BIT_USE_SHAKE" in polyvec and "poly_sample_S1(" in polyvec, lvl
    assert "polyvec_sample_S1_avx(&s_0, &e, secret_seed, &nonce);" in sign[sl_kg - 1], (lvl, sign[sl_kg - 1])
    assert f"BIT_SAMPLE_S1_BUFLEN" in params and str(buflen) in params, lvl

    # Negative scope control: Reference_Implementation lacks rej_s1_vals/rej_s1_cnt
    rpoly = (ref / f"BiT-{lvl}" / "poly.c").read_text(encoding="utf-8")
    assert "rej_s1_vals" not in rpoly and "rej_s1_cnt" not in rpoly and "map_S1" in rpoly, f"ref {lvl}"

kex_note = ""
kex_sig = root / "kex-03" / "Implementations"
if (kex_sig / "Reference_Implementation" / "Common" / "primitives" / "sig").is_dir():
    for tree in ("Reference_Implementation", "Optimized_Implementation"):
        for lvl in (128, 256, 512):
            kp = kex_sig / tree / "Common" / "primitives" / "sig" / f"BiT-{lvl}" / "poly.c"
            kt = kp.read_text(encoding="utf-8")
            assert "rej_s1_vals" not in kt and "rej_s1_cnt" not in kt, (tree, lvl)
    kex_note = "; 6/6 embedded kex-03 BiT copies lack rej_s1_vals/rej_s1_cnt"

print(
    "source: 3/3 sign-02 AVX2 trees index rej_s1_vals (2048/4096/4096 B = 32/64/64 cache lines) "
    "and rej_s1_cnt (256 B) plus a+ctr and tail branches via polyvec_sample_S1_avx -> poly_sample_S1 "
    f"(default SM3 BIT_USE_SHAKE=0); 3/3 sign-02 Ref trees use scalar map_S1[4]{kex_note}"
)
PY

# 2. Disassembly matrix across GCC and Clang (-O2, shipped -O3, -Os) for poly.o
for lvl in 128 256 512; do
    D="$OPT/BiT-${lvl}-avx2"
    gcc -O2 -march=x86-64 -mavx2 -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/poly.c" -o "$tmp/poly_${lvl}_gcc_O2.o" &
    gcc -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/poly.c" -o "$tmp/poly_${lvl}_gcc_O3.o" &
    gcc -Os -march=x86-64 -mavx2 -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/poly.c" -o "$tmp/poly_${lvl}_gcc_Os.o" &
    if [ -n "$CLANG_BIN" ]; then
        "$CLANG_BIN" -O2 -march=x86-64 -mavx2 -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/poly.c" -o "$tmp/poly_${lvl}_clang_O2.o" &
        "$CLANG_BIN" -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/poly.c" -o "$tmp/poly_${lvl}_clang_O3.o" &
        "$CLANG_BIN" -Os -march=x86-64 -mavx2 -std=c99 -DASM_ALIASES -w -I"$D" -c "$D/poly.c" -o "$tmp/poly_${lvl}_clang_Os.o" &
    fi
done
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp" "$CLANG_BIN" <<'PY' || bad "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])
variants = ["gcc_O2", "gcc_O3", "gcc_Os"] + (["clang_O2", "clang_O3", "clang_Os"] if has_clang else [])

for lvl in (128, 256, 512):
    parts = []
    for v in variants:
        obj = tmp / f"poly_{lvl}_{v}.o"
        dis = subprocess.check_output(["objdump", "-dr", "--no-show-raw-insn", str(obj)], text=True)
        rv = len(re.findall(r"\brej_s1_vals\b", dis))
        rc = len(re.findall(r"\brej_s1_cnt\b", dis))
        assert rv >= 1 and rc >= 1, (lvl, v, rv, rc)
        parts.append(f"{v}={rv}/{rc}")
    print(f"disasm(BiT-{lvl}-avx2 poly.o rej_s1_vals/rej_s1_cnt): " + " ".join(parts))
PY

# 3. Dynamic Valgrind Memcheck harnesses:
#    (a) Direct polyvec_sample_S1_avx (clean vs tainted secret_seed)
#    (b) Full public-API bit_sig_keygen (tainting ONLY 2nd DRNG output secret_seed; seed_A stays defined)
cat > "$tmp/drv_direct.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "polyvec.h"

int main(int argc, char **argv) {
    int taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    uint8_t secret_seed[BIT_SEEDBYTES];
    polyvecl s;
    polyveck e;
    uint16_t nonce = 0;

    for (size_t i = 0; i < sizeof(secret_seed); i++) {
        secret_seed[i] = (uint8_t)(0x41u + i);
    }
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(secret_seed, sizeof(secret_seed));
    }

    polyvec_sample_S1_avx(&s, &e, secret_seed, &nonce);

    VALGRIND_MAKE_MEM_DEFINED(&s, sizeof(s));
    VALGRIND_MAKE_MEM_DEFINED(&e, sizeof(e));
    VALGRIND_MAKE_MEM_DEFINED(&nonce, sizeof(nonce));
    uint32_t acc = 0;
    for (int i = 0; i < BIT_L; i++)
        for (int j = 0; j < BIT_N; j++) acc = acc * 131u + (uint32_t)(s.vec[i].coeffs[j] + 2);
    for (int i = 0; i < BIT_K; i++)
        for (int j = 0; j < BIT_N; j++) acc = acc * 131u + (uint32_t)(e.vec[i].coeffs[j] + 2);
    printf("mode=%s nonce=%u acc=%08x\n", taint ? "taint" : "clean", (unsigned)nonce, acc);
    return 0;
}
EOF

cat > "$tmp/drv_keygen.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "drng.h"
#include "sign.h"

DRNG_ctx drng_algorithm;
static int g_taint = 0;
static int g_drng_call = 0;

extern int __real_get_random_number(DRNG_ctx *ctx, unsigned char *out, unsigned long long bits);
int __wrap_get_random_number(DRNG_ctx *ctx, unsigned char *out, unsigned long long bits) {
    int rc = __real_get_random_number(ctx, out, bits);
    g_drng_call++;
    /* Call 1 is public seed_A (kept defined); Call 2 is strictly secret secret_seed. */
    if (rc == 0 && g_taint && g_drng_call == 2) {
        VALGRIND_MAKE_MEM_UNDEFINED(out, (size_t)(bits / 8ULL));
    }
    return rc;
}

int main(int argc, char **argv) {
    g_taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    unsigned char drng_seed[64];
    for (size_t i = 0; i < sizeof(drng_seed); i++) drng_seed[i] = (unsigned char)(0x5Au ^ i);
    init_random_number(&drng_algorithm, drng_seed, sizeof(drng_seed));

    unsigned char *pk = (unsigned char *)calloc(BIT_PUBLICKEYBYTES + 64, 1);
    unsigned char *sk = (unsigned char *)calloc(BIT_SECRETKEYBYTES + 64, 1);
    unsigned long long pk_len = 0, sk_len = 0;
    if (!pk || !sk) return 2;

    int rc = bit_sig_keygen(pk, &pk_len, sk, &sk_len);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(pk, BIT_PUBLICKEYBYTES);
    VALGRIND_MAKE_MEM_DEFINED(sk, BIT_SECRETKEYBYTES);
    uint32_t acc = 0;
    for (size_t i = 0; i < BIT_PUBLICKEYBYTES; i++) acc = acc * 131u + pk[i];
    for (size_t i = 0; i < BIT_SECRETKEYBYTES; i++) acc = acc * 131u + sk[i];
    printf("mode=%s rc=%d calls=%d pk_len=%llu sk_len=%llu acc=%08x\n",
           g_taint ? "taint" : "clean", rc, g_drng_call, pk_len, sk_len, acc);
    free(pk);
    free(sk);
    return rc == 0 ? 0 : 3;
}
EOF

build_direct() {
    lvl="$1"; cc_bin="$2"; tag="$3"; extra_flags="$4"
    D="$OPT/BiT-${lvl}-avx2"
    EXTRA_C=""
    [ -f "$D/shim_asm.c" ] && EXTRA_C="$D/shim_asm.c"
    ASMS=""
    for s in f1600x4.S ntt.S intt.S pointwise.S; do
        obj="$tmp/asm_${lvl}_${tag}_${s%.S}.o"
        "$cc_bin" -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -DASM_ALIASES -w \
            -I"$D" -x assembler-with-cpp -c "$D/$s" -o "$obj"
        ASMS="$ASMS $obj"
    done
    "$cc_bin" -O3 -g -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -DASM_ALIASES -w \
        $extra_flags -I"$D" \
        "$tmp/drv_direct.c" "$D/polyvec.c" "$D/poly.c" "$D/sample.c" "$D/consts.c" \
        "$D/symmetric.c" "$D/auxfunc.c" "$D/fips202.c" "$D/fips202x4.c" $EXTRA_C $ASMS \
        -o "$tmp/direct_${lvl}_${tag}"
}

build_keygen() {
    lvl="$1"; cc_bin="$2"; tag="$3"
    D="$OPT/BiT-${lvl}-avx2"
    SRCS=""
    for f in "$D"/*.c; do
        bn=$(basename "$f")
        [ "$bn" = "KAT_SIG.c" ] && continue
        SRCS="$SRCS $f"
    done
    ASMS=""
    for s in f1600x4.S ntt.S intt.S pointwise.S; do
        obj="$tmp/kgasm_${lvl}_${tag}_${s%.S}.o"
        "$cc_bin" -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -DASM_ALIASES -w \
            -I"$D" -x assembler-with-cpp -c "$D/$s" -o "$obj"
        ASMS="$ASMS $obj"
    done
    "$cc_bin" -O3 -g -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -DASM_ALIASES -w \
        -I"$D" "$tmp/drv_keygen.c" $SRCS $ASMS \
        -Wl,--wrap=get_random_number -o "$tmp/keygen_${lvl}_${tag}"
}

for lvl in 128 256 512; do
    build_direct "$lvl" gcc gcc "" &
    build_keygen "$lvl" gcc gcc &
    if [ -n "$CLANG_BIN" ]; then
        build_direct "$lvl" "$CLANG_BIN" clang "" &
        build_keygen "$lvl" "$CLANG_BIN" clang &
    fi
done
build_direct 128 gcc gcc_lto "-flto" &
wait

for lvl in 128 256 512; do
    [ -x "$tmp/direct_${lvl}_gcc" ] || bad "failed to build direct_${lvl}_gcc"
    [ -x "$tmp/keygen_${lvl}_gcc" ] || bad "failed to build keygen_${lvl}_gcc"
    if [ -n "$CLANG_BIN" ]; then
        [ -x "$tmp/direct_${lvl}_clang" ] || bad "failed to build direct_${lvl}_clang"
        [ -x "$tmp/keygen_${lvl}_clang" ] || bad "failed to build keygen_${lvl}_clang"
    fi
done
[ -x "$tmp/direct_128_gcc_lto" ] || bad "failed to build direct_128_gcc_lto"

# Verify LTO binary retains both rej_s1_vals and rej_s1_cnt symbols/references
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp/direct_128_gcc_lto" <<'PY' || bad "LTO symbol check failed"
import subprocess, sys
exe = sys.argv[1]
dis = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", exe], text=True)
assert "rej_s1_vals" in dis and "rej_s1_cnt" in dis, "LTO binary missing rej_s1_* references"
print("disasm(BiT-128-avx2 GCC -O3 -flto): linked binary retains both rej_s1_vals and rej_s1_cnt indexed loads")
PY

# Run Valgrind Memcheck across all builds in parallel
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp" "$CLANG_BIN" <<'PY' || bad "Valgrind Memcheck verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
has_clang = bool(sys.argv[2])

def run_vg(exe: pathlib.Path, mode: str):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-exitcode=0", "--error-limit=no", "--leak-check=no",
         str(exe), mode],
        capture_output=True, text=True
    )
    assert p.returncode == 0, (exe.name, mode, p.returncode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors\s+from\s+(\d+)\s+contexts", p.stderr)
    assert m, (exe.name, mode, p.stderr[-400:])
    return int(m.group(1)), int(m.group(2)), p.stdout.strip(), p.stderr

futs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for lvl in (128, 256, 512):
        for comp in (["gcc", "clang"] if has_clang else ["gcc"]):
            for kind in ("direct", "keygen"):
                exe = tmp / f"{kind}_{lvl}_{comp}"
                for mode in ("clean", "taint"):
                    futs[(kind, lvl, comp, mode)] = ex.submit(run_vg, exe, mode)
    for mode in ("clean", "taint"):
        futs[("direct_lto", 128, "gcc", mode)] = ex.submit(run_vg, tmp / "direct_128_gcc_lto", mode)

min_taint = {128: 1000, 256: 2000, 512: 4000}

for lvl in (128, 256, 512):
    for kind in ("direct", "keygen"):
        parts = []
        for comp in (["gcc", "clang"] if has_clang else ["gcc"]):
            c_err, c_ctx, c_out, _ = futs[(kind, lvl, comp, "clean")].result()
            t_err, t_ctx, t_out, t_vg = futs[(kind, lvl, comp, "taint")].result()
            assert c_err == 0, (kind, lvl, comp, "clean", c_err)
            assert t_err >= min_taint[lvl], (kind, lvl, comp, "taint", t_err)
            exp_lines = ("poly.c:20", "poly.c:21") if lvl == 128 else ("poly.c:22", "poly.c:23")
            assert any(tok in t_vg for tok in exp_lines), (kind, lvl, comp, "missing rej_S1 table line")
            assert "Use of uninitialised value of size 8" in t_vg, (kind, lvl, comp, "missing indexed load/store error")
            # Confirm clean and taint produce identical deterministic outputs (same acc=)
            c_acc = re.search(r"acc=([0-9a-f]+)", c_out).group(1)
            t_acc = re.search(r"acc=([0-9a-f]+)", t_out).group(1)
            assert c_acc == t_acc, (kind, lvl, comp, c_acc, t_acc)
            if kind == "keygen":
                assert "calls=2" in c_out and "rc=0" in c_out, (lvl, comp, c_out)
            parts.append(f"{comp} clean={c_err} taint={t_err}({t_ctx}ctx)")
        print(f"memcheck(BiT-{lvl}-avx2 {kind}): " + " | ".join(parts))

c_err, _, c_out, _ = futs[("direct_lto", 128, "gcc", "clean")].result()
t_err, t_ctx, t_out, _ = futs[("direct_lto", 128, "gcc", "taint")].result()
assert c_err == 0 and t_err >= 1000, ("lto", c_err, t_err)
print(f"memcheck(BiT-128-avx2 direct GCC -O3 -flto): clean={c_err} taint={t_err}({t_ctx}ctx)")
PY

echo "CONFIRMED $ID: BiT-{128,256,512}-avx2 keygen indexes rej_s1_vals (2-4 KiB) and rej_s1_cnt (256 B) plus secret store offset a+ctr and tail branches with secret-derived bytes across GCC/Clang and -flto (clean controls = 0 errors)"
exit 0
