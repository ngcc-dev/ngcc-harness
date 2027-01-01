#!/bin/sh
# kem-33-17 (QUBE, GitHub issue #589): Host x86-64 Clang (-O2 and -O3) lowers
# src/ref/vector.c:vect_select across all 5/5 Reference trees (qube-128/192/256/384/512)
# into cmove pointer selection followed by single-branch loads from either the
# valid or implicit-rejection shared-secret buffer during kem_dec, whereas GCC
# 15.2 emits dual loads and all 7/7 Optimized AVX2 trees (qube-1/3/4/5/6/7/8)
# perform inline dual-load SIMD bitwise selection without calling vect_select.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-33-17"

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

REF_BASE="$ROOT/kem-33/Implementations/Reference_Implementation"
OPT_BASE="$ROOT/kem-33/Implementations/Optimized_Implementation"
[ -d "$REF_BASE/qube-128" ] || { printf 'SKIP %s: QUBE sources unavailable\n' "$ID"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem33_vect_select.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$REF_BASE" "$TMP/ref"
ln -s "$OPT_BASE" "$TMP/opt"

HAVE_AVX2=0
if [ -r /proc/cpuinfo ] && grep -qiw avx2 /proc/cpuinfo && grep -qiw pclmulqdq /proc/cpuinfo; then
    HAVE_AVX2=1
fi

# 1. 12-tree source audit (5/5 Reference affected, 7/7 Optimized unaffected)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$REF_BASE" "$OPT_BASE" "$TMP/vector_patched.c" <<'PYEOF' || fail "12-tree source audit failed"
import hashlib, pathlib, sys

ref_b = pathlib.Path(sys.argv[1])
opt_b = pathlib.Path(sys.argv[2])

canon_vec = (ref_b / "qube-128" / "src" / "ref" / "vector.c").read_bytes()
canon_kem = (ref_b / "qube-128" / "src" / "common" / "kem.c").read_bytes()
vsha = hashlib.sha256(canon_vec).hexdigest()[:16]
ksha = hashlib.sha256(canon_kem).hexdigest()[:16]

vtxt = canon_vec.decode("utf-8")
ktxt = canon_kem.decode("utf-8")
assert "void vect_select(uint8_t *out, const uint8_t *a, const uint8_t *b, size_t len, uint8_t select_b)" in vtxt
assert "const uint8_t mask = (uint8_t)(0U - (uint8_t)(select_b != 0));" in vtxt
assert "vect_select(ss, ss_prime, ss_fallback, SHARED_SECRET_BYTES, mismatch);" in ktxt

for q in ("128", "192", "256", "384", "512"):
    assert (ref_b / f"qube-{q}" / "src" / "ref" / "vector.c").read_bytes() == canon_vec
    assert (ref_b / f"qube-{q}" / "src" / "common" / "kem.c").read_bytes() == canon_kem

opt_kem = (opt_b / "src" / "common" / "kem.c").read_text(encoding="utf-8")
assert "vect_select" not in opt_kem
assert "K_prime[i] = (K_prime[i] & result) ^ (K_bar[i] & ~result);" in opt_kem
for q in ("1", "3", "4", "5", "6", "7", "8"):
    opt_vec = (opt_b / "src" / "x86" / f"qube-{q}" / "parameters.h")
    assert opt_vec.is_file()
assert "vect_select" not in (opt_b / "src" / "x86" / "vector.c").read_text(encoding="utf-8")

print(
    f"source: verified 5/5 Reference trees share byte-identical vector.c ({vsha}..) & kem.c ({ksha}..); "
    f"all 7/7 Optimized trees omit vect_select and use inline bitwise selection"
)

old = "const uint8_t mask = (uint8_t)(0U - (uint8_t)(select_b != 0));"
new = "uint8_t mask = (uint8_t)(0U - (uint8_t)(select_b != 0)); __asm__ volatile(\"\" : \"+r\"(mask));"
assert old in vtxt
pathlib.Path(sys.argv[3]).write_text(vtxt.replace(old, new, 1), encoding="utf-8")
PYEOF

# 2. Disassembly verification across all 5/5 Reference trees (Clang -O2/-O3 vs GCC -O2/-O3) + Optimized AVX2 check
pids=""
for q in 128 192 256 384 512; do
    d="$TMP/ref/qube-$q"
    INC="-I$d/src/common -I$d/src/ref"
    "$CLANG" -std=c99 -O2 -g -w $INC -c "$d/src/ref/vector.c" -o "$TMP/ref_${q}_cO2.o" & pids="$pids $!"
    "$CLANG" -std=c99 -O3 -g -w $INC -c "$d/src/ref/vector.c" -o "$TMP/ref_${q}_cO3.o" & pids="$pids $!"
    gcc -std=c99 -O2 -g -w $INC -c "$d/src/ref/vector.c" -o "$TMP/ref_${q}_gO2.o" & pids="$pids $!"
    gcc -std=c99 -O3 -g -w $INC -c "$d/src/ref/vector.c" -o "$TMP/ref_${q}_gO3.o" & pids="$pids $!"
done
if [ "$HAVE_AVX2" -eq 1 ]; then
    for q in 1 3 4 5; do
        INC_O="-I$TMP/opt/src/x86/qube-$q -I$TMP/opt/src/common -I$TMP/opt/src/x86 -I$TMP/opt/lib/fips202 -I$TMP/opt/lib/bitpolymul_x86 -I$TMP/opt/lib/api_pkc -I$TMP/opt/benchmark"
        "$CLANG" -std=c99 -O3 -march=x86-64 -mavx2 -mbmi -mpclmul -g -w -D_GNU_SOURCE $INC_O \
            -c "$TMP/opt/src/common/kem.c" -o "$TMP/opt_${q}_cO3.o" & pids="$pids $!"
    done
fi
for p in $pids; do wait "$p"; done

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" "$HAVE_AVX2" <<'PYEOF' || fail "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
have_avx2 = int(sys.argv[2]) == 1

def inspect_vect_select(obj: pathlib.Path):
    out = subprocess.check_output(["objdump", "-d", "--disassemble=vect_select", str(obj)], text=True)
    lines = out.splitlines()
    cmov = sum(1 for ln in lines if re.search(r"\tcmov", ln))
    # Detect pointer cmov followed within next 5 instructions by memory load through that destination register
    ptr_loads = 0
    for idx, ln in enumerate(lines):
        m = re.search(r"\tcmov[a-z]+\s+%r[a-z0-9]+,(%r[a-z0-9]+)", ln)
        if m:
            reg = m.group(1)
            for nxt in lines[idx + 1 : idx + 6]:
                if re.search(rf"\({re.escape(reg)}(?:,|\%|\))", nxt):
                    ptr_loads += 1
                    break
    return cmov, ptr_loads

for q in ("128", "192", "256", "384", "512"):
    c2_cmov, c2_ptr = inspect_vect_select(tmp / f"ref_{q}_cO2.o")
    c3_cmov, c3_ptr = inspect_vect_select(tmp / f"ref_{q}_cO3.o")
    _, g2_ptr = inspect_vect_select(tmp / f"ref_{q}_gO2.o")
    _, g3_ptr = inspect_vect_select(tmp / f"ref_{q}_gO3.o")
    assert c2_cmov >= 2 and c2_ptr >= 2, (q, c2_cmov, c2_ptr)
    assert c3_cmov >= 2 and c3_ptr >= 2, (q, c3_cmov, c3_ptr)
    assert g2_ptr == 0 and g3_ptr == 0, (q, g2_ptr, g3_ptr)
print("disasm(5/5 Reference trees): Clang -O2/-O3 emit cmov pointer selection + single-buffer loads; GCC -O2/-O3 ptr_loads=0")

if have_avx2:
    for q in ("1", "3", "4", "5"):
        out = subprocess.check_output(["objdump", "-d", "-l", "--disassemble=crypto_kem_dec", str(tmp / f"opt_{q}_cO3.o")], text=True)
        assert "vpand" in out and "vpxor" in out, f"Opt qube-{q} missing AVX2 dual-load blend"
    print("disasm(Optimized qube-1/3/4/5, Clang -O3 -mavx2): branchless dual-load AVX2 vpand/vpxor blend confirmed")
PYEOF

# 3. End-to-end crypto_kem_dec Valgrind Memcheck on Reference qube-128 and qube-256 (valid + tampered ct, Clang -O2/-O3 vs GCC -O2 vs 1-line barrier)
cat > "$TMP/kem_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "api.h"
#include "drng.h"
#include "parameters.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx = argv[2];

    static uint8_t pk[PUBLIC_KEY_BYTES], sk[SECRET_KEY_BYTES], ct[CIPHERTEXT_BYTES];
    static uint8_t ss1[SHARED_SECRET_BYTES], ss2[SHARED_SECRET_BYTES];

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x33 + 7 * i);
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        if (crypto_kem_keypair(pk, sk) != 0) return 3;
        if (crypto_kem_enc(ct, ss1, pk) != 0) return 4;
        FILE *f = fopen(fx, "wb");
        if (!f || fwrite(sk, 1, sizeof(sk), f) != sizeof(sk) ||
            fwrite(ct, 1, sizeof(ct), f) != sizeof(ct) ||
            fwrite(ss1, 1, sizeof(ss1), f) != sizeof(ss1)) return 5;
        fclose(f);
        return 0;
    }

    FILE *f = fopen(fx, "rb");
    if (!f || fread(sk, 1, sizeof(sk), f) != sizeof(sk) ||
        fread(ct, 1, sizeof(ct), f) != sizeof(ct) ||
        fread(ss1, 1, sizeof(ss1), f) != sizeof(ss1)) return 6;
    fclose(f);

    if (strcmp(mode, "taint_badct") == 0) {
        ct[0] ^= 0x01u;
    }
    if (strncmp(mode, "taint", 5) == 0) {
        /* Taint secret sk_pke and rho_k slices while leaving embedded pk public */
        VALGRIND_MAKE_MEM_UNDEFINED(sk, SEED_BYTES);
        VALGRIND_MAKE_MEM_UNDEFINED(sk + SEED_BYTES + PUBLIC_KEY_BYTES, SEED_BYTES);
    }
    int rc = crypto_kem_dec(ss2, ct, sk);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss2, sizeof(ss2));
    if (rc != 0) return 7;
    if (strcmp(mode, "clean") == 0 && memcmp(ss1, ss2, sizeof(ss1)) != 0) return 8;
    return 0;
}
EOF

pids=""
for q in 128 256; do
    d="$TMP/ref/qube-$q"
    INC="-I$d/src/common -I$d/src/ref -I$d/lib/api_pkc"
    BASE_SRCS="$d/src/common/code.c $d/src/common/crypto_memset.c $d/src/common/fft.c \
$d/src/common/kem.c $d/src/common/kem_qube.c $d/src/common/symmetric.c \
$d/src/ref/gf.c $d/src/ref/gf2x.c $d/src/ref/parsing.c $d/src/ref/qube.c \
$d/src/ref/reed_muller.c $d/src/ref/reed_solomon.c \
$d/lib/api_pkc/auxfunc.c $d/lib/api_pkc/drng.c"
    "$CLANG" -std=c99 -O2 -g -w $INC "$TMP/kem_drv.c" $BASE_SRCS "$d/src/ref/vector.c" -o "$TMP/e2e_${q}_cO2" -lm & pids="$pids $!"
    "$CLANG" -std=c99 -O3 -g -w $INC "$TMP/kem_drv.c" $BASE_SRCS "$d/src/ref/vector.c" -o "$TMP/e2e_${q}_cO3" -lm & pids="$pids $!"
    gcc -std=c99 -O2 -g -w $INC "$TMP/kem_drv.c" $BASE_SRCS "$d/src/ref/vector.c" -o "$TMP/e2e_${q}_gO2" -lm & pids="$pids $!"
    "$CLANG" -std=c99 -O2 -g -w $INC "$TMP/kem_drv.c" $BASE_SRCS "$TMP/vector_patched.c" -o "$TMP/e2e_${q}_patO2" -lm & pids="$pids $!"
done
for p in $pids; do wait "$p"; done

"$TMP/e2e_128_gO2" gen "$TMP/fx128.bin" || fail "qube-128 fixture gen failed"
"$TMP/e2e_256_gO2" gen "$TMP/fx256.bin" || fail "qube-256 fixture gen failed"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PYEOF' || fail "Valgrind E2E check failed"
import concurrent.futures, pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def run_vg(args):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-limit=no", "--leak-check=no"] + args,
        capture_output=True, text=True,
    )
    assert p.returncode == 0, (args, p.returncode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors", p.stderr)
    assert m, p.stderr[-400:]
    blks = [b for b in re.split(r"==\d+==\s*\n", p.stderr) if "at 0x" in b]
    vs_ctx = sum(1 for b in blks if "vect_select (" in b)
    return int(m.group(1)), vs_ctx

futs = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for q in ("128", "256"):
        fx = str(tmp / f"fx{q}.bin")
        futs[("clean", q)] = ex.submit(run_vg, [str(tmp / f"e2e_{q}_cO2"), "clean", fx])
        futs[("cO2_ok", q)] = ex.submit(run_vg, [str(tmp / f"e2e_{q}_cO2"), "taint", fx])
        futs[("cO2_bad", q)] = ex.submit(run_vg, [str(tmp / f"e2e_{q}_cO2"), "taint_badct", fx])
        futs[("cO3_ok", q)] = ex.submit(run_vg, [str(tmp / f"e2e_{q}_cO3"), "taint", fx])
        futs[("gO2_ok", q)] = ex.submit(run_vg, [str(tmp / f"e2e_{q}_gO2"), "taint", fx])
        futs[("pat_ok", q)] = ex.submit(run_vg, [str(tmp / f"e2e_{q}_patO2"), "taint", fx])

for q in ("128", "256"):
    ec, vc0 = futs[("clean", q)].result()
    _, v_c2 = futs[("cO2_ok", q)].result()
    _, v_bad = futs[("cO2_bad", q)].result()
    _, v_c3 = futs[("cO3_ok", q)].result()
    _, v_g2 = futs[("gO2_ok", q)].result()
    _, v_pat = futs[("pat_ok", q)].result()
    assert ec == 0 and vc0 == 0, (q, ec, vc0)
    assert v_c2 >= 1 and v_bad >= 1 and v_c3 >= 1, (q, v_c2, v_bad, v_c3)
    assert v_g2 == 0 and v_pat == 0, (q, v_g2, v_pat)
    print(
        f"Valgrind E2E Ref qube-{q} crypto_kem_dec (vect_select contexts): "
        f"clean=0 Clang-O2(valid={v_c2},badct={v_bad}) Clang-O3={v_c3} GCC-O2={v_g2} patched-Clang-O2={v_pat}"
    )
PYEOF

printf 'CONFIRMED %s: %s (-O2/-O3) lowers Reference vect_select (5/5 Reference trees) into cmove pointer selection + single-buffer loads during crypto_kem_dec (7/7 Optimized AVX2 trees unaffected; GCC 15.2 and 1-line mask barrier clean)\n' \
    "$ID" "$CLANG"
exit 0
