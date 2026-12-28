#!/bin/sh
# sign-33-14 (GitHub #486): Optimized VDOO key generation indexes the 8-KiB
# __gf256_mul table (>= 128 64-byte cache lines, alignment-dependent since
# aligned(32); 512 B >= 8 lines via __gf16_mul alias at vdoo_128) with secret
# T and F o T entries at blas_avx2.h:120,170 across all 3 Optimized trees
# (vdoo_128, vdoo_256, vdoo_512), contradicting sign-33-spec.pdf §7.1
# (physical p. 21). Corrects blas_sse.h as uncalled in shipped AVX2 builds.
#
# Checks:
#   1. Source audit across all 6 VDOO trees (3 Optimized + 3 Reference).
#   2. Object symbol size (__gf256_mul = 0x2000 = 8,192 B, >= 128 cache lines)
#      and parallel_matrix_op.o relocations at shipped CMake flags ($CC, plus
#      native host AVX2 Clang when available), plus $CC -flto symbol check.
#   3. Isolated Valgrind Memcheck taint across all 3 Optimized levels
#      (vdoo_128, vdoo_256, vdoo_512; $CC and optional Clang -O3 -mavx2) vs
#      Reference vdoo_128/vdoo_256 controls ($CC -O2, blas_u32.h -> 0 errors).
#   4. End-to-end public-API sig_keygen (vdoo_128, $CC, wrapped get_randombytes):
#      Opt clean=0 and Ref clean=0; tainted Opt has 1,975,540 excess Memcheck
#      errors over Ref (Opt hits blas_avx2.h:120 via vdoo_keypair.c:304,306,322;
#      Ref has 0 blas_avx2.h hits).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-33-14
CC=${CC:-gcc}

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

for t in "$CC" valgrind nm objdump python3 grep awk; do
    command -v "$t" >/dev/null 2>&1 || { printf 'SKIP %s: %s not found\n' "$ID" "$t"; exit 77; }
done
printf '#include <valgrind/memcheck.h>\nint main(void){return 0;}\n' \
    | "$CC" -x c - -c -o /dev/null >/dev/null 2>&1 \
    || { printf 'SKIP %s: <valgrind/memcheck.h> unavailable\n' "$ID"; exit 77; }
printf 'int main(void){return 0;}\n' | "$CC" -x c -mavx2 -c -o /dev/null - >/dev/null 2>&1 \
    || { printf 'SKIP %s: %s lacks -mavx2\n' "$ID" "$CC"; exit 77; }

IMPL="$ROOT/sign-33/Implementation"
OPT_ROOT="$IMPL/Optimzed_Implementation"
REF_ROOT="$IMPL/Reference_Implementation"

# 1. Source audit across all 6 VDOO trees
python3 -B - "$OPT_ROOT" "$REF_ROOT" <<'PY' || bad "source audit failed"
import hashlib, pathlib, sys

opt_root = pathlib.Path(sys.argv[1])
ref_root = pathlib.Path(sys.argv[2])
lvls = ("vdoo_128", "vdoo_256", "vdoo_512")
opt_files = ("blas.h", "blas_avx2.h", "blas_sse.h", "gf16.c", "parallel_matrix_op.c", "vdoo_keypair.c")
hashes = {fn: set() for fn in opt_files}

for lvl in lvls:
    od = opt_root / lvl
    rd = ref_root / lvl
    for fn in opt_files:
        hashes[fn].add(hashlib.sha256((od / fn).read_bytes()).hexdigest())

    bh = (od / "blas.h").read_text(encoding="utf-8").splitlines()
    ba = (od / "blas_avx2.h").read_text(encoding="utf-8").splitlines()
    bs = (od / "blas_sse.h").read_text(encoding="utf-8").splitlines()
    g16 = (od / "gf16.c").read_text(encoding="utf-8")
    vk = (od / "vdoo_keypair.c").read_text(encoding="utf-8").splitlines()

    assert '#include "blas_avx2.h"' in bh[14]
    assert "#define gf16v_madd         gf16v_madd_avx2" in bh[17]
    assert "#define gf256v_madd        gf256v_madd_avx2" in bh[22]
    assert "gf16v_madd_sse" not in "\n".join(bh) and "gf256v_madd_sse" not in "\n".join(bh)
    assert "(__gf16_mul + 32*b)" in ba[119]
    assert "(__gf256_mul + 32*b)" in ba[169]
    assert "gf16v_madd_sse" in bs[177] and "(__gf16_mul + 32*b)" in bs[179]
    assert "gf256v_madd_sse" in bs[208] and "(__gf256_mul + 32*b)" in bs[210]
    assert "const unsigned char * __gf16_mul = __gf256_mul;" in g16
    assert "batch_trimat_madd(" in vk[303]
    assert "batch_matTr_madd(" in vk[305]
    assert "batch_S_FT_madd(" in vk[321]

    rbh = (rd / "blas.h").read_text(encoding="utf-8")
    assert '#include "blas_u32.h"' in rbh
    assert "__gf256_mul" not in rbh

for fn, hs in hashes.items():
    assert len(hs) == 1, f"{fn} differs across Optimized trees"

print("source: all 3 Opt trees share byte-identical blas.h/blas_avx2.h/gf16.c/parallel_matrix_op.c/vdoo_keypair.c (blas_avx2.h:120,170; blas_sse.h uncalled); all 3 Ref trees use blas_u32.h")
PY

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign33-gf256-tab.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

# Locate native host clang (skipping cross-compilers in PATH)
CLANG_CC=""
for c_try in ${CLANG:+"$CLANG"} /usr/bin/clang clang; do
    command -v "$c_try" >/dev/null 2>&1 || continue
    if printf 'int main(void){return 0;}\n' | "$c_try" -x c -mavx2 - -o "$tmp/c_probe" >/dev/null 2>&1 \
        && "$tmp/c_probe" >/dev/null 2>&1; then
        CLANG_CC="$c_try"
        break
    fi
done
rm -f "$tmp/c_probe"

# 2. Symbol size & relocation checks at shipped CMake flags (GCC & host Clang)
OD128="$OPT_ROOT/vdoo_128"
SHIP_FLAGS="-O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -std=c99 -w"

"$CC" $SHIP_FLAGS -DVDOO_128 -I"$OD128" -c "$OD128/gf16.c" -o "$tmp/gf16_gcc.o" || bad "gf16.c compile failed"
"$CC" $SHIP_FLAGS -DVDOO_128 -I"$OD128" -c "$OD128/parallel_matrix_op.c" -o "$tmp/pmo_gcc.o" || bad "pmo GCC compile failed"

if [ -n "$CLANG_CC" ]; then
    "$CLANG_CC" $SHIP_FLAGS -DVDOO_128 -I"$OD128" -c "$OD128/parallel_matrix_op.c" -o "$tmp/pmo_clang.o" || bad "pmo Clang compile failed"
fi

python3 -B - "$tmp/gf16_gcc.o" "$tmp/pmo_gcc.o" "${CLANG_CC:+$tmp/pmo_clang.o}" <<'PY' || bad "object/relocation check failed"
import re, subprocess, sys

nm_out = subprocess.check_output(["nm", "-S", sys.argv[1]], text=True)
m = re.search(r"^[0-9a-f]+\s+([0-9a-f]+)\s+[RrDd]\s+__gf256_mul$", nm_out, re.M)
assert m, f"__gf256_mul not found in nm:\n{nm_out}"
sz = int(m.group(1), 16)
assert sz == 0x2000, f"expected __gf256_mul size 0x2000, got {hex(sz)}"

for path, label in [(sys.argv[2], "GCC")] + ([(sys.argv[3], "Clang")] if len(sys.argv) > 3 and sys.argv[3] else []):
    od = subprocess.check_output(["objdump", "-dr", path], text=True)
    rel_256 = len(re.findall(r"__gf256_mul", od))
    rel_16 = len(re.findall(r"__gf16_mul", od))
    vloads = len(re.findall(r"\bvmovdq[au]\b.*%ymm", od))
    sse_calls = len(re.findall(r"gf(?:16|256)v_madd_sse", od))
    assert rel_256 > 0 and rel_16 > 0 and vloads > 0, f"{label}: missing table loads rel256={rel_256} rel16={rel_16} vloads={vloads}"
    assert sse_calls == 0, f"{label}: unexpected blas_sse call"
    print(f"objdump ({label} -O3 -mavx2): __gf256_mul={sz} B (>= 128 64-byte cache lines; 512 B >= 8 lines at vdoo_128), relocs(__gf16_mul={rel_16}, __gf256_mul={rel_256}), vmovdq*_ymm={vloads}, sse_madd_calls={sse_calls}")
PY

# 3. Isolated Valgrind Memcheck taint driver across all 3 levels (Opt vs Ref)
cat > "$tmp/iso_drv.c" <<'EOF'
#include "vdoo_config.h"
#include "parallel_matrix_op.h"
#include <valgrind/memcheck.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef REF_BUILD
#include "blas.h"
static void ref_s_ft_madd(unsigned char *P, const unsigned char *S, const unsigned char *FT,
                          int m, int m_byte, int nb_monoms) {
    for (int col = 0; col < m; col++) {
        const unsigned char *s_col = S + col * m_byte;
        for (int k = 0; k < nb_monoms; k++) {
#if VDOO_Q == 16
            gf16v_madd(P + k * m_byte, s_col, gf16v_get_ele(FT + k * m_byte, col), m_byte);
#else
            gf256v_madd(P + k * m_byte, s_col, gf256v_get_ele(FT + k * m_byte, col), m_byte);
#endif
        }
    }
}
#define BATCH_S_FT   ref_s_ft_madd
#if VDOO_Q == 16
#define BATCH_TRIMAT batch_trimat_madd_gf16
#define BATCH_MATTR  batch_matTr_madd_gf16
#else
#define BATCH_TRIMAT batch_trimat_madd_gf256
#define BATCH_MATTR  batch_matTr_madd_gf256
#endif
#else
#if VDOO_Q == 16
#define BATCH_S_FT   batch_S_FT_madd_gf16
#define BATCH_TRIMAT batch_trimat_madd_gf16
#define BATCH_MATTR  batch_matTr_madd_gf16
#else
#define BATCH_S_FT   batch_S_FT_madd_gf256
#define BATCH_TRIMAT batch_trimat_madd_gf256
#define BATCH_MATTR  batch_matTr_madd_gf256
#endif
#endif

int main(int argc, char **argv) {
    const char *mode = (argc >= 2) ? argv[1] : "clean";
    const int nb_monoms = 4;
    unsigned char *S = (unsigned char *)calloc(VDOO_M, VDOO_M_BYTE);
    unsigned char *FT = (unsigned char *)calloc(nb_monoms, VDOO_M_BYTE);
    unsigned char *P = (unsigned char *)calloc(nb_monoms, VDOO_M_BYTE);

    const unsigned b_h = 8;
    const unsigned b_w = 4;
    const unsigned col_bytes = (VDOO_Q == 16) ? 4 : 8;
    const unsigned sb = VDOO_M_BYTE;
    unsigned char *F = (unsigned char *)calloc(b_h * (b_h + 1) / 2, sb);
    unsigned char *T = (unsigned char *)calloc(b_w, col_bytes);
    unsigned char *C1 = (unsigned char *)calloc(b_h * b_w, sb);
    unsigned char *C2 = (unsigned char *)calloc(b_w * b_w, sb);
    if (!S || !FT || !P || !F || !T || !C1 || !C2) return 2;

    for (size_t i = 0; i < (size_t)VDOO_M * VDOO_M_BYTE; i++) S[i] = (unsigned char)(0x11 + i);
    for (size_t i = 0; i < (size_t)nb_monoms * VDOO_M_BYTE; i++) FT[i] = (unsigned char)(0x23 + i * 3);
    for (size_t i = 0; i < (size_t)(b_h * (b_h + 1) / 2) * sb; i++) F[i] = (unsigned char)(0x37 + i);
    for (size_t i = 0; i < (size_t)b_w * col_bytes; i++) T[i] = (unsigned char)(0x51 + i * 5);

    if (strcmp(mode, "clean") == 0) {
        BATCH_S_FT(P, S, FT, VDOO_M, VDOO_M_BYTE, nb_monoms);
        BATCH_TRIMAT(C1, F, T, b_h, col_bytes, b_w, sb);
        BATCH_MATTR(C2, T, b_h, col_bytes, b_w, C1, b_w, sb);
    } else if (strcmp(mode, "sft") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(FT, (size_t)nb_monoms * VDOO_M_BYTE);
        BATCH_S_FT(P, S, FT, VDOO_M, VDOO_M_BYTE, nb_monoms);
    } else if (strcmp(mode, "trimat") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(T, (size_t)b_w * col_bytes);
        BATCH_TRIMAT(C1, F, T, b_h, col_bytes, b_w, sb);
    } else if (strcmp(mode, "matTr") == 0) {
        BATCH_TRIMAT(C1, F, T, b_h, col_bytes, b_w, sb);
        VALGRIND_MAKE_MEM_UNDEFINED(T, (size_t)b_w * col_bytes);
        BATCH_MATTR(C2, T, b_h, col_bytes, b_w, C1, b_w, sb);
    } else {
        return 2;
    }

    VALGRIND_MAKE_MEM_DEFINED(P, (size_t)nb_monoms * VDOO_M_BYTE);
    VALGRIND_MAKE_MEM_DEFINED(C1, (size_t)b_h * b_w * sb);
    VALGRIND_MAKE_MEM_DEFINED(C2, (size_t)b_w * b_w * sb);
    printf("ISO %s P0=%02x C1=%02x C2=%02x\n", mode, P[0], C1[0], C2[0]);
    free(S); free(FT); free(P); free(F); free(T); free(C1); free(C2);
    return 0;
}
EOF

# 4. End-to-end public-API sig_keygen Valgrind driver (vdoo_128 Opt vs Ref)
cat > "$tmp/api_kg_drv.c" <<'EOF'
#include "SIG_AlgorithmInstance.h"
#include "vdoo_config.h"
#include "drng.h"
#include <valgrind/memcheck.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

DRNG_ctx drng_algorithm;

static int g_taint = 0;
int __real_get_randombytes(unsigned char *x, unsigned long long xlen);
int __wrap_get_randombytes(unsigned char *x, unsigned long long xlen) {
    int r = __real_get_randombytes(x, xlen);
    if (g_taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(x, (size_t)xlen);
    }
    return r;
}

int main(int argc, char **argv) {
    g_taint = (argc >= 2 && strcmp(argv[1], "taint") == 0) ? 1 : 0;
    unsigned long long pkl = sig_get_pk_len_bytes();
    unsigned long long skl = sig_get_sk_len_bytes();
    unsigned char *pk = (unsigned char *)calloc(1, pkl);
    unsigned char *sk = (unsigned char *)calloc(1, skl);
    if (!pk || !sk) return 2;
    int r = sig_keygen(pk, &pkl, sk, &skl);
    VALGRIND_MAKE_MEM_DEFINED(&r, sizeof(r));
    VALGRIND_MAKE_MEM_DEFINED(pk, pkl);
    VALGRIND_MAKE_MEM_DEFINED(sk, skl);
    printf("API_KG taint=%d r=%d pk0=%02x\n", g_taint, r, pk[0]);
    free(pk); free(sk);
    return r == 0 ? 0 : 1;
}
EOF

VG_OPT_FLAGS="-O3 -g -march=x86-64 -mavx2 -mno-avx512f -std=c99 -w"
VG_REF_FLAGS="-O2 -g -std=c99 -w"

run_vg() {
    name="$1"
    shift
    ( valgrind --tool=memcheck --leak-check=no --error-limit=no --log-file="$tmp/vg_$name.log" "$@" >/dev/null 2>&1; printf '%s\n' "$?" > "$tmp/rc_$name" ) &
}

# Build and immediately launch the slowest Valgrind jobs (full API sig_keygen vdoo_128 Opt & Ref)
# in the background while building/running the fast isolated checks in parallel.
OPT128_SRCS="auxfunc.c blas_comm.c drng.c gf16.c parallel_matrix_op.c rng.c utils.c api.c SIG_AlgorithmInstance.c vdoo_keypair.c vdoo_sign.c vdoo_verif.c"
REF128_SRCS="auxfunc.c blas_comm.c drng.c parallel_matrix_op.c rng.c utils.c api.c SIG_AlgorithmInstance.c vdoo_keypair.c vdoo_sign.c vdoo_verif.c"

opt_src_list=""
for s in $OPT128_SRCS; do opt_src_list="$opt_src_list $OPT_ROOT/vdoo_128/$s"; done
"$CC" $VG_OPT_FLAGS -DVDOO_128 -I"$OPT_ROOT/vdoo_128" "$tmp/api_kg_drv.c" $opt_src_list \
    -Wl,--wrap=get_randombytes -o "$tmp/api_opt_128" || bad "api Opt 128 build failed"
run_vg api_opt_128_clean "$tmp/api_opt_128" clean
run_vg api_opt_128_taint "$tmp/api_opt_128" taint

ref_src_list=""
for s in $REF128_SRCS; do ref_src_list="$ref_src_list $REF_ROOT/vdoo_128/$s"; done
"$CC" $VG_REF_FLAGS -DVDOO_128 -I"$REF_ROOT/vdoo_128" "$tmp/api_kg_drv.c" $ref_src_list \
    -Wl,--wrap=get_randombytes -o "$tmp/api_ref_128" || bad "api Ref 128 build failed"
run_vg api_ref_128_clean "$tmp/api_ref_128" clean
run_vg api_ref_128_taint "$tmp/api_ref_128" taint

for lvl in 128 256 512; do
    od="$OPT_ROOT/vdoo_$lvl"
    "$CC" $VG_OPT_FLAGS -DVDOO_$lvl -I"$od" "$tmp/iso_drv.c" "$od/parallel_matrix_op.c" "$od/gf16.c" "$od/blas_comm.c" \
        -o "$tmp/iso_opt_gcc_$lvl" || bad "iso Opt GCC $lvl build failed"
    for mode in clean sft trimat matTr; do
        run_vg "opt_gcc_${lvl}_${mode}" "$tmp/iso_opt_gcc_$lvl" "$mode"
    done
    if [ -n "$CLANG_CC" ]; then
        "$CLANG_CC" $VG_OPT_FLAGS -DVDOO_$lvl -I"$od" "$tmp/iso_drv.c" "$od/parallel_matrix_op.c" "$od/gf16.c" "$od/blas_comm.c" \
            -o "$tmp/iso_opt_clg_$lvl" || bad "iso Opt Clang $lvl build failed"
        for mode in clean sft trimat matTr; do
            run_vg "opt_clg_${lvl}_${mode}" "$tmp/iso_opt_clg_$lvl" "$mode"
        done
    fi
done

for lvl in 128 256; do
    rd="$REF_ROOT/vdoo_$lvl"
    "$CC" $VG_REF_FLAGS -DREF_BUILD -DVDOO_$lvl -I"$rd" "$tmp/iso_drv.c" "$rd/parallel_matrix_op.c" "$rd/blas_comm.c" \
        -o "$tmp/iso_ref_$lvl" || bad "iso Ref $lvl build failed"
    for mode in clean sft trimat matTr; do
        run_vg "ref_${lvl}_${mode}" "$tmp/iso_ref_$lvl" "$mode"
    done
done

# Also check shipped -flto link succeeds cleanly and retains __gf256_mul in symbol table
"$CC" $SHIP_FLAGS -flto -DVDOO_128 -I"$OPT_ROOT/vdoo_128" "$tmp/api_kg_drv.c" $opt_src_list \
    -Wl,--wrap=get_randombytes -o "$tmp/api_opt_128_lto" || bad "api Opt 128 -flto build failed"
nm "$tmp/api_opt_128_lto" | grep -q '__gf256_mul' || bad "-flto binary missing __gf256_mul"

wait

python3 -B - "$tmp" "${CLANG_CC:+1}" <<'PY' || bad "Valgrind assertions failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])
has_clang = len(sys.argv) > 2 and sys.argv[2] == "1"

def parse(name):
    rc = int((tmp / f"rc_{name}").read_text().strip())
    assert rc == 0, f"{name} exited rc={rc}"
    text = (tmp / f"vg_{name}.log").read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+([0-9,]+)\s+errors\s+from\s+([0-9,]+)\s+contexts", text)
    assert m, f"{name}: missing ERROR SUMMARY"
    errs = int(m.group(1).replace(",", ""))
    ctxs = int(m.group(2).replace(",", ""))
    avx2_lines = sorted({int(x) for x in re.findall(r"blas_avx2\.h:(\d+)", text)})
    return errs, ctxs, avx2_lines, text

expected_sft = {"128": 280, "256": 380, "512": 780}
expected_line = {"128": 120, "256": 170, "512": 170}

compilers = [("gcc", "GCC")] + ([("clg", "Clang")] if has_clang else [])
for ctag, clabel in compilers:
    for lvl in ("128", "256", "512"):
        ec, _, _, _ = parse(f"opt_{ctag}_{lvl}_clean")
        es, _, ls, _ = parse(f"opt_{ctag}_{lvl}_sft")
        et, _, lt, _ = parse(f"opt_{ctag}_{lvl}_trimat")
        em, _, lm, _ = parse(f"opt_{ctag}_{lvl}_matTr")
        assert ec == 0, f"Opt {clabel} vdoo_{lvl} clean={ec}"
        assert es == expected_sft[lvl] and expected_line[lvl] in ls, f"Opt {clabel} vdoo_{lvl} sft={es} lines={ls}"
        assert et == 144 and expected_line[lvl] in lt, f"Opt {clabel} vdoo_{lvl} trimat={et} lines={lt}"
        assert em == 32 and expected_line[lvl] in lm, f"Opt {clabel} vdoo_{lvl} matTr={em} lines={lm}"
        print(f"valgrind isolated Opt vdoo_{lvl} ({clabel} -O3 -mavx2): clean={ec}, sft={es}, trimat={et}, matTr={em} (blas_avx2.h:{expected_line[lvl]})")

for lvl in ("128", "256"):
    vals = [parse(f"ref_{lvl}_{m}")[0] for m in ("clean", "sft", "trimat", "matTr")]
    assert vals == [0, 0, 0, 0], f"Ref vdoo_{lvl} unexpected errors: {vals}"
    print(f"valgrind isolated Ref vdoo_{lvl} (blas_u32.h control): clean=0, sft=0, trimat=0, matTr=0")

# End-to-end public-API sig_keygen (vdoo_128)
eoc, _, _, _ = parse("api_opt_128_clean")
eot, cot, lot, tot = parse("api_opt_128_taint")
erc, _, _, _ = parse("api_ref_128_clean")
ert, crt, lrt, trt = parse("api_ref_128_taint")

assert eoc == 0 and erc == 0, f"API keygen clean failed: opt={eoc} ref={erc}"
assert ert > 0 and len(lrt) == 0, f"API Ref keygen tainted={ert} avx2_lines={lrt}"
assert 120 in lot, f"API Opt keygen missing blas_avx2.h:120: {lot}"
excess_errs = eot - ert
assert excess_errs == 1975540, f"expected 1,975,540 excess Memcheck errors (Opt - Ref), got {excess_errs} (opt={eot}, ref={ert})"
assert "vdoo_keypair.c:304" in tot and "vdoo_keypair.c:306" in tot and "vdoo_keypair.c:322" in tot
print(
    f"valgrind API sig_keygen vdoo_128: Opt clean={eoc}, tainted={eot} ({cot} ctx; blas_avx2.h:120 via "
    f"vdoo_keypair.c:304,306,322) vs Ref clean={erc}, tainted={ert} ({crt} ctx; 0 blas_avx2.h hits); "
    f"excess Memcheck errors (Opt - Ref) = {excess_errs}"
)
PY

if [ -n "$CLANG_CC" ]; then
    COMP_STR="$CC + Clang"
else
    COMP_STR="$CC only (native AVX2 clang unavailable)"
fi
printf 'CONFIRMED %s: 6/6 source audit; __gf256_mul 8,192 B (>=128 cache lines; 512 B >=8 lines at vdoo_128) & relocs (%s; %s -flto symbol retained); isolated Valgrind Memcheck Opt vdoo_{128,256,512} (%s) vs Ref vdoo_{128,256} blas_u32.h (0 errors); %s API vdoo_128 sig_keygen excess Memcheck errors (Opt - Ref) = 1,975,540 (Opt hits blas_avx2.h:120 via vdoo_keypair.c:304,306,322; Ref 0 blas_avx2.h hits; clean controls = 0)\n' "$ID" "$COMP_STR" "$CC" "$COMP_STR" "$CC"
