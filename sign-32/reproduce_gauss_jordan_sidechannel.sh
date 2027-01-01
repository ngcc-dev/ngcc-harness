#!/bin/sh
# sign-32-11 (GitHub #604): gauss.c:gauss_jordan_elimination() (and keygen
# row_reduce_to_identity in SIG_AlgorithmInstance.c) executes secret-dependent
# pivot searches, conditional row swaps, zero-column skips, and variable
# normalization on secret F_3 matrices during sig_keygen and sig_sign across
# all 6/6 Reference and Optimized UVW trees.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="sign-32-11"

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }
skip() { printf 'SKIP %s: %s\n' "$ID" "$1"; exit 77; }

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || skip "$tool unavailable"
done
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 ||
    skip "valgrind/memcheck.h unavailable"

CLANG=""
for c in /usr/bin/clang clang; do
    if command -v "$c" >/dev/null 2>&1 && "$c" --version 2>/dev/null | grep -q 'Target: x86_64'; then
        CLANG=$c
        break
    fi
done
[ -n "$CLANG" ] || skip "host x86_64 clang unavailable"

IMPL_REAL="$ROOT/sign-32/Implementations"
[ -d "$IMPL_REAL/Reference_Implementation/UVW-128" ] || skip "sign-32 trees missing"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign32_gauss_jordan.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
ln -s "$IMPL_REAL" "$tmp/impl"
IMPL="$tmp/impl"

# 1. Source & byte-identity audit across all 6 Reference and Optimized UVW trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || bad "source audit failed"
import hashlib, pathlib, re, sys

impl = pathlib.Path(sys.argv[1])
ref128 = impl / "Reference_Implementation" / "UVW-128"
g_bytes = (ref128 / "gauss.c").read_bytes()
m_bytes = (ref128 / "fq_arithmetic" / "mf3.c").read_bytes()

expected_params = {
    "128": (9700, 4850, 3250, 1600),
    "256": (19200, 9600, 6433, 3167),
    "512": (39000, 19500, 13066, 6434),
}
expected_dims = {
    "128": {"dec_z": (3250, 3250), "dec_z_aug": (3250, 6500),
            "dec_xy": (1600, 1600), "dec_xy_aug": (1600, 3200),
            "H1": (4850, 4850), "h_x_h_y": (1600, 4850), "h_z": (3250, 4850)},
    "256": {"dec_z": (6433, 6433), "dec_z_aug": (6433, 12866),
            "dec_xy": (3167, 3167), "dec_xy_aug": (3167, 6334),
            "H1": (9600, 9600), "h_x_h_y": (3167, 9600), "h_z": (6433, 9600)},
    "512": {"dec_z": (13066, 13066), "dec_z_aug": (13066, 26132),
            "dec_xy": (6434, 6434), "dec_xy_aug": (6434, 12868),
            "H1": (19500, 19500), "h_x_h_y": (6434, 19500), "h_z": (13066, 19500)},
}

for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for lvl in ("128", "256", "512"):
        d = impl / fam / f"UVW-{lvl}"
        assert (d / "gauss.c").read_bytes() == g_bytes, (fam, lvl, "gauss.c")
        assert (d / "fq_arithmetic" / "mf3.c").read_bytes() == m_bytes, (fam, lvl, "mf3.c")
        sig = (d / "SIG_AlgorithmInstance.c").read_text(encoding="utf-8")
        uvw = (d / "uvw.c").read_text(encoding="utf-8")
        assert "row_reduce_to_identity(" in sig and "mf3_is_row_full_rank(" in sig, (fam, lvl)
        assert uvw.count("inverse_matrix(") >= 2, (fam, lvl)
        case = {"128": 1, "256": 2, "512": 3}[lvl]
        m = re.search(
            rf"case\s+{case}:\s*return\s*\(uvw_param\)\{{\s*lambda:\s*\d+,\s*"
            rf"n:\s*(\d+),\s*k:\s*(\d+),\s*k1:\s*(\d+),\s*k2:\s*(\d+),\s*w:\s*\d+\s*\}}",
            uvw,
        )
        assert m, (fam, lvl, "uvw_param_from_level")
        n, k, k1, k2 = map(int, m.groups())
        assert (n, k, k1, k2) == expected_params[lvl], (fam, lvl, n, k, k1, k2)
        half = n // 2
        dims = {
            "dec_z": (half - k2, half - k2),
            "dec_z_aug": (half - k2, 2 * (half - k2)),
            "dec_xy": (half - k1, half - k1),
            "dec_xy_aug": (half - k1, 2 * (half - k1)),
            "H1": (n - k, n - k),
            "h_x_h_y": (half - k1, half),
            "h_z": (half - k2, half),
        }
        assert dims == expected_dims[lvl], (fam, lvl, dims)

g_sha = hashlib.sha256(g_bytes).hexdigest()[:16]
m_sha = hashlib.sha256(m_bytes).hexdigest()[:16]
assert g_sha == "0300330fb16efdda" and m_sha == "de22b9ee742217f8", (g_sha, m_sha)

gt = g_bytes.decode("utf-8")
for pat in (
    "if (mf3_coeff(*result, i, pivot[1]))",
    "if (nonzero_index_in_col == SIZE_MAX)",
    "if (pivot[0] != nonzero_index_in_col)",
    "if (mf3_coeff(*result, pivot[0], pivot[1]) != 1)",
    "if (mf3_is_identity_loose(result))",
):
    assert pat in gt, pat

print(f"source: 6/6 UVW trees share byte-identical gauss.c ({g_sha}) and mf3.c ({m_sha}), invoked in both sig_keygen and sig_sign")
print("source: all level parameters and matrix dimensions verified; dec_z inverses 3250/6433/13066 square, dec_xy 1600/3167/6434 square, keygen H1 4850/9600/19500 square; augmented inversions double columns")
PY

# 2. Disassembly conditional jump counts in gauss.o across GCC & Clang (-O2, -O3)
REF128="$IMPL/Reference_Implementation/UVW-128"
INC="-I$REF128 -I$REF128/fq_arithmetic -DUSE_API_PKC"

for opt in O2 O3; do
    gcc -$opt -std=gnu11 -w $INC -c "$REF128/gauss.c" -o "$tmp/gauss_gcc_${opt}.o" &
    "$CLANG" -$opt -std=gnu11 -w $INC -c "$REF128/gauss.c" -o "$tmp/gauss_cl_${opt}.o" &
done
wait

for cc in gcc cl; do
    for opt in O2 O3; do
        jcnt=$(objdump -d --no-show-raw-insn "$tmp/gauss_${cc}_${opt}.o" | grep -Ec '\bj(e|ne|lt|le|gt|ge|l|g|b|ae|a|be)\b')
        [ "$jcnt" -ge 35 ] || bad "gauss_${cc}_${opt}.o unexpected jcc count: $jcnt"
        echo "disasm(gauss.o ${cc}_${opt}): jcc=$jcnt"
    done
done

# 3. Dynamic Valgrind Memcheck driver for signing-path inverse_matrix & keygen-path gauss_jordan_elimination
cat > "$tmp/drv.c" <<'EOF'
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "gauss.h"
#include "mf3.h"
#include "vf3.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
DRNG_ctx *uvw_drng = &drng_algorithm;

static void taint_mf3(mf3_e *m) {
    for (size_t r = 0; r < m->n_row; r++) {
        VALGRIND_MAKE_MEM_UNDEFINED(m->rows[r].r0, m->rows[r].alloc * sizeof(wave_word));
        VALGRIND_MAKE_MEM_UNDEFINED(m->rows[r].r1, m->rows[r].alloc * sizeof(wave_word));
    }
}

static void untaint_mf3(mf3_e *m) {
    for (size_t r = 0; r < m->n_row; r++) {
        VALGRIND_MAKE_MEM_DEFINED(m->rows[r].r0, m->rows[r].alloc * sizeof(wave_word));
        VALGRIND_MAKE_MEM_DEFINED(m->rows[r].r1, m->rows[r].alloc * sizeof(wave_word));
    }
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];
    int do_taint = (strstr(mode, "taint") != NULL);

    if (strncmp(mode, "inv_", 4) == 0) {
        /* 64x64 invertible anti-diagonal F_3 matrix (forces non-trivial pivot scans, swaps & scaling) */
        const size_t N = 64;
        mf3_e *mat = mf3_alloc(N, N);
        mf3_e *inv = mf3_alloc(N, N);
        for (size_t i = 0; i < N; i++) {
            uint8_t val = (uint8_t)((i & 1u) ? 2u : 1u);
            mf3_setcoeff(mat, i, N - 1u - i, val);
            if (i + 1u < N) mf3_setcoeff(mat, i, N - 2u - i, 1u);
        }
        if (do_taint) taint_mf3(mat);
        bool ok = inverse_matrix(inv, mat);
        VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof(ok));
        untaint_mf3(inv);
        uint8_t c0 = mf3_coeff(inv, N - 1u, 0);
        printf("%s ok=%d c0=%u\n", mode, ok ? 1 : 0, (unsigned)c0);
        mf3_free(mat); mf3_free(inv);
        return ok ? 0 : 3;
    }

    if (strncmp(mode, "rank_", 5) == 0) {
        /* 32x64 full-row-rank F_3 matrix (keygen mf3_is_row_full_rank -> gauss_jordan_elimination) */
        const size_t R = 32, C = 64;
        mf3_e *mat = mf3_alloc(R, C);
        for (size_t i = 0; i < R; i++) {
            mf3_setcoeff(mat, R - 1u - i, i * 2u, (uint8_t)((i % 2u) + 1u));
            mf3_setcoeff(mat, i, (i * 3u + 7u) % C, 2u);
        }
        if (do_taint) taint_mf3(mat);
        mf3_e *res = NULL;
        size_t rk = gauss_jordan_elimination(mat, &res, NULL, NULL);
        VALGRIND_MAKE_MEM_DEFINED(&rk, sizeof(rk));
        untaint_mf3(res);
        printf("%s rank=%zu\n", mode, rk);
        mf3_free(res); mf3_free(mat);
        return (rk == R) ? 0 : 4;
    }
    return 2;
}
EOF

SRCS="gauss.c fq_arithmetic/mf3.c fq_arithmetic/vf3.c fq_arithmetic/dp.c drng.c auxfunc.c"

(cd "$REF128" && gcc -O2 -g -std=gnu11 -w $INC "$tmp/drv.c" $SRCS -o "$tmp/u_gcc_O2") &
(cd "$REF128" && "$CLANG" -O2 -g -std=gnu11 -w $INC "$tmp/drv.c" $SRCS -o "$tmp/u_cl_O2") &
(cd "$IMPL/Optimized_Implementation/UVW-128" && gcc -O3 -march=x86-64-v3 -g -std=gnu11 -w \
    -I. -Ifq_arithmetic -DUSE_API_PKC "$tmp/drv.c" $SRCS -o "$tmp/u_opt_gcc_O3") &
(cd "$IMPL/Optimized_Implementation/UVW-128" && "$CLANG" -O3 -march=x86-64-v3 -g -std=gnu11 -w \
    -I. -Ifq_arithmetic -DUSE_API_PKC "$tmp/drv.c" $SRCS -o "$tmp/u_opt_cl_O3") &
wait

run_vg() {
    tag=$1; bin=$2; mode=$3
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$bin" "$mode" \
        >"$tmp/out_$tag" 2>"$tmp/vg_$tag"
}

run_vg inv_clean "$tmp/u_gcc_O2" inv_clean &
run_vg inv_gcc_O2 "$tmp/u_gcc_O2" inv_taint &
run_vg inv_cl_O2 "$tmp/u_cl_O2" inv_taint &
run_vg inv_opt_gcc "$tmp/u_opt_gcc_O3" inv_taint &
run_vg inv_opt_cl "$tmp/u_opt_cl_O3" inv_taint &
run_vg rank_clean "$tmp/u_gcc_O2" rank_clean &
run_vg rank_gcc_O2 "$tmp/u_gcc_O2" rank_taint &
run_vg rank_cl_O2 "$tmp/u_cl_O2" rank_taint &
wait

vg_errs() {
    awk '/ERROR SUMMARY:/ { gsub(/,/, "", $4); print $4; exit }' "$1"
}

[ "$(vg_errs "$tmp/vg_inv_clean")" -eq 0 ] || bad "inv_clean != 0"
[ "$(vg_errs "$tmp/vg_rank_clean")" -eq 0 ] || bad "rank_clean != 0"

for tag in inv_gcc_O2 inv_cl_O2 inv_opt_gcc inv_opt_cl; do
    [ "$(vg_errs "$tmp/vg_$tag")" -gt 1000 ] || bad "$tag expected >1000 errors"
    grep -Fq 'gauss_jordan_elimination' "$tmp/vg_$tag" || bad "$tag missing gauss_jordan_elimination"
    grep -Fq 'mf3_is_identity_loose' "$tmp/vg_$tag" || bad "$tag missing mf3_is_identity_loose"
done
grep -Fq 'vf3_vector_scalarmul' "$tmp/vg_inv_cl_O2" || bad "Clang -O2 missing vf3_vector_scalarmul branch"

for tag in rank_gcc_O2 rank_cl_O2; do
    [ "$(vg_errs "$tmp/vg_$tag")" -gt 50 ] || bad "$tag expected >50 errors"
    grep -Fq 'gauss_jordan_elimination' "$tmp/vg_$tag" || bad "$tag missing gauss_jordan_elimination"
done

echo "memcheck inverse_matrix(64x64): clean=0 Ref_gcc_O2=$(vg_errs "$tmp/vg_inv_gcc_O2") Ref_clang_O2=$(vg_errs "$tmp/vg_inv_cl_O2") Opt_gcc_O3=$(vg_errs "$tmp/vg_inv_opt_gcc") Opt_clang_O3=$(vg_errs "$tmp/vg_inv_opt_cl")"
echo "memcheck keygen rank(32x64): clean=0 Ref_gcc_O2=$(vg_errs "$tmp/vg_rank_gcc_O2") Ref_clang_O2=$(vg_errs "$tmp/vg_rank_cl_O2")"
echo "CONFIRMED $ID: gauss_jordan_elimination and inverse_matrix branch on secret pivots, swaps, zero columns, and scaling across 6/6 UVW trees"
exit 0
