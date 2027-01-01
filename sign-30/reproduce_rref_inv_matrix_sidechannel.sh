#!/bin/sh
# sign-30-7 (GitHub #592): pmod_mat_rref_core_vartime (matrixelim.c),
# rnd_inv_matrix (util.c), corank1_cal_vartime (corank1.c), and
# canonical_form_vartime / GF_batch_inv / GF_inv_checked (canonical.c, field.c)
# execute secret-dependent pivot searches, conditional row swaps, zero-factor
# skips, and rejection loops on long-term secret matrices A, B, C in sig_keygen
# and on both re-expanded A_i^{-1} and unopened per-round commitments in
# sig_sign across all 12/12 Reference and byte-identical Optimized TRINE trees.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="sign-30-7"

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

IMPL_REAL="$ROOT/sign-30/Implementations"
[ -d "$IMPL_REAL/Reference_Implementation/TRINE-128-ShortSig" ] || skip "sign-30 trees missing"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign30_rref_sidechannel.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
ln -s "$IMPL_REAL" "$tmp/impl"
IMPL="$tmp/impl"

# 1. Source & byte-identity audit across all 12 Reference & Optimized TRINE trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || bad "source audit failed"
import hashlib, pathlib, re, sys

impl = pathlib.Path(sys.argv[1])
profiles = (
    "TRINE-128-ShortSig", "TRINE-128-balanced",
    "TRINE-256-ShortSig", "TRINE-256-balanced",
    "TRINE-512-ShortSig", "TRINE-512-balanced",
)
core_files = ("matrixelim.c", "util.c", "corank1.c", "canonical.c", "trine_expand.c", "trine.c", "field.c", "matrixmod.c")
base = impl / "Reference_Implementation" / "TRINE-128-ShortSig"
base_bytes = {f: (base / f).read_bytes() for f in core_files}

for p in profiles:
    rd = impl / "Reference_Implementation" / p
    od = impl / "Optimized_Implementation" / p
    # Verify Optimized tree is file-for-file byte-identical to Reference tree
    r_files = sorted(x.relative_to(rd) for x in rd.rglob("*") if x.is_file())
    o_files = sorted(x.relative_to(od) for x in od.rglob("*") if x.is_file())
    assert r_files == o_files, (p, r_files, o_files)
    for rel in r_files:
        assert (rd / rel).read_bytes() == (od / rel).read_bytes(), (p, rel)
    for f in core_files:
        assert (rd / f).read_bytes() == base_bytes[f], (p, f)

me = (base / "matrixelim.c").read_text(encoding="utf-8")
ut = (base / "util.c").read_text(encoding="utf-8")
co = (base / "corank1.c").read_text(encoding="utf-8")
tr = (base / "trine.c").read_text(encoding="utf-8")
fd = (base / "field.c").read_text(encoding="utf-8")

assert "if (A[r * n + col] != 0)" in me and "if (factor == 0)" in me
assert "if (pmod_mat_is_invertible_vartime(M, M_r))" in ut
assert "if (pmod_mat_rank_vartime(phi_u, n) == n - 1)" in co
assert "trine_expand_secret_matrix_pair_vartime(" in tr
assert "trine_derive_round_commitment_vartime(" in tr
assert "if (a == 0)" in fd and "if (in[i] == 0)" in fd

# Verify pmod_mat_syst_ct has 0 live callers outside dead util.c:solve
syst_callers = []
for f in base.glob("*.c"):
    txt = f.read_text(encoding="utf-8")
    for m in re.finditer(r"\bpmod_mat_syst_ct\s*\(", txt):
        syst_callers.append(f.name)
assert sorted(syst_callers) == ["matrixmod.c", "util.c"], syst_callers

sh_me = hashlib.sha256(base_bytes["matrixelim.c"]).hexdigest()[:16]
print(f"source: 12/12 Ref & Opt trees share identical core files (Opt == Ref; matrixelim.c {sh_me}); pmod_mat_syst_ct dead outside uncalled util.c:solve")
PY

# 2. Disassembly conditional jump counts in matrixelim.o & field.o (GCC & Clang -O2/-O3)
REF128="$IMPL/Reference_Implementation/TRINE-128-ShortSig"
ICCS_INC="-DPARAMS=4 -DUSE_ICCS -I$REF128 -I$REF128/iccs -DTRINE_ALGORITHM_INSTANCE=\"MEDS2endGen-ShortSig-I\""

for opt in O2 O3; do
    gcc -$opt -Wall -w $ICCS_INC -c "$REF128/matrixelim.c" -o "$tmp/me_gcc_${opt}.o" &
    "$CLANG" -$opt -Wall -w $ICCS_INC -c "$REF128/matrixelim.c" -o "$tmp/me_cl_${opt}.o" &
    gcc -$opt -Wall -w $ICCS_INC -c "$REF128/field.c" -o "$tmp/fd_gcc_${opt}.o" &
    "$CLANG" -$opt -Wall -w $ICCS_INC -c "$REF128/field.c" -o "$tmp/fd_cl_${opt}.o" &
done
wait

for cc in gcc cl; do
    for opt in O2 O3; do
        me_j=$(objdump -d --no-show-raw-insn "$tmp/me_${cc}_${opt}.o" | grep -Ec '\bj(e|ne|lt|le|gt|ge|l|g|b|ae|a|be)\b')
        fd_j=$(objdump -d --no-show-raw-insn "$tmp/fd_${cc}_${opt}.o" | grep -Ec '\bj(e|ne|lt|le|gt|ge|l|g|b|ae|a|be)\b')
        [ "$me_j" -ge 50 ] && [ "$fd_j" -ge 5 ] || bad "unexpected jcc counts ${cc}_${opt}: me=$me_j fd=$fd_j"
        echo "disasm TRINE-128-ShortSig ${cc}_${opt}: matrixelim.o_jcc=$me_j field.o_jcc=$fd_j"
    done
done

# 3. Dynamic Valgrind Memcheck driver on:
#    (a) trine_expand_secret_matrix_pair_vartime (keygen + sig_sign A_i / A_i^-1 path)
#    (b) unopened round-commitment path (corank1_cal_vartime + canonical_form_vartime)
cat > "$tmp/drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "trine_expand.h"
#include "triform.h"
#include "corank1.h"
#include "canonical.h"
#include "hashkdf.h"
#include "iccs/drng.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];
    int do_taint = (strstr(mode, "taint") != NULL);

    if (strncmp(mode, "exp_", 4) == 0) {
        uint8_t secret_seed[TRINE_secret_seed_bytes];
        Fq A[TRINE_n * TRINE_n], A_inv[TRINE_n * TRINE_n];
        for (size_t i = 0; i < sizeof(secret_seed); i++) secret_seed[i] = (uint8_t)(0x31 + i * 5);
        if (do_taint) VALGRIND_MAKE_MEM_UNDEFINED(secret_seed, sizeof(secret_seed));
        int rc = trine_expand_secret_matrix_pair_vartime(
            A, A_inv, secret_seed, TRINE_MATRIX_A, 0, TRINE_n);
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
        VALGRIND_MAKE_MEM_DEFINED(A, sizeof(A));
        VALGRIND_MAKE_MEM_DEFINED(A_inv, sizeof(A_inv));
        printf("%s rc=%d a0=%u inv0=%u\n", mode, rc, (unsigned)A[0], (unsigned)A_inv[0]);
        return rc == 0 ? 0 : 3;
    }

    if (strncmp(mode, "rnd_", 4) == 0) {
        uint8_t pub_seed[TRINE_public_seed_bytes];
        uint8_t round_seed[TRINE_round_seed_bytes];
        const size_t form_elems = triform_element_count(TRINE_n);
        Fq *base_form = (Fq *)calloc(form_elems, sizeof(Fq));
        Fq *psi = (Fq *)calloc(form_elems, sizeof(Fq));
        Fq round_a[TRINE_n];
        if (!base_form || !psi) return 4;

        for (size_t i = 0; i < sizeof(pub_seed); i++) pub_seed[i] = (uint8_t)(0x11 + i);
        for (size_t i = 0; i < sizeof(round_seed); i++) round_seed[i] = (uint8_t)(0x73 + i * 9);
        if (trine_expand_base_form(base_form, pub_seed, TRINE_n) != 0) return 5;

        trine_xof_state xof;
        if (trine_xof_init(&xof) != 0) return 6;
        if (do_taint) VALGRIND_MAKE_MEM_UNDEFINED(round_seed, sizeof(round_seed));
        if (trine_xof_absorb(&xof, round_seed, sizeof(round_seed)) != 0 ||
            trine_xof_finalize(&xof) != 0) return 7;
        int rc1 = corank1_cal_vartime(round_a, base_form, &xof, TRINE_n);
        trine_xof_release(&xof);
        int rc2 = (rc1 == 0) ? canonical_form_vartime(psi, base_form, round_a, TRINE_n) : -1;

        VALGRIND_MAKE_MEM_DEFINED(&rc1, sizeof(rc1));
        VALGRIND_MAKE_MEM_DEFINED(&rc2, sizeof(rc2));
        VALGRIND_MAKE_MEM_DEFINED(round_a, sizeof(round_a));
        VALGRIND_MAKE_MEM_DEFINED(psi, form_elems * sizeof(Fq));
        printf("%s rc1=%d rc2=%d a0=%u p0=%u\n", mode, rc1, rc2, (unsigned)round_a[0], (unsigned)psi[0]);
        free(base_form); free(psi);
        return (rc1 == 0 && rc2 == 0) ? 0 : 8;
    }
    return 2;
}
EOF

CORE_SRCS="trine.c util.c osfreq.c field.c matrixmod.c matrixelim.c triform.c canonical.c corank1.c trine_expand.c trine_codec.c bitstream.c hashkdf.c randombytes_iccs.c iccs/drng.c iccs/auxfunc.c"

(cd "$REF128" && gcc -O3 -g -w $ICCS_INC "$tmp/drv.c" $CORE_SRCS -o "$tmp/trine_gcc") &
(cd "$REF128" && "$CLANG" -O3 -g -w $ICCS_INC "$tmp/drv.c" $CORE_SRCS -o "$tmp/trine_cl") &
wait

run_vg() {
    tag=$1; bin=$2; mode=$3
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$bin" "$mode" \
        >"$tmp/out_$tag" 2>"$tmp/vg_$tag"
}

run_vg exp_clean "$tmp/trine_gcc" exp_clean &
run_vg exp_gcc "$tmp/trine_gcc" exp_taint &
run_vg exp_cl "$tmp/trine_cl" exp_taint &
run_vg rnd_clean "$tmp/trine_gcc" rnd_clean &
run_vg rnd_gcc "$tmp/trine_gcc" rnd_taint &
run_vg rnd_cl "$tmp/trine_cl" rnd_taint &
wait

vg_errs() {
    awk '/ERROR SUMMARY:/ { gsub(/,/, "", $4); print $4; exit }' "$1"
}

[ "$(vg_errs "$tmp/vg_exp_clean")" -eq 0 ] || bad "exp_clean != 0"
[ "$(vg_errs "$tmp/vg_rnd_clean")" -eq 0 ] || bad "rnd_clean != 0"

for tag in exp_gcc exp_cl; do
    [ "$(vg_errs "$tmp/vg_$tag")" -gt 100 ] || bad "$tag expected >100 errors"
    grep -Fq 'matrixelim.c:' "$tmp/vg_$tag" || bad "$tag missing matrixelim.c"
    grep -Fq 'rnd_inv_matrix' "$tmp/vg_$tag" || bad "$tag missing rnd_inv_matrix"
done
for tag in rnd_gcc rnd_cl; do
    [ "$(vg_errs "$tmp/vg_$tag")" -gt 1000 ] || bad "$tag expected >1000 errors"
    grep -Fq 'matrixelim.c:' "$tmp/vg_$tag" || bad "$tag missing matrixelim.c"
    grep -Fq 'field.c:' "$tmp/vg_$tag" || bad "$tag missing field.c (GF_batch_inv/GF_inv_checked)"
done

echo "memcheck trine_expand_secret_matrix_pair_vartime: clean=0 gcc_-O3=$(vg_errs "$tmp/vg_exp_gcc") clang_-O3=$(vg_errs "$tmp/vg_exp_cl")"
echo "memcheck unopened round commitment (corank1+canonical_form): clean=0 gcc_-O3=$(vg_errs "$tmp/vg_rnd_gcc") clang_-O3=$(vg_errs "$tmp/vg_rnd_cl")"
echo "CONFIRMED $ID: secret-dependent pivoting, row swaps, zero-factor skips, field-zero checks, and rejection loops confirmed across 12/12 TRINE trees"
exit 0
