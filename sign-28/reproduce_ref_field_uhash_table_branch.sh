#!/bin/sh
# sign-28-13 (GitHub #603): All 6/6 SYDO Reference trees (0/6 Optimized C++
# PCLMULQDQ trees) perform secret-nibble indexed lookups into 1,152-byte
# stack tables `uint64_t table[16][9]` (18 aggregate 64B line-equivalents,
# up to 19 physical lines depending on alignment) and `if (v != 0u)`
# branches in `src/field.c` and `src/universal_hashing_impl.inc` (plus bit-skip
# branches in `gf64_mul_wide_low`/`gf64_reduce` and `has_high_bits`).
# Also verifies the public-value distinction on `sydo_ref_uhash_secpar64_update`,
# where `key->key` nibbles derive from public Fiat-Shamir challenge `chal2`.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="sign-28-13"

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }
skip() { printf 'SKIP %s: %s\n' "$ID" "$1"; exit 77; }

for tool in gcc g++ objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || skip "$tool unavailable"
done
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 ||
    skip "valgrind/memcheck.h unavailable"
printf 'int main(){return 0;}\n' | g++ -x c++ -std=c++23 -mavx2 -maes -mpclmul -msse4.1 -c -o /dev/null - >/dev/null 2>&1 ||
    skip "g++ lacks -std=c++23/-mavx2/-mpclmul"

CLANG=""
for c in /usr/bin/clang clang; do
    if command -v "$c" >/dev/null 2>&1 && "$c" --version 2>/dev/null | grep -q 'Target: x86_64'; then
        CLANG=$c
        break
    fi
done
[ -n "$CLANG" ] || skip "host x86_64 clang unavailable"

IMPL_REAL="$ROOT/sign-28/Implementations"
[ -d "$IMPL_REAL/Reference_Implementation/sydo_512s" ] || skip "sign-28 trees missing"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign28_ref_field_uhash.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
ln -s "$IMPL_REAL" "$tmp/impl"
IMPL="$tmp/impl"

CLANGXX=""
CLANGXX_EXTRA=""
GCC_LIBDIR=""
libstd=$(g++ -print-file-name=libstdc++.so 2>/dev/null || true)
if [ -n "$libstd" ] && [ "$libstd" != "libstdc++.so" ]; then
    GCC_LIBDIR=$(dirname -- "$libstd")
fi
for x_try in /usr/bin/clang++ clang++; do
    command -v "$x_try" >/dev/null 2>&1 || continue
    "$x_try" --version 2>/dev/null | grep -q 'Target: x86_64' || continue
    for xextra in "" ${GCC_LIBDIR:+"--gcc-install-dir=$GCC_LIBDIR"}; do
        if printf '#include <array>\nint main(){std::array<int,2> a{};return a[0];}\n' \
            | "$x_try" $xextra -x c++ -std=c++23 -mavx2 -maes -mpclmul -msse4.1 - -o "$tmp/x_probe" >/dev/null 2>&1 \
            && "$tmp/x_probe" >/dev/null 2>&1; then
            CLANGXX="$x_try"
            CLANGXX_EXTRA="$xextra"
            break 2
        fi
    done
done
rm -f "$tmp/x_probe"

# 1. Source audit across all 6 Reference trees and all 6 Optimized trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || bad "source audit failed"
import hashlib, pathlib, sys

impl = pathlib.Path(sys.argv[1])
sets = ("sydo_160s", "sydo_160f", "sydo_256s", "sydo_256f", "sydo_512s", "sydo_512f")
f_shas, u_shas = set(), set()

for s in sets:
    rd = impl / "Reference_Implementation" / s / "src"
    od = impl / "Optimized_Implementation" / s / "src"
    fb = (rd / "field.c").read_bytes()
    ub = (rd / "universal_hashing_impl.inc").read_bytes()
    f_shas.add(hashlib.sha256(fb).hexdigest()[:16])
    u_shas.add(hashlib.sha256(ub).hexdigest()[:16])

    ft = fb.decode("utf-8")
    ut = ub.decode("utf-8")
    assert "uint64_t table[16][9];" in ft and "if (v != 0u)" in ft, s
    assert ut.count("uint64_t table[16][9];") == 2 and ut.count("if (v != 0u)") == 2, s

    blk_opt = (od / "avx2" / "block_impl.hpp").read_text(encoding="utf-8")
    poly_opt = (od / "avx2" / "polynomials_impl.hpp").read_text(encoding="utf-8")
    uh_opt = (od / "universal_hash.hpp").read_text(encoding="utf-8")
    assert "_mm_clmulepi64_si128" in blk_opt, s
    assert "table[16][9]" not in poly_opt and "table[16][9]" not in uh_opt, s

assert f_shas == {"b2c5208921554782"}, f_shas
assert u_shas == {"ab8924627b0b9b91"}, u_shas
print("source: 6/6 Reference trees share identical field.c (b2c5208921554782) and universal_hashing_impl.inc (ab8924627b0b9b91) with 1,152 B table[16][9]; 6/6 Optimized use PCLMULQDQ")
PY

# 2. Disassembly check on Reference sydo_512s (GCC & Clang -O2/-O3) vs Optimized PCLMULQDQ
REF512="$IMPL/Reference_Implementation/sydo_512s"
OPT512="$IMPL/Optimized_Implementation/sydo_512s"
RINC="-I$REF512 -I$REF512/src -I$REF512/lib -I$REF512/lib/blake2/ref -DSYDO_REF_NGCC"

for opt in O2 O3; do
    gcc -$opt -std=c11 -w $RINC -c "$REF512/src/field.c" -o "$tmp/field_gcc_${opt}.o" &
    "$CLANG" -$opt -std=c11 -w $RINC -c "$REF512/src/field.c" -o "$tmp/field_cl_${opt}.o" &
    gcc -$opt -std=c11 -w $RINC -c "$REF512/src/universal_hashing.c" -o "$tmp/uh_gcc_${opt}.o" &
    "$CLANG" -$opt -std=c11 -w $RINC -c "$REF512/src/universal_hashing.c" -o "$tmp/uh_cl_${opt}.o" &
done
wait

for obj in field_gcc_O2 field_gcc_O3 field_cl_O2 field_cl_O3 uh_gcc_O2 uh_gcc_O3 uh_cl_O2 uh_cl_O3; do
    dis=$(objdump -d --no-show-raw-insn "$tmp/${obj}.o")
    printf '%s\n' "$dis" | grep -Eq 'and[[:space:]]+\$0xf,' || bad "$obj missing nibble mask"
    printf '%s\n' "$dis" | grep -Eq '\bj(e|ne)\b' || bad "$obj missing nibble branch"
done

# 3. Reference Valgrind Memcheck driver (field_mul, vole_check_sender, and public-chal2 control)
cat > "$tmp/ref_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "src/sydo.h"
#include "src/internal.h"
#include "src/field.h"
#include "src/uhash.h"
#include "src/vole_check.h"

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];
    const sydo_ref_paramset_t *params = sydo_ref_get_paramset_by_name("sydo_512s");
    if (!params) return 2;
    const size_t lbytes = sydo_ref_secpar_bytes(params);
    int do_taint = (strstr(mode, "taint") != NULL);

    if (strncmp(mode, "fmul_", 5) == 0) {
        uint8_t a[64], b[64], out[64];
        for (size_t i = 0; i < lbytes; i++) { a[i] = (uint8_t)(0x31 + i * 5); b[i] = (uint8_t)(0xA7 ^ (i * 11)); }
        if (do_taint) VALGRIND_MAKE_MEM_UNDEFINED(b, lbytes);
        for (int rep = 0; rep < 10; rep++) {
            sydo_ref_field_mul(out, a, b, params);
            a[0] ^= out[0];
        }
        VALGRIND_MAKE_MEM_DEFINED(out, lbytes);
        printf("%s out0=%02x\n", mode, out[0]);
        return 0;
    }

    if (strncmp(mode, "vole_", 5) == 0) {
        const size_t col_bytes = sydo_ref_vole_col_blocks(params) * (SYDO_REF_VOLE_BLOCK_BITS / 8u);
        const size_t chal_bytes = sydo_ref_vole_check_challenge_size(params);
        const size_t proof_bytes = sydo_ref_vole_check_proof_size(params);
        const size_t tr_bytes = sydo_ref_vole_check_transcript_size(params);
        uint8_t *u = (uint8_t *)calloc(1, col_bytes);
        uint8_t *v = (uint8_t *)calloc(params->secpar_bits, col_bytes);
        uint8_t *chal = (uint8_t *)calloc(1, chal_bytes);
        uint8_t *proof = (uint8_t *)calloc(1, proof_bytes);
        uint8_t *tr = (uint8_t *)calloc(1, tr_bytes);
        if (!u || !v || !chal || !proof || !tr) return 3;
        for (size_t i = 0; i < col_bytes; i++) u[i] = (uint8_t)(0x53 + i * 7);
        for (size_t i = 0; i < chal_bytes; i++) chal[i] = (uint8_t)(0x19 + i * 3);
        if (do_taint) {
            VALGRIND_MAKE_MEM_UNDEFINED(u, col_bytes);
            VALGRIND_MAKE_MEM_UNDEFINED(v, params->secpar_bits * col_bytes);
        }
        bool ok = sydo_ref_vole_check_sender(params, u, v, chal, proof, tr, tr_bytes);
        VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof(ok));
        VALGRIND_MAKE_MEM_DEFINED(proof, proof_bytes);
        printf("%s ok=%d p0=%02x\n", mode, ok ? 1 : 0, proof[0]);
        free(u); free(v); free(chal); free(proof); free(tr);
        return ok ? 0 : 4;
    }

    if (strcmp(mode, "uh64_pubchal") == 0) {
        /* Public-value rule verification: state and input are secret (tainted),
         * while key64 derives from public Fiat-Shamir challenge chal2 (defined). */
        sydo_ref_uhash_secpar64_key_t key;
        sydo_ref_uhash_secpar64_state_t st;
        uint8_t input[64], out[64];
        sydo_ref_uhash_secpar64_key_init(&key, UINT64_C(0x9e3779b97f4a7c15));
        sydo_ref_uhash_secpar64_state_init(&st, 4);
        for (size_t i = 0; i < 64; i++) { st.state[i] = (uint8_t)(i + 1); input[i] = (uint8_t)(0xC3 ^ i); }
        VALGRIND_MAKE_MEM_UNDEFINED(st.state, sizeof(st.state));
        VALGRIND_MAKE_MEM_UNDEFINED(input, sizeof(input));
        sydo_ref_uhash_secpar64_update(&st, &key, input, params);
        sydo_ref_uhash_secpar64_finalize(&st, out, params);
        VALGRIND_MAKE_MEM_DEFINED(out, sizeof(out));
        printf("uh64_pubchal out0=%02x\n", out[0]);
        return 0;
    }
    return 2;
}
EOF

# 4. Optimized C++ negative-control driver (sydo_vole_check_sender + QuickSilver with u, v, u_ext tainted)
cat > "$tmp/opt_drv.cpp" <<'EOF'
#include "src/api_common.inc"
#include "src/sd_owf_proof.inc"
#include <valgrind/memcheck.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using P = sydo::sydo_160_f;

int main(void) {
    using CP = P::CONSTS;
    using OC = P::OWF_CONSTS;
    constexpr auto S = P::secpar_v;

    sydo::vole_block *u = reinterpret_cast<sydo::vole_block *>(
        aligned_alloc(alignof(sydo::vole_block), CP::VOLE_COL_BLOCKS * sizeof(sydo::vole_block)));
    sydo::vole_block *v = reinterpret_cast<sydo::vole_block *>(
        aligned_alloc(alignof(sydo::vole_block), P::secpar_bits * CP::VOLE_COL_BLOCKS * sizeof(sydo::vole_block)));
    std::memset(u, 0x5A, CP::VOLE_COL_BLOCKS * sizeof(sydo::vole_block));
    std::memset(v, 0x3C, P::secpar_bits * CP::VOLE_COL_BLOCKS * sizeof(sydo::vole_block));

    std::array<uint8_t, CP::VOLE_CHECK::CHALLENGE_BYTES> chal1{};
    std::array<uint8_t, CP::QS::CHALLENGE_BYTES> chal2{};
    for (size_t i = 0; i < chal1.size(); i++) chal1[i] = static_cast<uint8_t>(0x11 + i);
    for (size_t i = 0; i < chal2.size(); i++) chal2[i] = static_cast<uint8_t>(0x41 + i);
    std::array<uint8_t, CP::VOLE_CHECK::PROOF_BYTES> vc_proof{};

    VALGRIND_MAKE_MEM_UNDEFINED(u, CP::VOLE_COL_BLOCKS * sizeof(sydo::vole_block));
    VALGRIND_MAKE_MEM_UNDEFINED(v, P::secpar_bits * CP::VOLE_COL_BLOCKS * sizeof(sydo::vole_block));

    sydo::hash_state hasher;
    hasher.init(S);
    hasher.reserve(chal1.size() + vc_proof.size() + 16);
    sydo::sydo_vole_check_sender<P>(u, v, chal1.data(), vc_proof.data(), hasher);

    constexpr size_t u_ext_bytes = P::witness_extended_bytes + (OC::QS_DEGREE - 1) * P::secpar_bytes;
    constexpr size_t u_ext_alloc = ((u_ext_bytes + sizeof(sydo::vole_block) - 1) / sizeof(sydo::vole_block)) * sizeof(sydo::vole_block);
    uint8_t *u_ext = reinterpret_cast<uint8_t *>(aligned_alloc(alignof(sydo::vole_block), u_ext_alloc));
    auto *macs = reinterpret_cast<sydo::block_secpar<S> *>(
        aligned_alloc(alignof(sydo::block_secpar<S>), CP::QUICKSILVER_ROWS_PADDED * sizeof(sydo::block_secpar<S>)));
    auto *macs_ext = reinterpret_cast<sydo::block_secpar<S> *>(
        aligned_alloc(alignof(sydo::block_secpar<S>), CP::QUICKSILVER_ROWS_PADDED_EXTENDED * sizeof(sydo::block_secpar<S>)));
    std::memset(u_ext, 0xA5, u_ext_alloc);
    VALGRIND_MAKE_MEM_UNDEFINED(u_ext, u_ext_alloc);

    sydo::sydo_detail::compute_macs_extended<P>(macs_ext, v, macs);
    sydo::sydo_public_key<P> pk{};
    sydo::quicksilver_state<S, false, OC::QS_DEGREE, P::quicksilver_term_v> qs(
        u_ext, macs_ext, OC::OWF_NUM_CONSTRAINTS, chal2.data());
    uint8_t folded[OC::QS_DEGREE * sydo::sydo_secpar_to_bytes(S)] = {0};
    sydo::sydo_owf_constraints(&qs, &pk, folded);
    std::array<uint8_t, CP::QS::PROOF_BYTES> qs_proof{};
    std::array<uint8_t, CP::QS::CHECK_BYTES> qs_check{};
    qs.prove(P::witness_extended_bytes * 8, qs_proof.data(), qs_check.data());

    VALGRIND_MAKE_MEM_DEFINED(vc_proof.data(), vc_proof.size());
    VALGRIND_MAKE_MEM_DEFINED(qs_proof.data(), qs_proof.size());
    std::printf("opt_160f vc0=%02x qs0=%02x\n", vc_proof[0], qs_proof[0]);
    std::free(u); std::free(v); std::free(u_ext); std::free(macs); std::free(macs_ext);
    return 0;
}
EOF

REF_SRCS="src/aes.c src/bavc.c src/compat.c src/fields.c src/randomness.c src/sydo.c src/field.c src/hash.c src/macs.c src/primitives.c src/quicksilver.c src/rsd.c src/vole_check.c src/universal_hashing.c src/utils.c src/vole.c lib/auxfunc.c lib/drng.c lib/blake2/ref/blake2b-ref.c"

build_ref_bin() {
    cc=$1; out=$2
    (
        cd "$REF512"
        # shellcheck disable=SC2086
        "$cc" -O3 -g -DNDEBUG -std=c11 -w $RINC "$tmp/ref_drv.c" $REF_SRCS -o "$out"
    )
}

OPT160="$IMPL/Optimized_Implementation/sydo_160f"
build_opt_bin() {
    cc=$1; cxx=$2; xextra=$3; out=$4
    odir="$tmp/obj_${out##*/}"
    mkdir -p "$odir"
    oinc="-I$OPT160 -I$OPT160/src -I$OPT160/lib -I$OPT160/lib/blake2/sse -DSYDO_API_PARAM_TYPE=sydo_160_f"
    objs=""
    for f in lib/auxfunc.c lib/blake2/sse/blake2b.c lib/blake2/sse/blake2xb.c; do
        o="$odir/$(printf '%s' "$f" | tr '/' '_').o"
        "$cc" -O3 -g0 -DNDEBUG -std=c23 -mavx2 -maes -mpclmul -msse4.1 -w $oinc -c "$OPT160/$f" -o "$o" &
        objs="$objs $o"
    done
    for f in src/avx2/aes_impl.cpp src/polynomials_constants.cpp src/profile.cpp; do
        o="$odir/$(printf '%s' "$f" | tr '/' '_').o"
        # shellcheck disable=SC2086
        "$cxx" $xextra -O3 -g0 -DNDEBUG -std=c++23 -mavx2 -maes -mpclmul -msse4.1 -w $oinc -c "$OPT160/$f" -o "$o" &
        objs="$objs $o"
    done
    o_drv="$odir/opt_drv.o"
    # shellcheck disable=SC2086
    "$cxx" $xextra -O3 -g0 -DNDEBUG -std=c++23 -mavx2 -maes -mpclmul -msse4.1 -w $oinc -c "$tmp/opt_drv.cpp" -o "$o_drv" &
    wait
    # shellcheck disable=SC2086
    "$cxx" $xextra -O3 -g0 $o_drv $objs -o "$out"
}

build_ref_bin gcc "$tmp/ref_gcc" &
build_ref_bin "$CLANG" "$tmp/ref_cl" &
build_opt_bin gcc g++ "" "$tmp/opt_gxx" &
if [ -n "$CLANGXX" ]; then
    build_opt_bin "$CLANG" "$CLANGXX" "$CLANGXX_EXTRA" "$tmp/opt_clxx" &
fi
wait

clmul_cnt=$(objdump -d --no-show-raw-insn "$tmp/opt_gxx" | grep -Ec 'vpclmul|pclmul' || true)
[ "$clmul_cnt" -ge 4 ] || bad "Optimized binary missing pclmul ($clmul_cnt)"
echo "disasm: Reference field.o & universal_hashing.o emit nibble mask+branch across gcc/clang -O2/-O3; Optimized binary emits $clmul_cnt vpclmul/pclmul insns"

run_vg() {
    tag=$1; bin=$2; arg=${3:-}
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$bin" $arg \
        >"$tmp/out_$tag" 2>"$tmp/vg_$tag"
}

run_vg fmul_clean "$tmp/ref_gcc" fmul_clean &
run_vg fmul_gcc "$tmp/ref_gcc" fmul_taint &
run_vg fmul_cl "$tmp/ref_cl" fmul_taint &
run_vg vole_clean "$tmp/ref_gcc" vole_clean &
run_vg vole_gcc "$tmp/ref_gcc" vole_taint &
run_vg vole_cl "$tmp/ref_cl" vole_taint &
run_vg uh64_pub "$tmp/ref_gcc" uh64_pubchal &
run_vg opt_gxx "$tmp/opt_gxx" &
if [ -n "$CLANGXX" ]; then
    run_vg opt_clxx "$tmp/opt_clxx" &
fi
wait

vg_errs() {
    awk '/ERROR SUMMARY:/ { gsub(/,/, "", $4); print $4; exit }' "$1"
}

[ "$(vg_errs "$tmp/vg_fmul_clean")" -eq 0 ] || bad "fmul_clean != 0"
[ "$(vg_errs "$tmp/vg_fmul_gcc")" -gt 0 ] || bad "fmul_gcc == 0"
[ "$(vg_errs "$tmp/vg_fmul_cl")" -gt 0 ] || bad "fmul_cl == 0"
[ "$(vg_errs "$tmp/vg_vole_clean")" -eq 0 ] || bad "vole_clean != 0"
[ "$(vg_errs "$tmp/vg_vole_gcc")" -gt 0 ] || bad "vole_gcc == 0"
[ "$(vg_errs "$tmp/vg_vole_cl")" -gt 0 ] || bad "vole_cl == 0"
uh64_idx_errs=$(grep -c 'Use of uninitialised value' "$tmp/vg_uh64_pub" || true)
uh64_red_errs=$(vg_errs "$tmp/vg_uh64_pub")
[ "$uh64_idx_errs" -eq 0 ] && [ "$uh64_red_errs" -gt 0 ] ||
    bad "uh64_pubchal expected 0 table-index errors and >0 reduction-branch errors (idx=$uh64_idx_errs red=$uh64_red_errs)"
[ "$(vg_errs "$tmp/vg_opt_gxx")" -eq 0 ] || bad "Optimized g++ expected 0 errors"
if [ -n "$CLANGXX" ]; then
    [ "$(vg_errs "$tmp/vg_opt_clxx")" -eq 0 ] || bad "Optimized clang++ expected 0 errors"
fi

echo "memcheck Ref sydo_512s: fmul clean=0 gcc=$(vg_errs "$tmp/vg_fmul_gcc") clang=$(vg_errs "$tmp/vg_fmul_cl") | vole_check clean=0 gcc=$(vg_errs "$tmp/vg_vole_gcc") clang=$(vg_errs "$tmp/vg_vole_cl") | uhash_secpar64(public chal2): table_idx_errs=0 reduce_branch_errs=$uh64_red_errs"
echo "memcheck Opt sydo_160f (PCLMULQDQ, u+v+u_ext tainted): g++=0${CLANGXX:+ clang++=0}"
echo "CONFIRMED $ID: 6/6 SYDO Reference trees perform secret-nibble 1,152 B table[16][9] lookups and branches in field.c & universal_hashing_impl.inc (0/6 Optimized trees affected)"
exit 0
