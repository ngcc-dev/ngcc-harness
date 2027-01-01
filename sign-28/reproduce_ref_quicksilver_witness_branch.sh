#!/bin/sh
# sign-28-14 (GitHub #622): All 6/6 SYDO Reference trees (`src/quicksilver.c`;
# 0/6 Optimized C++ trees) branch directly on raw unmasked secret RSD witness
# bits across 16 `if (...)` sites in `emit_membership_constraints_prover`
# (:830-916) and 13 `if (...)` sites in `add_folded_ip_direct_prover`
# (:1196-1317) during signing. Rated Low because all 6 Optimized trees already
# supply a constant-time SIMD masked QuickSilver implementation (0 Valgrind
# errors) and replacing the 29 `if (bit)` sites in Reference `quicksilver.c`
# with arithmetic byte masks is a local single-file fix.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="sign-28-14"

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
[ -d "$IMPL_REAL/Reference_Implementation/sydo_160f" ] || skip "sign-28 trees missing"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign28_ref_qs_branch.XXXXXX")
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
memb_lines = (830, 833, 851, 856, 861, 866, 872, 877, 882, 887, 892, 897, 903, 906, 911, 916)
ip_lines = (1196, 1215, 1218, 1221, 1263, 1266, 1269, 1272, 1275, 1278, 1281, 1314, 1317)
qs_shas = set()

for s in sets:
    rd = impl / "Reference_Implementation" / s / "src"
    od = impl / "Optimized_Implementation" / s / "src"
    qb = (rd / "quicksilver.c").read_bytes()
    qs_shas.add(hashlib.sha256(qb).hexdigest()[:16])
    lines = qb.decode("utf-8").splitlines()
    for ln in memb_lines + ip_lines:
        assert "if (cache->" in lines[ln - 1], (s, ln, lines[ln - 1])

    qsh = (od / "quicksilver.hpp").read_text(encoding="utf-8")
    owf = (od / "sd_owf_proof.inc").read_text(encoding="utf-8")
    assert "poly1_to_bit_mask" in qsh or "add_mul_poly1_mask_polysecpar" in owf, s
    assert "sydo_owf_fold_stage_prover_ct" in owf, s

assert qs_shas == {"fee4555b066747d5"}, qs_shas
print("source: 6/6 Reference quicksilver.c identical (fee4555b066747d5) with 16+13=29 witness-bit if(cache->...) sites; 6/6 Optimized use branchless poly1 SIMD masks")
PY

# 2. Disassembly line-mapped conditional jump check across GCC & Clang (-O2, -O3)
REF160="$IMPL/Reference_Implementation/sydo_160f"
OPT160="$IMPL/Optimized_Implementation/sydo_160f"
RINC="-I$REF160 -I$REF160/src -I$REF160/lib -I$REF160/lib/blake2/ref -DSYDO_REF_NGCC"

for opt in O2 O3; do
    gcc -$opt -g -std=c11 -w $RINC -c "$REF160/src/quicksilver.c" -o "$tmp/qs_gcc_${opt}.o" &
    "$CLANG" -$opt -g -std=c11 -w $RINC -c "$REF160/src/quicksilver.c" -o "$tmp/qs_cl_${opt}.o" &
done
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp" <<'PY' || bad "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
memb_set = {830, 833, 851, 856, 861, 866, 872, 877, 882, 887, 892, 897, 903, 906, 911, 916}
ip_set = {1196, 1215, 1218, 1221, 1263, 1266, 1269, 1272, 1275, 1278, 1281, 1314, 1317}

for cc in ("gcc", "cl"):
    for opt in ("O2", "O3"):
        dis = subprocess.check_output(
            ["objdump", "-d", "-l", "--no-show-raw-insn", str(tmp / f"qs_{cc}_{opt}.o")],
            text=True,
        )
        cur_ln = None
        hit_m, hit_ip = set(), set()
        cnt_m, cnt_ip = 0, 0
        for line in dis.splitlines():
            m = re.search(r"quicksilver\.c:(\d+)", line)
            if m:
                cur_ln = int(m.group(1))
                continue
            if cur_ln and re.search(r"\s+[0-9a-f]+:\s*j(?:e|ne)\b", line):
                if cur_ln in memb_set:
                    hit_m.add(cur_ln)
                    cnt_m += 1
                elif cur_ln in ip_set:
                    hit_ip.add(cur_ln)
                    cnt_ip += 1
        assert len(hit_m) == 16 and len(hit_ip) == 13, (cc, opt, len(hit_m), len(hit_ip))
        print(f"disasm(quicksilver.o {cc}_{opt}): membership={len(hit_m)}/16 lines ({cnt_m} jcc), folded_ip={len(hit_ip)}/13 lines ({cnt_ip} jcc)")
PY

# 3. Local masked quicksilver.c control (replacing all 29 witness-bit branches with byte masks)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$REF160/src/quicksilver.c" "$tmp/quicksilver_ct.c" <<'PY' || bad "patching quicksilver.c failed"
import pathlib, re, sys

txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")

helper = """static inline void ct_xor_masked(uint8_t* dst, const uint8_t* src, size_t len, uint8_t bit) {
  uint8_t m = (uint8_t)(0u - (uint8_t)(bit & 1u));
  __asm__ volatile("" : "+r"(m));
  for (size_t b = 0; b != len; ++b) {
    dst[b] ^= (uint8_t)(src[b] & m);
  }
}
"""
txt = txt.replace("static void emit_membership_constraints_prover(", helper + "\nstatic void emit_membership_constraints_prover(", 1)

# Replace memcpy under witness condition (coeff2[1] and coeff4[3] start zeroed via memset)
txt = re.sub(
    r"if \((cache->(?:a0|a1)[^\n]+?)\) \{\s*memcpy\(([^,]+),\s*([^,]+),\s*lambda_bytes\);\s*\}",
    r"ct_xor_masked(\2, \3, lambda_bytes, (uint8_t)(\1));",
    txt,
)
# Replace loop XORs under witness condition in emit_membership_constraints_prover
txt = re.sub(
    r"if \((cache->(?:a0|a1)[^\n]+?)\) \{\s*for \(size_t b = 0; b != lambda_bytes; \+\+b\) \{\s*([^\[]+\[[^\]]+\])\[b\] \^= ([^;]+?)\[b\];\s*\}\s*\}",
    r"ct_xor_masked(\2, \3, lambda_bytes, (uint8_t)(\1));",
    txt,
)
# Replace else if (cache->a0[i]) before plain if (cache->...) in add_folded_ip_direct_prover
txt = re.sub(
    r"if \(t < SYDO_REF_RSD_BLOCK1_WEIGHT\) \{\s*if \((cache->a0\[i\])\) \{\s*field_xor_inplace\(([^,]+),\s*([^,]+),\s*lambda_bytes\);\s*\}\s*\} else if \((cache->a0\[i\])\) \{\s*field_xor_inplace\(([^,]+),\s*([^,]+),\s*lambda_bytes\);\s*\}",
    r"if (t < SYDO_REF_RSD_BLOCK1_WEIGHT) { ct_xor_masked(\2, \3, lambda_bytes, \1); } else { ct_xor_masked(\5, \6, lambda_bytes, \4); }",
    txt,
)
# Replace remaining field_xor_inplace under witness condition
txt = re.sub(
    r"if \((cache->(?:a0|a1|u2|u3)\[[^\]]+\])\) \{\s*field_xor_inplace\(([^,]+),\s*([^,]+),\s*lambda_bytes\);\s*\}",
    r"ct_xor_masked(\2, \3, lambda_bytes, \1);",
    txt,
)
assert "if (cache->" not in txt, "leftover if (cache->...) branch!"
pathlib.Path(sys.argv[2]).write_text(txt, encoding="utf-8")
PY

cat > "$tmp/ref_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "src/sydo.h"
#include "src/internal.h"
#include "src/macs.h"
#include "src/quicksilver.h"

int main(int argc, char **argv) {
    int do_taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    const char *pfile = argc > 2 ? argv[2] : NULL;
    const sydo_ref_paramset_t *params = sydo_ref_get_paramset_by_name("sydo_160f");
    if (!params) return 2;
    const size_t lbytes = sydo_ref_secpar_bytes(params);
    const size_t wext_only = sydo_ref_witness_extended_bytes(params);
    const size_t wext_total = wext_only + (SYDO_REF_RSD_QS_DEGREE - 1u) * lbytes;
    const size_t macs_bytes = sydo_ref_quicksilver_rows_padded_extended(params) * lbytes;
    const size_t chal_bytes = sydo_ref_qs_challenge_bytes(params);
    const size_t proof_bytes = sydo_ref_qs_proof_bytes(params);

    uint8_t *pk = (uint8_t *)calloc(1, params->public_key_size);
    uint8_t *chal = (uint8_t *)calloc(1, chal_bytes);
    uint8_t *wext = (uint8_t *)calloc(1, wext_total);
    uint8_t *macs = (uint8_t *)calloc(1, macs_bytes);
    uint8_t *proof = (uint8_t *)calloc(1, proof_bytes);
    uint8_t *check = (uint8_t *)calloc(1, lbytes);
    if (!pk || !chal || !wext || !macs || !proof || !check) return 3;

    for (size_t i = 0; i < params->public_key_size; i++) pk[i] = (uint8_t)(0x11 + i * 3);
    for (size_t i = 0; i < chal_bytes; i++) chal[i] = (uint8_t)(0x23 + i * 5);
    for (size_t i = 0; i < wext_total; i++) wext[i] = (uint8_t)(0xA5 ^ (i * 13));
    for (size_t i = 0; i < macs_bytes; i++) macs[i] = (uint8_t)(0x5C + i * 7);

    /* Single call per process (rank_table uses only public indices 0..55) */
    if (do_taint) {
        /* Taint ONLY the RSD witness bits; leave VOLE masks, MACs, pk, challenge defined */
        VALGRIND_MAKE_MEM_UNDEFINED(wext, wext_only);
    }
    bool ok = sydo_ref_qs_prove_rsd(params, pk, chal, wext, macs, proof, check);
    VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof(ok));
    VALGRIND_MAKE_MEM_DEFINED(proof, proof_bytes);
    VALGRIND_MAKE_MEM_DEFINED(check, lbytes);
    if (pfile) {
        FILE *f = fopen(pfile, "wb");
        if (!f || fwrite(proof, 1, proof_bytes, f) != proof_bytes ||
            fwrite(check, 1, lbytes, f) != lbytes) return 5;
        fclose(f);
    }
    printf("mode=%s ok=%d p0=%02x c0=%02x\n", do_taint ? "taint" : "clean", ok ? 1 : 0, proof[0], check[0]);
    free(pk); free(chal); free(wext); free(macs); free(proof); free(check);
    return ok ? 0 : 6;
}
EOF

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

    constexpr size_t u_ext_bytes = P::witness_extended_bytes + (OC::QS_DEGREE - 1) * P::secpar_bytes;
    constexpr size_t u_ext_alloc = ((u_ext_bytes + sizeof(sydo::vole_block) - 1) / sizeof(sydo::vole_block)) * sizeof(sydo::vole_block);
    uint8_t *u_ext = reinterpret_cast<uint8_t *>(aligned_alloc(alignof(sydo::vole_block), u_ext_alloc));
    auto *macs_ext = reinterpret_cast<sydo::block_secpar<S> *>(
        aligned_alloc(alignof(sydo::block_secpar<S>), CP::QUICKSILVER_ROWS_PADDED_EXTENDED * sizeof(sydo::block_secpar<S>)));
    std::memset(u_ext, 0xA5, u_ext_alloc);
    std::memset(macs_ext, 0x3C, CP::QUICKSILVER_ROWS_PADDED_EXTENDED * sizeof(sydo::block_secpar<S>));

    std::array<uint8_t, CP::QS::CHALLENGE_BYTES> chal2{};
    for (size_t i = 0; i < chal2.size(); i++) chal2[i] = static_cast<uint8_t>(0x23 + i);
    sydo::sydo_public_key<P> pk{};

    VALGRIND_MAKE_MEM_UNDEFINED(u_ext, u_ext_alloc);
    VALGRIND_MAKE_MEM_UNDEFINED(macs_ext, CP::QUICKSILVER_ROWS_PADDED_EXTENDED * sizeof(sydo::block_secpar<S>));

    sydo::quicksilver_state<S, false, OC::QS_DEGREE, P::quicksilver_term_v> qs(
        u_ext, macs_ext, OC::OWF_NUM_CONSTRAINTS, chal2.data());
    uint8_t folded[OC::QS_DEGREE * sydo::sydo_secpar_to_bytes(S)] = {0};
    sydo::sydo_owf_constraints(&qs, &pk, folded);
    std::array<uint8_t, CP::QS::PROOF_BYTES> qs_proof{};
    std::array<uint8_t, CP::QS::CHECK_BYTES> qs_check{};
    qs.prove(P::witness_extended_bytes * 8, qs_proof.data(), qs_check.data());

    VALGRIND_MAKE_MEM_DEFINED(qs_proof.data(), qs_proof.size());
    std::printf("opt_160f qs0=%02x\n", qs_proof[0]);
    std::free(u_ext); std::free(macs_ext);
    return 0;
}
EOF

REF_OTHER="src/aes.c src/bavc.c src/compat.c src/fields.c src/randomness.c src/sydo.c src/field.c src/hash.c src/macs.c src/primitives.c src/rsd.c src/vole_check.c src/universal_hashing.c src/utils.c src/vole.c lib/auxfunc.c lib/drng.c lib/blake2/ref/blake2b-ref.c"

mkdir -p "$tmp/ro_gcc" "$tmp/ro_cl"
for f in $REF_OTHER; do
    bn=$(printf '%s' "$f" | tr '/' '_').o
    gcc -O3 -gdwarf-4 -DNDEBUG -std=c11 -w $RINC -c "$REF160/$f" -o "$tmp/ro_gcc/$bn" &
    "$CLANG" -O3 -gdwarf-4 -DNDEBUG -std=c11 -w $RINC -c "$REF160/$f" -o "$tmp/ro_cl/$bn" &
done
gcc -O3 -gdwarf-4 -DNDEBUG -std=c11 -w $RINC -c "$tmp/ref_drv.c" -o "$tmp/ro_gcc/drv.o" &
"$CLANG" -O3 -gdwarf-4 -DNDEBUG -std=c11 -w $RINC -c "$tmp/ref_drv.c" -o "$tmp/ro_cl/drv.o" &
gcc -O3 -gdwarf-4 -DNDEBUG -std=c11 -w $RINC -c "$REF160/src/quicksilver.c" -o "$tmp/qs_bin_gcc.o" &
"$CLANG" -O3 -gdwarf-4 -DNDEBUG -std=c11 -w $RINC -c "$REF160/src/quicksilver.c" -o "$tmp/qs_bin_cl.o" &
gcc -O3 -gdwarf-4 -DNDEBUG -std=c11 -w $RINC -c "$tmp/quicksilver_ct.c" -o "$tmp/qs_bin_ct.o" &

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
    "$cxx" $xextra -O3 -fno-unroll-loops -g0 -DNDEBUG -std=c++23 -mavx2 -maes -mpclmul -msse4.1 -w $oinc -c "$tmp/opt_drv.cpp" -o "$o_drv" &
    wait
    # shellcheck disable=SC2086
    "$cxx" $xextra -O3 -g0 $o_drv $objs -o "$out"
}

build_opt_bin gcc g++ "" "$tmp/opt_gxx" &
if [ -n "$CLANGXX" ]; then
    build_opt_bin "$CLANG" "$CLANGXX" "$CLANGXX_EXTRA" "$tmp/opt_clxx" &
fi
wait
gcc -O3 "$tmp/qs_bin_gcc.o" "$tmp/ro_gcc"/*.o -o "$tmp/ref_gcc" &
"$CLANG" -O3 "$tmp/qs_bin_cl.o" "$tmp/ro_cl"/*.o -o "$tmp/ref_cl" &
gcc -O3 "$tmp/qs_bin_ct.o" "$tmp/ro_gcc"/*.o -o "$tmp/ref_gcc_ct" &
wait

run_vg() {
    tag=$1; bin=$2; mode=${3:-}; pf=${4:-}
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$bin" $mode $pf \
        >"$tmp/out_$tag" 2>"$tmp/vg_$tag"
}

run_vg ref_clean "$tmp/ref_gcc" clean "$tmp/p_orig.bin" &
run_vg ref_gcc "$tmp/ref_gcc" taint &
run_vg ref_cl "$tmp/ref_cl" taint &
run_vg ref_ct "$tmp/ref_gcc_ct" taint "$tmp/p_ct.bin" &
run_vg opt_gxx "$tmp/opt_gxx" &
if [ -n "$CLANGXX" ]; then
    run_vg opt_clxx "$tmp/opt_clxx" &
fi
wait

vg_errs() {
    awk '/ERROR SUMMARY:/ { gsub(/,/, "", $4); print $4; exit }' "$1"
}

[ "$(vg_errs "$tmp/vg_ref_clean")" -eq 0 ] || bad "ref_clean != 0"
cmp -s "$tmp/p_orig.bin" "$tmp/p_ct.bin" || bad "masked quicksilver_ct.c changed proof output"

# Count top-frame (`at 0x...`) branches inside quicksilver.c vs masked quicksilver_ct.c
qs_gcc_hits=$(grep -Ec 'at 0x[0-9A-Fa-f]+: .* \(([^()]*\/)?quicksilver\.c:' "$tmp/vg_ref_gcc" || true)
qs_cl_hits=$(grep -Ec 'at 0x[0-9A-Fa-f]+: .* \(([^()]*\/)?quicksilver\.c:' "$tmp/vg_ref_cl" || true)
qs_ct_hits=$(grep -Ec 'at 0x[0-9A-Fa-f]+: .* \(([^()]*\/)?quicksilver_ct\.c:' "$tmp/vg_ref_ct" || true)
[ "$qs_gcc_hits" -gt 10 ] && [ "$qs_cl_hits" -gt 10 ] && [ "$qs_ct_hits" -eq 0 ] ||
    bad "quicksilver top-frame counts unexpected: gcc=$qs_gcc_hits cl=$qs_cl_hits ct=$qs_ct_hits"

[ "$(vg_errs "$tmp/vg_opt_gxx")" -eq 0 ] || bad "Opt g++ expected 0 errors"
if [ -n "$CLANGXX" ]; then
    [ "$(vg_errs "$tmp/vg_opt_clxx")" -eq 0 ] || bad "Opt clang++ expected 0 errors"
fi

echo "memcheck Ref sydo_160f QuickSilver (witness-only taint): clean=0 | gcc quicksilver.c frames=$qs_gcc_hits | clang quicksilver.c frames=$qs_cl_hits | masked quicksilver_ct.c frames=$qs_ct_hits (proof match)"
echo "memcheck Opt sydo_160f QuickSilver (u_ext+macs_ext tainted): g++=0${CLANGXX:+ clang++=0}"
echo "CONFIRMED $ID: 6/6 SYDO Reference quicksilver.c trees branch on raw witness bits across 16+13 sites; 6/6 Optimized trees and local byte-mask control are branchless"
exit 0
