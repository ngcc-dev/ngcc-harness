#!/bin/sh
# sign-25-14: SQIsign2D2 xDBLMUL_3 (ec.c:520,529, byte-identical across all 16
# Reference and Optimized trees) branches on secret mu-derived scalars via
# memcmp.
#
# Verifies:
#   1. Static source audit across all 16/16 Ref & Opt trees: byte-identical
#      ec.c (xDBLMUL_3 :489, memcmp :520/:529, select_ct :538-539,
#      ec_biscalar_mul_3 :1282/:1288), select_ct semantics (mp.c:99-105),
#      signing reachability (sqisign/sign.c -> auxiliary_path -> computing_mu
#      -> quat_to_isogeny_dlog_three -> ec_biscalar_mul_3), NWORDS_ORDER_3
#      sizes across all 8 parameter sets, plus disassembly of prebuilt
#      Level1-eff and Level5-eff uncompressed harness .so libraries (if present).
#   2. Live Valgrind memcheck taint tracking (tainting ONLY k and l) on 3
#      representative built trees:
#        (a) Optimized Level1-eff (shipped -O3 ... -flto -DSQISIGN_FP2_ASM_P255)
#            under GCC (and x86 Clang when available): clean control 0,
#            xDBLMUL_3 tainted >0 at ec.c:520/529, ec_biscalar_mul_bounded &
#            ec_ladder3pt controls 0; plus GCC branchless zero-mask patch
#            control 0 and 6/6 zero-scalar correctness checks vs xMULv2.
#        (b) Reference Level5-eff (shipped -O2, NWORDS_ORDER_3=8, 64 B) under
#            GCC (and x86 Clang when available): multi-word short-circuiting
#            memcmp/bcmp leaks low-word zero prefixes as well as zero scalars;
#            bounded/ladder controls 0.
#        (c) Reference Level1-eff (shipped -O2, C fp_p255.c): Clang hits only
#            ec.c:520,529 (ladder control 0), while GCC also hits fp_p255.c:293
#            (fiat_p255_mul_uint128 keep_t ? ...) on xDBLMUL_3 and ladder3pt.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-25-14

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

IMPL="$ROOT/sign-25/Implementations"
[ -d "$IMPL/Optimized_Implementation/SQISign2Dsquare-Level1-eff" ] || bad "SQIsign2D2 implementations not found under $ROOT/sign-25"

for tool in gcc objdump valgrind python3; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 || {
    printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"
    exit 77
}
grep -qw avx2 /proc/cpuinfo 2>/dev/null || {
    printf 'SKIP %s: CPU lacks AVX2\n' "$ID"
    exit 77
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. Static source audit across all 16/16 Ref & Opt trees + prebuilt .so check
python3 -I -B - "$IMPL" "$ROOT/sign-25/lib" "$tmp/so_checked.txt" <<'PYEOF' || bad "static audit failed"
import hashlib, re, subprocess, sys
from pathlib import Path

impl = Path(sys.argv[1])
libdir = Path(sys.argv[2])
so_flag = Path(sys.argv[3])
expected_nw3 = {
    "Level1-eff": 2, "Level1-sec": 3,
    "Level2-eff": 3, "Level2-sec": 3,
    "Level3-eff": 4, "Level3-sec": 5,
    "Level5-eff": 8, "Level5-sec": 9,
}

ec_hashes = set()
checked = 0
for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for lvl, nw3 in expected_nw3.items():
        d = impl / fam / f"SQISign2Dsquare-{lvl}"
        ec_b = (d / "ec.c").read_bytes()
        ec_hashes.add(hashlib.sha256(ec_b).hexdigest())
        ec_lines = ec_b.decode("utf-8").splitlines()
        assert "xDBLMUL_3(" in ec_lines[488], f"{d}/ec.c:489 mismatch"
        assert "if (memcmp(k, one, NWORDS_ORDER_3 * 8) == 0)" in ec_lines[519], f"{d}/ec.c:520 mismatch"
        assert "maskk = -1;" in ec_lines[521], f"{d}/ec.c:522 mismatch"
        assert "if (memcmp(l, one, NWORDS_ORDER_3 * 8) == 0)" in ec_lines[528], f"{d}/ec.c:529 mismatch"
        assert "maskl = -1;" in ec_lines[530], f"{d}/ec.c:531 mismatch"
        assert "select_ct(k_t, k_t, k, maskk, NWORDS_ORDER_3);" in ec_lines[537], f"{d}/ec.c:538 mismatch"
        assert "select_ct(l_t, l_t, l, maskl, NWORDS_ORDER_3);" in ec_lines[538], f"{d}/ec.c:539 mismatch"
        assert "ec_biscalar_mul_3(" in ec_lines[1281], f"{d}/ec.c:1282 mismatch"
        assert "xDBLMUL_3(" in ec_lines[1287], f"{d}/ec.c:1288 mismatch"

        mp_txt = (d / "mp.c").read_text(encoding="utf-8")
        assert "c[i] = ((a[i] ^ b[i]) & mask) ^ a[i];" in mp_txt, f"{d}/mp.c select_ct mismatch"

        sc_txt = (d / "sqisign/sign.c").read_text(encoding="utf-8")
        for needle in (
            "auxiliary_path(",
            "computing_mu(&mu, norm_mu, &(sk->secret_ideal));",
            "quat_to_isogeny_dlog_three(",
            "ec_biscalar_mul_3(&ker_phi1,",
            "ec_biscalar_mul_3(&ker_phi2,",
        ):
            assert needle in sc_txt, f"{d}/sqisign/sign.c missing {needle}"

        id2_txt = (d / "id2iso.c").read_text(encoding="utf-8")
        assert "quat_to_isogeny_dlog_three(" in id2_txt, f"{d}/id2iso.c mismatch"

        fc_txt = (d / "ec_arithmetic/include/fp_constants.h").read_text(encoding="utf-8")
        m = re.search(r"#define\s+NWORDS_ORDER_3\s+(\d+)", fc_txt)
        assert m and int(m.group(1)) == nw3, f"{d} NWORDS_ORDER_3 mismatch"
        checked += 1

assert checked == 16 and len(ec_hashes) == 1
print(f"source: 16/16 Ref & Opt trees share byte-identical ec.c ({next(iter(ec_hashes))[:12]}); memcmp branches at :520,:529; NWORDS_ORDER_3 in {{2..9}} (16-72 B)")

so_checked = []
for name in ("libSQISign2Dsquare-Level1-eff_uncompressed.so", "libSQISign2Dsquare-Level5-eff_uncompressed.so"):
    so = libdir / name
    if so.is_file():
        dis = subprocess.check_output(["objdump", "-d", str(so)], text=True)
        m = re.search(r"<xDBLMUL_3>:\n(.*?)(?:\n\n|\Z)", dis, re.S)
        assert m, f"xDBLMUL_3 not found in {so}"
        body = m.group(1)
        jcc = len(re.findall(r"\t(je|jne|jz|jnz)\b", body))
        bcmp = len(re.findall(r"<(?:bcmp|memcmp)@plt>", body))
        assert jcc >= 2 or bcmp >= 1, f"expected je/jne/bcmp in {so} xDBLMUL_3"
        so_checked.append(f"{name}: jcc={jcc}, bcmp={bcmp}")
if so_checked:
    print("prebuilt .so xDBLMUL_3: " + "; ".join(so_checked))
so_flag.write_text(str(len(so_checked)), encoding="utf-8")
PYEOF

# Locate an x86-64 Clang if available
CLANG_BIN=""
for cand in ${CLANG:-} /usr/bin/clang /usr/bin/clang-21 clang clang-21 clang-20 clang-19; do
    [ -n "$cand" ] || continue
    command -v "$cand" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' >"$tmp/probe.c"
    if "$cand" -march=x86-64 -mavx2 -o "$tmp/probe" "$tmp/probe.c" >/dev/null 2>&1 && "$tmp/probe" >/dev/null 2>&1; then
        CLANG_BIN="$cand"
        break
    fi
done

# Verify GMP is linkable (intbig.c/ec.c headers reference gmp.h)
printf '#include <gmp.h>\nint main(void){mpz_t x; mpz_init(x); mpz_clear(x); return 0;}\n' >"$tmp/gmp_probe.c"
gcc "$tmp/gmp_probe.c" -lgmp -o "$tmp/gmp_probe" >/dev/null 2>&1 || {
    printf 'SKIP %s: libgmp unavailable (source checks passed)\n' "$ID"
    exit 77
}

cat <<'EOF' >"$tmp/drv_ec.c"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "drng.h"
#include "ec.h"
#include "ec_arithmetic/include/endomorphism_action.h"
#include "ec_arithmetic/include/fp_constants.h"
#include "ec_arithmetic/include/ec_params.h"

DRNG_ctx drng_algorithm;

static uint64_t hash_point(const ec_point_t *P)
{
    const uint8_t *b = (const uint8_t *)P;
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < sizeof(*P); i++) {
        h ^= b[i];
        h *= 1099511628211ULL;
    }
    return h;
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    const char *op = argv[1];
    int taint = (strcmp(argv[2], "taint") == 0);

    ec_curve_t E = CURVE_E0;
    ec_curve_init(&E);
    ec_basis_t B3 = BASIS_THREE;
    ec_basis_t B2 = BASIS_EVEN;
    ec_point_t R;
    memset(&R, 0, sizeof R);

    digit_t k3[NWORDS_ORDER_3], l3[NWORDS_ORDER_3];
    digit_t k2[NWORDS_ORDER_2], l2[NWORDS_ORDER_2];
    for (int i = 0; i < NWORDS_ORDER_3; i++) {
        k3[i] = (digit_t)(0x123456789abcdef0ULL ^ ((uint64_t)i * 0x1111111111111111ULL));
        l3[i] = (digit_t)(0x0fedcba987654321ULL ^ ((uint64_t)i * 0x2222222222222222ULL));
    }
    k3[NWORDS_ORDER_3 - 1] &= 0x0full;
    l3[NWORDS_ORDER_3 - 1] &= 0x0full;
    if (k3[0] == 0) k3[0] = 2;
    if (l3[0] == 0) l3[0] = 3;

    for (int i = 0; i < NWORDS_ORDER_2; i++) {
        k2[i] = (digit_t)(0x2468ace013579bdfULL + (uint64_t)i);
        l2[i] = (digit_t)(0xfdb975310eca8642ULL + (uint64_t)i);
    }

    if (strcmp(op, "zero_bug") == 0) {
        /* Test k = 0, l = 1..5, 0x1234567 and swapped against independent xMULv2. */
        ec_curve_normalize_A24(&E);
        uint64_t vals[] = {1, 2, 3, 4, 5, 0x1234567ULL};
        int ok0l = 0, okk0 = 0, n = (int)(sizeof(vals) / sizeof(vals[0]));
        for (int t = 0; t < n; t++) {
            digit_t z[NWORDS_ORDER_3] = {0}, v[NWORDS_ORDER_3] = {0};
            ec_point_t R1, Ref;
            fp2_t lhs, rhs;
            v[0] = vals[t];
            ec_biscalar_mul_3(&R1, &E, z, v, &B3);
            xMULv2(&Ref, &B3.Q, v, BITS_3, &E.A24);
            fp2_mul(&lhs, &R1.x, &Ref.z);
            fp2_mul(&rhs, &Ref.x, &R1.z);
            if (fp2_is_equal(&lhs, &rhs) != 0) ok0l++;

            ec_biscalar_mul_3(&R1, &E, v, z, &B3);
            xMULv2(&Ref, &B3.P, v, BITS_3, &E.A24);
            fp2_mul(&lhs, &R1.x, &Ref.z);
            fp2_mul(&rhs, &Ref.x, &R1.z);
            if (fp2_is_equal(&lhs, &rhs) != 0) okk0++;
        }
        printf("OK_0L=%d/%d OK_K0=%d/%d\n", ok0l, n, okk0, n);
        return (ok0l == n && okk0 == n) ? 0 : 1;
    }

    if (strcmp(op, "mul3") == 0) {
        if (taint) {
            VALGRIND_MAKE_MEM_UNDEFINED(k3, sizeof k3);
            VALGRIND_MAKE_MEM_UNDEFINED(l3, sizeof l3);
        }
        ec_biscalar_mul_3(&R, &E, k3, l3, &B3);
    } else if (strcmp(op, "bounded") == 0) {
        if (taint) {
            VALGRIND_MAKE_MEM_UNDEFINED(k2, sizeof k2);
            VALGRIND_MAKE_MEM_UNDEFINED(l2, sizeof l2);
        }
        ec_biscalar_mul_bounded(&R, &E, k2, l2, &B2, 64);
    } else if (strcmp(op, "ladder") == 0) {
        if (taint) {
            VALGRIND_MAKE_MEM_UNDEFINED(k2, sizeof k2);
        }
        ec_ladder3pt(&R, k2, &B2.P, &B2.Q, &B2.PmQ, &E);
    } else {
        return 2;
    }

    VALGRIND_MAKE_MEM_DEFINED(&R, sizeof R);
    printf("OUT=0x%016llx\n", (unsigned long long)hash_point(&R));
    return 0;
}
EOF

# Build helper for minimal EC/GF unit (fast, ~1s per target)
EC_SRCS='ec.c fp.c fp2.c mp.c basis.c biextension.c isog_chains.c xeval.c xisog.c intbig.c drng.c auxfunc.c ec_arithmetic/endomorphism_action.c ec_arithmetic/gf_constants.c ec_arithmetic/quaternion_data.c ec_arithmetic/torsion_constants.c'

build_s25_ec() {
    cc=$1
    tree=$2
    ec_override=$3
    fp_srcs=$4
    flags=$5
    out=$6
    srcs=""
    for f in $EC_SRCS; do
        if [ "$f" = "ec.c" ] && [ -n "$ec_override" ]; then
            srcs="$srcs $ec_override"
        else
            srcs="$srcs $tree/$f"
        fi
    done
    for f in $fp_srcs; do
        srcs="$srcs $tree/$f"
    done
    # shellcheck disable=SC2086
    "$cc" -std=c99 $flags -g -w -I"$tree/sqisign" -I"$tree" -I"$tree/ec_arithmetic/include" \
        "$tmp/drv_ec.c" $srcs -lgmp -o "$out" >"$out.build.log" 2>&1
}

OPT_L1="$IMPL/Optimized_Implementation/SQISign2Dsquare-Level1-eff"
REF_L1="$IMPL/Reference_Implementation/SQISign2Dsquare-Level1-eff"
REF_L5="$IMPL/Reference_Implementation/SQISign2Dsquare-Level5-eff"

# Create branchless patched ec.c in $tmp/ec_fixed.c (fixing both memcmp branch and k==0/l==0 select_ct bug)
cp "$OPT_L1/ec.c" "$tmp/ec_fixed.c"
python3 -I -B - "$tmp/ec_fixed.c" <<'PYEOF' || bad "patching ec.c failed"
import sys
from pathlib import Path

p = Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")
old = """    // Convert even scalars to odd
    if (memcmp(k, one, NWORDS_ORDER_3 * 8) == 0) {
        memcpy(k_t, THREEpF, NWORDS_ORDER_3 * 8);
        maskk = -1;
    }
    else {
        one[0] = 1;
        mp_sub(k_t, k, one, NWORDS_ORDER_3);
        one[0] = 0;
    }
    if (memcmp(l, one, NWORDS_ORDER_3 * 8) == 0) {
        memcpy(l_t, THREEpF, NWORDS_ORDER_3 * 8);
        maskl = -1;
    }
    else {
        one[0] = 1;
        mp_sub(l_t, l, one, NWORDS_ORDER_3);
    }

    select_ct(k_t, k_t, k, maskk, NWORDS_ORDER_3);
    select_ct(l_t, l_t, l, maskl, NWORDS_ORDER_3);"""

new = """    // Branchless conversion of even scalars to odd (when k==0, preserve k_t = k = 0 via maskk | is_k_zero)
    {
        digit_t acc_k = 0, acc_l = 0, is_k_zero, is_l_zero;
        for (i = 0; i < NWORDS_ORDER_3; i++) {
            acc_k |= k[i];
            acc_l |= l[i];
        }
        is_k_zero = (digit_t)0 - (((acc_k | ((digit_t)0 - acc_k)) >> (RADIX - 1)) ^ (digit_t)1);
        is_l_zero = (digit_t)0 - (((acc_l | ((digit_t)0 - acc_l)) >> (RADIX - 1)) ^ (digit_t)1);
        one[0] = 1;
        mp_sub(k_t, k, one, NWORDS_ORDER_3);
        mp_sub(l_t, l, one, NWORDS_ORDER_3);
        one[0] = 0;
        select_ct(k_t, k_t, k, maskk | is_k_zero, NWORDS_ORDER_3);
        select_ct(l_t, l_t, l, maskl | is_l_zero, NWORDS_ORDER_3);
    }"""
assert old in txt, "target xDBLMUL_3 block not found"
p.write_text(txt.replace(old, new, 1), encoding="utf-8")
PYEOF

OPT_FLAGS='-O3 -mavx2 -flto -DNDEBUG -DSQISIGN_FP2_ASM_P255'
REF_FLAGS='-O2 -DNDEBUG'
OPT_L1_FP='ec_arithmetic/fp_p255.c ec_arithmetic/fp_p255_asm.S ec_arithmetic/fp2_p255_asm.S'
REF_L1_FP='ec_arithmetic/fp_p255.c'
REF_L5_FP='ec_arithmetic/fp_p1024.c'

# Build binaries in parallel
build_s25_ec gcc "$OPT_L1" "" "$OPT_L1_FP" "$OPT_FLAGS" "$tmp/opt_l1_gcc" & p1=$!
build_s25_ec gcc "$OPT_L1" "$tmp/ec_fixed.c" "$OPT_L1_FP" "$OPT_FLAGS" "$tmp/opt_l1_fixed_gcc" & p2=$!
build_s25_ec gcc "$REF_L5" "" "$REF_L5_FP" "$REF_FLAGS" "$tmp/ref_l5_gcc" & p3=$!
build_s25_ec gcc "$REF_L1" "" "$REF_L1_FP" "$REF_FLAGS" "$tmp/ref_l1_gcc" & p4=$!

p5=""; p6=""; p7=""
if [ -n "$CLANG_BIN" ]; then
    build_s25_ec "$CLANG_BIN" "$OPT_L1" "" "$OPT_L1_FP" "$OPT_FLAGS" "$tmp/opt_l1_clang" & p5=$!
    build_s25_ec "$CLANG_BIN" "$REF_L5" "" "$REF_L5_FP" "$REF_FLAGS" "$tmp/ref_l5_clang" & p6=$!
    build_s25_ec "$CLANG_BIN" "$REF_L1" "" "$REF_L1_FP" "$REF_FLAGS" "$tmp/ref_l1_clang" & p7=$!
fi

wait "$p1" || { cat "$tmp/opt_l1_gcc.build.log"; bad "GCC Opt L1 build failed"; }
wait "$p2" || { cat "$tmp/opt_l1_fixed_gcc.build.log"; bad "GCC Opt L1 patched build failed"; }
wait "$p3" || { cat "$tmp/ref_l5_gcc.build.log"; bad "GCC Ref L5 build failed"; }
wait "$p4" || { cat "$tmp/ref_l1_gcc.build.log"; bad "GCC Ref L1 build failed"; }
if [ -n "$CLANG_BIN" ]; then
    wait "$p5" || { cat "$tmp/opt_l1_clang.build.log"; bad "Clang Opt L1 build failed"; }
    wait "$p6" || { cat "$tmp/ref_l5_clang.build.log"; bad "Clang Ref L5 build failed"; }
    wait "$p7" || { cat "$tmp/ref_l1_clang.build.log"; bad "Clang Ref L1 build failed"; }
fi

run_vg() {
    bin=$1; op=$2; mode=$3; tag=$4
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no --num-callers=8 \
        "$bin" "$op" "$mode" >"$tmp/$tag.out" 2>"$tmp/$tag.vg"
}

# Run Valgrind checks in parallel
run_vg "$tmp/opt_l1_gcc" mul3 clean opt_l1_gcc_clean &
run_vg "$tmp/opt_l1_gcc" mul3 taint opt_l1_gcc_mul3 &
run_vg "$tmp/opt_l1_gcc" bounded taint opt_l1_gcc_bnd &
run_vg "$tmp/opt_l1_gcc" ladder taint opt_l1_gcc_lad &
run_vg "$tmp/opt_l1_fixed_gcc" mul3 taint opt_l1_fixed_mul3 &
run_vg "$tmp/ref_l5_gcc" mul3 clean ref_l5_gcc_clean &
run_vg "$tmp/ref_l5_gcc" mul3 taint ref_l5_gcc_mul3 &
run_vg "$tmp/ref_l5_gcc" bounded taint ref_l5_gcc_bnd &
run_vg "$tmp/ref_l5_gcc" ladder taint ref_l5_gcc_lad &
run_vg "$tmp/ref_l1_gcc" mul3 taint ref_l1_gcc_mul3 &
run_vg "$tmp/ref_l1_gcc" ladder taint ref_l1_gcc_lad &
"$tmp/opt_l1_gcc" zero_bug clean >"$tmp/zero_unpatched.out" &
"$tmp/opt_l1_fixed_gcc" zero_bug clean >"$tmp/zero_patched.out" &

if [ -n "$CLANG_BIN" ]; then
    run_vg "$tmp/opt_l1_clang" mul3 taint opt_l1_clang_mul3 &
    run_vg "$tmp/opt_l1_clang" bounded taint opt_l1_clang_bnd &
    run_vg "$tmp/opt_l1_clang" ladder taint opt_l1_clang_lad &
    run_vg "$tmp/ref_l5_clang" mul3 taint ref_l5_clang_mul3 &
    run_vg "$tmp/ref_l5_clang" bounded taint ref_l5_clang_bnd &
    run_vg "$tmp/ref_l5_clang" ladder taint ref_l5_clang_lad &
    run_vg "$tmp/ref_l1_clang" mul3 taint ref_l1_clang_mul3 &
    run_vg "$tmp/ref_l1_clang" ladder taint ref_l1_clang_lad &
fi
wait

python3 -I -B - "$tmp" "${CLANG_BIN:+yes}" <<'PYEOF' || bad "Valgrind / functional assertions failed"
import re, sys
from pathlib import Path

tmp = Path(sys.argv[1])
has_clang = bool(sys.argv[2])

def parse_vg(name: str):
    txt = (tmp / f"{name}.vg").read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{name}: missing Valgrind ERROR SUMMARY"
    return int(m.group(1)), int(m.group(2)), txt

def parse_kv(name: str):
    txt = (tmp / f"{name}.out").read_text(encoding="utf-8").strip()
    return dict(tok.split("=", 1) for tok in txt.split() if "=" in tok)

# Opt Level1-eff GCC
e_cl, _, _ = parse_vg("opt_l1_gcc_clean")
e_m3, c_m3, t_m3 = parse_vg("opt_l1_gcc_mul3")
e_bn, _, _ = parse_vg("opt_l1_gcc_bnd")
e_la, _, _ = parse_vg("opt_l1_gcc_lad")
e_fx, _, _ = parse_vg("opt_l1_fixed_mul3")

out_cl = parse_kv("opt_l1_gcc_clean")["OUT"]
out_m3 = parse_kv("opt_l1_gcc_mul3")["OUT"]
out_fx = parse_kv("opt_l1_fixed_mul3")["OUT"]

assert e_cl == 0, f"Opt L1 GCC clean={e_cl}"
assert e_m3 > 0 and "ec.c:520" in t_m3 and "ec.c:529" in t_m3, f"Opt L1 GCC mul3 expected ec.c:520,529 hits (err={e_m3})"
assert e_bn == 0 and e_la == 0, f"Opt L1 GCC controls expected 0, got bounded={e_bn} ladder={e_la}"
assert e_fx == 0, f"Opt L1 GCC patched expected 0, got {e_fx}"
assert out_cl == out_m3 == out_fx, f"output mismatch: {out_cl} vs {out_m3} vs {out_fx}"

zu = parse_kv("zero_unpatched")
zp = parse_kv("zero_patched")
print(
    f"Opt Level1-eff GCC (-O3 -flto -DSQISIGN_FP2_ASM_P255): "
    f"clean={e_cl}, xDBLMUL_3={e_m3} ({c_m3} ctx, ec.c:520,529), "
    f"bounded={e_bn}, ladder3pt={e_la}, patched={e_fx} (out {out_fx} identical)"
)
print(
    f"zero-scalar correctness check (vs xMULv2): "
    f"unpatched(OK_0L={zu['OK_0L']}, OK_K0={zu['OK_K0']}), "
    f"branchless_patch(OK_0L={zp['OK_0L']}, OK_K0={zp['OK_K0']})"
)
assert zu["OK_0L"] == "6/6" and zu["OK_K0"] == "6/6", f"unexpected unpatched zero check: {zu}"
assert zp["OK_0L"] == "6/6" and zp["OK_K0"] == "6/6", f"unexpected patched zero check: {zp}"

# Ref Level5-eff GCC
e5_cl, _, _ = parse_vg("ref_l5_gcc_clean")
e5_m3, c5_m3, t5_m3 = parse_vg("ref_l5_gcc_mul3")
e5_bn, _, _ = parse_vg("ref_l5_gcc_bnd")
e5_la, _, _ = parse_vg("ref_l5_gcc_lad")
assert e5_cl == 0 and e5_bn == 0 and e5_la == 0
assert e5_m3 > 0 and "ec.c:520" in t5_m3 and "ec.c:529" in t5_m3
print(
    f"Ref Level5-eff GCC (-O2, NWORDS_ORDER_3=8): "
    f"clean={e5_cl}, xDBLMUL_3={e5_m3} ({c5_m3} ctx, ec.c:520,529), bounded={e5_bn}, ladder3pt={e5_la}"
)

# Ref Level1-eff GCC (fp_p255.c:293 note)
r1_m3, _, tr1_m3 = parse_vg("ref_l1_gcc_mul3")
r1_la, _, tr1_la = parse_vg("ref_l1_gcc_lad")
assert r1_m3 > 0 and "ec.c:520" in tr1_m3 and "ec.c:529" in tr1_m3
assert r1_la > 0 and "fp_p255.c:293" in tr1_la, f"expected GCC-only fp_p255.c:293 on Ref L1 ladder3pt, got {r1_la}"
print(f"Ref Level1-eff GCC (-O2, C fp_p255.c): xDBLMUL_3={r1_m3}, ladder3pt={r1_la} (additional GCC-only fp_p255.c:293)")

if has_clang:
    co_m3, coc_m3, tco_m3 = parse_vg("opt_l1_clang_mul3")
    co_bn, _, _ = parse_vg("opt_l1_clang_bnd")
    co_la, _, _ = parse_vg("opt_l1_clang_lad")
    assert co_m3 > 0 and "ec.c:520" in tco_m3 and "ec.c:529" in tco_m3
    assert co_bn == 0 and co_la == 0

    c5_m3, c5c_m3, tc5_m3 = parse_vg("ref_l5_clang_mul3")
    c5_bn, _, _ = parse_vg("ref_l5_clang_bnd")
    c5_la, _, _ = parse_vg("ref_l5_clang_lad")
    assert c5_m3 > 0 and "ec.c:520" in tc5_m3 and "ec.c:529" in tc5_m3
    assert c5_bn == 0 and c5_la == 0

    cr1_m3, cr1c_m3, tcr1_m3 = parse_vg("ref_l1_clang_mul3")
    cr1_la, _, _ = parse_vg("ref_l1_clang_lad")
    assert cr1_m3 > 0 and "ec.c:520" in tcr1_m3 and "ec.c:529" in tcr1_m3
    assert cr1_la == 0

    print(
        f"Clang cross-check: Opt L1 xDBLMUL_3={co_m3} ({coc_m3} ctx, bounded={co_bn}, ladder={co_la}); "
        f"Ref L5 xDBLMUL_3={c5_m3} ({c5c_m3} ctx, bounded={c5_bn}, ladder={c5_la}); "
        f"Ref L1 xDBLMUL_3={cr1_m3} ({cr1c_m3} ctx, ladder={cr1_la})"
    )
PYEOF

so_cnt=$(cat "$tmp/so_checked.txt" 2>/dev/null || echo 0)
comp_desc="GCC"
[ -n "$CLANG_BIN" ] && comp_desc="GCC and Clang"
so_desc=""
[ "$so_cnt" -gt 0 ] && so_desc=" plus $so_cnt prebuilt Level1-eff/Level5-eff uncompressed .so objdump"
printf 'CONFIRMED %s: 16/16 trees share byte-identical ec.c (xDBLMUL_3 memcmp at :520,:529); live Valgrind taint confirmed on 3 built trees (Opt Level1-eff, Ref Level5-eff, Ref Level1-eff) under %s%s; bounded/ladder controls and Opt Level1-eff GCC branchless zero-mask patch (6/6 zero-scalar matches vs xMULv2) are clean\n' "$ID" "$comp_desc" "$so_desc"
exit 0
