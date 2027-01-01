#!/bin/sh
# sign-07-17 (GitHub #608): SampleSign (sampling.c) performs secret-indexed lookups
# into up to 206,476 B (201.6 KiB) of Centered Multinomial CDT/PMF tables
# (fre_1 = 102,352 B, fre_2 = 78,176 B, etc., plus 1,024 B bytelen in Approx) and
# early-exits CheckNormPoly (bits-hints.c:57-76) per secret coefficient across all
# 6/6 Reference and Optimized CS trees.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="sign-07-17"

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }
skip() { printf 'SKIP %s: %s\n' "$ID" "$1"; exit 77; }

for tool in gcc nm objdump python3 valgrind; do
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

IMPL_REAL="$ROOT/sign-07/Implementations"
[ -d "$IMPL_REAL/Reference_Implementation/CS-128" ] || skip "sign-07 trees missing"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign07_samplesign_cdt.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
ln -s "$IMPL_REAL" "$tmp/impl"
IMPL="$tmp/impl"

mkdir -p "$tmp/inc"
cat > "$tmp/inc/NTT.h" <<'EOF'
#ifndef NGCC_NTT_FORWARD_H
#define NGCC_NTT_FORWARD_H
#define MultiplyNTT MultiplyNTT_unused_decl
#include "ntt.h"
#undef MultiplyNTT
#endif
EOF

# 1. Source byte-identity audit across all 6 trees & Centered Multinomial vs Gaussian check
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || bad "source/PMF audit failed"
import hashlib, math, pathlib, re, sys

impl = pathlib.Path(sys.argv[1])
ref128 = impl / "Reference_Implementation" / "CS-128"
exp_shas = {
    "sampling.c": "bfd6abad31099e2a",
    "bits-hints.c": "ec4f0b82d400a707",
    "cs.c": "c976b595",
}
for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for lvl in ("128", "256", "512"):
        d = impl / fam / f"CS-{lvl}"
        for fn in ("sampling.c", "bits-hints.c", "cs.c"):
            b = (d / fn).read_bytes()
            assert b == (ref128 / fn).read_bytes(), (fam, lvl, fn)

sh_samp = hashlib.sha256((ref128 / "sampling.c").read_bytes()).hexdigest()
sh_bh = hashlib.sha256((ref128 / "bits-hints.c").read_bytes()).hexdigest()
assert sh_samp.startswith("bfd6abad31099e2a"), sh_samp
assert sh_bh.startswith("ec4f0b82d400a707"), sh_bh

samp_txt = (ref128 / "sampling.c").read_text(encoding="utf-8")
bh_txt = (ref128 / "bits-hints.c").read_text(encoding="utf-8")
for pat in ("fre_0[ri]", "fre_1[ri]", "fre_2[ri]", "bytelen[pos]", "CheckNormPoly(&y[j + 1]"):
    assert pat in samp_txt, pat
assert "if (t > bnd) { return 1; }" in bh_txt

# Verify CS-128 fre_1 tabulates exact Centered Multinomial CM(a1=10, b1=9) PMF, NOT Gaussian
p128 = (ref128 / "params.h").read_text(encoding="utf-8")
m_lam = re.search(r"#if\s+lambda\s*==\s*128(.*?)(?=#elif)", p128, re.S).group(1)
a1 = int(re.search(r"#define\s+a1\s+(\d+)", m_lam).group(1))
b1 = int(re.search(r"#define\s+b1\s+(\d+)", m_lam).group(1))
w = 1 << b1
cur = [1]
for _ in range(2 * a1):
    n_out = len(cur) + w - 1
    nxt = [0] * n_out
    acc = 0
    for idx in range(n_out):
        if idx < len(cur):
            acc += cur[idx]
        if idx >= w:
            acc -= cur[idx - w]
        nxt[idx] = acc
    cur = nxt
mid = len(cur) // 2
tot = 1 << (2 * a1 * b1)

# Extract CS-128 (first #if block) fre_1 and fre_1_coe
m_f1 = re.search(r"const uint64_t fre_1\[\]\s*=\s*\{([^}]+)\}", samp_txt)
m_c1 = re.search(r"const uint8_t fre_1_coe\[\]\s*=\s*\{([^}]+)\}", samp_txt)
fre1 = [int(x.strip().rstrip("uUlL")) for x in m_f1.group(1).split(",") if x.strip()]
coe1 = [int(x.strip()) for x in m_c1.group(1).split(",") if x.strip()]
assert len(fre1) == 2780 and len(coe1) == 2780

# Check exact PMF ratios Pr[D=x]/Pr[D=0] against tabulated fre_1[x]*2^{fre_1_coe[x]}
tab0 = math.ldexp(float(fre1[0]), coe1[0])
for x in (1, 50, 500, 1500):
    tab_ratio = math.ldexp(float(fre1[x]), coe1[x]) / tab0
    exact_ratio = cur[mid + x] / cur[mid]
    rel_err = abs(tab_ratio - exact_ratio) / exact_ratio
    assert rel_err < 1e-15, (x, tab_ratio, exact_ratio, rel_err)

# Show tail divergence from Gaussian exp(-x^2 / (2*sigma^2)), sigma^2 = 2*a1*(2^(2*b1)-1)/12
var = 2.0 * a1 * ((1 << (2 * b1)) - 1) / 12.0
x_tail = 2700
cm_ratio = cur[mid + x_tail] / cur[mid]
gauss_ratio = math.exp(-(x_tail * x_tail) / (2.0 * var))
log2_gap = abs(math.log2(cm_ratio) - math.log2(gauss_ratio))
assert log2_gap > 0.5, log2_gap

print(
    f"source: 6/6 trees share byte-identical sampling.c ({sh_samp[:16]}) & bits-hints.c ({sh_bh[:16]}); "
    f"four sampled CS-128 fre_1 ratios match Centered Multinomial CM({a1},{b1}) to <1e-15 "
    f"(separate tail check diverges from Gaussian by {log2_gap:.2f} bits at x={x_tail}; not all tables/levels)"
)
PY

# 2. Exact .rodata + bytelen symbol sizes across CS-128, CS-256, CS-512 via nm -S
FL="-std=gnu11 -Wno-error=implicit-int -fcommon -w -I$tmp/inc"
for L in 128 256 512; do
    d="$IMPL/Reference_Implementation/CS-$L"
    gcc -O0 $FL -I"$d" -c "$d/sampling.c" -o "$tmp/samp_${L}_O0.o" &
    gcc -O2 $FL -I"$d" -c "$d/sampling.c" -o "$tmp/samp_${L}_O2.o" &
done
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp" <<'PY' || bad "nm table size check failed"
import pathlib, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
expected = {
    128: (936, 117, 22240, 2780, 15704, 1963, 1024, 44764),
    256: (2232, 279, 43088, 5386, 20560, 2570, 1024, 75139),
    512: (2096, 262, 102352, 12794, 78176, 9772, 1024, 206476),
}
ro_syms = ("fre_0", "fre_0_coe", "fre_1", "fre_1_coe", "fre_2", "fre_2_coe")

def get_sizes(obj):
    out = subprocess.check_output(["nm", "-S", "--radix=d", str(obj)], text=True)
    sz = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1].isdigit():
            sz[parts[3].split(".")[0]] = int(parts[1])
    return sz

for lvl, exp in expected.items():
    s_o2 = get_sizes(tmp / f"samp_{lvl}_O2.o")
    s_o0 = get_sizes(tmp / f"samp_{lvl}_O0.o")
    got = tuple(s_o2[k] for k in ro_syms) + (s_o0["bytelen"],)
    tot = sum(got)
    assert got + (tot,) == exp, (lvl, got + (tot,), exp)
    print(
        f"tables CS-{lvl}: fre_0={got[0]}+{got[1]} B, fre_1={got[2]}+{got[3]} B, "
        f"fre_2={got[4]}+{got[5]} B, bytelen={got[6]} B -> total={tot} B "
        f"({(tot + 63)//64} aggregate 64B line-equivalents, not physical footprint)"
    )
PY

# 3. Dynamic Valgrind Memcheck driver (isolated CheckNormPoly, SampleSign, and full sig_sign)
cat > "$tmp/drv.c" <<'EOF'
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "SIG_AlgorithmInstance.h"
#include "params.h"
#include "cs.h"
#include "sampling.h"
#include "bits-hints.h"
#include "encodings.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "ss-taint";
    int do_taint = (strstr(mode, "taint") != NULL);

    if (strncmp(mode, "cn-", 3) == 0) {
        poly p;
        for (int i = 0; i < n; i++) p.coeffs[i] = (i == 17) ? (B1 + 5) : 3;
        if (do_taint) VALGRIND_MAKE_MEM_UNDEFINED(&p, sizeof(p));
        int r = CheckNormPoly(&p, B1);
        VALGRIND_MAKE_MEM_DEFINED(&r, sizeof(r));
        printf("%s r=%d\n", mode, r);
        return (r == 1) ? 0 : 2;
    }

    uint8_t kseed[48];
    uint8_t pk[PUBLICKEYBYTES], sk[SECRETKEYBYTES], sig[SIGNATUREBYTES];
    unsigned long long pklen = sizeof(pk), sklen = sizeof(sk), siglen = sizeof(sig);
    unsigned char msg[32] = "sign-07-17 SampleSign CDT test";

    memset(kseed, 0x37, sizeof(kseed));
    init_random_number(&drng_algorithm, kseed, sizeof(kseed));
    if (sig_keygen(pk, &pklen, sk, &sklen) != 0) return 3;

    if (strncmp(mode, "ss-", 3) == 0) {
        uint8_t rho[SEEDBYTES], K[SEEDBYTES], tr[HBYTES], rhoprime[HBYTES], cwave[POLYC_PACKEDBYTES];
        poly s[k + l], t0[k], t1[k], y[k + l + 1], c;
        int32_t coords[tau];
        skDecode(rho, K, tr, s, t0, t1, sk);
        memset(rhoprime, 0x5A, sizeof(rhoprime));
        memset(cwave, 0xA5, sizeof(cwave));
        ExpandMask(y, rhoprime, 0);
        SampleInBall(&c, coords, cwave);
        if (do_taint) VALGRIND_MAKE_MEM_UNDEFINED(s, sizeof(s));
        int rc = SampleSign(y, &c, coords, s, rhoprime, (uint16_t)(k + l + 1));
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
        VALGRIND_MAKE_MEM_DEFINED(y, sizeof(y));
        printf("%s rc=%d\n", mode, rc);
        return 0;
    }

    if (strncmp(mode, "api-", 4) == 0) {
        /* Taint secret key tail (K, tr, s, e, t0) after public rho0 (SEEDBYTES) */
        if (do_taint) VALGRIND_MAKE_MEM_UNDEFINED(sk + SEEDBYTES, SECRETKEYBYTES - SEEDBYTES);
        int rc = sig_sign(sk, sklen, msg, sizeof(msg), sig, &siglen);
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
        VALGRIND_MAKE_MEM_DEFINED(&siglen, sizeof(siglen));
        VALGRIND_MAKE_MEM_DEFINED(sig, sizeof(sig));
        int vrc = sig_verify(pk, pklen, sig, siglen, msg, sizeof(msg));
        printf("%s rc=%d vrc=%d\n", mode, rc, vrc);
        return (rc == 0 && vrc == 0) ? 0 : 4;
    }
    return 2;
}
EOF

REF128="$IMPL/Reference_Implementation/CS-128"
SRCS="SIG_AlgorithmInstance.c auxfunc.c bits-hints.c conversion.c cs.c drng.c encodings.c ntt.c sampling.c"

for opt in O2 O3; do
    (cd "$REF128" && gcc -$opt -g $FL -I. "$tmp/drv.c" $SRCS -lm -o "$tmp/cs128_gcc_$opt") &
    (cd "$REF128" && "$CLANG" -$opt -g $FL -I. "$tmp/drv.c" $SRCS -lm -o "$tmp/cs128_cl_$opt") &
done
wait

run_vg() {
    tag=$1; bin=$2; mode=$3
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$bin" "$mode" \
        >"$tmp/out_$tag" 2>"$tmp/vg_$tag"
}

for cc in gcc cl; do
    for opt in O2 O3; do
        run_vg "ss_clean_${cc}_${opt}" "$tmp/cs128_${cc}_${opt}" ss-clean &
        run_vg "ss_taint_${cc}_${opt}" "$tmp/cs128_${cc}_${opt}" ss-taint &
    done
done
run_vg cn_clean "$tmp/cs128_gcc_O2" cn-clean &
run_vg cn_taint "$tmp/cs128_gcc_O2" cn-taint &
run_vg api_clean "$tmp/cs128_gcc_O2" api-clean &
run_vg api_gcc_O2 "$tmp/cs128_gcc_O2" api-taint &
run_vg api_cl_O2 "$tmp/cs128_cl_O2" api-taint &
wait

vg_errs() {
    awk '/ERROR SUMMARY:/ { gsub(/,/, "", $4); print $4; exit }' "$1"
}

[ "$(vg_errs "$tmp/vg_cn_clean")" -eq 0 ] || bad "CheckNormPoly clean != 0"
[ "$(vg_errs "$tmp/vg_cn_taint")" -gt 0 ] || bad "CheckNormPoly taint == 0"
grep -Fq 'bits-hints.c:' "$tmp/vg_cn_taint" || bad "CheckNormPoly missing bits-hints.c context"

for cc in gcc cl; do
    for opt in O2 O3; do
        ec=$(vg_errs "$tmp/vg_ss_clean_${cc}_${opt}")
        et=$(vg_errs "$tmp/vg_ss_taint_${cc}_${opt}")
        [ "$ec" -eq 0 ] && [ "$et" -gt 1000 ] || bad "SampleSign ${cc}_${opt} clean=$ec taint=$et"
        grep -Fq 'sampling.c:' "$tmp/vg_ss_taint_${cc}_${opt}" || bad "SampleSign ${cc}_${opt} missing sampling.c"
        grep -Fq 'Use of uninitialised value of size 8' "$tmp/vg_ss_taint_${cc}_${opt}" ||
            bad "SampleSign ${cc}_${opt} missing secret-indexed table load"
    done
done

echo "memcheck SampleSign CS-128 (s-taint): gcc_O2=$(vg_errs "$tmp/vg_ss_taint_gcc_O2") gcc_O3=$(vg_errs "$tmp/vg_ss_taint_gcc_O3") clang_O2=$(vg_errs "$tmp/vg_ss_taint_cl_O2") clang_O3=$(vg_errs "$tmp/vg_ss_taint_cl_O3") (all clean=0)"

[ "$(vg_errs "$tmp/vg_api_clean")" -eq 0 ] || bad "api_clean != 0"
for tag in api_gcc_O2 api_cl_O2; do
    grep -Fq 'rc=0 vrc=0' "$tmp/out_$tag" || bad "$tag sig_sign/sig_verify failed"
    [ "$(vg_errs "$tmp/vg_$tag")" -gt 1000 ] || bad "$tag expected >1000 errors"
    grep -Fq 'SampleSign' "$tmp/vg_$tag" || bad "$tag missing SampleSign frame"
done

echo "memcheck full sig_sign CS-128: clean=0 gcc_O2=$(vg_errs "$tmp/vg_api_gcc_O2") clang_O2=$(vg_errs "$tmp/vg_api_cl_O2") (both rc=0 vrc=0)"
echo "CONFIRMED $ID: SampleSign secret-indexes up to 206,476 B (201.6 KiB) of Centered Multinomial tables and early-exits CheckNormPoly across 6/6 CS trees"
exit 0
