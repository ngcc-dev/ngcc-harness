#!/bin/sh
# sign-23-10: Shuttle Optimized (AVX2) and Additional (AVX-512) N-way DRBG
# helpers irs_inc_bn (irs.c:132) and inc_Big_Number (drng_avx2.c:50,
# drng_avx512.c:48) branch on carry propagation over secret seed_y-derived
# state (V+i), contradicting sign-23-spec.pdf §4.4.1 (pp. 95-100) and
# irs.h:99-106.
#
# Verifies:
#   1. Static source & Makefile audit across all 9 trees (Ref, Opt, Add x
#      SHUTTLE-{128,256,512}), including that Opt/Add Makefiles ship
#      -DUSE_AVX2_XOF_NWAY / -DUSE_AVX512_XOF_NWAY.
#   2. Object-code disassembly (objdump -d -l) of Additional SHUTTLE-256
#      irs.c:132 and drng_avx512.c:48 built with shipped AVX-512 flags.
#   3. Live Valgrind memcheck taint tracking on Optimized SHUTTLE-256 built
#      with exact shipped Makefile flags under GCC (and x86 Clang if present):
#        (a) Isolated reject_sample tainting only seed_y (clean control,
#            tainted trigger at irs.c:132 with 0 hits at untainted irs.c:216,
#            plus isolated reject_sample / irs.c-only branchless patched
#            control with identical checksum and non-default -DSHA3_MODE
#            control; neither control exercises drng_avx2.c:50 or
#            drng_avx512.c:48).
#        (b) Full end-to-end sig_sign tainting only master secret K (clean
#            control, tainted trigger hitting drng_avx2.c:50 in SampleY and
#            irs.c:132 in reject_sample, verifying signatures).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-23-10

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

IMPL="$ROOT/sign-23/Implementation codes and test vectors/Shuttle 算法实现源代码及测试向量/Implementations"
[ -d "$IMPL/Optimized_Implementation/SHUTTLE-256" ] || bad "Shuttle implementations not found under $ROOT/sign-23"

for tool in gcc objdump valgrind python3; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 || {
    printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"
    exit 77
}
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo 2>/dev/null || {
    printf 'SKIP %s: CPU lacks AVX2/BMI2\n' "$ID"
    exit 77
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. Static source & Makefile verification across all 9 trees
python3 -I -B - "$IMPL" <<'PYEOF' || bad "static audit failed"
import hashlib, sys
from pathlib import Path

impl = Path(sys.argv[1])
irs_hashes = {}
avx2_hashes = set()
avx512_hashes = set()

for tier in ("Reference", "Optimized", "Additional"):
    for lvl in (128, 256, 512):
        d = impl / f"{tier}_Implementation" / f"SHUTTLE-{lvl}"
        mk = d / "Makefile"
        if not mk.is_file():
            sys.exit(f"missing Makefile in {d}")
        mk_txt = mk.read_text(encoding="utf-8")
        if tier == "Optimized":
            assert "-DUSE_AVX2_XOF_NWAY" in mk_txt and "drng_avx2.c" in mk_txt, f"Opt Makefile mismatch in {d}"
        elif tier == "Additional":
            assert "-DUSE_AVX512_XOF_NWAY" in mk_txt and "drng_avx512.c" in mk_txt, f"Add Makefile mismatch in {d}"
        else:
            assert "-DUSE_AVX2_XOF_NWAY" not in mk_txt and "-DUSE_AVX512_XOF_NWAY" not in mk_txt, f"Ref Makefile mismatch in {d}"

        irs_b = (d / "irs.c").read_bytes()
        irs_h = hashlib.sha256(irs_b).hexdigest()
        irs_hashes.setdefault(tier, set()).add(irs_h)
        if tier in ("Optimized", "Additional"):
            lines = irs_b.decode("utf-8").splitlines()
            assert "static void irs_inc_bn(" in lines[127], f"{d}/irs.c:128 mismatch"
            assert "if (bn[len - 1])" in lines[131], f"{d}/irs.c:132 mismatch"
            assert "irs_inc_bn(data[i], SEEDLEN);" in lines[173], f"{d}/irs.c:174 mismatch"
            assert "irs_inc_bn(drng->reseed_counter, SEEDLEN);" in lines[215], f"{d}/irs.c:216 mismatch"

        irsh_txt = (d / "irs.h").read_text(encoding="utf-8")
        assert "seed_y" in irsh_txt and "Every other branch on the IRS path is forbidden" in irsh_txt, f"{d}/irs.h mismatch"

        if tier == "Optimized":
            b = (d / "drng_avx2.c").read_bytes()
            avx2_hashes.add(hashlib.sha256(b).hexdigest())
            lines = b.decode("utf-8").splitlines()
            assert "static void inc_Big_Number(" in lines[45], f"{d}/drng_avx2.c:46 mismatch"
            assert "if (BN[len - 1])" in lines[49], f"{d}/drng_avx2.c:50 mismatch"
            assert "inc_Big_Number(data[k], SEEDLEN);" in lines[179], f"{d}/drng_avx2.c:180 mismatch"
        elif tier == "Additional":
            b = (d / "drng_avx512.c").read_bytes()
            avx512_hashes.add(hashlib.sha256(b).hexdigest())
            lines = b.decode("utf-8").splitlines()
            assert "static void inc_Big_Number(" in lines[43], f"{d}/drng_avx512.c:44 mismatch"
            assert "if (BN[len - 1])" in lines[47], f"{d}/drng_avx512.c:48 mismatch"
            assert "inc_Big_Number(data[k], SEEDLEN);" in lines[170], f"{d}/drng_avx512.c:171 mismatch"

opt_add_irs = irs_hashes["Optimized"] | irs_hashes["Additional"]
assert len(opt_add_irs) == 1, f"expected 1 shared Opt+Add irs.c hash, got {opt_add_irs}"
assert len(irs_hashes["Reference"]) == 1 and irs_hashes["Reference"] != opt_add_irs, "expected distinct Ref irs.c hash"
assert len(avx2_hashes) == 1 and len(avx512_hashes) == 1
print(
    f"source: 9/9 Makefiles verified (Opt ships -DUSE_AVX2_XOF_NWAY, Add ships -DUSE_AVX512_XOF_NWAY); "
    f"6/6 Opt+Add irs.c identical ({next(iter(opt_add_irs))[:12]}), "
    f"3/3 drng_avx2.c identical ({next(iter(avx2_hashes))[:12]}), "
    f"3/3 drng_avx512.c identical ({next(iter(avx512_hashes))[:12]})"
)
PYEOF

# Locate an x86-64 Clang if available (skip cross-compilers such as RISC-V clang)
CLANG_BIN=""
for cand in ${CLANG:-} /usr/bin/clang /usr/bin/clang-21 clang clang-21 clang-20 clang-19; do
    [ -n "$cand" ] || continue
    command -v "$cand" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' >"$tmp/probe.c"
    if "$cand" -march=x86-64 -mavx2 -mbmi2 -o "$tmp/probe" "$tmp/probe.c" >/dev/null 2>&1 && "$tmp/probe" >/dev/null 2>&1; then
        CLANG_BIN="$cand"
        break
    fi
done

ln -s "$IMPL/Optimized_Implementation/SHUTTLE-256" "$tmp/opt"
ln -s "$IMPL/Additional_Implementation/SHUTTLE-256" "$tmp/add"

# 2. Additional AVX-512 object-code check (compile only; runs on non-AVX-512 CPUs)
ADD_CFLAGS='-O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -std=c99 -mbmi2 -mpopcnt -mavx512f -mavx512bw -mavx512dq -mavx512vl -mavx512vbmi2 -DUSE_AVX512_NTT -DUSE_AVX512_SAMPLER -DUSE_AVX512_SHAKE8X -DUSE_AVX512_XOF_NWAY'
# shellcheck disable=SC2086
gcc $ADD_CFLAGS -g -w -I"$tmp/add" -I"$tmp/add/ntt/q61441n512" -DSHUTTLE_MODE=256 -c "$tmp/add/irs.c" -o "$tmp/add_irs.o"
# shellcheck disable=SC2086
gcc $ADD_CFLAGS -g -w -I"$tmp/add" -I"$tmp/add/ntt/q61441n512" -DSHUTTLE_MODE=256 -c "$tmp/add/drng_avx512.c" -o "$tmp/add_drng512.o"

objdump -d -l "$tmp/add_irs.o" >"$tmp/add_irs.dis"
objdump -d -l "$tmp/add_drng512.o" >"$tmp/add_drng512.dis"

python3 -I -B - "$tmp/add_irs.dis" "$tmp/add_drng512.dis" <<'PYEOF' || bad "AVX-512 disassembly branch check failed"
import re, sys
from pathlib import Path

def count_jcc_at_line(dis_path: Path, filename: str, lineno: int) -> int:
    in_line = False
    hits = 0
    for line in dis_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("/") or (".c:" in line and not line.startswith(" ")):
            in_line = f"{filename}:{lineno}" in line
            continue
        if in_line and re.search(r"\t(je|jne|jz|jnz)\b", line):
            hits += 1
    return hits

irs_j = count_jcc_at_line(Path(sys.argv[1]), "irs.c", 132)
drng_j = count_jcc_at_line(Path(sys.argv[2]), "drng_avx512.c", 48)
print(f"avx512 objdump (SHUTTLE-256 Additional): irs.c:132 jcc={irs_j}, drng_avx512.c:48 jcc={drng_j}")
assert irs_j >= 1 and drng_j >= 1, "expected conditional jump instructions at irs.c:132 and drng_avx512.c:48"
PYEOF

# 3. Build drivers for isolated reject_sample and full sig_sign on Optimized SHUTTLE-256
cat <<'EOF' >"$tmp/drv_irs.c"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "irs.h"
#include "params.h"
#include "poly.h"
#include "symmetric.h"

int main(int argc, char **argv)
{
    int taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    uint8_t seed_y[SEEDBYTES];
    uint8_t irs_seed[1 + SEEDBYTES];
    poly y[KVEC], z[KVEC], sk_tilde[KVEC], c;
    xof_ctx ctx;

    for (size_t i = 0; i < SEEDBYTES; i++)
        seed_y[i] = (uint8_t)(0xA5u ^ (unsigned)(i * 17u + 3u));
    memset(&c, 0, sizeof c);
    for (int i = 0; i < TAU; i++)
        c.coeffs[(i * 7) % N] = 1;
    for (int k = 0; k < KVEC; k++) {
        for (int i = 0; i < N; i++) {
            y[k].coeffs[i] = ((i * 13 + k * 5) % 200) - 100;
            sk_tilde[k].coeffs[i] = (k == 0) ? (i == 0 ? 1 : 0) : (((i + k) % 3) - 1);
        }
    }

    if (taint)
        VALGRIND_MAKE_MEM_UNDEFINED(seed_y, sizeof seed_y);

    irs_seed[0] = DS_IRS;
    memcpy(irs_seed + 1, seed_y, SEEDBYTES);
    xof256_init(&ctx, irs_seed, sizeof irs_seed);
    reject_sample(&ctx, z, y, &c, sk_tilde);

    VALGRIND_MAKE_MEM_DEFINED(z, sizeof z);
    uint32_t h = 2166136261u;
    for (int k = 0; k < KVEC; k++) {
        for (int i = 0; i < N; i++) {
            h ^= (uint32_t)z[k].coeffs[i];
            h *= 16777619u;
        }
    }
    printf("IRS_CHECKSUM=0x%08x\n", h);
    return 0;
}
EOF

cat <<'EOF' >"$tmp/drv_sign.c"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    int taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    static uint8_t sk[CRYPTO_SECRETKEYBYTES];
    static uint8_t sn[CRYPTO_BYTES + 64];
    unsigned char seed[48], msg[32];
    unsigned long long pkl = 0, skl = 0, snl = 0;
    const size_t koff = SEEDBYTES + (size_t)EM * POLYPK_PACKEDBYTES;

    for (int i = 0; i < 48; i++)
        seed[i] = (unsigned char)(i * 29 + 7);
    memset(msg, 0x42, sizeof msg);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0)
        return 2;
    if (sig_keygen(pk, &pkl, sk, &skl) != 0)
        return 3;

    if (taint)
        VALGRIND_MAKE_MEM_UNDEFINED(sk + koff, CHALLENGESEEDBYTES);
    int r = sig_sign(sk, sizeof sk, msg, sizeof msg, sn, &snl);
    VALGRIND_MAKE_MEM_DEFINED(sk, sizeof sk);
    VALGRIND_MAKE_MEM_DEFINED(sn, sizeof sn);
    VALGRIND_MAKE_MEM_DEFINED(&snl, sizeof snl);
    VALGRIND_MAKE_MEM_DEFINED(&r, sizeof r);

    int v = (r == 0) ? sig_verify(pk, sizeof pk, sn, snl, msg, sizeof msg) : -1;
    printf("SIGN_RC=%d VERIFY_RC=%d\n", r, v);
    return (r == 0 && v == 0) ? 0 : 1;
}
EOF

OPT_CFLAGS='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -Wpedantic -Wall -Wextra -mbmi2 -mpopcnt -mno-avx512f -DUSE_AVX2_NTT -DUSE_AVX2_SAMPLER -DUSE_AVX2_SHAKE4X -DUSE_AVX2_XOF_NWAY'
OPT_SRCS='SIG_AlgorithmInstance.c sign.c polyvec.c sampler.c sampler_u.c irs.c rounding.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c symmetric.c drng.c auxfunc.c ntt/q61441n512/ntt_ref.c q61441n512/ntt.S q61441n512/ntt_consts.c symmetric_avx2.c drng_avx2.c auxfunc_avx2.c'

build_opt() {
    cc=$1
    dir=$2
    drv=$3
    out=$4
    extra=$5
    srcs=""
    for f in $OPT_SRCS; do
        srcs="$srcs $dir/$f"
    done
    # shellcheck disable=SC2086
    "$cc" $OPT_CFLAGS $extra -g -w -I"$dir" -I"$dir/ntt/q61441n512" -DSHUTTLE_MODE=256 \
        "$drv" $srcs -o "$out" >"$out.build.log" 2>&1
}

# Create branchless patched copy of Opt SHUTTLE-256 in $tmp/opt_patched
cp -R "$IMPL/Optimized_Implementation/SHUTTLE-256" "$tmp/opt_patched"
python3 -I -B - "$tmp/opt_patched/irs.c" <<'PYEOF' || bad "patching irs.c failed"
import sys
from pathlib import Path

p = Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")
old = """static void irs_inc_bn(unsigned char *bn, size_t len)
{
    for (; len != 0; len--) {
        bn[len - 1] += 1;
        if (bn[len - 1])
            break;
    }
}"""
new = """static void irs_inc_bn(unsigned char *bn, size_t len)
{
    unsigned int carry = 1u;
    for (; len != 0; len--) {
        unsigned int sum = (unsigned int)bn[len - 1] + carry;
        bn[len - 1] = (unsigned char)(sum & 0xFFu);
        carry = sum >> 8;
    }
}"""
assert old in txt, "irs_inc_bn body not found"
p.write_text(txt.replace(old, new, 1), encoding="utf-8")
PYEOF

# Build binaries in parallel
build_opt gcc "$tmp/opt" "$tmp/drv_irs.c" "$tmp/irs_gcc" "" & p1=$!
build_opt gcc "$tmp/opt" "$tmp/drv_sign.c" "$tmp/sign_gcc" "" & p2=$!
build_opt gcc "$tmp/opt_patched" "$tmp/drv_irs.c" "$tmp/irs_patched_gcc" "" & p3=$!
# Non-default SHA3_MODE control (links fips202.c fips202x4.c f1600x4.S)
(
    # shellcheck disable=SC2086
    gcc $OPT_CFLAGS -DSHA3_MODE -g -w -I"$tmp/opt" -I"$tmp/opt/ntt/q61441n512" -DSHUTTLE_MODE=256 \
        "$tmp/drv_irs.c" "$tmp/opt/irs.c" "$tmp/opt/sampler_u.c" "$tmp/opt/approx_log.c" \
        "$tmp/opt/symmetric.c" "$tmp/opt/fips202.c" "$tmp/opt/fips202x4.c" "$tmp/opt/f1600x4.S" \
        -o "$tmp/irs_sha3_gcc" >"$tmp/irs_sha3_gcc.build.log" 2>&1
) & p4=$!

p5=""
p6=""
if [ -n "$CLANG_BIN" ]; then
    build_opt "$CLANG_BIN" "$tmp/opt" "$tmp/drv_irs.c" "$tmp/irs_clang" "" & p5=$!
    build_opt "$CLANG_BIN" "$tmp/opt" "$tmp/drv_sign.c" "$tmp/sign_clang" "" & p6=$!
fi

wait "$p1" || { cat "$tmp/irs_gcc.build.log"; bad "GCC irs build failed"; }
wait "$p2" || { cat "$tmp/sign_gcc.build.log"; bad "GCC sign build failed"; }
wait "$p3" || { cat "$tmp/irs_patched_gcc.build.log"; bad "GCC patched irs build failed"; }
wait "$p4" || { cat "$tmp/irs_sha3_gcc.build.log"; bad "GCC SHA3_MODE irs build failed"; }
if [ -n "$CLANG_BIN" ]; then
    wait "$p5" || { cat "$tmp/irs_clang.build.log"; bad "Clang irs build failed"; }
    wait "$p6" || { cat "$tmp/sign_clang.build.log"; bad "Clang sign build failed"; }
fi

run_vg() {
    bin=$1
    arg=$2
    tag=$3
    valgrind -v --tool=memcheck --error-exitcode=0 --error-limit=no --num-callers=8 \
        "$bin" "$arg" >"$tmp/$tag.out" 2>"$tmp/$tag.vg"
}

run_vg "$tmp/irs_gcc" clean irs_gcc_clean
run_vg "$tmp/irs_gcc" taint irs_gcc_taint
run_vg "$tmp/irs_patched_gcc" taint irs_patched_taint
run_vg "$tmp/irs_sha3_gcc" taint irs_sha3_taint
run_vg "$tmp/sign_gcc" clean sign_gcc_clean
run_vg "$tmp/sign_gcc" taint sign_gcc_taint

if [ -n "$CLANG_BIN" ]; then
    run_vg "$tmp/irs_clang" taint irs_clang_taint
    run_vg "$tmp/sign_clang" taint sign_clang_taint
fi

python3 -I -B - "$tmp" "${CLANG_BIN:+yes}" <<'PYEOF' || bad "Valgrind taint assertions failed"
import re, sys
from pathlib import Path

tmp = Path(sys.argv[1])
has_clang = bool(sys.argv[2])

def parse_vg(name: str):
    txt = (tmp / f"{name}.vg").read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    if not m:
        raise AssertionError(f"{name}: missing Valgrind ERROR SUMMARY")
    total_err, total_ctx = int(m.group(1)), int(m.group(2))
    # Parse per-context hit counts emitted by valgrind -v
    by_site = {}
    lines = txt.splitlines()
    for i, line in enumerate(lines):
        mc = re.search(r"(\d+)\s+errors in context \d+ of \d+:", line)
        if mc:
            cnt = int(mc.group(1))
            for j in range(i + 1, min(i + 8, len(lines))):
                if "at 0x" in lines[j]:
                    mt = re.search(r"\((?:[^)]*/)?([^/):]+:\d+)\)", lines[j])
                    if mt:
                        key = mt.group(1)
                        by_site[key] = by_site.get(key, 0) + cnt
                    break
    return total_err, total_ctx, by_site, txt

def parse_kv(name: str):
    out = (tmp / f"{name}.out").read_text(encoding="utf-8").strip()
    return dict(tok.split("=", 1) for tok in out.split() if "=" in tok)

# Parse isolated reject_sample runs
e_clean, c_clean, _, _ = parse_vg("irs_gcc_clean")
e_taint, c_taint, site_taint, vg_taint = parse_vg("irs_gcc_taint")
e_patch, c_patch, _, _ = parse_vg("irs_patched_taint")
e_sha3, c_sha3, _, _ = parse_vg("irs_sha3_taint")

kv_clean = parse_kv("irs_gcc_clean")
kv_taint = parse_kv("irs_gcc_taint")
kv_patch = parse_kv("irs_patched_taint")

assert e_clean == 0, f"expected 0 errors on clean irs control, got {e_clean}"
assert e_taint > 0 and site_taint.get("irs.c:132", 0) == e_taint, (
    f"expected all tainted GCC irs errors at irs.c:132, got {e_taint}, sites={site_taint}"
)
assert "irs.c:216" not in vg_taint, "reseed_counter (irs.c:216) unexpectedly tainted"
assert e_patch == 0, f"expected 0 errors on branchless patched irs, got {e_patch}"
assert kv_clean["IRS_CHECKSUM"] == kv_taint["IRS_CHECKSUM"] == kv_patch["IRS_CHECKSUM"], (
    f"checksum mismatch: clean={kv_clean} taint={kv_taint} patched={kv_patch}"
)
assert e_sha3 == 0, f"expected 0 errors on SHA3_MODE control, got {e_sha3}"

print(
    f"isolated reject_sample (Opt SHUTTLE-256 GCC -O3 -flto, irs.c only): "
    f"clean={e_clean}, tainted={e_taint} ({c_taint} ctx, all at irs.c:132; untainted irs.c:216=0), "
    f"branchless_patch={e_patch} (checksum {kv_patch['IRS_CHECKSUM']} identical), "
    f"SHA3_MODE={e_sha3} (controls do not exercise drng_avx2.c:50/drng_avx512.c:48)"
)

# Parse full sig_sign runs
se_clean, _, _, _ = parse_vg("sign_gcc_clean")
se_taint, sc_taint, ssite_taint, svg_taint = parse_vg("sign_gcc_taint")
skv_clean = parse_kv("sign_gcc_clean")
skv_taint = parse_kv("sign_gcc_taint")

assert skv_clean.get("SIGN_RC") == "0" and skv_clean.get("VERIFY_RC") == "0"
assert skv_taint.get("SIGN_RC") == "0" and skv_taint.get("VERIFY_RC") == "0"
assert se_clean == 0, f"expected 0 errors on clean sig_sign control, got {se_clean}"
h_avx2 = ssite_taint.get("drng_avx2.c:50", 0)
h_irs = ssite_taint.get("irs.c:132", 0)
assert h_avx2 > 0 and h_irs > 0, (
    f"expected both drng_avx2.c:50 and irs.c:132 in tainted GCC sig_sign (sites={ssite_taint})"
)
assert "irs.c:216" not in svg_taint, "reseed_counter (irs.c:216) unexpectedly tainted in sig_sign"

print(
    f"full sig_sign (Opt SHUTTLE-256 GCC -O3 -flto, K tainted): "
    f"clean={se_clean}, total={se_taint} ({sc_taint} ctx; drng_avx2.c:50={h_avx2}, irs.c:132={h_irs}, untainted irs.c:216=0), "
    f"sign+verify=0/0"
)

if has_clang:
    ce_irs, cc_irs, csite_irs, _ = parse_vg("irs_clang_taint")
    ce_sig, cc_sig, csite_sig, _ = parse_vg("sign_clang_taint")
    ckv_sig = parse_kv("sign_clang_taint")
    assert ckv_sig.get("SIGN_RC") == "0" and ckv_sig.get("VERIFY_RC") == "0"
    assert csite_irs.get("irs.c:132", 0) > 0, f"expected irs.c:132 in Clang irs (sites={csite_irs})"
    assert csite_sig.get("drng_avx2.c:50", 0) > 0 and csite_sig.get("irs.c:132", 0) > 0, (
        f"expected drng_avx2.c:50 and irs.c:132 in Clang sig_sign (sites={csite_sig})"
    )
    print(
        f"Clang cross-check (Opt SHUTTLE-256 -O3 -flto): "
        f"isolated irs={ce_irs} ({cc_irs} ctx, irs.c:132={csite_irs['irs.c:132']}), "
        f"sig_sign={ce_sig} ({cc_sig} ctx, drng_avx2.c:50={csite_sig['drng_avx2.c:50']}, irs.c:132={csite_sig['irs.c:132']}, sign+verify=0/0)"
    )
PYEOF

if [ -n "$CLANG_BIN" ]; then
    printf 'CONFIRMED %s: 9/9 trees audited, Additional SHUTTLE-256 AVX-512 objdump confirms jcc at irs.c:132 and drng_avx512.c:48, and Optimized SHUTTLE-256 Valgrind taint (GCC and Clang) confirms carry branches at irs.c:132 and drng_avx2.c:50; isolated reject_sample (irs.c only, not drng_avx2.c:50/drng_avx512.c:48) branchless patch and -DSHA3_MODE controls are clean\n' "$ID"
else
    printf 'CONFIRMED %s: 9/9 trees audited, Additional SHUTTLE-256 AVX-512 objdump confirms jcc at irs.c:132 and drng_avx512.c:48, and Optimized SHUTTLE-256 Valgrind taint (GCC) confirms carry branches at irs.c:132 and drng_avx2.c:50; isolated reject_sample (irs.c only, not drng_avx2.c:50/drng_avx512.c:48) branchless patch and -DSHA3_MODE controls are clean\n' "$ID"
fi
exit 0
