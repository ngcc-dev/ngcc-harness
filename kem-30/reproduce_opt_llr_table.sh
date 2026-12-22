#!/usr/bin/env sh
# kem-30-6 (PolarLAC): Optimized_Implementation/x86/POLARLAC-Light/poly.c and
# Optimized_Implementation/x86/POLARLAC-512/poly.c ship mismatched llr_table
# constants (256/257 entries differ from Reference/ARM; only index 128 = 0
# matches). Although min-sum Fast-SSC polar decoding is invariant to the 0.5x
# global scale in PolarLAC-512, wrapped-Gaussian peak-cusp flattening near
# c = +/-64 (0.16% in Light, 1.31% in 512) causes live Decode_m and PKE_Decrypt
# divergence from Reference/ARM on identical ciphertexts, including bidirectional
# pass/fail flips near the Gaussian decoding boundary.
#
# Checks:
#  1. Audit all 20 kem-30 poly.c and polar.c files: confirm ONLY x86 Optimized
#     POLARLAC-Light (poly.c:19, lookup :629) and POLARLAC-512 (poly.c:18,
#     lookup :548) differ (256/257 entries each; Light Opt == POLARLAC-128 Ref),
#     while all 18 other poly.c files and all 20 polar.c constant arrays match
#     Reference identically (0 diffs); verify exact wrapped-Gaussian fits
#     (mu = 65, q = 257, max rel err <= 4.44e-16) and peak-flattening ratios.
#  2. Differential C harness on POLARLAC-Light (Ref, Opt, Patched-Opt),
#     POLARLAC-512 (Ref, Opt, Patched-Opt), and POLARLAC-128 (Ref, Opt control):
#     - 1,000 deterministic uniform [-125, 125] vectors on Decode_m and
#       PKE_Decrypt (sk=0, c1=0), plus 10,000-trial Light Decode_m sweep;
#     - 20,000-trial Gaussian boundary pass/fail flip witness on zero-message
#       codewords (Light sigma=39, 512 sigma=38);
#     asserting nonzero divergence & bidirectional pass/fail flips for unmodified
#     Opt, 0 mismatches when ONLY llr_table is replaced (Patched-Opt), and 0
#     mismatches on the unmodified POLARLAC-128 clean control.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "${NGCC_ROOT:-$ROOT}"

ID=kem-30-6
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: C compiler ($CC) unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2"; exit 77; }

bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem30-llr.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. All-20-file source/table audit, wrapped-Gaussian fit, and Patched-Opt generation
python3 -B - "$tmp" << 'PY' || bad "20-file llr_table audit failed"
import math, re, sys
from pathlib import Path

tmp = Path(sys.argv[1])
base = Path("kem-30/Implementations")
variants = ["POLARLAC-Light", "POLARLAC-128", "POLARLAC-256", "POLARLAC-512", "POLARLAC-512-Star"]

def extract_llr(path: Path):
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    def_line = None
    lookup_line = None
    for idx, line in enumerate(lines, 1):
        if "llr_table[]" in line and "=" in line:
            def_line = idx
        if "llr_table[centered" in line:
            lookup_line = idx
    txt = "\n".join(lines)
    m = re.search(r"llr_table\[\]\s*=\s*\{([^}]*)\}", txt)
    assert m and def_line and lookup_line, f"missing llr_table in {path}"
    vals = [int(x.strip()) for x in m.group(1).split(",") if x.strip()]
    return vals, def_line, lookup_line, m.group(0)

def extract_polar_arrays(path: Path):
    txt = path.read_text(encoding="utf-8", errors="replace")
    arrays = {}
    for m in re.finditer(r"\b(?:uint\w+|int\w+)\s+(\w+)\s*\[\s*\d*\s*\]\s*=\s*\{([^}]*)\}", txt):
        arrays[m.group(1)] = [int(x.strip(), 0) for x in m.group(2).split(",") if x.strip()]
    return arrays

ref_tables = {}
ref_meta = {}
ref_polar = {}
for v in variants:
    rp = base / "Reference_Implementation/x86" / v / "poly.c"
    vals, dl, ll, raw = extract_llr(rp)
    ref_tables[v] = vals
    ref_meta[v] = (dl, ll, raw)
    ref_polar[v] = extract_polar_arrays(rp.parent / "polar.c")

poly_files = sorted(base.rglob("poly.c"))
assert len(poly_files) == 20, f"expected 20 poly.c files, got {len(poly_files)}"

mismatched = {}
clean = 0
for p in poly_files:
    rel = str(p.relative_to(base))
    v = p.parent.name
    vals, dl, ll, _ = extract_llr(p)
    rt = ref_tables[v]
    assert len(vals) == len(rt), f"length mismatch in {rel}"
    diffs = [i for i, (a, b) in enumerate(zip(vals, rt)) if a != b]
    pa = extract_polar_arrays(p.parent / "polar.c")
    for k, rv in ref_polar[v].items():
        if k in pa:
            assert pa[k] == rv, f"polar.c array {k} differs in {rel}"
    if diffs:
        mismatched[rel] = (vals, dl, ll, diffs)
    else:
        clean += 1

expected_bad = {
    "Optimized_Implementation/x86/POLARLAC-Light/poly.c",
    "Optimized_Implementation/x86/POLARLAC-512/poly.c",
}
assert set(mismatched.keys()) == expected_bad, f"unexpected mismatch set: {sorted(mismatched)}"
assert clean == 18, f"expected 18 clean poly.c controls, got {clean}"

l_vals, l_dl, l_ll, l_diffs = mismatched["Optimized_Implementation/x86/POLARLAC-Light/poly.c"]
p_vals, p_dl, p_ll, p_diffs = mismatched["Optimized_Implementation/x86/POLARLAC-512/poly.c"]

assert (l_dl, l_ll) == (19, 629), f"Light opt lines {(l_dl, l_ll)}"
assert ref_meta["POLARLAC-Light"][:2] == (28, 347), f"Light ref lines {ref_meta['POLARLAC-Light'][:2]}"
assert (p_dl, p_ll) == (18, 548), f"512 opt lines {(p_dl, p_ll)}"
assert ref_meta["POLARLAC-512"][:2] == (25, 369), f"512 ref lines {ref_meta['POLARLAC-512'][:2]}"

assert len(l_diffs) == 256 and 128 not in l_diffs and l_vals[128] == 0
assert len(p_diffs) == 256 and 128 not in p_diffs and p_vals[128] == 0
assert l_vals == ref_tables["POLARLAC-128"], "Light Opt llr_table should equal POLARLAC-128 Ref"

assert ref_tables["POLARLAC-Light"][64] == 36028797018963964 == (1 << 55) - 4
assert l_vals[64] == 36028797018963932 == (1 << 55) - 36
assert ref_tables["POLARLAC-512"][64] == 9007199254740983 == (1 << 53) - 9
assert p_vals[64] == 4503599627370476 == (1 << 52) - 20

# Exact wrapped-Gaussian fit (q=257 mu=65; q=769 mu=193) and peak-flattening ratio
def wrapped_err(tbl, q, mu, sigma, scale):
    half = q // 2
    pk = (q - 1) // 4
    llrs = []
    for i in range(q):
        c = i - half
        p0 = sum(math.exp(-((c + mu + k * q) ** 2) / (2.0 * sigma * sigma)) for k in range(-3, 4))
        p1 = sum(math.exp(-((c - mu + k * q) ** 2) / (2.0 * sigma * sigma)) for k in range(-3, 4))
        llrs.append(math.log(p0 / p1))
    S = tbl[pk] / llrs[pk]
    max_rel = max(abs(S * llrs[i] - tbl[i]) for i in range(q)) / tbl[pk]
    assert abs(S * llrs[pk] / scale - 1.0) < 1e-13
    return max_rel

fits = [
    ("Light-Ref",    ref_tables["POLARLAC-Light"],    257,  65.0, 13.6200, 1 << 55),
    ("Light-Opt",    l_vals,                          257,  65.0, 14.3400, 1 << 55),
    ("256-Ref",      ref_tables["POLARLAC-256"],      257,  65.0, 14.1000, 1 << 54),
    ("512-Ref",      ref_tables["POLARLAC-512"],      257,  65.0, 13.3800, 1 << 53),
    ("512-Opt",      p_vals,                          257,  65.0, 18.4281, 1 << 52),
    ("512-Star-Ref", ref_tables["POLARLAC-512-Star"], 769, 193.0, 29.7200, 1 << 53),
]
max_fit_err = 0.0
for name, tbl, q, mu, sig, sc in fits:
    e = wrapped_err(tbl, q, mu, sig, sc)
    max_fit_err = max(max_fit_err, e)
    assert e < 1e-15, f"{name} wrapped-Gaussian fit err {e}"

flat_light = (ref_tables["POLARLAC-Light"][64] / ref_tables["POLARLAC-Light"][127] - l_vals[64] / l_vals[127]) / (ref_tables["POLARLAC-Light"][64] / ref_tables["POLARLAC-Light"][127])
flat_512   = (ref_tables["POLARLAC-512"][64]   / ref_tables["POLARLAC-512"][127]   - p_vals[64] / p_vals[127]) / (ref_tables["POLARLAC-512"][64]   / ref_tables["POLARLAC-512"][127])
assert abs(flat_light * 100 - 0.1592) < 0.005
assert abs(flat_512 * 100 - 1.3060) < 0.005

print(f"audit: 20/20 kem-30 poly.c checked: 2 mismatched (x86 Opt Light :19/:629, x86 Opt 512 :18/:548; 256/257 entries each), 18 clean controls (0 diffs); 20/20 polar.c arrays match Reference")
print(f"fit: Light Opt == POLARLAC-128 Ref (sigma=14.3400, peak=2^55-36 vs Ref sigma=13.6200, peak=2^55-4; peak flattening {flat_light*100:.2f}%)")
print(f"fit: 512 Opt (sigma=18.4281, peak=2^52-20 vs Ref sigma=13.3800, peak=2^53-9; peak flattening {flat_512*100:.2f}%); max wrapped-Gaussian rel err={max_fit_err:.2e}")

# Write Patched-Opt poly.c copies inside $tmp (replacing ONLY llr_table)
for v in ("POLARLAC-Light", "POLARLAC-512"):
    opt_txt = (base / "Optimized_Implementation/x86" / v / "poly.c").read_text(encoding="utf-8")
    patched, n = re.subn(r"llr_table\[\]\s*=\s*\{[^}]*\}", ref_meta[v][2], opt_txt, count=1)
    assert n == 1
    (tmp / f"patched_{v}_poly.c").write_text(patched, encoding="utf-8")
PY

# 2. Differential C harness (Decode_m, PKE_Decrypt with sk=0 c1=0, Gaussian boundary pass/fail flips)
cat > "$tmp/probe.c" << 'EOF'
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "pke.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static uint64_t rng_state;

static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static double rand_uniform01(void) {
    return ((xorshift64() >> 11) + 0.5) * (1.0 / 9007199254740992.0);
}

static double rand_gauss(double sigma) {
    double u1 = rand_uniform01();
    double u2 = rand_uniform01();
    return sigma * sqrt(-2.0 * log(u1)) * cos(6.28318530717958647692 * u2);
}

static int16_t modq(int32_t x) {
    int32_t r = x % RL_KEM_Q;
    return (int16_t)(r < 0 ? r + RL_KEM_Q : r);
}

int main(int argc, char **argv) {
    if (argc < 5) return 2;
    const char *mode = argv[1];
    int ntrials = atoi(argv[2]);
    double sigma = atof(argv[3]);
    rng_state = strtoull(argv[4], NULL, 16);

    uint8_t sk[PKE_SECRET_KEY_BYTES];
    uint8_t ct[PKE_CIPHERTEXT_BYTES];
    uint8_t m[PKE_MESSAGE_BYTES];
    uint8_t com_c2[RL_KEM_Lv];
    int16_t hatm[RL_KEM_Lv];

    memset(sk, 0, sizeof(sk));
    memset(ct, 0, sizeof(ct));

    for (int t = 0; t < ntrials; t++) {
        if (strcmp(mode, "unif_dec") == 0) {
            for (int i = 0; i < RL_KEM_Lv; i++) {
                int32_t v = (int32_t)(xorshift64() % 251ULL) - 125;
                hatm[i] = modq(v);
            }
            Decode_m(m, hatm);
        } else if (strcmp(mode, "unif_pke") == 0) {
            for (int i = 0; i < RL_KEM_Lv; i++) {
                int32_t v = (int32_t)(xorshift64() % 251ULL) - 125;
                hatm[i] = modq(v);
            }
            poly_compress_c2(com_c2, hatm, D_C2_BITS);
            pack_c2_dbit(ct + C1_LEN_BYTES, com_c2);
            PKE_Decrypt(m, ct, sk);
        } else if (strcmp(mode, "gauss_pke") == 0) {
            for (int i = 0; i < RL_KEM_Lv; i++) {
                int32_t v = (int32_t)llround(rand_gauss(sigma));
                hatm[i] = modq(v);
            }
            poly_compress_c2(com_c2, hatm, D_C2_BITS);
            pack_c2_dbit(ct + C1_LEN_BYTES, com_c2);
            PKE_Decrypt(m, ct, sk);
        } else {
            return 3;
        }
        if (fwrite(m, 1, PKE_MESSAGE_BYTES, stdout) != PKE_MESSAGE_BYTES) return 4;
    }
    return 0;
}
EOF

REF_CF="-std=c99 -O2 -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0"
OPT_CF="-std=c99 -O2 -mavx2 -march=x86-64 -mtune=native -w -DBIT_USE_SHAKE=0"
REF_SRCS="auxfunc.c drng.c fips202.c symmetric.c sample.c poly.c pke.c polar.c ntt.c fft.c"
OPT_SRCS_NOPOLY="auxfunc.c drng.c kem_random.c symmetric.c sample.c pke.c polar.c ntt.c ntt_tables.c ntt_avx2.c fft.c"

build_ref() {
    v=$1; out=$2
    d="kem-30/Implementations/Reference_Implementation/x86/POLARLAC-$v"
    # shellcheck disable=SC2086
    (cd "$d" && "$CC" $REF_CF -I. "$tmp/probe.c" $REF_SRCS -o "$out" -lm)
}

build_opt() {
    v=$1; out=$2; poly_src=$3
    d="kem-30/Implementations/Optimized_Implementation/x86/POLARLAC-$v"
    # shellcheck disable=SC2086
    (cd "$d" && "$CC" $OPT_CF -I. "$tmp/probe.c" $OPT_SRCS_NOPOLY "$poly_src" -o "$out" -lm)
}

build_ref Light "$tmp/ref_Light" & p1=$!
build_opt Light "$tmp/opt_Light" poly.c & p2=$!
build_opt Light "$tmp/patch_Light" "$tmp/patched_POLARLAC-Light_poly.c" & p3=$!
build_ref 512   "$tmp/ref_512" & p4=$!
build_opt 512   "$tmp/opt_512" poly.c & p5=$!
build_opt 512   "$tmp/patch_512" "$tmp/patched_POLARLAC-512_poly.c" & p6=$!
build_ref 128   "$tmp/ref_128" & p7=$!
build_opt 128   "$tmp/opt_128" poly.c & p8=$!

for pid in $p1 $p2 $p3 $p4 $p5 $p6 $p7 $p8; do
    wait "$pid" || bad "failed to compile differential harness"
done

python3 -B - "$tmp" << 'PY' || bad "differential or causal-control check failed"
import subprocess, sys

tmp = sys.argv[1]

def run_group(bins, mode, n, sigma, seed_hex, mlen):
    procs = [subprocess.Popen([b, mode, str(n), str(sigma), seed_hex], stdout=subprocess.PIPE) for b in bins]
    outs = []
    for p in procs:
        raw, _ = p.communicate()
        assert p.returncode == 0 and len(raw) == n * mlen
        outs.append([raw[i * mlen:(i + 1) * mlen] for i in range(n)])
    return outs

# Uniform [-125, 125] sweeps
seed_u = "123456789abcdef0"
for v, mlen, mode, n, expect_div in [
    ("Light", 16, "unif_dec", 1000,  False),
    ("Light", 16, "unif_dec", 10000, True),
    ("Light", 16, "unif_pke", 1000,  True),
    ("512",   64, "unif_dec", 1000,  True),
    ("512",   64, "unif_pke", 1000,  True),
    ("128",   16, "unif_dec", 1000,  False),
    ("128",   16, "unif_pke", 1000,  False),
]:
    if v in ("Light", "512"):
        r, o, p = run_group([f"{tmp}/ref_{v}", f"{tmp}/opt_{v}", f"{tmp}/patch_{v}"], mode, n, 0, seed_u, mlen)
        d_ro = sum(a != b for a, b in zip(r, o))
        d_rp = sum(a != b for a, b in zip(r, p))
        assert d_rp == 0, f"{v} {mode} Patched-Opt still diverged: {d_rp}/{n}"
        if expect_div:
            assert d_ro > 0, f"{v} {mode} expected divergence, got 0/{n}"
        print(f"diff POLARLAC-{v:<5s} {mode:<9s} n={n:5d}: Ref_vs_Opt={d_ro:3d}/{n}, Ref_vs_PatchedOpt={d_rp}/{n}")
    else:
        r, o = run_group([f"{tmp}/ref_{v}", f"{tmp}/opt_{v}"], mode, n, 0, seed_u, mlen)
        d_ro = sum(a != b for a, b in zip(r, o))
        assert d_ro == 0, f"control POLARLAC-{v} {mode} diverged: {d_ro}/{n}"
        print(f"ctrl POLARLAC-{v:<5s} {mode:<9s} n={n:5d}: Ref_vs_Opt={d_ro:3d}/{n}")

# Gaussian boundary pass/fail flip witnesses on zero-message codewords
seed_g = "9e3779b97f4a7c15"
for v, mlen, sig, n in [("Light", 16, 39, 20000), ("512", 64, 38, 20000)]:
    r, o, p = run_group([f"{tmp}/ref_{v}", f"{tmp}/opt_{v}", f"{tmp}/patch_{v}"], "gauss_pke", n, sig, seed_g, mlen)
    z = bytes(mlen)
    ref_ok = sum(a == z for a in r)
    d_ro = sum(a != b for a, b in zip(r, o))
    d_rp = sum(a != b for a, b in zip(r, p))
    ref_ok_opt_fail = sum(a == z and b != z for a, b in zip(r, o))
    opt_ok_ref_fail = sum(a != z and b == z for a, b in zip(r, o))
    assert d_rp == 0, f"{v} gauss_pke Patched-Opt diverged: {d_rp}/{n}"
    assert ref_ok_opt_fail > 0 and opt_ok_ref_fail > 0, (
        f"{v} expected bidirectional pass/fail flips, got {ref_ok_opt_fail}/{opt_ok_ref_fail}"
    )
    print(f"gauss POLARLAC-{v:<5s} PKE_Decrypt sigma={sig} n={n}: ref_ok={ref_ok}/{n}, diff={d_ro}, "
          f"Ref_ok/Opt_fail={ref_ok_opt_fail}, Opt_ok/Ref_fail={opt_ok_ref_fail}, PatchedOpt_diff={d_rp}")
PY

echo "ATTACK $ID Optimized x86 POLARLAC-Light and POLARLAC-512 CONFIRMED: wrong llr_table constants (256/257 entries) cause live Decode_m and PKE_Decrypt divergence and Gaussian boundary pass/fail flips vs Reference; patching ONLY llr_table eliminates every mismatch (0 diffs), and POLARLAC-128 control is clean (0 diffs)"
exit 0
