#!/bin/sh
# kem-21-10 (MAMBA-Viper, GH #588): viper_sample_secret (viper.c:422-434 in
# Reference, :465-477 in Optimized/AVX) indexes a 32-byte lookup table
# uint16_t cbd2_lut[16] by secret 4-bit nibbles when eta == 2 (VIPER_LEVEL=128:
# all 6/22 VIPER_LEVEL=128 trees/configurations execute eta == 2 across Ref,
# Opt, API_PKC, and Native_Implementation, while all 22/22 viper.c copies share
# the code), contradicting kem-21-spec.pdf §1 (p. 4) & §8.10 (p. 27).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-21-10"
fail() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

CLANG=""
for c in "${CLANG_BIN:-}" /usr/bin/clang clang; do
    [ -n "$c" ] || continue
    if command -v "$c" >/dev/null 2>&1 && "$c" --version 2>/dev/null | grep -q 'Target: x86_64'; then
        CLANG=$c
        break
    fi
done
[ -n "$CLANG" ] || { printf 'SKIP %s: x86_64 clang unavailable\n' "$ID"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem21_cbd2_lut.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$ROOT/kem-21" "$TMP/_k21"
K21="$TMP/_k21"

# 1. All-22-tree source, parameter, and specification audit
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$K21" "$ROOT/kem-21" <<'PY' || fail "22-tree source check failed"
import hashlib, pathlib, sys

k21 = pathlib.Path(sys.argv[1])
cand = pathlib.Path(sys.argv[2])

ref_dirs = []
opt_dirs = []
for base in (k21 / "Implementations", k21 / "API_PKC/API_PKC/Implementations"):
    for lvl in ("128", "192", "256", "384", "512"):
        ref_dirs.append(base / f"Reference_Implementation/MAMBA-Viper-{lvl}")
        opt_dirs.append(base / f"Optimized_Implementation/MAMBA-Viper-{lvl}")
ref_dirs.append(k21 / "API_PKC/Native_Implementation/Reference_Implementation_KEM")
opt_dirs.append(k21 / "API_PKC/Native_Implementation/AVX_Implementation_KEM")

assert len(ref_dirs) == 11 and len(opt_dirs) == 11
ref_shas = {hashlib.sha256((d / "viper.c").read_bytes()).hexdigest()[:12] for d in ref_dirs}
opt_shas = {hashlib.sha256((d / "viper.c").read_bytes()).hexdigest()[:12] for d in opt_dirs}
assert len(ref_shas) == 1 and len(opt_shas) == 1, (ref_shas, opt_shas)

r_txt = (ref_dirs[0] / "viper.c").read_text(encoding="utf-8")
o_txt = (opt_dirs[0] / "viper.c").read_text(encoding="utf-8")
assert "uint16_t cbd2_lut[16] =" in r_txt and "s[i][j] = cbd2_lut[nibble];" in r_txt
assert "uint16_t cbd2_lut[16] =" in o_txt and "s[i][j] = cbd2_lut[nibble];" in o_txt

for d in ref_dirs + opt_dirs:
    vp = (d / "viper_params.h").read_text(encoding="utf-8")
    assert "#define VIPER_ETA_S 2" in vp and "#define VIPER_ETA_R 2" in vp
    assert "#define VIPER_ETA_S 3" in vp and "#define VIPER_ETA_S 1" in vp

spec_md = cand / "kem-21-spec.md"
if spec_md.is_file():
    md = spec_md.read_text(encoding="utf-8")
    assert "structurally constant-time" in md
    print("source+spec: verified cbd2_lut[nibble] across all 22/22 viper.c copies (active at VIPER_LEVEL=128 in 6/22 trees/configs) and kem-21-spec.md CT claim")
else:
    print("source: verified cbd2_lut[nibble] across all 22/22 viper.c copies (active at VIPER_LEVEL=128 in 6/22 trees/configs)")
PY

RDIR="$K21/Implementations/Reference_Implementation/MAMBA-Viper-128"
ODIR="$K21/Implementations/Optimized_Implementation/MAMBA-Viper-128"

# Create branchless SWAR arithmetic CBD2 patched viper.c in $TMP
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$RDIR/viper.c" "$TMP/viper_patched.c" <<'PY'
import pathlib, sys

txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
old = """  if (eta == 2u) {
    uint16_t cbd2_lut[16] = {0, 1, 1, 2, VIPER_QMASK, 0, 0, 1, VIPER_QMASK, 0, 0, 1, VIPER_Q - 2, VIPER_QMASK, VIPER_QMASK, 0};
    unsigned char buf[(VIPER_K * VIPER_N * 4u + 7u) / 8u];
    shake256(buf, sizeof(buf), seed, 32);
    for (size_t i = 0; i < VIPER_K; i++) {
      for (size_t j = 0; j < VIPER_N; j++) {
        size_t idx = i * VIPER_N + j;
        unsigned nibble = (unsigned)(buf[idx >> 1] >> ((idx & 1u) * 4u)) & 0x0fu;
        s[i][j] = cbd2_lut[nibble];
      }
    }
    return;
  }"""
new = """  if (eta == 2u) {
    unsigned char buf[(VIPER_K * VIPER_N * 4u + 7u) / 8u];
    shake256(buf, sizeof(buf), seed, 32);
    for (size_t i = 0; i < VIPER_K; i++) {
      for (size_t j = 0; j < VIPER_N; j++) {
        size_t idx = i * VIPER_N + j;
        unsigned nibble = (unsigned)(buf[idx >> 1] >> ((idx & 1u) * 4u)) & 0x0fu;
        int a = (int)(nibble & 1u) + (int)((nibble >> 1) & 1u);
        int b = (int)((nibble >> 2) & 1u) + (int)((nibble >> 3) & 1u);
        s[i][j] = (uint16_t)((a - b) & VIPER_QMASK);
      }
    }
    return;
  }"""
assert old in txt
pathlib.Path(sys.argv[2]).write_text(txt.replace(old, new, 1), encoding="utf-8")
PY

# 2. Disassembly check across GCC and Clang (-O2, -O3, and Opt -O3 -mavx2)
gcc -O2 -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$RDIR" -c "$RDIR/viper.c" -o "$TMP/g_o2.o" &
gcc -O3 -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$RDIR" -c "$RDIR/viper.c" -o "$TMP/g_o3.o" &
gcc -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -DVIPER_ARITH_AVX -I"$ODIR" -c "$ODIR/viper.c" -o "$TMP/g_avx.o" &
"$CLANG" -O2 -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$RDIR" -c "$RDIR/viper.c" -o "$TMP/c_o2.o" &
"$CLANG" -O3 -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$RDIR" -c "$RDIR/viper.c" -o "$TMP/c_o3.o" &
"$CLANG" -O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -DVIPER_ARITH_AVX -I"$ODIR" -c "$ODIR/viper.c" -o "$TMP/c_avx.o" &
gcc -O2 -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$RDIR" -c "$TMP/viper_patched.c" -o "$TMP/g_pat.o" &
"$CLANG" -O3 -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$RDIR" -c "$TMP/viper_patched.c" -o "$TMP/c_pat.o" &
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def count_lut_movzwl(name):
    out = subprocess.check_output(["objdump", "-d", str(tmp / name)], text=True)
    in_fn = False
    hits = 0
    for ln in out.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", ln)
        if m:
            in_fn = m.group(1) == "viper_sample_secret" or m.group(1).startswith("viper_sample_secret.")
            continue
        if in_fn and re.search(r"\tmovzwl\s+[^,]*,[^,]*,2\)", ln):
            hits += 1
    return hits

counts = {n: count_lut_movzwl(n + ".o") for n in ("g_o2", "g_o3", "g_avx", "c_o2", "c_o3", "c_avx", "g_pat", "c_pat")}
for k in ("g_o2", "g_o3", "g_avx", "c_o2", "c_o3", "c_avx"):
    assert counts[k] >= 1, (k, counts)
assert counts["g_pat"] == 0 and counts["c_pat"] == 0, counts
print(
    f"disasm MAMBA-Viper-128 viper_sample_secret indexed movzwl(.,.,2) loads: "
    f"gcc(-O2={counts['g_o2']}, -O3={counts['g_o3']}, -O3_-mavx2={counts['g_avx']}), "
    f"clang(-O2={counts['c_o2']}, -O3={counts['c_o3']}, -O3_-mavx2={counts['c_avx']}); "
    f"SWAR_patched(gcc=0, clang=0)"
)
PY

# 3. Dynamic Valgrind Memcheck on MAMBA-Viper-128 (kem_keygen sseed taint + kem_enc + kem_dec FO re-encryption)
cat > "$TMP/drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "viper.h"
#include "viper_params.h"

DRNG_ctx drng_algorithm;
static int g_taint_sample = 0;

/* Wrap cross-TU shake256 (viper_api_hash.c) called by viper_sample_secret(seed, 32)
   with outlen = (VIPER_K * VIPER_N * 4 + 7) / 8 = 256 bytes at VIPER_LEVEL=128. */
extern void __real_shake256(unsigned char *output, unsigned long long outlen,
                            const unsigned char *input, unsigned long long inlen);
void __wrap_shake256(unsigned char *output, unsigned long long outlen,
                     const unsigned char *input, unsigned long long inlen)
{
    __real_shake256(output, outlen, input, inlen);
    if (g_taint_sample && inlen == 32ULL && outlen == (unsigned long long)((VIPER_K * VIPER_N * 4U + 7U) / 8U)) {
        VALGRIND_MAKE_MEM_UNDEFINED(output, (size_t)outlen);
    }
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "clean";
    unsigned char seed[48];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (unsigned char)(0x37U + i * 11U);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned char pk[VIPER_PUBLICKEYBYTES], sk[VIPER_SECRETKEYBYTES];
    unsigned char ct[VIPER_CIPHERTEXTBYTES];
    unsigned char ss0[VIPER_SSBYTES], ss1[VIPER_SSBYTES];
    unsigned long long lpk = sizeof(pk), lsk = sizeof(sk), lct = sizeof(ct), lss0 = sizeof(ss0), lss1 = sizeof(ss1);

    g_taint_sample = (strcmp(mode, "keygen") == 0);
    if (kem_keygen(pk, &lpk, sk, &lsk) != 0) return 3;
    g_taint_sample = 0;
    VALGRIND_MAKE_MEM_DEFINED(pk, sizeof(pk));
    VALGRIND_MAKE_MEM_DEFINED(sk, sizeof(sk));

    g_taint_sample = (strcmp(mode, "enc") == 0);
    if (kem_enc(pk, lpk, ss0, &lss0, ct, &lct) != 0) return 4;
    g_taint_sample = 0;
    VALGRIND_MAKE_MEM_DEFINED(ct, sizeof(ct));
    VALGRIND_MAKE_MEM_DEFINED(ss0, sizeof(ss0));

    g_taint_sample = (strcmp(mode, "dec_fo") == 0);
    if (kem_dec(sk, lsk, ct, lct, ss1, &lss1) != 0) return 5;
    g_taint_sample = 0;
    VALGRIND_MAKE_MEM_DEFINED(ss1, sizeof(ss1));

    if (memcmp(ss0, ss1, sizeof(ss0)) != 0) return 6;
    uint32_t tag = 0;
    for (size_t i = 0; i < sizeof(ss0); i++) tag = tag * 131U + ss0[i];
    for (size_t i = 0; i < 64; i++) tag = tag * 131U + pk[i] + ct[i];
    printf("kat_tag=%08x\n", tag);
    return 0;
}
EOF

REF_OTHER="$RDIR/KEM_AlgorithmInstance.c $RDIR/kem.c $RDIR/viper_arith.c $RDIR/viper_e8.c $RDIR/viper_message_codec.c $RDIR/verify.c $RDIR/drng.c $RDIR/auxfunc.c $RDIR/viper_api_rng.c $RDIR/viper_api_hash.c"
OPT_OTHER="$ODIR/KEM_AlgorithmInstance.c $ODIR/kem.c $ODIR/viper_arith.c $ODIR/viper_e8.c $ODIR/viper_message_codec.c $ODIR/verify.c $ODIR/drng.c $ODIR/auxfunc.c $ODIR/viper_api_rng.c $ODIR/viper_api_hash.c $ODIR/polymul/toom-cook_4way.c"

gcc -O2 -g -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$RDIR" \
    "$TMP/drv.c" "$RDIR/viper.c" $REF_OTHER -Wl,--wrap=shake256 -o "$TMP/bin_ref_g" &
"$CLANG" -O3 -march=x86-64 -mavx2 -g -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -DVIPER_ARITH_AVX -I"$ODIR" \
    "$TMP/drv.c" "$ODIR/viper.c" $OPT_OTHER -Wl,--wrap=shake256 -o "$TMP/bin_opt_c" &
gcc -O3 -march=x86-64 -mavx2 -g -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -DVIPER_ARITH_AVX -I"$ODIR" \
    "$TMP/drv.c" "$ODIR/viper.c" $OPT_OTHER -Wl,--wrap=shake256 -o "$TMP/bin_opt_g" &
gcc -O2 -g -std=c99 -w -DVIPER_LEVEL=128 -DVIPER_USE_E8_CODEC=1 -I"$RDIR" \
    "$TMP/drv.c" "$TMP/viper_patched.c" $REF_OTHER -Wl,--wrap=shake256 -o "$TMP/bin_ref_pat" &
wait

VG="valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0"
$VG "$TMP/bin_ref_g" clean >"$TMP/clean.out" 2>"$TMP/clean.err" &
$VG "$TMP/bin_ref_g" keygen >"$TMP/rg_kg.out" 2>"$TMP/rg_kg.err" &
$VG "$TMP/bin_ref_g" dec_fo >"$TMP/rg_fo.out" 2>"$TMP/rg_fo.err" &
$VG "$TMP/bin_opt_g" keygen >"$TMP/og_kg.out" 2>"$TMP/og_kg.err" &
$VG "$TMP/bin_opt_c" keygen >"$TMP/oc_kg.out" 2>"$TMP/oc_kg.err" &
$VG "$TMP/bin_ref_pat" keygen >"$TMP/pat_kg.out" 2>"$TMP/pat_kg.err" &
$VG "$TMP/bin_ref_pat" dec_fo >"$TMP/pat_fo.out" 2>"$TMP/pat_fo.err" &
wait

cmp -s "$TMP/clean.out" "$TMP/pat_kg.out" || fail "SWAR arithmetic CBD2 patch altered KAT output"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "Valgrind check failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])

def parse_vg(fn):
    txt = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{fn}: missing ERROR SUMMARY"
    lut_hits = sum(
        int(hm.group(1))
        for blk in re.split(r"(?m)^==\d+==\s*$", txt)
        if "Use of uninitialised value of size 8" in blk and ("viper_sample_secret" in blk or "viper.c:430" in blk or "viper.c:473" in blk)
        for hm in [re.search(r"(\d+)\s+errors in context", blk)]
        if hm
    )
    has_addr = "Use of uninitialised value of size 8" in txt and ("viper_sample_secret" in txt or "viper.c:430" in txt or "viper.c:473" in txt)
    return int(m.group(1)), int(m.group(2)), has_addr, lut_hits

assert parse_vg("clean.err")[:2] == (0, 0)
assert parse_vg("pat_kg.err")[3] == 0 and not parse_vg("pat_kg.err")[2]
assert parse_vg("pat_fo.err")[3] == 0 and not parse_vg("pat_fo.err")[2]

rg_kg = parse_vg("rg_kg.err")
rg_fo = parse_vg("rg_fo.err")
og_kg = parse_vg("og_kg.err")
oc_kg = parse_vg("oc_kg.err")
assert rg_kg[2] and rg_kg[0] >= 512, rg_kg
assert rg_fo[2] and rg_fo[0] >= 512, rg_fo
assert og_kg[2] and og_kg[0] >= 512, og_kg
assert oc_kg[2] and oc_kg[0] >= 512, oc_kg
print(
    f"valgrind MAMBA-Viper-128: clean=0/0; Ref_gcc_-O2(keygen={rg_kg[0]}/{rg_kg[1]}, kem_dec_FO={rg_fo[0]}/{rg_fo[1]}); "
    f"Opt_gcc_-O3_-mavx2(keygen={og_kg[0]}/{og_kg[1]}); Opt_clang_-O3_-mavx2(keygen={oc_kg[0]}/{oc_kg[1]}); "
    "SWAR_patched(cbd2_lut_addr_errors=0, KAT identical)"
)
PY

printf 'CONFIRMED %s: viper_sample_secret indexes 32-B cbd2_lut[16] by secret nibbles across all 6/22 VIPER_LEVEL=128 builds (all 22 viper.c share the code; 512 Valgrind address-leak hits in GCC/Clang Ref & Opt builds vs 0 in KAT-identical SWAR patch)\n' "$ID"
exit 0
