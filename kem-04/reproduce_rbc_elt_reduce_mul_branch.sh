#!/bin/sh
# kem-04-14 (BAG-Piglet, GH #593): rbc_elt_reduce (src/rbc/rbc_elt.c:135-160)
# executes a secret-dependent early-exit loop (if (high_nonzero == 0) break;
# at :148) during kem_dec even in shipped CMake -O3 -mpclmul builds across all
# 8/8 Reference and Optimized trees, while rbc_elt_mul (:193-205) additionally
# branches per secret bit in non-PCLMUL builds (harness -O2 / portable C).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-04-14"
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

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem04_elt_red_mul.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$ROOT/kem-04/Implementations" "$TMP/_impl"
IMPL="$TMP/_impl"

# 1. Source and (when present) CMakeLists.txt/Makefile build-matrix audit across all 8 trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || fail "source check failed"
import hashlib, pathlib, sys

impl = pathlib.Path(sys.argv[1])
fams = ("Reference_Implementation", "Optimized_Implementation")
sets = ("bag_piglet128", "bag_piglet256", "bag_piglet384", "bag_piglet512")

elt_shas = {
    hashlib.sha256((impl / f / s / "src/rbc/rbc_elt.c").read_bytes()).hexdigest()
    for f in fams
    for s in sets
}
assert len(elt_shas) == 1, f"src/rbc/rbc_elt.c differs across 8 trees: {elt_shas}"

for rel in ("CMakeLists.txt", "Makefile"):
    if all((impl / f / s / rel).is_file() for f in fams for s in sets):
        shas = {
            hashlib.sha256((impl / f / s / rel).read_bytes()).hexdigest()
            for f in fams
            for s in sets
        }
        assert len(shas) == 1, f"{rel} differs across 8 trees: {shas}"

elt = (impl / fams[0] / sets[0] / "src/rbc/rbc_elt.c").read_text(encoding="utf-8").splitlines()
assert "void rbc_elt_reduce(rbc_elt o, const rbc_elt_ur e) {" in elt[125], elt[125]
assert "if(high_nonzero == 0) {" in elt[147], elt[147]
assert "break;" in elt[148], elt[148]
assert "#if RBC_USE_PCLMUL" in elt[172], elt[172]
assert "if((e1[i / 64] >> (i % 64)) & 1U) {" in elt[190], elt[190]

if all((impl / f / s / "CMakeLists.txt").is_file() for f in fams for s in sets):
    cmk = (impl / fams[0] / sets[0] / "CMakeLists.txt").read_text(encoding="utf-8")
    assert "-mpclmul" in cmk and "-O3" in cmk
    cmk_note = "and CMakeLists.txt (-O3 -mpclmul on x86_64)"
else:
    cmk_note = "(CMakeLists.txt absent in harness layout)"
print(f"source+build: verified byte-identical src/rbc/rbc_elt.c (:126-210) {cmk_note} across all 8/8 Ref & Opt trees")
PY

# Create fixed-2-pass branchless rbc_elt_reduce + masked portable rbc_elt_mul control in $TMP
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL/Reference_Implementation/bag_piglet128/src/rbc/rbc_elt.c" "$TMP/rbc_elt_patched.c" <<'PY'
import pathlib, sys

txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
old_red = """  for(;;) {
    uint64_t high_nonzero = 0;
    for(uint32_t i = 0; i < RBC_ELT_UINT64; ++i) {
      const uint32_t source = source_word + i;
      uint64_t value = source < RBC_ELT_UR_UINT64
        ? reduced[source] >> source_bit : 0;
      if(source_bit != 0 && source + 1 < RBC_ELT_UR_UINT64) {
        value ^= reduced[source + 1] << (64 - source_bit);
      }
      high[i] = value;
      high_nonzero |= value;
    }

    if(high_nonzero == 0) {
      break;
    }"""
new_red = """  for(uint32_t pass = 0; pass < 2; ++pass) {
    for(uint32_t i = 0; i < RBC_ELT_UINT64; ++i) {
      const uint32_t source = source_word + i;
      uint64_t value = source < RBC_ELT_UR_UINT64
        ? reduced[source] >> source_bit : 0;
      if(source_bit != 0 && source + 1 < RBC_ELT_UR_UINT64) {
        value ^= reduced[source + 1] << (64 - source_bit);
      }
      high[i] = value;
    }"""
old_mul = """  for(uint32_t i = 0; i < RBC_FIELD_M; ++i) {
    if((e1[i / 64] >> (i % 64)) & 1U) {
      const uint32_t word_shift = i / 64;
      const uint32_t bit_shift = i % 64;
      for(uint32_t j = 0; j < RBC_ELT_UINT64; ++j) {
        const uint64_t word = e2[j];
        const uint32_t out = word_shift + j;
        if(out < RBC_ELT_UR_UINT64) {
          tmp[out] ^= word << bit_shift;
        }
        if(bit_shift != 0 && out + 1 < RBC_ELT_UR_UINT64) {
          tmp[out + 1] ^= word >> (64 - bit_shift);
        }
      }
    }
  }"""
new_mul = """  for(uint32_t i = 0; i < RBC_FIELD_M; ++i) {
    uint64_t bit = (e1[i / 64] >> (i % 64)) & 1ULL;
    uint64_t mask = 0ULL - bit;
    __asm__ __volatile__("" : "+r"(mask));
    const uint32_t word_shift = i / 64;
    const uint32_t bit_shift = i % 64;
    for(uint32_t j = 0; j < RBC_ELT_UINT64; ++j) {
      const uint64_t word = e2[j] & mask;
      const uint32_t out = word_shift + j;
      if(out < RBC_ELT_UR_UINT64) {
        tmp[out] ^= word << bit_shift;
      }
      if(bit_shift != 0 && out + 1 < RBC_ELT_UR_UINT64) {
        tmp[out + 1] ^= word >> (64 - bit_shift);
      }
    }
  }"""
assert old_red in txt and old_mul in txt
pathlib.Path(sys.argv[2]).write_text(txt.replace(old_red, new_red, 1).replace(old_mul, new_mul, 1), encoding="utf-8")
PY

S128="$IMPL/Reference_Implementation/bag_piglet128"
INCS="-I$S128/src/common -I$S128/src/scheme -I$S128/src/ffi -I$S128/src/rbc -I$S128/src/kat -I$S128/lib/api_pkc -I$S128/lib/randombytes"
BASE_FLAGS="-fPIC -std=gnu11 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -DBAG_PIGLET_KAT=1 -w"

# 2. Disassembly check across portable -O2 and shipped CMake -O3 -mpclmul (GCC & Clang)
gcc -O2 -g $BASE_FLAGS $INCS -c "$S128/src/rbc/rbc_elt.c" -o "$TMP/g_o2.o" &
"$CLANG" -O2 -g $BASE_FLAGS $INCS -c "$S128/src/rbc/rbc_elt.c" -o "$TMP/c_o2.o" &
gcc -O3 -mpclmul -g $BASE_FLAGS $INCS -c "$S128/src/rbc/rbc_elt.c" -o "$TMP/g_pcl.o" &
"$CLANG" -O3 -mpclmul -g $BASE_FLAGS $INCS -c "$S128/src/rbc/rbc_elt.c" -o "$TMP/c_pcl.o" &
gcc -O2 -g $BASE_FLAGS $INCS -c "$TMP/rbc_elt_patched.c" -o "$TMP/g_o2_pat.o" &
gcc -O3 -mpclmul -g $BASE_FLAGS $INCS -c "$TMP/rbc_elt_patched.c" -o "$TMP/g_pcl_pat.o" &
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def inspect_obj(name):
    txt = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", str(tmp / name)], text=True)
    in_fn = ""
    red_lines = []
    mul_bt = 0
    pcl = len(re.findall(r"\tv?pclmul[a-z]*\b", txt))
    for ln in txt.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", ln)
        if m:
            in_fn = m.group(1)
            continue
        if in_fn == "rbc_elt_reduce" or in_fn.startswith("rbc_elt_reduce."):
            red_lines.append(ln)
        elif in_fn == "rbc_elt_mul" or in_fn.startswith("rbc_elt_mul."):
            if re.search(r"\tbt[lq]?\s", ln):
                mul_bt += 1
    red_txt = "\n".join(red_lines)
    # Early-exit if(high_nonzero == 0) break lowers to cmp+je (GCC) or shld+je (Clang)
    early_exit = len(re.findall(r"(?:shld\s+\$0x11,[^\n]+\n[^\n]*\tje\s|shl\s+\$0x11,[^\n]+\n[^\n]*\tcmp\s+[^\n]+\n[^\n]*\tje\s|shr\s+\$0x2f,[^\n]+\n[^\n]*\tcmp\s+[^\n]+\n[^\n]*\tje\s)", red_txt))
    return early_exit, mul_bt, pcl

go2 = inspect_obj("g_o2.o")
co2 = inspect_obj("c_o2.o")
gp = inspect_obj("g_pcl.o")
cp = inspect_obj("c_pcl.o")
go2_pat = inspect_obj("g_o2_pat.o")
gp_pat = inspect_obj("g_pcl_pat.o")

assert go2[0] >= 1 and go2[1] >= 1 and go2[2] == 0, go2
assert co2[0] >= 1 and co2[1] >= 1 and co2[2] == 0, co2
assert gp[0] >= 1 and gp[1] == 0 and gp[2] >= 1, gp
assert cp[0] >= 1 and cp[1] == 0 and cp[2] >= 1, cp
assert go2_pat == (0, 0, 0), go2_pat
assert gp_pat[0] == 0 and gp_pat[1] == 0 and gp_pat[2] >= 1, gp_pat
print(
    f"disasm(bag_piglet128): portable -O2 (reduce_early_exit/mul_bt) gcc={go2[0]}/{go2[1]} clang={co2[0]}/{co2[1]}; "
    f"CMake -O3 -mpclmul (reduce_early_exit/pclmul) gcc={gp[0]}/{gp[2]} clang={cp[0]}/{cp[2]}; "
    f"patched -O2={go2_pat[0]}/{go2_pat[1]} -O3_-mpclmul={gp_pat[0]}/{gp_pat[1]}"
)
PY

# 3. Dynamic Valgrind Memcheck on isolated rbc_elt_mul + end-to-end kem_dec (both -O2 and shipped -O3 -mpclmul)
cat > "$TMP/kem_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "rbc_elt.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "clean";
    if (strcmp(mode, "unit_taint") == 0 || strcmp(mode, "unit_clean") == 0) {
        rbc_field_init();
        rbc_elt a, b, o;
        a[0] = 0x5a5a12345678ULL & ((1ULL << 47) - 1ULL);
        b[0] = 0x3c3c76543211ULL & ((1ULL << 47) - 1ULL);
        if (strcmp(mode, "unit_taint") == 0) {
            VALGRIND_MAKE_MEM_UNDEFINED(a, sizeof(rbc_elt));
        }
        rbc_elt_mul(o, a, b);
        VALGRIND_MAKE_MEM_DEFINED(o, sizeof(rbc_elt));
        printf("unit_o=%016llx\n", (unsigned long long)o[0]);
        return 0;
    }

    unsigned char seed[48];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (unsigned char)(0x21u + i * 13u);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();
    unsigned char *pk = calloc(1, (size_t)pk_len);
    unsigned char *sk = calloc(1, (size_t)sk_len);
    unsigned char *ct = calloc(1, (size_t)ct_len);
    unsigned char *ss0 = calloc(1, (size_t)ss_len);
    unsigned char *ss1 = calloc(1, (size_t)ss_len);
    if (!pk || !sk || !ct || !ss0 || !ss1) return 3;

    unsigned long long lpk = pk_len, lsk = sk_len, lct = ct_len, lss0 = ss_len, lss1 = ss_len;
    if (kem_keygen(pk, &lpk, sk, &lsk) != 0) return 4;
    if (kem_enc(pk, lpk, ss0, &lss0, ct, &lct) != 0) return 5;

    if (strcmp(mode, "dec_taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk, (size_t)sk_len);
    }
    int rc = kem_dec(sk, lsk, ct, lct, ss1, &lss1);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss1, (size_t)ss_len);
    int ok = (rc == 0 && memcmp(ss0, ss1, (size_t)ss_len) == 0);
    free(pk); free(sk); free(ct); free(ss0); free(ss1);
    return ok ? 0 : 6;
}
EOF

OTHER_SRCS="$S128/src/common/aes256ctr.c $S128/src/common/augabidulin.c $S128/src/common/ccakem.c \
$S128/src/common/ccapke.c $S128/src/common/gabidulin.c $S128/src/common/parsing.c \
$S128/src/common/q_polynomial.c $S128/src/common/tools.c $S128/src/ffi/ffi_elt.c \
$S128/src/ffi/ffi_field.c $S128/src/ffi/ffi_vec.c $S128/src/rbc/rbc_poly.c \
$S128/src/rbc/rbc_qre.c $S128/src/rbc/rbc_vec.c $S128/src/rbc/rbc_vspace.c \
$S128/src/scheme/bag_piglet.c $S128/src/kat/KEM_AlgorithmInstance.c \
$S128/lib/api_pkc/auxfunc.c $S128/lib/api_pkc/drng.c $S128/lib/randombytes/randombytes.c"

gcc -O2 -g $BASE_FLAGS $INCS "$TMP/kem_drv.c" "$S128/src/rbc/rbc_elt.c" $OTHER_SRCS -lm -o "$TMP/bin_g_o2" &
gcc -O3 -mpclmul -g $BASE_FLAGS $INCS "$TMP/kem_drv.c" "$S128/src/rbc/rbc_elt.c" $OTHER_SRCS -lm -o "$TMP/bin_g_pcl" &
"$CLANG" -O3 -mpclmul -g $BASE_FLAGS $INCS "$TMP/kem_drv.c" "$S128/src/rbc/rbc_elt.c" $OTHER_SRCS -lm -o "$TMP/bin_c_pcl" &
gcc -O2 -g $BASE_FLAGS $INCS "$TMP/kem_drv.c" "$TMP/rbc_elt_patched.c" $OTHER_SRCS -lm -o "$TMP/bin_g_o2_pat" &
gcc -O3 -mpclmul -g $BASE_FLAGS $INCS "$TMP/kem_drv.c" "$TMP/rbc_elt_patched.c" $OTHER_SRCS -lm -o "$TMP/bin_g_pcl_pat" &
wait

VG="valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0"
$VG "$TMP/bin_g_pcl" clean >"$TMP/vg_clean.out" 2>"$TMP/vg_clean.err" &
$VG "$TMP/bin_g_o2" dec_taint >"$TMP/vg_go2.out" 2>"$TMP/vg_go2.err" &
$VG "$TMP/bin_g_pcl" dec_taint >"$TMP/vg_gpcl.out" 2>"$TMP/vg_gpcl.err" &
$VG "$TMP/bin_c_pcl" dec_taint >"$TMP/vg_cpcl.out" 2>"$TMP/vg_cpcl.err" &
$VG "$TMP/bin_g_o2_pat" unit_taint >"$TMP/vg_uo2_pat.out" 2>"$TMP/vg_uo2_pat.err" &
$VG "$TMP/bin_g_pcl_pat" unit_taint >"$TMP/vg_upcl_pat.out" 2>"$TMP/vg_upcl_pat.err" &
$VG "$TMP/bin_g_o2" unit_clean >"$TMP/vg_u_ref.out" 2>"$TMP/vg_u_ref.err" &
wait

cmp -s "$TMP/vg_u_ref.out" "$TMP/vg_uo2_pat.out" || fail "patched -O2 unit product differs"
cmp -s "$TMP/vg_u_ref.out" "$TMP/vg_upcl_pat.out" || fail "patched -O3 -mpclmul unit product differs"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "Valgrind check failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])

def parse_vg(name):
    txt = (tmp / name).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{name}: missing ERROR SUMMARY"
    has_mul = bool(re.search(r"rbc_elt\.c:19[0-9]", txt))
    has_red = bool(re.search(r"rbc_elt\.c:14[6-9]", txt))
    return int(m.group(1)), int(m.group(2)), has_mul, has_red

assert parse_vg("vg_clean.err")[:2] == (0, 0)
assert parse_vg("vg_uo2_pat.err")[:2] == (0, 0)
assert parse_vg("vg_upcl_pat.err")[:2] == (0, 0)

go2 = parse_vg("vg_go2.err")
gpcl = parse_vg("vg_gpcl.err")
cpcl = parse_vg("vg_cpcl.err")
assert go2[0] > 100000 and go2[2] and go2[3], go2
assert gpcl[0] > 10000 and not gpcl[2] and gpcl[3], gpcl
assert cpcl[0] > 10000 and not cpcl[2] and cpcl[3], cpcl
print(
    f"valgrind(e2e kem_dec, bag_piglet128): clean=0/0; portable gcc_-O2={go2[0]}/{go2[1]} (mul+reduce); "
    f"CMake gcc_-O3_-mpclmul={gpcl[0]}/{gpcl[1]} (rbc_elt_reduce:147); "
    f"CMake clang_-O3_-mpclmul={cpcl[0]}/{cpcl[1]} (rbc_elt_reduce:147); patched unit=0/0"
)
PY

printf 'CONFIRMED %s: rbc_elt_reduce(:148) branches on secret upper limbs during kem_dec even in shipped CMake -O3 -mpclmul builds across all 8/8 BAG-Piglet trees, and rbc_elt_mul(:191) additionally branches per secret bit in non-PCLMUL builds\n' "$ID"
exit 0
