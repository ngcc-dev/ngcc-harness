#!/bin/sh
# sign-15-22: MORNING-ATLAS signing leaks unmasked long-term secret ct0/hint
# norm-check branches (poly_chknorm early exit and if (n > OMEGA)) and
# secret-indexed challenge() sampling on rejected signing attempts across all
# eight trees under GCC and Clang.
#
# Critical exclusion verified explicitly: pack_sig() (packing.c) runs only
# after all rejection checks pass on the final PUBLIC signature (z, h, c);
# its Valgrind hits when t0 is tainted without declassifying (h, c) are
# public-output false positives and are accounted for separately.
#
# Checks:
# 1. Source audit across all 8 trees ({Ref,Opt} x lwrdsa{128,192,256,512}):
#    challenge() :152/:154, ct0 :413/:418, hint :421/:426, pack_sig :426/:431,
#    and poly_chknorm early-exit branch in poly.c.
# 2. Disassembly (objdump -d -l) of Optimized lwrdsa128 at exact shipped
#    Makefile flags (-O3 -march=x86-64 -mavx2 -flto -fomit-frame-pointer),
#    confirming conditional jumps at :152, :413, :421 and indexed access at :154.
# 3. Valgrind Memcheck taint tests (default inlining, no -fno-inline):
#    - Ref lwrdsa128 (GCC -O2, Clang -O2), Opt lwrdsa128 (GCC -O3 -mavx2),
#      and Ref lwrdsa512 (GCC -O2):
#      * untainted control: 0 errors
#      * t0-only taint: poly_chknorm(&ct0) hits (1152 Ref 128, 144 Opt 128 AVX2,
#        4096 Ref 512) + 1 hit at if(n > OMEGA), separated from pack_sig()
#      * key-only (K) taint: challenge():152 (lwrdsa128; 0 on lwrdsa512 per
#        sign-15-12) and secret-indexed challenge():154 (both 128 and 512)
#      * isolated challenge(&c, mu, &w1): 0 untainted vs 100 (:152=69, :154=31)
#        on Ref 128 / 60 (:152=0, :154=60) on Ref 512 when tainting only w1.
# 4. Patched branchless control (Ref lwrdsa128 GCC -O2, t0-only taint): patches
#    ONLY poly_chknorm and the ct0/hint rejection tail (not challenge()),
#    eliminating 100% of poly_chknorm(&ct0) errors (1152 -> 0) while producing
#    a byte-identical verifying signature.
# 5. Live rejection-rate check (Ref lwrdsa128, 50 signatures) confirming
#    challenge() executes on unpublished w1 during rejected attempts.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
IMPL="$ROOT/sign-15/Implementation"
ID="sign-15-22"

fail() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc not found"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $ID: objdump not found"; exit 77; }
command -v valgrind >/dev/null 2>&1 || { echo "SKIP $ID: valgrind not found"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 not found"; exit 77; }
[ -f /usr/include/valgrind/memcheck.h ] || { echo "SKIP $ID: /usr/include/valgrind/memcheck.h not found"; exit 77; }

clang_bin=""
for c in "${CLANG:-}" /usr/bin/clang /usr/bin/clang-21 clang; do
    [ -n "$c" ] || continue
    if command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
        clang_bin=$c
        break
    fi
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign15_ct0_challenge_leak.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- 1. Source audit across all 8 trees ---
python3 -B - "$IMPL" <<'PYEOF'
import sys
from pathlib import Path

impl = Path(sys.argv[1])
specs = [
    ("Reference_Implementation", "128", 152, 154, 413, 421, 426, 346, 169, 185),
    ("Reference_Implementation", "192", 152, 154, 413, 421, 426, 356, 164, 180),
    ("Reference_Implementation", "256", 152, 154, 413, 421, 426, 394, 162, 178),
    ("Reference_Implementation", "512", 152, 154, 418, 426, 431, 486, 228, 255),
    ("Optimized_Implementation", "128", 152, 154, 413, 421, 426, 618, 169, 185),
    ("Optimized_Implementation", "192", 152, 154, 413, 421, 426, 690, 164, 180),
    ("Optimized_Implementation", "256", 152, 154, 413, 421, 426, 627, 162, 178),
    ("Optimized_Implementation", "512", 152, 154, 413, 421, 426, 782, 228, 255),
]
for tree, lvl, lw, li, lct0, lom, lps, lchk, lph, lpc in specs:
    d = impl / tree / f"lwrdsa{lvl}"
    sig = (d / f"SIG_lwrdsa{lvl}.c").read_text(encoding="utf-8", errors="replace").splitlines()
    poly = (d / "poly.c").read_text(encoding="utf-8", errors="replace").splitlines()
    pack = (d / "packing.c").read_text(encoding="utf-8", errors="replace").splitlines()
    assert "while(b > i);" in sig[lw - 1], f"{tree} {lvl}: missing while(b > i) at :{lw}"
    assert "c->coeffs[i] = c->coeffs[b];" in sig[li - 1], f"{tree} {lvl}: missing c->coeffs[b] at :{li}"
    assert "polyveck_chknorm(&ct0, GAMMA2_BAR, Q)" in sig[lct0 - 1], f"{tree} {lvl}: missing ct0 chknorm at :{lct0}"
    assert "if(n > OMEGA)" in sig[lom - 1], f"{tree} {lvl}: missing n > OMEGA at :{lom}"
    assert "pack_sig(sn, &z, &h, &c);" in sig[lps - 1], f"{tree} {lvl}: missing pack_sig at :{lps}"
    assert "if((uint32_t)t >= B)" in poly[lchk - 1], f"{tree} {lvl}: missing poly_chknorm branch at :{lchk}"
    assert "h->vec[i].coeffs[j] == 1" in pack[lph - 1], f"{tree} {lvl}: missing pack_sig h branch at :{lph}"
    assert "c->coeffs[8*i+j] == (Q - 1)" in pack[lpc - 1], f"{tree} {lvl}: missing pack_sig c branch at :{lpc}"
print("source: 8/8 trees verified (challenge :152/:154, ct0 :413/:418, hint :421/:426, poly_chknorm early return, pack_sig after all rejections)")
PYEOF

# --- Shared Valgrind driver ---
cat > "$tmp/driver.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#ifdef USE_VALGRIND
#include <valgrind/memcheck.h>
#endif
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "packing.h"
#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

void challenge(poly *c, const unsigned char mu[CRHBYTES], const polyveck *w1);

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "clean";
    const char *sig_out = argc > 2 ? argv[2] : NULL;
    unsigned char seed[48];
    unsigned char msg[32];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x11 + i);
    for (int i = 0; i < 32; i++) msg[i] = (unsigned char)(0x30 + i);

    if (strcmp(mode, "challenge_clean") == 0 || strcmp(mode, "challenge_taint") == 0) {
        unsigned char mu[CRHBYTES];
        polyveck w1;
        poly c;
        for (unsigned i = 0; i < CRHBYTES; i++) mu[i] = (unsigned char)(0xa5 ^ i);
        for (unsigned i = 0; i < K; i++)
            for (unsigned j = 0; j < N; j++)
                w1.vec[i].coeffs[j] = (uint32_t)((i * 37u + j * 13u + 5u) & 0xFu);
#ifdef USE_VALGRIND
        if (strcmp(mode, "challenge_taint") == 0)
            VALGRIND_MAKE_MEM_UNDEFINED(&w1, sizeof(w1));
#endif
        challenge(&c, mu, &w1);
#ifdef USE_VALGRIND
        VALGRIND_MAKE_MEM_DEFINED(&c, sizeof(c));
#endif
        unsigned nz = 0;
        for (unsigned j = 0; j < N; j++) if (c.coeffs[j] != 0) nz++;
        printf("mode=%s nz=%u\n", mode, nz);
        return nz == KAPPA ? 0 : 9;
    }

    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned long long pk_len = sig_get_pk_len_bytes();
    unsigned long long sk_len = sig_get_sk_len_bytes();
    unsigned long long sn_len = sig_get_sn_len_bytes() + sizeof(msg);
    unsigned char *pk = calloc(1, (size_t)pk_len);
    unsigned char *sk = calloc(1, (size_t)sk_len);
    unsigned char *sn = calloc(1, (size_t)sn_len);
    unsigned char *m_out = calloc(1, (size_t)sn_len);
    if (!pk || !sk || !sn || !m_out) return 2;

    if (sig_keygen(pk, &pk_len, sk, &sk_len) != 0) return 3;

#ifdef USE_VALGRIND
    size_t key_off = SEEDBYTES;
    size_t key_len = SEEDBYTES;
    size_t t0_off = 2u * SEEDBYTES + CRHBYTES + (size_t)L * POLETA_SIZE_PACKED;
    size_t t0_len = (size_t)K * POLT0_SIZE_PACKED;
    if (strcmp(mode, "t0") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + t0_off, t0_len);
    } else if (strcmp(mode, "key") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + key_off, key_len);
    }
#endif

    if (sig_sign(sk, sk_len, msg, sizeof(msg), sn, &sn_len) != 0) return 4;
#ifdef USE_VALGRIND
    VALGRIND_MAKE_MEM_DEFINED(sn, (size_t)sn_len);
#endif
    int vrc = sig_verify(pk, pk_len, sn, sn_len, msg, sizeof(msg));
    printf("mode=%s sn_len=%llu verify=%d\n", mode, sn_len, vrc);
    if (sig_out != NULL) {
        FILE *f = fopen(sig_out, "wb");
        if (!f || fwrite(sn, 1, (size_t)sn_len, f) != (size_t)sn_len) {
            if (f) fclose(f);
            return 6;
        }
        fclose(f);
    }
    free(pk); free(sk); free(sn); free(m_out);
    return vrc == 0 ? 0 : 5;
}
EOF

# --- 2. Shipped Opt lwrdsa128 disassembly at exact Makefile flags ---
opt128="$IMPL/Optimized_Implementation/lwrdsa128"
gcc -O3 -march=x86-64 -mavx2 -flto -fomit-frame-pointer -std=c99 -g -w \
    -I"$opt128" -o "$tmp/opt128_shipped" \
    "$tmp/driver.c" "$opt128/SIG_lwrdsa128.c" "$opt128/polyvec.c" \
    "$opt128/packing.c" "$opt128/poly.c" "$opt128/rounding.c" \
    "$opt128/auxfunc.c" "$opt128/drng.c" \
    || fail "shipped Opt lwrdsa128 build failed"
objdump -d -l "$tmp/opt128_shipped" > "$tmp/opt128_shipped.asm"
python3 -B - "$tmp/opt128_shipped.asm" <<'PYEOF'
import re, sys
lines = open(sys.argv[1], encoding="utf-8", errors="replace").read().splitlines()
jcc = re.compile(r"\b(je|jne|jz|jnz|js|jns|jl|jle|jg|jge|ja|jae|jb|jbe)\b")
idx_mem = re.compile(r"\(%r[a-z0-9]+,%r[a-z0-9]+,4\)")
got = {"152_jcc": 0, "154_idx": 0, "413_jcc": 0, "421_jcc": 0, "618_jcc": 0}
cur_file, cur_line = "", 0
for l in lines:
    m = re.search(r"([^/\s]+\.c):(\d+)(?:\s+\(discriminator \d+\))?$", l.strip())
    if m:
        cur_file, cur_line = m.group(1), int(m.group(2))
        continue
    if cur_file == "SIG_lwrdsa128.c":
        if cur_line == 152 and jcc.search(l): got["152_jcc"] += 1
        if cur_line == 154 and idx_mem.search(l): got["154_idx"] += 1
        if cur_line == 413 and jcc.search(l): got["413_jcc"] += 1
        if cur_line == 421 and jcc.search(l): got["421_jcc"] += 1
    elif cur_file == "poly.c" and cur_line == 618 and jcc.search(l):
        got["618_jcc"] += 1
assert all(v > 0 for v in got.values()), f"missing expected instructions in shipped Opt lwrdsa128: {got}"
print(f"shipped Opt lwrdsa128 objdump (-O3 -mavx2 -flto): jcc@:152={got['152_jcc']}, idx@:154={got['154_idx']}, jcc@poly.c:618={got['618_jcc']}, jcc@:413={got['413_jcc']}, jcc@:421={got['421_jcc']}")
PYEOF

# --- 3. Valgrind Memcheck builds & runs (default inlining) ---
build_atlas() {
    # $1=cc $2=cflags $3=srcdir $4=lvl $5=out_bin
    cc=$1; cf=$2; sd=$3; lv=$4; out=$5
    # shellcheck disable=SC2086
    "$cc" $cf -g -w -DUSE_VALGRIND -I"$sd" -o "$out" \
        "$tmp/driver.c" "$sd/SIG_lwrdsa$lv.c" "$sd/polyvec.c" \
        "$sd/packing.c" "$sd/poly.c" "$sd/rounding.c" \
        "$sd/auxfunc.c" "$sd/drng.c" \
        || fail "build failed ($cc $lv $out)"
}

parse_vg() {
    # $1=log $2=label $3=mode $4=expect_chk $5=expect_152_nonzero $6=expect_pack_nonzero
    python3 -B - "$1" "$2" "$3" "$4" "$5" "$6" <<'PYEOF'
import re, sys
log, label, mode, exp_chk, exp_152, exp_pack = (
    sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6])
)
text = open(log, encoding="utf-8", errors="replace").read()
ms = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", text)
assert ms, f"{label}: missing Valgrind ERROR SUMMARY"
total = int(ms.group(1))
ctxs = int(ms.group(2))

by_file_line = {}
cur = 0
for line in text.splitlines():
    mc = re.search(r"(\d+)\s+errors in context\s+\d+\s+of\s+\d+:", line)
    if mc:
        cur = int(mc.group(1))
        continue
    if cur:
        ml = re.search(r"at 0x[0-9A-Fa-f]+:\s+([^\s(]+)\s+\(([^)]+)\)", line)
        if ml:
            fn = ml.group(1)
            loc = ml.group(2).split("/")[-1]
            by_file_line[(fn, loc)] = by_file_line.get((fn, loc), 0) + cur
            cur = 0

if mode == "clean":
    assert total == 0, f"{label}: expected 0 errors, got {total}"
    print(f"valgrind {label}: 0 errors (untainted control)")
elif mode == "t0":
    chk = sum(v for (fn, loc), v in by_file_line.items() if loc.startswith("poly.c:") or fn.startswith("poly_chknorm") or fn.startswith("polyveck_chknorm"))
    omega = sum(v for (fn, loc), v in by_file_line.items() if loc.endswith(":421") or loc.endswith(":426"))
    pack = sum(v for (fn, loc), v in by_file_line.items() if loc.startswith("packing.c:") or fn.startswith("pack_sig"))
    assert chk == exp_chk, f"{label}: expected poly_chknorm={exp_chk}, got {chk} (by_loc={by_file_line})"
    assert omega >= 1, f"{label}: expected if(n > OMEGA) hit >= 1, got {omega} (by_loc={by_file_line})"
    if exp_pack:
        assert pack > 0, f"{label}: expected pack_sig public-output false-positive hits > 0, got {pack}"
    print(f"valgrind {label}: poly_chknorm(ct0)={chk}, if(n>OMEGA)={omega}, excluded pack_sig(public)={pack} (total={total})")
elif mode == "t0_patched":
    chk = sum(v for (fn, loc), v in by_file_line.items() if loc.startswith("poly.c:") or fn.startswith("poly_chknorm") or fn.startswith("polyveck_chknorm"))
    sig_br = sum(v for (fn, loc), v in by_file_line.items() if loc.startswith("SIG_lwrdsa"))
    pack = sum(v for (fn, loc), v in by_file_line.items() if loc.startswith("packing.c:") or fn.startswith("pack_sig"))
    assert chk == 0 and sig_br == 1, f"{label}: expected 0 poly_chknorm and 1 combined rejection branch after patch, got chk={chk} sig_br={sig_br} by_loc={by_file_line}"
    print(f"valgrind {label}: poly_chknorm(ct0)=0 (1152->0), combined_rej={sig_br} (patched poly_chknorm+tail control only, challenge() unpatched; excluded pack_sig={pack})")
elif mode == "key":
    h152 = sum(v for (fn, loc), v in by_file_line.items() if loc.endswith(":152"))
    h154 = sum(v for (fn, loc), v in by_file_line.items() if loc.endswith(":154"))
    if exp_152:
        assert h152 > 0, f"{label}: expected challenge:152 > 0, got {h152} (by_loc={by_file_line})"
    else:
        assert h152 == 0, f"{label}: expected challenge:152 == 0 on lwrdsa512 (sign-15-12), got {h152}"
    assert h154 > 0, f"{label}: expected challenge:154 secret-indexed access > 0, got {h154} (by_loc={by_file_line})"
    print(f"valgrind {label}: challenge():152={h152}, challenge():154(indexed)={h154} (total={total})")
elif mode == "challenge_taint":
    h152 = sum(v for (fn, loc), v in by_file_line.items() if loc.endswith(":152"))
    h154 = sum(v for (fn, loc), v in by_file_line.items() if loc.endswith(":154"))
    assert h154 == exp_chk, f"{label}: expected challenge:154==KAPPA ({exp_chk}), got {h154} (by_loc={by_file_line})"
    if exp_152:
        assert h152 > 0, f"{label}: expected challenge:152 > 0, got {h152} (by_loc={by_file_line})"
    else:
        assert h152 == 0, f"{label}: expected challenge:152 == 0 on lwrdsa512 (sign-15-12), got {h152}"
    print(f"valgrind {label}: {total} errors ({ctxs} contexts; :152={h152}, :154={h154}=KAPPA) on tainted w1 vs 0 untainted")
PYEOF
}

ref128="$IMPL/Reference_Implementation/lwrdsa128"
ref512="$IMPL/Reference_Implementation/lwrdsa512"

build_atlas gcc "-std=c99 -O2" "$ref128" 128 "$tmp/ref128_gcc"
build_atlas gcc "-std=c99 -O3 -march=x86-64 -mavx2" "$opt128" 128 "$tmp/opt128_gcc"
build_atlas gcc "-std=c99 -O2" "$ref512" 512 "$tmp/ref512_gcc"

run_vg() {
    bin=$1; mode=$2; log=$3; shift 3
    valgrind --tool=memcheck --error-limit=no -v "$bin" "$mode" "$@" >"$log" 2>&1
}

# Ref 128 GCC
run_vg "$tmp/ref128_gcc" clean "$tmp/vg_r128_clean.log" "$tmp/sig_r128_ref.bin"
grep -q 'verify=0' "$tmp/vg_r128_clean.log" || fail "Ref 128 clean verify failed"
parse_vg "$tmp/vg_r128_clean.log" "Ref 128 gcc -O2 clean" clean 0 0 0

run_vg "$tmp/ref128_gcc" t0 "$tmp/vg_r128_t0.log"
grep -q 'verify=0' "$tmp/vg_r128_t0.log" || fail "Ref 128 t0 verify failed"
parse_vg "$tmp/vg_r128_t0.log" "Ref 128 gcc -O2 t0-only" t0 1152 0 1

run_vg "$tmp/ref128_gcc" key "$tmp/vg_r128_key.log"
grep -q 'verify=0' "$tmp/vg_r128_key.log" || fail "Ref 128 key verify failed"
parse_vg "$tmp/vg_r128_key.log" "Ref 128 gcc -O2 key-only" key 0 1 0

run_vg "$tmp/ref128_gcc" challenge_clean "$tmp/vg_r128_chc.log"
parse_vg "$tmp/vg_r128_chc.log" "Ref 128 challenge clean" clean 0 0 0
run_vg "$tmp/ref128_gcc" challenge_taint "$tmp/vg_r128_cht.log"
parse_vg "$tmp/vg_r128_cht.log" "Ref 128 challenge w1-taint" challenge_taint 31 1 0

# Opt 128 GCC (-O3 -mavx2)
run_vg "$tmp/opt128_gcc" clean "$tmp/vg_o128_clean.log"
grep -q 'verify=0' "$tmp/vg_o128_clean.log" || fail "Opt 128 clean verify failed"
parse_vg "$tmp/vg_o128_clean.log" "Opt 128 gcc -O3 -mavx2 clean" clean 0 0 0

run_vg "$tmp/opt128_gcc" t0 "$tmp/vg_o128_t0.log"
grep -q 'verify=0' "$tmp/vg_o128_t0.log" || fail "Opt 128 t0 verify failed"
parse_vg "$tmp/vg_o128_t0.log" "Opt 128 gcc -O3 -mavx2 t0-only" t0 144 0 1

run_vg "$tmp/opt128_gcc" key "$tmp/vg_o128_key.log"
grep -q 'verify=0' "$tmp/vg_o128_key.log" || fail "Opt 128 key verify failed"
parse_vg "$tmp/vg_o128_key.log" "Opt 128 gcc -O3 -mavx2 key-only" key 0 1 0

# Ref 512 GCC (confirms 4096 ct0 + challenge:154 indexed while :152 == 0 per sign-15-12)
run_vg "$tmp/ref512_gcc" clean "$tmp/vg_r512_clean.log"
grep -q 'verify=0' "$tmp/vg_r512_clean.log" || fail "Ref 512 clean verify failed"
parse_vg "$tmp/vg_r512_clean.log" "Ref 512 gcc -O2 clean" clean 0 0 0

run_vg "$tmp/ref512_gcc" t0 "$tmp/vg_r512_t0.log"
grep -q 'verify=0' "$tmp/vg_r512_t0.log" || fail "Ref 512 t0 verify failed"
parse_vg "$tmp/vg_r512_t0.log" "Ref 512 gcc -O2 t0-only" t0 4096 0 1

run_vg "$tmp/ref512_gcc" key "$tmp/vg_r512_key.log"
grep -q 'verify=0' "$tmp/vg_r512_key.log" || fail "Ref 512 key verify failed"
parse_vg "$tmp/vg_r512_key.log" "Ref 512 gcc -O2 key-only" key 0 0 0

run_vg "$tmp/ref512_gcc" challenge_taint "$tmp/vg_r512_cht.log"
parse_vg "$tmp/vg_r512_cht.log" "Ref 512 challenge w1-taint" challenge_taint 60 0 0

# Ref 128 Clang if available
if [ -n "$clang_bin" ]; then
    build_atlas "$clang_bin" "-std=c99 -O2" "$ref128" 128 "$tmp/ref128_clang"
    run_vg "$tmp/ref128_clang" t0 "$tmp/vg_r128_clang_t0.log"
    grep -q 'verify=0' "$tmp/vg_r128_clang_t0.log" || fail "Ref 128 Clang t0 verify failed"
    parse_vg "$tmp/vg_r128_clang_t0.log" "Ref 128 clang -O2 t0-only" t0 1152 0 1
fi

# --- 4. Patched branchless control (Ref 128 GCC -O2: patches ONLY poly_chknorm + ct0/hint tail, NOT challenge()) ---
cp -R "$ref128" "$tmp/ref128_patched"
python3 -B - "$tmp/ref128_patched/poly.c" "$tmp/ref128_patched/SIG_lwrdsa128.c" <<'PYEOF'
import sys
poly_p, sig_p = sys.argv[1], sys.argv[2]

ps = open(poly_p, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
old_chk = """  for(i = 0; i < N; ++i) {
    /* Absolute value of centralized representative */
    t = mod/2 - a->coeffs[i];
    t ^= (t >> 31);
    t = mod/2 - t;
    t = t & (mod-1);

    if((uint32_t)t >= B) {
      return 1;
    }
  }

  return 0;"""
new_chk = """  uint32_t bad = 0;
  for(i = 0; i < N; ++i) {
    t = mod/2 - a->coeffs[i];
    t ^= (t >> 31);
    t = mod/2 - t;
    t = t & (mod-1);
    uint32_t diff = (uint32_t)t - B;
    __asm__ volatile("" : "+r"(diff));
    bad |= ((~diff) >> 31);
  }
  return (int)(bad & 1u);"""
assert old_chk in ps, "poly_chknorm patch target not found"
open(poly_p, "w", encoding="utf-8").write(ps.replace(old_chk, new_chk, 1))

import re
ss = open(sig_p, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
pat_tail = re.compile(
    r"  polyveck_freeze\(&ct0, Q\);\n"
    r"  if\(polyveck_chknorm\(&ct0, GAMMA2_BAR, Q\)\)[ \t]*\n"
    r"    goto rej;\n\n\n"
    r"  polyveck_add\(&tmp, &wcs2, &ct0\); // tmp = wcs2 \+ ct0\n"
    r"  polyveck_neg\(&ct0\); // ct0 = -c\*t0\n"
    r"  polyveck_freeze\(&tmp, P\);\n"
    r"  n = polyveck_make_hint\(&h, &tmp, &ct0\);\n"
    r"  if\(n > OMEGA\)\n"
    r"    goto rej;"
)
new_tail = """  polyveck_freeze(&ct0, Q);
  unsigned int rej_ct0 = (unsigned int)polyveck_chknorm(&ct0, GAMMA2_BAR, Q);
  polyveck_add(&tmp, &wcs2, &ct0);
  polyveck_neg(&ct0);
  polyveck_freeze(&tmp, P);
  n = polyveck_make_hint(&h, &tmp, &ct0);
  uint32_t rej_om = ((uint32_t)(OMEGA - n)) >> 31;
  uint32_t rej_flag = (rej_ct0 | rej_om) & 1u;
  __asm__ volatile("" : "+r"(rej_flag));
  if (rej_flag) goto rej;"""
ss_new, nsub = pat_tail.subn(new_tail, ss, count=1)
assert nsub == 1, "SIG_lwrdsa128.c tail patch target not found"
open(sig_p, "w", encoding="utf-8").write(ss_new)
PYEOF

build_atlas gcc "-std=c99 -O2" "$tmp/ref128_patched" 128 "$tmp/ref128_patched_bin"
run_vg "$tmp/ref128_patched_bin" t0 "$tmp/vg_r128_pat_t0.log" "$tmp/sig_r128_pat.bin"
grep -q 'verify=0' "$tmp/vg_r128_pat_t0.log" || fail "Ref 128 patched verify failed"
cmp -s "$tmp/sig_r128_ref.bin" "$tmp/sig_r128_pat.bin" || fail "Ref 128 patched signature differs"
parse_vg "$tmp/vg_r128_pat_t0.log" "Ref 128 gcc -O2 patched t0-only" t0_patched 0 0 0

# --- 5. Live rejection-rate check (Ref lwrdsa128, 50 signatures) ---
cp "$ref128/SIG_lwrdsa128.c" "$tmp/SIG_lwrdsa128_cnt.c"
python3 -B - "$tmp/SIG_lwrdsa128_cnt.c" <<'PYEOF'
import sys
p = sys.argv[1]
s = open(p, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
s = s.replace("int sig_sign(", "unsigned long g_attempts = 0, g_rej_z = 0, g_rej_wcs20 = 0, g_rej_ct0 = 0;\nint sig_sign(", 1)
s = s.replace("rej:\n", "rej:\n  g_attempts++;\n", 1)
s = s.replace("if(polyvecl_chknorm(&z, GAMMA1 - BETA1, Q))//Changed\n    goto rej;",
              "if(polyvecl_chknorm(&z, GAMMA1 - BETA1, Q)) { g_rej_z++; goto rej; }", 1)
s = s.replace("if(polyveck_chknorm(&wcs20, GAMMA2_BAR - BETA2, P)) //Changed\n    goto rej;",
              "if(polyveck_chknorm(&wcs20, GAMMA2_BAR - BETA2, P)) { g_rej_wcs20++; goto rej; }", 1)
s = s.replace("if(polyveck_chknorm(&ct0, GAMMA2_BAR, Q)) \n    goto rej;",
              "if(polyveck_chknorm(&ct0, GAMMA2_BAR, Q)) { g_rej_ct0++; goto rej; }", 1)
open(p, "w", encoding="utf-8").write(s)
PYEOF

cat > "$tmp/rej_drv.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
extern unsigned long g_attempts, g_rej_z, g_rej_wcs20, g_rej_ct0;
int main(void) {
    unsigned char seed[48], msg[32];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x21 + i);
    init_random_number(&drng_algorithm, seed, sizeof(seed));
    unsigned long long pk_len = sig_get_pk_len_bytes();
    unsigned long long sk_len = sig_get_sk_len_bytes();
    unsigned long long sn_len = sig_get_sn_len_bytes() + sizeof(msg);
    unsigned char *pk = calloc(1, (size_t)pk_len);
    unsigned char *sk = calloc(1, (size_t)sk_len);
    unsigned char *sn = calloc(1, (size_t)sn_len);
    if (sig_keygen(pk, &pk_len, sk, &sk_len) != 0) return 2;
    for (int s = 0; s < 50; s++) {
        memset(msg, (unsigned char)s, sizeof(msg));
        sn_len = sig_get_sn_len_bytes() + sizeof(msg);
        if (sig_sign(sk, sk_len, msg, sizeof(msg), sn, &sn_len) != 0) return 3;
    }
    unsigned long rejected = g_attempts - 50ul;
    double pct = 100.0 * (double)rejected / (double)g_attempts;
    printf("rejection rate (Ref lwrdsa128, 50 sigs): attempts=%lu rejected=%lu (%.1f%%; z=%lu wcs20=%lu ct0=%lu)\n",
           g_attempts, rejected, pct, g_rej_z, g_rej_wcs20, g_rej_ct0);
    free(pk); free(sk); free(sn);
    return rejected > 50ul ? 0 : 4;
}
EOF

gcc -std=c99 -O2 -w -I"$ref128" -o "$tmp/rej_rate" \
    "$tmp/rej_drv.c" "$tmp/SIG_lwrdsa128_cnt.c" "$ref128/polyvec.c" \
    "$ref128/packing.c" "$ref128/poly.c" "$ref128/rounding.c" \
    "$ref128/auxfunc.c" "$ref128/drng.c" || fail "rej_rate build failed"
"$tmp/rej_rate" || fail "rej_rate assertion failed"

printf 'CONFIRMED %s: 8/8 source audit, Opt-128 shipped objdump, Valgrind Memcheck on Ref-128 (GCC%s)/Opt-128/Ref-512 (ct0/OMEGA + K-only + isolated challenge; pack_sig excluded), Ref-128 poly_chknorm+tail branchless control (challenge unpatched), and 50-sig Ref-128 rejection rate\n' "$ID" "${clang_bin:+ + Clang t0-only}"
