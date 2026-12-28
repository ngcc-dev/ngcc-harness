#!/bin/sh
# sign-34-12: GCC compiles fpr_to_q63 (fpr.c:276,279, reached via both berexp
# and delta2_probability_ntt -> fpr_expm_p62 -> fpr_expm_p63) and berexp's
# negative clamp (sampler.c) to secret-dependent branches across ALL 6
# Reference (-O2) and Optimized (-Ofast -fopenmp -march=native -flto) trees;
# Clang (-O2/-O3/-Ofast) compiles both branchlessly (0/0).
#
# Checks:
# 1. Source audit across all 6 trees ({Ref,Opt} x yuanyang-{512,1024,2048}):
#    fpr_to_q63 (:271-283, branches :276,:279) and berexp negative clamp
#    (Ref :275/:272/:268, Opt :279/:277/:273), plus both callers.
# 2. Disassembly (objdump -d -l) across ALL 6 trees at shipped GCC flags
#    (Ref -O2 and Opt -Ofast -fopenmp -march=native -fomit-frame-pointer, plus
#    full LTO-linked Opt yuanyang-512 binary with -flto), confirming conditional
#    jumps at fpr.c:276,:279 and sampler.c negative clamp in every tree.
# 3. Valgrind Memcheck on yuanyang-512 (tainting ONLY f,g,F,G):
#    - untainted controls (Ref GCC -O2, Opt GCC -Ofast): 0 errors
#    - Ref GCC -O2 (shipped): 6 fpr_to_q63 (4 via berexp + 2 via fpr_expm_p62)
#      + 2 berexp clamp contexts
#    - Opt GCC -Ofast -fopenmp -march=x86-64-v3 -flto (shipped Opt): 6 + 2
#    - Ref x86_64 Clang -O2 & Opt x86_64 Clang -Ofast -fopenmp-simd (when
#      available): 0 + 0 (branchless control).
# 4. Local branchless mask patch with compiler barrier on Ref GCC -O2: reduces
#    fpr_to_q63 and berexp clamp to 0/0 with byte-identical verifying 561-byte
#    signature.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
S34="$ROOT/sign-34/Implementations"
REF="$S34/Reference_Implementation"
OPT="$S34/Optimized_Implementation/SIG-YuanYang_DSA-x86-Performance Optimization Version"
ID="sign-34-12"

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

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign34_fpr_berexp.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- 1. Source audit across all 6 trees ---
python3 -B - "$REF" "$OPT" <<'PYEOF'
import sys
from pathlib import Path

ref, opt = Path(sys.argv[1]), Path(sys.argv[2])
specs = [
    ("Ref 512",  ref / "yuanyang-512",  275),
    ("Ref 1024", ref / "yuanyang-1024", 272),
    ("Ref 2048", ref / "yuanyang-2048", 268),
    ("Opt 512",  opt / "yuanyang-512",  279),
    ("Opt 1024", opt / "yuanyang-1024", 277),
    ("Opt 2048", opt / "yuanyang-2048", 273),
]
for label, d, l_bc in specs:
    fpr = (d / "fpr.c").read_text(encoding="utf-8", errors="replace").splitlines()
    smp = (d / "sampler.c").read_text(encoding="utf-8", errors="replace").splitlines()
    sig = (d / "sign.c").read_text(encoding="utf-8", errors="replace")
    assert "fpr_to_q63(" in fpr[270], f"{label}: fpr_to_q63 missing at :271"
    assert "if (y <= 0)" in fpr[275], f"{label}: fpr_to_q63 <=0 branch missing at :276"
    assert "if ((uint64_t)y >= YUANYANG_FPR_ONE_RAW)" in fpr[278], f"{label}: fpr_to_q63 >=1 branch missing at :279"
    assert "fpr_expm_p62" in "\n".join(fpr) and "fpr_expm_p63" in "\n".join(fpr)
    assert "if (fpr_lt(x, fpr_zero))" in smp[l_bc - 1], f"{label}: berexp clamp missing at :{l_bc}"
    assert "fpr_expm_p62(" in sig, f"{label}: delta2_probability_ntt caller missing"
print("source: 6/6 trees verified (fpr_to_q63 :276,:279 + berexp clamp Ref :275/:272/:268 Opt :279/:277/:273 + both callers)")
PYEOF

# --- 2. Disassembly across all 6 trees at exact shipped GCC flags ---
for sz in 512 1024 2048; do
    rd="$REF/yuanyang-$sz"
    od="$OPT/yuanyang-$sz"
    gcc -std=c99 -O2 -g -w -I"$rd" -c "$rd/fpr.c" -o "$tmp/ref_${sz}_fpr.o"
    gcc -std=c99 -O2 -g -w -I"$rd" -c "$rd/sampler.c" -o "$tmp/ref_${sz}_sampler.o"
    # Build Opt objects at exact shipped -Ofast -fopenmp -march=native -fomit-frame-pointer
    # (without -flto on standalone .o so objdump disassembles machine code directly;
    # LTO full-binary disassembly is also verified below on Opt 512!)
    gcc -std=c99 -Ofast -fopenmp -march=native -fomit-frame-pointer -g -w \
        -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -I"$OPT" -I"$od" -c "$od/fpr.c" -o "$tmp/opt_${sz}_fpr.o"
    gcc -std=c99 -Ofast -fopenmp -march=native -fomit-frame-pointer -g -w \
        -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -I"$OPT" -I"$od" -c "$od/sampler.c" -o "$tmp/opt_${sz}_sampler.o"
done

python3 -B - "$tmp" <<'PYEOF'
import re, subprocess, sys
from pathlib import Path

tmp = Path(sys.argv[1])
jcc = re.compile(r"\b(je|jne|jz|jnz|js|jns|jl|jle|jg|jge|ja|jae|jb|jbe)\b")

def count_jcc_lines(obj, src_file, target_lines):
    out = subprocess.check_output(["objdump", "-d", "-l", str(obj)], text=True, errors="replace")
    cur_f, cur_l = "", 0
    hits = {ln: 0 for ln in target_lines}
    for l in out.splitlines():
        m = re.search(r"([^/\s]+\.c):(\d+)(?:\s+\(discriminator \d+\))?$", l.strip())
        if m:
            cur_f, cur_l = m.group(1), int(m.group(2))
            continue
        if cur_f == src_file and cur_l in hits and jcc.search(l):
            hits[cur_l] += 1
    return hits

for sz, rbc, obc in [(512, 275, 279), (1024, 272, 277), (2048, 268, 273)]:
    rf = count_jcc_lines(tmp / f"ref_{sz}_fpr.o", "fpr.c", [276, 279])
    rs = count_jcc_lines(tmp / f"ref_{sz}_sampler.o", "sampler.c", [rbc])
    of = count_jcc_lines(tmp / f"opt_{sz}_fpr.o", "fpr.c", [276, 279])
    os_ = count_jcc_lines(tmp / f"opt_{sz}_sampler.o", "sampler.c", [obc])
    assert rf[276] > 0 and rf[279] > 0 and rs[rbc] > 0, f"Ref {sz} missing jcc: fpr={rf} smp={rs}"
    assert of[276] > 0 and of[279] > 0 and os_[obc] > 0, f"Opt {sz} missing jcc: fpr={of} smp={os_}"
    print(f"objdump yuanyang-{sz}: Ref -O2 fpr(:276={rf[276]},:279={rf[279]}) berexp(:{rbc}={rs[rbc]}); Opt -Ofast fpr(:276={of[276]},:279={of[279]}) berexp(:{obc}={os_[obc]})")
PYEOF

# --- 3. Valgrind Memcheck driver (taints ONLY f,g,F,G) ---
cat > "$tmp/driver.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#ifdef USE_VALGRIND
#include <valgrind/memcheck.h>
#endif
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "yuanyang_params.h"

extern DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    const char *cmd = argc > 1 ? argv[1] : "0";
    const char *key_file = argc > 2 ? argv[2] : NULL;
    const char *sig_out = argc > 3 ? argv[3] : NULL;
    unsigned char seed[64], sign_seed[64], msg[32];
    memset(seed, 0x0b, sizeof(seed));
    memset(sign_seed, 0x1b, sizeof(sign_seed));

    unsigned long long pk_len = sig_get_pk_len_bytes();
    unsigned long long sk_len = sig_get_sk_len_bytes();
    unsigned long long sn_len = sig_get_sn_len_bytes();
    unsigned char *pk = calloc(1, (size_t)pk_len);
    unsigned char *sk = calloc(1, (size_t)sk_len);
    unsigned char *sn = calloc(1, (size_t)sn_len);
    if (!pk || !sk || !sn) return 2;

    if (strcmp(cmd, "genkey") == 0) {
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        if (sig_keygen(pk, &pk_len, sk, &sk_len) != 0) return 3;
        FILE *f = fopen(key_file, "wb");
        if (!f || fwrite(pk, 1, (size_t)pk_len, f) != (size_t)pk_len ||
            fwrite(sk, 1, (size_t)sk_len, f) != (size_t)sk_len) {
            if (f) fclose(f);
            return 7;
        }
        fclose(f);
        free(pk); free(sk); free(sn);
        return 0;
    }

    int taint = atoi(cmd);
    FILE *kf = fopen(key_file, "rb");
    if (!kf || fread(pk, 1, (size_t)pk_len, kf) != (size_t)pk_len ||
        fread(sk, 1, (size_t)sk_len, kf) != (size_t)sk_len) {
        if (kf) fclose(kf);
        return 8;
    }
    fclose(kf);
    init_random_number(&drng_algorithm, sign_seed, sizeof(sign_seed));

#ifdef USE_VALGRIND
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + YUANYANG_H_BYTES, 4u * YUANYANG_D);
    }
#endif
    int rc = 0, vrc = 0;
    for (int k = 0; k < 4; k++) {
        for (int i = 0; i < 32; i++) msg[i] = (unsigned char)(k * 29 + i);
        sn_len = sig_get_sn_len_bytes();
        rc = sig_sign(sk, sk_len, msg, sizeof(msg), sn, &sn_len);
#ifdef USE_VALGRIND
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
        VALGRIND_MAKE_MEM_DEFINED(sn, (size_t)sn_len);
#endif
        if (rc != 0) break;
        vrc = sig_verify(pk, pk_len, sn, sn_len, msg, sizeof(msg));
        if (vrc != 0) break;
        if (k == 0 && sig_out != NULL) {
            FILE *f = fopen(sig_out, "wb");
            if (!f || fwrite(sn, 1, (size_t)sn_len, f) != (size_t)sn_len) {
                if (f) fclose(f);
                return 6;
            }
            fclose(f);
        }
    }
    printf("taint=%d rc=%d verify=%d sn_len=%llu\n", taint, rc, vrc, sn_len);
    free(pk); free(sk); free(sn);
    return (rc == 0 && vrc == 0) ? 0 : 4;
}
EOF

build_ref512() {
    cc=$1; cf=$2; srcdir=$3; out=$4
    (
        cd "$srcdir"
        # shellcheck disable=SC2086
        "$cc" -std=c99 $cf -g -w -DUSE_VALGRIND -DNGCC_KATS -I. -Ikeygen -Ikeygen/ntrugen/src \
            "$tmp/driver.c" common.c prng.c fpr.c fft.c auxfunc.c drng.c ntt.c codec.c poly_inv_ntt.c \
            SIG_AlgorithmInstance.c sign.c sign_ntt.c vrfy.c sampler.c keygen/keygen.c keygen/pairgen.c \
            keygen/perturbation.c keygen/fft.c keygen/security_loss.c keygen/ntrugen/src/ntrugen.c \
            keygen/ntrugen/src/bigint.c keygen/ntrugen/src/bigintgcd.c keygen/ntrugen/src/cfft.c \
            keygen/ntrugen/src/complex.c keygen/ntrugen/src/fft.c keygen/ntrugen/src/twiddles9.c \
            drng_algorithm.c -lm -o "$out" 2>/dev/null
    ) || fail "ref build failed ($out)"
}

build_opt512() {
    cc=$1; cf=$2; srcdir=$3; out=$4; drv_def=$5
    odir="$tmp/obj_$(basename "$out")"
    mkdir -p "$odir"
    # shellcheck disable=SC2086
    "$cc" -std=c99 $cf -mavx2 -g -w -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1 \
        -I"$OPT" -I"$srcdir" -I"$srcdir/keygen" -I"$srcdir/keygen/ntrugen/src" \
        -c "$srcdir/ntt_avx2.c" -o "$odir/ntt_avx2.o" 2>/dev/null || fail "opt avx2 compile failed"
    # shellcheck disable=SC2086
    "$cc" -std=c99 $cf -mavx2 -g -w -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1 \
        -I"$OPT" -I"$srcdir" -I"$srcdir/keygen" -I"$srcdir/keygen/ntrugen/src" \
        -c "$srcdir/sign_ntt_avx2.c" -o "$odir/sign_ntt_avx2.o" 2>/dev/null || fail "opt avx2 compile failed"
    (
        cd "$srcdir"
        # shellcheck disable=SC2086
        "$cc" -std=c99 $cf -g -w $drv_def -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1 \
            -I"$OPT" -I. -Ikeygen -Ikeygen/ntrugen/src \
            "$tmp/driver.c" "$odir/ntt_avx2.o" "$odir/sign_ntt_avx2.o" \
            "$OPT/sysrng.c" "$OPT/cpu_features.c" \
            SIG_AlgorithmInstance.c codec.c common.c ntt.c poly_inv_ntt.c keygen/keygen.c \
            sign.c sign_ntt.c vrfy.c keygen/pairgen.c keygen/perturbation.c sampler.c prng.c \
            fpr.c fft.c keygen/fft.c keygen/security_loss.c auxfunc.c drng.c drng_algorithm.c \
            keygen/ntrugen/src/ntrugen.c keygen/ntrugen/src/bigint.c keygen/ntrugen/src/bigintgcd.c \
            keygen/ntrugen/src/cfft.c keygen/ntrugen/src/complex.c keygen/ntrugen/src/fft.c \
            keygen/ntrugen/src/twiddles9.c -lm -o "$out" 2>/dev/null
    ) || fail "opt build failed ($out)"
}

# Verify exact shipped Opt 512 LTO binary disassembly too
build_opt512 gcc "-Ofast -fopenmp -march=native -flto -fomit-frame-pointer" "$OPT/yuanyang-512" "$tmp/opt512_native_lto" ""
objdump -d -l "$tmp/opt512_native_lto" > "$tmp/opt512_native_lto.asm"
python3 -B - "$tmp/opt512_native_lto.asm" <<'PYEOF'
import re, sys
jcc = re.compile(r"\b(je|jne|jz|jnz|js|jns|jl|jle|jg|jge|ja|jae|jb|jbe)\b")
hits = {"fpr276": 0, "fpr279": 0, "smp279": 0}
cur_f, cur_l = "", 0
for l in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = re.search(r"([^/\s]+\.c):(\d+)(?:\s+\(discriminator \d+\))?$", l.strip())
    if m:
        cur_f, cur_l = m.group(1), int(m.group(2))
        continue
    if cur_f == "fpr.c" and cur_l == 276 and jcc.search(l): hits["fpr276"] += 1
    if cur_f == "fpr.c" and cur_l == 279 and jcc.search(l): hits["fpr279"] += 1
    if cur_f == "sampler.c" and cur_l == 279 and jcc.search(l): hits["smp279"] += 1
assert all(v > 0 for v in hits.values()), f"Opt 512 native LTO missing jcc: {hits}"
print(f"objdump Opt 512 native LTO (-Ofast -fopenmp -march=native -flto): fpr.c:276={hits['fpr276']}, fpr.c:279={hits['fpr279']}, sampler.c:279={hits['smp279']}")
PYEOF

parse_vg() {
    # $1=log $2=label $3=exp_fpr $4=exp_berexp $5=expect_total_zero
    python3 -B - "$1" "$2" "$3" "$4" "$5" <<'PYEOF'
import re, sys
log, label, ef, eb, ztot = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
text = open(log, encoding="utf-8", errors="replace").read()
ms = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", text)
assert ms, f"{label}: missing Valgrind ERROR SUMMARY"
total = int(ms.group(1))
if ztot:
    assert total == 0, f"{label}: expected 0 total errors, got {total}"
    print(f"valgrind {label}: 0 errors (untainted control)")
    sys.exit(0)

fpr_ber = 0
fpr_d2 = 0
ber_clamp = 0
lines = text.splitlines()
for i, l in enumerate(lines):
    if "Conditional jump or move depends on uninitialised value" in l:
        window = "\n".join(lines[i : i + 10])
        if "fpr_to_q63" in window or "fpr.c:276)" in window or "fpr.c:279)" in window:
            if "fpr_expm_p62" in window or "delta2_probability" in window:
                fpr_d2 += 1
            else:
                fpr_ber += 1
        elif "sampler.c:275)" in window or "sampler.c:279)" in window:
            ber_clamp += 1

fpr_tot = fpr_ber + fpr_d2
assert fpr_tot == ef and ber_clamp == eb, (
    f"{label}: expected (fpr_to_q63={ef}, berexp_clamp={eb}), got ({fpr_tot} [berexp={fpr_ber}, delta2={fpr_d2}], {ber_clamp})"
)
print(f"valgrind {label}: fpr_to_q63={fpr_tot} (berexp={fpr_ber}, delta2/fpr_expm_p62={fpr_d2}), berexp_clamp={ber_clamp} contexts")
PYEOF
}

build_ref512 gcc "-O2" "$REF/yuanyang-512" "$tmp/ref512_gcc_O2"
build_opt512 gcc "-Ofast -fopenmp -march=x86-64-v3 -flto -fomit-frame-pointer" "$OPT/yuanyang-512" "$tmp/opt512_gcc_Ofast" "-DUSE_VALGRIND"

"$tmp/ref512_gcc_O2" genkey "$tmp/keypair.bin" || fail "native keygen failed"

valgrind --tool=memcheck --error-limit=no "$tmp/ref512_gcc_O2" 0 "$tmp/keypair.bin" "$tmp/sig_ref.bin" >"$tmp/vg_r_clean.log" 2>&1
grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_r_clean.log" || fail "Ref clean verify failed"
parse_vg "$tmp/vg_r_clean.log" "Ref 512 gcc -O2 clean" 0 0 1

valgrind --tool=memcheck --error-limit=no "$tmp/ref512_gcc_O2" 1 "$tmp/keypair.bin" >"$tmp/vg_r_O2.log" 2>&1
grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_r_O2.log" || fail "Ref GCC -O2 verify failed"
parse_vg "$tmp/vg_r_O2.log" "Ref 512 gcc -O2 (shipped)" 6 2 0

valgrind --tool=memcheck --error-limit=no "$tmp/opt512_gcc_Ofast" 0 "$tmp/keypair.bin" >"$tmp/vg_o_clean.log" 2>&1
parse_vg "$tmp/vg_o_clean.log" "Opt 512 gcc -Ofast clean" 0 0 1

valgrind --tool=memcheck --error-limit=no "$tmp/opt512_gcc_Ofast" 1 "$tmp/keypair.bin" >"$tmp/vg_o_Ofast.log" 2>&1
grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_o_Ofast.log" || fail "Opt GCC -Ofast verify failed"
parse_vg "$tmp/vg_o_Ofast.log" "Opt 512 gcc -Ofast -march=x86-64-v3 -flto (shipped)" 6 2 0

if [ -n "$clang_bin" ]; then
    build_ref512 "$clang_bin" "-O2" "$REF/yuanyang-512" "$tmp/ref512_clang_O2"
    valgrind --tool=memcheck --error-limit=no "$tmp/ref512_clang_O2" 1 "$tmp/keypair.bin" >"$tmp/vg_r_cO2.log" 2>&1
    grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_r_cO2.log" || fail "Ref Clang -O2 verify failed"
    parse_vg "$tmp/vg_r_cO2.log" "Ref 512 clang -O2 (branchless control)" 0 0 0

    build_opt512 "$clang_bin" "-Ofast -fopenmp-simd -march=x86-64-v3 -flto -fomit-frame-pointer" "$OPT/yuanyang-512" "$tmp/opt512_clang_Ofast" "-DUSE_VALGRIND"
    valgrind --tool=memcheck --error-limit=no "$tmp/opt512_clang_Ofast" 1 "$tmp/keypair.bin" >"$tmp/vg_o_cOfast.log" 2>&1
    grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_o_cOfast.log" || fail "Opt Clang -Ofast verify failed"
    parse_vg "$tmp/vg_o_cOfast.log" "Opt 512 clang -Ofast (branchless control)" 0 0 0
fi

# --- 4. Local branchless patch with compiler barrier (Ref GCC -O2) ---
cp -R "$REF/yuanyang-512" "$tmp/ref512_patched"
python3 -B - "$tmp/ref512_patched/fpr.c" "$tmp/ref512_patched/sampler.c" <<'PYEOF'
import sys
fpr_p, smp_p = sys.argv[1], sys.argv[2]

fs = open(fpr_p, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
old_f = """uint64_t
fpr_to_q63(fpr x)
{
\tint64_t y;

\ty = yy_fpr_i64(x.v);
\tif (y <= 0) {
\t\treturn 0;
\t}
\tif ((uint64_t)y >= YUANYANG_FPR_ONE_RAW) {
\t\treturn UINT64_C(0x8000000000000000);
\t}
\treturn (uint64_t)y << (63u - YUANYANG_FPR_FRAC_BITS);
}"""
new_f = """uint64_t
fpr_to_q63(fpr x)
{
\tint64_t y = yy_fpr_i64(x.v);
\tuint64_t pos_mask = (uint64_t)(((int64_t)(0 - y)) >> 63);
\t__asm__ volatile("" : "+r"(pos_mask));
\tuint64_t uy = (uint64_t)y & pos_mask;
\tuint64_t ge_one = (uint64_t)(((int64_t)(YUANYANG_FPR_ONE_RAW - 1u - uy)) >> 63);
\t__asm__ volatile("" : "+r"(ge_one));
\tuint64_t shifted = uy << (63u - YUANYANG_FPR_FRAC_BITS);
\treturn (shifted & ~ge_one) | (UINT64_C(0x8000000000000000) & ge_one);
}"""
assert old_f in fs, "fpr_to_q63 patch target not found"
open(fpr_p, "w", encoding="utf-8").write(fs.replace(old_f, new_f, 1))

ss = open(smp_p, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
old_s = """\tif (fpr_lt(x, fpr_zero)) {
\t\tx = fpr_zero;
\t}"""
new_s = """\t{
\t\tuint64_t neg_mask = (uint64_t)(((int64_t)x.v) >> 63);
\t\t__asm__ volatile("" : "+r"(neg_mask));
\t\tx.v &= ~neg_mask;
\t}"""
assert old_s in ss, "berexp clamp patch target not found"
open(smp_p, "w", encoding="utf-8").write(ss.replace(old_s, new_s, 1))
PYEOF

build_ref512 gcc "-O2" "$tmp/ref512_patched" "$tmp/ref512_patched_bin"
valgrind --tool=memcheck --error-limit=no "$tmp/ref512_patched_bin" 1 "$tmp/keypair.bin" "$tmp/sig_pat.bin" >"$tmp/vg_r_pat.log" 2>&1
grep -q 'rc=0 verify=0 sn_len=561' "$tmp/vg_r_pat.log" || fail "Ref patched verify failed"
cmp -s "$tmp/sig_ref.bin" "$tmp/sig_pat.bin" || fail "Ref patched signature differs"
parse_vg "$tmp/vg_r_pat.log" "Ref 512 gcc -O2 patched (branchless masks)" 0 0 0
echo "signature control: Ref 512 branchless patch produces byte-identical verifying 561-byte signature"

if [ -n "$clang_bin" ]; then
    CLANG_NOTE="; Clang controls (Ref -O2 0+0, Opt -Ofast -fopenmp-simd 0+0)"
else
    CLANG_NOTE=" (x86_64 clang unavailable, skipped)"
fi
printf 'CONFIRMED %s: 6/6 source audit; 6/6 GCC objdump (Ref -O2, Opt -Ofast -march=native, Opt 512 native -flto); yuanyang-512 Valgrind Memcheck (Ref GCC -O2 clean 0, tainted 6+2; Opt GCC -Ofast clean 0, tainted 6+2%s; patched Ref GCC -O2 0+0 byte-identical 561B sig)\n' "$ID" "$CLANG_NOTE"
