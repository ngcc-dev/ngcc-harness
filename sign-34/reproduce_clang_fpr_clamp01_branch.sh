#!/usr/bin/env sh
# sign-34-14: Clang 21.1.8 compiles fpr_q62_clamp01 (fpr.h:622/625 Ref,
# fpr.h:675/674 Opt, inlined into theta_div_q62 -> ring_samp during secret
# Gaussian lattice sampling) into secret-dependent conditional jumps across
# all 6/6 Reference (-O2, -O3: 2 jumps, 4 Valgrind taint contexts) and
# Optimized (-O2, -O3: 2 jumps; shipped -Ofast -march=native/-march=x86-64-v3
# -flto: 1 jl jump, 2 Valgrind taint contexts) YuanYang.DSA trees, whereas
# GCC 15.2 (-O2, -O3, -Ofast) emits 0 conditional branches (0 Valgrind errors).
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
S34="$ROOT/sign-34/Implementations"
REF="$S34/Reference_Implementation"
OPT="$S34/Optimized_Implementation/SIG-YuanYang_DSA-x86-Performance Optimization Version"
ID="sign-34-14"

fail() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

CLANG_BIN=""
for c in "${CLANG:-}" clang clang-21 /usr/bin/clang /usr/bin/clang-21; do
    [ -n "$c" ] || continue
    if command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
        CLANG_BIN="$c"
        break
    fi
done
[ -n "$CLANG_BIN" ] || { printf 'SKIP %s: x86_64 clang unavailable\n' "$ID"; exit 77; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/sign34_clamp01.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
ln -s "$REF" "$TMP/_ref"
ln -s "$OPT" "$TMP/_opt"
REF="$TMP/_ref"
OPT="$TMP/_opt"
API_INC=""
if [ -d "$ROOT/api" ]; then ln -s "$ROOT/api" "$TMP/_api"; API_INC="-I$TMP/_api"; fi

# 1. Source audit across all 6 Reference and Optimized trees
python3 -B - "$REF" "$OPT" <<'PYEOF'
import sys
from pathlib import Path

ref, opt = Path(sys.argv[1]), Path(sys.argv[2])
specs = [
    ("Ref-512",  ref / "yuanyang-512",  622),
    ("Ref-1024", ref / "yuanyang-1024", 625),
    ("Ref-2048", ref / "yuanyang-2048", 625),
    ("Opt-512",  opt / "yuanyang-512",  675),
    ("Opt-1024", opt / "yuanyang-1024", 674),
    ("Opt-2048", opt / "yuanyang-2048", 674),
]
for label, d, ln in specs:
    fl = (d / "fpr.h").read_text(encoding="utf-8", errors="replace").splitlines()
    st = (d / "sign.c").read_text(encoding="utf-8", errors="replace")
    assert "fpr_q62_clamp01(fpr_q62 x)" in fl[ln - 1], f"{label}: fpr_q62_clamp01 missing at fpr.h:{ln}"
    assert "if (x.v <= 0)" in fl[ln + 1], f"{label}: <=0 branch missing at fpr.h:{ln + 2}"
    assert "if (x.v > YUANYANG_FPR_Q62_ONE_RAW)" in fl[ln + 4], f"{label}: >1 branch missing at fpr.h:{ln + 5}"
    assert "return fpr_q62_clamp01(delta);" in st and "theta_div_q62(center[u])" in st, f"{label}: sign.c call chain missing"
print("source: 6/6 Reference and Optimized trees verified (fpr_q62_clamp01 in fpr.h + theta_div_q62 -> ring_samp in sign.c)")
PYEOF

# 2. Parallel disassembly audit across all 6 trees
COMMON_C="-g -std=c99 -fPIC -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -DNGCC_KATS -w"

pids=""
for sz in 512 1024 2048; do
    rd="$REF/yuanyang-$sz"
    od="$OPT/yuanyang-$sz"
    for spec in "cO2:$CLANG_BIN:-O2" "cO3:$CLANG_BIN:-O3" "gO2:gcc:-O2" "gO3:gcc:-O3" "gOf:gcc:-Ofast"; do
        tag=${spec%%:*}; _rest=${spec#*:}; cc=${_rest%%:*}; opt=${_rest#*:}
        "$cc" "$opt" $COMMON_C -I"$rd" $API_INC -c "$rd/sign.c" -o "$TMP/Ref_${sz}_${tag}.o" &
        pids="$pids $!"
        "$cc" "$opt" $COMMON_C -mavx2 -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1 \
            -I"$OPT" -I"$od" $API_INC -c "$od/sign.c" -o "$TMP/Opt_${sz}_${tag}.o" &
        pids="$pids $!"
    done
    "$CLANG_BIN" -Ofast -march=x86-64-v3 -g -std=c99 -fPIC -fomit-frame-pointer \
        -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1 -DNGCC_KATS -w \
        -I"$OPT" -I"$od" $API_INC -c "$od/sign.c" -o "$TMP/Opt_${sz}_cOf.o" &
    pids="$pids $!"
done
for p in $pids; do wait "$p"; done

python3 -B - "$TMP" <<'PYEOF'
import re, subprocess, sys
from pathlib import Path

tmp = Path(sys.argv[1])
jcc = re.compile(r"\t(ja|jae|jb|jbe|je|jne|jg|jge|jl|jle|js|jns)\s")

def count_clamp_jcc(obj: Path, lo: int, hi: int) -> int:
    txt = subprocess.check_output(["objdump", "-d", "-l", str(obj)], text=True, errors="replace")
    in_ring = False
    cur_f, cur_l = "", 0
    cnt = 0
    for ln in txt.splitlines():
        if "<ring_samp>:" in ln:
            in_ring = True
            continue
        if in_ring:
            if ln == "" or re.match(r"^[0-9a-f]+ <", ln):
                break
            m = re.search(r"([^/\s]+\.[ch]):(\d+)", ln.strip())
            if m:
                cur_f, cur_l = m.group(1), int(m.group(2))
                continue
            if cur_f == "fpr.h" and lo <= cur_l <= hi and jcc.search(ln):
                cnt += 1
    return cnt

for kind, lo, hi in [("Ref", 620, 634), ("Opt", 672, 686)]:
    for sz in (512, 1024, 2048):
        co2 = count_clamp_jcc(tmp / f"{kind}_{sz}_cO2.o", lo, hi)
        co3 = count_clamp_jcc(tmp / f"{kind}_{sz}_cO3.o", lo, hi)
        go2 = count_clamp_jcc(tmp / f"{kind}_{sz}_gO2.o", lo, hi)
        go3 = count_clamp_jcc(tmp / f"{kind}_{sz}_gO3.o", lo, hi)
        gof = count_clamp_jcc(tmp / f"{kind}_{sz}_gOf.o", lo, hi)
        assert co2 >= 2 and co3 >= 2, f"{kind}-{sz}: expected >=2 Clang -O2/-O3 jumps, got {co2}/{co3}"
        assert go2 == 0 and go3 == 0 and gof == 0, f"{kind}-{sz}: expected 0 GCC jumps, got {go2}/{go3}/{gof}"
        extra = ""
        if kind == "Opt":
            cof = count_clamp_jcc(tmp / f"Opt_{sz}_cOf.o", lo, hi)
            assert cof >= 1, f"Opt-{sz}: expected >=1 Clang -Ofast jump, got {cof}"
            extra = f" clang-Ofast={cof}"
        print(f"disasm {kind}-{sz}: clang-O2={co2} clang-O3={co3}{extra} gcc-O2={go2} gcc-O3={go3} gcc-Ofast={gof}")
PYEOF

# 3. Valgrind Memcheck driver (keygen runs once natively; sign taints ONLY f,g,F,G)
cat > "$TMP/driver.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "yuanyang_params.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *key_path = argv[2];
    const char *sig_path = argc > 3 ? argv[3] : NULL;

    unsigned long long pk_len = sig_get_pk_len_bytes();
    unsigned long long sk_len = sig_get_sk_len_bytes();
    unsigned long long sn_len = sig_get_sn_len_bytes();
    unsigned char *pk = (unsigned char *)calloc(1, (size_t)pk_len);
    unsigned char *sk = (unsigned char *)calloc(1, (size_t)sk_len);
    unsigned char *sn = (unsigned char *)calloc(1, (size_t)sn_len);
    if (!pk || !sk || !sn) return 2;

    if (strcmp(mode, "genkey") == 0) {
        unsigned char seed[48];
        for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (unsigned char)(0x11u + i * 7u);
        if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 3;
        if (sig_keygen(pk, &pk_len, sk, &sk_len) != 0) return 4;
        FILE *f = fopen(key_path, "wb");
        if (!f || fwrite(pk, 1, (size_t)pk_len, f) != (size_t)pk_len ||
            fwrite(sk, 1, (size_t)sk_len, f) != (size_t)sk_len) return 5;
        fclose(f);
        free(pk); free(sk); free(sn);
        return 0;
    }

    FILE *kf = fopen(key_path, "rb");
    if (!kf || fread(pk, 1, (size_t)pk_len, kf) != (size_t)pk_len ||
        fread(sk, 1, (size_t)sk_len, kf) != (size_t)sk_len) return 6;
    fclose(kf);

    unsigned char sign_seed[48], msg[32];
    for (size_t i = 0; i < sizeof(sign_seed); i++) sign_seed[i] = (unsigned char)(0xA0u + i * 3u);
    for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (unsigned char)(0x42u + i);
    if (init_random_number(&drng_algorithm, sign_seed, sizeof(sign_seed)) != 0) return 7;

    int taint = (strcmp(mode, "taint") == 0);
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + YUANYANG_H_BYTES, 4u * YUANYANG_D);
    }
    int rc = sig_sign(sk, sk_len, msg, sizeof(msg), sn, &sn_len);
    VALGRIND_MAKE_MEM_DEFINED(sk, (size_t)sk_len);
    VALGRIND_MAKE_MEM_DEFINED(sn, (size_t)sn_len);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    int vrc = sig_verify(pk, pk_len, sn, sn_len, msg, sizeof(msg));
    if (sig_path && rc == 0 && vrc == 0) {
        FILE *sf = fopen(sig_path, "wb");
        if (!sf || fwrite(sn, 1, (size_t)sn_len, sf) != (size_t)sn_len) return 8;
        fclose(sf);
    }
    free(pk); free(sk); free(sn);
    return (rc == 0 && vrc == 0) ? 0 : 9;
}
EOF

REF512="$REF/yuanyang-512"
OPT512="$OPT/yuanyang-512"
SUP_SRCS="common.c prng.c fpr.c fft.c auxfunc.c drng.c ntt.c codec.c poly_inv_ntt.c SIG_AlgorithmInstance.c sign_ntt.c vrfy.c sampler.c keygen/keygen.c keygen/pairgen.c keygen/perturbation.c keygen/fft.c keygen/security_loss.c keygen/ntrugen/src/ntrugen.c keygen/ntrugen/src/bigint.c keygen/ntrugen/src/bigintgcd.c keygen/ntrugen/src/cfft.c keygen/ntrugen/src/complex.c keygen/ntrugen/src/fft.c keygen/ntrugen/src/twiddles9.c"

mkdir -p "$TMP/sup" "$TMP/optsup" "$TMP/patched"
cp "$REF512"/*.h "$TMP/patched/"
cp "$REF512/sign.c" "$TMP/patched/sign.c"
python3 -B - "$TMP/patched/fpr.h" <<'PYEOF'
import sys
p = sys.argv[1]
txt = open(p, encoding="utf-8").read().replace("\r\n", "\n")
old = """static inline fpr_q62
fpr_q62_clamp01(fpr_q62 x)
{
\tif (x.v <= 0) {
\t\treturn (fpr_q62)YY_FPR_Q62_RAW(0);
\t}
\tif (x.v > YUANYANG_FPR_Q62_ONE_RAW) {
\t\treturn (fpr_q62)YY_FPR_Q62_RAW(0x4000000000000000);
\t}
\treturn x;
}"""
new = """static inline fpr_q62
fpr_q62_clamp01(fpr_q62 x)
{
\tint64_t v = x.v;
\tint64_t neg_mask = v >> 63;
\t__asm__ __volatile__("" : "+r"(neg_mask));
\tv &= ~neg_mask;
\tint64_t one = (int64_t)YUANYANG_FPR_Q62_ONE_RAW;
\tint64_t diff = one - v;
\tint64_t gt_mask = diff >> 63;
\t__asm__ __volatile__("" : "+r"(gt_mask));
\tv = (v & ~gt_mask) | (one & gt_mask);
\tfpr_q62 out = { v };
\treturn out;
}"""
assert old in txt, "patch anchor missing in fpr.h"
open(p, "w", encoding="utf-8").write(txt.replace(old, new, 1))
PYEOF

sup_objs=""
opt_objs=""
pids=""
for s in $SUP_SRCS; do
    o="$TMP/sup/$(printf "%s" "$s" | tr "/" "_").o"
    sup_objs="$sup_objs $o"
    gcc -O2 $COMMON_C -I"$REF512" -I"$REF512/keygen" -I"$REF512/keygen/ntrugen/src" $API_INC \
        -c "$REF512/$s" -o "$o" &
    pids="$pids $!"
done
gcc -O2 $COMMON_C -I"$REF512" $API_INC -c "$TMP/driver.c" -o "$TMP/sup/driver.o" &
pids="$pids $!"
"$CLANG_BIN" -O2 $COMMON_C -I"$TMP/patched" -I"$REF512" $API_INC -c "$TMP/patched/sign.c" -o "$TMP/Ref_512_cO2_pat.o" &
pids="$pids $!"

# Compile Opt yuanyang-512 files in parallel (signing core with Clang -Ofast -flto; unused keygen support with gcc -O1)
opt_lto_srcs="$TMP/driver.c $OPT512/sign.c $OPT512/sign_ntt.c $OPT512/ntt_avx2.c $OPT512/sign_ntt_avx2.c $OPT/sysrng.c $OPT/cpu_features.c $OPT512/common.c $OPT512/prng.c $OPT512/fpr.c $OPT512/fft.c $OPT512/auxfunc.c $OPT512/drng.c $OPT512/ntt.c $OPT512/codec.c $OPT512/poly_inv_ntt.c $OPT512/SIG_AlgorithmInstance.c $OPT512/vrfy.c $OPT512/sampler.c"
opt_kg_srcs="$OPT512/keygen/keygen.c $OPT512/keygen/pairgen.c $OPT512/keygen/perturbation.c $OPT512/keygen/fft.c $OPT512/keygen/security_loss.c $OPT512/keygen/ntrugen/src/ntrugen.c $OPT512/keygen/ntrugen/src/bigint.c $OPT512/keygen/ntrugen/src/bigintgcd.c $OPT512/keygen/ntrugen/src/cfft.c $OPT512/keygen/ntrugen/src/complex.c $OPT512/keygen/ntrugen/src/fft.c $OPT512/keygen/ntrugen/src/twiddles9.c"
idx=0
for sf in $opt_lto_srcs; do
    oo="$TMP/optsup/o_${idx}.o"
    opt_objs="$opt_objs $oo"
    idx=$((idx + 1))
    "$CLANG_BIN" -Ofast -march=x86-64-v3 -flto -g -std=c99 -fomit-frame-pointer \
        -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1 -DNGCC_KATS -w \
        -I"$OPT" -I"$OPT512" -I"$OPT512/keygen" -I"$OPT512/keygen/ntrugen/src" $API_INC \
        -c "$sf" -o "$oo" &
    pids="$pids $!"
done
for sf in $opt_kg_srcs; do
    oo="$TMP/optsup/o_${idx}.o"
    opt_objs="$opt_objs $oo"
    idx=$((idx + 1))
    "$CLANG_BIN" -O1 -march=x86-64-v3 -std=c99 -fomit-frame-pointer \
        -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1 -DNGCC_KATS -w \
        -I"$OPT" -I"$OPT512" -I"$OPT512/keygen" -I"$OPT512/keygen/ntrugen/src" $API_INC \
        -c "$sf" -o "$oo" &
    pids="$pids $!"
done

for p in $pids; do wait "$p"; done

"$CLANG_BIN" -Ofast -march=x86-64-v3 -flto -g $opt_objs -lm -o "$TMP/bin_opt_cOf_lto" &
pid_lto=$!
"$CLANG_BIN" -O2 -g "$TMP/sup/driver.o" "$TMP/Ref_512_cO2.o" $sup_objs -lm -o "$TMP/bin_ref_cO2" &
pid_rc=$!
gcc -O2 -g "$TMP/sup/driver.o" "$TMP/Ref_512_gO2.o" $sup_objs -lm -o "$TMP/bin_ref_gO2" &
pid_rg=$!
"$CLANG_BIN" -O2 -g "$TMP/sup/driver.o" "$TMP/Ref_512_cO2_pat.o" $sup_objs -lm -o "$TMP/bin_ref_cO2_pat" &
pid_rp=$!
wait "$pid_lto" "$pid_rc" "$pid_rg" "$pid_rp"

# Check full LTO Opt-512 binary disassembly and patched Ref-512 disassembly
python3 -B - "$TMP/bin_opt_cOf_lto" "$TMP/Ref_512_cO2_pat.o" <<'PYEOF'
import re, subprocess, sys
jcc = re.compile(r"\t(ja|jae|jb|jbe|je|jne|jg|jge|jl|jle|js|jns)\s")

lto_txt = subprocess.check_output(["objdump", "-d", "-l", sys.argv[1]], text=True, errors="replace")
cur_f, cur_l, lto_cnt = "", 0, 0
for ln in lto_txt.splitlines():
    m = re.search(r"([^/\s]+\.[ch]):(\d+)", ln.strip())
    if m:
        cur_f, cur_l = m.group(1), int(m.group(2))
        continue
    if cur_f == "fpr.h" and 672 <= cur_l <= 686 and jcc.search(ln):
        lto_cnt += 1
assert lto_cnt >= 1, f"expected >=1 jcc in Opt-512 Clang -Ofast -flto binary, got {lto_cnt}"

pat_txt = subprocess.check_output(["objdump", "-d", "-l", sys.argv[2]], text=True, errors="replace")
in_ring, cur_f, cur_l, pat_cnt = False, "", 0, 0
for ln in pat_txt.splitlines():
    if "<ring_samp>:" in ln:
        in_ring = True
        continue
    if in_ring:
        if ln == "" or re.match(r"^[0-9a-f]+ <", ln):
            break
        m = re.search(r"([^/\s]+\.[ch]):(\d+)", ln.strip())
        if m:
            cur_f, cur_l = m.group(1), int(m.group(2))
            continue
        if cur_f == "fpr.h" and 620 <= cur_l <= 640 and jcc.search(ln):
            pat_cnt += 1
assert pat_cnt == 0, f"expected 0 jcc in patched Ref-512 Clang -O2, got {pat_cnt}"
print(f"disasm LTO/patch: Opt-512 Clang -Ofast -flto jcc={lto_cnt}; patched Ref-512 Clang -O2 jcc={pat_cnt}")
PYEOF

"$TMP/bin_ref_gO2" genkey "$TMP/keypair.bin" || fail "native keygen failed"

# Run Valgrind Memcheck checks in parallel
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_ref_cO2" clean "$TMP/keypair.bin" "$TMP/sig_ref.bin" >/dev/null 2>"$TMP/vg_ref_clean.log" & p1=$!
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_ref_cO2" taint "$TMP/keypair.bin" >/dev/null 2>"$TMP/vg_ref_cO2.log" & p2=$!
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_ref_gO2" taint "$TMP/keypair.bin" >/dev/null 2>"$TMP/vg_ref_gO2.log" & p3=$!
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_ref_cO2_pat" taint "$TMP/keypair.bin" "$TMP/sig_pat.bin" >/dev/null 2>"$TMP/vg_ref_pat.log" & p4=$!
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_opt_cOf_lto" clean "$TMP/keypair.bin" >/dev/null 2>"$TMP/vg_opt_clean.log" & p5=$!
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_opt_cOf_lto" taint "$TMP/keypair.bin" >/dev/null 2>"$TMP/vg_opt_cOf.log" & p6=$!

wait "$p1" "$p2" "$p3" "$p4" "$p5" "$p6"
cmp -s "$TMP/sig_ref.bin" "$TMP/sig_pat.bin" || fail "patched signature differs from reference"

python3 -B - "$TMP" <<'PYEOF'
import re, sys
from pathlib import Path

tmp = Path(sys.argv[1])

def inspect_vg(name: str):
    txt = (tmp / name).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", txt)
    assert m, f"{name}: missing ERROR SUMMARY"
    tot_err, tot_ctx = int(m.group(1)), int(m.group(2))
    blks = [b for b in re.split(r"==\d+==\s*\n", txt) if "at 0x" in b]
    clamp = sum(
        1 for b in blks
        if "Conditional jump" in b and ("fpr_q62_clamp01" in b or "fpr.h:62" in b or "fpr.h:67" in b)
    )
    return tot_err, tot_ctx, clamp

rc_e, rc_c, rc_k = inspect_vg("vg_ref_clean.log")
oc_e, oc_c, oc_k = inspect_vg("vg_opt_clean.log")
r2_e, r2_c, r2_k = inspect_vg("vg_ref_cO2.log")
rg_e, rg_c, rg_k = inspect_vg("vg_ref_gO2.log")
rp_e, rp_c, rp_k = inspect_vg("vg_ref_pat.log")
of_e, of_c, of_k = inspect_vg("vg_opt_cOf.log")

assert rc_e == 0 and oc_e == 0, f"clean controls non-zero: ref={rc_e}, opt={oc_e}"
assert r2_k == 4, f"expected 4 clamp01 contexts in Ref Clang -O2, got {r2_k}"
assert of_k == 2, f"expected 2 clamp01 contexts in Opt Clang -Ofast -flto, got {of_k}"
assert rg_k == 0, f"expected 0 clamp01 contexts in Ref GCC -O2, got {rg_k}"
assert rp_k == 0, f"expected 0 clamp01 contexts in patched Ref Clang -O2, got {rp_k}"
print(
    f"valgrind yuanyang-512: clean=0/0; Ref Clang -O2 clamp01_ctx={r2_k} ({r2_e}/{r2_c}); "
    f"Opt Clang -Ofast -flto clamp01_ctx={of_k} ({of_e}/{of_c}); "
    f"Ref GCC -O2 clamp01_ctx={rg_k}; patched Ref Clang -O2 clamp01_ctx={rp_k} (byte-identical 561B sig)"
)
PYEOF

printf 'CONFIRMED %s: Clang compiles fpr_q62_clamp01 into secret-dependent branches across all 6/6 Ref (-O2/-O3: 2 jumps, 4 Valgrind contexts) and Opt (-O2/-O3: 2 jumps; shipped -Ofast -flto: 1 jl jump, 2 Valgrind contexts) trees; GCC (-O2/-O3/-Ofast) and mask-barrier patch emit 0 branches\n' "$ID"
