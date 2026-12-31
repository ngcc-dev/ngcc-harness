#!/usr/bin/env sh
# kem-12-10: Clang 21.1.8 breaks the masked Fujisaki-Okamoto implicit-rejection
# byte select in api.c:785-788.  Objdump covers all 6 English Reference/Optimized
# trees; the 6 byte-identical 中文资料 copies are source-audited, not separately
# compiled.  Clang emits test/je at -O3 and cmove pointer-selected single-source
# loads at -O2 on CTL-769-1024/CTL-3329-2048; GCC retains masked dual loads.
# Public Valgrind is limited to Reference CTL-257-512 and CTL-769-1024, with clean,
# GCC, and barrier-patched controls.  No Optimized, CTL-3329-2048, Chinese-copy,
# or all-12-tree runtime result is asserted.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
REF_BASE="$ROOT/kem-12/Implementations and Test_Vectors/KEM-CTL-x86-Reference_Implementation/crypto_kem/Implementations"
OPT_BASE="$ROOT/kem-12/Implementations and Test_Vectors/KEM-CTL-x86-Optimized_Implementation/crypto_kem/Implementations"
CN_REF_BASE="$ROOT/kem-12/中文资料/密钥封装-CTL-x86-参考实现版/算法源代码/Implementations"
CN_OPT_BASE="$ROOT/kem-12/中文资料/密钥封装-CTL-x86-优化实现版/算法源代码/Implementations"
ID="kem-12-10"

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

TMP="$(mktemp -d "${TMPDIR:-/tmp}/kem12_fo_select.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
ln -s "$REF_BASE" "$TMP/_ref"
ln -s "$OPT_BASE" "$TMP/_opt"
REF_BASE="$TMP/_ref"
OPT_BASE="$TMP/_opt"
API_INC=""
if [ -d "$ROOT/api" ]; then ln -s "$ROOT/api" "$TMP/_api"; API_INC="-I$TMP/_api"; fi

cat > "$TMP/chk_gmp.c" <<'EOF'
#include <gmp.h>
#include <quadmath.h>
int main(void) { mpz_t a; mpz_init(a); mpz_clear(a); return 0; }
EOF
gcc "$TMP/chk_gmp.c" -lquadmath -lgmp -o "$TMP/chk_gmp" 2>/dev/null || {
    printf 'SKIP %s: GMP or libquadmath unavailable\n' "$ID"
    exit 77
}

# 1. Source and Makefile audit across all 6 English + (when present) 6 中文资料 trees
python3 -B - "$REF_BASE" "$OPT_BASE" "$CN_REF_BASE" "$CN_OPT_BASE" <<'PYEOF'
import hashlib, sys
from pathlib import Path

ref_b, opt_b, cn_ref_b, cn_opt_b = (Path(p) for p in sys.argv[1:])
insts = ("CTL-257-512", "CTL-769-1024", "CTL-3329-2048")
canon = (ref_b / "CTL-257-512" / "api.c").read_bytes()
sha = hashlib.sha256(canon).hexdigest()[:16]
txt = canon.decode("utf-8")
assert "perform constant-time conditional replacement" in txt
assert "d = -((uint32_t)(d | -d) >> 31);" in txt
assert "m[u] ^= d & (m[u] ^ m_alt[u]);" in txt

count = 0
for base, is_opt in [(ref_b, False), (opt_b, True)]:
    for inst in insts:
        assert (base / inst / "api.c").read_bytes() == canon, f"{base}/{inst}/api.c differs"
        mk_p = base / inst / "Makefile"
        if mk_p.is_file():
            mk = mk_p.read_text(encoding="utf-8", errors="replace")
            if is_opt:
                assert "-O3" in mk and "-mavx2" in mk, f"Opt {inst}/Makefile missing -O3 -mavx2"
            else:
                assert "-O2" in mk, f"Ref {inst}/Makefile missing -O2"
        count += 1

cn_count = 0
if cn_ref_b.is_dir() and cn_opt_b.is_dir():
    for base, is_opt in [(cn_ref_b, False), (cn_opt_b, True)]:
        for inst in insts:
            assert (base / inst / "api.c").read_bytes() == canon, f"CN {base}/{inst}/api.c differs"
            mk_p = base / inst / "Makefile"
            if mk_p.is_file():
                mk = mk_p.read_text(encoding="utf-8", errors="replace")
                assert ("-O3" in mk and "-mavx2" in mk) if is_opt else ("-O2" in mk)
            cn_count += 1

if cn_count:
    print(f"source: verified byte-identical api.c (sha256={sha}...) across 12/12 EN+ZH trees (Ref -O2, Opt -O3 -mavx2)")
else:
    print(f"source: verified byte-identical api.c (sha256={sha}...) across {count}/6 EN trees (Ref -O2, Opt -O3 -mavx2)")
PYEOF

# 2. Disassembly matrix across all 6 English Reference and Optimized trees (parallel)
BASE_FLAGS="-fPIC -std=gnu11 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -DNTRUGEN_PREFIX=ctlng -w"

pids=""
for var in Reference Optimized; do
    base="$REF_BASE"
    [ "$var" = "Optimized" ] && base="$OPT_BASE"
    for spec in \
        "CTL-257-512:api_257_512.c" \
        "CTL-769-1024:api_769_1024.c" \
        "CTL-3329-2048:api_3329_2048.c"; do
        inst="${spec%:*}"; src="${spec#*:}"
        d="$base/$inst"
        gcc -O2 -g $BASE_FLAGS -I"$d" $API_INC -c "$d/$src" -o "$TMP/${var}_${inst}_gO2.o" & pids="$pids $!"
        gcc -O3 -g $BASE_FLAGS -I"$d" $API_INC -c "$d/$src" -o "$TMP/${var}_${inst}_gO3.o" & pids="$pids $!"
        "$CLANG_BIN" -O2 -g $BASE_FLAGS -I"$d" $API_INC -c "$d/$src" -o "$TMP/${var}_${inst}_cO2.o" & pids="$pids $!"
        "$CLANG_BIN" -O3 -g $BASE_FLAGS -I"$d" $API_INC -c "$d/$src" -o "$TMP/${var}_${inst}_cO3.o" & pids="$pids $!"
        if [ "$var" = "Optimized" ]; then
            gcc -O3 -march=x86-64 -mavx2 -DCTL_AVX2=1 -DCTL_X86_ASM=1 -g $BASE_FLAGS -I"$d" $API_INC -c "$d/$src" -o "$TMP/${var}_${inst}_gOpt.o" & pids="$pids $!"
            "$CLANG_BIN" -O3 -march=x86-64 -mavx2 -DCTL_AVX2=1 -DCTL_X86_ASM=1 -g $BASE_FLAGS -I"$d" $API_INC -c "$d/$src" -o "$TMP/${var}_${inst}_cOpt.o" & pids="$pids $!"
        fi
    done
done
for p in $pids; do wait "$p"; done

python3 -B - "$TMP" <<'PYEOF'
import re, subprocess, sys
from pathlib import Path

tmp = Path(sys.argv[1])
specs = [
    ("CTL-257-512",  "ctl_257_512_decapsulate",  0),
    ("CTL-769-1024", "ctl_769_1024_decapsulate", 2),
    ("CTL-3329-2048","ctl_3329_2048_decapsulate",3),
]

def classify_fo(obj: Path, sym: str):
    txt = subprocess.check_output(["objdump", "-d", str(obj)], text=True)
    lines, in_fn = [], False
    for ln in txt.splitlines():
        if f"<{sym}>:" in ln:
            in_fn = True
            continue
        if in_fn:
            if ln == "" or re.match(r"^[0-9a-f]+ <", ln):
                break
            lines.append(ln)
    idx = -1
    for i in range(len(lines) - 1, max(0, len(lines) - 90), -1):
        if re.search(r"mov\s+\$0x(20|30|40),%edi", lines[i]):
            idx = i
            break
    win = lines[max(0, idx - 34) : (min(len(lines), idx + 24) if idx != -1 else len(lines))]
    cmoves = sum(1 for ln in win if re.search(r"\tcmove\s", ln))
    je = 0
    for i in range(1, len(win)):
        if re.search(r"\tje\s", win[i]) and re.search(r"\ttest\s+%[a-z0-9]+d,%[a-z0-9]+d", win[i - 1]):
            je += 1
    return cmoves, je

for var in ("Reference", "Optimized"):
    for inst, sym, exp_cmove in specs:
        g2 = classify_fo(tmp / f"{var}_{inst}_gO2.o", sym)
        g3 = classify_fo(tmp / f"{var}_{inst}_gO3.o", sym)
        c2 = classify_fo(tmp / f"{var}_{inst}_cO2.o", sym)
        c3 = classify_fo(tmp / f"{var}_{inst}_cO3.o", sym)
        assert g2 == (0, 0) and g3 == (0, 0), f"{var} {inst}: GCC emitted FO branch/cmove ({g2}/{g3})"
        assert c2[0] == exp_cmove and c2[1] == 0, f"{var} {inst}: Clang -O2 expected cmove={exp_cmove}, got {c2}"
        assert c3[1] >= 1, f"{var} {inst}: Clang -O3 missing test/je ({c3})"
        opt_note = ""
        if var == "Optimized":
            go = classify_fo(tmp / f"{var}_{inst}_gOpt.o", sym)
            co = classify_fo(tmp / f"{var}_{inst}_cOpt.o", sym)
            assert go == (0, 0) and co[1] >= 1, f"Opt shipped {inst}: got GCC={go} Clang={co}"
            opt_note = f" shipped-Opt-Clang-O3-avx2(je={co[1]}) shipped-Opt-GCC=0"
        print(f"disasm {var:9s} {inst:13s}: Clang-O2(cmove={c2[0]}) Clang-O3(je={c3[1]}) GCC-O2/O3=0{opt_note}")
PYEOF

# 3. Valgrind Memcheck on public kem_dec (CTL-257-512 & CTL-769-1024; native fixture gen)
cat > "$TMP/kem12_drv.c" <<'EOF'
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx_path = argv[2];

    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();

    unsigned char *pk = calloc(1, (size_t)pk_len);
    unsigned char *sk = calloc(1, (size_t)sk_len);
    unsigned char *ct = calloc(1, (size_t)ct_len);
    unsigned char *ss_e = calloc(1, (size_t)ss_len);
    unsigned char *ss_d = calloc(1, (size_t)ss_len);
    if (!pk || !sk || !ct || !ss_e || !ss_d) return 3;

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48];
        memset(seed, 0x42, sizeof(seed));
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        if (kem_keygen(pk, &pk_len, sk, &sk_len) != 0) return 4;
        if (kem_enc(pk, pk_len, ss_e, &ss_len, ct, &ct_len) != 0) return 5;

        unsigned long long s1 = ss_len, s2 = ss_len;
        if (kem_dec(sk, sk_len, ct, ct_len, ss_d, &s1) != 0 || memcmp(ss_e, ss_d, (size_t)ss_len) != 0) return 6;
        ct[ct_len - 1] ^= 0x01;
        unsigned char *ss_r = calloc(1, (size_t)ss_len);
        if (!ss_r || kem_dec(sk, sk_len, ct, ct_len, ss_r, &s2) != 0 || memcmp(ss_e, ss_r, (size_t)ss_len) == 0) return 7;
        free(ss_r);
        ct[ct_len - 1] ^= 0x01;

        FILE *f = fopen(fx_path, "wb");
        if (!f || fwrite(sk, 1, (size_t)sk_len, f) != (size_t)sk_len ||
            fwrite(ct, 1, (size_t)ct_len, f) != (size_t)ct_len ||
            fwrite(ss_e, 1, (size_t)ss_len, f) != (size_t)ss_len) return 8;
        fclose(f);
        free(pk); free(sk); free(ct); free(ss_e); free(ss_d);
        return 0;
    }

    FILE *f = fopen(fx_path, "rb");
    if (!f || fread(sk, 1, (size_t)sk_len, f) != (size_t)sk_len ||
        fread(ct, 1, (size_t)ct_len, f) != (size_t)ct_len ||
        fread(ss_e, 1, (size_t)ss_len, f) != (size_t)ss_len) return 9;
    fclose(f);

    if (strcmp(mode, "taint_badct") == 0) {
        ct[10] ^= 0x01;
    }
    if (strncmp(mode, "taint", 5) == 0) {
        /* Leave public format tag byte sk[0] defined; taint secret polynomial/seed bytes sk[1..sk_len-1]. */
        VALGRIND_MAKE_MEM_UNDEFINED(sk + 1, (size_t)(sk_len - 1));
    }
    unsigned long long out_ss = ss_len;
    int rc = kem_dec(sk, sk_len, ct, ct_len, ss_d, &out_ss);
    VALGRIND_MAKE_MEM_DEFINED(sk, (size_t)sk_len);
    VALGRIND_MAKE_MEM_DEFINED(ss_d, (size_t)ss_len);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    int ok = (rc == 0);
    if (strcmp(mode, "clean") == 0) {
        ok = ok && (memcmp(ss_e, ss_d, (size_t)ss_len) == 0);
    }
    free(pk); free(sk); free(ct); free(ss_e); free(ss_d);
    return ok ? 0 : 10;
}
EOF

# Compile common CTL support files once per tested instance (keygen.c at -O0 for fast build)
FAST_SRCS="codec.c fft.c fnr.c kem257.c kem769.c kem3329.c ntru_utils.c ng_fxp.c ng_mp31.c ng_ntru.c ng_poly.c ng_zint31.c sha3.c modqp.c prng.c auxfunc.c drng.c ntru_solver.c KEM_AlgorithmInstance.c"

mkdir -p "$TMP/sup257" "$TMP/sup769" "$TMP/pat769"
cp "$REF_BASE/CTL-769-1024"/*.h "$REF_BASE/CTL-769-1024/api.c" "$REF_BASE/CTL-769-1024/api_769_1024.c" "$TMP/pat769/"
python3 -B - "$TMP/pat769/api.c" <<'PYEOF'
import sys
p = sys.argv[1]
t = open(p, encoding="utf-8").read()
old = "\td = -((uint32_t)(d | -d) >> 31);"
new = old + '\n\t__asm__ __volatile__("" : "+r"(d));'
assert old in t
open(p, "w", encoding="utf-8").write(t.replace(old, new, 1))
PYEOF

pids=""
for pair in "257:CTL-257-512" "769:CTL-769-1024"; do
    tag="${pair%:*}"; inst="${pair#*:}"
    sdir="$REF_BASE/$inst"
    odir="$TMP/sup${tag}"
    for f in $FAST_SRCS; do
        gcc -O2 -g $BASE_FLAGS -I"$sdir" $API_INC -c "$sdir/$f" -o "$odir/$f.o" & pids="$pids $!"
    done
    gcc -O0 $BASE_FLAGS -I"$sdir" $API_INC -c "$sdir/keygen.c" -o "$odir/keygen.c.o" & pids="$pids $!"
    gcc -O2 -g $BASE_FLAGS -I"$sdir" $API_INC -c "$TMP/kem12_drv.c" -o "$odir/drv.o" & pids="$pids $!"
done
"$CLANG_BIN" -O2 -g $BASE_FLAGS -I"$TMP/pat769" $API_INC -c "$TMP/pat769/api_769_1024.c" -o "$TMP/pat769_cO2.o" & pids="$pids $!"
"$CLANG_BIN" -O3 -g $BASE_FLAGS -I"$TMP/pat769" $API_INC -c "$TMP/pat769/api_769_1024.c" -o "$TMP/pat769_cO3.o" & pids="$pids $!"
for p in $pids; do wait "$p"; done

gcc -g "$TMP/sup257"/*.o "$TMP/Reference_CTL-257-512_gO3.o" -lgmp -lquadmath -lm -o "$TMP/bin_257_gO3"
"$CLANG_BIN" -g "$TMP/sup257"/*.o "$TMP/Reference_CTL-257-512_cO2.o" -lgmp -lquadmath -lm -o "$TMP/bin_257_cO2"
"$CLANG_BIN" -g "$TMP/sup257"/*.o "$TMP/Reference_CTL-257-512_cO3.o" -lgmp -lquadmath -lm -o "$TMP/bin_257_cO3"

gcc -g "$TMP/sup769"/*.o "$TMP/Reference_CTL-769-1024_gO2.o" -lgmp -lquadmath -lm -o "$TMP/bin_769_gO2"
"$CLANG_BIN" -g "$TMP/sup769"/*.o "$TMP/Reference_CTL-769-1024_cO2.o" -lgmp -lquadmath -lm -o "$TMP/bin_769_cO2"
"$CLANG_BIN" -g "$TMP/sup769"/*.o "$TMP/Reference_CTL-769-1024_cO3.o" -lgmp -lquadmath -lm -o "$TMP/bin_769_cO3"
"$CLANG_BIN" -g "$TMP/sup769"/*.o "$TMP/pat769_cO2.o" -lgmp -lquadmath -lm -o "$TMP/bin_769_cO2_pat"
"$CLANG_BIN" -g "$TMP/sup769"/*.o "$TMP/pat769_cO3.o" -lgmp -lquadmath -lm -o "$TMP/bin_769_cO3_pat"

"$TMP/bin_257_gO3" gen "$TMP/fx257.bin" || fail "CTL-257-512 native fixture/reject check failed"
"$TMP/bin_769_gO2" gen "$TMP/fx769.bin" || fail "CTL-769-1024 native fixture/reject check failed"

pids=""
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_257_cO3" clean "$TMP/fx257.bin" >/dev/null 2>"$TMP/vg_257_clean.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_257_cO2" taint "$TMP/fx257.bin" >/dev/null 2>"$TMP/vg_257_cO2.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_257_cO3" taint "$TMP/fx257.bin" >/dev/null 2>"$TMP/vg_257_cO3.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_257_gO3" taint "$TMP/fx257.bin" >/dev/null 2>"$TMP/vg_257_gO3.log" & pids="$pids $!"

valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_769_cO2" clean "$TMP/fx769.bin" >/dev/null 2>"$TMP/vg_769_clean.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_769_cO2" taint "$TMP/fx769.bin" >/dev/null 2>"$TMP/vg_769_cO2.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_769_cO2" taint_badct "$TMP/fx769.bin" >/dev/null 2>"$TMP/vg_769_cO2_bad.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_769_cO3" taint "$TMP/fx769.bin" >/dev/null 2>"$TMP/vg_769_cO3.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_769_gO2" taint "$TMP/fx769.bin" >/dev/null 2>"$TMP/vg_769_gO2.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_769_cO2_pat" taint "$TMP/fx769.bin" >/dev/null 2>"$TMP/vg_769_cO2_pat.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/bin_769_cO3_pat" taint "$TMP/fx769.bin" >/dev/null 2>"$TMP/vg_769_cO3_pat.log" & pids="$pids $!"
for p in $pids; do wait "$p"; done

python3 -B - "$TMP" <<'PYEOF'
import re, sys
from pathlib import Path

tmp = Path(sys.argv[1])
def parse_fo(fn: str, sym: str):
    txt = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", txt)
    assert m, f"{fn}: missing ERROR SUMMARY"
    blks = [b for b in re.split(r"==\d+==\s*\n", txt) if "at 0x" in b]
    fo_jmp = sum(1 for b in blks if "Conditional jump" in b and f": {sym} (" in b.splitlines()[1])
    fo_use = sum(1 for b in blks if "Use of uninitialised" in b and f": {sym} (" in b.splitlines()[1])
    return int(m.group(1)), fo_jmp, fo_use

c257_e, _, _ = parse_fo("vg_257_clean.log", "ctl_257_512_decapsulate")
_, j257_c2, u257_c2 = parse_fo("vg_257_cO2.log", "ctl_257_512_decapsulate")
_, j257_c3, u257_c3 = parse_fo("vg_257_cO3.log", "ctl_257_512_decapsulate")
_, j257_g3, u257_g3 = parse_fo("vg_257_gO3.log", "ctl_257_512_decapsulate")

c769_e, _, _ = parse_fo("vg_769_clean.log", "ctl_769_1024_decapsulate")
_, j769_c2, u769_c2 = parse_fo("vg_769_cO2.log", "ctl_769_1024_decapsulate")
_, j769_cb, u769_cb = parse_fo("vg_769_cO2_bad.log", "ctl_769_1024_decapsulate")
_, j769_c3, u769_c3 = parse_fo("vg_769_cO3.log", "ctl_769_1024_decapsulate")
_, j769_g2, u769_g2 = parse_fo("vg_769_gO2.log", "ctl_769_1024_decapsulate")
_, j769_p2, u769_p2 = parse_fo("vg_769_cO2_pat.log", "ctl_769_1024_decapsulate")
_, j769_p3, u769_p3 = parse_fo("vg_769_cO3_pat.log", "ctl_769_1024_decapsulate")

assert c257_e == 0 and c769_e == 0, f"clean controls non-zero: {c257_e}/{c769_e}"
assert (j257_c2, u257_c2) == (0, 0) and (j257_c3, u257_c3) == (1, 0) and (j257_g3, u257_g3) == (0, 0)
assert (j769_c2, u769_c2) == (2, 2) and (j769_cb, u769_cb) == (2, 2)
assert (j769_c3, u769_c3) == (1, 0) and (j769_g2, u769_g2) == (0, 0)
assert (j769_p2, u769_p2) == (0, 0) and (j769_p3, u769_p3) == (0, 0)

print(f"valgrind CTL-257-512: clean=0 Clang-O2=(0,0) Clang-O3=(jmp={j257_c3},use={u257_c3}) GCC-O3=(0,0)")
print(f"valgrind CTL-769-1024: clean=0 Clang-O2=(jmp={j769_c2},use={u769_c2}) [badct=({j769_cb},{u769_cb})] Clang-O3=(jmp={j769_c3},use={u769_c3}) GCC-O2=(0,0) patched-O2/O3=(0,0)")
PYEOF

printf 'CONFIRMED %s: objdump covers 6 English trees plus 6 source-identical Chinese copies; public Valgrind is limited to Reference CTL-257-512/CTL-769-1024, with no Optimized, CTL-3329-2048, or all-tree runtime claim\n' "$ID"
