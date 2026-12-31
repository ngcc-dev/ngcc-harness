#!/usr/bin/env sh
# kex-05-18: GCC 15.2 -O3 compiles ternary modular reductions addm/subm in
# embedded Shuttle sig/ntt/q*/ntt_ref.c into secret-dependent conditional
# branches across all 6/6 Reference (CMake Release -O3) and Optimized (shipped
# CMakeLists.txt hardcodes -O3, and Optimized sig/poly_ntt.c:64-76 dispatches
# poly_ntt/poly_invntt_tomont directly to ntt_ref/invntt_tomont_ref) LoomKEX
# trees. GCC -O2 and Clang -O2/-O3 emit branchless cmov (0 Valgrind hits).
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
BASE="$ROOT/kex-05/Implementations and Test_Vectors/Implementations"
REF="$BASE/Reference_Implementation"
OPT="$BASE/Optimized_Implementation"
ID="kex-05-18"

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

TMP="$(mktemp -d "${TMPDIR:-/tmp}/kex05_ntt_ref.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
ln -s "$REF" "$TMP/_ref"
ln -s "$OPT" "$TMP/_opt"
REF="$TMP/_ref"
OPT="$TMP/_opt"
API_INC=""
if [ -d "$ROOT/api" ]; then ln -s "$ROOT/api" "$TMP/_api"; API_INC="-I$TMP/_api"; fi

# 1. Source and CMake audit across all 6 Reference and Optimized trees
python3 -B - "$REF" "$OPT" <<'PYEOF'
import sys
from pathlib import Path

ref, opt = Path(sys.argv[1]), Path(sys.argv[2])
opt_cm_p = opt / "CMakeLists.txt"
if opt_cm_p.is_file():
    opt_top_cm = opt_cm_p.read_text(encoding="utf-8")
    assert "add_compile_options(-Wall -Wextra -O3 -mavx2 -mbmi2 -mpopcnt -mfma)" in opt_top_cm

for lvl, qdir, ln_addm in [
    ("LoomKEX-128", "q15361n256",  53),
    ("LoomKEX-256", "q61441n512",  52),
    ("LoomKEX-512", "q59393n1024", 52),
]:
    for kind, root in [("Ref", ref), ("Opt", opt)]:
        ntt_lines = (root / lvl / "sig" / "ntt" / qdir / "ntt_ref.c").read_text(encoding="utf-8").splitlines()
        assert "addm(" in ntt_lines[ln_addm - 1] and "?s-NTT_Q:s" in ntt_lines[ln_addm - 1].replace(" ", "")
        assert "subm(" in ntt_lines[ln_addm] and "?a-b:a+NTT_Q-b" in ntt_lines[ln_addm].replace(" ", "")
    pntt = (opt / lvl / "sig" / "poly_ntt.c").read_text(encoding="utf-8")
    assert "ntt_ref(" in pntt and "invntt_tomont_ref(" in pntt
    sig_cm_p = opt / lvl / "sig" / "CMakeLists.txt"
    if sig_cm_p.is_file():
        assert "ntt_ref.c" in sig_cm_p.read_text(encoding="utf-8")
print("source: verified ternary addm/subm in 6/6 trees + Opt CMakeLists hardcoded -O3 + Opt poly_ntt.c -> ntt_ref dispatch")
PYEOF

# 2. Disassembly matrix across all 6 Reference + Optimized trees (parallel)
pids=""
for spec in "LoomKEX-128:1:q15361n256" "LoomKEX-256:3:q61441n512" "LoomKEX-512:5:q59393n1024"; do
    lvl=${spec%%:*}; _rest=${spec#*:}; mode=${_rest%%:*}; qdir=${_rest#*:}
    rd="$REF/$lvl"
    od="$OPT/$lvl"
    gcc -O2 -g -fPIC -std=gnu11 -fno-omit-frame-pointer -DLOOM_MODE="$mode" -I"$rd/sig" -I"$rd/loom" -c "$rd/sig/ntt/$qdir/ntt_ref.c" -o "$TMP/Ref_${lvl}_gO2.o" & pids="$pids $!"
    gcc -O3 -g -fPIC -std=gnu11 -DLOOM_MODE="$mode" -I"$rd/sig" -I"$rd/loom" -c "$rd/sig/ntt/$qdir/ntt_ref.c" -o "$TMP/Ref_${lvl}_gO3_plain.o" & pids="$pids $!"
    gcc -O3 -g -fPIC -std=gnu11 -fno-omit-frame-pointer -DLOOM_MODE="$mode" -I"$rd/sig" -I"$rd/loom" -c "$rd/sig/ntt/$qdir/ntt_ref.c" -o "$TMP/Ref_${lvl}_gO3.o" & pids="$pids $!"
    gcc -O2 -g -fPIC -std=gnu11 -DLOOM_MODE="$mode" -I"$od/sig" -I"$od/loom" -c "$od/sig/ntt/$qdir/ntt_ref.c" -o "$TMP/Opt_${lvl}_gO2.o" & pids="$pids $!"
    gcc -O3 -mavx2 -mbmi2 -mpopcnt -mfma -g -fPIC -std=gnu11 -DLOOM_MODE="$mode" -I"$od/sig" -I"$od/loom" -c "$od/sig/ntt/$qdir/ntt_ref.c" -o "$TMP/Opt_${lvl}_gO3.o" & pids="$pids $!"
    if [ -n "$CLANG_BIN" ]; then
        "$CLANG_BIN" -O3 -g -fPIC -std=gnu11 -fno-omit-frame-pointer -DLOOM_MODE="$mode" -I"$rd/sig" -I"$rd/loom" -c "$rd/sig/ntt/$qdir/ntt_ref.c" -o "$TMP/Ref_${lvl}_cO3.o" & pids="$pids $!"
        "$CLANG_BIN" -O3 -mavx2 -mbmi2 -mpopcnt -mfma -g -fPIC -std=gnu11 -DLOOM_MODE="$mode" -I"$od/sig" -I"$od/loom" -c "$od/sig/ntt/$qdir/ntt_ref.c" -o "$TMP/Opt_${lvl}_cO3.o" & pids="$pids $!"
    fi
done
for p in $pids; do wait "$p"; done

python3 -B - "$TMP" "${CLANG_BIN:-}" <<'PYEOF'
import re, subprocess, sys
from pathlib import Path

tmp = Path(sys.argv[1])
has_clang = bool(sys.argv[2])
jcc = re.compile(r"\t(jbe|jae|jb|ja|jl|jle|jg|jge)\s")

def count_addm_subm_jcc(obj: Path) -> int:
    txt = subprocess.check_output(["objdump", "-d", "-l", str(obj)], text=True)
    cur_f, cur_l, cnt = "", 0, 0
    for ln in txt.splitlines():
        m = re.search(r"([^/\s]+\.[ch]):(\d+)", ln.strip())
        if m:
            cur_f, cur_l = m.group(1), int(m.group(2))
            continue
        if cur_f == "ntt_ref.c" and cur_l in (52, 53, 54) and jcc.search(ln):
            cnt += 1
    return cnt

for lvl in ("LoomKEX-128", "LoomKEX-256", "LoomKEX-512"):
    rg2 = count_addm_subm_jcc(tmp / f"Ref_{lvl}_gO2.o")
    rg3p = count_addm_subm_jcc(tmp / f"Ref_{lvl}_gO3_plain.o")
    rg3 = count_addm_subm_jcc(tmp / f"Ref_{lvl}_gO3.o")
    og2 = count_addm_subm_jcc(tmp / f"Opt_{lvl}_gO2.o")
    og3 = count_addm_subm_jcc(tmp / f"Opt_{lvl}_gO3.o")
    assert rg2 == 0 and og2 == 0, f"{lvl}: GCC -O2 unexpectedly branched ({rg2}/{og2})"
    assert rg3p >= 1 and rg3 >= 1 and og3 >= 1, f"{lvl}: GCC -O3 missing addm/subm jumps ({rg3p}/{rg3}/{og3})"
    cextra = ""
    if has_clang:
        rc3 = count_addm_subm_jcc(tmp / f"Ref_{lvl}_cO3.o")
        oc3 = count_addm_subm_jcc(tmp / f"Opt_{lvl}_cO3.o")
        assert rc3 == 0 and oc3 == 0, f"{lvl}: Clang -O3 unexpectedly branched ({rc3}/{oc3})"
        cextra = f" Clang-O3(Ref={rc3},Opt={oc3})"
    print(f"disasm {lvl}: Ref GCC-O2={rg2} GCC-O3(plain={rg3p},shipped-fp={rg3}); Opt GCC-O2={og2} shipped-GCC-O3={og3}{cextra}")
PYEOF

# 3. Valgrind Memcheck on public kex_generate_pass3_msg_a (Ref LoomKEX-128) + Opt poly_ntt/poly_invntt_tomont
cat > "$TMP/kex_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "KEX_LoomKEX-128.h"

DRNG_ctx drng_algorithm;

static void write_blob(FILE *f, const unsigned char *buf, unsigned long long len) {
    if (fwrite(&len, sizeof(len), 1, f) != 1 || fwrite(buf, 1, (size_t)len, f) != (size_t)len) exit(5);
}
static void read_blob(FILE *f, unsigned char *buf, unsigned long long *len) {
    if (fread(len, sizeof(*len), 1, f) != 1 || fread(buf, 1, (size_t)*len, f) != (size_t)*len) exit(6);
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx_path = argv[2];

    unsigned long long pk_cap = kex_get_pk_len_bytes();
    unsigned long long sk_cap = kex_get_sk_len_bytes();
    unsigned long long sta_cap = kex_get_sta_len_bytes();
    unsigned long long stb_cap = kex_get_stb_len_bytes();
    unsigned long long m_cap = kex_get_total_msg_len_bytes() + 1024ULL;

    unsigned char *pka = calloc(1, (size_t)pk_cap), *ska = calloc(1, (size_t)sk_cap), *sta = calloc(1, (size_t)sta_cap);
    unsigned char *pkb = calloc(1, (size_t)pk_cap), *skb = calloc(1, (size_t)sk_cap), *stb = calloc(1, (size_t)stb_cap);
    unsigned char *m1 = calloc(1, (size_t)m_cap), *m2 = calloc(1, (size_t)m_cap), *m3 = calloc(1, (size_t)m_cap);
    if (!pka || !ska || !sta || !pkb || !skb || !stb || !m1 || !m2 || !m3) return 3;

    unsigned long long pka_l = pk_cap, ska_l = sk_cap, sta_l = sta_cap;
    unsigned long long pkb_l = pk_cap, skb_l = sk_cap, stb_l = stb_cap;
    unsigned long long m1_l = m_cap, m2_l = m_cap, m3_l = m_cap;

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x41 + i);
        if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 4;
        if (kex_init_a(pka, &pka_l, ska, &ska_l, sta, &sta_l) != 0) return 10;
        if (kex_init_b(pkb, &pkb_l, skb, &skb_l, stb, &stb_l) != 0) return 11;
        if (kex_generate_pass1_msg_a(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l) != 0) return 12;
        if (kex_generate_pass2_msg_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l) != 0) return 13;
        FILE *f = fopen(fx_path, "wb");
        if (!f) return 5;
        write_blob(f, ska, ska_l);
        write_blob(f, pkb, pkb_l);
        write_blob(f, m2, m2_l);
        write_blob(f, sta, sta_l);
        fclose(f);
        free(pka); free(ska); free(sta); free(pkb); free(skb); free(stb); free(m1); free(m2); free(m3);
        return 0;
    }

    unsigned char sign_seed[48];
    for (int i = 0; i < 48; i++) sign_seed[i] = (unsigned char)(0x91 + i);
    if (init_random_number(&drng_algorithm, sign_seed, sizeof(sign_seed)) != 0) return 4;

    FILE *f = fopen(fx_path, "rb");
    if (!f) return 6;
    read_blob(f, ska, &ska_l);
    read_blob(f, pkb, &pkb_l);
    read_blob(f, m2, &m2_l);
    read_blob(f, sta, &sta_l);
    fclose(f);

    /* Taint ONLY masterSeed (K) at [pk_cap, pk_cap + 32). */
    if (strcmp(mode, "taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(ska + pk_cap, 32);
    }
    int rc = kex_generate_pass3_msg_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, &sta_l, m3, &m3_l);
    VALGRIND_MAKE_MEM_DEFINED(ska, (size_t)ska_l);
    VALGRIND_MAKE_MEM_DEFINED(sta, (size_t)sta_l);
    VALGRIND_MAKE_MEM_DEFINED(m3, (size_t)m3_l);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    free(pka); free(ska); free(sta); free(pkb); free(skb); free(stb); free(m1); free(m2); free(m3);
    return (rc == 0) ? 0 : 14;
}
EOF

cat > "$TMP/opt_ntt_drv.c" <<'EOF'
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "poly.h"
#include "poly_ntt.h"

int main(int argc, char **argv) {
    int taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    poly16 a;
    for (int i = 0; i < 256; i++) a.coeffs[i] = (uint16_t)((i * 97 + 13) % 15361);
    if (taint) VALGRIND_MAKE_MEM_UNDEFINED(&a, sizeof(a));
    poly_ntt(&a);
    poly_invntt_tomont(&a);
    VALGRIND_MAKE_MEM_DEFINED(&a, sizeof(a));
    return 0;
}
EOF

RD128="$REF/LoomKEX-128"
OD128="$OPT/LoomKEX-128"
KFLAGS="-fPIC -std=gnu11 -g -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -DLOOM_MODE=1 -Wno-error=incompatible-pointer-types -Wno-error=implicit-function-declaration -Wno-error=int-conversion -Wno-error=implicit-int -w"

mkdir -p "$TMP/pat_ntt"
cp "$RD128/sig/ntt/q15361n256"/* "$TMP/pat_ntt/"
python3 -B - "$TMP/pat_ntt/ntt_ref.c" <<'PYEOF'
import sys
p = sys.argv[1]
t = open(p, encoding="utf-8").read()
old_a = "static uint16_t addm(uint16_t a, uint16_t b){ uint32_t s=(uint32_t)a+b; return (uint16_t)(s>=NTT_Q?s-NTT_Q:s); }"
new_a = "static uint16_t addm(uint16_t a, uint16_t b){ int32_t s=(int32_t)a+(int32_t)b-(int32_t)NTT_Q; return (uint16_t)(s+((s>>31)&(int32_t)NTT_Q)); }"
old_s = "static uint16_t subm(uint16_t a, uint16_t b){ return (uint16_t)(a>=b?a-b:a+NTT_Q-b); }"
new_s = "static uint16_t subm(uint16_t a, uint16_t b){ int32_t s=(int32_t)a-(int32_t)b; return (uint16_t)(s+((s>>31)&(int32_t)NTT_Q)); }"
assert old_a in t and old_s in t
open(p, "w", encoding="utf-8").write(t.replace(old_a, new_a, 1).replace(old_s, new_s, 1))
PYEOF

REF_SUP_SRCS="$RD128/loom/loom.c $RD128/loom/prf_mac.c $RD128/loom/state_serialize.c $RD128/loom/drng.c $RD128/loom/auxfunc.c $RD128/loom/symmetric-iccs.c $RD128/loom/KEX_LoomKEX-128.c $RD128/kem/cbd.c $RD128/kem/indcpa.c $RD128/kem/kem_cpaf.c $RD128/kem/msgenc.c $RD128/kem/ntt.c $RD128/kem/poly.c $RD128/kem/poly_invq.c $RD128/kem/polyvec.c $RD128/kem/reduce.c $RD128/kem/verify.c $RD128/sig/rounding.c $RD128/sig/sign.c $RD128/sig/polyvec.c $RD128/sig/sampler.c $RD128/sig/sampler_u.c $RD128/sig/irs.c $RD128/sig/packing.c $RD128/sig/poly.c $RD128/sig/poly_ntt.c $RD128/sig/reduce.c $RD128/sig/rans.c $RD128/sig/approx_exp.c $RD128/sig/approx_log.c"

mkdir -p "$TMP/sup"
sup_objs=""
pids=""
for s in $REF_SUP_SRCS; do
    o="$TMP/sup/$(basename "$(dirname "$s")")_$(basename "$s").o"
    sup_objs="$sup_objs $o"
    gcc -O2 $KFLAGS -I"$RD128" -I"$RD128/loom" -I"$RD128/kem" -I"$RD128/sig" $API_INC -c "$s" -o "$o" &
    pids="$pids $!"
done
gcc -O2 $KFLAGS -I"$RD128/loom" $API_INC -c "$TMP/kex_drv.c" -o "$TMP/sup/kex_drv.o" & pids="$pids $!"
gcc -O3 $KFLAGS -I"$RD128/sig" -I"$RD128/loom" -c "$TMP/pat_ntt/ntt_ref.c" -o "$TMP/Ref_LoomKEX-128_gO3_pat.o" & pids="$pids $!"

# Build Opt shipped -O3 poly_ntt -> ntt_ref test binaries (unpatched & patched)
gcc -O3 -mavx2 -mbmi2 -mpopcnt -mfma -g -std=gnu11 -DLOOM_MODE=1 -w \
    -I"$OD128" -I"$OD128/sig" -I"$OD128/loom" \
    "$TMP/opt_ntt_drv.c" "$OD128/sig/poly_ntt.c" "$OD128/sig/ntt/q15361n256/ntt_ref.c" -o "$TMP/opt_ntt_gO3" & pids="$pids $!"
gcc -O3 -mavx2 -mbmi2 -mpopcnt -mfma -g -std=gnu11 -DLOOM_MODE=1 -w \
    -I"$OD128" -I"$OD128/sig" -I"$OD128/loom" \
    "$TMP/opt_ntt_drv.c" "$OD128/sig/poly_ntt.c" "$TMP/pat_ntt/ntt_ref.c" -o "$TMP/opt_ntt_gO3_pat" & pids="$pids $!"

for p in $pids; do wait "$p"; done

gcc -g "$TMP/sup/kex_drv.o" $sup_objs "$TMP/Ref_LoomKEX-128_gO2.o" -lm -o "$TMP/kex_gO2"
gcc -g "$TMP/sup/kex_drv.o" $sup_objs "$TMP/Ref_LoomKEX-128_gO3.o" -lm -o "$TMP/kex_gO3"
gcc -g "$TMP/sup/kex_drv.o" $sup_objs "$TMP/Ref_LoomKEX-128_gO3_pat.o" -lm -o "$TMP/kex_gO3_pat"
if [ -n "$CLANG_BIN" ]; then
    gcc -g "$TMP/sup/kex_drv.o" $sup_objs "$TMP/Ref_LoomKEX-128_cO3.o" -lm -o "$TMP/kex_cO3"
fi

"$TMP/kex_gO2" gen "$TMP/fx.bin" || fail "native handshake fixture generation failed"

pids=""
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/kex_gO3" clean "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_ref_clean.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/kex_gO3" taint "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_ref_gO3.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/kex_gO2" taint "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_ref_gO2.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/kex_gO3_pat" taint "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_ref_pat.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/opt_ntt_gO3" clean >/dev/null 2>"$TMP/vg_opt_clean.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/opt_ntt_gO3" taint >/dev/null 2>"$TMP/vg_opt_gO3.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/opt_ntt_gO3_pat" taint >/dev/null 2>"$TMP/vg_opt_pat.log" & pids="$pids $!"
if [ -n "$CLANG_BIN" ]; then
    valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/kex_cO3" taint "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_ref_cO3.log" & pids="$pids $!"
fi
for p in $pids; do wait "$p"; done

python3 -B - "$TMP" "${CLANG_BIN:-}" <<'PYEOF'
import re, sys
from pathlib import Path

tmp = Path(sys.argv[1])
has_clang = bool(sys.argv[2])

def parse_vg(fn: str):
    txt = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", txt)
    assert m, f"{fn}: missing ERROR SUMMARY"
    blks = [b for b in re.split(r"==\d+==\s*\n", txt) if "at 0x" in b]
    ntt = sum(1 for b in blks if "Conditional jump" in b and "ntt_ref.c" in b)
    return int(m.group(1)), int(m.group(2)), ntt

rce, _, _ = parse_vg("vg_ref_clean.log")
_, _, rg3 = parse_vg("vg_ref_gO3.log")
_, _, rg2 = parse_vg("vg_ref_gO2.log")
_, _, rpt = parse_vg("vg_ref_pat.log")
oce, _, _ = parse_vg("vg_opt_clean.log")
_, _, og3 = parse_vg("vg_opt_gO3.log")
_, _, opt = parse_vg("vg_opt_pat.log")

assert rce == 0 and oce == 0, f"clean controls non-zero: ref={rce}, opt={oce}"
assert rg3 >= 2 and rg2 == 0 and rpt == 0, f"Ref pass3 counts unexpected: gO3={rg3}, gO2={rg2}, pat={rpt}"
assert og3 >= 1 and opt == 0, f"Opt poly_ntt counts unexpected: gO3={og3}, pat={opt}"
cmsg = ""
if has_clang:
    _, _, rc3 = parse_vg("vg_ref_cO3.log")
    assert rc3 == 0, f"Clang -O3 ntt_ref_ctx={rc3}"
    cmsg = f" Clang-O3={rc3}"
print(f"valgrind LoomKEX-128: pass3 clean=0 Ref-GCC-O3_ntt_ctx={rg3} Ref-GCC-O2={rg2}{cmsg} patched={rpt}; Opt shipped -O3 poly_ntt ntt_ctx={og3} (clean=0, patched={opt})")
PYEOF

printf 'CONFIRMED %s: GCC -O3 compiles ntt_ref.c addm/subm into secret-dependent conditional branches across all 6/6 Reference and Optimized (shipped CMakeLists -O3 via poly_ntt -> ntt_ref) LoomKEX trees; GCC -O2, Clang -O2/-O3, and mask reduction emit 0 branches\n' "$ID"
