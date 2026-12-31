#!/usr/bin/env sh
# kex-05-19: Clang 21.1.8 (-O2, -O3, including shipped Optimized -O3 -mavx2)
# compiles shuttle_log_eqmask inside embedded Shuttle ApproxLog
# (sig/approx_log.h:199, sig/approx_log_poly.h:45) into 3-4 secret
# segment-index conditional branches across all 6/6 Reference and Optimized
# LoomKEX-{128,256,512} trees during Pass 3/4 AKE signing, whereas GCC 15.2
# (-O2/-O3) emits 0 segment-index branches.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
BASE="$ROOT/kex-05/Implementations and Test_Vectors/Implementations"
REF="$BASE/Reference_Implementation"
OPT="$BASE/Optimized_Implementation"
ID="kex-05-19"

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

TMP="$(mktemp -d "${TMPDIR:-/tmp}/kex05_approx_log.XXXXXX")"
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
base_al = (ref / "LoomKEX-128" / "sig" / "approx_log.h").read_bytes()
base_ap = (ref / "LoomKEX-128" / "sig" / "approx_log_poly.h").read_bytes()
for kind, root in [("Ref", ref), ("Opt", opt)]:
    for lvl in ("LoomKEX-128", "LoomKEX-256", "LoomKEX-512"):
        al = root / lvl / "sig" / "approx_log.h"
        ap = root / lvl / "sig" / "approx_log_poly.h"
        assert al.read_bytes() == base_al, f"{kind} {lvl}: approx_log.h differs"
        assert ap.read_bytes() == base_ap, f"{kind} {lvl}: approx_log_poly.h differs"
txt_al = base_al.decode("utf-8")
txt_ap = base_ap.decode("utf-8")
assert "uint64_t m = shuttle_log_eqmask(j, sel);" in txt_al and "shuttle_log_fetch_row_ct(" in txt_al
assert "shuttle_log_eqmask(uint32_t a, uint32_t b)" in txt_ap and "never by a conditional jump" in txt_ap
print("source: verified byte-identical approx_log.h & approx_log_poly.h across all 6/6 Reference and Optimized trees")
PYEOF

# 2. Disassembly matrix of sig/sampler_u.c across all 6 Reference + Optimized trees (parallel)
pids=""
for spec in "LoomKEX-128:1" "LoomKEX-256:3" "LoomKEX-512:5"; do
    lvl=${spec%:*}; mode=${spec#*:}
    rd="$REF/$lvl"
    od="$OPT/$lvl"
    for cspec in "gO2:gcc:-O2" "gO3:gcc:-O3" "cO2:$CLANG_BIN:-O2" "cO3:$CLANG_BIN:-O3"; do
        tag=${cspec%%:*}; _rest=${cspec#*:}; cc=${_rest%%:*}; opt=${_rest#*:}
        "$cc" "$opt" -g -fPIC -std=gnu11 -fno-omit-frame-pointer -DLOOM_MODE="$mode" -w \
            -I"$rd" -I"$rd/sig" -I"$rd/loom" -c "$rd/sig/sampler_u.c" -o "$TMP/Ref_${lvl}_${tag}.o" & pids="$pids $!"
        "$cc" "$opt" -mavx2 -mbmi2 -mpopcnt -mfma -g -fPIC -std=gnu11 -fno-omit-frame-pointer \
            -DLOOM_AVX2 -DLOOM_MODE="$mode" -w \
            -I"$od" -I"$od/sig" -I"$od/loom" -c "$od/sig/sampler_u.c" -o "$TMP/Opt_${lvl}_${tag}.o" & pids="$pids $!"
    done
done
for p in $pids; do wait "$p"; done

python3 -B - "$TMP" <<'PYEOF'
import re, subprocess, sys
from pathlib import Path

tmp = Path(sys.argv[1])

jcc = re.compile(r"\t(je|jne|jb|ja|jl|jg|jle|jge)\s")

def count_seg_branches(obj: Path) -> int:
    txt = subprocess.check_output(["objdump", "-d", "-l", str(obj)], text=True)
    cur_f, cur_l, cnt = "", 0, 0
    for ln in txt.splitlines():
        m = re.search(r"([^/\s]+\.[ch]):(\d+)", ln.strip())
        if m:
            cur_f, cur_l = m.group(1), int(m.group(2))
            continue
        if (cur_f == "approx_log_poly.h" or (cur_f == "approx_log.h" and 198 <= cur_l <= 203)) and jcc.search(ln):
            cnt += 1
    return cnt

for kind in ("Ref", "Opt"):
    for lvl in ("LoomKEX-128", "LoomKEX-256", "LoomKEX-512"):
        g2 = count_seg_branches(tmp / f"{kind}_{lvl}_gO2.o")
        g3 = count_seg_branches(tmp / f"{kind}_{lvl}_gO3.o")
        c2 = count_seg_branches(tmp / f"{kind}_{lvl}_cO2.o")
        c3 = count_seg_branches(tmp / f"{kind}_{lvl}_cO3.o")
        assert g2 == 0 and g3 == 0, f"{kind} {lvl}: GCC unexpectedly emitted segment branch ({g2}/{g3})"
        assert c2 >= 3 and c3 >= 3, f"{kind} {lvl}: Clang missing segment branches ({c2}/{c3})"
        print(f"disasm {kind} {lvl}: Clang-O2={c2} Clang-O3={c3} GCC-O2={g2} GCC-O3={g3}")
PYEOF

# 3. Valgrind Memcheck on public kex_generate_pass3_msg_a across Reference AND Optimized LoomKEX-128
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

RD128="$REF/LoomKEX-128"
OD128="$OPT/LoomKEX-128"
KFLAGS="-fPIC -std=gnu11 -g -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -DLOOM_MODE=1 -Wno-error=incompatible-pointer-types -Wno-error=implicit-function-declaration -Wno-error=int-conversion -Wno-error=implicit-int -w"

mkdir -p "$TMP/pat_sig" "$TMP/ref_sup" "$TMP/opt_sup"
cp "$RD128/sig"/*.h "$RD128/sig/sampler_u.c" "$TMP/pat_sig/"
python3 -B - "$TMP/pat_sig/approx_log.h" <<'PYEOF'
import sys
p = sys.argv[1]
t = open(p, encoding="utf-8").read()
old = "uint64_t m = shuttle_log_eqmask(j, sel);"
new = old + '\n        __asm__ __volatile__("" : "+r"(m));'
assert old in t
open(p, "w", encoding="utf-8").write(t.replace(old, new, 1))
PYEOF

REF_SUP_SRCS="$RD128/loom/loom.c $RD128/loom/prf_mac.c $RD128/loom/state_serialize.c $RD128/loom/drng.c $RD128/loom/auxfunc.c $RD128/loom/symmetric-iccs.c $RD128/loom/KEX_LoomKEX-128.c $RD128/kem/cbd.c $RD128/kem/indcpa.c $RD128/kem/kem_cpaf.c $RD128/kem/msgenc.c $RD128/kem/ntt.c $RD128/kem/poly.c $RD128/kem/poly_invq.c $RD128/kem/polyvec.c $RD128/kem/reduce.c $RD128/kem/verify.c $RD128/sig/rounding.c $RD128/sig/sign.c $RD128/sig/polyvec.c $RD128/sig/sampler.c $RD128/sig/irs.c $RD128/sig/packing.c $RD128/sig/poly.c $RD128/sig/poly_ntt.c $RD128/sig/reduce.c $RD128/sig/rans.c $RD128/sig/approx_exp.c $RD128/sig/approx_log.c $RD128/sig/ntt/q15361n256/ntt_ref.c"

OPT_SUP_SRCS="$OD128/loom/loom.c $OD128/loom/prf_mac.c $OD128/loom/state_serialize.c $OD128/loom/drng.c $OD128/loom/auxfunc.c $OD128/loom/symmetric-iccs.c $OD128/loom/KEX_LoomKEX-128.c $OD128/kem/cbd.c $OD128/kem/indcpa.c $OD128/kem/kem_cpaf.c $OD128/kem/msgenc.c $OD128/kem/ntt.c $OD128/kem/poly.c $OD128/kem/poly_invq.c $OD128/kem/polyvec.c $OD128/kem/reduce.c $OD128/kem/verify.c $OD128/kem/avx2/cbd_avx2.c $OD128/kem/avx2/consts7681.c $OD128/kem/avx2/ntt7681_avx.c $OD128/kem/avx2/poly_compress_avx.c $OD128/kem/avx2/indcpa_gen_matrix_avx7681.c $OD128/sig/rounding.c $OD128/sig/sign.c $OD128/sig/polyvec.c $OD128/sig/sampler.c $OD128/sig/irs.c $OD128/sig/packing.c $OD128/sig/poly.c $OD128/sig/poly_ntt.c $OD128/sig/reduce.c $OD128/sig/rans.c $OD128/sig/approx_exp.c $OD128/sig/approx_log.c $OD128/sig/ntt/q15361n256/ntt_ref.c $OD128/sig/q15361n256/ntt.S $OD128/sig/q15361n256/ntt_consts.c"

ref_objs=""
opt_objs=""
pids=""
for s in $REF_SUP_SRCS; do
    o="$TMP/ref_sup/$(basename "$(dirname "$s")")_$(basename "$s").o"
    ref_objs="$ref_objs $o"
    gcc -O2 $KFLAGS -I"$RD128" -I"$RD128/loom" -I"$RD128/kem" -I"$RD128/sig" $API_INC -c "$s" -o "$o" & pids="$pids $!"
done
for s in $OPT_SUP_SRCS; do
    [ -f "$s" ] || continue
    o="$TMP/opt_sup/$(basename "$(dirname "$s")")_$(basename "$s").o"
    opt_objs="$opt_objs $o"
    gcc -O3 -mavx2 -mbmi2 -mpopcnt -mfma $KFLAGS \
        -DLOOM_AVX2 -DWEAVER_USE_AVX_NTT -DWEAVER_USE_AVX_CBD -DWEAVER_USE_AVX_COMPRESS \
        -I"$OD128" -I"$OD128/loom" -I"$OD128/kem" -I"$OD128/kem/avx2" -I"$OD128/sig" -I"$OD128/sig/q15361n256" $API_INC \
        -c "$s" -o "$o" & pids="$pids $!"
done
gcc -O2 $KFLAGS -I"$RD128/loom" $API_INC -c "$TMP/kex_drv.c" -o "$TMP/kex_drv.o" & pids="$pids $!"
"$CLANG_BIN" -O2 $KFLAGS -I"$TMP/pat_sig" -I"$RD128" -I"$RD128/sig" -I"$RD128/loom" -c "$TMP/pat_sig/sampler_u.c" -o "$TMP/Ref_LoomKEX-128_cO2_pat.o" & pids="$pids $!"
for p in $pids; do wait "$p"; done

gcc -g "$TMP/kex_drv.o" $ref_objs "$TMP/Ref_LoomKEX-128_gO2.o" -lm -o "$TMP/ref_gO2"
"$CLANG_BIN" -g "$TMP/kex_drv.o" $ref_objs "$TMP/Ref_LoomKEX-128_cO2.o" -lm -o "$TMP/ref_cO2"
"$CLANG_BIN" -g "$TMP/kex_drv.o" $ref_objs "$TMP/Ref_LoomKEX-128_cO2_pat.o" -lm -o "$TMP/ref_cO2_pat"
"$CLANG_BIN" -g "$TMP/kex_drv.o" $opt_objs "$TMP/Opt_LoomKEX-128_cO3.o" -lm -o "$TMP/opt_cO3"

"$TMP/ref_gO2" gen "$TMP/fx.bin" || fail "native handshake fixture generation failed"

pids=""
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/ref_cO2" clean "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_ref_clean.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/ref_cO2" taint "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_ref_cO2.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/ref_gO2" taint "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_ref_gO2.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/ref_cO2_pat" taint "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_ref_pat.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/opt_cO3" clean "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_opt_clean.log" & pids="$pids $!"
valgrind --tool=memcheck --track-origins=no --error-limit=no "$TMP/opt_cO3" taint "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_opt_cO3.log" & pids="$pids $!"
for p in $pids; do wait "$p"; done

python3 -B - "$TMP" <<'PYEOF'
import re, sys
from pathlib import Path

tmp = Path(sys.argv[1])
def parse_vg(fn: str):
    txt = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", txt)
    assert m, f"{fn}: missing ERROR SUMMARY"
    blks = [b for b in re.split(r"==\d+==\s*\n", txt) if "at 0x" in b]
    alog = sum(1 for b in blks if "Conditional jump" in b and "approx_log" in b)
    return int(m.group(1)), int(m.group(2)), alog

rce, _, _ = parse_vg("vg_ref_clean.log")
oce, _, _ = parse_vg("vg_opt_clean.log")
_, _, rc2 = parse_vg("vg_ref_cO2.log")
_, _, oc3 = parse_vg("vg_opt_cO3.log")
_, _, rg2 = parse_vg("vg_ref_gO2.log")
_, _, rpt = parse_vg("vg_ref_pat.log")

assert rce == 0 and oce == 0, f"clean controls non-zero: ref={rce}, opt={oce}"
assert rc2 >= 4 and oc3 >= 4, f"expected >=4 approx_log contexts in Ref Clang -O2 / Opt Clang -O3, got {rc2}/{oc3}"
assert rg2 == 0 and rpt == 0, f"expected 0 approx_log contexts in GCC -O2 / patched Clang -O2, got {rg2}/{rpt}"
print(f"valgrind LoomKEX-128 pass3: clean=0/0 Ref-Clang-O2_approx_log_ctx={rc2} Opt-Clang-O3_approx_log_ctx={oc3} Ref-GCC-O2={rg2} patched-Clang-O2={rpt}")
PYEOF

printf 'CONFIRMED %s: Clang (-O2/-O3, including shipped Opt -O3 -mavx2) compiles embedded Shuttle ApproxLog shuttle_log_eqmask into 3-4 secret segment-index branches across all 6/6 Reference and Optimized LoomKEX trees; GCC (-O2/-O3) and mask-barrier patch emit 0 branches\n' "$ID"
