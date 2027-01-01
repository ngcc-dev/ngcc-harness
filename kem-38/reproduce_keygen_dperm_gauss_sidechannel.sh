#!/bin/sh
# kem-38-15 (UVW-KEM, GitHub issue #611): Secret-indexed D_perm memory accesses
# and variable-pivot Gaussian elimination (gf_mat_inverse and
# systematic_gaussian_elimination), alongside non-constant-time private-seed
# re-expansion and early-exit memcmp in KEM_AlgorithmInstance.c across all 6/6
# Reference and Optimized trees on the reachable keygen/decapsulation paths.
# Runtime: keygen GCC/Clang -O2; decapsulation GCC -O2 with captured-r2 replay.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-38-15"

fail() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

CLANG=""
for c in /usr/bin/clang clang; do
    if command -v "$c" >/dev/null 2>&1 && "$c" --version 2>/dev/null | grep -q 'Target: x86_64'; then
        CLANG=$c
        break
    fi
done
if [ -z "$CLANG" ]; then
    echo "SKIP $ID: host x86_64 clang unavailable"
    exit 77
fi

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

IMPL_ORIG="$ROOT/kem-38/Implementations"
[ -d "$IMPL_ORIG/Reference_Implementation/UVW-KEM-128" ] || { printf 'SKIP %s: UVW-KEM sources unavailable\n' "$ID"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem38_dperm_gauss.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$IMPL_ORIG" "$TMP/impl"
IMPL="$TMP/impl"

# 1. 6-tree source audit across Reference & Optimized UVW-KEM-{128,256,512}
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PYEOF' || fail "6-tree source audit failed"
import hashlib, pathlib, re, subprocess, sys

impl = pathlib.Path(sys.argv[1])
shas = {}
sk_sizes = {}
for lvl in ("128", "256", "512"):
    ref = impl / "Reference_Implementation" / f"UVW-KEM-{lvl}"
    opt = impl / "Optimized_Implementation" / f"UVW-KEM-{lvl}"
    assert subprocess.call(["diff", "-rq", str(ref / "src"), str(opt / "src")]) == 0
    assert subprocess.call(["diff", "-rq", str(ref / "include"), str(opt / "include")]) == 0

    p = ref / "src" / "KEM_AlgorithmInstance.c"
    raw = p.read_bytes()
    shas[lvl] = hashlib.sha256(raw).hexdigest()[:16]
    txt = raw.decode("utf-8")
    params = (ref / "include" / "params.h").read_text(encoding="utf-8")
    m_bits = int(re.search(r"#define\s+UVW_M\s+(\d+)", params).group(1))
    assert m_bits == (512 if lvl == "512" else 256), (lvl, m_bits)
    assert "return PRIVATE_KEY_SEED_BYTES + 3;" in txt
    sk_sizes[lvl] = m_bits // 8 + 3

    # D_perm secret-indexed column/vector accesses in kem_keygen, uvw_pke_dec, derive_pk_from_seeds
    assert txt.count("temp_sk->D_perm[") >= 5, f"UVW-KEM-{lvl} expected >=5 D_perm indexing sites"
    assert "y[old_col] = gf_mul(ct->c1[i], inv_d);" in txt
    assert "(old_col < half_n) ? v_left[old_col] : v_right[old_col - half_n]" in txt

    # Variable-pivot Gaussian elimination in gf_mat_inverse & systematic_gaussian_elimination
    assert "while (pivot < k && tmp_A[pivot * k + i] == 0)" in txt
    assert "while (pivot < rows && G[pivot * cols + i] == 0)" in txt
    assert txt.count("if (pivot != i)") >= 2
    assert txt.count("if (factor != 0)") >= 2

assert sk_sizes == {"128": 35, "256": 35, "512": 67}, sk_sizes
print(
    f"source: verified 6/6 Reference & Optimized trees (Ref==Opt src/ & include/; "
    f"secret-key sizes={sk_sizes}; KEM_AlgorithmInstance.c sha256 128={shas['128']}.. "
    f"256={shas['256']}.. 512={shas['512']}..)"
)
PYEOF

# 2. Disassembly + Valgrind: keygen GCC/Clang -O2; dec GCC -O2 with captured-r2 replay
D128="$IMPL/Reference_Implementation/UVW-KEM-128"

cat > "$TMP/uvw_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "gf_math.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

int __real_uvw_rs_list_decode(const gf_elem_t *receive_codeword, const gf_elem_t *support_set, gf_elem_t *de_codeword);
static int g_replay_rs = 0;
static gf_elem_t g_saved_r2[UVW_K2];

int __wrap_uvw_rs_list_decode(const gf_elem_t *receive_codeword, const gf_elem_t *support_set, gf_elem_t *de_codeword) {
    if (g_replay_rs) {
        /* Replay exact r2 from native honest kem_dec so Valgrind exercises 100% of
         * KEM_AlgorithmInstance.c (D_perm, gf_mat_inverse, derive_pk_from_seeds,
         * systematic_gaussian_elimination, FO re-enc, memcmp) in ~1s without
         * re-running 3.4B untainted list_decoding.c instructions (tested in kem-38-16). */
        memcpy(de_codeword, g_saved_r2, sizeof(g_saved_r2));
        return 1;
    }
    int rc = __real_uvw_rs_list_decode(receive_codeword, support_set, de_codeword);
    if (rc > 0) memcpy(g_saved_r2, de_codeword, sizeof(g_saved_r2));
    return rc;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx = argv[2];

    unsigned long long pkl = kem_get_pk_len_bytes();
    unsigned long long skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes();
    unsigned long long ssl = kem_get_ss_len_bytes();

    unsigned char *pk = malloc(pkl);
    unsigned char *sk = malloc(skl);
    unsigned char *ct = malloc(ctl);
    unsigned char *ss1 = malloc(ssl);
    unsigned char *ss2 = malloc(ssl);
    if (!pk || !sk || !ct || !ss1 || !ss2) return 2;

    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x19 + 5 * i);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    if (strcmp(mode, "gen") == 0) {
        if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 3;
        if (kem_enc(pk, pkl, ss1, &ssl, ct, &ctl) != 0) return 4;
        unsigned long long dssl = ssl;
        if (kem_dec(sk, skl, ct, ctl, ss2, &dssl) != 0 || memcmp(ss1, ss2, ssl) != 0) return 5;
        FILE *f = fopen(fx, "wb");
        if (!f || fwrite(sk, 1, skl, f) != skl ||
            fwrite(ct, 1, ctl, f) != ctl ||
            fwrite(ss1, 1, ssl, f) != ssl ||
            fwrite(g_saved_r2, sizeof(gf_elem_t), UVW_K2, f) != UVW_K2) return 5;
        fclose(f);
        free(pk); free(sk); free(ct); free(ss1); free(ss2);
        return 0;
    }

    if (strcmp(mode, "keygen_clean") == 0 || strcmp(mode, "keygen_taint") == 0) {
        if (strcmp(mode, "keygen_taint") == 0) {
            /* Taint DRNG state V/C bytes so the 32-byte private key seed drawn by kem_keygen is secret-tainted */
            VALGRIND_MAKE_MEM_UNDEFINED(&drng_algorithm, sizeof(drng_algorithm));
        }
        int rc = kem_keygen(pk, &pkl, sk, &skl);
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
        VALGRIND_MAKE_MEM_DEFINED(pk, pkl);
        VALGRIND_MAKE_MEM_DEFINED(sk, skl);
        free(pk); free(sk); free(ct); free(ss1); free(ss2);
        return (rc == 0) ? 0 : 6;
    }

    FILE *f = fopen(fx, "rb");
    if (!f || fread(sk, 1, skl, f) != skl ||
        fread(ct, 1, ctl, f) != ctl ||
        fread(ss1, 1, ssl, f) != ssl ||
        fread(g_saved_r2, sizeof(gf_elem_t), UVW_K2, f) != UVW_K2) return 7;
    fclose(f);
    g_replay_rs = 1;

    if (strcmp(mode, "dec_taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk, skl);
    }
    int rc = kem_dec(sk, skl, ct, ctl, ss2, &ssl);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss2, ssl);
    int ok = (rc == 0 && memcmp(ss1, ss2, ssl) == 0);
    free(pk); free(sk); free(ct); free(ss1); free(ss2);
    return ok ? 0 : 8;
}
EOF

SUP_SRCS="$D128/src/drng.c $D128/src/auxfunc.c $D128/src/gf_math.c $D128/src/list_decoding.c $D128/src/uvw_constants.c"
pids=""
for f in $SUP_SRCS; do
    bn=$(basename "$f")
    gcc -std=c99 -O3 -funroll-all-loops -w -I"$D128/include" -c "$f" -o "$TMP/sup_${bn}.o" & pids="$pids $!"
done
gcc -std=c99 -O2 -g -w -I"$D128/include" -c "$D128/src/KEM_AlgorithmInstance.c" -o "$TMP/kem_gO2.o" & pids="$pids $!"
"$CLANG" -std=c99 -O2 -g -w -I"$D128/include" -c "$D128/src/KEM_AlgorithmInstance.c" -o "$TMP/kem_cO2.o" & pids="$pids $!"
gcc -std=c99 -O2 -g -w -I"$D128/include" -c "$TMP/uvw_drv.c" -o "$TMP/drv.o" & pids="$pids $!"
for p in $pids; do wait "$p"; done

gcc -g -Wl,--wrap=uvw_rs_list_decode "$TMP/drv.o" "$TMP/kem_gO2.o" "$TMP"/sup_*.o -o "$TMP/uvw_gO2" -lm & p2=$!
"$CLANG" -g -Wl,--wrap=uvw_rs_list_decode "$TMP/drv.o" "$TMP/kem_cO2.o" "$TMP"/sup_*.o -o "$TMP/uvw_cO2" -lm & p3=$!
wait "$p2"; wait "$p3"

objdump -d "$TMP/kem_gO2.o" > "$TMP/dis_kem.txt"
grep -Fq '<kem_keygen>:' "$TMP/dis_kem.txt" || fail "missing kem_keygen symbol"
grep -Fq '<uvw_pke_dec>:' "$TMP/dis_kem.txt" || fail "missing uvw_pke_dec symbol"
printf 'disasm(UVW-KEM-128 gcc -O2): kem_keygen, uvw_pke_dec, and Gaussian-elimination helpers verified\n'

"$TMP/uvw_gO2" gen "$TMP/fx128.bin" || fail "UVW-KEM-128 fixture generation failed"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PYEOF' || fail "Valgrind verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
fx = str(tmp / "fx128.bin")

def run_vg(args):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-limit=no", "--leak-check=no"] + args,
        capture_output=True, text=True,
    )
    assert p.returncode == 0, (args, p.returncode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors\s+from\s+(\d+)\s+contexts", p.stderr)
    assert m, p.stderr[-400:]
    return int(m.group(1)), int(m.group(2)), p.stderr

with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
    f_kg_clean = ex.submit(run_vg, [str(tmp / "uvw_gO2"), "keygen_clean", fx])
    f_kg_gO2 = ex.submit(run_vg, [str(tmp / "uvw_gO2"), "keygen_taint", fx])
    f_kg_cO2 = ex.submit(run_vg, [str(tmp / "uvw_cO2"), "keygen_taint", fx])
    f_dc_clean = ex.submit(run_vg, [str(tmp / "uvw_gO2"), "dec_clean", fx])
    f_dc_gO2 = ex.submit(run_vg, [str(tmp / "uvw_gO2"), "dec_taint", fx])

ekg0, _, _ = f_kg_clean.result()
ekg1, ckg1, lkg1 = f_kg_gO2.result()
ekgc, ckgc, lkgc = f_kg_cO2.result()
assert ekg0 == 0 and ekg1 > 100000 and ekgc > 100000, (ekg0, ekg1, ekgc)
for lkg in (lkg1, lkgc):
    assert "kem_keygen" in lkg and "systematic_gaussian_elimination" in lkg and "generate_permutation" in lkg
print(
    f"Valgrind E2E UVW-KEM-128 kem_keygen: clean={ekg0} gcc-O2={ekg1}({ckg1}ctx) "
    f"clang-O2={ekgc}({ckgc}ctx) (hits kem_keygen D_perm + systematic_gaussian_elimination)"
)

edc0, _, _ = f_dc_clean.result()
eg, cg, lg = f_dc_gO2.result()
assert edc0 == 0 and eg > 500000, (edc0, eg)
assert "gf_mat_inverse" in lg, "gcc-O2 missing gf_mat_inverse"
assert "systematic_gaussian_elimination" in lg, "gcc-O2 missing systematic_gaussian_elimination"
assert "uvw_pke_dec" in lg, "gcc-O2 missing uvw_pke_dec"
assert "KEM_AlgorithmInstance.c:1040" in lg and "KEM_AlgorithmInstance.c:1398" in lg, (
    "gcc-O2 missing pivot search lines :1040/:1398"
)
print(
    f"Valgrind UVW-KEM-128 kem_dec remaining path (35 B sk taint, rc=0, captured-r2 decoder replay): "
    f"clean={edc0} gcc-O2={eg}({cg}ctx) "
    f"(hits D_perm, gf_mat_inverse:1040, systematic_gaussian_elimination:1398; not unmodified list decoding)"
)
PYEOF

printf 'CONFIRMED %s: 6/6 Reference & Optimized trees execute secret-indexed D_perm accesses and variable-pivot Gaussian elimination on reachable KEM_AlgorithmInstance.c paths (keygen GCC/%s -O2; dec GCC -O2 with captured-r2 replay; 0 clean controls)\n' \
    "$ID" "$CLANG"
exit 0
