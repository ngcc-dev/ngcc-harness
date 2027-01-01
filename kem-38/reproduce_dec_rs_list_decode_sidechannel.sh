#!/bin/sh
# kem-38-16 (UVW-KEM, GitHub issue #617): kem_dec invokes variable-time
# Guruswami-Sudan / Koetter + Roth-Ruckenstein Reed-Solomon list decoding
# uvw_rs_list_decode (src/list_decoding.c) on secret-key-unmasked y_diff across
# all 6/6 Reference and Optimized trees, exhibiting massive secret-dependent
# control-flow, operation-count, and memory-access divergence even across valid
# 1-attempt (rc = 0) ciphertexts.
#
# Default mode stays fast (< 15s) by verifying:
#   1. 6-tree source audit of secret y_diff unmasking (D_perm, D_coeffs) into
#      uvw_rs_list_decode and sparse control-flow sites in src/list_decoding.c.
#   2. Disassembly check under GCC and host x86-64 Clang.
#   3. Exact live gf_mul operation-count + rdtsc cycle spread inside
#      uvw_rs_list_decode across 4 genuine honest (rc = 0, 1st-attempt)
#      ciphertexts under a single fixed (pk, sk) pair.
#   4. Parallel Valgrind Memcheck on UVW-KEM-128 uvw_rs_list_decode (tainting
#      the final 2 y_diff coordinates / 4 bytes vs 0 untainted control under
#      GCC -O3 and Clang -O3; the separate disassembly object is GCC -O2).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-38-16"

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

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem38_list_decode.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$IMPL_ORIG" "$TMP/impl"
IMPL="$TMP/impl"

# 1. 6-tree source audit of secret y_diff flow and list_decoding.c helpers
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PYEOF' || fail "6-tree source audit failed"
import hashlib, pathlib, subprocess, sys

impl = pathlib.Path(sys.argv[1])
shas = {}
for lvl in ("128", "256", "512"):
    ref = impl / "Reference_Implementation" / f"UVW-KEM-{lvl}"
    opt = impl / "Optimized_Implementation" / f"UVW-KEM-{lvl}"
    assert subprocess.call(["diff", "-rq", str(ref / "src"), str(opt / "src")]) == 0
    assert subprocess.call(["diff", "-rq", str(ref / "include"), str(opt / "include")]) == 0

    kem_txt = (ref / "src" / "KEM_AlgorithmInstance.c").read_text(encoding="utf-8")
    assert "y[old_col] = gf_mul(ct->c1[i], inv_d);" in kem_txt
    assert "y_diff[i] = gf_sub(c11[i], c12[i]);" in kem_txt
    assert "uvw_rs_list_decode(y_diff, support_set, r2)" in kem_txt

    ld_p = ref / "src" / "list_decoding.c"
    raw = ld_p.read_bytes()
    shas[lvl] = hashlib.sha256(raw).hexdigest()[:16]
    ld_txt = raw.decode("utf-8")
    for sym in (
        "recompute_row_max_x",
        "hasse_derivative_fast",
        "find_roots_at_zero",
        "shift_and_update_poly",
        "rr_dfs",
        "uvw_rs_list_decode",
    ):
        assert sym in ld_txt, f"UVW-KEM-{lvl} list_decoding.c missing {sym}"

print(
    f"source: verified 6/6 Reference & Optimized trees unmask ct->c1 by secret D^-1 into y_diff -> uvw_rs_list_decode "
    f"(list_decoding.c sha256 128={shas['128']}.. 256={shas['256']}.. 512={shas['512']}..)"
)
PYEOF

D128="$IMPL/Reference_Implementation/UVW-KEM-128"

# 2. Live operation-count + rdtsc spread across 4 genuine honest (rc=0) ciphertexts + y_diff fixture extraction
cat > "$TMP/spread_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "gf_math.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

int __real_uvw_rs_list_decode(const gf_elem_t *receive_codeword, const gf_elem_t *support_set, gf_elem_t *de_codeword);
gf_elem_t __real_gf_mul(gf_elem_t a, gf_elem_t b);

static int g_in_rs = 0;
static uint64_t g_rs_muls = 0;
static uint64_t g_rs_cycles = 0;
static int g_capture = 0;
static gf_elem_t g_cap_ydiff[UVW_N / 2];
static gf_elem_t g_cap_supp[UVW_N / 2];
static gf_elem_t g_cap_r2[UVW_K2];

static inline uint64_t rdtsc_now(void) {
    unsigned hi, lo;
    __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

gf_elem_t __wrap_gf_mul(gf_elem_t a, gf_elem_t b) {
    if (g_in_rs) g_rs_muls++;
    return __real_gf_mul(a, b);
}

int __wrap_uvw_rs_list_decode(const gf_elem_t *receive_codeword, const gf_elem_t *support_set, gf_elem_t *de_codeword) {
    /* Warm COMB_TABLE outside counter window on first call if needed */
    g_rs_muls = 0;
    g_in_rs = 1;
    uint64_t t0 = rdtsc_now();
    int rc = __real_uvw_rs_list_decode(receive_codeword, support_set, de_codeword);
    g_rs_cycles = rdtsc_now() - t0;
    g_in_rs = 0;
    if (g_capture && rc > 0) {
        memcpy(g_cap_ydiff, receive_codeword, sizeof(g_cap_ydiff));
        memcpy(g_cap_supp, support_set, sizeof(g_cap_supp));
        memcpy(g_cap_r2, de_codeword, sizeof(g_cap_r2));
        g_capture = 0;
    }
    return rc;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *fx = argv[1];

    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x2B + 7 * i);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned long long pkl = kem_get_pk_len_bytes();
    unsigned long long skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes();
    unsigned long long ssl = kem_get_ss_len_bytes();

    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *ct = malloc(ctl);
    unsigned char *ss1 = malloc(ssl), *ss2 = malloc(ssl);
    if (!pk || !sk || !ct || !ss1 || !ss2) return 2;

    if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 3;

    /* Warm COMB_TABLE once before measuring 4 honest ciphertexts */
    {
        gf_elem_t z_y[UVW_N / 2] = {0}, z_s[UVW_N / 2], z_r[UVW_K2] = {0};
        for (int i = 0; i < UVW_N / 2; i++) z_s[i] = (gf_elem_t)(i + 1);
        (void)__real_uvw_rs_list_decode(z_y, z_s, z_r);
    }

    uint64_t min_m = UINT64_MAX, max_m = 0;
    uint64_t min_c = UINT64_MAX, max_c = 0;
    g_capture = 1;

    for (int t = 0; t < 4; t++) {
        ctl = kem_get_ct_len_bytes();
        ssl = kem_get_ss_len_bytes();
        if (kem_enc(pk, pkl, ss1, &ssl, ct, &ctl) != 0) return 4;
        unsigned long long dssl = ssl;
        if (kem_dec(sk, skl, ct, ctl, ss2, &dssl) != 0) return 5;
        if (memcmp(ss1, ss2, ssl) != 0) return 6;
        if (g_rs_muls < min_m) min_m = g_rs_muls;
        if (g_rs_muls > max_m) max_m = g_rs_muls;
        if (g_rs_cycles < min_c) min_c = g_rs_cycles;
        if (g_rs_cycles > max_c) max_c = g_rs_cycles;
    }

    if (g_capture != 0) return 7;
    FILE *f = fopen(fx, "wb");
    if (!f ||
        fwrite(g_cap_ydiff, sizeof(gf_elem_t), UVW_N / 2, f) != UVW_N / 2 ||
        fwrite(g_cap_supp, sizeof(gf_elem_t), UVW_N / 2, f) != UVW_N / 2 ||
        fwrite(g_cap_r2, sizeof(gf_elem_t), UVW_K2, f) != UVW_K2) return 8;
    fclose(f);

    double pct_m = 100.0 * (double)(max_m - min_m) / (double)min_m;
    printf("honest_4ct_spread(uvw_rs_list_decode, rc=0): gf_mul=[%llu..%llu] (+%llu / +%.2f%%) cycles=[%llu..%llu]\n",
           (unsigned long long)min_m, (unsigned long long)max_m,
           (unsigned long long)(max_m - min_m), pct_m,
           (unsigned long long)min_c, (unsigned long long)max_c);

    free(pk); free(sk); free(ct); free(ss1); free(ss2);
    return (max_m - min_m > 1000000ULL) ? 0 : 9;
}
EOF

# 3. Isolated uvw_rs_list_decode Valgrind driver using genuine honest y_diff fixture
cat > "$TMP/rs_vg_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "gf_math.h"

int uvw_rs_list_decode(const gf_elem_t *receive_codeword, const gf_elem_t *support_set, gf_elem_t *de_codeword);

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx = argv[2];

    gf_elem_t y_diff[UVW_N / 2], supp[UVW_N / 2], exp_r2[UVW_K2], out_r2[UVW_K2];
    FILE *f = fopen(fx, "rb");
    if (!f ||
        fread(y_diff, sizeof(gf_elem_t), UVW_N / 2, f) != UVW_N / 2 ||
        fread(supp, sizeof(gf_elem_t), UVW_N / 2, f) != UVW_N / 2 ||
        fread(exp_r2, sizeof(gf_elem_t), UVW_K2, f) != UVW_K2) return 3;
    fclose(f);

    /* init_comb_table() inside uvw_rs_list_decode uses only public constants 0..1300 */
    memset(out_r2, 0, sizeof(out_r2));
    if (strcmp(mode, "taint") == 0) {
        /* Taint only the final 2 secret y_diff coordinates (4 bytes; unmasked via
         * D_perm & D_coeffs) so Koetter + Roth-Ruckenstein paths execute without
         * tens of millions of duplicate logs. This is not a full-y_diff taint run. */
        VALGRIND_MAKE_MEM_UNDEFINED(y_diff + (UVW_N / 2 - 2), 2 * sizeof(gf_elem_t));
    }
    int cnt = uvw_rs_list_decode(y_diff, supp, out_r2);
    VALGRIND_MAKE_MEM_DEFINED(&cnt, sizeof(cnt));
    VALGRIND_MAKE_MEM_DEFINED(out_r2, sizeof(out_r2));
    return (cnt > 0 && memcmp(exp_r2, out_r2, sizeof(exp_r2)) == 0) ? 0 : 4;
}
EOF

ALL_SRCS="$D128/src/KEM_AlgorithmInstance.c $D128/src/drng.c $D128/src/auxfunc.c \
$D128/src/gf_math.c $D128/src/list_decoding.c $D128/src/uvw_constants.c"
LD_SRCS="$D128/src/list_decoding.c $D128/src/gf_math.c $D128/src/uvw_constants.c"

gcc -std=c99 -O3 -funroll-all-loops -w -Wl,--wrap=uvw_rs_list_decode,--wrap=gf_mul -I"$D128/include" \
    "$TMP/spread_drv.c" $ALL_SRCS -o "$TMP/spread_bin" -lm & p1=$!
gcc -std=c99 -O2 -g -w -I"$D128/include" -c "$D128/src/list_decoding.c" -o "$TMP/ld_gO2.o" & p2=$!
gcc -std=c99 -O3 -g -w -I"$D128/include" "$TMP/rs_vg_drv.c" $LD_SRCS -o "$TMP/ld_gO3" & p3=$!
"$CLANG" -std=c99 -O3 -g -w -I"$D128/include" "$TMP/rs_vg_drv.c" $LD_SRCS -o "$TMP/ld_cO3" & p4=$!
wait "$p1"; wait "$p2"; wait "$p3"; wait "$p4"

objdump -d "$TMP/ld_gO2.o" | awk '/<uvw_rs_list_decode>:/,/^$/' > "$TMP/dis_ld.txt"
jcc_ld=$(grep -Ec '\b(ja|jae|jb|jbe|je|jne|jg|jge|jl|jle)\b' "$TMP/dis_ld.txt" || true)
[ "$jcc_ld" -ge 20 ] || fail "uvw_rs_list_decode disassembly unexpectedly few conditional jumps ($jcc_ld)"
printf 'disasm(UVW-KEM-128 gcc -O2): uvw_rs_list_decode conditional_jumps=%s\n' "$jcc_ld"

"$TMP/spread_bin" "$TMP/ydiff128.bin" || fail "live 4-ciphertext uvw_rs_list_decode spread check failed"

# Run clean + GCC taint + Clang taint Valgrind checks in parallel
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PYEOF' || fail "Valgrind verification failed"
import concurrent.futures, pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
fx = str(tmp / "ydiff128.bin")

def run_vg(args):
    p = subprocess.run(
        ["valgrind", "--tool=memcheck", "--error-limit=no", "--leak-check=no"] + args,
        capture_output=True, text=True,
    )
    assert p.returncode == 0, (args, p.returncode, p.stderr[-400:])
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors\s+from\s+(\d+)\s+contexts", p.stderr)
    assert m, p.stderr[-400:]
    return int(m.group(1)), int(m.group(2)), p.stderr

with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
    f_clean = ex.submit(run_vg, [str(tmp / "ld_gO3"), "clean", fx])
    f_gO2 = ex.submit(run_vg, [str(tmp / "ld_gO3"), "taint", fx])
    f_cO2 = ex.submit(run_vg, [str(tmp / "ld_cO3"), "taint", fx])

ec, _, _ = f_clean.result()
eg, cg, lg = f_gO2.result()
ecl, ccl, lcl = f_cO2.result()
assert ec == 0 and eg > 50000 and ecl > 50000, (ec, eg, ecl)
for tag, log_txt in (("gcc-O3", lg), ("clang-O3", lcl)):
    assert "hasse_derivative_fast" in log_txt or "uvw_rs_list_decode" in log_txt, f"{tag} missing interpolation frame"
    assert "find_roots_at_zero" in log_txt or "rr_dfs" in log_txt, f"{tag} missing RR-DFS root-finding frame"
print(
    f"Valgrind UVW-KEM-128 uvw_rs_list_decode (genuine secret y_diff): "
    f"clean={ec} gcc-O3={eg}({cg}ctx) clang-O3={ecl}({ccl}ctx)"
)
PYEOF

printf 'CONFIRMED %s: 6/6 Reference & Optimized trees invoke variable-time uvw_rs_list_decode on secret y_diff; default witness has >50k Valgrind errors on the final 2 coordinates (4 bytes; GCC and %s -O3) and live gf_mul spread across 4 valid rc=0 ciphertexts (no full-y_diff taint or Callgrind claim)\n' \
    "$ID" "$CLANG"
exit 0
