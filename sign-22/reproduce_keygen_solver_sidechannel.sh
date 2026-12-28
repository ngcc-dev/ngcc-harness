#!/bin/sh
# sign-22-14: Rhyme key-generation basis solver (kg_solve_coprime_descent /
# kg_check_dp1_coprime, byte-identical across all 16 trees) runs variable-time
# Lehmer hardware division (kg_zint.c:504), secret-dependent branching, and
# secret-sized heap reallocations directly on the accepted rc=0 key.
#
# Checks:
# 1. Source and byte-identity audit across all 16 Rhyme trees (Ref/Opt x
#    SM3/SHAKE x 128/256/384/512): verifies all 5 src/keygen/*.c files are
#    byte-identical, checks exact cited lines and Makefile solver dispatch.
# 2. Disassembly (objdump -d) of zi_gcd under shipped GCC -O3 (Ref and Opt
#    -march=native -mavx2) and x86_64 Clang -O3, confirming hardware div.
# 3. Per-attempt accepted-key (rc=0) instrumentation across 6 Ref Rhyme-SM3-128
#    keys (GCC -O3 with --wrap=kg_solve_coprime_descent,--wrap=zi_gcd,--wrap=realloc),
#    confirming that accepted rc=0 keys themselves split into distinct zi_gcd
#    call counts (1 vs 2) and multi-megabyte realloc volumes (~1.88 MB vs ~8.6 MB),
#    with all generated keys signing and verifying cleanly.
# 4. Valgrind Memcheck taint verification on Ref Rhyme-SM3-128 (GCC -O3)
#    tainting ONLY seed[SEEDBYTES] inside rhyme_keygen_basis: 0 errors on the
#    untainted control vs >=1,000,000 errors across >=50 contexts (~4.44M / 117
#    on the single-attempt witness seed) on the tainted key-generation seed.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
T="$ROOT/sign-22/Implementations and Test_Vectors/Implementations"
ID="sign-22-14"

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

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign22_keygen_solver_sc.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- 1. Source & byte-identity audit across all 16 trees ---
python3 -B - "$T" <<'PYEOF'
import hashlib, sys
from pathlib import Path

base = Path(sys.argv[1])
trees = sorted(base.glob("*/*/*"))
assert len(trees) == 16, f"expected 16 trees, got {len(trees)}"

expected = {
    "src/keygen/kg_main.c": "b7ce0a59a5cd9821",
    "src/keygen/kg_solver.c": "49a3a9605e165df9",
    "src/keygen/kg_zint.c": "4610bb5c4568ee4c",
    "src/keygen/kg_ntt.c": "ce22cadb847e1149",
    "src/keygen/kg_primes.c": "cb160ec70fabc76b",
}
for rel, pref in expected.items():
    digs = {hashlib.sha256((t / rel).read_bytes()).hexdigest()[:16] for t in trees}
    assert digs == {pref}, f"{rel}: hash mismatch {digs} != {{{pref}}}"

t0 = trees[0]
def line(rel, n):
    return (t0 / rel).read_text(encoding="utf-8", errors="replace").splitlines()[n - 1]

assert "rhyme_keygen_basis(&B, seedB)" in line("src/sign.c", 249)
assert "kg_check_dp1_coprime(cols, n, ds, D_UNI)" in line("src/keygen/kg_main.c", 106)
assert "kg_solve_coprime_descent(cols, n, ds)" in line("src/keygen/kg_main.c", 108)
assert "realloc(z->d" in line("src/keygen/kg_zint.c", 10)
assert "uint64_t q = u / w2;" in line("src/keygen/kg_zint.c", 504)
assert "if (M[r * m + c] % p) { piv = r; break; }" in line("src/keygen/kg_solver.c", 76)
assert "if (stable >= 4 && have_any) break;" in line("src/keygen/kg_solver.c", 917)
assert "coprime_early = 1;" in line("src/keygen/kg_solver.c", 951)
assert "if (stable >= 4 && have_any) break;" in line("src/keygen/kg_solver.c", 1122)
assert "coprime_early = 1;" in line("src/keygen/kg_solver.c", 1143)
assert "static uint32_t mulmod" in line("src/keygen/kg_ntt.c", 13)

dp1_trees, desc_trees = [], []
for t in trees:
    mk_lines = [l for l in (t / "Makefile").read_text(encoding="utf-8", errors="replace").splitlines() if not l.lstrip().startswith("#")]
    mk = "\n".join(mk_lines)
    assert "-O3" in mk, f"{t.name}: missing -O3"
    assert "USE_FULL_MNTRU_SOLVER" not in mk, f"{t.name}: unexpected USE_FULL_MNTRU_SOLVER"
    if "-DUSE_DP1_CHECK" in mk:
        dp1_trees.append(f"{t.parent.parent.name[:3]}/{t.name}")
    else:
        desc_trees.append(f"{t.parent.parent.name[:3]}/{t.name}")

print(f"source: all 5 src/keygen/*.c byte-identical across 16/16 trees; Makefiles dispatch descent in {len(desc_trees)}/16 and -DUSE_DP1_CHECK in {len(dp1_trees)}/16 ({', '.join(dp1_trees)})")
PYEOF

ref128="$T/Reference_Implementation/Rhyme-SM3/Rhyme-SM3-128"
opt128="$T/Optimized_Implementation/Rhyme-SM3/Rhyme-SM3-128"

# --- 2. Disassembly check for hardware div in zi_gcd ---
check_div() {
    cc=$1; flags=$2; label=$3; obj="$tmp/kg_zint_${label}.o"
    # shellcheck disable=SC2086
    "$cc" $flags -std=c99 -w -I"$ref128" -I"$ref128/include" -I"$ref128/src/keygen" \
        -DRHYME_NO_AES -DRHYME_MODE=128 -c "$ref128/src/keygen/kg_zint.c" -o "$obj" \
        || fail "compile kg_zint failed ($label)"
    n_div=$(objdump -d "$obj" | awk '/<zi_gcd>:/,/^$/' | grep -Ec '\bdiv(q)?\b' || true)
    [ "$n_div" -ge 1 ] || fail "$label: expected hardware div in zi_gcd, got $n_div"
    printf 'objdump %s: zi_gcd hardware div count = %s\n' "$label" "$n_div"
}

check_div gcc "-O3" "ref_gcc_O3"
check_div gcc "-O3 -march=native -mavx2" "opt_gcc_O3_avx2"
if [ -n "$clang_bin" ]; then
    check_div "$clang_bin" "-O3" "clang_O3"
fi

# --- 3. Accepted-key (rc=0) per-attempt instrumentation (6 Ref SM3-128 keys) ---
cat > "$tmp/inst_drv.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"
#include "kg_zint.h"

DRNG_ctx drng_algorithm;

int __real_kg_solve_coprime_descent(const int32_t *cols, unsigned n, unsigned d);
void __real_zi_gcd(zint *g, const zint *a, const zint *b);
void *__real_realloc(void *ptr, size_t size);

static int g_in_solver = 0;
static unsigned long g_cur_gcd = 0;
static unsigned long g_cur_reallocs = 0;
static unsigned long long g_cur_realloc_bytes = 0;
static unsigned long g_acc_gcd = 0;
static unsigned long g_acc_reallocs = 0;
static unsigned long long g_acc_realloc_bytes = 0;
static unsigned g_attempts = 0;

int __wrap_kg_solve_coprime_descent(const int32_t *cols, unsigned n, unsigned d) {
    g_attempts++;
    g_cur_gcd = 0;
    g_cur_reallocs = 0;
    g_cur_realloc_bytes = 0;
    g_in_solver = 1;
    int rc = __real_kg_solve_coprime_descent(cols, n, d);
    g_in_solver = 0;
    if (rc == 0) {
        g_acc_gcd = g_cur_gcd;
        g_acc_reallocs = g_cur_reallocs;
        g_acc_realloc_bytes = g_cur_realloc_bytes;
    }
    return rc;
}

void __wrap_zi_gcd(zint *g, const zint *a, const zint *b) {
    if (g_in_solver) g_cur_gcd++;
    __real_zi_gcd(g, a, b);
}

void *__wrap_realloc(void *ptr, size_t size) {
    if (g_in_solver) {
        g_cur_reallocs++;
        g_cur_realloc_bytes += (unsigned long long)size;
    }
    return __real_realloc(ptr, size);
}

int main(void) {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    unsigned char sn[CRYPTO_BYTES], msg[24];
    for (int i = 0; i < 24; i++) msg[i] = (unsigned char)(0x40 + i);
    unsigned seen_1 = 0, seen_ge2 = 0;
    unsigned long long min_b = ~0ULL, max_b = 0;

    for (unsigned k = 0; k < 6; k++) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(k * 37u + (unsigned)i + 1u);
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        unsigned long long pk_len = sizeof(pk), sk_len = sizeof(sk), sn_len = sizeof(sn);
        g_attempts = 0;
        if (sig_keygen(pk, &pk_len, sk, &sk_len) != 0) return 2;
        if (sig_sign(sk, sk_len, msg, sizeof(msg), sn, &sn_len) != 0) return 3;
        if (sig_verify(pk, pk_len, sn, sn_len, msg, sizeof(msg)) != 0) return 4;
        if (g_acc_gcd == 1) seen_1++;
        if (g_acc_gcd >= 2) seen_ge2++;
        if (g_acc_realloc_bytes < min_b) min_b = g_acc_realloc_bytes;
        if (g_acc_realloc_bytes > max_b) max_b = g_acc_realloc_bytes;
        printf("key %u: attempts=%u accepted_rc0_zi_gcd=%lu reallocs=%lu realloc_bytes=%llu (%.2f MB) verify=0\n",
               k, g_attempts, g_acc_gcd, g_acc_reallocs, g_acc_realloc_bytes,
               (double)g_acc_realloc_bytes / 1e6);
    }
    if (seen_1 == 0 || seen_ge2 == 0 || max_b < 2 * min_b) {
        fprintf(stderr, "expected accepted-key split (1 vs >=2 zi_gcd, >2x realloc ratio)\n");
        return 5;
    }
    printf("accepted-key split confirmed: %u key(s) with 1 zi_gcd (min %.2f MB) vs %u key(s) with >=2 zi_gcd (max %.2f MB)\n",
           seen_1, (double)min_b / 1e6, seen_ge2, (double)max_b / 1e6);
    return 0;
}
EOF

CORE_SRCS="src/poly.c src/ntt.c src/ntt_tables.c src/sampler.c src/encoding.c src/packing.c src/sign.c src/zpntt.c src/symmetric-shake.c sm3.c sm3_xof.c rhyme_xof.c src/keygen/kg_main.c src/keygen/kg_solver.c src/keygen/kg_zint.c src/keygen/kg_ntt.c src/keygen/kg_primes.c randombytes.c auxfunc.c drng.c SIG_AlgorithmInstance.c"

(
    cd "$ref128"
    # shellcheck disable=SC2086
    gcc -O3 -std=c99 -w -I. -Iinclude -Isrc/keygen \
        -DRHYME_NO_AES -DRHYME_MODE=128 -DOUTPUT_BLANK_TEST_VECTORS=0 \
        '-DALGORITHM_INSTANCE="Rhyme-SM3-128"' \
        -Wl,--wrap=kg_solve_coprime_descent -Wl,--wrap=zi_gcd -Wl,--wrap=realloc \
        "$tmp/inst_drv.c" $CORE_SRCS -lm -o "$tmp/inst_bin"
) || fail "instrumented build failed"
"$tmp/inst_bin" || fail "accepted-key split check failed"

# --- 4. Valgrind Memcheck taint verification (untainted control vs tainted seed) ---
cat > "$tmp/vg_drv.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "packing.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
int rhyme_keygen_basis(secret_basis *B, const uint8_t seed[SEEDBYTES]);

int main(int argc, char **argv) {
    int taint = argc > 1 ? atoi(argv[1]) : 0;
    uint8_t seed[SEEDBYTES];
    for (unsigned i = 0; i < SEEDBYTES; i++) seed[i] = (uint8_t)(0x55u + i);
    secret_basis *B = calloc(1, sizeof(*B));
    if (!B) return 2;
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(seed, sizeof(seed));
    }
    int rc = rhyme_keygen_basis(B, seed);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    printf("taint=%d rc=%d\n", taint, rc);
    free(B);
    return rc == 0 ? 0 : 3;
}
EOF

(
    cd "$ref128"
    # shellcheck disable=SC2086
    gcc -O3 -g -std=c99 -w -I. -Iinclude -Isrc/keygen \
        -DRHYME_NO_AES -DRHYME_MODE=128 -DOUTPUT_BLANK_TEST_VECTORS=0 \
        '-DALGORITHM_INSTANCE="Rhyme-SM3-128"' \
        "$tmp/vg_drv.c" $CORE_SRCS -lm -o "$tmp/vg_ref128"
) || fail "valgrind ref128 build failed"

valgrind --tool=memcheck --error-limit=no "$tmp/vg_ref128" 0 >"$tmp/vg0.log" 2>&1
valgrind --tool=memcheck --error-limit=no "$tmp/vg_ref128" 1 >"$tmp/vg1.log" 2>&1

python3 -B - "$tmp/vg0.log" "$tmp/vg1.log" <<'PYEOF'
import re, sys
t0 = open(sys.argv[1], encoding="utf-8", errors="replace").read()
t1 = open(sys.argv[2], encoding="utf-8", errors="replace").read()
m0 = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", t0)
m1 = re.search(r"ERROR SUMMARY:\s*(\d+)\s+errors\s+from\s+(\d+)\s+contexts", t1)
assert m0 and m1, "missing Valgrind ERROR SUMMARY"
e0, c0 = int(m0.group(1)), int(m0.group(2))
e1, c1 = int(m1.group(1)), int(m1.group(2))
assert e0 == 0 and c0 == 0, f"untainted control expected 0/0, got {e0}/{c0}"
assert e1 >= 1_000_000 and c1 >= 50, f"tainted seed expected >=1M errors / >=50 contexts, got {e1}/{c1}"
has_kg = any(fn in t1 for fn in ("kg_zint.c", "kg_solver.c", "kg_ntt.c"))
assert has_kg, "expected kg_zint.c/kg_solver.c/kg_ntt.c in Valgrind log"
print(f"valgrind Ref Rhyme-SM3-128 gcc -O3: untainted={e0}/{c0}, tainted_seed={e1:,} errors from {c1} contexts (kg_zint/kg_solver/kg_ntt)")
PYEOF

printf 'CONFIRMED %s: 16/16 source byte-identity, zi_gcd hardware div (GCC -O3/-O3 -march=native -mavx2%s), 6-key Ref Rhyme-SM3-128 accepted rc=0 split (1 vs >=2 zi_gcd, >2x realloc bytes), and Ref Rhyme-SM3-128 GCC -O3 Valgrind Memcheck on rhyme_keygen_basis\n' "$ID" "${clang_bin:+ + Clang -O3}"
