#!/bin/sh
# kem-40-13 (YuanYang.KEM, GH #618): kem_keygen (public_key_from_pair at
# kem-keygen.c:44 -> poly_inv_xn1_q in poly_inv_ntt.c) executes variable-trip
# Euclidean inversion (mod_inv:110-139, poly_deg:142-148, poly_divrem:150-177,
# poly_inv_mod_xs_root:249-302) and hardware idiv instructions (2 at GCC -O2,
# 12 at shipped GCC -Ofast -fopenmp, 8 under Clang -O2/-Ofast) on accepted
# secret key polynomial f across all 6/6 Reference and Optimized trees.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-40-13"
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

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem40_mod_inv.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$ROOT/kem-40/Implementations" "$TMP/_impl"
IMPL="$TMP/_impl"

# 1. Source & prime-modulus audit across all 6 Reference and Optimized trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || fail "source check failed"
import hashlib, pathlib, re, sys

impl = pathlib.Path(sys.argv[1])
fams = ("Reference_Implementation", "Optimized_Implementation")
levels = (("yuanyang-512", 2689, 8), ("yuanyang-1024", 4481, 16), ("yuanyang-2048", 7681, 8))

for rel in ("poly_inv_ntt.c", "kem-keygen.c"):
    shas = {hashlib.sha256((impl / f / s / rel).read_bytes()).hexdigest()[:12] for f in fams for s, _, _ in levels}
    assert len(shas) == 1, f"{rel} differs across 6 trees: {shas}"

for f in fams:
    for s, exp_q, exp_s in levels:
        ph = (impl / f / s / "params.h").read_text(encoding="utf-8")
        d = int(re.search(r"#define\s+YUANYANG_D\s+(\d+)", ph).group(1))
        q = int(re.search(r"#define\s+YUANYANG_Q\s+(\d+)", ph).group(1))
        m = int(re.search(r"#define\s+YUANYANG_NTTLENGTH\s+(\d+)", ph).group(1))
        assert q == exp_q and d // m == exp_s
        # Verify q is prime
        assert all(q % p != 0 for p in range(2, int(q**0.5) + 1)), f"{q} not prime"

pinv = (impl / fams[0] / "yuanyang-512/poly_inv_ntt.c").read_text(encoding="utf-8").splitlines()
assert "mod_inv(modq_t a)" in pinv[109], pinv[109]
assert "q = m / a;" in pinv[119], pinv[119]
assert "q = a / m;" in pinv[125], pinv[125]
kg = (impl / fams[0] / "yuanyang-512/kem-keygen.c").read_text(encoding="utf-8").splitlines()
assert "if (poly_inv_xn1_q(f_inv, tmp,YUANYANG_D)) {" in kg[43], kg[43]
print("source: verified byte-identical poly_inv_ntt.c (:110-302) & kem-keygen.c (:44) and prime YUANYANG_Q in {2689, 4481, 7681} across all 6/6 Ref & Opt trees")
PY

# Create Fermat a^(q-2) mod q control replacement for mod_inv in $TMP
D512="$IMPL/Reference_Implementation/yuanyang-512"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$D512/poly_inv_ntt.c" "$TMP/poly_inv_fermat.c" <<'PY'
import pathlib, sys

txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").replace("\r\n", "\n")
marker = "*/\n\nmodq_t\nmod_inv(modq_t a)"
start = txt.index(marker) + 4
end = txt.index("static inline int\npoly_deg(")
rep = """static modq_t
ct_mod_reduce_u32(uint32_t x)
{
    uint32_t t = (uint32_t)(((uint64_t)x * ((1ULL << 32) / MOD_Q)) >> 32);
    uint32_t r = x - t * (uint32_t)MOD_Q;
    for (int k = 0; k < 2; k++) {
        uint32_t sub = r - (uint32_t)MOD_Q;
        uint32_t mask = (uint32_t)((int32_t)sub >> 31);
        __asm__ __volatile__("" : "+r"(mask));
        r = (sub & ~mask) | (r & mask);
    }
    return (modq_t)r;
}

modq_t
mod_inv(modq_t a)
{
    modq_t base = ct_mod_reduce_u32((uint32_t)a);
    modq_t r = 1;
    uint32_t e = (uint32_t)(MOD_Q - 2);
    while (e) {
        if (e & 1U)
            r = ct_mod_reduce_u32((uint32_t)r * (uint32_t)base);
        base = ct_mod_reduce_u32((uint32_t)base * (uint32_t)base);
        e >>= 1;
    }
    return r;
}

"""
pathlib.Path(sys.argv[2]).write_text(txt[:start] + rep + txt[end:], encoding="utf-8")
PY

# 2. Disassembly check across yuanyang-512, -1024, -2048 at harness -O2 and shipped -std=c99 -Ofast -fopenmp
pids=""
for L in 512 1024 2048; do
    D="$IMPL/Reference_Implementation/yuanyang-$L"
    gcc -std=c99 -O2 -w -I"$D" -c "$D/poly_inv_ntt.c" -o "$TMP/g_o2_$L.o" & pids="$pids $!"
    gcc -std=c99 -Ofast -fopenmp -w -I"$D" -c "$D/poly_inv_ntt.c" -o "$TMP/g_ofast_$L.o" & pids="$pids $!"
    "$CLANG" -std=c99 -O2 -w -I"$D" -c "$D/poly_inv_ntt.c" -o "$TMP/c_o2_$L.o" & pids="$pids $!"
    "$CLANG" -std=c99 -Ofast -w -I"$D" -c "$D/poly_inv_ntt.c" -o "$TMP/c_ofast_$L.o" & pids="$pids $!"
done
gcc -std=c99 -O2 -w -I"$D512" -c "$TMP/poly_inv_fermat.c" -o "$TMP/g_fermat_o2.o" & pids="$pids $!"
gcc -std=c99 -Ofast -fopenmp -w -I"$D512" -c "$TMP/poly_inv_fermat.c" -o "$TMP/g_fermat_ofast.o" & pids="$pids $!"
"$CLANG" -std=c99 -Ofast -w -I"$D512" -c "$TMP/poly_inv_fermat.c" -o "$TMP/c_fermat_ofast.o" & pids="$pids $!"
for p in $pids; do wait "$p"; done

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def count_idiv(name):
    txt = subprocess.check_output(["objdump", "-d", str(tmp / name)], text=True)
    return len(re.findall(r"\tidiv[lq]?\s", txt))

for L in (512, 1024, 2048):
    go2 = count_idiv(f"g_o2_{L}.o")
    gof = count_idiv(f"g_ofast_{L}.o")
    co2 = count_idiv(f"c_o2_{L}.o")
    cof = count_idiv(f"c_ofast_{L}.o")
    assert go2 >= 2 and gof >= 8 and co2 >= 2 and cof >= 2, (L, go2, gof, co2, cof)
    print(f"disasm yuanyang-{L} poly_inv_ntt.o idiv count: gcc_-O2={go2}, gcc_-Ofast_-fopenmp={gof}, clang_-O2={co2}, clang_-Ofast={cof}")

fo2 = count_idiv("g_fermat_o2.o")
fof = count_idiv("g_fermat_ofast.o")
cof_f = count_idiv("c_fermat_ofast.o")
assert fo2 == 0 and fof == 0 and cof_f == 0, (fo2, fof, cof_f)
print("disasm Fermat mod_inv control (yuanyang-512): idiv=0 across gcc -O2, gcc -Ofast -fopenmp, and clang -Ofast")
PY

# 3. Dynamic Valgrind Memcheck on accepted secret key polynomial f in kem_keygen (yuanyang-512) + mod_inv unit check
cat > "$TMP/drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"
#include "poly_inv_ntt.h"

DRNG_ctx drng_algorithm;
static int g_taint_kg = 0;
static int g_inv_succeeded = 0;

extern int __real_poly_inv_xn1_q(modq_t *out, const modq_t *f, size_t n);
int __wrap_poly_inv_xn1_q(modq_t *out, const modq_t *f, size_t n)
{
    /* Probe untainted first so we taint ONLY accepted invertible secret f! */
    int rc = __real_poly_inv_xn1_q(out, f, n);
    if (rc == 0 && g_taint_kg && !g_inv_succeeded) {
        g_inv_succeeded = 1;
        modq_t *f_sec = malloc(n * sizeof(*f_sec));
        if (!f_sec) return -1;
        memcpy(f_sec, f, n * sizeof(*f_sec));
        VALGRIND_MAKE_MEM_UNDEFINED(f_sec, n * sizeof(*f_sec));
        rc = __real_poly_inv_xn1_q(out, f_sec, n);
        VALGRIND_MAKE_MEM_DEFINED(out, n * sizeof(*out));
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
        free(f_sec);
    }
    return rc;
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "kg_clean";
    if (strncmp(mode, "unit_", 5) == 0) {
        uint32_t acc = 0;
        for (uint16_t a = 1; a < 65; a++) {
            modq_t v = (modq_t)(a * 37U % (YUANYANG_Q - 1U) + 1U);
            if (strcmp(mode, "unit_taint") == 0) {
                VALGRIND_MAKE_MEM_UNDEFINED(&v, sizeof(v));
            }
            modq_t inv = mod_inv(v);
            VALGRIND_MAKE_MEM_DEFINED(&inv, sizeof(inv));
            acc = acc * 131U + inv;
        }
        printf("inv_acc=%08x\n", acc);
        return 0;
    }

    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x19 + i * 7);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned long long pkl = kem_get_pk_len_bytes();
    unsigned long long skl = kem_get_sk_len_bytes();
    unsigned char *pk = calloc(1, (size_t)pkl);
    unsigned char *sk = calloc(1, (size_t)skl);
    if (!pk || !sk) return 2;

    g_taint_kg = (strcmp(mode, "kg_taint") == 0);
    int rc = kem_keygen(pk, &pkl, sk, &skl);
    g_taint_kg = 0;
    free(pk);
    free(sk);
    if (rc != 0) return 3;
    if (strcmp(mode, "kg_taint") == 0 && !g_inv_succeeded) return 4;
    return 0;
}
EOF

SRCS_OTHER="$D512/prng.c $D512/auxfunc.c $D512/drng.c $D512/ntt.c $D512/codec.c $D512/kem.c $D512/KEM_AlgorithmInstance.c $D512/kem-keygen.c"

gcc -std=gnu11 -O2 -g -w -I"$D512" "$TMP/drv.c" "$D512/poly_inv_ntt.c" $SRCS_OTHER \
    -Wl,--wrap=poly_inv_xn1_q -lm -o "$TMP/bin_g_o2" &
gcc -std=gnu11 -Ofast -fopenmp -g -w -I"$D512" "$TMP/drv.c" "$D512/poly_inv_ntt.c" $SRCS_OTHER \
    -Wl,--wrap=poly_inv_xn1_q -lm -o "$TMP/bin_g_ofast" &
"$CLANG" -std=gnu11 -O2 -g -w -I"$D512" "$TMP/drv.c" "$D512/poly_inv_ntt.c" $SRCS_OTHER \
    -Wl,--wrap=poly_inv_xn1_q -lm -o "$TMP/bin_c_o2" &
gcc -std=gnu11 -O2 -g -w -I"$D512" "$TMP/drv.c" "$TMP/poly_inv_fermat.c" $SRCS_OTHER \
    -Wl,--wrap=poly_inv_xn1_q -lm -o "$TMP/bin_g_fermat" &
wait

VG="valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0"
$VG "$TMP/bin_g_o2" unit_clean >"$TMP/u_clean.out" 2>"$TMP/u_clean.err" &
$VG "$TMP/bin_g_o2" unit_taint >"$TMP/u_g.out" 2>"$TMP/u_g.err" &
$VG "$TMP/bin_c_o2" unit_taint >"$TMP/u_c.out" 2>"$TMP/u_c.err" &
$VG "$TMP/bin_g_fermat" unit_taint >"$TMP/u_fermat.out" 2>"$TMP/u_fermat.err" &
$VG "$TMP/bin_g_ofast" kg_clean >/dev/null 2>"$TMP/kg_clean.err" &
$VG "$TMP/bin_g_ofast" kg_taint >/dev/null 2>"$TMP/kg_gofast.err" &
$VG "$TMP/bin_c_o2" kg_taint >/dev/null 2>"$TMP/kg_co2.err" &
wait

cmp -s "$TMP/u_clean.out" "$TMP/u_fermat.out" || fail "Fermat mod_inv outputs differ from Euclidean mod_inv"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "Valgrind check failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])

def parse_vg(fn):
    txt = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{fn}: missing ERROR SUMMARY"
    return int(m.group(1)), int(m.group(2)), txt

assert parse_vg("u_clean.err")[:2] == (0, 0)
assert parse_vg("u_fermat.err")[:2] == (0, 0)
assert parse_vg("kg_clean.err")[:2] == (0, 0)

ug = parse_vg("u_g.err")
uc = parse_vg("u_c.err")
kgo = parse_vg("kg_gofast.err")
kgc = parse_vg("kg_co2.err")
assert ug[0] >= 64 and "mod_inv" in ug[2], ug[:2]
assert uc[0] >= 64 and "mod_inv" in uc[2], uc[:2]
assert kgo[0] >= 1000 and "poly_inv_ntt.c:" in kgo[2], kgo[:2]
assert kgc[0] >= 1000 and "poly_inv_ntt.c:" in kgc[2], kgc[:2]
print(
    f"valgrind(yuanyang-512): unit_mod_inv(clean=0/0, gcc_-O2={ug[0]}/{ug[1]}, clang_-O2={uc[0]}/{uc[1]}, Fermat_mod_inv=0/0); "
    f"e2e_kem_keygen_accepted_f(clean=0/0, gcc_-Ofast_-fopenmp={kgo[0]}/{kgo[1]}, clang_-O2={kgc[0]}/{kgc[1]})"
)
PY

printf 'CONFIRMED %s: kem_keygen (poly_inv_xn1_q / mod_inv in poly_inv_ntt.c) executes hardware idiv and variable-trip Euclidean branches on accepted secret key polynomial f across all 6/6 YuanYang.KEM trees (Fermat mod_inv control = 0 idiv, 0 Valgrind errors)\n' "$ID"
exit 0
