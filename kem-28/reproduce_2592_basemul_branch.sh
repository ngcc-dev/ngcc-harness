#!/usr/bin/env sh
# kem-28-7 (OAEP-NTRU-2592): Optimized OAEP-NTRU-2592 asm/basemul_full.s
# (poly_basemul_asm) branches on secret polynomial coefficient magnitudes via
# ACCUM_OUT_OF_CENTER + vptest/jnz .Lbasemul_slow (> 14256), while
# asm/baseinv_full.s (poly_baseinv_finalize_asm) leaves c2 uncentered so ~20%
# of blocks trigger the slow path on every honest kem_keygen.
#
# Checks:
#  1. Complete 9-tree source inventory: ACCUM_OUT_OF_CENTER / jnz .Lbasemul_slow
#     exists ONLY in Optimized_Implementation/OAEP-NTRU-2592/asm/basemul_full.s
#     (absent in Optimized 648/1296, Reference, and Additional trees), and
#     asm/baseinv_full.s omits CENTER32 on c2 (%ymm6).
#  2. Disassembly (objdump -d) check of poly_basemul_asm: 4 vptest+jne secret
#     branches in unmodified 2592 vs 0 in branchless-patched 2592 and 0 in
#     Optimized 1296 control.
#  3. Live runtime check (100 honest kem_keygen/kem_enc/kem_dec + ct=0) via
#     -Wl,--wrap=poly_basemul_asm: confirms ~20% (>0 and <108) slow blocks per
#     honest kem_keygen solely from uncentered finv c2 coefficients, 100% slow
#     in kem_dec, and byte-identical (pk, sk, ct, ss) outputs between unmodified
#     and branchless-patched 2592.
#  4. If valgrind is available, Memcheck taint verification:
#       - Unmodified 2592 untainted: 0 errors
#       - Unmodified 2592 tainted kem_dec(ct=0): 216 errors at the 4 jne sites
#       - Unmodified 2592 tainted keygen_basemul: 108 errors at the 4 jne sites
#       - Patched 2592 tainted (kem_dec + keygen_basemul): 0 errors
#       - Control 1296 tainted (kem_dec + keygen_basemul): 0 errors
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-28-7

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $ID: objdump unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks avx2"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem28_basemul_branch.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

IMPL="$ROOT/kem-28/Implementations"
OPT2592="$IMPL/Optimized_Implementation/OAEP-NTRU-2592"
OPT1296="$IMPL/Optimized_Implementation/OAEP-NTRU-1296"

# 1. Source inventory across all 9 trees + generate branchless-patched basemul_full.s
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" "$tmp/basemul_full_patched.s" << 'PY' || bad "source inventory failed"
import pathlib, re, sys

impl = pathlib.Path(sys.argv[1])
patched_out = pathlib.Path(sys.argv[2])

for family in ("Reference_Implementation", "Additional_Implementation"):
    for n in (648, 1296, 2592):
        d = impl / family / f"OAEP-NTRU-{n}"
        assert d.is_dir(), f"missing {d}"
        assert not (d / "asm").exists(), f"unexpected asm dir in {d}"

for n in (648, 1296):
    bm = impl / "Optimized_Implementation" / f"OAEP-NTRU-{n}" / "asm" / "basemul_full.s"
    txt = bm.read_text(encoding="utf-8")
    assert "ACCUM_OUT_OF_CENTER" not in txt and "vptest" not in txt and ".Lbasemul_slow" not in txt, \
        f"unexpected range branch in Optimized {n}"

bm2592 = (impl / "Optimized_Implementation" / "OAEP-NTRU-2592" / "asm" / "basemul_full.s").read_text(encoding="utf-8")
assert ".macro ACCUM_OUT_OF_CENTER" in bm2592, "missing ACCUM_OUT_OF_CENTER in 2592"
assert ".macro CENTER32_WIDE" in bm2592, "missing CENTER32_WIDE in 2592"
assert "vptest %ymm10, %ymm10" in bm2592 and "jnz .Lbasemul_slow_\\@" in bm2592, "missing vptest/jnz in 2592"

bi2592 = (impl / "Optimized_Implementation" / "OAEP-NTRU-2592" / "asm" / "baseinv_full.s").read_text(encoding="utf-8")
m = re.search(r"FQMUL32 %ymm7, %ymm4, %ymm6, %ymm11(.*?)STORE8_TRIPLES %rdi, %ymm5, %ymm8, %ymm6", bi2592, re.S)
assert m is not None, "unexpected baseinv_full.s finalize layout"
between = m.group(1)
assert "CENTER32 %ymm5" in between and "CENTER32 %ymm8" in between and "CENTER32 %ymm6" not in between, \
    "baseinv_full.s c2 (%ymm6) centering check failed"

kem_c = (impl / "Optimized_Implementation" / "OAEP-NTRU-2592" / "KEM_AlgorithmInstance.c").read_text(encoding="utf-8")
calls = [i + 1 for i, ln in enumerate(kem_c.splitlines()) if "poly_basemul(" in ln]
assert len(calls) == 4, f"expected 4 poly_basemul calls in KEM_AlgorithmInstance.c, found {calls}"

# Build branchless patched basemul_full.s by removing ACCUM_OUT_OF_CENTER check and fast path
patched, nsub = re.subn(
    r"\tvpxor %ymm10, %ymm10, %ymm10\n.*?\n\.Lbasemul_slow_\\@:\n",
    "",
    bm2592,
    count=1,
    flags=re.S,
)
assert nsub == 1, "failed to strip fast path in basemul_full.s"
patched = patched.replace("\n.Lbasemul_done_\\@:\n", "\n")
assert "vptest" not in patched and ".Lbasemul_slow" not in patched
patched_out.write_text(patched, encoding="utf-8")

print(f"source: 9-tree inventory confirmed (branch ONLY in Optimized OAEP-NTRU-2592/asm/basemul_full.s; baseinv_full.s omits CENTER32 on c2; 4 KEM call sites at lines {calls})")
PY

# 2. Write live-observation + KAT-equivalence driver
cat > "$tmp/live_driver.c" << 'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"

DRNG_ctx drng_algorithm;

extern void __real_poly_basemul_asm(int16_t r[NTRUOAEP_N], const int16_t a[NTRUOAEP_N], const int16_t b[NTRUOAEP_N]);

enum { PHASE_NONE = 0, PHASE_KEYGEN = 1, PHASE_ENC = 2, PHASE_DEC_HONEST = 3, PHASE_DEC_ZERO = 4 };
static int g_phase = PHASE_NONE;

static unsigned long g_kg_calls = 0, g_kg_slow_blocks = 0;
static unsigned long g_kg_min_slow = 999999, g_kg_max_slow = 0;
static unsigned long g_kg_a_oob = 0, g_kg_b_c01_oob = 0, g_kg_b_c2_oob = 0;
static unsigned long g_enc_calls = 0, g_enc_a_slow = 0, g_enc_b_slow = 0;
static unsigned long g_dec_h_calls = 0, g_dec_h_slow = 0;
static unsigned long g_dec_z_calls = 0, g_dec_z_slow = 0;

void __wrap_poly_basemul_asm(int16_t r[NTRUOAEP_N], const int16_t a[NTRUOAEP_N], const int16_t b[NTRUOAEP_N]) {
    unsigned long slow = 0, a_slow = 0, b_slow = 0;
    for (int blk = 0; blk < NTRUOAEP_N / 24; blk++) {
        int a_hit = 0, b_hit = 0;
        for (int j = 0; j < 24; j++) {
            int idx = blk * 24 + j;
            int va = a[idx];
            int vb = b[idx];
            if (va > 14256 || va < -14256) {
                a_hit = 1;
                if (g_phase == PHASE_KEYGEN) g_kg_a_oob++;
            }
            if (vb > 14256 || vb < -14256) {
                b_hit = 1;
                if (g_phase == PHASE_KEYGEN) {
                    if ((idx % 3) == 2) g_kg_b_c2_oob++;
                    else g_kg_b_c01_oob++;
                }
            }
        }
        if (a_hit) a_slow++;
        if (b_hit) b_slow++;
        if (a_hit || b_hit) slow++;
    }
    if (g_phase == PHASE_KEYGEN) {
        g_kg_calls++;
        g_kg_slow_blocks += slow;
        if (slow < g_kg_min_slow) g_kg_min_slow = slow;
        if (slow > g_kg_max_slow) g_kg_max_slow = slow;
    } else if (g_phase == PHASE_ENC) {
        g_enc_calls++;
        g_enc_a_slow += a_slow;
        g_enc_b_slow += b_slow;
    } else if (g_phase == PHASE_DEC_HONEST) {
        g_dec_h_calls++;
        g_dec_h_slow += slow;
    } else if (g_phase == PHASE_DEC_ZERO) {
        g_dec_z_calls++;
        g_dec_z_slow += slow;
    }
    __real_poly_basemul_asm(r, a, b);
}

static uint64_t fnv1a(uint64_t h, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

int main(int argc, char **argv) {
    int trials = (argc > 1) ? atoi(argv[1]) : 100;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x3C ^ (i * 7));
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned char pk[NTRUOAEP_PUBLICKEYBYTES];
    unsigned char sk[NTRUOAEP_SECRETKEYBYTES];
    unsigned char ct[NTRUOAEP_CIPHERTEXTBYTES];
    unsigned char ct0[NTRUOAEP_CIPHERTEXTBYTES];
    unsigned char ss1[NTRUOAEP_SSBYTES], ss2[NTRUOAEP_SSBYTES];
    unsigned long long pklen = 0, sklen = 0, ctlen = 0, ss1len = 0, ss2len = 0;
    memset(ct0, 0, sizeof(ct0));

    uint64_t digest = 14695981039346656037ULL;
    for (int t = 0; t < trials; t++) {
        g_phase = PHASE_KEYGEN;
        if (kem_keygen(pk, &pklen, sk, &sklen) != 0) return 2;
        g_phase = PHASE_ENC;
        if (kem_enc(pk, pklen, ss1, &ss1len, ct, &ctlen) != 0) return 2;
        g_phase = PHASE_DEC_HONEST;
        if (kem_dec(sk, sklen, ct, ctlen, ss2, &ss2len) != 0) return 2;
        if (ss1len != ss2len || memcmp(ss1, ss2, (size_t)ss1len) != 0) {
            fprintf(stderr, "shared secret mismatch at trial %d\n", t);
            return 2;
        }
        g_phase = PHASE_DEC_ZERO;
        (void)kem_dec(sk, sklen, ct0, sizeof(ct0), ss2, &ss2len);
        g_phase = PHASE_NONE;

        digest = fnv1a(digest, pk, (size_t)pklen);
        digest = fnv1a(digest, sk, (size_t)sklen);
        digest = fnv1a(digest, ct, (size_t)ctlen);
        digest = fnv1a(digest, ss1, (size_t)ss1len);
    }

    unsigned long kg_total_blocks = g_kg_calls * (NTRUOAEP_N / 24);
    unsigned long dec_h_total = g_dec_h_calls * (NTRUOAEP_N / 24);
    unsigned long dec_z_total = g_dec_z_calls * (NTRUOAEP_N / 24);
    printf("LIVE %s trials=%d kg_oob_blocks=%lu/%lu (%.2f%%, min=%lu max=%lu a_oob=%lu b_c01_oob=%lu b_c2_oob=%lu) enc_s_oob=%lu dec_honest_oob=%lu/%lu dec_ct0_oob=%lu/%lu digest=%016llx\n",
           TAG, trials, g_kg_slow_blocks, kg_total_blocks,
           100.0 * (double)g_kg_slow_blocks / (double)kg_total_blocks,
           g_kg_min_slow, g_kg_max_slow,
           g_kg_a_oob, g_kg_b_c01_oob, g_kg_b_c2_oob,
           g_enc_b_slow, g_dec_h_slow, dec_h_total, g_dec_z_slow, dec_z_total,
           (unsigned long long)digest);
    return 0;
}
EOF

# 3. Write Valgrind taint driver (works for both 2592 and 1296)
cat > "$tmp/vg_driver.c" << 'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"
#include "poly.h"

#if defined(__has_include) && __has_include(<valgrind/memcheck.h>)
#include <valgrind/memcheck.h>
#else
/* Minimal x86-64 Valgrind client requests if valgrind headers are absent */
static inline unsigned long vg_req(unsigned long req, unsigned long a1, unsigned long a2) {
    volatile unsigned long args[6] = { req, a1, a2, 0, 0, 0 };
    unsigned long res;
    __asm__ volatile (
        "rolq $3, %%rdi; rolq $13, %%rdi; rolq $61, %%rdi; rolq $51, %%rdi; xchgq %%rbx, %%rbx"
        : "=d"(res)
        : "a"(args), "0"(0UL)
        : "cc", "memory"
    );
    return res;
}
#define VALGRIND_MAKE_MEM_UNDEFINED(addr, len) vg_req(0x4d430001UL, (unsigned long)(addr), (unsigned long)(len))
#define VALGRIND_MAKE_MEM_DEFINED(addr, len)   vg_req(0x4d430002UL, (unsigned long)(addr), (unsigned long)(len))
#endif

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "clean";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x71 ^ (i * 11));
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned char pk[NTRUOAEP_PUBLICKEYBYTES];
    unsigned char sk[NTRUOAEP_SECRETKEYBYTES];
    unsigned char ct[NTRUOAEP_CIPHERTEXTBYTES];
    unsigned char ss[NTRUOAEP_SSBYTES];
    unsigned long long pklen = 0, sklen = 0, ctlen = 0, sslen = 0;

    if (strcmp(mode, "keygen_basemul") == 0) {
        uint8_t buf[NTRUOAEP_N / 4];
        poly f, finv, g, h;
        do {
            get_random_number(&drng_algorithm, buf, NTRUOAEP_N / 4 * 8);
            poly_cbd1(&f, buf);
            poly_triple(&f, &f);
            f.coeffs[0] += 1;
            poly_ntt(&f, &f);
        } while (poly_is_invertible(&f));
        poly_baseinv(&finv, &f);
        do {
            get_random_number(&drng_algorithm, buf, NTRUOAEP_N / 4 * 8);
            poly_cbd1(&g, buf);
            poly_triple(&g, &g);
            poly_ntt(&g, &g);
        } while (poly_is_invertible(&g));

        VALGRIND_MAKE_MEM_UNDEFINED(&g, sizeof(g));
        VALGRIND_MAKE_MEM_UNDEFINED(&finv, sizeof(finv));
        poly_basemul(&h, &g, &finv);
        VALGRIND_MAKE_MEM_DEFINED(&h, sizeof(h));
        return (h.coeffs[0] == 12345 && h.coeffs[1] == -12345) ? 1 : 0;
    }

    if (kem_keygen(pk, &pklen, sk, &sklen) != 0) return 2;
    if (strcmp(mode, "dec_ct0") == 0) {
        memset(ct, 0, sizeof(ct));
        ctlen = sizeof(ct);
        VALGRIND_MAKE_MEM_UNDEFINED(sk, sizeof(sk));
        int rc = kem_dec(sk, sklen, ct, ctlen, ss, &sslen);
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
        VALGRIND_MAKE_MEM_DEFINED(ss, sizeof(ss));
        return (rc == 99) ? 1 : 0;
    }
    /* clean control */
    if (kem_enc(pk, pklen, ss, &sslen, ct, &ctlen) != 0) return 2;
    int rc = kem_dec(sk, sklen, ct, ctlen, ss, &sslen);
    return (rc == 0) ? 0 : 2;
}
EOF

# 4. Build unmodified 2592, patched 2592, and control 1296 in parallel
c_files="KEM_AlgorithmInstance.c auxfunc.c drng.c poly.c ntt.c symmetric.c avx2.c ntt_asm_consts.c"
s_files_rest="asm/ntt_full.s asm/invntt_full.s asm/baseinv_full.s asm/baseadd_full.s"

build_target() {
    dir=$1
    bm_s=$2
    extra=$3
    drv=$4
    out=$5
    set --
    for f in $c_files $s_files_rest; do set -- "$@" "$dir/$f"; done
    # shellcheck disable=SC2086
    gcc -O2 -mavx2 -mno-avx512f -w $extra -I"$dir" "$drv" "$@" "$bm_s" -o "$out"
}

build_target "$OPT2592" "$OPT2592/asm/basemul_full.s" "-DOAEP2592_ASM_NTT -DTAG=\"2592-UNMOD\" -Wl,--wrap=poly_basemul_asm" "$tmp/live_driver.c" "$tmp/live_2592_unmod" &
p1=$!
build_target "$OPT2592" "$tmp/basemul_full_patched.s" "-DOAEP2592_ASM_NTT -DTAG=\"2592-PATCHED\" -Wl,--wrap=poly_basemul_asm" "$tmp/live_driver.c" "$tmp/live_2592_patch" &
p2=$!
build_target "$OPT2592" "$OPT2592/asm/basemul_full.s" "-DOAEP2592_ASM_NTT" "$tmp/vg_driver.c" "$tmp/vg_2592_unmod" &
p3=$!
build_target "$OPT2592" "$tmp/basemul_full_patched.s" "-DOAEP2592_ASM_NTT" "$tmp/vg_driver.c" "$tmp/vg_2592_patch" &
p4=$!
build_target "$OPT1296" "$OPT1296/asm/basemul_full.s" "" "$tmp/vg_driver.c" "$tmp/vg_1296_ctrl" &
p5=$!

wait "$p1" || bad "build live_2592_unmod failed"
wait "$p2" || bad "build live_2592_patch failed"
wait "$p3" || bad "build vg_2592_unmod failed"
wait "$p4" || bad "build vg_2592_patch failed"
wait "$p5" || bad "build vg_1296_ctrl failed"

# 5. Disassembly verification via objdump -d
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp/vg_2592_unmod" "$tmp/vg_2592_patch" "$tmp/vg_1296_ctrl" "$tmp/jne_pcs" << 'PY' || bad "disassembly check failed"
import pathlib, re, subprocess, sys

def inspect(bin_path):
    out = subprocess.check_output(["objdump", "-d", "--disassemble=poly_basemul_asm", bin_path], text=True)
    lines = out.splitlines()
    pcs = []
    for i in range(len(lines) - 1):
        if "\tvptest " in lines[i] and re.search(r"\t(?:jne|jnz)\s", lines[i + 1]):
            m = re.match(r"\s*([0-9a-fA-F]+):", lines[i + 1])
            assert m, f"could not parse PC from {lines[i + 1]}"
            pcs.append(int(m.group(1), 16))
    return pcs

u_pcs = inspect(sys.argv[1])
p_pcs = inspect(sys.argv[2])
c_pcs = inspect(sys.argv[3])
print(f"objdump(poly_basemul_asm): 2592-UNMOD={len(u_pcs)} vptest+jne secret branches ({', '.join(hex(x) for x in u_pcs)}); 2592-PATCHED={len(p_pcs)}; 1296-CTRL={len(c_pcs)}")
assert len(u_pcs) == 4, f"expected 4 vptest+jne branches in 2592-UNMOD, got {len(u_pcs)}"
assert len(p_pcs) == 0, f"expected 0 vptest+jne branches in 2592-PATCHED, got {len(p_pcs)}"
assert len(c_pcs) == 0, f"expected 0 vptest+jne branches in 1296-CTRL, got {len(c_pcs)}"
pathlib.Path(sys.argv[4]).write_text(" ".join(hex(x) for x in u_pcs), encoding="utf-8")
PY
jne_pcs=$(cat "$tmp/jne_pcs")

# 6. Live runtime observation (100 honest keygen/enc/dec + ct=0) and KAT equivalence
live_u=$("$tmp/live_2592_unmod" 100) || bad "live_2592_unmod failed"
live_p=$("$tmp/live_2592_patch" 100) || bad "live_2592_patch failed"
printf '%s\n%s\n' "$live_u" "$live_p"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$live_u" "$live_p" << 'PY' || bad "live check assertions failed"
import re, sys
u, p = sys.argv[1], sys.argv[2]
mu = re.search(r"kg_oob_blocks=(\d+)/(\d+) \(([0-9.]+)%, min=(\d+) max=(\d+) a_oob=(\d+) b_c01_oob=(\d+) b_c2_oob=(\d+)\) enc_s_oob=(\d+) dec_honest_oob=(\d+)/(\d+) dec_ct0_oob=(\d+)/(\d+) digest=([0-9a-f]+)", u)
mp = re.search(r"digest=([0-9a-f]+)", p)
assert mu and mp, "unexpected LIVE output format"
kg_slow, kg_tot = int(mu.group(1)), int(mu.group(2))
min_s, max_s = int(mu.group(4)), int(mu.group(5))
a_oob, b01_oob, b2_oob = int(mu.group(6)), int(mu.group(7)), int(mu.group(8))
enc_s_slow = int(mu.group(9))
dh_slow, dh_tot = int(mu.group(10)), int(mu.group(11))
dz_slow, dz_tot = int(mu.group(12)), int(mu.group(13))
du, dp = mu.group(14), mp.group(1)

assert 0 < min_s < max_s < 108, f"expected variable keygen slow blocks in (0,108), got min={min_s} max={max_s}"
pct = 100.0 * kg_slow / kg_tot
assert 12.0 < pct < 28.0, f"expected ~20% keygen slow blocks, got {pct:.2f}%"
assert a_oob == 0 and b01_oob == 0 and b2_oob > 0, f"expected OOB solely in finv c2, got a={a_oob} c01={b01_oob} c2={b2_oob}"
assert enc_s_slow == 0, f"expected 0 slow blocks from p_s in kem_enc, got {enc_s_slow}"
assert dh_slow == dh_tot and dz_slow == dz_tot, f"expected 100% slow in kem_dec, got honest={dh_slow}/{dh_tot} ct0={dz_slow}/{dz_tot}"
assert du == dp, f"patched 2592 digest {dp} != unmodified {du}"
PY

# 7. Valgrind Memcheck taint verification (if valgrind is installed)
if command -v valgrind >/dev/null 2>&1; then
    run_vg() {
        bin=$1
        mode=$2
        log=$3
        valgrind --tool=memcheck --error-limit=no --track-origins=no --log-file="$log" "$bin" "$mode" >/dev/null
    }
    run_vg "$tmp/vg_2592_unmod" clean          "$tmp/vg_u_clean.log" &
    vp1=$!
    run_vg "$tmp/vg_2592_unmod" dec_ct0        "$tmp/vg_u_dec0.log"  &
    vp2=$!
    run_vg "$tmp/vg_2592_unmod" keygen_basemul "$tmp/vg_u_kg.log"    &
    vp3=$!
    run_vg "$tmp/vg_2592_patch" dec_ct0        "$tmp/vg_p_dec0.log"  &
    vp4=$!
    run_vg "$tmp/vg_2592_patch" keygen_basemul "$tmp/vg_p_kg.log"    &
    vp5=$!
    run_vg "$tmp/vg_1296_ctrl"  dec_ct0        "$tmp/vg_c_dec0.log"  &
    vp6=$!
    run_vg "$tmp/vg_1296_ctrl"  keygen_basemul "$tmp/vg_c_kg.log"    &
    vp7=$!
    wait "$vp1" "$vp2" "$vp3" "$vp4" "$vp5" "$vp6" "$vp7" || bad "valgrind run failed"

    PYTHONDONTWRITEBYTECODE=1 python3 -B - \
        "$jne_pcs" \
        "$tmp/vg_u_clean.log" "$tmp/vg_u_dec0.log" "$tmp/vg_u_kg.log" \
        "$tmp/vg_p_dec0.log" "$tmp/vg_p_kg.log" \
        "$tmp/vg_c_dec0.log" "$tmp/vg_c_kg.log" << 'PY' || bad "valgrind assertions failed"
import pathlib, re, sys

expected_jne = sorted(int(x, 16) for x in sys.argv[1].split())

def parse_vg(path):
    txt = pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"no ERROR SUMMARY in {path}"
    errs, ctxs = int(m.group(1)), int(m.group(2))
    pcs = sorted(int(x, 16) for x in re.findall(
        r"Conditional jump or move depends on uninitialised value\(s\)\n==\d+==\s+at (0x[0-9A-Fa-f]+):",
        txt,
    ))
    return errs, ctxs, pcs

def matches_jne_sites(pcs):
    if len(pcs) != len(expected_jne):
        return False
    slide = pcs[0] - expected_jne[0]
    return (slide & 0xfff) == 0 and all((p - e) == slide for p, e in zip(pcs, expected_jne))

u_clean = parse_vg(sys.argv[2])
u_dec0  = parse_vg(sys.argv[3])
u_kg    = parse_vg(sys.argv[4])
p_dec0  = parse_vg(sys.argv[5])
p_kg    = parse_vg(sys.argv[6])
c_dec0  = parse_vg(sys.argv[7])
c_kg    = parse_vg(sys.argv[8])

dec0_ok = matches_jne_sites(u_dec0[2])
kg_ok   = matches_jne_sites(u_kg[2])
print(
    f"valgrind: 2592-UNMOD clean={u_clean[0]} dec_ct0={u_dec0[0]} ({u_dec0[1]} ctxs, exact_4_jne={dec0_ok}) "
    f"keygen_basemul={u_kg[0]} ({u_kg[1]} ctxs, exact_4_jne={kg_ok}); "
    f"2592-PATCHED dec_ct0={p_dec0[0]} keygen_basemul={p_kg[0]}; "
    f"1296-CTRL dec_ct0={c_dec0[0]} keygen_basemul={c_kg[0]}"
)
assert u_clean[0] == 0, f"2592-UNMOD clean had {u_clean[0]} errors"
assert u_dec0[0] == 216 and u_dec0[1] == 4 and dec0_ok, f"unexpected 2592-UNMOD dec_ct0: {u_dec0}"
assert u_kg[0] == 108 and u_kg[1] == 4 and kg_ok, f"unexpected 2592-UNMOD keygen_basemul: {u_kg}"
assert p_dec0[0] == 0 and p_kg[0] == 0, f"2592-PATCHED had errors: dec0={p_dec0}, kg={p_kg}"
assert c_dec0[0] == 0 and c_kg[0] == 0, f"1296-CTRL had errors: dec0={c_dec0}, kg={c_kg}"
PY
else
    echo "note: valgrind unavailable; skipped Memcheck taint step"
fi

echo "CONFIRMED $ID: Optimized OAEP-NTRU-2592 poly_basemul_asm branches on secret polynomial ranges via ACCUM_OUT_OF_CENTER (active on ~20% of honest kem_keygen blocks from uncentered finv c2, 108/216 Valgrind errors vs 0 in patched 2592 and 1296 controls, byte-identical KATs)"
exit 0
