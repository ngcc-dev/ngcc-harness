#!/bin/sh
# kem-17-13 (HEP-QC): code_encode_matrix() in common/code.c:93-111 branches on
# each secret message byte (while (x)), runs __builtin_ctz (tzcnt), and indexes
# 2,216-24,648-byte (2.16-24.07 KiB) rows of G_mask[row] only for set bits of
# secret m (in kem_enc) and decrypted m_prime (in kem_dec FO re-encryption prior
# to ciphertext comparison).
#
# Checks:
#   A. Source and parameter verification across all four parameter sets
#      (hep-qc-1/3/5/7) and byte-identity of ref and x86_64 wrappers.
#   B. Disassembly (objdump) on representative hep-qc-1 under $CC for unmodified
#      code_encode_matrix at -O2/-O3 (ref) and -O3 (x86_64) vs a 10-line
#      branchless masked full-row patch (ref -O3).
#   C. Valgrind Memcheck taint analysis on representative hep-qc-1 (ref, $CC
#      -O2 -g, HW=64): 0 untainted control errors vs tainted code.c:101,105/106
#      errors, dropping to 0 on the branchless masked patch (plus bit-for-bit
#      output equivalence across 4 message patterns).
#   D. Local timing verification on representative hep-qc-1 (ref, $CC): 8,000-
#      iter standalone code_encode_matrix (HW=0 vs HW=64 vs HW=128) and 150
#      interleaved pairs of full unmodified hep_qc_pke_encrypt (HW=0 vs HW=128)
#      at -O2 and shipped -O3 vs patched -O3 control.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-17-13
CC=${CC:-gcc}

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
for tool in cmp grep awk sed objdump valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
printf '#include <valgrind/memcheck.h>\n' | "$CC" -E -x c - >/dev/null 2>&1 ||
    { printf 'SKIP %s: <valgrind/memcheck.h> unavailable\n' "$ID"; exit 77; }

IMPL="$ROOT/kem-17/Implementations/Implementations"
[ -f "$IMPL/common/code.c" ] || bad "HEP-QC sources not found under $ROOT"

if [ -f "$ROOT/kem-17/Implementations/Lib/auxfunc/auxfunc.c" ] &&
   [ -f "$ROOT/kem-17/Implementations/Lib/drng/drng.c" ]; then
    AUX_DIR="$ROOT/kem-17/Implementations/Lib/auxfunc"
    DRNG_DIR="$ROOT/kem-17/Implementations/Lib/drng"
elif [ -f "$ROOT/api/auxfunc.c" ] && [ -f "$ROOT/api/drng.c" ]; then
    AUX_DIR="$ROOT/api"
    DRNG_DIR="$ROOT/api"
else
    bad "auxfunc.c/drng.c not found under kem-17/Implementations/Lib/ or api/"
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem17_13.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- A. Source and parameter verification across all 4 sets and both trees ---
tr -d '\r' <"$IMPL/common/code.c" | awk '
    NR == 93  && /void code_encode_matrix\(/ { ok1 = 1 }
    NR == 101 && /while \(x\)/ { ok2 = 1 }
    NR == 102 && /__builtin_ctz\(\(unsigned\)x\)/ { ok3 = 1 }
    NR == 103 && /size_t row = byte \* 8 \+ bit;/ { ok4 = 1 }
    NR == 106 && /em\[w\] \^= G_mask\[row\]\[w\];/ { ok5 = 1 }
    NR == 109 && /x &= \(uint8_t\)\(x - 1\);/ { ok6 = 1 }
    NR == 201 && /void msg_matrix_mul\(/ { ok7 = 1 }
    END { exit (ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) ? 0 : 1 }
' || bad "common/code.c:93-111,201 differs from archive"

tr -d '\r' <"$IMPL/ref/PKE_HEP_QC.c" | awk '
    NR == 138 && /code_encode_matrix\(c_pke->v, m, G_mask\);/ { ok1 = 1 }
    NR == 220 && /msg_matrix_mul\(m, mt, t_inverse\);/ { ok2 = 1 }
    END { exit (ok1 && ok2) ? 0 : 1 }
' || bad "ref/PKE_HEP_QC.c:138,220 differs from archive"

tr -d '\r' <"$IMPL/ref/KEM_HEP_QC.c" | awk '
    NR == 132 && /hep_qc_pke_encrypt\(&c_kem_t\.c_pke, pk, \(uint64_t \*\)m, theta\);/ { ok1 = 1 }
    NR == 202 && /hep_qc_pke_encrypt\(&c_kem_prime_t\.c_pke, ek_pke, \(uint64_t \*\)m_prime, theta_prime\);/ { ok2 = 1 }
    NR >= 207 && NR <= 209 && /vect_compare\(/ { ok3 = 1 }
    END { exit (ok1 && ok2 && ok3) ? 0 : 1 }
' || bad "ref/KEM_HEP_QC.c:132,202,207-209 differs from archive"

cmp -s "$IMPL/ref/PKE_HEP_QC.c" "$IMPL/x86_64/PKE_HEP_QC.c" ||
    bad "ref and x86_64 PKE_HEP_QC.c differ"
cmp -s "$IMPL/ref/KEM_HEP_QC.c" "$IMPL/x86_64/KEM_HEP_QC.c" ||
    bad "ref and x86_64 KEM_HEP_QC.c differ"

for spec in 1:128:17669:2216 3:192:35851:4488 5:256:57637:7208 7:512:197123:24648; do
    lvl=${spec%%:*}; rest=${spec#*:}
    mbit=${rest%%:*}; rest=${rest#*:}
    pn=${rest%%:*}; rbytes=${rest#*:}
    rp="$IMPL/ref/hep-qc-$lvl/parameters.h"
    xp="$IMPL/x86_64/hep-qc-$lvl/parameters.h"
    cmp -s "$rp" "$xp" || bad "ref and x86_64 hep-qc-$lvl/parameters.h differ"
    grep -Eq "#define[[:space:]]+MSG_BIT[[:space:]]+${mbit}\b" "$rp" ||
        bad "hep-qc-$lvl MSG_BIT != $mbit"
    grep -Eq "#define[[:space:]]+PARAM_N[[:space:]]+${pn}\b" "$rp" ||
        bad "hep-qc-$lvl PARAM_N != $pn"
    calc_bytes=$(awk -v n="$pn" 'BEGIN { print int((n + 63) / 64) * 8 }')
    [ "$calc_bytes" = "$rbytes" ] || bad "hep-qc-$lvl row bytes mismatch"
done
printf 'A. source: verified common/code.c:93-111,201, PKE_HEP_QC.c:138,220, KEM_HEP_QC.c:132,202,207-209, and byte-identical ref/x86_64 trees across hep-qc-{1,3,5,7} (G_mask rows 2,216-24,648 B / 2.16-24.07 KiB)\n'

# Create local patched copy replacing ONLY code_encode_matrix() with a branchless masked scan.
tr -d '\r' <"$IMPL/common/code.c" | awk '
    /^void code_encode_matrix\(/ {
        in_fn = 1
        print "void code_encode_matrix(uint64_t *em, const uint64_t *m, uint64_t G_mask[MSG_BIT][VEC_N_SIZE_64]) {"
        print "    memset(em, 0, VEC_N_SIZE_64 * sizeof(uint64_t));"
        print "    const uint8_t *msg_bytes = (const uint8_t *)m;"
        print "    for (size_t row = 0; row < MSG_BIT; ++row) {"
        print "        uint64_t bit = (uint64_t)((msg_bytes[row >> 3] >> (row & 7u)) & 1u);"
        print "        uint64_t mask = (uint64_t)0 - bit;"
        print "        __asm__ volatile(\"\" : \"+r\"(mask));"
        print "        for (size_t w = 0; w < VEC_N_SIZE_64; ++w) {"
        print "            em[w] ^= G_mask[row][w] & mask;"
        print "        }"
        print "    }"
        print "}"
        next
    }
    in_fn && /^}/ { in_fn = 0; next }
    !in_fn { print }
' >"$tmp/code_patched.c"

INC_REF="-I$IMPL/common -I$IMPL/common/hep-qc-1 -I$IMPL/ref -I$IMPL/ref/hep-qc-1 -I$AUX_DIR -I$DRNG_DIR"
INC_X86="-I$IMPL/common -I$IMPL/common/hep-qc-1 -I$IMPL/x86_64 -I$IMPL/x86_64/hep-qc-1 -I$AUX_DIR -I$DRNG_DIR"

# --- B. Disassembly (objdump) check ---
check_disasm_vuln() {
    label="$1"; flags="$2"; inc="$3"
    "$CC" -std=c99 $flags -w $inc -c "$IMPL/common/code.c" -o "$tmp/code_${label}.o" ||
        bad "compile code.c ($label) failed"
    objdump -d "$tmp/code_${label}.o" | awk '/<code_encode_matrix>:/,/^$/' >"$tmp/dis_${label}.txt"
    grep -Eq '\b(tzcnt|bsf)[lq]?\b' "$tmp/dis_${label}.txt" ||
        { cat "$tmp/dis_${label}.txt"; bad "$label code_encode_matrix missing tzcnt/bsf"; }
    grep -Eq '\b(je|jne|jz|jnz)\b' "$tmp/dis_${label}.txt" ||
        { cat "$tmp/dis_${label}.txt"; bad "$label code_encode_matrix missing conditional branch"; }
    grep -Eq 'imul.*0x8a8' "$tmp/dis_${label}.txt" ||
        { cat "$tmp/dis_${label}.txt"; bad "$label code_encode_matrix missing imul 0x8a8 (2216 B) row stride"; }
}

check_disasm_vuln ref_o2 "-O2 -DHEP_QC_ARCH_REF=1" "$INC_REF"
check_disasm_vuln ref_o3 "-O3 -DHEP_QC_ARCH_REF=1" "$INC_REF"
check_disasm_vuln x86_o3 "-O3 -DHEP_QC_ARCH_X86_64=1" "$INC_X86"

"$CC" -std=c99 -O3 -DHEP_QC_ARCH_REF=1 -w $INC_REF -c "$tmp/code_patched.c" -o "$tmp/code_patch_o3.o" ||
    bad "compile code_patched.c failed"
objdump -d "$tmp/code_patch_o3.o" | awk '/<code_encode_matrix>:/,/^$/' >"$tmp/dis_patch_o3.txt"
if grep -Eq '\b(tzcnt|bsf)[lq]?\b' "$tmp/dis_patch_o3.txt"; then
    cat "$tmp/dis_patch_o3.txt"
    bad "patched code_encode_matrix unexpectedly contains tzcnt/bsf"
fi
printf 'B. objdump (hep-qc-1, %s): unmodified ref -O2, ref -O3, and x86_64 -O3 emit conditional branch + tzcnt/bsf + imul 0x8a8 row stride; patched ref -O3 has 0 tzcnt/bsf\n' "$CC"

# --- C. Valgrind Memcheck taint analysis on hep-qc-1 (-O2 -g) ---
cat >"$tmp/vg_driver.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "code.h"
#include "parameters.h"

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];
    uint64_t (*G_mask)[VEC_N_SIZE_64] = calloc(MSG_BIT, sizeof(*G_mask));
    uint64_t em[VEC_N_SIZE_64] = {0};
    uint64_t m[CEIL_DIVIDE(PARAM_K, 8)] = {0};
    if (!G_mask) return 2;

    for (size_t r = 0; r < MSG_BIT; ++r) {
        for (size_t w = 0; w < VEC_N_SIZE_64; ++w) {
            G_mask[r][w] = ((uint64_t)(r + 1) * 0x9e3779b97f4a7c15ULL) ^
                           ((uint64_t)(w + 1) * 0xbf58476d1ce4e5b9ULL);
        }
    }

    if (strcmp(mode, "equiv") == 0) {
        static const uint8_t patterns[4] = {0x00, 0x55, 0xff, 0xa3};
        uint64_t acc = 0;
        for (size_t p = 0; p < 4; ++p) {
            uint8_t *mb = (uint8_t *)m;
            for (size_t i = 0; i < PARAM_K; ++i) {
                mb[i] = (uint8_t)(patterns[p] ^ (p == 3 ? (uint8_t)(i * 17) : 0));
            }
            code_encode_matrix(em, m, G_mask);
            for (size_t w = 0; w < VEC_N_SIZE_64; ++w) {
                acc = (acc * 1315423911ULL) ^ em[w];
            }
        }
        printf("%016llx\n", (unsigned long long)acc);
        free(G_mask);
        return 0;
    }

    /* Deterministic HW=64 message (0x55 across all 16 bytes). */
    memset(m, 0x55, PARAM_K);
    if (strcmp(mode, "taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(m, PARAM_K);
    } else if (strcmp(mode, "clean") != 0) {
        free(G_mask);
        return 2;
    }

    code_encode_matrix(em, m, G_mask);

    VALGRIND_MAKE_MEM_DEFINED(m, PARAM_K);
    VALGRIND_MAKE_MEM_DEFINED(em, sizeof(em));
    volatile uint64_t sink = em[0] ^ em[VEC_N_SIZE_64 - 1];
    (void)sink;
    free(G_mask);
    return 0;
}
EOF

COMMON_NO_CODE="
    $IMPL/common/crypto_memset.c
    $IMPL/common/fft.c
    $IMPL/common/gf.c
    $IMPL/common/gf2x.c
    $IMPL/common/parsing.c
    $IMPL/common/reed_muller.c
    $IMPL/common/reed_solomon.c
    $IMPL/common/symmetric.c
    $IMPL/common/vector.c
    $AUX_DIR/auxfunc.c
    $DRNG_DIR/drng.c
"

"$CC" -std=c99 -O2 -g -w -DHEP_QC_ARCH_REF=1 $INC_REF \
    "$tmp/vg_driver.c" "$IMPL/common/code.c" $COMMON_NO_CODE -o "$tmp/vg_vuln" ||
    bad "vg_vuln build failed"
"$CC" -std=c99 -O2 -g -w -DHEP_QC_ARCH_REF=1 $INC_REF \
    "$tmp/vg_driver.c" "$tmp/code_patched.c" $COMMON_NO_CODE -o "$tmp/vg_patch" ||
    bad "vg_patch build failed"

h_vuln=$("$tmp/vg_vuln" equiv)
h_patch=$("$tmp/vg_patch" equiv)
[ "$h_vuln" = "$h_patch" ] || bad "patched code_encode_matrix output mismatch ($h_vuln != $h_patch)"

vg_err_count() {
    sed -n 's/.*ERROR SUMMARY: \([0-9][0-9]*\) errors.*/\1/p' "$1" | head -n 1
}
vg_ctx_count() {
    sed -n 's/.*ERROR SUMMARY: [0-9][0-9]* errors from \([0-9][0-9]*\) contexts.*/\1/p' "$1" | head -n 1
}

valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_vuln" clean >/dev/null 2>"$tmp/vg_clean.log"
e_clean=$(vg_err_count "$tmp/vg_clean.log")
[ "$e_clean" = "0" ] || { cat "$tmp/vg_clean.log"; bad "untainted control had $e_clean Valgrind errors"; }

valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_vuln" taint >/dev/null 2>"$tmp/vg_taint.log"
e_taint=$(vg_err_count "$tmp/vg_taint.log")
c_taint=$(vg_ctx_count "$tmp/vg_taint.log")
[ -n "$e_taint" ] && [ "$e_taint" -ge 1000 ] ||
    { cat "$tmp/vg_taint.log"; bad "tainted code_encode_matrix reported too few Valgrind errors ($e_taint)"; }
grep -q 'code\.c:101' "$tmp/vg_taint.log" &&
    grep -Eq 'code\.c:(105|106)' "$tmp/vg_taint.log" &&
    grep -q 'Conditional jump or move depends on uninitialised' "$tmp/vg_taint.log" &&
    grep -q 'Use of uninitialised value of size 8' "$tmp/vg_taint.log" ||
    { cat "$tmp/vg_taint.log"; bad "Valgrind taint log missing expected code.c:101 and :105/:106 sites"; }

valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_patch" taint >/dev/null 2>"$tmp/vg_patch.log"
e_patch=$(vg_err_count "$tmp/vg_patch.log")
[ "$e_patch" = "0" ] || { cat "$tmp/vg_patch.log"; bad "patched code_encode_matrix had $e_patch Valgrind errors"; }

printf 'C. valgrind Memcheck (hep-qc-1 -O2, HW=64): untainted=%s errors; tainted=%s errors (%s contexts, code.c:101,105/106); patched=%s errors (output hash %s matches)\n' \
    "$e_clean" "$e_taint" "$c_taint" "$e_patch" "$h_vuln"

# --- D. Timing verification: standalone code_encode_matrix & full hep_qc_pke_encrypt ---
cat >"$tmp/bench.c" <<'EOF'
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "PKE_HEP_QC.h"
#include "code.h"
#include "parameters.h"
#include "parsing.h"

static inline uint64_t rdtsc_begin(void) {
#if defined(__x86_64__) || defined(_M_X64)
    unsigned hi, lo;
    __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static inline uint64_t rdtsc_end(void) {
#if defined(__x86_64__) || defined(_M_X64)
    unsigned hi, lo, aux;
    __asm__ volatile("rdtscp\n\tlfence" : "=a"(lo), "=d"(hi), "=c"(aux) :: "memory");
    return ((uint64_t)hi << 32) | lo;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int cmp_i64(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static double bench_standalone(uint64_t G_mask[MSG_BIT][VEC_N_SIZE_64], uint8_t pat, int iters) {
    uint64_t m[CEIL_DIVIDE(PARAM_K, 8)] = {0};
    uint64_t em[VEC_N_SIZE_64] = {0};
    memset(m, pat, PARAM_K);
    for (int i = 0; i < 200; ++i) {
        code_encode_matrix(em, m, G_mask);
        __asm__ volatile("" :: "r"(em) : "memory");
    }
    double t0 = now_sec();
    for (int i = 0; i < iters; ++i) {
        code_encode_matrix(em, m, G_mask);
        __asm__ volatile("" :: "r"(em), "r"(m) : "memory");
    }
    double t1 = now_sec();
    return (t1 - t0) * 1e6 / (double)iters;
}

int main(int argc, char **argv) {
    const char *label = (argc > 1) ? argv[1] : "run";
    const char *keyfile = (argc > 2) ? argv[2] : NULL;
    const int iters = 8000;
    const int pairs = 150;

    uint8_t *ek = calloc(PUBLIC_KEY_BYTES, 1);
    uint8_t dk[SEED_BYTES] = {0};
    uint8_t seed[SEED_BYTES];
    uint8_t theta[SEED_BYTES];
    uint64_t (*G_mask)[VEC_N_SIZE_64] = calloc(MSG_BIT, sizeof(*G_mask));
    if (!ek || !G_mask) return 2;

    for (size_t i = 0; i < SEED_BYTES; ++i) {
        seed[i] = (uint8_t)(0x11 + i * 7);
        theta[i] = (uint8_t)(0x5A ^ (i * 13));
    }
    int loaded = 0;
    if (keyfile) {
        FILE *f = fopen(keyfile, "rb");
        if (f) {
            if (fread(ek, 1, PUBLIC_KEY_BYTES, f) == PUBLIC_KEY_BYTES &&
                fread(dk, 1, SEED_BYTES, f) == SEED_BYTES) {
                loaded = 1;
            }
            fclose(f);
        }
    }
    if (!loaded) {
        hep_qc_pke_keygen(ek, dk, seed);
        if (keyfile) {
            FILE *f = fopen(keyfile, "wb");
            if (f) {
                (void)fwrite(ek, 1, PUBLIC_KEY_BYTES, f);
                (void)fwrite(dk, 1, SEED_BYTES, f);
                fclose(f);
            }
        }
    }

    uint64_t h[VEC_N_SIZE_64] = {0}, s[VEC_N_SIZE_64] = {0};
    hep_qc_ek_pke_from_string_all(h, s, G_mask, ek);

    /* Functional round-trip sanity check for HW=0, HW=64, HW=128. */
    static const uint8_t pats[3] = {0x00, 0x55, 0xff};
    uint64_t ct_hash = 0;
    for (int k = 0; k < 3; ++k) {
        uint64_t m[CEIL_DIVIDE(PARAM_K, 8)] = {0}, m_dec[CEIL_DIVIDE(PARAM_K, 8)] = {0};
        ciphertext_pke_t ct;
        memset(&ct, 0, sizeof(ct));
        memset(m, pats[k], PARAM_K);
        hep_qc_pke_encrypt(&ct, ek, m, theta);
        hep_qc_pke_decrypt(m_dec, dk, &ct);
        if (memcmp(m, m_dec, PARAM_K) != 0) {
            fprintf(stderr, "round-trip failed for pat 0x%02x\n", pats[k]);
            return 3;
        }
        for (size_t w = 0; w < VEC_N1N2_SIZE_64; ++w) {
            ct_hash = (ct_hash * 1315423911ULL) ^ ct.v[w];
        }
    }

    double us0 = bench_standalone(G_mask, 0x00, iters);
    double us64 = bench_standalone(G_mask, 0x55, iters);
    double us128 = bench_standalone(G_mask, 0xff, iters);
    double ratio = (us0 > 0.0) ? (us128 / us0) : 0.0;

    uint64_t m0[CEIL_DIVIDE(PARAM_K, 8)] = {0};
    uint64_t m1[CEIL_DIVIDE(PARAM_K, 8)] = {0};
    memset(m0, 0x00, PARAM_K);
    memset(m1, 0xff, PARAM_K);
    ciphertext_pke_t ct0, ct1;

    /* Warm up PKE encrypt path. */
    for (int i = 0; i < 6; ++i) {
        hep_qc_pke_encrypt(&ct0, ek, m0, theta);
        hep_qc_pke_encrypt(&ct1, ek, m1, theta);
    }

    int64_t deltas[150];
    uint64_t base_c[150];
    int wins = 0;
    for (int i = 0; i < pairs; ++i) {
        uint64_t c0, c1, t0, t1;
        if ((i & 1) == 0) {
            t0 = rdtsc_begin();
            hep_qc_pke_encrypt(&ct0, ek, m0, theta);
            t1 = rdtsc_end();
            c0 = t1 - t0;

            t0 = rdtsc_begin();
            hep_qc_pke_encrypt(&ct1, ek, m1, theta);
            t1 = rdtsc_end();
            c1 = t1 - t0;
        } else {
            t0 = rdtsc_begin();
            hep_qc_pke_encrypt(&ct1, ek, m1, theta);
            t1 = rdtsc_end();
            c1 = t1 - t0;

            t0 = rdtsc_begin();
            hep_qc_pke_encrypt(&ct0, ek, m0, theta);
            t1 = rdtsc_end();
            c0 = t1 - t0;
        }
        __asm__ volatile("" :: "r"(&ct0), "r"(&ct1) : "memory");
        base_c[i] = c0;
        deltas[i] = (int64_t)c1 - (int64_t)c0;
        if (c1 > c0) wins++;
    }

    qsort(deltas, (size_t)pairs, sizeof(deltas[0]), cmp_i64);
    qsort(base_c, (size_t)pairs, sizeof(base_c[0]), cmp_u64);
    int64_t med_delta = deltas[pairs / 2];
    uint64_t med_base = base_c[pairs / 2];
    double pct = (med_base > 0) ? (100.0 * (double)med_delta / (double)med_base) : 0.0;
    double win_pct = 100.0 * (double)wins / (double)pairs;

    printf("TIMING label=%s ct_hash=%016llx us0=%.4f us64=%.4f us128=%.4f ratio=%.2f med_base=%llu med_delta=%+lld pct=%+.3f wins=%d/%d win_pct=%.1f\n",
           label, (unsigned long long)ct_hash, us0, us64, us128, ratio,
           (unsigned long long)med_base, (long long)med_delta, pct, wins, pairs, win_pct);

    free(G_mask);
    free(ek);
    return 0;
}
EOF

"$CC" -std=c99 -O2 -w -DHEP_QC_ARCH_REF=1 $INC_REF \
    "$tmp/bench.c" "$IMPL/ref/PKE_HEP_QC.c" "$IMPL/common/code.c" $COMMON_NO_CODE \
    -o "$tmp/bench_vuln_o2" &
bp1=$!
"$CC" -std=c99 -O3 -w -DHEP_QC_ARCH_REF=1 $INC_REF \
    "$tmp/bench.c" "$IMPL/ref/PKE_HEP_QC.c" "$IMPL/common/code.c" $COMMON_NO_CODE \
    -o "$tmp/bench_vuln_o3" &
bp2=$!
"$CC" -std=c99 -O3 -w -DHEP_QC_ARCH_REF=1 $INC_REF \
    "$tmp/bench.c" "$IMPL/ref/PKE_HEP_QC.c" "$tmp/code_patched.c" $COMMON_NO_CODE \
    -o "$tmp/bench_patch_o3" &
bp3=$!
wait "$bp1" || bad "bench_vuln_o2 build failed"
wait "$bp2" || bad "bench_vuln_o3 build failed"
wait "$bp3" || bad "bench_patch_o3 build failed"

out_o3=$("$tmp/bench_vuln_o3" ref_o3 "$tmp/pke_key.bin")
out_o2=$("$tmp/bench_vuln_o2" ref_o2 "$tmp/pke_key.bin")
out_p3=$("$tmp/bench_patch_o3" patch_o3 "$tmp/pke_key.bin")

printf 'D. %s\n' "$out_o2"
printf 'D. %s\n' "$out_o3"
printf 'D. %s\n' "$out_p3"

get_f() { printf '%s\n' "$1" | sed -n "s/.* $2=\([^ ]*\).*/\1/p"; }

ct_o3=$(get_f "$out_o3" ct_hash)
ct_p3=$(get_f "$out_p3" ct_hash)
[ "$ct_o3" = "$ct_p3" ] || bad "patched PKE ciphertext hash mismatch ($ct_o3 != $ct_p3)"

awk -v r2="$(get_f "$out_o2" ratio)" \
    -v r3="$(get_f "$out_o3" ratio)" \
    -v rp="$(get_f "$out_p3" ratio)" \
    -v u0_3="$(get_f "$out_o3" us0)" \
    -v u64_3="$(get_f "$out_o3" us64)" \
    -v u128_3="$(get_f "$out_o3" us128)" \
    -v d2="$(get_f "$out_o2" med_delta)" \
    -v w2="$(get_f "$out_o2" win_pct)" \
    -v d3="$(get_f "$out_o3" med_delta)" \
    -v w3="$(get_f "$out_o3" win_pct)" \
    -v dp="$(get_f "$out_p3" med_delta)" \
    -v wp="$(get_f "$out_p3" win_pct)" '
BEGIN {
    if (r2 < 20.0) { print "standalone -O2 ratio too small: " r2 > "/dev/stderr"; exit 1 }
    if (r3 < 20.0) { print "standalone -O3 ratio too small: " r3 > "/dev/stderr"; exit 1 }
    if (!(u0_3 < u64_3 && u64_3 < u128_3)) { print "standalone -O3 not monotonic in HW" > "/dev/stderr"; exit 1 }
    if (rp < 0.75 || rp > 1.35) { print "patched standalone -O3 ratio not flat: " rp > "/dev/stderr"; exit 1 }
    if (d2 <= 0 || w2 < 60.0) { print "full PKE -O2 timing signal not confirmed: delta=" d2 " win_pct=" w2 > "/dev/stderr"; exit 1 }
    if (d3 <= 0 || w3 < 60.0) { print "full PKE -O3 timing signal not confirmed: delta=" d3 " win_pct=" w3 > "/dev/stderr"; exit 1 }
    adp = (dp < 0) ? -dp : dp
    if (adp >= d3 / 3.0 || wp < 25.0 || wp > 75.0) {
        print "patched PKE -O3 control did not flatten delta: dp=" dp " vs d3=" d3 " wp=" wp > "/dev/stderr"
        exit 1
    }
    exit 0
}' || bad "timing assertions failed"

printf 'CONFIRMED %s: source/params verified across all 4 parameter sets (ref & x86_64, G_mask rows 2,216-24,648 B / 2.16-24.07 KiB); hep-qc-1 %s objdump (ref -O2/-O3, x86_64 -O3) emits branch+tzcnt/bsf+imul 0x8a8 stride (0 tzcnt/bsf patched ref -O3); hep-qc-1 ref -O2 Valgrind=%s->0 patched; hep-qc-1 ref 8000-iter standalone ratio=%sx (-O2) / %sx (-O3) -> %sx patched; hep-qc-1 ref 150-pair hep_qc_pke_encrypt delta=%s cyc (%s%% wins -O2) / %s cyc (%s%% wins -O3) -> %s cyc (%s%% wins patched)\n' \
    "$ID" "$CC" "$e_taint" "$(get_f "$out_o2" ratio)" "$(get_f "$out_o3" ratio)" "$(get_f "$out_p3" ratio)" \
    "$(get_f "$out_o2" med_delta)" "$(get_f "$out_o2" win_pct)" \
    "$(get_f "$out_o3" med_delta)" "$(get_f "$out_o3" win_pct)" \
    "$(get_f "$out_p3" med_delta)" "$(get_f "$out_p3" win_pct)"
exit 0
