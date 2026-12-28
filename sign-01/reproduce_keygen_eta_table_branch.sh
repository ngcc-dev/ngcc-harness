#!/bin/sh
# sign-01-18: Key generation rejection sampling indexes 8-KiB idx[256][4] and
# 1-KiB popcount[256] tables under shipped -DUSE_SHA3 (AVX2/NEON) and branches
# on secret XOF candidates in rej_eta_1/rej_eta_5/rej_eta*_ref under both
# -DUSE_ICCS (-DUSE_NICCS_API on NEON) and -DUSE_SHA3 across all 12/12 trees
# (AVX2, NEON, Reference, AArch64), contradicting sign-01-spec.pdf §9 (p. 49).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
IMPL="$ROOT/sign-01/Implementations/Implementations"
ID="sign-01-18"

bad() { printf 'FAIL %s: %s\n' "$ID" "$1" >&2; exit 1; }
skip() { printf 'SKIP %s: %s\n' "$ID" "$1"; exit 77; }

for tool in gcc valgrind nm; do
    command -v "$tool" >/dev/null 2>&1 || skip "$tool unavailable"
done
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 ||
    skip "valgrind/memcheck.h unavailable"
grep -qw avx2 /proc/cpuinfo 2>/dev/null || skip "CPU lacks AVX2"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. Source verification across all 12/12 trees.
avx1="$IMPL/Optimized_Implementation/avx2/Aigis-Sig+-I"
neon1="$IMPL/Additional_Implementation/neon/Aigis-Sig+-I"
ref1="$IMPL/Reference_Implementation/Aigis-Sig+-I"

for s in I II III; do
    ad="$IMPL/Optimized_Implementation/avx2/Aigis-Sig+-$s"
    nd="$IMPL/Additional_Implementation/neon/Aigis-Sig+-$s"
    rd="$IMPL/Reference_Implementation/Aigis-Sig+-$s"
    a64="$IMPL/Additional_Implementation/aarch64/Aigis-Sig+-$s"
    for f in "$ad/poly.c" "$ad/polyvec.c" "$nd/poly.c" "$nd/polyvec.c" "$rd/poly.c" "$a64/poly.c"; do
        [ -f "$f" ] || bad "missing $f"
    done
    cmp -s "$avx1/poly.c" "$ad/poly.c" || bad "AVX2 Aigis-Sig+-$s poly.c differs"
    cmp -s "$avx1/polyvec.c" "$ad/polyvec.c" || bad "AVX2 Aigis-Sig+-$s polyvec.c differs"
    cmp -s "$neon1/poly.c" "$nd/poly.c" || bad "NEON Aigis-Sig+-$s poly.c differs"
    cmp -s "$neon1/polyvec.c" "$nd/polyvec.c" || bad "NEON Aigis-Sig+-$s polyvec.c differs"
    cmp -s "$ref1/poly.c" "$rd/poly.c" || bad "Ref Aigis-Sig+-$s poly.c differs"
    diff -qw "$rd/poly.c" "$a64/poly.c" >/dev/null 2>&1 || bad "AArch64 Aigis-Sig+-$s poly.c differs from Ref"
done

grep -Fq 'static const uint64_t idx[256][4]' "$avx1/poly.c" || bad "AVX2 idx table missing"
grep -Fq 'static const uint32_t popcount[256]' "$avx1/poly.c" || bad "AVX2 popcount table missing"
grep -Fq 'idx[t]' "$avx1/poly.c" && grep -Fq 'popcount[t]' "$avx1/poly.c" || bad "AVX2 table indexing missing"
grep -Fq '_mm256_storeu_si256((__m256i *)&a[ctr], tmp);' "$avx1/poly.c" &&
    grep -Fq '_mm_storeu_si128((__m128i *)&a[ctr], tmp0);' "$avx1/poly.c" ||
    bad "AVX2 secret-offset &a[ctr] stores missing"
grep -Fq 'static int32_t rej_eta_1(' "$avx1/polyvec.c" && grep -Fq 'static int32_t rej_eta_5(' "$avx1/polyvec.c" ||
    bad "AVX2 polyvec.c rej_eta_1/rej_eta_5 missing"
grep -Fq 'static const uint64_t idx[256][4]' "$neon1/poly.c" || bad "NEON idx table missing"
grep -Fq 'static const uint32_t popcount[256]' "$neon1/poly.c" || bad "NEON popcount table missing"
grep -Fq '_mm256_storeu_si256((__m256i *)&a[ctr], tmp);' "$neon1/poly.c" &&
    grep -Fq '_mm_storeu_si128((__m128i *)&a[ctr], tmp0);' "$neon1/poly.c" ||
    bad "NEON secret-offset &a[ctr] stores missing"
grep -Fq -- '-DUSE_NICCS_API' "$neon1/Makefile" || bad "NEON Makefile -DUSE_NICCS_API missing"
grep -Fq 'static int32_t rej_eta_1(' "$ref1/poly.c" && grep -Fq 'static int32_t rej_eta_5(' "$ref1/poly.c" ||
    bad "Ref poly.c rej_eta_1/rej_eta_5 missing"

spec_note="spec=not-checked"
if command -v pdftotext >/dev/null 2>&1 && [ -f "$ROOT/sign-01/sign-01-spec.pdf" ]; then
    if pdftotext -f 49 -l 49 -layout "$ROOT/sign-01/sign-01-spec.pdf" - 2>/dev/null |
       grep -Fq 'follow a constant-time design paradigm'; then
        spec_note="spec=p49-ct-claim-verified"
    else
        bad "sign-01-spec.pdf p.49 CT claim missing"
    fi
fi
echo "source: 12/12 trees verified (AVX2/NEON idx[256][4] + popcount[256] under SHA3; branching rej_eta_1/rej_eta_5/rej_eta*_ref across AVX2/NEON/Ref/AArch64; $spec_note)"

# Locate native x86-64 Clang if available.
CLANG_BIN=""
printf 'int main(void){return 0;}\n' > "$tmp/probe.c"
for cand in "${CLANG:-}" /usr/bin/clang clang clang-21 clang-20 clang-19 clang-18; do
    [ -n "$cand" ] || continue
    command -v "$cand" >/dev/null 2>&1 || continue
    if "$cand" -O3 -march=x86-64 -mavx2 -mbmi2 -mpopcnt -mno-avx512f -o "$tmp/probe" "$tmp/probe.c" >/dev/null 2>&1 &&
       "$tmp/probe" >/dev/null 2>&1; then
        CLANG_BIN="$cand"
        break
    fi
done

SHIPPED_CFLAGS="-O3 -march=native -mtune=native -fomit-frame-pointer -mpopcnt -Wno-incompatible-pointer-types -g -w"
VG_CFLAGS="-O3 -march=x86-64 -mavx2 -mbmi2 -mpopcnt -mno-avx512f -fomit-frame-pointer -Wno-incompatible-pointer-types -g -w"

# 2. Standalone sampler driver (tests polyvecl_uniform_eta1 + polyveck_uniform_eta2).
cat <<'EOF' > "$tmp/drv_eta.c"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    int do_taint = (argc > 1 && strcmp(argv[1], "taint") == 0);
    uint8_t rnd[SEEDBYTES];
    polyvecl s1;
    polyveck s2;
    size_t i;

    for (i = 0; i < sizeof rnd; i++)
        rnd[i] = (uint8_t)(0xA5u ^ (uint8_t)(i * 13u));

    if (do_taint)
        VALGRIND_MAKE_MEM_UNDEFINED(rnd, sizeof rnd);

    polyvecl_uniform_eta1(&s1, rnd, 0);
    polyveck_uniform_eta2(&s2, rnd, PARAM_L);

    VALGRIND_MAKE_MEM_DEFINED(&s1, sizeof s1);
    VALGRIND_MAKE_MEM_DEFINED(&s2, sizeof s2);
    printf("mode=%s s1[0][0]=%d s2[0][0]=%d\n",
           do_taint ? "taint" : "clean", s1.vec[0].coeffs[0], s2.vec[0].coeffs[0]);
    return 0;
}
EOF

# 3. End-to-end msig_keygen driver with deterministic randombytes (taints only keygen seed).
cat <<'EOF' > "$tmp/drv_keygen.c"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "params.h"
#include "sign.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
static int g_taint_rng = 0;

void randombytes(unsigned char *x, unsigned long long xlen)
{
    unsigned long long i;
    for (i = 0; i < xlen; i++)
        x[i] = (unsigned char)(0x5Au + (unsigned char)(i * 7u));
    if (g_taint_rng)
        VALGRIND_MAKE_MEM_UNDEFINED(x, (size_t)xlen);
}

int main(int argc, char **argv)
{
    g_taint_rng = (argc > 1 && strcmp(argv[1], "taint") == 0);
    uint8_t pk[PK_SIZE_PACKED + 64];
    uint8_t sk[SK_SIZE_PACKED + 64];
    uint8_t sig[SIG_MAX_SIZE_PACKED + 64];
    uint8_t msg[32] = "sign-01-18 keygen eta test msg!";
    int32_t smlen = 0;
    uint8_t dseed[48];

    memset(dseed, 0x11, sizeof dseed);
    memset(pk, 0, sizeof pk);
    memset(sk, 0, sizeof sk);
    memset(sig, 0, sizeof sig);
    init_random_number(&drng_algorithm, dseed, sizeof dseed);

    if (msig_keygen(pk, sk) != 0)
        return 2;

    if (!g_taint_rng) {
        if (msig_sign(sk, msg, (int32_t)sizeof msg, sig, &smlen) != 0)
            return 3;
        if (msig_verf(pk, sig, smlen, msg, (int32_t)sizeof msg) != 0)
            return 4;
    }
    printf("keygen mode=%s ok\n", g_taint_rng ? "taint" : "clean");
    return 0;
}
EOF

# 4. Standalone table-free branchless rej_eta_1 reimplementation control (not a drop-in patch to poly.c; 0 Memcheck hits, identical 128-coeff output).
cat <<'EOF' > "$tmp/drv_patched_ct.c"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

static int32_t rej_eta_1_ref(int32_t *a, int32_t n, const uint8_t *buf, int32_t blen)
{
    int32_t ctr = 0, pos = 0;
    while (pos < blen && ctr < n) {
        int32_t t0 = buf[pos] & 3;
        int32_t t1 = (buf[pos] >> 2) & 3;
        int32_t t2 = (buf[pos] >> 4) & 3;
        int32_t t3 = (buf[pos++] >> 6) & 3;
        if (t0 <= 2) a[ctr++] = 1 - t0;
        if (t1 <= 2 && ctr < n) a[ctr++] = 1 - t1;
        if (t2 <= 2 && ctr < n) a[ctr++] = 1 - t2;
        if (t3 <= 2 && ctr < n) a[ctr++] = 1 - t3;
    }
    return ctr;
}

static int32_t rej_eta_1_ct(int32_t *a, int32_t n, const uint8_t *buf, int32_t blen)
{
    int32_t ctr = 0, pos, k;
    memset(a, 0, (size_t)n * sizeof(int32_t));
    for (pos = 0; pos < blen; pos++) {
        uint32_t b = buf[pos];
        for (k = 0; k < 4; k++) {
            uint32_t t = (b >> (2 * k)) & 3u;
            uint32_t ok_val = (uint32_t)(t - 3u) >> 31;
            uint32_t ok_len = (uint32_t)(ctr - n) >> 31;
            uint32_t accept = ok_val & ok_len;
            int32_t val = 1 - (int32_t)t;
            uint32_t mask = 0u - accept;
            __asm__ volatile("" : "+r"(mask));
            int32_t idx;
            for (idx = 0; idx < n; idx++) {
                uint32_t eq = (uint32_t)(idx ^ ctr);
                eq = (eq | (0u - eq)) >> 31;
                uint32_t sel = (eq - 1u) & mask;
                __asm__ volatile("" : "+r"(sel));
                a[idx] = (int32_t)(((uint32_t)a[idx] & ~sel) | ((uint32_t)val & sel));
            }
            ctr += (int32_t)accept;
        }
    }
    return ctr;
}

int main(void)
{
    uint8_t buf[64];
    int32_t ref_a[128], ct_a[128];
    int i;
    for (i = 0; i < (int)sizeof buf; i++)
        buf[i] = (uint8_t)((i * 73 + 19) & 0xff);

    int32_t c_ref = rej_eta_1_ref(ref_a, 128, buf, (int32_t)sizeof buf);
    VALGRIND_MAKE_MEM_UNDEFINED(buf, sizeof buf);
    int32_t c_ct = rej_eta_1_ct(ct_a, 128, buf, (int32_t)sizeof buf);
    VALGRIND_MAKE_MEM_DEFINED(ct_a, sizeof ct_a);
    VALGRIND_MAKE_MEM_DEFINED(&c_ct, sizeof c_ct);

    if (c_ref != 128 || c_ct != 128 || memcmp(ref_a, ct_a, sizeof ref_a) != 0) {
        printf("patched mismatch c_ref=%d c_ct=%d\n", c_ref, c_ct);
        return 1;
    }
    printf("patched_ct_rej_eta_1 match=128/128\n");
    return 0;
}
EOF

vg_err_count() {
    awk '/ERROR SUMMARY:/ { gsub(/,/, "", $4); print $4; exit }' "$1"
}

# 5. Parallel builds: poly.o for nm -S, AVX2 Sets I-III (SHA3 + ICCS), Ref Set I, E2E Set I, patched control.
gcc $SHIPPED_CFLAGS -DPARAMS=1 -DUSE_SHA3 -I"$avx1" -c "$avx1/poly.c" -o "$tmp/poly_sha3.o" &
for pair in "I 1" "II 2" "III 3"; do
    set -- $pair
    s=$1; p=$2
    d="$IMPL/Optimized_Implementation/avx2/Aigis-Sig+-$s"
    for macro in USE_SHA3 USE_ICCS; do
        gcc $VG_CFLAGS -DPARAMS=$p -D$macro -I"$d" -I"$d/keccak4x" \
            "$tmp/drv_eta.c" "$d/polyvec.c" "$d/poly.c" "$d/ntt.c" "$d/fips202.c" \
            "$d/fips202x4.c" "$d/keccak4x/KeccakP-1600-times4-SIMD256.c" \
            "$d/hashkdf.c" "$d/auxfunc.c" "$d/drng.c" \
            -o "$tmp/avx_${macro}_${s}_gcc" &
    done
done
if [ -n "$CLANG_BIN" ]; then
    "$CLANG_BIN" $VG_CFLAGS -DPARAMS=1 -DUSE_SHA3 -I"$avx1" -I"$avx1/keccak4x" \
        "$tmp/drv_eta.c" "$avx1/polyvec.c" "$avx1/poly.c" "$avx1/ntt.c" "$avx1/fips202.c" \
        "$avx1/fips202x4.c" "$avx1/keccak4x/KeccakP-1600-times4-SIMD256.c" \
        "$avx1/hashkdf.c" "$avx1/auxfunc.c" "$avx1/drng.c" \
        -o "$tmp/avx_USE_SHA3_I_clang" &
fi
for macro in USE_ICCS USE_SHA3; do
    gcc $VG_CFLAGS -DPARAMS=1 -D$macro -I"$ref1" \
        "$tmp/drv_eta.c" "$ref1/polyvec.c" "$ref1/poly.c" "$ref1/reduce.c" \
        "$ref1/ntt.c" "$ref1/rounding.c" "$ref1/fips202.c" "$ref1/hashkdf.c" \
        "$ref1/auxfunc.c" "$ref1/drng.c" \
        -o "$tmp/ref_${macro}_gcc" &
    gcc $VG_CFLAGS -DPARAMS=1 -D$macro -I"$avx1" -I"$avx1/keccak4x" \
        "$tmp/drv_keygen.c" "$avx1/sign.c" "$avx1/polyvec.c" "$avx1/packing.c" \
        "$avx1/poly.c" "$avx1/ntt.c" "$avx1/fips202.c" "$avx1/hashkdf.c" \
        "$avx1/pspm.c" "$avx1/fips202x4.c" "$avx1/keccak4x/KeccakP-1600-times4-SIMD256.c" \
        "$avx1/auxfunc.c" "$avx1/SIG_AlgorithmInstance.c" "$avx1/drng.c" "$avx1/sample.c" \
        -o "$tmp/e2e_kg_${macro}" &
done
gcc -O3 -g -w "$tmp/drv_patched_ct.c" -o "$tmp/patched_ct" &
wait

# Verify nm -S table sizes.
idx_sz=$(nm -S "$tmp/poly_sha3.o" | awk '$4 == "idx" { print $2; exit }')
pop_sz=$(nm -S "$tmp/poly_sha3.o" | awk '$4 == "popcount" { print $2; exit }')
[ "$idx_sz" = "0000000000002000" ] || bad "unexpected idx symbol size: $idx_sz (expected 0x2000)"
[ "$pop_sz" = "0000000000000400" ] || bad "unexpected popcount symbol size: $pop_sz (expected 0x400)"
echo "tables (nm -S poly.o): idx=0x2000 (8192 B, >=128 64-byte lines) popcount=0x400 (1024 B, >=16 64-byte lines)"

# 6. Parallel Valgrind Memcheck runs.
run_vg() {
    tag="$1"; bin="$2"; arg="$3"
    [ -x "$bin" ] || bad "$tag binary missing"
    valgrind --tool=memcheck --error-exitcode=0 --error-limit=no "$bin" $arg >"$tmp/out_$tag" 2>"$tmp/vg_$tag"
}

for s in I II III; do
    for macro in USE_SHA3 USE_ICCS; do
        run_vg "avx_${macro}_${s}_c" "$tmp/avx_${macro}_${s}_gcc" clean &
        run_vg "avx_${macro}_${s}_t" "$tmp/avx_${macro}_${s}_gcc" taint &
    done
done
if [ -n "$CLANG_BIN" ]; then
    run_vg "avx_SHA3_I_cl_t" "$tmp/avx_USE_SHA3_I_clang" taint &
fi
for macro in USE_ICCS USE_SHA3; do
    run_vg "ref_${macro}_c" "$tmp/ref_${macro}_gcc" clean &
    run_vg "ref_${macro}_t" "$tmp/ref_${macro}_gcc" taint &
    run_vg "e2e_${macro}_c" "$tmp/e2e_kg_${macro}" clean &
    run_vg "e2e_${macro}_t" "$tmp/e2e_kg_${macro}" taint &
done
run_vg "patched_ct" "$tmp/patched_ct" "" &
wait

# 7. Check all Memcheck assertions.
for pair in "I 1" "II 2" "III 3"; do
    set -- $pair
    s=$1; p=$2
    ec=$(vg_err_count "$tmp/vg_avx_USE_SHA3_${s}_c")
    et=$(vg_err_count "$tmp/vg_avx_USE_SHA3_${s}_t")
    [ "$ec" -eq 0 ] && [ "$et" -gt 0 ] || bad "AVX2 Set-$s SHA3 counts clean=$ec taint=$et"
    grep -Eq 'rej_eta1_avx|poly_uniform_eta1' "$tmp/vg_avx_USE_SHA3_${s}_t" || bad "AVX2 Set-$s SHA3 missed eta1"
    grep -Eq 'rej_eta2_avx|poly_uniform_eta2' "$tmp/vg_avx_USE_SHA3_${s}_t" || bad "AVX2 Set-$s SHA3 missed eta2"
    echo "memcheck AVX2 Set-$s/gcc/USE_SHA3: clean=$ec taint=$et"

    ec=$(vg_err_count "$tmp/vg_avx_USE_ICCS_${s}_c")
    et=$(vg_err_count "$tmp/vg_avx_USE_ICCS_${s}_t")
    [ "$ec" -eq 0 ] && [ "$et" -gt 0 ] || bad "AVX2 Set-$s ICCS counts clean=$ec taint=$et"
    grep -Eq 'poly_uniform_eta_1|rej_eta_1' "$tmp/vg_avx_USE_ICCS_${s}_t" || bad "AVX2 Set-$s ICCS missed rej_eta_1"
    if [ "$p" -eq 1 ]; then
        grep -Eq 'poly_uniform_eta_5|rej_eta_5' "$tmp/vg_avx_USE_ICCS_${s}_t" || bad "AVX2 Set-I ICCS missed rej_eta_5"
    fi
    echo "memcheck AVX2 Set-$s/gcc/USE_ICCS: clean=$ec taint=$et"
done

if [ -n "$CLANG_BIN" ]; then
    et=$(vg_err_count "$tmp/vg_avx_SHA3_I_cl_t")
    [ "$et" -gt 0 ] || bad "AVX2 Set-I Clang SHA3 taint=0"
    echo "memcheck AVX2 Set-I/clang/USE_SHA3: taint=$et"
fi

for macro in USE_ICCS USE_SHA3; do
    ec=$(vg_err_count "$tmp/vg_ref_${macro}_c")
    et=$(vg_err_count "$tmp/vg_ref_${macro}_t")
    [ "$ec" -eq 0 ] && [ "$et" -gt 0 ] || bad "Ref Set-I $macro counts clean=$ec taint=$et"
    grep -Eq 'poly_uniform_eta_1|rej_eta_1' "$tmp/vg_ref_${macro}_t" || bad "Ref Set-I $macro missed rej_eta_1"
    grep -Eq 'poly_uniform_eta_5|rej_eta_5' "$tmp/vg_ref_${macro}_t" || bad "Ref Set-I $macro missed rej_eta_5"
    echo "memcheck Ref Set-I/gcc/$macro: clean=$ec taint=$et (hit rej_eta_1 and rej_eta_5)"
done

for macro in USE_SHA3 USE_ICCS; do
    grep -Fq 'keygen mode=clean ok' "$tmp/out_e2e_${macro}_c" || bad "E2E keygen $macro clean sign/verify failed"
    ec=$(vg_err_count "$tmp/vg_e2e_${macro}_c")
    et=$(vg_err_count "$tmp/vg_e2e_${macro}_t")
    [ "$ec" -eq 0 ] && [ "$et" -gt 0 ] || bad "E2E keygen $macro counts clean=$ec taint=$et"
    if [ "$macro" = "USE_SHA3" ]; then
        grep -Eq 'rej_eta[12]_(avx|ref)|poly_uniform_eta[12]' "$tmp/vg_e2e_${macro}_t" ||
            bad "E2E keygen USE_SHA3 missed AVX2 eta table samplers"
    else
        grep -Eq 'rej_eta_[15]|poly_uniform_eta_[15]' "$tmp/vg_e2e_${macro}_t" ||
            bad "E2E keygen USE_ICCS missed rej_eta_1/rej_eta_5"
    fi
    echo "e2e msig_keygen AVX2 Set-I/gcc/$macro: clean=$ec taint=$et"
done

grep -Fq 'match=128/128' "$tmp/out_patched_ct" || bad "patched CT control output mismatch"
ep=$(vg_err_count "$tmp/vg_patched_ct")
[ "$ep" -eq 0 ] || bad "patched CT control had $ep errors"
echo "standalone CT control (table-free branchless rej_eta_1 reimplementation, not a drop-in poly.c patch): taint=$ep match=128/128"

echo "CONFIRMED $ID: source-verified across 12/12 trees (NEON/AArch64 not executed) and runtime-verified on AVX2 Sets I-III (-DUSE_SHA3/-DUSE_ICCS, GCC${CLANG_BIN:+ + Set-I SHA3 Clang}), Ref Set I, and Set-I E2E msig_keygen: keygen rejection sampling indexes 8-KiB idx[256][4] (>=128 64-byte lines) and 1-KiB popcount[256] (>=16 64-byte lines), stores to secret &a[ctr], and branches on secret XOF candidates"
exit 0
