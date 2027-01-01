#!/bin/sh
# kem-07-9 (BRQC, GH #597): rbc_vec_set_random_from_support
# (src/rbc-{127,163,229}/rbc_vec.c) re-expands the long-term static 64-byte
# sk_seed inside brqc_secret_key_from_string (src/parsing.c:77-78) on EVERY
# kem_dec call across all 6/6 Reference and Optimized trees, contradicting
# kem-07-spec.pdf §5 & §8 via secret-dependent branches, secret-indexed writes
# o[position % size], and discrete extra SM3-DRBG block refills. The static
# BRQC-256 x/y initial buffers are 10/12 bytes (w_x=5/w_y=6), not the 14-byte
# FO r2 buffer (w_r2=7); the independent-draw model gives 24.306648% for at
# least one extra static refill. The live sweep prints its own measured count.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-07-9"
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

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem07_supp_timing.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$ROOT/kem-07/Implementations/Reference_Implementation" "$TMP/_ref"
ln -s "$ROOT/kem-07/Implementations/Optimized_Implementation" "$TMP/_opt"
REF="$TMP/_ref"
OPT="$TMP/_opt"
API_INC=""
if [ -d "$ROOT/api" ]; then ln -s "$ROOT/api" "$TMP/_api"; API_INC="-I$TMP/_api"; fi

# 1. Source & specification check across all 6 Reference and Optimized trees
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$ROOT/kem-07" "$REF" "$OPT" <<'PY' || fail "source check failed"
import hashlib, pathlib, sys

cand, ref, opt = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
for inst, m in (("BRQC-128", 127), ("BRQC-256", 163), ("BRQC-512", 229)):
    for rel in (f"src/rbc-{m}/rbc_vec.c", "src/parsing.c", "src/brqc.c", "src/kem.c"):
        r_bytes = (ref / inst / rel).read_bytes()
        o_bytes = (opt / inst / rel).read_bytes()
        assert hashlib.sha256(r_bytes).digest() == hashlib.sha256(o_bytes).digest(), f"{inst}/{rel} differs"

# parsing.c, brqc.c, and kem.c are also identical across levels; rbc_vec.c is
# only compared Reference-vs-Optimized within each level because its macros differ.
for rel in ("src/parsing.c", "src/brqc.c", "src/kem.c"):
    canonical = (ref / "BRQC-128" / rel).read_bytes()
    for inst in ("BRQC-128", "BRQC-256", "BRQC-512"):
        assert (ref / inst / rel).read_bytes() == canonical, f"cross-level Reference {inst}/{rel}"
        assert (opt / inst / rel).read_bytes() == canonical, f"cross-level Optimized {inst}/{rel}"

for inst, m in (("BRQC-128", 127), ("BRQC-256", 163), ("BRQC-512", 229)):
    rv = (ref / inst / f"src/rbc-{m}/rbc_vec.c").read_text(encoding="utf-8")
    assert "void rbc_vec_set_random_from_support(" in rv
    assert "if(position < size * (256 / size) && rbc_elt_is_zero(o[position % size])) {" in rv
    assert "if(j % random1_size == 0 && i != support_size) {" in rv
    assert "if(random2[k] & 0x1) {" in rv
    ps = (ref / inst / "src/parsing.c").read_text(encoding="utf-8")
    assert ps.count("rbc_qre_set_random_from_support(&sk_seedexpander,") == 2

spec_md = cand / "kem-07-spec.md"
if spec_md.is_file():
    md = spec_md.read_text(encoding="utf-8")
    assert "constant time" in md.lower()
    print("source+spec: verified Ref/Opt identity within each level, cross-level parsing.c/brqc.c/kem.c identity, shared rbc_vec.c sampler body across all 6/6 trees, and kem-07-spec.md CT claims")
else:
    print("source: verified Ref/Opt identity within each level, cross-level parsing.c/brqc.c/kem.c identity, and shared rbc_vec.c sampler body across all 6/6 trees")
PY

# 2. Build BRQC-256 Reference (gcc -O2 & clang -O2) and Optimized (gcc -O3 -mavx2 -mpclmul) drivers
cat > "$TMP/drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "parameters.h"
#include "parsing.h"
#include "rbc_qre.h"
#include "rbc_vec.h"
#include "KEM_BRQC-256.h"

DRNG_ctx drng_algorithm;
static int g_count_drng = 0;
static int g_drng_calls = 0;

extern int __real_get_random_number(DRNG_ctx *ctx, unsigned char *out, unsigned long long bits);
int __wrap_get_random_number(DRNG_ctx *ctx, unsigned char *out, unsigned long long bits)
{
    if (g_count_drng) {
        g_drng_calls++;
    }
    return __real_get_random_number(ctx, out, bits);
}

static void make_sk_for_id(uint8_t *sk, uint32_t id)
{
    memset(sk, 0, BRQC_SECRET_KEY_BYTES);
    for (size_t b = 0; b < SEEDEXPANDER_SEED_BYTES; b++) {
        uint32_t x = id * 0x9e3779b9U + (uint32_t)(b * 0x85ebca6bU) + 0xc2b2ae35U;
        x ^= x >> 16;
        x *= 0x7feb352dU;
        x ^= x >> 15;
        sk[b] = (uint8_t)(x & 0xffU);
    }
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "sweep";
    rbc_qre_init_modulus(BRQC_PARAM_N);

    if (strcmp(mode, "vg_parse_clean") == 0 || strcmp(mode, "vg_parse_taint") == 0) {
        uint8_t sk[BRQC_SECRET_KEY_BYTES];
        uint8_t pk[BRQC_PUBLIC_KEY_BYTES];
        make_sk_for_id(sk, 16);
        rbc_qre x, y;
        rbc_vec sigma;
        rbc_qre_init(&x);
        rbc_qre_init(&y);
        rbc_vec_init(&sigma, BRQC_PARAM_K);
        if (strcmp(mode, "vg_parse_taint") == 0) {
            VALGRIND_MAKE_MEM_UNDEFINED(sk, SEEDEXPANDER_SEED_BYTES);
        }
        brqc_secret_key_from_string(x, y, sigma, pk, sk);
        VALGRIND_MAKE_MEM_DEFINED(x, BRQC_PARAM_N * sizeof(rbc_elt));
        VALGRIND_MAKE_MEM_DEFINED(y, BRQC_PARAM_N * sizeof(rbc_elt));
        rbc_qre_clear(x);
        rbc_qre_clear(y);
        rbc_vec_clear(sigma);
        rbc_qre_clear_modulus();
        return 0;
    }

    if (strcmp(mode, "gen_fx") == 0 || strcmp(mode, "vg_kem_clean") == 0 || strcmp(mode, "vg_kem_taint") == 0) {
        const char *fx_path = (argc > 2) ? argv[2] : "";
        unsigned long long pkl = kem_get_pk_len_bytes();
        unsigned long long skl = kem_get_sk_len_bytes();
        unsigned long long ctl = kem_get_ct_len_bytes();
        unsigned long long ssl = kem_get_ss_len_bytes();
        unsigned char *pk = calloc(1, (size_t)pkl);
        unsigned char *sk = calloc(1, (size_t)skl);
        unsigned char *ct = calloc(1, (size_t)ctl);
        unsigned char *ss0 = calloc(1, (size_t)ssl);
        unsigned char *ss1 = calloc(1, (size_t)ssl);
        if (!pk || !sk || !ct || !ss0 || !ss1) return 3;
        if (strcmp(mode, "gen_fx") == 0) {
            unsigned char seed[48];
            for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x17 + i * 3);
            if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;
            if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 4;
            if (kem_enc(pk, pkl, ss0, &ssl, ct, &ctl) != 0) return 5;
            FILE *fp = fopen(fx_path, "wb");
            if (!fp || fwrite(sk, 1, (size_t)skl, fp) != (size_t)skl ||
                fwrite(ct, 1, (size_t)ctl, fp) != (size_t)ctl ||
                fwrite(ss0, 1, (size_t)ssl, fp) != (size_t)ssl) return 5;
            fclose(fp);
            free(pk); free(sk); free(ct); free(ss0); free(ss1);
            rbc_qre_clear_modulus();
            return 0;
        }
        FILE *fp = fopen(fx_path, "rb");
        if (!fp || fread(sk, 1, (size_t)skl, fp) != (size_t)skl ||
            fread(ct, 1, (size_t)ctl, fp) != (size_t)ctl ||
            fread(ss0, 1, (size_t)ssl, fp) != (size_t)ssl) return 5;
        fclose(fp);
        if (strcmp(mode, "vg_kem_taint") == 0) {
            VALGRIND_MAKE_MEM_UNDEFINED(sk, SEEDEXPANDER_SEED_BYTES);
        }
        unsigned long long out_ss = ssl;
        int rc = kem_dec(sk, skl, ct, ctl, ss1, &out_ss);
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
        VALGRIND_MAKE_MEM_DEFINED(ss1, (size_t)ssl);
        int ok = (rc == 0 && memcmp(ss0, ss1, (size_t)ssl) == 0);
        free(pk); free(sk); free(ct); free(ss0); free(ss1);
        rbc_qre_clear_modulus();
        return ok ? 0 : 6;
    }

    /* 1,000-seed SM3-DRBG refill sweep + interleaved RDTSC measurement */
    uint8_t sk_a[BRQC_SECRET_KEY_BYTES], sk_b[BRQC_SECRET_KEY_BYTES], sk_cur[BRQC_SECRET_KEY_BYTES];
    uint8_t pk_tmp[BRQC_PUBLIC_KEY_BYTES];
    rbc_qre x, y;
    rbc_vec sigma;
    rbc_qre_init(&x);
    rbc_qre_init(&y);
    rbc_vec_init(&sigma, BRQC_PARAM_K);

    int call_hist[1000];
    int base_calls = 999;
    int extra_keys = 0;
    uint32_t fast_id = 0, slow_id = 0;
    int fast_calls = 999, slow_calls = 0;

    for (uint32_t id = 0; id < 1000; id++) {
        make_sk_for_id(sk_cur, id);
        g_drng_calls = 0;
        g_count_drng = 1;
        brqc_secret_key_from_string(x, y, sigma, pk_tmp, sk_cur);
        g_count_drng = 0;
        call_hist[id] = g_drng_calls;
        if (g_drng_calls < base_calls) {
            base_calls = g_drng_calls;
        }
        if (g_drng_calls < fast_calls) {
            fast_calls = g_drng_calls;
            fast_id = id;
        }
        if (g_drng_calls > slow_calls) {
            slow_calls = g_drng_calls;
            slow_id = id;
        }
    }
    for (uint32_t id = 0; id < 1000; id++) {
        if (call_hist[id] > base_calls) {
            extra_keys++;
        }
    }

    make_sk_for_id(sk_a, fast_id);
    make_sk_for_id(sk_b, slow_id);

    for (int w = 0; w < 100; w++) {
        brqc_secret_key_from_string(x, y, sigma, pk_tmp, sk_a);
        brqc_secret_key_from_string(x, y, sigma, pk_tmp, sk_b);
    }

    const int PAIRS = 300;
    uint64_t cyc_a[300], cyc_b[300];
    int wins = 0;
    for (int p = 0; p < PAIRS; p++) {
        unsigned int aux = 0;
        uint64_t t0, t1, da, db;
        if ((p & 1) == 0) {
            _mm_lfence(); t0 = __rdtscp(&aux);
            brqc_secret_key_from_string(x, y, sigma, pk_tmp, sk_a);
            _mm_lfence(); t1 = __rdtscp(&aux); da = t1 - t0;

            _mm_lfence(); t0 = __rdtscp(&aux);
            brqc_secret_key_from_string(x, y, sigma, pk_tmp, sk_b);
            _mm_lfence(); t1 = __rdtscp(&aux); db = t1 - t0;
        } else {
            _mm_lfence(); t0 = __rdtscp(&aux);
            brqc_secret_key_from_string(x, y, sigma, pk_tmp, sk_b);
            _mm_lfence(); t1 = __rdtscp(&aux); db = t1 - t0;

            _mm_lfence(); t0 = __rdtscp(&aux);
            brqc_secret_key_from_string(x, y, sigma, pk_tmp, sk_a);
            _mm_lfence(); t1 = __rdtscp(&aux); da = t1 - t0;
        }
        cyc_a[p] = da;
        cyc_b[p] = db;
        if (db > da) wins++;
    }
    qsort(cyc_a, PAIRS, sizeof(uint64_t), cmp_u64);
    qsort(cyc_b, PAIRS, sizeof(uint64_t), cmp_u64);
    long long med_delta = (long long)cyc_b[PAIRS / 2] - (long long)cyc_a[PAIRS / 2];

    printf("SWEEP extra=%d/1000 fast_id=%u(calls=%d) slow_id=%u(calls=%d) med_fast=%llu med_slow=%llu delta=%+lld wins=%d/%d\n",
           extra_keys, fast_id, fast_calls, slow_id, slow_calls,
           (unsigned long long)cyc_a[PAIRS / 2], (unsigned long long)cyc_b[PAIRS / 2],
           med_delta, wins, PAIRS);

    rbc_qre_clear(x);
    rbc_qre_clear(y);
    rbc_vec_clear(sigma);
    rbc_qre_clear_modulus();
    return (extra_keys >= 200 && slow_calls >= fast_calls + 2 && med_delta >= 1500 && wins * 100 >= PAIRS * 75) ? 0 : 7;
}
EOF

CFLAGS_BASE="-fPIC -std=gnu11 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -w"
RD="$REF/BRQC-256"
OD="$OPT/BRQC-256"
R_INCS="-I$RD -I$RD/src -I$RD/src/rbc-163 -I$RD/lib/random_source -I$RD/lib/XKCP -I$RD/lib/XKCP/opt64 -I$RD/lib/wrapper $API_INC"
O_INCS="-I$OD -I$OD/src -I$OD/src/rbc-163 -I$OD/lib/random_source -I$OD/lib/XKCP -I$OD/lib/XKCP/avx2 -I$OD/lib/wrapper $API_INC"

R_SRCS="$RD/KEM_BRQC-256.c $RD/src/gabidulin.c $RD/src/brqc.c $RD/src/kem.c $RD/src/parsing.c \
$RD/src/qpoly.c $RD/src/rbc-163/rbc_elt.c $RD/src/rbc-163/rbc_vec.c $RD/src/rbc-163/rbc_poly.c \
$RD/src/rbc-163/rbc_qre.c $RD/src/rbc-163/rbc_vspace.c $RD/lib/random_source/random_source.c \
$RD/lib/XKCP/KeccakHash.c $RD/lib/XKCP/KeccakHashtimes4.c $RD/lib/XKCP/KeccakSponge.c \
$RD/lib/XKCP/KeccakSpongetimes4.c $RD/lib/XKCP/SimpleFIPS202.c \
$RD/lib/XKCP/opt64/KeccakP-1600-opt64.c $RD/lib/XKCP/opt64/KeccakP-1600-times4-on1.c \
$RD/drng.c $RD/auxfunc.c"

O_SRCS="$OD/KEM_BRQC-256.c $OD/src/gabidulin.c $OD/src/brqc.c $OD/src/kem.c $OD/src/parsing.c \
$OD/src/qpoly.c $OD/src/rbc-163/rbc_elt.c $OD/src/rbc-163/rbc_vec.c $OD/src/rbc-163/rbc_poly.c \
$OD/src/rbc-163/rbc_qre.c $OD/src/rbc-163/rbc_vspace.c $OD/lib/random_source/random_source.c \
$OD/lib/XKCP/KeccakHash.c $OD/lib/XKCP/KeccakHashtimes4.c $OD/lib/XKCP/KeccakSponge.c \
$OD/lib/XKCP/KeccakSpongetimes4.c $OD/lib/XKCP/SimpleFIPS202.c \
$OD/lib/XKCP/avx2/KeccakP-1600-AVX2.s $OD/lib/XKCP/avx2/KeccakP-1600-times4-SIMD256.c \
$OD/drng.c $OD/auxfunc.c"

gcc -O2 -g $CFLAGS_BASE $R_INCS "$TMP/drv.c" $R_SRCS -Wl,--wrap=get_random_number -lm -o "$TMP/ref_gcc" &
"$CLANG" -O2 -g $CFLAGS_BASE $R_INCS "$TMP/drv.c" $R_SRCS -Wl,--wrap=get_random_number -lm -o "$TMP/ref_clang" &
gcc -O3 -march=x86-64 -mavx2 -mpclmul -msse4.2 -maes -g $CFLAGS_BASE $O_INCS "$TMP/drv.c" $O_SRCS \
    -Wl,--wrap=get_random_number -lm -o "$TMP/opt_gcc" &
wait

"$TMP/opt_gcc" gen_fx "$TMP/fx256.bin" || fail "BRQC-256 fixture generation failed"

# 3. Run Valgrind Memcheck in parallel (Ref gcc/clang static sk expansion + full Opt kem_dec)
VG="valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0"
$VG "$TMP/ref_gcc" vg_parse_clean >/dev/null 2>"$TMP/vg_rg_clean.err" &
$VG "$TMP/ref_gcc" vg_parse_taint >/dev/null 2>"$TMP/vg_rg_taint.err" &
$VG "$TMP/ref_clang" vg_parse_taint >/dev/null 2>"$TMP/vg_rc_taint.err" &
$VG "$TMP/opt_gcc" vg_kem_clean "$TMP/fx256.bin" >/dev/null 2>"$TMP/vg_og_clean.err" &
$VG "$TMP/opt_gcc" vg_kem_taint "$TMP/fx256.bin" >/dev/null 2>"$TMP/vg_og_taint.err" &
wait

# 4. Run 1,000-seed SM3-DRBG refill sweep & RDTSC timing checks sequentially (uncontended CPU)
"$TMP/ref_gcc" sweep >"$TMP/sweep_ref.out" || fail "Reference BRQC-256 refill/RDTSC sweep failed"
"$TMP/opt_gcc" sweep >"$TMP/sweep_opt.out" || fail "Optimized BRQC-256 refill/RDTSC sweep failed"
printf 'timing Ref BRQC-256 (gcc -O2): %s\n' "$(cat "$TMP/sweep_ref.out")"
printf 'timing Opt BRQC-256 (gcc -O3 -mavx2 -mpclmul): %s\n' "$(cat "$TMP/sweep_opt.out")"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "Valgrind verification failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])

def parse_vg(fn):
    txt = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{fn}: missing ERROR SUMMARY"
    supp_ctx = txt.count("rbc_163_vec_set_random_from_support") + txt.count("rbc_vec_set_random_from_support")
    has_addr = "Use of uninitialised value" in txt
    has_jmp = "Conditional jump or move depends on uninitialised" in txt
    return int(m.group(1)), int(m.group(2)), supp_ctx, has_jmp, has_addr

assert parse_vg("vg_rg_clean.err")[:2] == (0, 0)
assert parse_vg("vg_og_clean.err")[:2] == (0, 0)
rg = parse_vg("vg_rg_taint.err")
rc = parse_vg("vg_rc_taint.err")
og = parse_vg("vg_og_taint.err")
for r in (rg, rc, og):
    assert r[0] > 1000 and r[2] >= 5 and r[3] and r[4], r
print(
    f"valgrind(BRQC-256): clean=0/0; Ref_gcc_sk_expand={rg[0]}/{rg[1]}, "
    f"Ref_clang_sk_expand={rc[0]}/{rc[1]}, Opt_gcc_e2e_kem_dec={og[0]}/{og[1]} "
    "(branches + secret-indexed writes in rbc_vec_set_random_from_support confirmed)"
)
PY

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" "$ID" <<'PY' || fail "live sweep summary failed"
import pathlib, re, sys

tmp, ident = pathlib.Path(sys.argv[1]), sys.argv[2]
counts = []
for name in ("sweep_ref.out", "sweep_opt.out"):
    text = (tmp / name).read_text(encoding="utf-8")
    match = re.search(r"SWEEP extra=(\d+)/1000", text)
    assert match, f"{name}: missing live extra-refill count"
    counts.append(int(match.group(1)))
assert counts[0] == counts[1], f"Reference/Optimized deterministic sweep mismatch: {counts}"
print(
    f"CONFIRMED {ident}: rbc_vec_set_random_from_support re-expands static sk_seed on every "
    f"kem_dec across all 6/6 BRQC trees; live isolated-static-expansion sweep extra={counts[0]}/1000 "
    "on both Reference and Optimized (model=24.306648%; RDTSC is not end-to-end kem_dec timing)"
)
PY
exit 0
