#!/bin/sh
# kem-01-8: Across all 12 submitted Aigis-Enc+ trees (Reference, AArch64, AVX2,
# NEON x I, II, III), poly_tomsg() / flipabs() centers at PARAM_Q / 2 = 1664
# and compares < PARAM_Q = 3329 instead of spec §3.1 (p. 9 / PDF p. 11) and
# §9.2.3 (pp. 42-43 / PDF pp. 44-45): centering at (q+1)/2 = 1665 mod+- q and
# comparing t_j < k(q-1)/4 = 3328.
#
# Verifies:
#   1. Source presence in all 12 submitted poly.c files.
#   2. Live execution on all 3 Reference trees (and all 3 AVX2 trees when host
#      CPU supports avx2/bmi2/popcnt/aes), alongside spec-patched controls:
#      - Exhaustive uniform 4-tuple sweep w in [-3329, 3328]: exact 4 boundary
#        flips w in {-2497, -2496, 832, 833} (0->1); patched = 0.
#      - Upper-boundary 1->0 witness (2496, 2496, 2496, 2497): impl=0 vs spec=1;
#        patched = 1.
#      - 1,000 random canonical polynomials (Ref == AVX2 byte-for-byte; both
#        0->1 and 1->0 flips; patched = 0/1000).
#      - Full owcpa_dec: 100 honest sessions (100/100 valid, 0 spec diffs) and
#        1,000 random ciphertexts (shipped disagrees with spec Poly2Pt on ~9.2%
#        / ~17.5% / ~31.9%; patched = 0/1000).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}" || exit 2

ID=kem-01-8
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc_kem01_8.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

IMPL="kem-01/Implementations"

# 1. Source verification across all 12 trees
for n in I II III; do
    for arch in Reference_Implementation Additional_Implementation/aarch64; do
        f="$IMPL/$arch/Aigis-Enc+-$n/poly.c"
        grep -Fq 'r = r - PARAM_Q / 2;' "$f" &&
            grep -Fq 't = (t - PARAM_Q);' "$f" &&
            grep -Fq '(PARAM_Q + 1) / 2' "$f" ||
            { echo "NOT CONFIRMED $ID: $f differs from archive"; exit 1; }
    done
    for arch in Optimized_Implementation/avx2 Additional_Implementation/neon; do
        f="$IMPL/$arch/Aigis-Enc+-$n/poly.c"
        grep -Fq '_mm256_set1_epi16(PARAM_Q / 2)' "$f" &&
            grep -Fq '_mm256_sub_epi16(u, q16x)' "$f" &&
            grep -Fq '(PARAM_Q + 1) / 2' "$f" ||
            { echo "NOT CONFIRMED $ID: $f differs from archive"; exit 1; }
    done
done
echo "source: all 12 Aigis-Enc+ poly.c files center at PARAM_Q / 2 (1664) and compare < PARAM_Q (3329)"

cat <<'EOF' > "$WORK/driver.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "owcpa.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

extern void __real_poly_tomsg(uint8_t msg[SEED_BYTES], const poly *x);

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

/* Exact specification §3.1 / §9.2.3 Poly2Pt(w):
 *   w_tilde_i = (w_i - (q+1)/2) mod+- q, t_j = sum |w_tilde_i|, M_j = (t_j < k(q-1)/4). */
static int spec_abs(int16_t w) {
    int r = (int)w % PARAM_Q;
    if (r < 0) r += PARAM_Q;
    int d = (r - (PARAM_Q + 1) / 2) % PARAM_Q;
    if (d < 0) d += PARAM_Q;
    if (d > PARAM_Q / 2) d -= PARAM_Q;
    return d < 0 ? -d : d;
}

static void spec_poly_tomsg(uint8_t msg[MSG_BYTES], const poly *x) {
    for (int i = 0; i < MSG_BYTES / 4; i++) {
        for (int j = 0; j < 4; j++) {
            uint8_t byte = 0;
            for (int k = 0; k < 8; k++) {
                int base = 128 * i + 8 * j + k;
                int t = spec_abs(x->coeffs[base])
                      + spec_abs(x->coeffs[base + 32])
                      + spec_abs(x->coeffs[base + 64])
                      + spec_abs(x->coeffs[base + 96]);
                if (t < PARAM_Q - 1) byte |= (uint8_t)(1u << k);
            }
            msg[4 * i + j] = byte;
        }
    }
}

static int g_capture = 0;
static poly g_last_mp;
static uint8_t g_last_impl_msg[MSG_BYTES];

void __wrap_poly_tomsg(uint8_t msg[SEED_BYTES], const poly *x) {
    __real_poly_tomsg(msg, x);
    if (g_capture) {
        g_last_mp = *x;
        memcpy(g_last_impl_msg, msg, MSG_BYTES);
    }
}

static void count_bit_flips(const uint8_t spec[MSG_BYTES], const uint8_t impl[MSG_BYTES],
                            int *f01, int *f10) {
    for (int b = 0; b < MSG_BYTES; b++) {
        uint8_t diff = spec[b] ^ impl[b];
        if (!diff) continue;
        for (int k = 0; k < 8; k++) {
            if ((diff >> k) & 1u) {
                if ((spec[b] >> k) & 1u) (*f10)++;
                else (*f01)++;
            }
        }
    }
}

int main(int argc, char **argv) {
    const char *dump_path = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : NULL;
    FILE *df = dump_path ? fopen(dump_path, "wb") : NULL;

    /* 1. Exhaustive uniform 4-tuple sweep w in [-3329, 3328] */
    poly p;
    uint8_t m_impl[MSG_BYTES], m_spec[MSG_BYTES];
    int unif_neg = 0, unif_pos = 0;
    int neg_vals[8], pos_vals[8];
    for (int w = -PARAM_Q; w < PARAM_Q; w++) {
        memset(&p, 0, sizeof(p));
        p.coeffs[0] = (int16_t)w;
        p.coeffs[32] = (int16_t)w;
        p.coeffs[64] = (int16_t)w;
        p.coeffs[96] = (int16_t)w;
        __real_poly_tomsg(m_impl, &p);
        spec_poly_tomsg(m_spec, &p);
        int bi = m_impl[0] & 1;
        int bs = m_spec[0] & 1;
        if (bi != bs) {
            if (w < 0) { if (unif_neg < 8) neg_vals[unif_neg] = w; unif_neg++; }
            else { if (unif_pos < 8) pos_vals[unif_pos] = w; unif_pos++; }
        }
    }

    /* 2. Upper-boundary 1->0 witness (2496, 2496, 2496, 2497) */
    memset(&p, 0, sizeof(p));
    p.coeffs[0] = 2496;
    p.coeffs[32] = 2496;
    p.coeffs[64] = 2496;
    p.coeffs[96] = 2497;
    __real_poly_tomsg(m_impl, &p);
    spec_poly_tomsg(m_spec, &p);
    int w10_spec = m_spec[0] & 1;
    int w10_impl = m_impl[0] & 1;

    /* 3. 1,000 random canonical polynomials */
    uint64_t rng = 0x41700001ULL + (uint64_t)PARAMS * 0x9e3779b97f4a7c15ULL;
    int poly_mm = 0, poly_01 = 0, poly_10 = 0;
    for (int t = 0; t < 1000; t++) {
        for (int i = 0; i < PARAM_N; i++) {
            p.coeffs[i] = (int16_t)(xorshift64(&rng) % PARAM_Q);
        }
        __real_poly_tomsg(m_impl, &p);
        spec_poly_tomsg(m_spec, &p);
        if (df) fwrite(m_impl, 1, MSG_BYTES, df);
        if (memcmp(m_impl, m_spec, MSG_BYTES) != 0) {
            poly_mm++;
            count_bit_flips(m_spec, m_impl, &poly_01, &poly_10);
        }
    }
    if (df) fclose(df);

    /* 4. Full owcpa_dec: 100 honest controls + 1,000 random ciphertexts */
    unsigned char drng_seed[64];
    memset(drng_seed, 0x42 + PARAMS, sizeof(drng_seed));
    init_random_number(&drng_algorithm, drng_seed, sizeof(drng_seed));

    uint8_t pk[PK_BYTES + 32], sk[SK_BYTES + 32], ct[CT_BYTES + 32];
    uint8_t msg_in[MSG_BYTES], msg_out[MSG_BYTES], coins[SEED_BYTES];
    int honest_ok = 0, honest_spec_mm = 0;

    for (int t = 0; t < 100; t++) {
        owcpa_keypair(pk, sk);
        for (int i = 0; i < MSG_BYTES; i++) msg_in[i] = (uint8_t)xorshift64(&rng);
        for (int i = 0; i < SEED_BYTES; i++) coins[i] = (uint8_t)xorshift64(&rng);
        memset(ct, 0, sizeof(ct));
        owcpa_enc(ct, msg_in, pk, coins);
        g_capture = 1;
        owcpa_dec(msg_out, ct, sk);
        g_capture = 0;
        spec_poly_tomsg(m_spec, &g_last_mp);
        if (memcmp(msg_in, msg_out, MSG_BYTES) == 0) honest_ok++;
        if (memcmp(g_last_impl_msg, m_spec, MSG_BYTES) != 0) honest_spec_mm++;
    }

    owcpa_keypair(pk, sk);
    int ct_mm = 0, ct_01 = 0, ct_10 = 0;
    for (int t = 0; t < 1000; t++) {
        memset(ct, 0, sizeof(ct));
        for (int i = 0; i < CT_BYTES; i++) ct[i] = (uint8_t)xorshift64(&rng);
        g_capture = 1;
        owcpa_dec(msg_out, ct, sk);
        g_capture = 0;
        spec_poly_tomsg(m_spec, &g_last_mp);
        if (memcmp(g_last_impl_msg, m_spec, MSG_BYTES) != 0) {
            ct_mm++;
            count_bit_flips(m_spec, g_last_impl_msg, &ct_01, &ct_10);
        }
    }

    printf("unif_neg=%d unif_pos=%d", unif_neg, unif_pos);
    if (unif_neg == 2 && unif_pos == 2) {
        printf(" tuples={%d,%d,%d,%d}", neg_vals[0], neg_vals[1], pos_vals[0], pos_vals[1]);
    }
    printf(" w10=%d->%d rand_poly=%d/1000(0->1:%d,1->0:%d) honest=%d/100(spec_mm=%d) rand_ct=%d/1000(0->1:%d,1->0:%d)\n",
           w10_spec, w10_impl, poly_mm, poly_01, poly_10,
           honest_ok, honest_spec_mm, ct_mm, ct_01, ct_10);
    return 0;
}
EOF

# Build spec-patched copies of Ref and AVX2 poly.c using Python (exact mod+- q centering at (q+1)/2 and threshold < q-1)
patch_ref_poly() {
    src="$1"
    dst="$2"
    python3 -B - "$src" "$dst" <<'PY'
import sys
s = open(sys.argv[1], "r", encoding="utf-8").read()
old1 = "\tr = caddq(x);\r\n\r\n\tr = r - PARAM_Q / 2;"
old1_lf = "\tr = caddq(x);\n\n\tr = r - PARAM_Q / 2;"
new1 = "\tr = caddq(x);\n\tr = caddq(r - 1);\n\tr = r - PARAM_Q / 2;"
if old1 in s:
    s = s.replace(old1, new1, 1)
elif old1_lf in s:
    s = s.replace(old1_lf, new1, 1)
else:
    sys.exit("failed to patch Ref flipabs")
assert "t = (t - PARAM_Q);" in s
s = s.replace("t = (t - PARAM_Q);", "t = (t - (PARAM_Q - 1));", 1)
open(sys.argv[2], "w", encoding="utf-8").write(s)
PY
}

patch_avx2_poly() {
    src="$1"
    dst="$2"
    python3 -B - "$src" "$dst" <<'PY'
import sys
s = open(sys.argv[1], "r", encoding="utf-8").read()
old_fn = "void poly_tomsg(uint8_t msg[64], const poly* r)"
idx = s.find(old_fn)
assert idx != -1
head, tail = s[:idx], s[idx:]
old_step = "\t\t\tv = _mm256_sub_epi16(v, hfq);"
new_step = (
    "\t\t\tv = _mm256_sub_epi16(v, _mm256_set1_epi16(1));\n"
    "\t\t\tmask = _mm256_srai_epi16(v, 15);\n"
    "\t\t\tmask = _mm256_and_si256(mask, q16x);\n"
    "\t\t\tv = _mm256_add_epi16(v, mask);\n"
    "\t\t\tv = _mm256_sub_epi16(v, hfq);"
)
assert tail.count(old_step) == 4, f"expected 4 hfq subs, found {tail.count(old_step)}"
tail = tail.replace(old_step, new_step)
assert "v = _mm256_sub_epi16(u, q16x);" in tail
tail = tail.replace("v = _mm256_sub_epi16(u, q16x);",
                    "v = _mm256_sub_epi16(u, _mm256_set1_epi16(PARAM_Q - 1));", 1)
open(sys.argv[2], "w", encoding="utf-8").write(head + tail)
PY
}

check_shipped_line() {
    label="$1"
    line="$2"
    echo "$label: $line"
    echo "$line" | grep -Fq 'unif_neg=2 unif_pos=2 tuples={-2497,-2496,832,833} w10=1->0 ' &&
        echo "$line" | grep -Fq 'honest=100/100(spec_mm=0) ' ||
        { echo "NOT CONFIRMED $ID: $label shipped output unexpected"; exit 1; }
    rp=$(printf '%s\n' "$line" | sed -n 's/.*rand_poly=\([0-9]*\)\/1000.*/\1/p')
    rc=$(printf '%s\n' "$line" | sed -n 's/.*rand_ct=\([0-9]*\)\/1000.*/\1/p')
    [ -n "$rp" ] && [ "$rp" -gt 40 ] && [ -n "$rc" ] && [ "$rc" -gt 40 ] ||
        { echo "NOT CONFIRMED $ID: $label too few mismatches (rp=$rp rc=$rc)"; exit 1; }
}

check_patched_line() {
    label="$1"
    line="$2"
    echo "$label: $line"
    echo "$line" | grep -Fq 'unif_neg=0 unif_pos=0 w10=1->1 rand_poly=0/1000(0->1:0,1->0:0) honest=100/100(spec_mm=0) rand_ct=0/1000(0->1:0,1->0:0)' ||
        { echo "NOT CONFIRMED $ID: $label patched control failed"; exit 1; }
}

# 2. Reference trees (shipped + patched control; compile shared objects once per level)
for p in 1 2 3; do
    n="$(echo I II III | cut -d' ' -f"$p")"
    d="$IMPL/Reference_Implementation/Aigis-Enc+-$n"
    od="$WORK/ref_o_$p"
    mkdir -p "$od"
    RFLAGS="-O2 -w -I$d -I$d/kat_test -DPARAMS=$p -DUSE_NICCS_API"
    objs=""
    for src in "$WORK/driver.c" "$d/cbd.c" "$d/fips202.c" "$d/reduce.c" "$d/precomp.c" \
               "$d/ntt.c" "$d/polyvec.c" "$d/owcpa.c" "$d/verify.c" "$d/hashkdf.c" \
               "$d/gen_a.c" "$d/pack.c" "$d/kat_test/auxfunc.c" "$d/kat_test/drng.c" "$d/kat_test/rng.c"; do
        obj="$od/$(basename "$src" .c).o"
        "$CC" $RFLAGS -c "$src" -o "$obj"
        objs="$objs $obj"
    done
    "$CC" $RFLAGS -Wl,--wrap=poly_tomsg -o "$WORK/ref_sub_$p" $objs "$d/poly.c"
    line="$("$WORK/ref_sub_$p" "$WORK/ref_poly_$p.bin")"
    check_shipped_line "Ref Aigis-Enc+-$n (shipped)" "$line"

    patch_ref_poly "$d/poly.c" "$WORK/ref_poly_pat_$p.c"
    "$CC" $RFLAGS -Wl,--wrap=poly_tomsg -o "$WORK/ref_pat_$p" $objs "$WORK/ref_poly_pat_$p.c"
    line="$("$WORK/ref_pat_$p")"
    check_patched_line "Ref Aigis-Enc+-$n (patched)" "$line"
done

# 3. AVX2 trees (shipped + patched control + Ref==AVX2 identity check)
avx2_ok=1
for f in avx2 bmi2 popcnt aes; do
    grep -qw "$f" /proc/cpuinfo 2>/dev/null || avx2_ok=0
done

if [ "$avx2_ok" = 1 ]; then
    for p in 1 2 3; do
        n="$(echo I II III | cut -d' ' -f"$p")"
        d="$IMPL/Optimized_Implementation/avx2/Aigis-Enc+-$n"
        od="$WORK/avx_o_$p"
        mkdir -p "$od"
        AFLAGS="-O2 -mavx2 -mbmi2 -mpopcnt -maes -Wno-incompatible-pointer-types -w -I$d -DPARAMS=$p -DUSE_NICCS_API"
        objs=""
        for src in "$WORK/driver.c" "$d/cbd.c" "$d/fips202.c" "$d/precomp.c" "$d/ntt.c" \
                   "$d/polyvec.c" "$d/owcpa.c" "$d/verify.c" "$d/hashkdf.c" "$d/genmatrix.c" \
                   "$d/pack.c" "$d/auxfunc.c" "$d/drng.c" "$d/rng.c"; do
            obj="$od/$(basename "$src" .c).o"
            "$CC" $AFLAGS -c "$src" -o "$obj"
            objs="$objs $obj"
        done
        "$CC" $AFLAGS -Wl,--wrap=poly_tomsg -o "$WORK/avx_sub_$p" $objs "$d/poly.c"
        line="$("$WORK/avx_sub_$p" "$WORK/avx_poly_$p.bin")"
        check_shipped_line "AVX2 Aigis-Enc+-$n (shipped)" "$line"
        cmp -s "$WORK/ref_poly_$p.bin" "$WORK/avx_poly_$p.bin" ||
            { echo "NOT CONFIRMED $ID: Ref vs AVX2 poly_tomsg mismatch at level $n"; exit 1; }

        patch_avx2_poly "$d/poly.c" "$WORK/avx_poly_pat_$p.c"
        "$CC" $AFLAGS -Wl,--wrap=poly_tomsg -o "$WORK/avx_pat_$p" $objs "$WORK/avx_poly_pat_$p.c"
        line="$("$WORK/avx_pat_$p")"
        check_patched_line "AVX2 Aigis-Enc+-$n (patched)" "$line"
    done
    echo "Ref_vs_AVX2_poly_tomsg: byte-identical across 1,000 random canonical polynomials at all 3 levels"
else
    echo "note: AVX2/BMI2/POPCNT/AES unavailable on this CPU; Reference live results and 12-tree source check stand"
fi

echo "ATTACK $ID CONFIRMED: Aigis-Enc+ poly_tomsg() / flipabs() disagrees with spec §3.1/§9.2.3 on both 0->1 and 1->0 boundaries across Reference and AVX2 (all 12 trees by source); honest and spec-patched controls clean"
exit 0
