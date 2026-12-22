#!/bin/sh
# kem-19-12: Lore's rej_uniform_q casts uint16_t val (< 65535) to int16_t
# before barrett_reduce, shifting all 32,767 accepted inputs in [32768, 65534]
# down by 1 mod 257 (since 65536 = 255*257 + 1), emitting raw -1 on 127 inputs
# and skewing mod-257 counts to hist[128]=256 and hist[256]=254.
#   1. Source audit across all 24 submitted trees (Ref, AVX, NEON x SM3/SHAKE x L1..L4).
#   2. Exhaustive [0..65535] runtime test of rej_uniform_q on Ref & AVX trees
#      vs unsigned modulo control.
#   3. Downstream -1 vs 256 zero-diff verification across scalar and AVX2 NTT
#      + lore_poly_pack_q_split.
#   4. End-to-end keygen/encaps/decaps check: Ref == AVX2 bit-identical, while
#      unsigned-modulo control changes pk/KATs.
#   5. Exact TVD, entropy loss, R_inf, R_2 metrics across L1..L4.
# Needs gcc, python3, and AVX2; takes ~5 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-19-12
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

BASE="kem-19/Implementations and Test_Vectors/Implementations"

# 1. Source check across all 24 trees
count24=0
for tree in \
  "Reference_Implementation/Lore-SM3" \
  "Reference_Implementation/Lore-SHAKE" \
  "Optimized_Implementation/AVX/Lore-SM3-AVX" \
  "Optimized_Implementation/AVX/Lore-SHAKE-AVX" \
  "Optimized_Implementation/NEON/Lore-SM3-NEON" \
  "Optimized_Implementation/NEON/Lore-SHAKE-NEON"; do
    for lvl in 1 2 3 4; do
        pf="$BASE/$tree/Lore-L$lvl/poly.c"
        rh="$BASE/$tree/Lore-L$lvl/reduce.h"
        [ -f "$pf" ] || bad "$pf missing"
        [ -f "$rh" ] || bad "$rh missing"
        tr -d '\r' <"$pf" | grep -qF 'if (val < 65535)' || bad "$pf missing val < 65535"
        tr -d '\r' <"$pf" | grep -qF 'r[ctr++] = barrett_reduce((int16_t)val);' ||
            bad "$pf missing signed cast barrett_reduce((int16_t)val)"
        tr -d '\r' <"$rh" | grep -qF 'static inline int16_t barrett_reduce(int16_t a)' ||
            bad "$rh missing barrett_reduce(int16_t a)"
        count24=$((count24 + 1))
    done
done
echo "source: all $count24/24 trees (Ref, AVX, NEON x SM3/SHAKE x L1..L4) cast uint16_t to int16_t before barrett_reduce in rej_uniform_q"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

# 2. Driver: exhaustive [0..65535] rej_uniform_q + downstream NTT/pack check + keygen KAT check
cat <<'EOF' >"$tmp/drv.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "reduce.h"
#include "kem.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(void)
{
    /* Part A: exhaustive [0..65535] */
    uint8_t *buf = malloc(65536u * 2u);
    int16_t *out = malloc(65536u * sizeof(int16_t));
    if (!buf || !out) {
        return 2;
    }
    for (unsigned v = 0; v < 65536u; v++) {
        buf[2 * v] = (uint8_t)(v & 0xFFu);
        buf[2 * v + 1] = (uint8_t)(v >> 8);
    }
    unsigned ctr = rej_uniform_q(out, 65536u, buf, 65536u * 2u);
    int raw_neg1 = 0, raw_other_neg = 0, raw_gt256 = 0;
    int raw_cnt[258] = {0}; /* index r+1 for r in [-1, 256] */
    int hist[257] = {0};
    int ctrl_hist[257] = {0};
    for (unsigned i = 0; i < ctr; i++) {
        int r = out[i];
        if (r == -1) {
            raw_neg1++;
        } else if (r < -1) {
            raw_other_neg++;
        } else if (r > 256) {
            raw_gt256++;
        }
        if (r >= -1 && r <= 256) {
            raw_cnt[r + 1]++;
        }
        int m = r % 257;
        if (m < 0) {
            m += 257;
        }
        hist[m]++;
    }
    for (unsigned v = 0; v < 65535u; v++) {
        ctrl_hist[v % 257]++;
    }
    int ok_mod = (ctr == 65535u && raw_other_neg == 0 && raw_gt256 == 0);
    int ok_ctrl = 1;
    for (int r = 0; r < 257; r++) {
        if (ctrl_hist[r] != 255) {
            ok_ctrl = 0;
        }
    }
#ifdef UNSIGNED_PATCH
    int expect_neg1 = 0, expect_256_raw = 255, expect_128 = 255, expect_256 = 255;
#else
    int expect_neg1 = 127, expect_256_raw = 127, expect_128 = 256, expect_256 = 254;
#endif
    if (raw_neg1 != expect_neg1 || raw_cnt[257] != expect_256_raw ||
        hist[128] != expect_128 || hist[256] != expect_256) {
        ok_mod = 0;
    }
    for (int r = 0; r < 256; r++) {
        if (r != 128 && (hist[r] != 255 || raw_cnt[r + 1] != 255)) {
            ok_mod = 0;
        }
    }

    /* Part B: downstream NTT + lore_poly_pack_q_split -1 vs 256 zero-diff check */
    poly a_raw, a_canon, b, r1, r2;
    int neg1_slots = 0;
    for (int i = 0; i < LORE_N; i++) {
        /* Place real rej_uniform_q outputs including -1 entries (indices 32768 + 257*k - 129) */
        int idx = (i < 127) ? (32896 + 257 * i) : i;
        if (idx >= 65535) {
            idx = i;
        }
        a_raw.coeffs[i] = out[idx];
        if (a_raw.coeffs[i] == -1) {
            neg1_slots++;
            a_canon.coeffs[i] = 256;
        } else {
            a_canon.coeffs[i] = a_raw.coeffs[i];
        }
        b.coeffs[i] = (int16_t)((i * 37 + 13) % 257);
    }
    poly_ntt(&b);
    poly_pointwise_montgomery(&r1, &a_raw, &b);
    poly_pointwise_montgomery(&r2, &a_canon, &b);
    poly_invntt_tomont(&r1);
    poly_invntt_tomont(&r2);
    poly_reduce(&r1);
    poly_reduce(&r2);

    unsigned char m1[LORE_N], m2[LORE_N], ov1[LORE_N], ov2[LORE_N];
    memset(ov1, 0, sizeof ov1);
    memset(ov2, 0, sizeof ov2);
    size_t ob1 = lore_poly_pack_q_split(m1, ov1, &r1);
    size_t ob2 = lore_poly_pack_q_split(m2, ov2, &r2);
    int ntt_diff = (ob1 != ob2 || memcmp(m1, m2, LORE_N) != 0 ||
                    memcmp(ov1, ov2, (ob1 + 7) / 8) != 0);
    for (int i = 0; i < LORE_N; i++) {
        int c1 = r1.coeffs[i] % 257; if (c1 < 0) c1 += 257;
        int c2 = r2.coeffs[i] % 257; if (c2 < 0) c2 += 257;
        if (c1 != c2) {
            ntt_diff = 1;
        }
    }

    /* Part C: deterministic keygen/encaps/decaps + pk prefix digest */
    unsigned char coins_kg[2 * LORE_SYMBYTES], coins_enc[LORE_SYMBYTES];
    for (size_t i = 0; i < sizeof coins_kg; i++) {
        coins_kg[i] = (unsigned char)(0x10 + i);
    }
    for (size_t i = 0; i < sizeof coins_enc; i++) {
        coins_enc[i] = (unsigned char)(0x80 + i);
    }
    unsigned char pk[LORE_KEM_PUBLICKEYBYTES], sk[LORE_KEM_SECRETKEYBYTES];
    unsigned char ct[LORE_CIPHERTEXTBYTES], ss1[LORE_SSBYTES], ss2[LORE_SSBYTES];
    crypto_kem_keypair_derand(pk, sk, coins_kg);
    crypto_kem_enc_derand(ct, ss1, pk, coins_enc);
    crypto_kem_dec(ss2, ct, sk);
    int kem_ok = (memcmp(ss1, ss2, LORE_SSBYTES) == 0);

    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < LORE_KEM_PUBLICKEYBYTES; i++) {
        h ^= pk[i];
        h *= 1099511628211ULL;
    }

    printf("RESULT %s ctr=%u raw_neg1=%d raw_256=%d hist_128=%d hist_256=%d ok_mod=%d ok_ctrl=%d neg1_slots=%d ntt_diff=%d kem_ok=%d pk_fnv=%016llx\n",
           IMPL_LABEL, ctr, raw_neg1, raw_cnt[257], hist[128], hist[256], ok_mod, ok_ctrl,
           neg1_slots, ntt_diff, kem_ok, (unsigned long long)h);

    free(buf);
    free(out);
    return (ok_mod && ok_ctrl && ntt_diff == 0 && kem_ok) ? 0 : 1;
}
EOF

# Create unsigned-modulo patched poly.c copies for Ref-SHAKE-L1 and Ref-SM3-L1 controls
patch_poly() {
    src=$1 dst=$2
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$src" "$dst" <<'PY' || bad "patch $src failed"
import sys
s = open(sys.argv[1], "r", encoding="utf-8", newline="").read()
old = "r[ctr++] = barrett_reduce((int16_t)val);"
new = "r[ctr++] = (int16_t)(val % 257u);"
assert old in s
open(sys.argv[2], "w", encoding="utf-8", newline="").write(s.replace(old, new, 1))
PY
}
patch_poly "$BASE/Reference_Implementation/Lore-SHAKE/Lore-L1/poly.c" "$tmp/poly_shake_u.c"
patch_poly "$BASE/Reference_Implementation/Lore-SM3/Lore-L1/poly.c" "$tmp/poly_sm3_u.c"

build_and_run() {
    label=$1 dir=$2 backend=$3 extra=$4 poly_override=$5
    poly_c="$dir/poly.c"
    [ -n "$poly_override" ] && poly_c="$poly_override"
    set -- "$dir/kem.c" "$dir/pke.c" "$dir/indcpa.c" "$dir/polyvec.c" "$poly_c" \
           "$dir/ntt.c" "$dir/reduce.c" "$dir/toomcook.c" "$dir/sampler.c" \
           "$dir/verify.c" "$dir/bch_codec.c" "$dir/randombytes.c" "$dir/drng.c"
    if [ "$backend" = "SM3" ]; then
        set -- "$@" "$dir/symmetric-sm3.c" "$dir/sm3_xof.c" "$dir/sm3.c" "$dir/auxfunc.c"
        [ -f "$dir/simd/sm3_avx2.c" ] && set -- "$@" "$dir/simd/sm3_avx2.c"
    else
        set -- "$@" "$dir/symmetric-shake.c" "$dir/fips202.c"
        [ -f "$dir/simd/shake_avx2.c" ] && set -- "$@" "$dir/simd/shake_avx2.c"
    fi
    [ -f "$dir/simd/poly_mul_ntt_avx2.c" ] && set -- "$@" "$dir/simd/poly_mul_ntt_avx2.c"
    # shellcheck disable=SC2086
    gcc -O2 $extra -w -DLORE_LEVEL=1 -DLORE_USE_API_PKC_DRNG -DIMPL_LABEL="\"$label\"" \
        -I"$dir" -I"$dir/simd" -Iapi "$tmp/drv.c" "$@" -o "$tmp/bin_$label" >"$tmp/cc_$label.log" 2>&1 || return 1
    "$tmp/bin_$label" >"$tmp/out_$label" 2>&1
}

build_and_run "REF-SM3-L1"    "$BASE/Reference_Implementation/Lore-SM3/Lore-L1"           SM3   "" "" &
build_and_run "REF-SHAKE-L1"  "$BASE/Reference_Implementation/Lore-SHAKE/Lore-L1"         SHAKE "" "" &
build_and_run "AVX-SM3-L1"    "$BASE/Optimized_Implementation/AVX/Lore-SM3-AVX/Lore-L1"   SM3   "-DLORE_USE_AVX2 -DLORE_USE_AVX2_SM3 -mavx2" "" &
build_and_run "AVX-SHAKE-L1"  "$BASE/Optimized_Implementation/AVX/Lore-SHAKE-AVX/Lore-L1" SHAKE "-DLORE_USE_AVX2_SHAKE -DLORE_USE_AVX2_POLYMUL_NTT -mavx2" "" &
build_and_run "CTRL-SM3-L1"   "$BASE/Reference_Implementation/Lore-SM3/Lore-L1"           SM3   "-DUNSIGNED_PATCH" "$tmp/poly_sm3_u.c" &
build_and_run "CTRL-SHAKE-L1" "$BASE/Reference_Implementation/Lore-SHAKE/Lore-L1"         SHAKE "-DUNSIGNED_PATCH" "$tmp/poly_shake_u.c" &
wait

: >"$tmp/all.out"
for lbl in REF-SM3-L1 AVX-SM3-L1 CTRL-SM3-L1 REF-SHAKE-L1 AVX-SHAKE-L1 CTRL-SHAKE-L1; do
    [ -s "$tmp/out_$lbl" ] || { cat "$tmp/cc_$lbl.log"; bad "$lbl build/run failed"; }
    cat "$tmp/out_$lbl" | tee -a "$tmp/all.out"
done

# 3. Verify all runtime assertions and print exact statistical metrics across L1..L4
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp/all.out" <<'PY' || bad "verification failed"
import math, sys
from collections import Counter

rows = {}
for line in open(sys.argv[1]):
    parts = line.strip().split()
    if parts and parts[0] == "RESULT":
        lbl = parts[1]
        rows[lbl] = dict(kv.split("=") for kv in parts[2:])

for lbl in ("REF-SM3-L1", "AVX-SM3-L1", "REF-SHAKE-L1", "AVX-SHAKE-L1"):
    d = rows[lbl]
    assert d["ctr"] == "65535" and d["raw_neg1"] == "127" and d["raw_256"] == "127"
    assert d["hist_128"] == "256" and d["hist_256"] == "254"
    assert d["ok_mod"] == "1" and d["ok_ctrl"] == "1" and d["ntt_diff"] == "0" and d["kem_ok"] == "1"
    assert int(d["neg1_slots"]) == 127

for backend in ("SM3", "SHAKE"):
    r = rows[f"REF-{backend}-L1"]
    a = rows[f"AVX-{backend}-L1"]
    c = rows[f"CTRL-{backend}-L1"]
    assert c["raw_neg1"] == "0" and c["hist_128"] == "255" and c["hist_256"] == "255" and c["ok_mod"] == "1" and c["kem_ok"] == "1"
    assert r["pk_fnv"] == a["pk_fnv"], f"Ref vs AVX mismatch on {backend}"
    assert r["pk_fnv"] != c["pk_fnv"], f"Unsigned control did not change pk on {backend}"

def to_i16(x):
    return x - 65536 if x >= 32768 else x

def barrett(a):
    t = to_i16(a)
    t = to_i16((t & 0xFF) - (t >> 8))
    t = to_i16((t & 0xFF) - (t >> 8))
    return t

modq = Counter(barrett(v) % 257 for v in range(65535))
N = 65535
tvd = 0.5 * sum(abs(modq[r] / N - 1.0 / 257.0) for r in range(257))
h_loss = math.log2(257) + sum((modq[r] / N) * math.log2(modq[r] / N) for r in range(257))
r_inf = max((modq[r] / N) * 257.0 for r in range(257))
r_2 = sum(((modq[r] / N) ** 2) * 257.0 for r in range(257))
assert abs(tvd - 1.0 / 65535.0) < 1e-12
print(f"METRICS per-coeff: TVD={tvd:.6e} H_loss={h_loss:.6e} bits R_inf={r_inf:.6f} R_2={r_2:.9f}")
for lvl, n, k in ((1, 512, 1), (2, 512, 2), (3, 512, 3), (4, 768, 3)):
    m = n * k * k
    hl = m * h_loss
    assert hl < 6e-4
    print(f"  Lore-L{lvl} (m={m}): H_loss={hl:.3e} bits R_inf^m={r_inf**m:.3e} R_2^m={r_2**m:.6f}")
PY

echo "ATTACK $ID Lore rej_uniform_q signed cast CONFIRMED: all 24 trees emit raw -1 (127/65535) and skew mod-257 counts to hist[128]=256, hist[256]=254 (TVD=1.526e-5/coeff, H_loss<6e-4 bits/matrix); scalar & AVX2 NTT/packing handle -1 with 0 diff; Ref==AVX2 bit-identical while unsigned modulo changes pk/KATs"
exit 0
