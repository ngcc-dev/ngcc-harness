#!/bin/sh
# kem-05-4: On x86-64 (and i386), the optimized fixed-point threshold network
# in BIKE-MLThre (mlthre_model.c) compares sign-biased logits with
# ~secure_l32_mask(uy, ux). However, utilities.h implements secure_l32_mask on
# x86-64/i386 with signed `cmp; setl` instead of unsigned `setb`, cancelling
# the 0x80000000U sign bias so ct_gt_i32_mask evaluates unsigned
# `(uint32_t)x > (uint32_t)y`. Non-negative logits can never beat INT32_MIN or
# any negative logit, so mlthre_model_predict_delta fails to return argmax.
#
# Compiles directly against kem-05/Implementations/optimization/bike_kem_ml/
# without relying on Makefile or test_vectors/.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2

ID=kem-05-4
CC=${CC:-gcc}
OPT=kem-05/Implementations/optimization
B="$OPT/bike_kem_ml"

command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
printf '#if !defined(__x86_64__) && !defined(__i386__)\n#error non-x86\n#endif\n' |
  "$CC" -E -x c - >/dev/null 2>&1 || { echo "SKIP $ID: requires x86_64 or i386 target"; exit 77; }

bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

# 1. Verify the cited source lines in mlthre_model.c, utilities.h, decode.c, and export_mlp_to_fixed_c.py.
grep -Fqx 'static uint32_t ct_gt_i32_mask(IN const int32_t x, IN const int32_t y)' "$B/src/decode/mlthre_model.c" &&
grep -Fqx '  const uint32_t ux = ((uint32_t)x) ^ 0x80000000U;' "$B/src/decode/mlthre_model.c" &&
grep -Fqx '  const uint32_t uy = ((uint32_t)y) ^ 0x80000000U;' "$B/src/decode/mlthre_model.c" &&
grep -Fqx '  return ~secure_l32_mask(uy, ux);' "$B/src/decode/mlthre_model.c" &&
grep -Fqx '  int32_t best_logit = INT32_MIN;' "$B/src/decode/mlthre_model.c" &&
grep -Fqx '    const uint32_t gt_mask = ct_gt_i32_mask(logit, best_logit);' "$B/src/decode/mlthre_model.c" &&
grep -Fqx '_INLINE_ uint32_t secure_l32_mask(IN const uint32_t v1, IN const uint32_t v2)' "$B/include/internal/utilities.h" &&
grep -Fq '                       "cset %w[RES], HI; \n"' "$B/include/internal/utilities.h" &&
grep -Fqx '#elif defined(__x86_64__) || defined(__i386__)' "$B/include/internal/utilities.h" &&
grep -Fq '                       "setl %%dl; \n"' "$B/include/internal/utilities.h" &&
grep -Fqx '  return ~((uint32_t)(((uint64_t)v1 - (uint64_t)v2) >> 32));' "$B/include/internal/utilities.h" &&
[ "$(grep -Fxc '    delta = mlthre_model_predict_delta(features);' "$B/src/decode/decode.c")" = 2 ] &&
[ "$(grep -Fxc '  const uint8_t threshold = clamp_threshold((int32_t)base_threshold + delta);' "$B/src/decode/decode.c")" = 2 ] &&
grep -Fqx 'static uint32_t ct_gt_i32_mask(IN const int32_t x, IN const int32_t y)' "$OPT/model/export_mlp_to_fixed_c.py" &&
grep -Fqx '  return ~secure_l32_mask(uy, ux);' "$OPT/model/export_mlp_to_fixed_c.py" ||
  bad "expected source lines not found"

echo "source: mlthre_model.c:1176-1181,1196-1197,1227-1230; utilities.h:158-187; decode.c:466,473,752,760; export_mlp_to_fixed_c.py:133-138 verified"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# Prepare portable-unsigned control headers in $tmp/fixed (disables only the
# x86_64/i386 signed setl branch inside secure_l32_mask).
mkdir -p "$tmp/fixed/tests/FromNIST" "$tmp/common" "$tmp/shipped" "$tmp/patched"
cp -R "$B/include" "$tmp/fixed/include"
cp "$B/tests/FromNIST/rng.h" "$tmp/fixed/tests/FromNIST/rng.h"
awk '
  /^_INLINE_ uint32_t secure_l32_mask\(/ { in_fn = 1 }
  in_fn && /^#elif defined\(__x86_64__\) \|\| defined\(__i386__\)$/ {
    print "#elif 0 /* portable unsigned control */"
    in_fn = 0
    next
  }
  { print }
' "$B/include/internal/utilities.h" > "$tmp/fixed/include/internal/utilities.h"
grep -Fqx '#elif 0 /* portable unsigned control */' "$tmp/fixed/include/internal/utilities.h" ||
  bad "failed to prepare portable-unsigned utilities.h control"

# 2. Standalone argmax_check.c: 5 signed-comparison probes + 2,000 fixed-point model vectors.
cat > "$tmp/argmax_check.c" <<'EOF'
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "mlthre_model.c"

static int32_t ref_predict_delta(const int32_t features[MLTHRE_MODEL_INPUT_DIM])
{
  int32_t x[MLTHRE_MODEL_INPUT_DIM];
  int32_t h1[MLTHRE_MODEL_HIDDEN1_DIM];
  int32_t h2[MLTHRE_MODEL_HIDDEN2_DIM];
  int32_t best_logit = INT32_MIN;
  int32_t best_label = 0;

  for(uint32_t i = 0; i < MLTHRE_MODEL_INPUT_DIM; i++) {
    const int64_t centered = (int64_t)features[i] - feature_means_q[i];
    x[i] = q_down(centered * inv_feature_stds_q[i],
                  MLTHRE_MODEL_NORM_SHIFT - MLTHRE_MODEL_Q_SHIFT);
  }
  for(uint32_t i = 0; i < MLTHRE_MODEL_HIDDEN1_DIM; i++) {
    int64_t acc = b1[i];
    for(uint32_t j = 0; j < MLTHRE_MODEL_INPUT_DIM; j++) {
      acc += q_down((int64_t)w1[i][j] * x[j], MLTHRE_MODEL_Q_SHIFT);
    }
    h1[i] = ct_relu_i32((int32_t)acc);
  }
  for(uint32_t i = 0; i < MLTHRE_MODEL_HIDDEN2_DIM; i++) {
    int64_t acc = b2[i];
    for(uint32_t j = 0; j < MLTHRE_MODEL_HIDDEN1_DIM; j++) {
      acc += q_down((int64_t)w2[i][j] * h1[j], MLTHRE_MODEL_Q_SHIFT);
    }
    h2[i] = ct_relu_i32((int32_t)acc);
  }
  for(uint32_t i = 0; i < MLTHRE_MODEL_OUTPUT_DIM; i++) {
    int64_t acc = b3[i];
    for(uint32_t j = 0; j < MLTHRE_MODEL_HIDDEN2_DIM; j++) {
      acc += q_down((int64_t)w3[i][j] * h2[j], MLTHRE_MODEL_Q_SHIFT);
    }
    const int32_t logit = (int32_t)acc;
    if((i == 0U) || (logit > best_logit)) {
      best_logit = logit;
      best_label = output_labels[i];
    }
  }
  return best_label;
}

static uint32_t xorshift32(uint32_t *state)
{
  uint32_t x = *state;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  *state = x;
  return x;
}

int main(void)
{
  const struct {
    const char *label;
    int32_t     x;
    int32_t     y;
    uint32_t    want;
  } probes[5] = {
    {"-1>1", -1, 1, 0x00000000U},
    {"1>-1", 1, -1, 0xffffffffU},
    {"INT32_MIN>5", INT32_MIN, 5, 0x00000000U},
    {"5>3", 5, 3, 0xffffffffU},
    {"-3>-5", -3, -5, 0xffffffffU},
  };

  int probes_ok = 0;
  int probes_inv = 0;
  for(int i = 0; i < 5; i++) {
    const uint32_t got = ct_gt_i32_mask(probes[i].x, probes[i].y);
    if(got == probes[i].want) {
      probes_ok++;
    } else {
      probes_inv++;
    }
    printf("PROBE %s got=%08x want=%08x\n", probes[i].label, got, probes[i].want);
  }

  uint32_t rng = 0x5eed1234U;
  const uint32_t levels[3] = {1U, 5U, 7U};
  const uint32_t max_w[3]  = {12323U, 40973U, 150001U};
  const uint32_t base_t[3] = {45U, 82U, 145U};

  int wrong = 0;
  const int total = 2000;
  for(int n = 0; n < total; n++) {
    const uint32_t idx = (uint32_t)(n % 3);
    const uint32_t iter = 1U + (xorshift32(&rng) & 1U);
    const uint32_t w_init = (max_w[idx] / 4U) + (xorshift32(&rng) % (max_w[idx] / 3U));
    const uint32_t w_prev = (iter == 1U) ? w_init : (w_init / 4U + (xorshift32(&rng) % (w_init / 2U + 1U)));
    const uint32_t w_curr = (iter == 1U) ? w_init : (xorshift32(&rng) % (w_prev + 1U));
    const uint32_t s_delta = (w_prev > w_curr) ? (w_prev - w_curr) : 0U;
    const uint32_t z0 = xorshift32(&rng) % (w_curr + 1U);
    const uint32_t z1 = w_curr - z0;
    const uint32_t vt = base_t[idx] + (xorshift32(&rng) % 15U);
    const uint32_t lb = base_t[idx] + (xorshift32(&rng) % 15U);
    const uint32_t bt = (vt > lb) ? vt : lb;

    const int32_t features[MLTHRE_MODEL_INPUT_DIM] = {
      (int32_t)(levels[idx] * MLTHRE_MODEL_FEATURE_SCALE),
      (int32_t)(iter * MLTHRE_MODEL_FEATURE_SCALE),
      (int32_t)(w_init * MLTHRE_MODEL_FEATURE_SCALE),
      (int32_t)(w_prev * MLTHRE_MODEL_FEATURE_SCALE),
      (int32_t)(w_curr * MLTHRE_MODEL_FEATURE_SCALE),
      (int32_t)(s_delta * MLTHRE_MODEL_FEATURE_SCALE),
      (int32_t)(z0 * MLTHRE_MODEL_FEATURE_SCALE),
      (int32_t)(z1 * MLTHRE_MODEL_FEATURE_SCALE),
      (int32_t)(vt * MLTHRE_MODEL_FEATURE_SCALE),
      (int32_t)(lb * MLTHRE_MODEL_FEATURE_SCALE),
      (int32_t)(bt * MLTHRE_MODEL_FEATURE_SCALE),
    };

    const int32_t got = mlthre_model_predict_delta(features);
    const int32_t ref = ref_predict_delta(features);
    if(got != ref) {
      wrong++;
    }
  }

  printf("SUMMARY probes_ok=%d probes_inv=%d wrong=%d total=%d\n",
         probes_ok, probes_inv, wrong, total);
  return 0;
}
EOF

BASE_FLAGS="-O3 -std=c99 -DX86_64 -DSECURITY_BITS=128 -DBIKE_MLTHRE_ENABLED=1 -DBIKE_MLTHRE_DELTA_ENABLED=1 -DBIKE_MLTHRE_SAMPLING=0 -DBIKE_L7_REFERENCE_DECODER=1 -DBIKE_L7_DYNAMIC_THRESHOLD=1 -DBIKE_L7_EMPIRICAL_THRESHOLD=0 -DUSE_API_PKC_AUX=1 -DSTANDALONE_IMPL=1"

"$CC" $BASE_FLAGS -I"$B/include" -I"$B/include/internal" -I"$B/src/decode" \
  "$tmp/argmax_check.c" -o "$tmp/argmax_shipped" || bad "failed to build argmax_check (shipped)"
"$CC" $BASE_FLAGS -I"$tmp/fixed/include" -I"$tmp/fixed/include/internal" -I"$B/src/decode" \
  "$tmp/argmax_check.c" -o "$tmp/argmax_fixed" || bad "failed to build argmax_check (fixed)"

out_ship=$("$tmp/argmax_shipped") || bad "argmax_shipped failed"
out_fix=$("$tmp/argmax_fixed") || bad "argmax_fixed failed"

echo "argmax_check (shipped x86_64):"
printf '%s\n' "$out_ship"
echo "argmax_check (portable-unsigned control):"
printf '%s\n' "$out_fix"

printf '%s\n' "$out_ship" | grep -Fqx 'PROBE -1>1 got=ffffffff want=00000000' &&
printf '%s\n' "$out_ship" | grep -Fqx 'PROBE 1>-1 got=00000000 want=ffffffff' &&
printf '%s\n' "$out_ship" | grep -Fqx 'PROBE INT32_MIN>5 got=ffffffff want=00000000' &&
printf '%s\n' "$out_ship" | grep -Fqx 'SUMMARY probes_ok=2 probes_inv=3 wrong=2000 total=2000' ||
  bad "shipped argmax_check did not match expected 3/5 inverted probes and 2000/2000 wrong"

printf '%s\n' "$out_fix" | grep -Fqx 'SUMMARY probes_ok=5 probes_inv=0 wrong=0 total=2000' ||
  bad "portable-unsigned control did not match expected 5/5 right probes and 0/2000 wrong"

# 3. Full optimized SECURITY_BITS=128 KEM build with -DVERBOSE=1 (shipped vs fixed).
cat > "$tmp/kem_driver.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(void)
{
  DRNG_ctx drng_seed;
  unsigned char nonce[64];
  unsigned char seed[64];
  for(int i = 0; i < 16; i++) {
    memcpy(nonce + 4 * i, "seed", 4);
  }
  if(init_random_number(&drng_seed, nonce, sizeof(nonce)) != 0) {
    fprintf(stderr, "init_random_number(drng_seed) failed\n");
    return 2;
  }

  const unsigned long long pk_len = kem_get_pk_len_bytes();
  const unsigned long long sk_len = kem_get_sk_len_bytes();
  const unsigned long long ss_len = kem_get_ss_len_bytes();
  const unsigned long long ct_len = kem_get_ct_len_bytes();

  unsigned char *pk  = (unsigned char *)calloc((size_t)pk_len, 1);
  unsigned char *sk  = (unsigned char *)calloc((size_t)sk_len, 1);
  unsigned char *ct  = (unsigned char *)calloc((size_t)ct_len, 1);
  unsigned char *ss1 = (unsigned char *)calloc((size_t)ss_len, 1);
  unsigned char *ss2 = (unsigned char *)calloc((size_t)ss_len, 1);
  if(!pk || !sk || !ct || !ss1 || !ss2) {
    return 2;
  }

  int failures = 0;
  const int trials = 10;
  for(int t = 0; t < trials; t++) {
    unsigned long long out_pk = 0, out_sk = 0, out_ss1 = 0, out_ct = 0, out_ss2 = 0;
    if(get_random_number(&drng_seed, seed, sizeof(seed) * 8) != 0 ||
       init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) {
      fprintf(stderr, "DRNG failed on trial %d\n", t);
      return 2;
    }
    if(kem_keygen(pk, &out_pk, sk, &out_sk) != 0 ||
       kem_enc(pk, out_pk, ss1, &out_ss1, ct, &out_ct) != 0 ||
       kem_dec(sk, out_sk, ct, out_ct, ss2, &out_ss2) != 0) {
      fprintf(stderr, "KEM API error on trial %d\n", t);
      return 2;
    }
    if(out_ss1 != ss_len || out_ss2 != ss_len || memcmp(ss1, ss2, (size_t)ss_len) != 0) {
      failures++;
    }
  }

  printf("KEM_SUMMARY failures=%d trials=%d\n", failures, trials);
  free(pk);
  free(sk);
  free(ct);
  free(ss1);
  free(ss2);
  return 0;
}
EOF

# Compile the shared objects that do not call secure_l32_mask once, and compile
# the six source files that call secure_l32_mask per variant (shipped vs fixed).
KEM_COMMON="$BASE_FLAGS -DUSE_NIST_RAND -DVERBOSE=1 -I$B/src/third_party_src -I$B/tests/FromNIST -I$B/kat -w"
"$CC" $KEM_COMMON -I"$B/include" -I"$B/include/internal" -c "$B/tests/FromNIST/rng.c" -o "$tmp/common/rng.o" 2>/dev/null || {
  echo "SKIP $ID: OpenSSL headers needed by tests/FromNIST/rng.c"
  exit 77
}

k=0
for f in \
  src/common/cpu_features.c \
  src/common/error.c \
  src/common/utilities.c \
  src/decode/mlthre_sampling.c \
  src/gf2x/gf2x_mul.c \
  src/gf2x/gf2x_mul_portable.c \
  src/gf2x/gf2x_mul_base_portable.c \
  src/gf2x/gf2x_inv.c \
  src/gf2x/gf2x_ksqr_portable.c \
  src/random/sampling.c \
  src/random/sampling_portable.c \
  src/random/aux_prf.c \
  src/third_party_src/auxfunc.c \
  kat/KEM_AlgorithmInstance.c \
  kat/drng.c
do
  "$CC" $KEM_COMMON -I"$B/include" -I"$B/include/internal" -c "$B/$f" -o "$tmp/common/c$k.o" || bad "compile failed ($f)"
  k=$((k + 1))
done

for f in \
  src/gf2x/gf2x_mul_avx2.c \
  src/gf2x/gf2x_ksqr_avx2.c \
  src/random/sampling_avx2.c
do
  "$CC" $KEM_COMMON -I"$B/include" -I"$B/include/internal" -mavx2 -c "$B/$f" -o "$tmp/common/c$k.o" || bad "compile failed ($f)"
  k=$((k + 1))
done

for f in \
  src/gf2x/gf2x_mul_avx512.c \
  src/gf2x/gf2x_ksqr_avx512.c \
  src/random/sampling_avx512.c
do
  "$CC" $KEM_COMMON -I"$B/include" -I"$B/include/internal" -mavx512f -mavx512bw -mavx512dq -c "$B/$f" -o "$tmp/common/c$k.o" || bad "compile failed ($f)"
  k=$((k + 1))
done

"$CC" $KEM_COMMON -I"$B/include" -I"$B/include/internal" -mpclmul -c "$B/src/gf2x/gf2x_mul_base_pclmul.c" -o "$tmp/common/pclmul.o" || bad "compile failed (pclmul)"
"$CC" $KEM_COMMON -I"$B/include" -I"$B/include/internal" -mvpclmulqdq -mavx512f -mavx512bw -mavx512dq -c "$B/src/gf2x/gf2x_mul_base_vpclmul.c" -o "$tmp/common/vpclmul.o" || bad "compile failed (vpclmul)"
"$CC" $KEM_COMMON -I"$B/include" -I"$B/include/internal" -c "$tmp/kem_driver.c" -o "$tmp/common/driver.o" || bad "compile failed (kem_driver)"

build_kem() {
  inc_root=$1
  obj_dir=$2
  out_bin=$3
  inc_flags="-I$inc_root/include -I$inc_root/include/internal"

  "$CC" $KEM_COMMON $inc_flags -c "$B/src/kem.c" -o "$obj_dir/kem.o" || bad "compile failed (kem.c)"
  "$CC" $KEM_COMMON $inc_flags -c "$B/src/decode/decode.c" -o "$obj_dir/decode.o" || bad "compile failed (decode.c)"
  "$CC" $KEM_COMMON $inc_flags -c "$B/src/decode/mlthre_model.c" -o "$obj_dir/mlthre_model.o" || bad "compile failed (mlthre_model.c)"
  "$CC" $KEM_COMMON $inc_flags -c "$B/src/decode/decode_portable.c" -o "$obj_dir/decode_portable.o" || bad "compile failed (decode_portable.c)"
  "$CC" $KEM_COMMON $inc_flags -mavx2 -c "$B/src/decode/decode_avx2.c" -o "$obj_dir/decode_avx2.o" || bad "compile failed (decode_avx2.c)"
  "$CC" $KEM_COMMON $inc_flags -mavx512f -mavx512bw -mavx512dq -c "$B/src/decode/decode_avx512.c" -o "$obj_dir/decode_avx512.o" || bad "compile failed (decode_avx512.c)"

  "$CC" -o "$out_bin" "$obj_dir"/*.o "$tmp/common"/*.o -lcrypto -lm || {
    echo "SKIP $ID: link failed (libcrypto?)"
    exit 77
  }
}

build_kem "$B" "$tmp/shipped" "$tmp/kem_shipped"
build_kem "$tmp/fixed" "$tmp/patched" "$tmp/kem_fixed"

"$tmp/kem_shipped" > "$tmp/ship.log" || bad "kem_shipped run failed"
"$tmp/kem_fixed"   > "$tmp/fix.log"  || bad "kem_fixed run failed"

# Extract active ML threshold calls (iterations 0 and 1, where iteration <= 2U calls mlthre_model_predict_delta).
count_active() {
  awk '
    /ML threshold: base=[0-9]+ delta=[-0-9]+ applied=[0-9]+/ {
      ml = $0
      sub(/.*delta=/, "", ml)
      sub(/ .*/, "", ml)
      have_ml = 1
      next
    }
    have_ml && /Iteration: [01]$/ {
      total++
      if (ml == want) match_cnt++
      have_ml = 0
      next
    }
    /Iteration:/ { have_ml = 0 }
    END { printf "%d %d\n", match_cnt + 0, total + 0 }
  ' want="$2" "$1"
}

grep -Fqx 'KEM_SUMMARY failures=0 trials=10' "$tmp/ship.log" || bad "shipped KEM had decapsulation failures"
grep -Fqx 'KEM_SUMMARY failures=0 trials=10' "$tmp/fix.log"  || bad "fixed KEM had decapsulation failures"

set -- $(count_active "$tmp/ship.log" -1)
ship_match=$1 ship_total=$2
set -- $(count_active "$tmp/fix.log" 0)
fix_match=$1 fix_total=$2

echo "KEM SECURITY_BITS=128 (10 round trips): shipped failures=0/10, active ML calls delta=-1: $ship_match/$ship_total; fixed failures=0/10, active ML calls delta=0: $fix_match/$fix_total"

[ "$ship_total" = 20 ] && [ "$ship_match" = 20 ] ||
  bad "expected 20/20 active ML calls with delta=-1 in shipped build, got $ship_match/$ship_total"
[ "$fix_total" = 20 ] && [ "$fix_match" = 20 ] ||
  bad "expected 20/20 active ML calls with delta=0 in fixed build, got $fix_match/$fix_total"

echo "ATTACK $ID BIKE-MLThre-128 CONFIRMED: 3/5 mixed-sign ct_gt_i32_mask probes inverted, 2000/2000 model vectors wrong (control 0/2000), and 20/20 active ML decapsulation calls returned delta=-1 vs delta=0 (0/10 KEM failures)"
exit 0
