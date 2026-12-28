#!/bin/sh
# kem-04-11 (BAG-Piglet): ffi_vec_set_random_from_support_using_shake exhibits
# three defects across all 8 submitted trees ({Reference,Optimized}_Implementation/
# bag_piglet{128,256,384,512}):
#   1. Zero elimination and 2x index-periodic bias (ffi_vec.c:145,154-158),
#      making P_np(0)=0 and P_np(s_{i%r})=2/2^r instead of 1/2^r.
#   2. XOF offset-0 reuse (ffi_vec.c:114-115,127-131,140), copying
#      random_lin_comb from output+0 instead of output+count (yielding 100%
#      deterministic pivot-parity prediction of k=0 on even-n 256/384 when
#      collision-free).
#   3. Unrejected byte-modulo pivot indexing (ffi_vec.c:121-122 vs DRNG
#      sibling guard at :314), biasing pivot indices < (256 % PARAM_N).
#
# Verifies source byte-identity across all 8 trees, then compiles and runs all
# 8 unmodified trees plus 4 patched Reference controls inside mktemp -d.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-cc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP kem-04-11: C compiler unavailable"; exit 77; }

fail() {
  echo "FAIL kem-04-11: $1" >&2
  exit 1
}

IMPL="$ROOT/kem-04/Implementations"
REF128="$IMPL/Reference_Implementation/bag_piglet128"
[ -d "$REF128" ] || fail "BAG-Piglet implementation tree not found under $IMPL"

# 1. Source and 8-tree byte-identity check
count=0
for t in Reference_Implementation Optimized_Implementation; do
  for l in 128 256 384 512; do
    d="$IMPL/$t/bag_piglet$l"
    [ -f "$d/src/ffi/ffi_vec.c" ] || fail "missing $d/src/ffi/ffi_vec.c"
    [ -f "$d/src/scheme/bag_piglet.c" ] || fail "missing $d/src/scheme/bag_piglet.c"
    cmp -s "$REF128/src/ffi/ffi_vec.c" "$d/src/ffi/ffi_vec.c" || fail "$t/bag_piglet$l ffi_vec.c differs"
    cmp -s "$REF128/src/scheme/bag_piglet.c" "$d/src/scheme/bag_piglet.c" || fail "$t/bag_piglet$l bag_piglet.c differs"
    count=$((count + 1))
  done
done
[ "$count" = 8 ] || fail "expected 8 trees, found $count"

FV="$REF128/src/ffi/ffi_vec.c"
BP="$REF128/src/scheme/bag_piglet.c"
grep -Fq 'if(ffi_elt_is_zero(&o->data[position % size])) {' "$FV" || fail "unrejected modulo pivot line not found"
grep -Fq 'if(position < size * (256 / size) && ffi_elt_is_zero(&o->data[position % size])) {' "$FV" || fail "DRNG sibling guard not found"
grep -Fq 'memcpy(random_lin_comb, output, random_lin_comb_size);' "$FV" || fail "offset-0 reuse line not found"
grep -Fq 'ffi_vec_set_coeff(o, ffi_vec_coeff_const(support, i % rank), i);' "$FV" || fail "index-periodic pre-fill/zero-elimination line not found"
calls=$(grep -c 'ffi_vec_set_random_from_support_using_shake(' "$BP")
[ "$calls" = 7 ] || fail "expected 7 sampler call sites in bag_piglet.c, got $calls"
echo "source: 8/8 trees share byte-identical ffi_vec.c and bag_piglet.c (7 call sites; unrejected modulo, offset-0 reuse, zero elimination)"

if command -v pdftotext >/dev/null 2>&1 && [ -f "$ROOT/kem-04/kem-04-spec.pdf" ]; then
  if pdftotext -layout -f 5 -l 6 "$ROOT/kem-04/kem-04-spec.pdf" - 2>/dev/null | grep -Fq 'sampling uniformly'; then
    echo "spec: kem-04-spec.pdf (PDF pp. 5-6 / printed pp. 4-5) specifies uniform sampling over fixed-rank support sets"
  fi
fi

# 2. Build and run all 8 unmodified trees + 4 patched Reference controls in mktemp -d
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT INT TERM

cat > "$tmp/driver.c" <<'EOF'
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bag_piglet.h"
#include "drng.h"
#include "ffi_elt.h"
#include "ffi_field.h"
#include "ffi_vec.h"
#include "parameters.h"
#include "parsing.h"

DRNG_ctx drng_algorithm;

#ifndef PIGLET_LABEL
#define PIGLET_LABEL "bag_piglet"
#endif
#ifndef IS_PATCHED
#define IS_PATCHED 0
#endif

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t splitmix64(void) {
  uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

static void fill_bytes(unsigned char *buf, size_t n) {
  size_t i = 0;
  while (i < n) {
    uint64_t v = splitmix64();
    size_t chunk = (n - i < 8) ? (n - i) : 8;
    memcpy(buf + i, &v, chunk);
    i += chunk;
  }
}

static int elt_eq(const ffi_elt *a, const ffi_elt *b) {
  ffi_elt diff;
  ffi_elt_add(&diff, a, b);
  return ffi_elt_is_zero(&diff);
}

static void make_basis(ffi_vec *support, unsigned int rank) {
  ffi_vec_init(support);
  ffi_vec_set_length(support, rank);
  unsigned char raw[FFI_ELT_BYTES];
  for (unsigned int j = 0; j < rank; ++j) {
    memset(raw, 0, sizeof(raw));
    raw[j / 8] = (unsigned char)(1U << (j % 8));
    ffi_elt e = uchar_array_to_ffi_elt(raw);
    ffi_vec_set_coeff(support, &e, j);
  }
}

/* Reconstruct exact pivot indices placed by the sampler for a given output buffer */
static int find_pivots(const unsigned char *output, unsigned int size,
                       unsigned int rank, int patched,
                       unsigned int *piv_idx, int *no_refill, int *no_coll_first_r) {
  unsigned char used[256];
  memset(used, 0, sizeof(used));
  unsigned int i = 0, j = 0;
  unsigned int limit = size * (256U / size);
  *no_refill = 1;
  *no_coll_first_r = 1;
  while (i != rank) {
    unsigned int pos = output[j];
    int accept = patched ? (pos < limit) : 1;
    if (accept && !used[pos % size]) {
      used[pos % size] = 1;
      piv_idx[i] = pos % size;
      ++i;
    } else if (j < rank) {
      *no_coll_first_r = 0;
    }
    ++j;
    if (j >= 2U * rank && i != rank) {
      *no_refill = 0;
    }
    if (j >= 2048U) return -1;
  }
  return 0;
}

static void measure_periodic(unsigned int rank, int trials,
                             long *zero_all_out, double *p_np_zero_out,
                             double *p_np_per_out) {
  ffi_vec support, v;
  make_basis(&support, rank);
  ffi_vec_init(&v);
  unsigned char buf[4096];
  unsigned int piv[16];
  long zero_all = 0, np_total = 0, np_zero = 0, np_per = 0;

  for (int t = 0; t < trials; ++t) {
    int nr = 0, nc = 0;
    fill_bytes(buf, sizeof(buf));
    if (find_pivots(buf, PARAM_N, rank, IS_PATCHED, piv, &nr, &nc) != 0) abort();
    unsigned char is_piv[256];
    memset(is_piv, 0, sizeof(is_piv));
    for (unsigned int j = 0; j < rank; ++j) is_piv[piv[j]] = 1;

    ffi_vec_set_zero(&v, PARAM_N);
    ffi_vec_set_random_from_support_using_shake(&v, PARAM_N, &support, rank, buf);

    for (unsigned int i = 0; i < PARAM_N; ++i) {
      ffi_elt c = ffi_vec_get_coeff(&v, i);
      int z = ffi_elt_is_zero(&c);
      if (z) zero_all++;
      if (!is_piv[i]) {
        np_total++;
        if (z) np_zero++;
        ffi_elt target = ffi_vec_get_coeff(&support, i % rank);
        if (elt_eq(&c, &target)) np_per++;
      }
    }
  }
  *zero_all_out = zero_all;
  *p_np_zero_out = (double)np_zero / (double)np_total;
  *p_np_per_out = (double)np_per / (double)np_total;
  ffi_vec_clear(&v);
  ffi_vec_clear(&support);
}

int main(void) {
  unsigned char drng_seed[48];
  for (int i = 0; i < 48; ++i) drng_seed[i] = (unsigned char)(0x21 + 5 * i);
  if (init_random_number(&drng_algorithm, drng_seed, sizeof(drng_seed)) != 0) return 2;
  ffi_field_init();

  /* Defect 1: Zero elimination & 2x index-periodic bias (r_enc = WEIGHT_R1_VALUES, r_key = WEIGHT_X_VALUES) */
  long z_r1 = 0, z_x = 0;
  double pz_r1 = 0.0, pp_r1 = 0.0, pz_x = 0.0, pp_x = 0.0;
  measure_periodic(WEIGHT_R1_VALUES, 3000, &z_r1, &pz_r1, &pp_r1);
  measure_periodic(WEIGHT_X_VALUES, 3000, &z_x, &pz_x, &pp_x);

  /* End-to-end bag_piglet_pke_keygen zero check over 200 keys */
  long kg_zeros = 0;
  long kg_coords = 200L * PARAM_N;
  for (int t = 0; t < 200; ++t) {
    unsigned char seed[SEEDEXPANDER_SEED_BYTES];
    unsigned char pk[CPAPKE_PK_SIZE], sk[CPAPKE_SK_SIZE];
    unsigned char parsed_seed[SEEDEXPANDER_SEED_BYTES];
    ffi_vec x[1] = {{0}};
    fill_bytes(seed, sizeof(seed));
    bag_piglet_pke_keygen(pk, sk, seed);
    bag_piglet_key_from_string(parsed_seed, x, sk, 1);
    for (unsigned int i = 0; i < PARAM_N; ++i) {
      ffi_elt c = ffi_vec_get_coeff(&x[0], i);
      if (ffi_elt_is_zero(&c)) kg_zeros++;
    }
    ffi_vec_clear(&x[0]);
  }

  /* Defect 2: XOF offset-0 reuse & even-n deterministic pivot-parity prediction */
  const unsigned int r = WEIGHT_X_VALUES;
  ffi_vec support, v1, v2;
  make_basis(&support, r);
  ffi_vec_init(&v1);
  ffi_vec_init(&v2);
  unsigned char buf1[4096], buf2[4096];
  unsigned int piv[16];
  int nr_trials = 0, k0_same = 0, k1_same = 0;
  int nocoll_trials = 0, pred_hits = 0;

  for (int t = 0; t < 1500; ++t) {
    int nr = 0, nc = 0;
    fill_bytes(buf1, sizeof(buf1));
    if (find_pivots(buf1, PARAM_N, r, IS_PATCHED, piv, &nr, &nc) != 0) abort();
    if (!nr) continue;

    memcpy(buf2, buf1, sizeof(buf1));
    for (size_t b = 2U * r; b < sizeof(buf2); ++b) buf2[b] ^= 0xFFU;

    ffi_vec_set_zero(&v1, PARAM_N);
    ffi_vec_set_zero(&v2, PARAM_N);
    ffi_vec_set_random_from_support_using_shake(&v1, PARAM_N, &support, r, buf1);
    ffi_vec_set_random_from_support_using_shake(&v2, PARAM_N, &support, r, buf2);

    unsigned char is_piv[256];
    memset(is_piv, 0, sizeof(is_piv));
    for (unsigned int j = 0; j < r; ++j) is_piv[piv[j]] = 1;
    unsigned int np0 = 0, np1 = 0;
    int found = 0;
    for (unsigned int i = 0; i < PARAM_N && found < 2; ++i) {
      if (!is_piv[i]) {
        if (found == 0) np0 = i;
        else np1 = i;
        found++;
      }
    }
    nr_trials++;
    ffi_elt a0 = ffi_vec_get_coeff(&v1, np0);
    ffi_elt b0 = ffi_vec_get_coeff(&v2, np0);
    ffi_elt a1 = ffi_vec_get_coeff(&v1, np1);
    ffi_elt b1 = ffi_vec_get_coeff(&v2, np1);
    if (elt_eq(&a0, &b0)) k0_same++;
    if (elt_eq(&a1, &b1)) k1_same++;

    if (nc) {
      nocoll_trials++;
      ffi_elt pred = ffi_vec_get_coeff(&support, np0 % r);
      for (unsigned int j = 0; j < r; ++j) {
        if ((piv[j] & 1U) == 1U) {
          ffi_elt sj = ffi_vec_get_coeff(&support, j);
          ffi_elt_add(&pred, &pred, &sj);
        }
      }
      if (ffi_elt_is_zero(&pred)) {
        pred = ffi_vec_get_coeff(&support, np0 % r);
      }
      if (elt_eq(&a0, &pred)) pred_hits++;
    }
  }

  /* Defect 3: Unrejected byte-modulo pivot bias (i < rem vs i >= rem, i % r != 0) */
  const unsigned int rem = 256U % PARAM_N;
  long c_lo = 0, c_hi = 0, n_lo = 0, n_hi = 0;
  for (unsigned int i = 0; i < PARAM_N; ++i) {
    if (i % r == 0) continue;
    if (i < rem) n_lo++; else n_hi++;
  }
  const int mod_trials = 20000;
  ffi_elt s0 = ffi_vec_get_coeff(&support, 0);
  for (int t = 0; t < mod_trials; ++t) {
    fill_bytes(buf1, sizeof(buf1));
    ffi_vec_set_zero(&v1, PARAM_N);
    ffi_vec_set_random_from_support_using_shake(&v1, PARAM_N, &support, r, buf1);
    for (unsigned int i = 0; i < PARAM_N; ++i) {
      if (i % r == 0) continue;
      ffi_elt ci = ffi_vec_get_coeff(&v1, i);
      if (elt_eq(&ci, &s0)) {
        if (i < rem) c_lo++; else c_hi++;
      }
    }
  }
  double rate_lo = (double)c_lo / ((double)mod_trials * (double)n_lo);
  double rate_hi = (double)c_hi / ((double)mod_trials * (double)n_hi);
  double mod_ratio = rate_lo / rate_hi;

  ffi_vec_clear(&v1);
  ffi_vec_clear(&v2);
  ffi_vec_clear(&support);

  printf("RESULT %s n=%d r_r1=%d r_x=%d "
         "z_r1=%ld p_np0_r1=%.4f p_per_r1=%.4f "
         "z_x=%ld p_np0_x=%.4f p_per_x=%.4f "
         "kg_zeros=%ld/%ld "
         "k0_same=%d/%d k1_same=%d/%d "
         "pred_hits=%d/%d mod_ratio=%.3f\n",
         PIGLET_LABEL, PARAM_N, WEIGHT_R1_VALUES, WEIGHT_X_VALUES,
         z_r1, pz_r1, pp_r1,
         z_x, pz_x, pp_x,
         kg_zeros, kg_coords,
         k0_same, nr_trials, k1_same, nr_trials,
         pred_hits, nocoll_trials, mod_ratio);
  return 0;
}
EOF

# Helper python script to produce the patched ffi_vec.c control cleanly
cat > "$tmp/patch_ffi_vec.py" <<'EOF'
import sys
src = open(sys.argv[1], "r", encoding="utf-8").read()

old_piv = "    if(ffi_elt_is_zero(&o->data[position % size])) {"
new_piv = "    if(position < size * (256 / size) && ffi_elt_is_zero(&o->data[position % size])) {"
assert src.count(old_piv) == 1, "pivot guard anchor mismatch"
src = src.replace(old_piv, new_piv, 1)

old_off = "  memcpy(random_lin_comb, output, random_lin_comb_size);"
new_off = "  memcpy(random_lin_comb, output + count, random_lin_comb_size);"
assert src.count(old_off) == 1, "offset-0 anchor mismatch"
src = src.replace(old_off, new_off, 1)

old_loop = """  unsigned int k = 0;
  for(i = 0; i < size; ++i) {
    if(ffi_elt_is_zero(&o->data[i])) {
      ffi_vec_set_coeff(o, ffi_vec_coeff_const(support, i % rank), i);
      for(j = 0; j < rank; ++j) {
        if((random_lin_comb[k * rank + j] % FIELD_Q) == 1) {
          ffi_elt_add(&o->data[i], ffi_vec_coeff_const(support, j), &o->data[i]);
        }
      }
      ++k;
    }
  }
  for(i = 0; i < size; ++i) {
    if(ffi_elt_is_zero(&o->data[i])) {
      ffi_vec_set_coeff(o, ffi_vec_coeff_const(support, i % rank), i);
    }
  }"""

new_loop = """  unsigned int k = 0;
  for(i = 0; i < size; ++i) {
    if(ffi_elt_is_zero(&o->data[i])) {
      for(j = 0; j < rank; ++j) {
        if((random_lin_comb[k * rank + j] % FIELD_Q) == 1) {
          ffi_elt_add(&o->data[i], ffi_vec_coeff_const(support, j), &o->data[i]);
        }
      }
      ++k;
    }
  }"""

assert src.count(old_loop) == 1, "periodic/zero-elimination anchor mismatch"
src = src.replace(old_loop, new_loop, 1)
open(sys.argv[2], "w", encoding="utf-8").write(src)
EOF

build_run() {
  t=$1 l=$2 mode=$3
  D="$IMPL/$t/bag_piglet$l"
  out="$tmp/$t-$l-$mode"
  flags="-O3"
  case $(uname -m) in x86_64|amd64|i?86) flags="-O3 -mpclmul" ;; esac
  vec="$D/src/ffi/ffi_vec.c"
  patched_flag=0
  if [ "$mode" = patched ]; then
    python3 -B "$tmp/patch_ffi_vec.py" "$vec" "$out-ffi_vec.c" || return 1
    vec="$out-ffi_vec.c"
    patched_flag=1
  fi
  lbl="bag_piglet${l}"
  [ "$t" = Optimized_Implementation ] && lbl="${lbl}-opt"
  [ "$t" = Reference_Implementation ] && lbl="${lbl}-ref"
  [ "$mode" = patched ] && lbl="bag_piglet${l}-patched"
  "$CC" $flags -std=gnu11 -w -DBAG_PIGLET_KAT=1 \
    -DPIGLET_LABEL="\"$lbl\"" -DIS_PATCHED="$patched_flag" \
    -I"$D/src/common" -I"$D/src/scheme" -I"$D/src/ffi" -I"$D/src/rbc" \
    -I"$D/src/kat" -I"$D/lib/api_pkc" -I"$D/lib/randombytes" \
    -o "$out" "$tmp/driver.c" \
    "$D/src/common/aes256ctr.c" "$D/src/common/augabidulin.c" "$D/src/common/ccakem.c" \
    "$D/src/common/ccapke.c" "$D/src/common/gabidulin.c" "$D/src/common/parsing.c" \
    "$D/src/common/q_polynomial.c" "$D/src/common/tools.c" \
    "$D/src/ffi/ffi_elt.c" "$D/src/ffi/ffi_field.c" "$vec" \
    "$D/src/rbc/rbc_elt.c" "$D/src/rbc/rbc_poly.c" "$D/src/rbc/rbc_qre.c" \
    "$D/src/rbc/rbc_vec.c" "$D/src/rbc/rbc_vspace.c" \
    "$D/src/scheme/bag_piglet.c" "$D/src/kat/KEM_AlgorithmInstance.c" \
    "$D/lib/api_pkc/auxfunc.c" "$D/lib/api_pkc/drng.c" \
    "$D/lib/randombytes/randombytes.c" -lm > "$out.log" 2>&1 || return 1
  "$out" > "$out.res" 2>> "$out.log"
}

JOBS=${JOBS:-4}
jobs=""
for t in Reference_Implementation Optimized_Implementation; do
  for l in 128 256 384 512; do
    jobs="$jobs $t:$l:orig"
    if [ "$t" = Reference_Implementation ]; then
      jobs="$jobs $t:$l:patched"
    fi
  done
done

running=0
for j in $jobs; do
  IFS=: read -r t l m <<EOF
$j
EOF
  ( build_run "$t" "$l" "$m" || echo "BUILDFAIL" > "$tmp/$t-$l-$m.res" ) &
  running=$((running + 1))
  if [ "$running" -ge "$JOBS" ]; then
    wait
    running=0
  fi
done
wait

# Validate all 12 result lines with Python
python3 -B - "$tmp" <<'EOF'
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])
orig_ok = 0
patched_ok = 0
for t in ["Reference_Implementation", "Optimized_Implementation"]:
    for l in [128, 256, 384, 512]:
        modes = ["orig", "patched"] if t == "Reference_Implementation" else ["orig"]
        for m in modes:
            res_p = tmp / f"{t}-{l}-{m}.res"
            log_p = tmp / f"{t}-{l}-{m}.log"
            text = res_p.read_text(encoding="utf-8") if res_p.exists() else ""
            lines = [ln for ln in text.splitlines() if ln.startswith("RESULT ")]
            if not lines:
                sys.stderr.write(f"FAIL {t} {l} {m}:\n" + (log_p.read_text() if log_p.exists() else "") + "\n")
                sys.exit(1)
            line = lines[0]
            print(line)
            kv = dict(re.findall(r"(\w+)=([^\s]+)", line))
            n = int(kv["n"])
            r_r1 = int(kv["r_r1"])
            r_x = int(kv["r_x"])
            z_r1 = int(kv["z_r1"])
            z_x = int(kv["z_x"])
            p_np0_r1 = float(kv["p_np0_r1"])
            p_per_r1 = float(kv["p_per_r1"])
            p_np0_x = float(kv["p_np0_x"])
            p_per_x = float(kv["p_per_x"])
            kg_z, kg_tot = map(int, kv["kg_zeros"].split("/"))
            k0_s, nr = map(int, kv["k0_same"].split("/"))
            k1_s, _ = map(int, kv["k1_same"].split("/"))
            ph, nc = map(int, kv["pred_hits"].split("/"))
            mod_ratio = float(kv["mod_ratio"])
            unif_r1 = 1.0 / (1 << r_r1)
            unif_x = 1.0 / (1 << r_x)

            if m == "orig":
                assert z_r1 == 0 and z_x == 0, f"{l}: nonzero zeros {z_r1},{z_x}"
                assert p_np0_r1 == 0.0 and p_np0_x == 0.0, f"{l}: nonzero p_np0"
                assert abs(p_per_r1 - 2.0 * unif_r1) < 0.12 * (2.0 * unif_r1), f"{l}: p_per_r1={p_per_r1}"
                assert abs(p_per_x - 2.0 * unif_x) < 0.15 * (2.0 * unif_x), f"{l}: p_per_x={p_per_x}"
                assert kg_z == 0, f"{l}: keygen produced zeros {kg_z}"
                assert nr > 500 and k0_s == nr and k1_s == nr, f"{l}: offset-0 reuse mismatch {k0_s}/{k1_s}/{nr}"
                if n % 2 == 0:
                    assert nc > 500 and ph == nc, f"{l}: even-n pivot parity prediction {ph}/{nc} != 100%"
                min_mod = 1.015 if l == 128 else 1.08
                assert mod_ratio > min_mod, f"{l}: mod_ratio={mod_ratio} <= {min_mod}"
                orig_ok += 1
            else:
                assert z_r1 > 0 and z_x > 0, f"{l} patched: still zero"
                assert abs(p_np0_r1 - unif_r1) < 0.15 * unif_r1, f"{l} patched: p_np0_r1={p_np0_r1}"
                assert abs(p_per_r1 - unif_r1) < 0.15 * unif_r1, f"{l} patched: p_per_r1={p_per_r1}"
                assert abs(p_np0_x - unif_x) < 0.20 * unif_x, f"{l} patched: p_np0_x={p_np0_x}"
                assert abs(p_per_x - unif_x) < 0.20 * unif_x, f"{l} patched: p_per_x={p_per_x}"
                assert kg_z > 30, f"{l} patched: keygen zeros too low {kg_z}"
                assert nr > 500 and k0_s == 0 and k1_s == 0, f"{l} patched: offset-0 still matched {k0_s}/{k1_s}/{nr}"
                if n % 2 == 0:
                    assert nc >= 200 and (ph / nc) < 0.05, f"{l} patched: pivot parity prediction too high {ph}/{nc}"
                assert 0.90 < mod_ratio < 1.10, f"{l} patched: mod_ratio={mod_ratio}"
                patched_ok += 1

assert orig_ok == 8 and patched_ok == 4
print("PASS kem-04-11: 8/8 unmodified trees exhibit zero elimination, 2x index-periodic bias, 0-zero keygen vectors, 100% XOF offset-0 reuse (100% pivot-parity k0 prediction on even-n 256/384), and unrejected byte-modulo pivot bias; 4/4 patched Reference controls eliminate all three defects")
EOF
