#!/usr/bin/env sh
# kex-06-4 (MAMBA-NIKE): poly_uniform() unpacks contiguous 13-bit chunks
# instead of Section 8.5's 16-bit little-endian masked words.
#
# Checks:
#  1. Spec & source across all 10 submitted trees ({Reference,Optimized}_Implementation
#     x MAMBA-NIKE-{128,192,256,384,512}): verifies Section 8.5 text (when spec
#     is present), byte-identical 13-bit poly_uniform() in poly.c, PARAM_Q == 8192,
#     and clean-control 16-bit LE poly_dither() in nike.c.
#  2. Builds all 10 trees directly from kex-06/Implementations/... sources in a
#     temporary directory (no Makefiles or src/ symlinks) and runs 20 trials per
#     tree (200 sessions total):
#     - verifies SHAKE-128 block/byte consumption (10 vs 13 blocks / 1664 vs 2048 B
#       for N=1024; 20 vs 25 blocks / 3328 vs 4096 B for N=2048);
#     - compares unmodified poly_uniform() and poly_dither() against independent
#       Python hashlib.shake_128 (both 13-bit contiguous and Section 8.5 16-bit LE);
#     - verifies Reference == Optimized byte-for-byte on all 5 parameter sets;
#     - runs bidirectional end-to-end KEX via KEX_AlgorithmInstance.c:
#       impl<->impl (200/200), indep_13bit+s85_dither<->impl (200/200),
#       s85<->s85 (200/200), s85(A)<->impl(B) (0/200), impl(A)<->s85(B) (0/200).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kex-06-4
CC=${CC:-gcc}

command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kex06_poly_uniform.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

IMPL="$ROOT/kex-06/Implementations"
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

# 1. Spec check (if spec file is present)
if command -v pdftotext >/dev/null 2>&1 && [ -f "$ROOT/kex-06/kex-06-spec.pdf" ]; then
  pdftotext -f 22 -l 22 "$ROOT/kex-06/kex-06-spec.pdf" - | tr '\n' ' ' | \
    grep -Fq '16-bit little-endian words and masked modulo q' || \
    bad "Section 8.5 16-bit LE text not found on p. 22 of kex-06-spec.pdf"
elif [ -f "$ROOT/kex-06/kex-06-spec.md" ]; then
  grep -Fq '16-bit little-endian words and masked modulo' "$ROOT/kex-06/kex-06-spec.md" || \
    bad "Section 8.5 16-bit LE text not found in kex-06-spec.md"
fi

# 2. Source verification across all 10 submitted trees
ref_poly_h=""
opt_poly_h=""
ref_nike_h=""
opt_nike_h=""
for tree in Reference_Implementation Optimized_Implementation; do
  for lvl in 128 192 256 384 512; do
    d="$IMPL/$tree/MAMBA-NIKE-$lvl"
    [ -f "$d/poly.c" ] && [ -f "$d/nike.c" ] && [ -f "$d/params.h" ] || \
      bad "missing source files in $d"

    case "$lvl" in
      128|192|256) want_n=1024 ;;
      384|512)     want_n=2048 ;;
    esac
    grep -q "^#define PARAM_Q 8192$" "$d/params.h" || bad "$tree/MAMBA-NIKE-$lvl: PARAM_Q != 8192"
    grep -q "^#define PARAM_N $want_n$" "$d/params.h" || bad "$tree/MAMBA-NIKE-$lvl: PARAM_N != $want_n"
    grep -q "^#define NIKE_SEEDBYTES 32$" "$d/params.h" || bad "$tree/MAMBA-NIKE-$lvl: NIKE_SEEDBYTES != 32"

    # Confirm 13-bit contiguous unpacking in poly_uniform()
    body=$(sed -n '/^void poly_uniform(/,/^}/p' "$d/poly.c")
    for pat in '#if PARAM_Q == 8192' \
               'a->coeffs\[ctr++\] = (uint16_t)(acc & 0x1FFF);' \
               'acc >>= 13;' \
               'bits_in_acc -= 13;'; do
      printf '%s\n' "$body" | grep -q "$pat" || bad "$tree/MAMBA-NIKE-$lvl poly.c lacks '$pat'"
    done

    # Confirm clean control: poly_dither() reads 16-bit LE words
    dbody=$(sed -n '/^static void poly_dither(/,/^}/p' "$d/nike.c")
    printf '%s\n' "$dbody" | grep -Fq 'r->coeffs[i] = (uint16_t)((buf[pos] | ((uint16_t)buf[pos+1] << 8)) & mask);' || \
      bad "$tree/MAMBA-NIKE-$lvl nike.c poly_dither lacks 16-bit LE read"
    printf '%s\n' "$dbody" | grep -Fq 'pos += 2;' || \
      bad "$tree/MAMBA-NIKE-$lvl nike.c poly_dither lacks pos += 2"

    ph=$(sha256sum "$d/poly.c" | awk '{print $1}')
    nh=$(sha256sum "$d/nike.c" | awk '{print $1}')
    if [ "$tree" = "Reference_Implementation" ]; then
      if [ -z "$ref_poly_h" ]; then ref_poly_h="$ph"; ref_nike_h="$nh"; fi
      [ "$ph" = "$ref_poly_h" ] || bad "Reference poly.c differs at MAMBA-NIKE-$lvl"
      [ "$nh" = "$ref_nike_h" ] || bad "Reference nike.c differs at MAMBA-NIKE-$lvl"
    else
      if [ -z "$opt_poly_h" ]; then opt_poly_h="$ph"; opt_nike_h="$nh"; fi
      [ "$ph" = "$opt_poly_h" ] || bad "Optimized poly.c differs at MAMBA-NIKE-$lvl"
      [ "$nh" = "$opt_nike_h" ] || bad "Optimized nike.c differs at MAMBA-NIKE-$lvl"
    fi
  done
done
echo "source: all 10 trees use PARAM_Q=8192 with 13-bit contiguous poly_uniform() (Ref poly.c=${ref_poly_h%"${ref_poly_h#????????????}"}..., Opt poly.c=${opt_poly_h%"${opt_poly_h#????????????}"}...) and 16-bit LE poly_dither() control"

# 3. Write C driver (links unmodified candidate sources with --wrap=poly_uniform,--wrap=shake128_squeezeblocks)
cat >"$tmp/driver.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"
#include "fips202.h"
#include "params.h"
#include "poly.h"

DRNG_ctx drng_algorithm;

extern void __real_poly_uniform(poly *a, const unsigned char *seed);
extern void __real_shake128_squeezeblocks(unsigned char *output, unsigned long long nblocks, uint64_t *s);

static int g_uniform_mode = 0; /* 0 = unmodified impl, 1 = preloaded override */
static unsigned char g_override_seed[NIKE_SEEDBYTES];
static uint16_t g_override_coeffs[PARAM_N];
static int g_override_used = 0;
static unsigned long long g_squeeze_blocks = 0;

void __wrap_shake128_squeezeblocks(unsigned char *output, unsigned long long nblocks, uint64_t *s)
{
  g_squeeze_blocks += nblocks;
  __real_shake128_squeezeblocks(output, nblocks, s);
}

void __wrap_poly_uniform(poly *a, const unsigned char *seed)
{
  if (g_uniform_mode == 0) {
    __real_poly_uniform(a, seed);
    return;
  }
  if (memcmp(seed, g_override_seed, NIKE_SEEDBYTES) != 0) {
    fprintf(stderr, "override seed mismatch in __wrap_poly_uniform\n");
    exit(2);
  }
  memcpy(a->coeffs, g_override_coeffs, sizeof(g_override_coeffs));
  g_override_used++;
}

static void poly_uniform_spec85_c(poly *a, const unsigned char *seed)
{
  unsigned char buf[SHAKE128_RATE];
  uint64_t state[25];
  unsigned int pos = SHAKE128_RATE;
  int i;

  shake128_absorb(state, seed, NIKE_SEEDBYTES);
  for (i = 0; i < PARAM_N; i++) {
    if (pos > SHAKE128_RATE - 2) {
      shake128_squeezeblocks(buf, 1, state);
      pos = 0;
    }
    a->coeffs[i] = (uint16_t)((buf[pos] | ((uint16_t)buf[pos + 1] << 8)) & (PARAM_Q - 1));
    pos += 2;
  }
}

static void fill_drng_seed(unsigned char out[48], unsigned int tag, unsigned int trial)
{
  unsigned int i;
  for (i = 0; i < 48; i++)
    out[i] = (unsigned char)((tag * 73u + trial * 29u + i * 11u + 5u) & 0xFFu);
}

static void read_exact(FILE *fp, void *buf, size_t n)
{
  if (fread(buf, 1, n, fp) != n) {
    fprintf(stderr, "short read\n");
    exit(2);
  }
}

static void write_exact(FILE *fp, const void *buf, size_t n)
{
  if (fwrite(buf, 1, n, fp) != n) {
    fprintf(stderr, "short write\n");
    exit(2);
  }
}

int main(int argc, char **argv)
{
  if (argc < 3) {
    fprintf(stderr, "usage: driver <extract_rhos|verify> ...\n");
    return 2;
  }

  if (strcmp(argv[1], "extract_rhos") == 0) {
    unsigned int trials = (unsigned int)atoi(argv[2]);
    const char *out_path = argv[3];
    FILE *fp = fopen(out_path, "wb");
    unsigned char pkb[NIKE_SENDABYTES], skb[NIKE_SKBYTES];
    unsigned long long pkbl, skbl, stbl;
    unsigned char seed_b[48];
    unsigned int t;
    if (!fp) return 2;

    g_uniform_mode = 0;
    for (t = 0; t < trials; t++) {
      fill_drng_seed(seed_b, 1u, t);
      init_random_number(&drng_algorithm, seed_b, 48);
      if (kex_init_b(pkb, &pkbl, skb, &skbl, NULL, &stbl) != 0) return 3;
      /* pk_B = Pack(b) || rho */
      write_exact(fp, pkb + NIKE_PKPOLYBYTES, NIKE_SEEDBYTES);
    }
    fclose(fp);
    return 0;
  }

  if (strcmp(argv[1], "verify") == 0) {
    unsigned int trials = (unsigned int)atoi(argv[2]);
    const char *rhos_path = argv[3];
    const char *indep13_path = argv[4];
    const char *spec85_path = argv[5];
    const char *dump_path = argv[6];
    FILE *fr = fopen(rhos_path, "rb");
    FILE *f13 = fopen(indep13_path, "rb");
    FILE *f85 = fopen(spec85_path, "rb");
    FILE *fd = fopen(dump_path, "wb");
    unsigned int t;

    unsigned int impl_vs_indep13_diffs = 0;
    unsigned int spec85c_vs_py_diffs = 0;
    unsigned int impl_vs_spec85_total_diffs = 0;
    unsigned int a0_matches = 0;
    unsigned long long blocks_impl_poly = 0, blocks_spec_poly = 0, blocks_keygen_total = 0;

    unsigned int agree_impl_impl = 0;
    unsigned int agree_indep13_impl = 0;
    unsigned int agree_spec85_spec85 = 0;
    unsigned int agree_spec85A_implB = 0;
    unsigned int agree_implA_spec85B = 0;

    unsigned char pka[NIKE_SENDABYTES], ska[NIKE_SKBYTES], sta[NIKE_SSBYTES];
    unsigned char pkb_impl[NIKE_SENDABYTES], skb_impl[NIKE_SKBYTES];
    unsigned char pkb_s85[NIKE_SENDABYTES], skb_s85[NIKE_SKBYTES];
    unsigned char m1[NIKE_SENDBBYTES], ssa[NIKE_SSBYTES], ssb[NIKE_SSBYTES];
    unsigned long long pkal, skal, stal, pkbl, skbl, stbl, m1l, ssal, ssbl;
    unsigned char seed_a[48], seed_b[48], seed_p1[48];

    if (!fr || !f13 || !f85 || !fd) return 2;

    for (t = 0; t < trials; t++) {
      unsigned char rho[NIKE_SEEDBYTES];
      uint16_t a_py13[PARAM_N], a_py85[PARAM_N];
      poly a_impl, a_s85c;
      int i;

      read_exact(fr, rho, NIKE_SEEDBYTES);
      read_exact(f13, a_py13, sizeof(a_py13));
      read_exact(f85, a_py85, sizeof(a_py85));

      /* Direct poly_uniform checks and SHAKE-128 block counts */
      g_squeeze_blocks = 0;
      __real_poly_uniform(&a_impl, rho);
      if (t == 0) blocks_impl_poly = g_squeeze_blocks;
      else if (g_squeeze_blocks != blocks_impl_poly) return 10;

      g_squeeze_blocks = 0;
      poly_uniform_spec85_c(&a_s85c, rho);
      if (t == 0) blocks_spec_poly = g_squeeze_blocks;
      else if (g_squeeze_blocks != blocks_spec_poly) return 11;

      if (a_impl.coeffs[0] == a_py85[0]) a0_matches++;
      for (i = 0; i < PARAM_N; i++) {
        if (a_impl.coeffs[i] != a_py13[i]) impl_vs_indep13_diffs++;
        if (a_s85c.coeffs[i] != a_py85[i]) spec85c_vs_py_diffs++;
        if (a_impl.coeffs[i] != a_py85[i]) impl_vs_spec85_total_diffs++;
      }

      /* Deterministic seeds for this KEX session */
      fill_drng_seed(seed_b, 1u, t);
      fill_drng_seed(seed_a, 2u, t);
      fill_drng_seed(seed_p1, 3u, t);

      /* Initiator dummy keypair (required by NGCC KEX API) */
      g_uniform_mode = 0;
      init_random_number(&drng_algorithm, seed_a, 48);
      if (kex_init_a(pka, &pkal, ska, &skal, sta, &stal) != 0) return 12;

      /* Responder keypair (unmodified impl) + measure total keygen SHAKE-128 blocks (a + d_pk) */
      g_uniform_mode = 0;
      g_squeeze_blocks = 0;
      init_random_number(&drng_algorithm, seed_b, 48);
      if (kex_init_b(pkb_impl, &pkbl, skb_impl, &skbl, NULL, &stbl) != 0) return 13;
      if (t == 0) blocks_keygen_total = g_squeeze_blocks;
      else if (g_squeeze_blocks != blocks_keygen_total) return 14;
      if (memcmp(pkb_impl + NIKE_PKPOLYBYTES, rho, NIKE_SEEDBYTES) != 0) return 15;

      /* Responder keypair (Section 8.5 16-bit LE via independent Python hashlib.shake_128) */
      g_uniform_mode = 1;
      memcpy(g_override_seed, rho, NIKE_SEEDBYTES);
      memcpy(g_override_coeffs, a_py85, sizeof(a_py85));
      g_override_used = 0;
      init_random_number(&drng_algorithm, seed_b, 48);
      if (kex_init_b(pkb_s85, &pkbl, skb_s85, &skbl, NULL, &stbl) != 0) return 16;
      if (g_override_used != 1) return 17;

      /* 1. impl <-> impl (baseline control) */
      g_uniform_mode = 0;
      init_random_number(&drng_algorithm, seed_p1, 48);
      if (kex_generate_pass1_msg_a(ska, skal, pkb_impl, pkbl, sta, &stal, m1, &m1l) != 1) return 18;
      if (kex_derive_ss_a(ska, skal, pkb_impl, pkbl, NULL, 0, sta, stal, ssa, &ssal) != 0) return 19;
      if (kex_derive_ss_b(skb_impl, skbl, pka, pkal, m1, m1l, NULL, 0, ssb, &ssbl) != 0) return 20;
      if (memcmp(ssa, ssb, NIKE_SSBYTES) == 0) agree_impl_impl++;
      /* Dump transcript (pkb, m1, ss) for Ref == Opt equivalence check */
      write_exact(fd, pkb_impl, NIKE_SENDABYTES);
      write_exact(fd, m1, NIKE_SENDBBYTES);
      write_exact(fd, ssa, NIKE_SSBYTES);

      /* 2. indep_13bit (Python hashlib.shake_128) + impl s85 dither <-> impl (control) */
      g_uniform_mode = 1;
      memcpy(g_override_seed, rho, NIKE_SEEDBYTES);
      memcpy(g_override_coeffs, a_py13, sizeof(a_py13));
      g_override_used = 0;
      init_random_number(&drng_algorithm, seed_p1, 48);
      if (kex_generate_pass1_msg_a(ska, skal, pkb_impl, pkbl, sta, &stal, m1, &m1l) != 1) return 21;
      if (g_override_used != 1) return 22;
      if (kex_derive_ss_a(ska, skal, pkb_impl, pkbl, NULL, 0, sta, stal, ssa, &ssal) != 0) return 23;
      g_uniform_mode = 0;
      if (kex_derive_ss_b(skb_impl, skbl, pka, pkal, m1, m1l, NULL, 0, ssb, &ssbl) != 0) return 24;
      if (memcmp(ssa, ssb, NIKE_SSBYTES) == 0) agree_indep13_impl++;

      /* 3. Section 8.5 <-> Section 8.5 (spec-compliant self-agreement control) */
      g_uniform_mode = 1;
      memcpy(g_override_seed, rho, NIKE_SEEDBYTES);
      memcpy(g_override_coeffs, a_py85, sizeof(a_py85));
      g_override_used = 0;
      init_random_number(&drng_algorithm, seed_p1, 48);
      if (kex_generate_pass1_msg_a(ska, skal, pkb_s85, pkbl, sta, &stal, m1, &m1l) != 1) return 25;
      if (g_override_used != 1) return 26;
      if (kex_derive_ss_a(ska, skal, pkb_s85, pkbl, NULL, 0, sta, stal, ssa, &ssal) != 0) return 27;
      g_uniform_mode = 0;
      if (kex_derive_ss_b(skb_s85, skbl, pka, pkal, m1, m1l, NULL, 0, ssb, &ssbl) != 0) return 28;
      if (memcmp(ssa, ssb, NIKE_SSBYTES) == 0) agree_spec85_spec85++;

      /* 4. Section 8.5 (A) <-> impl (B) (cross-interop direction 1) */
      g_uniform_mode = 1;
      memcpy(g_override_seed, rho, NIKE_SEEDBYTES);
      memcpy(g_override_coeffs, a_py85, sizeof(a_py85));
      g_override_used = 0;
      init_random_number(&drng_algorithm, seed_p1, 48);
      if (kex_generate_pass1_msg_a(ska, skal, pkb_impl, pkbl, sta, &stal, m1, &m1l) != 1) return 29;
      if (g_override_used != 1) return 30;
      if (kex_derive_ss_a(ska, skal, pkb_impl, pkbl, NULL, 0, sta, stal, ssa, &ssal) != 0) return 31;
      g_uniform_mode = 0;
      if (kex_derive_ss_b(skb_impl, skbl, pka, pkal, m1, m1l, NULL, 0, ssb, &ssbl) != 0) return 32;
      if (memcmp(ssa, ssb, NIKE_SSBYTES) == 0) agree_spec85A_implB++;

      /* 5. impl (A) <-> Section 8.5 (B) (cross-interop direction 2) */
      g_uniform_mode = 0;
      init_random_number(&drng_algorithm, seed_p1, 48);
      if (kex_generate_pass1_msg_a(ska, skal, pkb_s85, pkbl, sta, &stal, m1, &m1l) != 1) return 33;
      if (kex_derive_ss_a(ska, skal, pkb_s85, pkbl, NULL, 0, sta, stal, ssa, &ssal) != 0) return 34;
      if (kex_derive_ss_b(skb_s85, skbl, pka, pkal, m1, m1l, NULL, 0, ssb, &ssbl) != 0) return 35;
      if (memcmp(ssa, ssb, NIKE_SSBYTES) == 0) agree_implA_spec85B++;
    }

    fclose(fr);
    fclose(f13);
    fclose(f85);
    fclose(fd);

    printf("N=%d trials=%u blocks_impl=%llu blocks_spec85=%llu blocks_dither=%llu "
           "diffs_vs_indep13=%u diffs_spec85c_vs_py=%u a0_match=%u/%u "
           "mean_diffs_vs_spec85=%.2f/%d total_diffs_vs_spec85=%u "
           "impl_impl=%u/%u indep13_impl=%u/%u s85_s85=%u/%u s85A_implB=%u/%u implA_s85B=%u/%u\n",
           PARAM_N, trials, blocks_impl_poly, blocks_spec_poly,
           blocks_keygen_total - blocks_impl_poly,
           impl_vs_indep13_diffs, spec85c_vs_py_diffs, a0_matches, trials,
           (double)impl_vs_spec85_total_diffs / (double)trials, PARAM_N,
           impl_vs_spec85_total_diffs,
           agree_impl_impl, trials, agree_indep13_impl, trials,
           agree_spec85_spec85, trials, agree_spec85A_implB, trials,
           agree_implA_spec85B, trials);
    return 0;
  }

  return 2;
}
EOF

# Direct poly_dither clean-control probe (verifies nike.c poly_dither matches independent SHAKE-128 16-bit LE)
cat >"$tmp/dither_probe.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "nike.c"

int nike_randombytes(unsigned char *x, unsigned long long xlen)
{
  (void)x; (void)xlen;
  return 0;
}

int main(int argc, char **argv)
{
  unsigned int trials, t;
  FILE *fr, *fo;
  if (argc != 4) return 2;
  trials = (unsigned int)atoi(argv[1]);
  fr = fopen(argv[2], "rb");
  fo = fopen(argv[3], "wb");
  if (!fr || !fo) return 2;
  for (t = 0; t < trials; t++) {
    unsigned char rho[NIKE_SEEDBYTES];
    poly dpk;
    if (fread(rho, 1, sizeof(rho), fr) != sizeof(rho)) return 3;
    poly_dither(&dpk, rho, 0xA0, PARAM_DELTA_PK);
    if (fwrite(dpk.coeffs, sizeof(uint16_t), PARAM_N, fo) != PARAM_N) return 4;
  }
  fclose(fr);
  fclose(fo);
  return 0;
}
EOF

# Detect AVX2 support for Optimized builds
avx2=0
if [ -r /proc/cpuinfo ] && grep -qiw avx2 /proc/cpuinfo; then
  avx2=1
fi

# 4. Build all 10 trees + dither probes in parallel
for tree in Reference_Implementation Optimized_Implementation; do
  tag=ref; [ "$tree" = "Optimized_Implementation" ] && tag=opt
  for lvl in 128 192 256 384 512; do
    d="$IMPL/$tree/MAMBA-NIKE-$lvl"
    extra_flags=""
    extra_src=""
    if [ "$tag" = "opt" ] && [ "$avx2" -eq 1 ]; then
      extra_flags="-mavx2"
      extra_src="$d/chacha.S"
    fi
    # shellcheck disable=SC2086
    "$CC" -std=c99 -O2 -w -DKAT_BUILD $extra_flags -I"$d" \
      "$tmp/driver.c" \
      "$d/KEX_AlgorithmInstance.c" "$d/nike.c" "$d/poly.c" "$d/toom.c" \
      "$d/error_correction.c" "$d/reduce.c" "$d/fips202.c" \
      "$d/crypto_stream_chacha20.c" "$d/drng.c" "$d/auxfunc.c" $extra_src \
      -Wl,--wrap=poly_uniform,--wrap=shake128_squeezeblocks \
      -lm -o "$tmp/bin_${tag}_${lvl}" >"$tmp/cc_${tag}_${lvl}.log" 2>&1 &
  done
done

# Build dither probes for N=1024 (128) and N=2048 (384)
for lvl in 128 384; do
  d="$IMPL/Reference_Implementation/MAMBA-NIKE-$lvl"
  "$CC" -std=c99 -O2 -w -I"$d" "$tmp/dither_probe.c" \
    "$d/poly.c" "$d/toom.c" "$d/error_correction.c" "$d/reduce.c" \
    "$d/fips202.c" "$d/crypto_stream_chacha20.c" \
    -lm -o "$tmp/dither_${lvl}" >"$tmp/cc_dither_${lvl}.log" 2>&1 &
done
wait

for tree in Reference_Implementation Optimized_Implementation; do
  tag=ref; [ "$tree" = "Optimized_Implementation" ] && tag=opt
  for lvl in 128 192 256 384 512; do
    if [ ! -x "$tmp/bin_${tag}_${lvl}" ]; then
      cat "$tmp/cc_${tag}_${lvl}.log" >&2
      bad "build failed for $tree/MAMBA-NIKE-$lvl"
    fi
  done
done
for lvl in 128 384; do
  if [ ! -x "$tmp/dither_${lvl}" ]; then
    cat "$tmp/cc_dither_${lvl}.log" >&2
    bad "build failed for dither probe $lvl"
  fi
done

# 5. Independent Python SHAKE-128 generation + full 10-tree verification (20 trials/tree = 200 sessions)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp" "$avx2" <<'PY'
import hashlib
import os
import re
import struct
import subprocess
import sys

tmp = sys.argv[1]
avx2 = int(sys.argv[2])
TRIALS = 20
LEVELS = [
    (128, 1024, 16, 10, 13),
    (192, 1024, 8,  10, 13),
    (256, 1024, 8,  10, 13),
    (384, 2048, 4,  20, 25),
    (512, 2048, 4,  20, 25),
]
Q = 8192
MASK_Q = Q - 1


def shake128_13bit(rho: bytes, n: int) -> list[int]:
    nbytes = (13 * n) // 8
    raw = hashlib.shake_128(rho).digest(nbytes)
    out = []
    acc = 0
    bits = 0
    for b in raw:
        acc |= b << bits
        bits += 8
        while bits >= 13 and len(out) < n:
            out.append(acc & MASK_Q)
            acc >>= 13
            bits -= 13
    assert len(out) == n
    return out


def shake128_spec85_16le(rho: bytes, n: int) -> list[int]:
    raw = hashlib.shake_128(rho).digest(2 * n)
    return [val & MASK_Q for (val,) in struct.iter_unpack("<H", raw)]


def shake128_dither_16le(rho: bytes, domain: int, n: int, delta: int) -> list[int]:
    raw = hashlib.shake_128(bytes([domain]) + rho).digest(2 * n)
    mask = delta - 1
    return [val & mask for (val,) in struct.iter_unpack("<H", raw)]


# Verify poly_dither clean control directly on N=1024 (128) and N=2048 (384)
for lvl, n, delta_pk, _, _ in [(128, 1024, 16, 10, 13), (384, 2048, 4, 20, 25)]:
    rhos_p = os.path.join(tmp, f"rhos_ref_{lvl}.bin")
    subprocess.run([os.path.join(tmp, f"bin_ref_{lvl}"), "extract_rhos", str(TRIALS), rhos_p], check=True)
    dout_p = os.path.join(tmp, f"dither_out_{lvl}.bin")
    subprocess.run([os.path.join(tmp, f"dither_{lvl}"), str(TRIALS), rhos_p, dout_p], check=True)
    rhos = open(rhos_p, "rb").read()
    got = open(dout_p, "rb").read()
    diffs = 0
    for t in range(TRIALS):
        rho = rhos[t * 32:(t + 1) * 32]
        exp = shake128_dither_16le(rho, 0xA0, n, delta_pk)
        act = [v for (v,) in struct.iter_unpack("<H", got[t * 2 * n:(t + 1) * 2 * n])]
        diffs += sum(1 for a, b in zip(exp, act) if a != b)
    assert diffs == 0, f"poly_dither control mismatch at {lvl}: {diffs}"
print("control poly_dither: 0 diffs vs independent hashlib.shake_128 16-bit LE masked words (N=1024, N=2048)")

totals = {
    "sessions": 0,
    "impl_impl": 0,
    "indep13_impl": 0,
    "s85_s85": 0,
    "s85A_implB": 0,
    "implA_s85B": 0,
    "a0_match": 0,
    "diffs_n1024": [],
    "diffs_n2048": [],
}

for lvl, n, _delta_pk, want_b_impl, want_b_spec in LEVELS:
    dumps = {}
    for tag, label in [("ref", "Ref"), ("opt", "Opt")]:
        rhos_p = os.path.join(tmp, f"rhos_{tag}_{lvl}.bin")
        indep13_p = os.path.join(tmp, f"indep13_{tag}_{lvl}.bin")
        spec85_p = os.path.join(tmp, f"spec85_{tag}_{lvl}.bin")
        dump_p = os.path.join(tmp, f"dump_{tag}_{lvl}.bin")
        bin_p = os.path.join(tmp, f"bin_{tag}_{lvl}")

        subprocess.run([bin_p, "extract_rhos", str(TRIALS), rhos_p], check=True)
        rhos = open(rhos_p, "rb").read()
        assert len(rhos) == TRIALS * 32

        with open(indep13_p, "wb") as f13, open(spec85_p, "wb") as f85:
            for t in range(TRIALS):
                rho = rhos[t * 32:(t + 1) * 32]
                p13 = shake128_13bit(rho, n)
                p85 = shake128_spec85_16le(rho, n)
                f13.write(struct.pack(f"<{n}H", *p13))
                f85.write(struct.pack(f"<{n}H", *p85))

        res = subprocess.run(
            [bin_p, "verify", str(TRIALS), rhos_p, indep13_p, spec85_p, dump_p],
            check=True, capture_output=True, text=True,
        )
        line = res.stdout.strip()
        print(f"MAMBA-NIKE-{lvl} {label}: {line}")

        kv = dict(re.findall(r"([A-Za-z0-9_]+)=([0-9./]+)", line))
        assert int(kv["blocks_impl"]) == want_b_impl
        assert int(kv["blocks_spec85"]) == want_b_spec
        assert int(kv["blocks_dither"]) == want_b_spec
        assert int(kv["diffs_vs_indep13"]) == 0
        assert int(kv["diffs_spec85c_vs_py"]) == 0
        assert kv["a0_match"] == f"{TRIALS}/{TRIALS}"
        assert kv["impl_impl"] == f"{TRIALS}/{TRIALS}"
        assert kv["indep13_impl"] == f"{TRIALS}/{TRIALS}"
        assert kv["s85_s85"] == f"{TRIALS}/{TRIALS}"
        assert kv["s85A_implB"] == f"0/{TRIALS}"
        assert kv["implA_s85B"] == f"0/{TRIALS}"

        total_diffs = int(kv["total_diffs_vs_spec85"])
        if n == 1024:
            totals["diffs_n1024"].append(total_diffs / TRIALS)
        else:
            totals["diffs_n2048"].append(total_diffs / TRIALS)

        totals["sessions"] += TRIALS
        totals["impl_impl"] += TRIALS
        totals["indep13_impl"] += TRIALS
        totals["s85_s85"] += TRIALS
        totals["a0_match"] += TRIALS
        dumps[tag] = open(dump_p, "rb").read()

    assert dumps["ref"] == dumps["opt"], f"Ref != Opt transcript mismatch at MAMBA-NIKE-{lvl}"

mean_1024 = sum(totals["diffs_n1024"]) / len(totals["diffs_n1024"])
mean_2048 = sum(totals["diffs_n2048"]) / len(totals["diffs_n2048"])
opt_mode = "AVX2" if avx2 else "portable"
print(
    f"SUMMARY ({totals['sessions']} sessions across 10 trees, Opt={opt_mode}): "
    f"Ref==Opt=5/5, indep13_diffs=0, a0_match={totals['a0_match']}/{totals['sessions']}, "
    f"mean_diffs_N1024={mean_1024:.2f}/1024, mean_diffs_N2048={mean_2048:.2f}/2048, "
    f"impl<->impl={totals['impl_impl']}/{totals['sessions']}, "
    f"indep13+s85_dither<->impl={totals['indep13_impl']}/{totals['sessions']}, "
    f"s85<->s85={totals['s85_s85']}/{totals['sessions']}, "
    f"s85(A)<->impl(B)={totals['s85A_implB']}/{totals['sessions']}, "
    f"impl(A)<->s85(B)={totals['implA_s85B']}/{totals['sessions']}"
)
print(
    "CONFIRMED kex-06-4: poly_uniform() unpacks 13-bit contiguous SHAKE-128 chunks "
    "(1664/3328 B; 10/20 blocks) instead of Section 8.5's 16-bit LE masked words "
    "(2048/4096 B; 13/25 blocks), yielding 0/200 bidirectional KEX agreement against "
    "a Section 8.5 peer while controls agree 200/200"
)
PY
