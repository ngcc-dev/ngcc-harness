#!/bin/sh
# kem-18-11 (LoongKEM): sample_vector decodes 16-bit XOF chunks big-endian
# (`buf[i + 1]|buf[i] << 8`) instead of Algorithm 7's little-endian order
# (`bytes[i] + 2^8 * bytes[i + 1]`, kem-18-spec.pdf p. 11) across all 12/12
# submitted trees ({Reference,Optimized,Additional}_Implementation/Loong{128..512}).
#
# Checks:
#   1. Source lines in all 12 poly.c files (plus spec check if pdftotext exists).
#   2. Exhaustive 65,536-pair verification of unmodified sample_vector across
#      all 12 trees at shipped flags (-O3 -march=native -fomit-frame-pointer):
#      positive asymmetric trigger, symmetric control, 65,280/65,536 LE
#      mismatches, 0 BE mismatches, 7/7 rejection-boundary swaps, and exact
#      uniformity (every residue in [0, 8190] hit 8 times).
#   3. End-to-end KEM cross-interoperability across Loong128..512 (10 seeds
#      each): Ref==Opt==Add (10/10), LE-patched self-consistency (10/10), and
#      0/10 cross-interoperability in both directions against an Alg. 7 LE peer.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP kem-18-11: gcc unavailable"; exit 77; }

fail() {
  echo "FAIL kem-18-11: $1" >&2
  exit 1
}

IMPL="$ROOT/kem-18/Implementations"
[ -d "$IMPL/Reference_Implementation/Loong128" ] || fail "LoongKEM tree not found under $IMPL"

# 1. Source verification across all 12 trees
n_src=0
for t in Reference_Implementation Optimized_Implementation Additional_Implementation; do
  for l in 128 256 384 512; do
    p="$IMPL/$t/Loong$l/poly.c"
    [ -f "$p" ] || fail "missing $p"
    grep -Fq 'uint16_t x = ((uint16_t)  (buf[i + 1]|buf[i] << 8));' "$p" || fail "$t/Loong$l poly.c line changed"
    grep -Fq '(little-endian)' "$p" || fail "$t/Loong$l missing little-endian comment"
    n_src=$((n_src + 1))
  done
done
[ "$n_src" = 12 ] || fail "expected 12 trees, found $n_src"
echo "source: 12/12 trees decode buf[i + 1]|buf[i] << 8 (big-endian) beneath (little-endian) comment in sample_vector"

if command -v pdftotext >/dev/null 2>&1 && [ -f "$ROOT/kem-18/kem-18-spec.pdf" ]; then
  if pdftotext -layout -f 11 -l 11 "$ROOT/kem-18/kem-18-spec.pdf" - 2>/dev/null | grep -Fq 'bytes[i + 1]'; then
    echo "spec: Algorithm 7 SampleVec (kem-18-spec.pdf p. 11) specifies x <- bytes[i] + 2^8 * bytes[i + 1] (little-endian)"
  fi
fi

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT INT TERM

# 2. Direct exhaustive 65,536-pair driver for sample_vector
cat > "$tmp/vec_driver.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "params.h"
#include "poly.h"

int main(void) {
  /* Positive trigger: asymmetric pair {0x01, 0x02} -> LE=513, BE=258 */
  uint8_t asym[6] = {0x01, 0x02, 0xFF, 0xFF, 0xFF, 0xFF};
  int16_t out = -1;
  sample_vector(asym, &out, 1);
  if (out != 258) {
    fprintf(stderr, "asymmetric trigger expected BE 258, got %d\n", out);
    return 1;
  }

  /* Negative control: symmetric pair {0x12, 0x12} -> LE=BE=4626 */
  uint8_t sym[6] = {0x12, 0x12, 0xFF, 0xFF, 0xFF, 0xFF};
  out = -1;
  sample_vector(sym, &out, 1);
  if (out != 4626) {
    fprintf(stderr, "symmetric control expected 4626, got %d\n", out);
    return 1;
  }

  /* Exhaustive check over all 65,536 byte pairs */
  int freq[Q];
  for (int r = 0; r < Q; ++r) freq[r] = 0;

  int le_mismatch = 0, be_mismatch = 0;
  int le_rej_be_acc = 0, be_rej_le_acc = 0;
  int accepted = 0;

  for (int b0 = 0; b0 < 256; ++b0) {
    for (int b1 = 0; b1 < 256; ++b1) {
      uint8_t buf[6] = {(uint8_t)b0, (uint8_t)b1, 0xFF, 0xFF, 0xFF, 0xFF};
      int16_t got = -1;
      sample_vector(buf, &got, 1);

      uint16_t x_le = (uint16_t)(b0 | (b1 << 8));
      uint16_t x_be = (uint16_t)(b1 | (b0 << 8));
      int le_acc = (x_le < REJECT_THRESHOLD);
      int be_acc = (x_be < REJECT_THRESHOLD);
      int16_t exp_le = le_acc ? (int16_t)(x_le % Q) : -1;
      int16_t exp_be = be_acc ? (int16_t)(x_be % Q) : -1;

      if (got != exp_le) le_mismatch++;
      if (got != exp_be) be_mismatch++;
      if (!le_acc && got != -1) le_rej_be_acc++;
      if (got == -1 && le_acc) be_rej_le_acc++;
      if (got != -1) {
        accepted++;
        freq[got]++;
      }
    }
  }

  int min_f = freq[0], max_f = freq[0];
  for (int r = 1; r < Q; ++r) {
    if (freq[r] < min_f) min_f = freq[r];
    if (freq[r] > max_f) max_f = freq[r];
  }

  printf("asym_be=%d sym=%d le_mismatch=%d be_mismatch=%d "
         "le_rej_be_acc=%d be_rej_le_acc=%d accepted=%d freq=[%d,%d]\n",
         258, 4626, le_mismatch, be_mismatch,
         le_rej_be_acc, be_rej_le_acc, accepted, min_f, max_f);

  if (le_mismatch != 65280 || be_mismatch != 0 ||
      le_rej_be_acc != 7 || be_rej_le_acc != 7 ||
      accepted != 65528 || min_f != 8 || max_f != 8) {
    return 1;
  }
  return 0;
}
EOF

CFLAGS="-O3 -march=native -fomit-frame-pointer -w"

n_vec=0
for t in Reference_Implementation Optimized_Implementation Additional_Implementation; do
  for l in 128 256 384 512; do
    d="$IMPL/$t/Loong$l"
    bin="$tmp/vec-$t-$l"
    "$CC" $CFLAGS -I"$d" -o "$bin" "$tmp/vec_driver.c" "$d/poly.c"
    res=$("$bin")
    echo "direct $t/Loong$l: $res"
    n_vec=$((n_vec + 1))
  done
done
[ "$n_vec" = 12 ] || fail "only $n_vec/12 direct tests ran"

# 3. End-to-end KEM cross-interoperability across Loong128..512 (10 seeds each)
cat > "$tmp/so_wrap.c" <<'EOF'
#include "drng.h"
#include "KEM_Loong.h"
DRNG_ctx drng_algorithm;
int wrap_seed(const unsigned char *seed, unsigned long long len) {
  return init_random_number(&drng_algorithm, (unsigned char *)seed, len);
}
EOF

cat > "$tmp/interop_driver.c" <<'EOF'
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long long (*len_fn)(void);
typedef int (*seed_fn)(const unsigned char *, unsigned long long);
typedef int (*kg_fn)(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
typedef int (*enc_fn)(unsigned char *, unsigned long long, unsigned char *, unsigned long long *,
                      unsigned char *, unsigned long long *);
typedef int (*dec_fn)(unsigned char *, unsigned long long, unsigned char *, unsigned long long,
                      unsigned char *, unsigned long long *);

struct api {
  void *h;
  len_fn pk_len, sk_len, ct_len, ss_len;
  seed_fn seed;
  kg_fn kg;
  enc_fn enc;
  dec_fn dec;
};

static struct api load_api(const char *path) {
  struct api a;
  a.h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (!a.h) {
    fprintf(stderr, "dlopen(%s): %s\n", path, dlerror());
    exit(2);
  }
  a.pk_len = (len_fn)dlsym(a.h, "kem_get_pk_len_bytes");
  a.sk_len = (len_fn)dlsym(a.h, "kem_get_sk_len_bytes");
  a.ct_len = (len_fn)dlsym(a.h, "kem_get_ct_len_bytes");
  a.ss_len = (len_fn)dlsym(a.h, "kem_get_ss_len_bytes");
  a.seed   = (seed_fn)dlsym(a.h, "wrap_seed");
  a.kg     = (kg_fn)dlsym(a.h, "kem_keygen");
  a.enc    = (enc_fn)dlsym(a.h, "kem_enc");
  a.dec    = (dec_fn)dlsym(a.h, "kem_dec");
  if (!a.pk_len || !a.sk_len || !a.ct_len || !a.ss_len ||
      !a.seed || !a.kg || !a.enc || !a.dec) {
    fprintf(stderr, "missing symbol in %s\n", path);
    exit(2);
  }
  return a;
}

int main(int argc, char **argv) {
  if (argc != 6) return 2;
  const char *lvl = argv[1];
  struct api ref = load_api(argv[2]);
  struct api opt = load_api(argv[3]);
  struct api add = load_api(argv[4]);
  struct api le  = load_api(argv[5]);

  unsigned long long pkL = ref.pk_len();
  unsigned long long skL = ref.sk_len();
  unsigned long long ctL = ref.ct_len();
  unsigned long long ssL = ref.ss_len();

  /* Add 16 bytes slack on pk/sk/ct so kem-18-8 Additional 1-byte over-read cannot fault */
  unsigned char *pk_r = calloc(1, pkL + 16), *sk_r = calloc(1, skL + 16);
  unsigned char *pk_o = calloc(1, pkL + 16), *sk_o = calloc(1, skL + 16);
  unsigned char *pk_a = calloc(1, pkL + 16), *sk_a = calloc(1, skL + 16);
  unsigned char *pk_l = calloc(1, pkL + 16), *sk_l = calloc(1, skL + 16);

  unsigned char *ct_r = calloc(1, ctL + 16), *ss_r = calloc(1, ssL + 16);
  unsigned char *ct_o = calloc(1, ctL + 16), *ss_o = calloc(1, ssL + 16);
  unsigned char *ct_a = calloc(1, ctL + 16), *ss_a = calloc(1, ssL + 16);
  unsigned char *ct_l = calloc(1, ctL + 16), *ss_l = calloc(1, ssL + 16);
  unsigned char *ss_tmp = calloc(1, ssL + 16);
  unsigned char *ct_cross = calloc(1, ctL + 16), *ss_cross = calloc(1, ssL + 16);

  const int N = 10;
  int ref_opt_add_match = 0, le_self_ok = 0;
  int pk_eq_le = 0, ct_eq_le = 0;
  int ref_enc_le_dec = 0, le_enc_ref_dec = 0;

  for (int i = 0; i < N; ++i) {
    unsigned char seed[48];
    for (int b = 0; b < 48; ++b) seed[b] = (unsigned char)(0x40 + i * 7 + b * 3);
    unsigned long long pl, sl, cl, ssl;

    ref.seed(seed, 48); ref.kg(pk_r, &pl, sk_r, &sl); ref.enc(pk_r, pkL, ss_r, &ssl, ct_r, &cl);
    opt.seed(seed, 48); opt.kg(pk_o, &pl, sk_o, &sl); opt.enc(pk_o, pkL, ss_o, &ssl, ct_o, &cl);
    add.seed(seed, 48); add.kg(pk_a, &pl, sk_a, &sl); add.enc(pk_a, pkL, ss_a, &ssl, ct_a, &cl);
    le.seed(seed, 48);  le.kg(pk_l, &pl, sk_l, &sl);  le.enc(pk_l, pkL, ss_l, &ssl, ct_l, &cl);

    /* Unmodified Ref == Opt == Add and decaps matches */
    ref.dec(sk_r, skL, ct_r, ctL, ss_tmp, &ssl);
    int r_ok = (memcmp(ss_tmp, ss_r, ssL) == 0);
    opt.dec(sk_o, skL, ct_r, ctL, ss_tmp, &ssl);
    int o_ok = (memcmp(ss_tmp, ss_r, ssL) == 0);
    add.dec(sk_a, skL, ct_r, ctL, ss_tmp, &ssl);
    int a_ok = (memcmp(ss_tmp, ss_r, ssL) == 0);
    if (r_ok && o_ok && a_ok &&
        memcmp(pk_r, pk_o, pkL) == 0 && memcmp(pk_r, pk_a, pkL) == 0 &&
        memcmp(ct_r, ct_o, ctL) == 0 && memcmp(ct_r, ct_a, ctL) == 0 &&
        memcmp(ss_r, ss_o, ssL) == 0 && memcmp(ss_r, ss_a, ssL) == 0) {
      ref_opt_add_match++;
    }

    /* LE-patched self-consistency control */
    le.dec(sk_l, skL, ct_l, ctL, ss_tmp, &ssl);
    if (memcmp(ss_tmp, ss_l, ssL) == 0) le_self_ok++;

    if (memcmp(pk_r, pk_l, pkL) == 0) pk_eq_le++;
    if (memcmp(ct_r, ct_l, ctL) == 0) ct_eq_le++;

    /* Cross-interop: Ref encapsulates to LE pk -> LE decapsulates */
    ref.seed(seed, 48);
    ref.enc(pk_l, pkL, ss_cross, &ssl, ct_cross, &cl);
    le.dec(sk_l, skL, ct_cross, ctL, ss_tmp, &ssl);
    if (memcmp(ss_tmp, ss_cross, ssL) == 0) ref_enc_le_dec++;

    /* Cross-interop: LE encapsulates to Ref pk -> Ref decapsulates */
    le.seed(seed, 48);
    le.enc(pk_r, pkL, ss_cross, &ssl, ct_cross, &cl);
    ref.dec(sk_r, skL, ct_cross, ctL, ss_tmp, &ssl);
    if (memcmp(ss_tmp, ss_cross, ssL) == 0) le_enc_ref_dec++;
  }

  printf("interop %s: ref_opt_add=%d/%d le_self=%d/%d pk_eq_le=%d/%d ct_eq_le=%d/%d "
         "ref_enc_le_dec=%d/%d le_enc_ref_dec=%d/%d\n",
         lvl, ref_opt_add_match, N, le_self_ok, N, pk_eq_le, N, ct_eq_le, N,
         ref_enc_le_dec, N, le_enc_ref_dec, N);

  int ok = (ref_opt_add_match == N && le_self_ok == N &&
            pk_eq_le == 0 && ct_eq_le == 0 &&
            ref_enc_le_dec == 0 && le_enc_ref_dec == 0);
  return ok ? 0 : 1;
}
EOF

"$CC" -O2 -o "$tmp/interop" "$tmp/interop_driver.c" -ldl

build_so() {
  dir=$1 poly=$2 out=$3
  "$CC" $CFLAGS -fPIC -shared -I"$dir" -o "$out" \
    "$dir/auxfunc.c" "$dir/drng.c" "$poly" "$dir/KEM_Loong.c" "$tmp/so_wrap.c"
}

for l in 128 256 384 512; do
  dref="$IMPL/Reference_Implementation/Loong$l"
  dopt="$IMPL/Optimized_Implementation/Loong$l"
  dadd="$IMPL/Additional_Implementation/Loong$l"

  # Create Alg 7 LE-patched poly.c in tmp
  sed 's/buf\[i + 1\]|buf\[i\] << 8/buf[i]|buf[i + 1] << 8/' "$dref/poly.c" > "$tmp/poly-le-$l.c"
  grep -Fq 'buf[i]|buf[i + 1] << 8' "$tmp/poly-le-$l.c" || fail "LE patch failed for Loong$l"

  build_so "$dref" "$dref/poly.c" "$tmp/libref-$l.so" &
  build_so "$dopt" "$dopt/poly.c" "$tmp/libopt-$l.so" &
  build_so "$dadd" "$dadd/poly.c" "$tmp/libadd-$l.so" &
  build_so "$dref" "$tmp/poly-le-$l.c" "$tmp/lible-$l.so" &
  wait

  "$tmp/interop" "Loong$l" \
    "$tmp/libref-$l.so" "$tmp/libopt-$l.so" "$tmp/libadd-$l.so" "$tmp/lible-$l.so"
done

echo "PASS kem-18-11: 12/12 trees decode sample_vector big-endian (65,280/65,536 asymmetric pairs differ from Alg. 7 LE; uniform distribution preserved); 0/10 cross-interop in both directions vs Alg. 7 LE-patched peers across Loong128..512 (vs 10/10 Ref==Opt==Add and LE self-consistency controls)"
