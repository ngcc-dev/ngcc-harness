#!/bin/sh
# kem-18-12 (LoongKEM):
#   1. Primary (all 12/12 trees): KEM_Loong.c:70-72,121-123 allocates
#      uint8_t x[3*xlen] and calls flat sample_vector(x, A, xlen), diverging
#      from Algorithms 19/20 (kem-18-spec.pdf pp. 16-17), which sample A1..A4
#      via four separate calls at 3-byte-per-element offsets (0/10 KEM
#      cross-interoperability against an Alg. 19/20 peer).
#   2. Secondary (4/4 Reference trees only): poly.c:118 loops `i < 4*len` on a
#      3*len buffer (vs `i < 3*len` in Optimized/Additional and Alg. 7),
#      causing a heap-buffer-overflow READ under ASan on a direct sample_vector
#      call with a short rejection-heavy buffer (practically unreachable via
#      public kem_* API under random XOF).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP kem-18-12: gcc unavailable"; exit 77; }

fail() {
  echo "FAIL kem-18-12: $1" >&2
  exit 1
}

IMPL="$ROOT/kem-18/Implementations"
[ -d "$IMPL/Reference_Implementation/Loong128" ] || fail "LoongKEM tree not found under $IMPL"

# 1. Source verification across all 12 trees
n_flat=0
n_ref_4=0
n_other_3=0
for t in Reference_Implementation Optimized_Implementation Additional_Implementation; do
  for l in 128 256 384 512; do
    d="$IMPL/$t/Loong$l"
    c_flat=$(grep -c 'sample_vector(x, A, xlen);' "$d/KEM_Loong.c")
    c_buf=$(grep -c 'uint8_t x\[3\*xlen\];' "$d/KEM_Loong.c")
    [ "$c_flat" = 2 ] && [ "$c_buf" = 2 ] || fail "$t/Loong$l KEM_Loong.c flat call mismatch"
    n_flat=$((n_flat + 1))
    if [ "$t" = Reference_Implementation ]; then
      grep -Fq 'for (size_t i = 0; i < 4*len && count < len; i += 2)' "$d/poly.c" || fail "$t/Loong$l missing 4*len bound"
      n_ref_4=$((n_ref_4 + 1))
    else
      grep -Fq 'for (size_t i = 0; i < 3*len && count < len; i += 2)' "$d/poly.c" || fail "$t/Loong$l missing 3*len bound"
      n_other_3=$((n_other_3 + 1))
    fi
  done
done
[ "$n_flat" = 12 ] && [ "$n_ref_4" = 4 ] && [ "$n_other_3" = 8 ] || fail "source counts mismatch"
echo "source: 12/12 KEM_Loong.c allocate x[3*xlen] with flat sample_vector(x, A, xlen); 4/4 Reference poly.c loop i < 4*len vs 8/8 Opt/Add i < 3*len"

if command -v pdftotext >/dev/null 2>&1 && [ -f "$ROOT/kem-18/kem-18-spec.pdf" ]; then
  if pdftotext -layout -f 16 -l 17 "$ROOT/kem-18/kem-18-spec.pdf" - 2>/dev/null | grep -Fq 'SamplePolyMat(x + 3'; then
    echo "spec: Algorithms 19/20 (kem-18-spec.pdf pp. 16-17) slice x at 3-byte-per-element offsets for A1..A4"
  fi
fi

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT INT TERM

CFLAGS="-O3 -march=native -fomit-frame-pointer -w"

# 2. Block-level divergence check across Loong128..512
cat > "$tmp/block_driver.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "poly.h"

static void sample_4slice(const uint8_t *x, int16_t *A, size_t stride_bytes) {
  const size_t n1 = (size_t)K1 * K1 * N;
  const size_t n2 = (size_t)K1 * K2 * N;
  const size_t n3 = (size_t)K2 * K1 * N;
  const size_t n4 = (size_t)K2 * K2 * N * N;
  sample_vector(x, A, n1);
  sample_vector(x + stride_bytes * n1, A + n1, n2);
  sample_vector(x + stride_bytes * (n1 + n2), A + n1 + n2, n3);
  sample_vector(x + stride_bytes * (n1 + n2 + n3), A + n1 + n2 + n3, n4);
}

static size_t count_diffs(const int16_t *a, const int16_t *b, size_t off, size_t len) {
  size_t d = 0;
  for (size_t i = 0; i < len; ++i) {
    if (a[off + i] != b[off + i]) d++;
  }
  return d;
}

int main(void) {
  const size_t n1 = (size_t)K1 * K1 * N;
  const size_t n2 = (size_t)K1 * K2 * N;
  const size_t n3 = (size_t)K2 * K1 * N;
  const size_t n4 = (size_t)K2 * K2 * N * N;
  const size_t xlen = n1 + n2 + n3 + n4;

  uint8_t *x = malloc(3 * xlen);
  int16_t *A_flat = malloc(xlen * sizeof(int16_t));
  int16_t *A_pack2 = malloc(xlen * sizeof(int16_t));
  int16_t *A_spec3 = malloc(xlen * sizeof(int16_t));
  if (!x || !A_flat || !A_pack2 || !A_spec3) return 2;

  /* Deterministic non-rejecting stream: keep high byte < 0xF8 so every pair < 65528 */
  uint64_t st = 0x123456789abcdef0ULL;
  for (size_t i = 0; i < 3 * xlen; i += 2) {
    st = st * 6364136223846793005ULL + 1442695040888963407ULL;
    x[i]     = (uint8_t)((st >> 32) % 0xF8);
    x[i + 1] = (uint8_t)((st >> 40) & 0xFF);
  }

  sample_vector(x, A_flat, xlen);
  sample_4slice(x, A_pack2, 2);
  sample_4slice(x, A_spec3, 3);

  size_t d0_p2_all = count_diffs(A_flat, A_pack2, 0, xlen);
  size_t d0_s3_a1 = count_diffs(A_flat, A_spec3, 0, n1);
  size_t d0_s3_a2 = count_diffs(A_flat, A_spec3, n1, n2);
  size_t d0_s3_a3 = count_diffs(A_flat, A_spec3, n1 + n2, n3);
  size_t d0_s3_a4 = count_diffs(A_flat, A_spec3, n1 + n2 + n3, n4);

  /* Inject 1 rejection at start of A1 (0xFF, 0xFF -> rejected under both BE and LE) */
  x[0] = 0xFF; x[1] = 0xFF;
  sample_vector(x, A_flat, xlen);
  sample_4slice(x, A_pack2, 2);
  sample_4slice(x, A_spec3, 3);

  size_t d1_p2_a2 = count_diffs(A_flat, A_pack2, n1, n2);
  size_t d1_p2_a3 = count_diffs(A_flat, A_pack2, n1 + n2, n3);
  size_t d1_p2_a4 = count_diffs(A_flat, A_pack2, n1 + n2 + n3, n4);
  size_t d1_s3_a2 = count_diffs(A_flat, A_spec3, n1, n2);

  printf("0rej_vs_2x=%zu 0rej_vs_3x=(A1:%zu/%zu A2:%zu/%zu A3:%zu/%zu A4:%zu/%zu) "
         "1rej_vs_2x=(A2:%zu/%zu A3:%zu/%zu A4:%zu/%zu) 1rej_vs_3x_A2=%zu/%zu\n",
         d0_p2_all, d0_s3_a1, n1, d0_s3_a2, n2, d0_s3_a3, n3, d0_s3_a4, n4,
         d1_p2_a2, n2, d1_p2_a3, n3, d1_p2_a4, n4, d1_s3_a2, n2);

  int ok = (d0_p2_all == 0 && d0_s3_a1 == 0 &&
            d0_s3_a2 > n2 * 99 / 100 && d0_s3_a3 > n3 * 99 / 100 && d0_s3_a4 > n4 * 99 / 100 &&
            d1_p2_a2 > n2 * 99 / 100 && d1_p2_a3 > n3 * 99 / 100 && d1_p2_a4 > n4 * 99 / 100 &&
            d1_s3_a2 > n2 * 99 / 100);
  free(x); free(A_flat); free(A_pack2); free(A_spec3);
  return ok ? 0 : 1;
}
EOF

for l in 128 256 384 512; do
  d="$IMPL/Reference_Implementation/Loong$l"
  "$CC" $CFLAGS -I"$d" -o "$tmp/blk-$l" "$tmp/block_driver.c" "$d/poly.c"
  res=$("$tmp/blk-$l")
  echo "blocks Loong$l: $res"
done

# 3. End-to-end KEM cross-interoperability: Ref/Opt/Add vs Alg 19/20 4-slice peer
cat > "$tmp/so_wrap.c" <<'EOF'
#include "drng.h"
#include "KEM_Loong.h"
DRNG_ctx drng_algorithm;
int wrap_seed(const unsigned char *seed, unsigned long long len) {
  return init_random_number(&drng_algorithm, (unsigned char *)seed, len);
}
EOF

cat > "$tmp/patch_4slice.py" <<'EOF'
import sys
src = open(sys.argv[1], "r", encoding="utf-8").read()
target = "    sample_vector(x, A, xlen);"
replacement = """    {
        size_t n1 = (size_t)K1*K1*N, n2 = (size_t)K1*K2*N, n3 = (size_t)K2*K1*N, n4 = (size_t)K2*K2*N*N;
        sample_vector(x, A, n1);
        sample_vector(x + 3*n1, A + n1, n2);
        sample_vector(x + 3*(n1 + n2), A + n1 + n2, n3);
        sample_vector(x + 3*(n1 + n2 + n3), A + n1 + n2 + n3, n4);
    }"""
assert src.count(target) == 2, f"expected 2 flat sample_vector calls, found {src.count(target)}"
open(sys.argv[2], "w", encoding="utf-8").write(src.replace(target, replacement))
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
  if (!a.h) { fprintf(stderr, "dlopen(%s): %s\n", path, dlerror()); exit(2); }
  a.pk_len = (len_fn)dlsym(a.h, "kem_get_pk_len_bytes");
  a.sk_len = (len_fn)dlsym(a.h, "kem_get_sk_len_bytes");
  a.ct_len = (len_fn)dlsym(a.h, "kem_get_ct_len_bytes");
  a.ss_len = (len_fn)dlsym(a.h, "kem_get_ss_len_bytes");
  a.seed   = (seed_fn)dlsym(a.h, "wrap_seed");
  a.kg     = (kg_fn)dlsym(a.h, "kem_keygen");
  a.enc    = (enc_fn)dlsym(a.h, "kem_enc");
  a.dec    = (dec_fn)dlsym(a.h, "kem_dec");
  return a;
}

int main(int argc, char **argv) {
  if (argc != 6) return 2;
  const char *lvl = argv[1];
  struct api ref = load_api(argv[2]);
  struct api opt = load_api(argv[3]);
  struct api add = load_api(argv[4]);
  struct api s4  = load_api(argv[5]);

  unsigned long long pkL = ref.pk_len(), skL = ref.sk_len(), ctL = ref.ct_len(), ssL = ref.ss_len();
  unsigned char *pk_r = calloc(1, pkL + 16), *sk_r = calloc(1, skL + 16);
  unsigned char *pk_o = calloc(1, pkL + 16), *sk_o = calloc(1, skL + 16);
  unsigned char *pk_a = calloc(1, pkL + 16), *sk_a = calloc(1, skL + 16);
  unsigned char *pk_4 = calloc(1, pkL + 16), *sk_4 = calloc(1, skL + 16);
  unsigned char *ct_r = calloc(1, ctL + 16), *ss_r = calloc(1, ssL + 16);
  unsigned char *ct_o = calloc(1, ctL + 16), *ss_o = calloc(1, ssL + 16);
  unsigned char *ct_a = calloc(1, ctL + 16), *ss_a = calloc(1, ssL + 16);
  unsigned char *ct_4 = calloc(1, ctL + 16), *ss_4 = calloc(1, ssL + 16);
  unsigned char *ss_tmp = calloc(1, ssL + 16);
  unsigned char *ct_cross = calloc(1, ctL + 16), *ss_cross = calloc(1, ssL + 16);

  const int N = 10;
  int ref_opt_add = 0, s4_self = 0, pk_eq = 0, ct_eq = 0;
  int ref_to_s4 = 0, s4_to_ref = 0;

  for (int i = 0; i < N; ++i) {
    unsigned char seed[48];
    for (int b = 0; b < 48; ++b) seed[b] = (unsigned char)(0x55 + i * 11 + b * 5);
    unsigned long long pl, sl, cl, ssl;

    ref.seed(seed, 48); ref.kg(pk_r, &pl, sk_r, &sl); ref.enc(pk_r, pkL, ss_r, &ssl, ct_r, &cl);
    opt.seed(seed, 48); opt.kg(pk_o, &pl, sk_o, &sl); opt.enc(pk_o, pkL, ss_o, &ssl, ct_o, &cl);
    add.seed(seed, 48); add.kg(pk_a, &pl, sk_a, &sl); add.enc(pk_a, pkL, ss_a, &ssl, ct_a, &cl);
    s4.seed(seed, 48);  s4.kg(pk_4, &pl, sk_4, &sl);  s4.enc(pk_4, pkL, ss_4, &ssl, ct_4, &cl);

    ref.dec(sk_r, skL, ct_r, ctL, ss_tmp, &ssl);
    int ok_r = (memcmp(ss_tmp, ss_r, ssL) == 0);
    if (ok_r && memcmp(pk_r, pk_o, pkL) == 0 && memcmp(pk_r, pk_a, pkL) == 0 &&
        memcmp(ct_r, ct_o, ctL) == 0 && memcmp(ct_r, ct_a, ctL) == 0 &&
        memcmp(ss_r, ss_o, ssL) == 0 && memcmp(ss_r, ss_a, ssL) == 0) {
      ref_opt_add++;
    }

    s4.dec(sk_4, skL, ct_4, ctL, ss_tmp, &ssl);
    if (memcmp(ss_tmp, ss_4, ssL) == 0) s4_self++;

    if (memcmp(pk_r, pk_4, pkL) == 0) pk_eq++;
    if (memcmp(ct_r, ct_4, ctL) == 0) ct_eq++;

    ref.seed(seed, 48);
    ref.enc(pk_4, pkL, ss_cross, &ssl, ct_cross, &cl);
    s4.dec(sk_4, skL, ct_cross, ctL, ss_tmp, &ssl);
    if (memcmp(ss_tmp, ss_cross, ssL) == 0) ref_to_s4++;

    s4.seed(seed, 48);
    s4.enc(pk_r, pkL, ss_cross, &ssl, ct_cross, &cl);
    ref.dec(sk_r, skL, ct_cross, ctL, ss_tmp, &ssl);
    if (memcmp(ss_tmp, ss_cross, ssL) == 0) s4_to_ref++;
  }

  printf("interop %s: ref_opt_add=%d/%d spec4_self=%d/%d pk_eq=%d/%d ct_eq=%d/%d "
         "ref_enc_4s_dec=%d/%d 4s_enc_ref_dec=%d/%d\n",
         lvl, ref_opt_add, N, s4_self, N, pk_eq, N, ct_eq, N, ref_to_s4, N, s4_to_ref, N);

  return (ref_opt_add == N && s4_self == N && pk_eq == 0 && ct_eq == 0 &&
          ref_to_s4 == 0 && s4_to_ref == 0) ? 0 : 1;
}
EOF

"$CC" -O2 -o "$tmp/interop" "$tmp/interop_driver.c" -ldl

build_so() {
  dir=$1 kem=$2 out=$3
  "$CC" $CFLAGS -fPIC -shared -I"$dir" -o "$out" \
    "$dir/auxfunc.c" "$dir/drng.c" "$dir/poly.c" "$kem" "$tmp/so_wrap.c"
}

for l in 128 256 384 512; do
  dref="$IMPL/Reference_Implementation/Loong$l"
  dopt="$IMPL/Optimized_Implementation/Loong$l"
  dadd="$IMPL/Additional_Implementation/Loong$l"
  python3 -B "$tmp/patch_4slice.py" "$dref/KEM_Loong.c" "$tmp/KEM_Loong_4s_$l.c"

  build_so "$dref" "$dref/KEM_Loong.c" "$tmp/libref-$l.so" &
  build_so "$dopt" "$dopt/KEM_Loong.c" "$tmp/libopt-$l.so" &
  build_so "$dadd" "$dadd/KEM_Loong.c" "$tmp/libadd-$l.so" &
  build_so "$dref" "$tmp/KEM_Loong_4s_$l.c" "$tmp/lib4s-$l.so" &
  wait

  "$tmp/interop" "Loong$l" \
    "$tmp/libref-$l.so" "$tmp/libopt-$l.so" "$tmp/libadd-$l.so" "$tmp/lib4s-$l.so"
done

# 4. Secondary Reference-only 4*len ASan OOB READ check across all 12 trees
cat > "$tmp/asan_driver.c" <<'EOF'
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "poly.h"

int main(int argc, char **argv) {
  const size_t len = 2;
  uint8_t *buf = malloc(3 * len); /* caller-sized 3*len = 6 bytes */
  int16_t out[2] = {0, 0};
  if (!buf) return 2;
  int fill = (argc > 1 && strcmp(argv[1], "clean") == 0) ? 0x00 : 0xFF;
  memset(buf, fill, 3 * len);
  sample_vector(buf, out, len);
  free(buf);
  return 0;
}
EOF

ASAN_OPTIONS=detect_leaks=0
export ASAN_OPTIONS
ASAN_FLAGS="-O1 -g -march=native -fsanitize=address -fno-omit-frame-pointer -w"

ref_oob=0
other_clean=0
for t in Reference_Implementation Optimized_Implementation Additional_Implementation; do
  for l in 128 256 384 512; do
    d="$IMPL/$t/Loong$l"
    bin="$tmp/asan-$t-$l"
    "$CC" $ASAN_FLAGS -I"$d" -o "$bin" "$tmp/asan_driver.c" "$d/poly.c"
    # Clean negative control (0x00 bytes, 0 rejections) must pass on every tree
    "$bin" clean > "$tmp/asan_clean.out" 2>&1 || fail "$t/Loong$l clean control failed"

    if [ "$t" = Reference_Implementation ]; then
      if "$bin" reject > "$tmp/asan.out" 2>&1; then
        fail "$t/Loong$l did not trigger ASan OOB READ"
      fi
      grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' "$tmp/asan.out" || fail "$t/Loong$l missing ASan heap-buffer-overflow"
      grep -q 'READ of size 1' "$tmp/asan.out" || fail "$t/Loong$l missing READ of size 1"
      grep -q 'poly.c:120' "$tmp/asan.out" || fail "$t/Loong$l missing poly.c:120 frame"
      ref_oob=$((ref_oob + 1))
    else
      "$bin" reject > "$tmp/asan.out" 2>&1 || fail "$t/Loong$l unexpectedly failed under ASan"
      other_clean=$((other_clean + 1))
    fi
  done
done
[ "$ref_oob" = 4 ] && [ "$other_clean" = 8 ] || fail "ASan counts ref_oob=$ref_oob other_clean=$other_clean"
echo "asan (direct sample_vector on 6-byte 0xFF buffer): 4/4 Reference trees abort with heap-buffer-overflow READ of size 1 at poly.c:120 (0x00 control clean); 8/8 Opt/Add trees exit 0 (note: unreachable via public kem_* API under random XOF, requiring >xlen/2 rejections at rate 2^-13)"

echo "PASS kem-18-12: 12/12 trees use flat sample_vector(x, A, xlen) diverging from Alg. 19/20 4-slice offsets (0/10 cross-interop across Loong128..512 vs 10/10 controls); 4/4 Reference trees additionally over-read 3*len buffers on direct rejection-heavy calls"
