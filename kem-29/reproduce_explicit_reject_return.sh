#!/bin/sh
# kem-29-5 (Polar-KEM): Decapsulation returns explicit error code
# KEM_ERR_CIPHERTEXT_INVALID (-1) on implicit rejection across all 6 submitted
# trees ({Reference,Optimized}_Implementation/PolarKEM-{128,256,512}),
# contradicting kem-29-spec.pdf (§4.9 Alg. 7 PDF p. 17 / printed p. 15; §4.10
# PDF pp. 17-18; §5.7 PDF p. 21; §7.2.2 PDF pp. 25-26; App. C.2.1 PDF p. 33).
#
# Verifies source lines, builds all 6 trees with shipped flags
# (-O2 -std=c99 -Wall -Wextra -Wpedantic -Werror), and checks valid vs
# header/payload/tail tampered ciphertexts plus bit-for-bit Ref == Opt match.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP kem-29-5: gcc unavailable"; exit 77; }

fail() {
  echo "FAIL kem-29-5: $1" >&2
  exit 1
}

IMPL="$ROOT/kem-29/Submission_Package/Implementations"
[ -d "$IMPL/Reference_Implementation/PolarKEM-128" ] || fail "PolarKEM tree not found under $IMPL"

# 1. Source verification across all 6 trees
n_src=0
for t in Reference_Implementation Optimized_Implementation; do
  for l in 128 256 512; do
    d="$IMPL/$t/PolarKEM-$l"
    grep -Fq '#define KEM_ERR_CIPHERTEXT_INVALID (-1)' "$d/KEM_AlgorithmInstance.h" || fail "$t/PolarKEM-$l header changed"
    grep -Fq '(status == KEM_ERR_CIPHERTEXT_INVALID))' "$d/KEM_AlgorithmInstance.c" || fail "$t/PolarKEM-$l wrapper changed"
    if [ "$t" = Reference_Implementation ]; then
      grep -Fq '#define POLARKEM_ERROR_CIPHERTEXT (-1)' "$d/polarkem_core.h" || fail "$t/PolarKEM-$l core.h changed"
      grep -Fq 'status = valid != 0u ? POLARKEM_SUCCESS : POLARKEM_ERROR_CIPHERTEXT;' "$d/polarkem_core.c" || fail "$t/PolarKEM-$l core.c changed"
    else
      grep -Fq 'return valid != 0 ? 0 : -1;' "$d/polarkem_core.c" || fail "$t/PolarKEM-$l opt core.c changed"
    fi
    n_src=$((n_src + 1))
  done
done
[ "$n_src" = 6 ] || fail "expected 6 trees, found $n_src"
echo "source: 6/6 Reference and Optimized trees return explicit -1 (KEM_ERR_CIPHERTEXT_INVALID) on ciphertext rejection"

if command -v pdftotext >/dev/null 2>&1 && [ -f "$ROOT/kem-29/kem-29-spec.pdf" ]; then
  if pdftotext -layout -f 17 -l 17 "$ROOT/kem-29/kem-29-spec.pdf" - 2>/dev/null | grep -Fq 'does not return' &&
     pdftotext -layout -f 21 -l 21 "$ROOT/kem-29/kem-29-spec.pdf" - 2>/dev/null | grep -Fq 'never returns an explicit error'; then
    echo "spec: kem-29-spec.pdf (§4.9 Alg. 7 PDF p. 17, §5.7 PDF p. 21) mandates implicit rejection without an explicit error return"
  fi
fi

# 2. Build and run all 6 trees in mktemp -d with shipped strict C99 flags
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT INT TERM

cat > "$tmp/driver.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static void print_hex(const unsigned char *buf, unsigned long long len) {
  unsigned long long i;
  for (i = 0; i < len; ++i) {
    printf("%02x", (unsigned int)buf[i]);
  }
}

static int is_all_zero(const unsigned char *buf, unsigned long long len) {
  unsigned long long i;
  for (i = 0; i < len; ++i) {
    if (buf[i] != 0) return 0;
  }
  return 1;
}

int main(void) {
  unsigned char seed[64];
  unsigned long long i;
  unsigned long long pk_len = kem_get_pk_len_bytes();
  unsigned long long sk_len = kem_get_sk_len_bytes();
  unsigned long long ct_len = kem_get_ct_len_bytes();
  unsigned long long ss_len = kem_get_ss_len_bytes();

  unsigned char *pk = calloc(1, (size_t)pk_len);
  unsigned char *sk = calloc(1, (size_t)sk_len);
  unsigned char *ct = calloc(1, (size_t)ct_len);
  unsigned char *ct_mod = calloc(1, (size_t)ct_len);
  unsigned char *ss_enc = calloc(1, (size_t)ss_len);
  unsigned char *ss_dec = calloc(1, (size_t)ss_len);
  unsigned char *ss_r[3];
  unsigned char *ss_r2 = calloc(1, (size_t)ss_len);
  unsigned long long out_pk = 0, out_sk = 0, out_ct = 0, out_ss = 0;
  unsigned long long offsets[3];
  int rc;

  if (!pk || !sk || !ct || !ct_mod || !ss_enc || !ss_dec || !ss_r2) return 2;
  for (i = 0; i < 3; ++i) {
    ss_r[i] = calloc(1, (size_t)ss_len);
    if (!ss_r[i]) return 2;
  }

  for (i = 0; i < sizeof(seed); ++i) {
    seed[i] = (unsigned char)(0x31u + 7u * i);
  }
  if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

  if (kem_keygen(pk, &out_pk, sk, &out_sk) != 0 ||
      out_pk != pk_len || out_sk != sk_len) {
    fprintf(stderr, "kem_keygen failed\n");
    return 1;
  }
  if (kem_enc(pk, pk_len, ss_enc, &out_ss, ct, &out_ct) != 0 ||
      out_ss != ss_len || out_ct != ct_len) {
    fprintf(stderr, "kem_enc failed\n");
    return 1;
  }

  /* Negative control: valid ciphertext must return rc=0 and ss_dec==ss_enc */
  out_ss = 0;
  rc = kem_dec(sk, sk_len, ct, ct_len, ss_dec, &out_ss);
  if (rc != 0 || out_ss != ss_len || memcmp(ss_dec, ss_enc, (size_t)ss_len) != 0) {
    fprintf(stderr, "valid control failed: rc=%d out_ss=%llu\n", rc, out_ss);
    return 1;
  }

  /* Positive triggers: flip bit 0 of header ct[0], payload ct[16], tail ct[ct_len-1] */
  offsets[0] = 0;
  offsets[1] = 16;
  offsets[2] = ct_len - 1;

  for (i = 0; i < 3; ++i) {
    memcpy(ct_mod, ct, (size_t)ct_len);
    ct_mod[offsets[i]] ^= 0x01u;

    out_ss = 0;
    memset(ss_r[i], 0xAA, (size_t)ss_len);
    rc = kem_dec(sk, sk_len, ct_mod, ct_len, ss_r[i], &out_ss);
    if (rc != KEM_ERR_CIPHERTEXT_INVALID || out_ss != ss_len) {
      fprintf(stderr, "tamper idx=%llu expected rc=-1 out_ss=%llu, got rc=%d out_ss=%llu\n",
              offsets[i], ss_len, rc, out_ss);
      return 1;
    }
    if (is_all_zero(ss_r[i], ss_len) || memcmp(ss_r[i], ss_enc, (size_t)ss_len) == 0) {
      fprintf(stderr, "tamper idx=%llu invalid rejection secret\n", offsets[i]);
      return 1;
    }

    /* Second call on same tampered ciphertext must produce identical rejection secret */
    out_ss = 0;
    rc = kem_dec(sk, sk_len, ct_mod, ct_len, ss_r2, &out_ss);
    if (rc != KEM_ERR_CIPHERTEXT_INVALID || out_ss != ss_len ||
        memcmp(ss_r[i], ss_r2, (size_t)ss_len) != 0) {
      fprintf(stderr, "tamper idx=%llu rejection secret not deterministic\n", offsets[i]);
      return 1;
    }
  }

  /* Rejection secrets for header/payload/tail must be pairwise distinct */
  if (memcmp(ss_r[0], ss_r[1], (size_t)ss_len) == 0 ||
      memcmp(ss_r[0], ss_r[2], (size_t)ss_len) == 0 ||
      memcmp(ss_r[1], ss_r[2], (size_t)ss_len) == 0) {
    fprintf(stderr, "rejection secrets collided\n");
    return 1;
  }

  printf("valid_rc=0 tamper_rc=(-1,-1,-1) ss_len=%llu valid_ss=", ss_len);
  print_hex(ss_dec, ss_len);
  printf(" rej_hdr=");
  print_hex(ss_r[0], ss_len);
  printf(" rej_pay=");
  print_hex(ss_r[1], ss_len);
  printf(" rej_tail=");
  print_hex(ss_r[2], ss_len);
  printf("\n");

  free(pk); free(sk); free(ct); free(ct_mod);
  free(ss_enc); free(ss_dec); free(ss_r2);
  for (i = 0; i < 3; ++i) free(ss_r[i]);
  return 0;
}
EOF

CFLAGS="-O2 -std=c99 -Wall -Wextra -Wpedantic -Werror"

for l in 128 256 512; do
  for t in Reference_Implementation Optimized_Implementation; do
    d="$IMPL/$t/PolarKEM-$l"
    bin="$tmp/$t-$l"
    "$CC" $CFLAGS -I"$d" -o "$bin" "$tmp/driver.c" \
      "$d/KEM_AlgorithmInstance.c" "$d/polarkem_core.c" "$d/polarkem_polar.c" \
      "$d/polarkem_pack.c" "$d/polarkem_ct.c" "$d/auxfunc.c" "$d/drng.c"
    "$bin" > "$tmp/$t-$l.out"
    res=$(cat "$tmp/$t-$l.out")
    echo "$t/PolarKEM-$l: $res"
  done
  cmp -s "$tmp/Reference_Implementation-$l.out" "$tmp/Optimized_Implementation-$l.out" || \
    fail "PolarKEM-$l Reference and Optimized outputs diverged"
done

echo "PASS kem-29-5: 6/6 Reference and Optimized trees return rc=0 (ss_dec==ss_enc) on valid ciphertexts and explicit rc=-1 (with deterministic, distinct rejection secrets matching bit-for-bit between Ref and Opt) on tampered header/payload/tail ciphertexts"
