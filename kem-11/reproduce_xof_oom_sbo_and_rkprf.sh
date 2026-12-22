#!/usr/bin/env sh
# kem-11-7: COMPASS-KEM discards pseudoXOF allocation failures in
# COMPASS_KEM_xof_absorb, COMPASS_KEM_prf, and COMPASS_KEM_rkprf
# (symmetric-shake.c:30,81,112) and omits any bounds check against
# XOF_BUFFER_SIZE (8192) in COMPASS_KEM_xof_squeezeblocks
# (symmetric-shake.c:48-55).
#
# Checks:
#   1. Source audit across all eight submitted COMPASS-KEM trees
#      ({Reference,Optimized}_Implementation/COMPASS-KEM-{128,256,384,512}).
#   2. Unmodified vs patched Reference builds (-O3 -fomit-frame-pointer,
#      COMPASS-KEM-128 and COMPASS-KEM-512 covering both Q=3329 and Q=7681):
#      a) Unfaulted control: kem_keygen (pk.t != 0), 20/20 honest roundtrips,
#         0/20 passive ss recovery from public (pk, ct).
#      b) Persistent xof_absorb OOM (8223 B; also 38 B on -128) on a natural
#         fresh process stack (no stack pre-fill): kem_keygen returns 0 with
#         pk.t == 0, allowing passive shared-secret recovery purely from public
#         (pk, ct) on 20/20 unfaulted honest encapsulations (owner kem_dec
#         fails 0/20); patched copy returns -1.
#      c) rkprf OOM (804/3300 B cascade_msg_ct and 63 B K) during invalid
#         kem_dec (1-bit-flipped ct): returns 0 leaving caller's 0xA5 sentinel
#         and a prior session key verbatim in ss; unfaulted control overwrites
#         ss with a pseudorandom rejection key and patched copy returns -1 with
#         ss zeroed.
#   3. AddressSanitizer builds (-O0 -g -fsanitize=address, COMPASS-KEM-128 and
#      COMPASS-KEM-512): xof_absorb OOM (8223 B) with 0xFF stack bytes triggers
#      stack-buffer-overflow READ of size 168 at symmetric-shake.c:53 inside
#      COMPASS_KEM_xof_squeezeblocks (called from gen_matrix); unfaulted and
#      patched controls finish with 0 ASan errors (patched returns -1 and
#      rejects out-of-bounds xof_squeezeblocks directly).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-11-7
CC=${CC:-gcc}

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
command -v python3 >/dev/null 2>&1 || { printf 'SKIP %s: python3 unavailable\n' "$ID" "python3"; exit 77; }

IMPL="$ROOT/kem-11/Implementations and Test_Vectors/Implementations"
[ -d "$IMPL/Reference_Implementation/COMPASS-KEM-128" ] &&
[ -d "$IMPL/Optimized_Implementation/COMPASS-KEM-512" ] ||
    bad "COMPASS-KEM implementation trees not found under $ROOT/kem-11"

# 1. Source audit across all eight submitted trees
python3 -B - "$IMPL" <<'PY' || bad "source audit failed"
import pathlib, sys

impl = pathlib.Path(sys.argv[1])
count = 0
for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for lvl in ("128", "256", "384", "512"):
        d = impl / fam / f"COMPASS-KEM-{lvl}"
        sh = (d / "symmetric.h").read_text(encoding="utf-8", errors="replace")
        ss = (d / "symmetric-shake.c").read_text(encoding="utf-8", errors="replace")
        ind = (d / "indcpa.c").read_text(encoding="utf-8", errors="replace")
        kem = (d / "kem.c").read_text(encoding="utf-8", errors="replace")
        aux = (d / "auxfunc.c").read_text(encoding="utf-8", errors="replace")

        assert "#define XOF_BLOCKBYTES 168" in sh, f"{d}: XOF_BLOCKBYTES"
        assert "#define XOF_BUFFER_SIZE 8192" in sh, f"{d}: XOF_BUFFER_SIZE"
        assert "void COMPASS_KEM_xof_absorb(" in ss, f"{d}: xof_absorb"
        assert "void COMPASS_KEM_xof_squeezeblocks(" in ss, f"{d}: xof_squeezeblocks"
        assert "void COMPASS_KEM_prf(" in ss, f"{d}: prf"
        assert "void COMPASS_KEM_rkprf(" in ss, f"{d}: rkprf"
        ss_lines = ss.splitlines()
        assert "pseudoXOF(XOF_BUFFER_SIZE * 8," in ss_lines[29], f"{d}: line 30 xof_absorb"
        assert "memcpy(out, state->buf + state->pos, bytes);" in ss_lines[52], f"{d}: line 53 squeezeblocks"
        assert "XOF_BUFFER_SIZE" not in "\n".join(ss_lines[47:56]), f"{d}: unexpected bounds check"
        assert "pseudoXOF(outlen * 8," in ss_lines[80], f"{d}: line 81 prf"
        assert "pseudoXOF(COMPASS_KEM_SSBYTES * 8," in ss_lines[111], f"{d}: line 112 rkprf"
        assert "while(ctr < COMPASS_KEM_N)" in ind and "xof_squeezeblocks(buf, 1, &state);" in ind, f"{d}: gen_matrix"
        assert "rkprf(ss,sk+COMPASS_KEM_SECRETKEYBYTES-COMPASS_KEM_SYMBYTES,ct);" in kem, f"{d}: kem.c rkprf"
        assert "cmov(ss,kr,COMPASS_KEM_SYMBYTES,!fail);" in kem, f"{d}: kem.c cmov"
        assert "cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);" in aux, f"{d}: auxfunc.c:486"
        assert "K = (unsigned char *)malloc((output_len_bits + 255) / 8);" in aux, f"{d}: auxfunc.c:493"
        assert "return MEMORY_ALLOCATION_FAILED;" in aux, f"{d}: auxfunc.c OOM return"
        count += 1

assert count == 8, f"expected 8 trees, audited {count}"
print("source: all 8 COMPASS-KEM trees ({Reference,Optimized}_Implementation/COMPASS-KEM-{128,256,384,512}) discard pseudoXOF status in symmetric-shake.c:30,81,112 and omit XOF_BUFFER_SIZE bounds checks in xof_squeezeblocks (:48-55)")
PY

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem11-xof-oom.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# Create patched copies of Reference COMPASS-KEM-128 and -512 in $tmp
python3 -B - "$IMPL" "$tmp" <<'PY' || bad "failed to prepare patched copies"
import pathlib, shutil, sys

impl = pathlib.Path(sys.argv[1])
tmp = pathlib.Path(sys.argv[2])

def patch_tree(lvl: str) -> None:
    src = impl / "Reference_Implementation" / f"COMPASS-KEM-{lvl}"
    dst = tmp / f"patched_{lvl}"
    shutil.copytree(src, dst)

    # 1. symmetric.h
    sh = (dst / "symmetric.h").read_text(encoding="utf-8")
    for fn in ("COMPASS_KEM_xof_absorb", "COMPASS_KEM_xof_squeezeblocks", "COMPASS_KEM_prf", "COMPASS_KEM_rkprf"):
        old = f"void {fn}("
        new = f"int {fn}("
        assert old in sh, f"missing {old}"
        sh = sh.replace(old, new, 1)
    (dst / "symmetric.h").write_text(sh, encoding="utf-8")

    # 2. symmetric-shake.c
    ss = '''#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "symmetric.h"

int COMPASS_KEM_xof_absorb(xof_state *state,
                           const uint8_t seed[COMPASS_KEM_SYMBYTES],
                           uint8_t x,
                           uint8_t y)
{
  uint8_t extseed[COMPASS_KEM_SYMBYTES + 2];
  memcpy(extseed, seed, COMPASS_KEM_SYMBYTES);
  extseed[COMPASS_KEM_SYMBYTES] = x;
  extseed[COMPASS_KEM_SYMBYTES + 1] = y;
  if (pseudoXOF(XOF_BUFFER_SIZE * 8,
                extseed,
                (COMPASS_KEM_SYMBYTES + 2) * 8,
                state->buf) != 0) {
    memset(state->buf, 0, sizeof(state->buf));
    state->pos = XOF_BUFFER_SIZE;
    return -1;
  }
  state->pos = 0;
  return 0;
}

int COMPASS_KEM_xof_squeezeblocks(uint8_t *out,
                                  size_t nblocks,
                                  xof_state *state)
{
  if (state->pos > XOF_BUFFER_SIZE ||
      nblocks > (XOF_BUFFER_SIZE - state->pos) / XOF_BLOCKBYTES) {
    memset(out, 0, nblocks * XOF_BLOCKBYTES);
    return -1;
  }
  size_t bytes = nblocks * XOF_BLOCKBYTES;
  memcpy(out, state->buf + state->pos, bytes);
  state->pos += bytes;
  return 0;
}

int COMPASS_KEM_prf(uint8_t *out,
                    size_t outlen,
                    const uint8_t key[COMPASS_KEM_SYMBYTES],
                    uint8_t nonce)
{
  uint8_t extkey[COMPASS_KEM_SYMBYTES + 1];
  memcpy(extkey, key, COMPASS_KEM_SYMBYTES);
  extkey[COMPASS_KEM_SYMBYTES] = nonce;
  if (pseudoXOF(outlen * 8,
                extkey,
                (COMPASS_KEM_SYMBYTES + 1) * 8,
                out) != 0) {
    memset(out, 0, outlen);
    return -1;
  }
  return 0;
}

int COMPASS_KEM_rkprf(uint8_t out[COMPASS_KEM_SSBYTES],
                      const uint8_t key[COMPASS_KEM_SYMBYTES],
                      const uint8_t input[COMPASS_KEM_CIPHERTEXTBYTES])
{
  unsigned long long ct_bytes = COMPASS_KEM_CIPHERTEXTBYTES;
  unsigned long long combined_len = COMPASS_KEM_SYMBYTES + ct_bytes;
  uint8_t combined[COMPASS_KEM_SYMBYTES + COMPASS_KEM_CIPHERTEXTBYTES];
  memcpy(combined, key, COMPASS_KEM_SYMBYTES);
  memcpy(combined + COMPASS_KEM_SYMBYTES, input, ct_bytes);
  if (pseudoXOF(COMPASS_KEM_SSBYTES * 8,
                combined,
                combined_len * 8,
                out) != 0) {
    memset(out, 0, COMPASS_KEM_SSBYTES);
    return -1;
  }
  return 0;
}
'''
    (dst / "symmetric-shake.c").write_text(ss, encoding="utf-8")

    # 3. poly.h & poly.c
    ph = (dst / "poly.h").read_text(encoding="utf-8")
    ph = ph.replace("void poly_getnoise_eta1(", "int poly_getnoise_eta1(", 1)
    ph = ph.replace("void poly_getnoise_eta2(", "int poly_getnoise_eta2(", 1)
    (dst / "poly.h").write_text(ph, encoding="utf-8")

    pc = (dst / "poly.c").read_text(encoding="utf-8")
    old1 = """void poly_getnoise_eta1(poly *r, const uint8_t seed[COMPASS_KEM_SYMBYTES], uint8_t nonce)
{
  uint8_t buf[COMPASS_KEM_ETA1*COMPASS_KEM_N/4];
  prf(buf, sizeof(buf), seed, nonce);
  poly_cbd_eta1(r, buf);
}"""
    new1 = """int poly_getnoise_eta1(poly *r, const uint8_t seed[COMPASS_KEM_SYMBYTES], uint8_t nonce)
{
  uint8_t buf[COMPASS_KEM_ETA1*COMPASS_KEM_N/4];
  if (prf(buf, sizeof(buf), seed, nonce) != 0) return -1;
  poly_cbd_eta1(r, buf);
  return 0;
}"""
    old2 = """void poly_getnoise_eta2(poly *r, const uint8_t seed[COMPASS_KEM_SYMBYTES], uint8_t nonce)
{
  uint8_t buf[COMPASS_KEM_ETA2*COMPASS_KEM_N/4];
  prf(buf, sizeof(buf), seed, nonce);
  poly_cbd_eta2(r, buf);
}"""
    new2 = """int poly_getnoise_eta2(poly *r, const uint8_t seed[COMPASS_KEM_SYMBYTES], uint8_t nonce)
{
  uint8_t buf[COMPASS_KEM_ETA2*COMPASS_KEM_N/4];
  if (prf(buf, sizeof(buf), seed, nonce) != 0) return -1;
  poly_cbd_eta2(r, buf);
  return 0;
}"""
    assert old1 in pc and old2 in pc, f"{lvl}: poly_getnoise mismatch"
    pc = pc.replace(old1, new1, 1).replace(old2, new2, 1)
    (dst / "poly.c").write_text(pc, encoding="utf-8")

    # 4. indcpa.h & indcpa.c
    ih = (dst / "indcpa.h").read_text(encoding="utf-8")
    for fn in ("gen_matrix", "indcpa_keypair_derand", "indcpa_enc"):
        ih = ih.replace(f"void {fn}(", f"int {fn}(", 1)
    (dst / "indcpa.h").write_text(ih, encoding="utf-8")

    ic = (dst / "indcpa.c").read_text(encoding="utf-8")
    old_gm = """void gen_matrix(polyvec *a, const uint8_t seed[COMPASS_KEM_SYMBYTES], int transposed)
{
  unsigned int ctr, i, j;
  unsigned int buflen;
  uint8_t buf[GEN_MATRIX_NBLOCKS*XOF_BLOCKBYTES];
  xof_state state;

  for(i=0;i<COMPASS_KEM_K;i++) {
    for(j=0;j<COMPASS_KEM_K;j++) {
      if(transposed)
        xof_absorb(&state, seed, i, j);
      else
        xof_absorb(&state, seed, j, i);

      xof_squeezeblocks(buf, GEN_MATRIX_NBLOCKS, &state);
      buflen = GEN_MATRIX_NBLOCKS*XOF_BLOCKBYTES;
      ctr = rej_uniform(a[i].vec[j].coeffs, COMPASS_KEM_N, buf, buflen);

      while(ctr < COMPASS_KEM_N) {
        xof_squeezeblocks(buf, 1, &state);
        buflen = XOF_BLOCKBYTES;
        ctr += rej_uniform(a[i].vec[j].coeffs + ctr, COMPASS_KEM_N - ctr, buf, buflen);
      }
    }
  }
}"""
    new_gm = """int gen_matrix(polyvec *a, const uint8_t seed[COMPASS_KEM_SYMBYTES], int transposed)
{
  unsigned int ctr, i, j;
  unsigned int buflen;
  uint8_t buf[GEN_MATRIX_NBLOCKS*XOF_BLOCKBYTES];
  xof_state state;

  for(i=0;i<COMPASS_KEM_K;i++) {
    for(j=0;j<COMPASS_KEM_K;j++) {
      if(transposed) {
        if (xof_absorb(&state, seed, i, j) != 0) return -1;
      } else {
        if (xof_absorb(&state, seed, j, i) != 0) return -1;
      }
      if (xof_squeezeblocks(buf, GEN_MATRIX_NBLOCKS, &state) != 0) return -1;
      buflen = GEN_MATRIX_NBLOCKS*XOF_BLOCKBYTES;
      ctr = rej_uniform(a[i].vec[j].coeffs, COMPASS_KEM_N, buf, buflen);

      while(ctr < COMPASS_KEM_N) {
        if (xof_squeezeblocks(buf, 1, &state) != 0) return -1;
        buflen = XOF_BLOCKBYTES;
        ctr += rej_uniform(a[i].vec[j].coeffs + ctr, COMPASS_KEM_N - ctr, buf, buflen);
      }
    }
  }
  return 0;
}"""
    assert old_gm in ic, f"{lvl}: gen_matrix mismatch"
    ic = ic.replace(old_gm, new_gm, 1)

    ic = ic.replace("void indcpa_keypair_derand(", "int indcpa_keypair_derand(", 1)
    ic = ic.replace("  gen_a(a, publicseed);", "  if (gen_a(a, publicseed) != 0) return -1;", 1)
    ic = ic.replace(
        "  for(i=0;i<COMPASS_KEM_K;i++)\n    poly_getnoise_eta1(&skpv.vec[i], noiseseed, nonce++);",
        "  for(i=0;i<COMPASS_KEM_K;i++)\n    if (poly_getnoise_eta1(&skpv.vec[i], noiseseed, nonce++) != 0) return -1;",
        1,
    )
    ic = ic.replace(
        "  // pack_pk applies t = Comp_d(t') compression internally\n  pack_pk(pk, &pkpv, publicseed);",
        "  pack_pk(pk, &pkpv, publicseed);\n  return 0;",
        1,
    )

    ic = ic.replace("void indcpa_enc(", "int indcpa_enc(", 1)
    ic = ic.replace("  gen_at(at, seed);", "  if (gen_at(at, seed) != 0) return -1;", 1)
    ic = ic.replace(
        "  for(i=0;i<COMPASS_KEM_K;i++)\n    poly_getnoise_eta1(sp.vec+i, coins, nonce++);",
        "  for(i=0;i<COMPASS_KEM_K;i++)\n    if (poly_getnoise_eta1(sp.vec+i, coins, nonce++) != 0) return -1;",
        1,
    )
    ic = ic.replace(
        "  // pack_ciphertext applies Comp_{d1} and Comp_{d2} compression internally\n  pack_ciphertext(c, &b, &v);",
        "  pack_ciphertext(c, &b, &v);\n  return 0;",
        1,
    )
    (dst / "indcpa.c").write_text(ic, encoding="utf-8")

    # 5. kem.c
    kc = (dst / "kem.c").read_text(encoding="utf-8")
    kc = kc.replace("  indcpa_keypair_derand(pk, sk, coins);", "  if (indcpa_keypair_derand(pk, sk, coins) != 0) return -1;", 1)
    kc = kc.replace("  crypto_kem_keypair_derand(pk, sk, coins);\n  return 0;", "  return crypto_kem_keypair_derand(pk, sk, coins);", 1)
    kc = kc.replace("  indcpa_enc(ct, buf, pk, kr+COMPASS_KEM_SYMBYTES);", "  if (indcpa_enc(ct, buf, pk, kr+COMPASS_KEM_SYMBYTES) != 0) return -1;", 1)
    kc = kc.replace("  crypto_kem_enc_derand(ct, ss, pk, coins);\n  return 0;", "  return crypto_kem_enc_derand(ct, ss, pk, coins);", 1)
    kc = kc.replace("  indcpa_enc(cmp, buf, pk, kr+COMPASS_KEM_SYMBYTES);", "  if (indcpa_enc(cmp, buf, pk, kr+COMPASS_KEM_SYMBYTES) != 0) { memset(ss, 0, COMPASS_KEM_SSBYTES); return -1; }", 1)
    kc = kc.replace(
        "  rkprf(ss,sk+COMPASS_KEM_SECRETKEYBYTES-COMPASS_KEM_SYMBYTES,ct);",
        "  if (rkprf(ss,sk+COMPASS_KEM_SECRETKEYBYTES-COMPASS_KEM_SYMBYTES,ct) != 0) { memset(ss, 0, COMPASS_KEM_SSBYTES); return -1; }",
        1,
    )
    (dst / "kem.c").write_text(kc, encoding="utf-8")

for lvl in ("128", "512"):
    patch_tree(lvl)
PY

# Write O3 driver (fresh-stack xof_absorb pk.t==0 passive recovery + rkprf OOM)
cat <<'EOF' >"$tmp/drv_o3.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"
#include "poly.h"
#include "symmetric.h"

DRNG_ctx drng_algorithm;

static size_t g_fail_size = 0;
static int g_fail_active = 0;
static int g_fail_count = 0;

void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n)
{
    if (g_fail_active && n == g_fail_size) {
        g_fail_count++;
        return NULL;
    }
    return __real_malloc(n);
}

static void passive_recover_ss(uint8_t ss_out[COMPASS_KEM_SSBYTES],
                               const uint8_t pk[COMPASS_KEM_PUBLICKEYBYTES],
                               const uint8_t ct[COMPASS_KEM_CIPHERTEXTBYTES])
{
    poly v;
    uint8_t buf[2 * COMPASS_KEM_SYMBYTES];
    uint8_t kr[2 * COMPASS_KEM_SYMBYTES];
    poly_decompress(&v, ct + COMPASS_KEM_POLYVECCOMPRESSEDBYTES, COMPASS_KEM_D2);
    poly_tomsg(buf, &v);
    hash_h(buf + COMPASS_KEM_SYMBYTES, pk, COMPASS_KEM_PUBLICKEYBYTES);
    hash_g(kr, buf, 2 * COMPASS_KEM_SYMBYTES);
    memcpy(ss_out, kr, COMPASS_KEM_SSBYTES);
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (strcmp(mode, "keygen_passive") == 0) {
        /* Fresh process: NO stack pre-fill before kem_keygen! */
        size_t fail_sz = (argc >= 3) ? (size_t)strtoull(argv[2], NULL, 10) : 0;
        int seed_id = (argc >= 4) ? atoi(argv[3]) : 1;
        uint8_t seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(seed_id * 17 + i);
        init_random_number(&drng_algorithm, seed, sizeof seed);

        uint8_t pk[COMPASS_KEM_PUBLICKEYBYTES];
        uint8_t sk[COMPASS_KEM_SECRETKEYBYTES];
        unsigned long long pkl = sizeof pk, skl = sizeof sk;

        g_fail_size = fail_sz;
        g_fail_active = (fail_sz != 0);
        g_fail_count = 0;
        int rc_kg = kem_keygen(pk, &pkl, sk, &skl);
        g_fail_active = 0;

        if (rc_kg != 0) {
            printf("KEYGEN_PASSIVE fail_sz=%zu rc_kg=%d faults=%d\n",
                   fail_sz, rc_kg, g_fail_count);
            return 0;
        }

        int t_nz = 0;
        for (size_t i = 0; i < COMPASS_KEM_POLYVECCOMPRESSEDBYTES; i++) {
            if (pk[i] != 0) t_nz++;
        }

        int passive_ok = 0, bob_ok = 0;
        uint8_t ct[COMPASS_KEM_CIPHERTEXTBYTES];
        uint8_t ss_enc[COMPASS_KEM_SSBYTES], ss_dec[COMPASS_KEM_SSBYTES], ss_rec[COMPASS_KEM_SSBYTES];
        for (int t = 0; t < 20; t++) {
            unsigned long long ctl = sizeof ct, ssl1 = sizeof ss_enc, ssl2 = sizeof ss_dec;
            if (kem_enc(pk, pkl, ss_enc, &ssl1, ct, &ctl) != 0) return 3;
            passive_recover_ss(ss_rec, pk, ct);
            if (memcmp(ss_rec, ss_enc, COMPASS_KEM_SSBYTES) == 0) passive_ok++;
            if (kem_dec(sk, skl, ct, ctl, ss_dec, &ssl2) == 0 &&
                memcmp(ss_dec, ss_enc, COMPASS_KEM_SSBYTES) == 0) bob_ok++;
        }

        printf("KEYGEN_PASSIVE fail_sz=%zu rc_kg=%d faults=%d t_nz=%d passive=%d/20 bob=%d/20\n",
               fail_sz, rc_kg, g_fail_count, t_nz, passive_ok, bob_ok);
        return 0;
    }

    if (strcmp(mode, "rkprf") == 0) {
        size_t fail_sz = (argc >= 3) ? (size_t)strtoull(argv[2], NULL, 10) : 0;
        uint8_t seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x31 + i);
        init_random_number(&drng_algorithm, seed, sizeof seed);

        uint8_t pk[COMPASS_KEM_PUBLICKEYBYTES], sk[COMPASS_KEM_SECRETKEYBYTES];
        uint8_t ct[COMPASS_KEM_CIPHERTEXTBYTES], ct_bad[COMPASS_KEM_CIPHERTEXTBYTES];
        uint8_t ss_prev[COMPASS_KEM_SSBYTES], ss1[COMPASS_KEM_SSBYTES], ss2[COMPASS_KEM_SSBYTES];
        uint8_t sent[COMPASS_KEM_SSBYTES], zero[COMPASS_KEM_SSBYTES];
        memset(sent, 0xA5, sizeof sent);
        memset(zero, 0x00, sizeof zero);
        unsigned long long pkl = sizeof pk, skl = sizeof sk, ctl = sizeof ct, ssl = sizeof ss_prev;

        if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 3;
        if (kem_enc(pk, pkl, ss_prev, &ssl, ct, &ctl) != 0) return 3;
        memcpy(ct_bad, ct, sizeof ct);
        ct_bad[0] ^= 0x01;

        /* Case 1: caller pre-filled ss1 with 0xA5 sentinel */
        memcpy(ss1, sent, sizeof sent);
        g_fail_size = fail_sz;
        g_fail_active = (fail_sz != 0);
        g_fail_count = 0;
        int rc1 = kem_dec(sk, skl, ct_bad, ctl, ss1, &ssl);
        g_fail_active = 0;
        int f1 = g_fail_count;

        /* Case 2: caller's buffer holds previous session key ss_prev */
        memcpy(ss2, ss_prev, sizeof ss_prev);
        g_fail_size = fail_sz;
        g_fail_active = (fail_sz != 0);
        g_fail_count = 0;
        int rc2 = kem_dec(sk, skl, ct_bad, ctl, ss2, &ssl);
        g_fail_active = 0;
        int f2 = g_fail_count;

        int eq_sent = (memcmp(ss1, sent, sizeof sent) == 0);
        int eq_prev = (memcmp(ss2, ss_prev, sizeof ss_prev) == 0);
        int eq_zero = (memcmp(ss1, zero, sizeof zero) == 0 && memcmp(ss2, zero, sizeof zero) == 0);

        printf("RKPRF fail_sz=%zu rc1=%d rc2=%d faults=%d/%d eq_sent=%d eq_prev=%d eq_zero=%d\n",
               fail_sz, rc1, rc2, f1, f2, eq_sent, eq_prev, eq_zero);
        return 0;
    }

    return 2;
}
EOF

# Write ASan driver (xof_squeezeblocks stack-buffer-overflow READ of 168 bytes)
cat <<'EOF' >"$tmp/drv_asan.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"
#include "symmetric.h"

DRNG_ctx drng_algorithm;

static size_t g_fail_size = 0;
static int g_fail_active = 0;
static int g_fail_count = 0;

void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n)
{
    if (g_fail_active && n == g_fail_size) {
        g_fail_count++;
        return NULL;
    }
    return __real_malloc(n);
}

__attribute__((no_sanitize_address, noinline)) static void poison_stack_ff(void)
{
    volatile unsigned char pad[65536];
    for (size_t i = 0; i < sizeof pad; i++) pad[i] = 0xFF;
}

__attribute__((noinline)) static int call_enc(uint8_t *pk, unsigned long long pkl,
                                              uint8_t *ss, unsigned long long *ssl,
                                              uint8_t *ct, unsigned long long *ctl)
{
    return kem_enc(pk, pkl, ss, ssl, ct, ctl);
}

int main(int argc, char **argv)
{
    size_t fail_sz = (argc >= 2) ? (size_t)strtoull(argv[1], NULL, 10) : 0;
    int do_poison = (argc >= 3) ? atoi(argv[2]) : 0;
    uint8_t seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x55 + i);
    init_random_number(&drng_algorithm, seed, sizeof seed);

    uint8_t pk[COMPASS_KEM_PUBLICKEYBYTES], sk[COMPASS_KEM_SECRETKEYBYTES];
    uint8_t ct[COMPASS_KEM_CIPHERTEXTBYTES], ss1[COMPASS_KEM_SSBYTES], ss2[COMPASS_KEM_SSBYTES];
    unsigned long long pkl = sizeof pk, skl = sizeof sk, ctl = sizeof ct, ssl1 = sizeof ss1, ssl2 = sizeof ss2;

    if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 1;

    if (do_poison) poison_stack_ff();

    g_fail_size = fail_sz;
    g_fail_active = (fail_sz != 0);
    g_fail_count = 0;
    int rc = call_enc(pk, pkl, ss1, &ssl1, ct, &ctl);
    g_fail_active = 0;

#ifdef TEST_PATCHED_BOUNDS
    xof_state st;
    memset(&st, 0, sizeof st);
    st.pos = XOF_BUFFER_SIZE - (XOF_BLOCKBYTES - 1);
    uint8_t blk[XOF_BLOCKBYTES];
    int oob_rc = COMPASS_KEM_xof_squeezeblocks(blk, 1, &st);
    printf("ASAN_PATCHED fail_sz=%zu rc=%d faults=%d oob_squeeze_rc=%d\n",
           fail_sz, rc, g_fail_count, oob_rc);
    return (rc == -1 && g_fail_count > 0 && oob_rc == -1) ? 0 : 1;
#else
    if (fail_sz == 0) {
        if (rc != 0) return 1;
        if (kem_dec(sk, skl, ct, ctl, ss2, &ssl2) != 0) return 1;
        int ok = (memcmp(ss1, ss2, COMPASS_KEM_SSBYTES) == 0);
        printf("ASAN_CLEAN rc=%d roundtrip=%d\n", rc, ok);
        return ok ? 0 : 1;
    }
    printf("ASAN_UNMOD_SURVIVED fail_sz=%zu rc=%d faults=%d\n", fail_sz, rc, g_fail_count);
    return 0;
#endif
}
EOF

build_kem() {
    dir=$1; lvl=$2; drv=$3; out=$4; extra_flags=$5
    # shellcheck disable=SC2086
    "$CC" $extra_flags -w -DSECURITY_LEVEL="$lvl" -I"$dir" \
        -Wl,--wrap=malloc \
        "$drv" \
        "$dir/kem.c" "$dir/indcpa.c" "$dir/polyvec.c" "$dir/poly.c" \
        "$dir/ntt.c" "$dir/cbd.c" "$dir/reduce.c" "$dir/verify.c" \
        "$dir/drng.c" "$dir/auxfunc.c" "$dir/symmetric-shake.c" \
        "$dir/KEM_AlgorithmInstance.c" \
        -o "$tmp/$out" >"$tmp/cc_$out.log" 2>&1
}

for lvl in 128 512; do
    SRC="$IMPL/Reference_Implementation/COMPASS-KEM-$lvl"
    PAT="$tmp/patched_$lvl"
    build_kem "$SRC" "$lvl" "$tmp/drv_o3.c"   "o3_unmod_$lvl"   "-O3 -fomit-frame-pointer" || { cat "$tmp/cc_o3_unmod_$lvl.log"; bad "build o3_unmod_$lvl failed"; }
    build_kem "$PAT" "$lvl" "$tmp/drv_o3.c"   "o3_pat_$lvl"     "-O3 -fomit-frame-pointer" || { cat "$tmp/cc_o3_pat_$lvl.log"; bad "build o3_pat_$lvl failed"; }
    build_kem "$SRC" "$lvl" "$tmp/drv_asan.c" "asan_unmod_$lvl" "-O0 -g -fsanitize=address" || { cat "$tmp/cc_asan_unmod_$lvl.log"; bad "build asan_unmod_$lvl failed"; }
    build_kem "$PAT" "$lvl" "$tmp/drv_asan.c" "asan_pat_$lvl"   "-O0 -g -fsanitize=address -DTEST_PATCHED_BOUNDS" || { cat "$tmp/cc_asan_pat_$lvl.log"; bad "build asan_pat_$lvl failed"; }
done

# 2. Run -O3 checks (COMPASS-KEM-128 and COMPASS-KEM-512)
for lvl in 128 512; do
    if [ "$lvl" = 128 ]; then rk_sz=804; else rk_sz=3300; fi

    # 2a. Unfaulted keygen_passive control
    out=$("$tmp/o3_unmod_$lvl" keygen_passive 0 1 2>/dev/null)
    printf 'COMPASS-KEM-%s control: %s\n' "$lvl" "$out"
    printf '%s\n' "$out" | grep -Eq 'rc_kg=0 faults=0 t_nz=[1-9][0-9]* passive=0/20 bob=20/20' ||
        bad "COMPASS-KEM-$lvl unfaulted keygen_passive control failed: $out"

    # 2b. Fresh-stack xof_absorb OOM (8223 B; also 38 B on -128) -> pk.t==0 -> 20/20 passive ss recovery
    out=$("$tmp/o3_unmod_$lvl" keygen_passive 8223 1 2>/dev/null)
    printf 'COMPASS-KEM-%s xof_absorb OOM (8223 B, fresh stack): %s\n' "$lvl" "$out"
    printf '%s\n' "$out" | grep -Fq 'rc_kg=0 ' &&
    printf '%s\n' "$out" | grep -Fq ' t_nz=0 passive=20/20 bob=0/20' ||
        bad "COMPASS-KEM-$lvl fresh-stack xof_absorb OOM (8223 B) failed: $out"

    if [ "$lvl" = 128 ]; then
        out38=$("$tmp/o3_unmod_128" keygen_passive 38 2 2>/dev/null)
        printf 'COMPASS-KEM-128 xof_absorb OOM (38 B, fresh stack): %s\n' "$out38"
        printf '%s\n' "$out38" | grep -Fq 'rc_kg=0 ' &&
        printf '%s\n' "$out38" | grep -Fq ' t_nz=0 passive=20/20 bob=0/20' ||
            bad "COMPASS-KEM-128 fresh-stack xof_absorb OOM (38 B) failed: $out38"
    fi

    # 2b-patched. Patched keygen returns -1 on xof_absorb OOM
    outp=$("$tmp/o3_pat_$lvl" keygen_passive 8223 1 2>/dev/null)
    printf 'COMPASS-KEM-%s patched keygen (8223 B OOM): %s\n' "$lvl" "$outp"
    printf '%s\n' "$outp" | grep -Fq 'rc_kg=-1 faults=1' ||
        bad "COMPASS-KEM-$lvl patched keygen failed: $outp"

    # 2c. rkprf controls and OOM (cascade_msg_ct and K=63 B)
    rc_ctl=$("$tmp/o3_unmod_$lvl" rkprf 0 2>/dev/null)
    printf 'COMPASS-KEM-%s rkprf control: %s\n' "$lvl" "$rc_ctl"
    printf '%s\n' "$rc_ctl" | grep -Fq 'rc1=0 rc2=0 faults=0/0 eq_sent=0 eq_prev=0 eq_zero=0' ||
        bad "COMPASS-KEM-$lvl rkprf unfaulted control failed: $rc_ctl"

    for sz in "$rk_sz" 63; do
        ro=$("$tmp/o3_unmod_$lvl" rkprf "$sz" 2>/dev/null)
        printf 'COMPASS-KEM-%s rkprf OOM (%s B): %s\n' "$lvl" "$sz" "$ro"
        printf '%s\n' "$ro" | grep -Fq 'rc1=0 rc2=0 faults=1/1 eq_sent=1 eq_prev=1 eq_zero=0' ||
            bad "COMPASS-KEM-$lvl rkprf OOM ($sz B) failed: $ro"

        rp=$("$tmp/o3_pat_$lvl" rkprf "$sz" 2>/dev/null)
        printf 'COMPASS-KEM-%s patched rkprf (%s B OOM): %s\n' "$lvl" "$sz" "$rp"
        printf '%s\n' "$rp" | grep -Fq 'rc1=-1 rc2=-1 faults=1/1 eq_sent=0 eq_prev=0 eq_zero=1' ||
            bad "COMPASS-KEM-$lvl patched rkprf ($sz B) failed: $rp"
    done
done

# 3. Run ASan stack-buffer-overflow checks (COMPASS-KEM-128 and COMPASS-KEM-512)
for lvl in 128 512; do
    # 3a. Unfaulted ASan control
    ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=0 "$tmp/asan_unmod_$lvl" 0 0 >"$tmp/asan_clean_$lvl.out" 2>"$tmp/asan_clean_$lvl.err" ||
        { cat "$tmp/asan_clean_$lvl.err"; bad "COMPASS-KEM-$lvl ASan clean control failed"; }
    grep -Fq 'ASAN_CLEAN rc=0 roundtrip=1' "$tmp/asan_clean_$lvl.out" ||
        bad "COMPASS-KEM-$lvl ASan clean control output unexpected"

    # 3b. Faulted ASan: 8223 B (and 38 B on -128) OOM + 0xFF stack -> stack-buffer-overflow READ of size 168 at symmetric-shake.c:53
    if [ "$lvl" = 128 ]; then asan_sizes="8223 38"; else asan_sizes="8223"; fi
    for asz in $asan_sizes; do
        arc=0
        ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=0 "$tmp/asan_unmod_$lvl" "$asz" 1 >"$tmp/asan_hit_${lvl}_${asz}.out" 2>"$tmp/asan_hit_${lvl}_${asz}.err" || arc=$?
        [ "$arc" != 0 ] || { cat "$tmp/asan_hit_${lvl}_${asz}.out" "$tmp/asan_hit_${lvl}_${asz}.err"; bad "COMPASS-KEM-$lvl ASan ($asz B) did not abort on xof_squeezeblocks over-read"; }
        grep -Fq 'ERROR: AddressSanitizer: stack-buffer-overflow' "$tmp/asan_hit_${lvl}_${asz}.err" ||
            { cat "$tmp/asan_hit_${lvl}_${asz}.err"; bad "COMPASS-KEM-$lvl ASan ($asz B) missing stack-buffer-overflow"; }
        grep -Fq 'READ of size 168' "$tmp/asan_hit_${lvl}_${asz}.err" ||
            { cat "$tmp/asan_hit_${lvl}_${asz}.err"; bad "COMPASS-KEM-$lvl ASan ($asz B) missing READ of size 168"; }
        grep -Fq 'symmetric-shake.c:53' "$tmp/asan_hit_${lvl}_${asz}.err" ||
            { cat "$tmp/asan_hit_${lvl}_${asz}.err"; bad "COMPASS-KEM-$lvl ASan ($asz B) missing symmetric-shake.c:53"; }
        grep -Fq 'gen_matrix' "$tmp/asan_hit_${lvl}_${asz}.err" ||
            { cat "$tmp/asan_hit_${lvl}_${asz}.err"; bad "COMPASS-KEM-$lvl ASan ($asz B) missing gen_matrix frame"; }
        printf 'COMPASS-KEM-%s ASan xof_squeezeblocks (%s B OOM + 0xFF stack): rc=%d stack-buffer-overflow READ of size 168 at symmetric-shake.c:53 (gen_matrix)\n' \
            "$lvl" "$asz" "$arc"
    done

    # 3c. Patched ASan control (0 ASan errors, rc=-1, and direct oob xof_squeezeblocks returns -1)
    ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=0 "$tmp/asan_pat_$lvl" 8223 1 >"$tmp/asan_pat_$lvl.out" 2>"$tmp/asan_pat_$lvl.err" ||
        { cat "$tmp/asan_pat_$lvl.err"; bad "COMPASS-KEM-$lvl ASan patched control failed"; }
    grep -Fq 'ASAN_PATCHED fail_sz=8223 rc=-1 faults=1 oob_squeeze_rc=-1' "$tmp/asan_pat_$lvl.out" ||
        bad "COMPASS-KEM-$lvl ASan patched output unexpected"
    printf 'COMPASS-KEM-%s ASan patched control: %s (0 ASan errors)\n' "$lvl" "$(cat "$tmp/asan_pat_$lvl.out")"
done

printf 'ATTACK %s COMPASS-KEM-{128,512} CONFIRMED: xof_absorb OOM on a fresh stack emits pk.t=0 with 20/20 passive ss recovery from public (pk,ct) per set (bob=0/20), rkprf OOM returns 0 leaving caller sentinel and prior session key untouched on invalid kem_dec, and xof_squeezeblocks triggers ASan stack-buffer-overflow READ of 168 bytes at symmetric-shake.c:53; unfaulted and patched controls pass 100%%\n' "$ID"
exit 0
