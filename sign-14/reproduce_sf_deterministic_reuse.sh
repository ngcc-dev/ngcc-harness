#!/bin/sh
# sign-14-12: Same-key cross-profile access in Lynxer's optional deterministic mode
# (rho = 0^lambda, permitted by sign-14-spec.pdf §5.2.2 / §5.9.2, not exposed by NGCC
# sig_sign) reuses (r, iv_sig, mu, s) across S and F profiles, exposing internal GGM
# parents of F's hidden leaves, recovering the exact raw secret key k, and forging
# fresh messages accepted by unmodified sig_verify on both S and F.
#
# Outside single-profile EUF-CMA (Info / Confirmed / Design, parallel to sign-21-3).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2

ID=sign-14-12
CC=${CC:-cc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: C compiler not found"; exit 77; }

REF=sign-14/Implementations/Reference_Implementation
OPT=sign-14/Implementations/Optimized_Implementation

# 1. Source verification across all 16 trees (8 Reference + 8 Optimized).
ref_ok=0
opt_ok=0
for lvl in 160 256 384 512; do
  for prof in s f; do
    d="$REF/Lynxer-$lvl$prof"
    grep -Fq "get_random_number(&drng_algorithm, rho, $lvl);" "$d/SIG_AlgorithmInstance.c" &&
    grep -Fq 'voleith_sign(sn, m, m_len_bytes, owf_key, owf_input, owf_output, witness,' "$d/SIG_AlgorithmInstance.c" &&
    grep -Fq 'static void hash_r_iv(' "$d/voleith_impl.c" &&
    grep -Fq 'if (rho && rho_size) {' "$d/voleith_impl.c" &&
    ref_ok=$((ref_ok + 1))

    od="$OPT/Lynxer-$lvl$prof"
    grep -Fq 'get_random_number(&drng_algorithm, rho, P::secpar_bits);' "$od/ngcc_api.hpp" &&
    grep -Fq 'if (random_seed)' "$od/voleith.inc" &&
    opt_ok=$((opt_ok + 1))
  done
done
[ "$ref_ok" -eq 8 ] && [ "$opt_ok" -eq 8 ] || {
  echo "NOT CONFIRMED $ID: source check failed (ref=$ref_ok/8 opt=$opt_ok/8)"
  exit 1
}

# Verify identical pk/sk sizes and L_f < L_s / 2 across all 4 levels directly from parameters.h.
pfile="$REF/Lynxer-160s/parameters.h"
awk '
/^#define LYNXER_[0-9]+[SF]_/ { v[$2] = $3 }
END {
  split("160 256 384 512", lvls, " ")
  for (i = 1; i <= 4; i++) {
    l = lvls[i]
    ps = "LYNXER_" l "S"; pf = "LYNXER_" l "F"
    if (v[ps "_PK_SIZE"] != v[pf "_PK_SIZE"] || v[ps "_SK_SIZE"] != v[pf "_SK_SIZE"] ||
        v[ps "_PK_SIZE"] != v[ps "_SK_SIZE"] || v[ps "_PK_SIZE"] == "") {
      print "BAD_KEYSIZE " l > "/dev/stderr"; exit 1
    }
    ks = int((v[ps "_CSP"] - v[ps "_POW_LEVEL"]) / v[ps "_TAU"]) + 1
    t1s = (v[ps "_CSP"] - v[ps "_POW_LEVEL"]) % v[ps "_TAU"]
    Ls = t1s * (2 ^ ks) + (v[ps "_TAU"] - t1s) * (2 ^ (ks - 1))
    kf = int((v[pf "_CSP"] - v[pf "_POW_LEVEL"]) / v[pf "_TAU"]) + 1
    t1f = (v[pf "_CSP"] - v[pf "_POW_LEVEL"]) % v[pf "_TAU"]
    Lf = t1f * (2 ^ kf) + (v[pf "_TAU"] - t1f) * (2 ^ (kf - 1))
    if (!(Lf < Ls / 2)) {
      print "BAD_L " l " " Lf " " Ls > "/dev/stderr"; exit 1
    }
    printf "level %s: pk=sk=%dB identical across S/F; L_f=%d < L_s/2=%d (L_s=%d)\n", l, v[ps "_PK_SIZE"], Lf, Ls / 2, Ls
  }
}
' "$pfile" || { echo "NOT CONFIRMED $ID: parameter table check failed"; exit 1; }
echo "source: all 16 trees sample random rho in sig_sign, accept caller rho in voleith_sign, and omit profile ID from CoinHash"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# 2. Write standalone CLI driver (linked separately to unmodified 160s and 160f)
#    and pure-public key-recovery driver (takes ONLY pk, msg, sig_s, sig_f).
cat > "$tmp/cli.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "instances.h"
#include "owf.h"
#include "parameters.h"
#include "voleith_impl.h"

DRNG_ctx drng_algorithm;

static void die(const char *msg) {
  fprintf(stderr, "ERROR: %s\n", msg);
  exit(1);
}

static void write_all(const char *path, const uint8_t *buf, size_t len) {
  FILE *fp = fopen(path, "wb");
  if (!fp) die("fopen write failed");
  if (len && fwrite(buf, 1, len, fp) != len) die("fwrite failed");
  fclose(fp);
}

static size_t read_all(const char *path, uint8_t **out) {
  FILE *fp = fopen(path, "rb");
  if (!fp) die("fopen read failed");
  if (fseek(fp, 0, SEEK_END) != 0) die("fseek failed");
  long sz = ftell(fp);
  if (sz < 0) die("ftell failed");
  rewind(fp);
  uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
  if (!buf) die("malloc failed");
  if (sz > 0 && fread(buf, 1, (size_t)sz, fp) != (size_t)sz) die("fread failed");
  fclose(fp);
  *out = buf;
  return (size_t)sz;
}

static void seed_drng(const char *tag) {
  uint8_t seed[64];
  memset(seed, 0, sizeof(seed));
  size_t n = strlen(tag);
  if (n > sizeof(seed)) n = sizeof(seed);
  memcpy(seed, tag, n);
  if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) {
    die("init_random_number failed");
  }
}

int main(int argc, char **argv) {
  if (argc < 2) die("missing subcommand");
  const char *cmd = argv[1];

  if (strcmp(cmd, "keygen") == 0) {
    if (argc != 5) die("usage: keygen <seed_tag> <pk> <sk>");
    seed_drng(argv[2]);
    uint8_t pk[40], sk[40];
    unsigned long long pk_len = 0, sk_len = 0;
    if (sig_keygen(pk, &pk_len, sk, &sk_len) != 0 || pk_len != 40 || sk_len != 40) {
      die("sig_keygen failed");
    }
    write_all(argv[3], pk, 40);
    write_all(argv[4], sk, 40);
    return 0;
  }

  if (strcmp(cmd, "sign-det") == 0) {
    if (argc != 5) die("usage: sign-det <sk> <msg> <sig>");
    uint8_t *sk = NULL, *msg = NULL;
    size_t sk_len = read_all(argv[2], &sk);
    size_t msg_len = read_all(argv[3], &msg);
    if (sk_len != 40) die("bad sk length");

    const sig_paramset_t *params = sig_get_paramset(TARGET_PARAMID);
    const uint8_t *owf_input = sk;
    const uint8_t *owf_key = sk + 20;
    uint8_t owf_output[20];
    owf_160(owf_key, owf_input, owf_output);

    uint8_t witness[480 / 8];
    lynx_extend_witness(witness, owf_key, owf_input, params);

    uint8_t rho_zero[20];
    memset(rho_zero, 0, sizeof(rho_zero));

    uint8_t *sig = (uint8_t *)calloc(1, params->sig_size);
    if (!sig) die("calloc sig failed");
    voleith_sign(sig, msg, msg_len, owf_key, owf_input, owf_output, witness,
                 rho_zero, sizeof(rho_zero), params);
    write_all(argv[4], sig, params->sig_size);
    free(sig);
    free(sk);
    free(msg);
    return 0;
  }

  if (strcmp(cmd, "sign-rand") == 0) {
    if (argc != 6) die("usage: sign-rand <seed_tag> <sk> <msg> <sig>");
    seed_drng(argv[2]);
    uint8_t *sk = NULL, *msg = NULL;
    size_t sk_len = read_all(argv[3], &sk);
    size_t msg_len = read_all(argv[4], &msg);
    unsigned long long sn_len = sig_get_sn_len_bytes();
    uint8_t *sig = (uint8_t *)calloc(1, (size_t)sn_len);
    if (!sig) die("calloc sig failed");
    if (sig_sign(sk, (unsigned long long)sk_len, msg, (unsigned long long)msg_len,
                 sig, &sn_len) != 0) {
      die("sig_sign failed");
    }
    write_all(argv[5], sig, (size_t)sn_len);
    free(sig);
    free(sk);
    free(msg);
    return 0;
  }

  if (strcmp(cmd, "verify") == 0) {
    if (argc != 5) die("usage: verify <pk> <msg> <sig>");
    uint8_t *pk = NULL, *msg = NULL, *sig = NULL;
    size_t pk_len = read_all(argv[2], &pk);
    size_t msg_len = read_all(argv[3], &msg);
    size_t sig_len = read_all(argv[4], &sig);
    int rc = sig_verify(pk, (unsigned long long)pk_len, sig, (unsigned long long)sig_len,
                        msg, (unsigned long long)msg_len);
    free(pk);
    free(msg);
    free(sig);
    return rc == 0 ? 0 : 1;
  }

  die("unknown subcommand");
  return 2;
}
EOF

cat > "$tmp/recover_key.c" <<'EOF'
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bavc.h"
#include "instances.h"
#include "owf.h"
#include "prg.h"
#include "tccr.h"
#include "utils.h"
#include "xof.h"

#define NODE(nodes, idx, lb) (&(nodes)[(size_t)(idx) * (lb)])

static void die(const char *msg) {
  fprintf(stderr, "ERROR: %s\n", msg);
  exit(1);
}

static size_t read_all(const char *path, uint8_t **out) {
  FILE *fp = fopen(path, "rb");
  if (!fp) die("fopen read failed");
  if (fseek(fp, 0, SEEK_END) != 0) die("fseek failed");
  long sz = ftell(fp);
  if (sz < 0) die("ftell failed");
  rewind(fp);
  uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
  if (!buf) die("malloc failed");
  if (sz > 0 && fread(buf, 1, (size_t)sz, fp) != (size_t)sz) die("fread failed");
  fclose(fp);
  *out = buf;
  return (size_t)sz;
}

static void write_all(const char *path, const uint8_t *buf, size_t len) {
  FILE *fp = fopen(path, "wb");
  if (!fp) die("fopen write failed");
  if (len && fwrite(buf, 1, len, fp) != len) die("fwrite failed");
  fclose(fp);
}

static unsigned int ell_hat_bytes(const sig_paramset_t *p) {
  return (p->lenwit + 2u * p->csp + UNIVERSAL_HASH_B_BITS) / 8u;
}

static const uint8_t *sig_c(const uint8_t *sig, unsigned int idx, const sig_paramset_t *p) {
  return sig + idx * ell_hat_bytes(p);
}

static const uint8_t *sig_d(const uint8_t *sig, const sig_paramset_t *p) {
  const unsigned int lb = p->csp / 8u;
  return sig + (p->tau - 1u) * ell_hat_bytes(p) + (lb + UNIVERSAL_HASH_B);
}

static const uint8_t *sig_decom(const uint8_t *sig, const sig_paramset_t *p) {
  const unsigned int lb = p->csp / 8u;
  return sig_d(sig, p) + p->lenwit / 8u + lb;
}

static const uint8_t *sig_chall3(const uint8_t *sig, const sig_paramset_t *p) {
  const unsigned int lb = p->csp / 8u;
  return sig + p->sig_size - sizeof(uint32_t) - IV_SIZE - lb;
}

static const uint8_t *sig_iv(const uint8_t *sig, const sig_paramset_t *p) {
  return sig + p->sig_size - sizeof(uint32_t) - IV_SIZE;
}

static unsigned int pos_in_tree(unsigned int i, unsigned int j, const sig_paramset_t *p) {
  const unsigned int tmp = 1u << (p->k - 1u);
  if (j < tmp) {
    return p->L - 1u + p->tau * j + i;
  }
  const unsigned int mask = tmp - 1u;
  return p->L - 1u + p->tau * tmp + p->tau1 * (j & mask) + i;
}

static void expand_node(uint8_t *nodes, unsigned int id, const uint8_t *iv,
                        const uint8_t *tccr_s, const sig_paramset_t *p) {
  const unsigned int lb = p->csp / 8u;
  uint8_t *parent = NODE(nodes, id - 1u, lb);
  uint8_t *left   = NODE(nodes, 2u * id - 1u, lb);
  uint8_t *right  = NODE(nodes, 2u * id, lb);
  if (id < p->L / 2u) {
    tccr_hash(parent, tccr_s, iv, left, p->csp);
    xor_u8_array(left, parent, right, lb);
  } else {
    tccr_hash_x0_x1(parent, tccr_s, iv, left, right, p->csp);
  }
}

/* Reconstruct all revealed internal + leaf nodes of a BAVC tree from its public opening. */
static bool reconstruct_tree_nodes(uint8_t *s_mask, uint8_t *keys, const uint8_t *decom_i,
                                   const uint16_t *i_delta, const uint8_t *iv,
                                   const uint8_t *tccr_s, const sig_paramset_t *p) {
  const unsigned int lb = p->csp / 8u;
  const uint8_t *nodes = decom_i + 2u * p->tau * lb;
  const uint8_t *end   = nodes + p->T_open * lb;

  for (unsigned int i = 0; i < p->tau; ++i) {
    ptr_set_bit(s_mask, pos_in_tree(i, i_delta[i], p), 1);
  }
  for (int i = (int)p->L - 2; i >= 0; --i) {
    const unsigned int b1 = ptr_get_bit(s_mask, (unsigned int)(2 * i + 1));
    const unsigned int b2 = ptr_get_bit(s_mask, (unsigned int)(2 * i + 2));
    ptr_set_bit(s_mask, (unsigned int)i, b1 | b2);
    if ((b1 ^ b2) == 1u) {
      if (nodes == end) return false;
      const unsigned int alpha = (unsigned int)(2 * i + 1) + b1;
      memcpy(NODE(keys, alpha, lb), nodes, lb);
      nodes += lb;
    }
  }
  for (; nodes != end; ++nodes) {
    if (*nodes) return false;
  }
  for (unsigned int i = 0; i + 1u < p->L; ++i) {
    if (!ptr_get_bit(s_mask, i)) {
      expand_node(keys, i + 1u, iv, tccr_s, p);
    }
  }
  return true;
}

static void compute_mu_s(uint8_t *mu, uint8_t *bavc_s, const uint8_t *pk,
                         const uint8_t *msg, size_t msg_len, unsigned int lam) {
  const unsigned int lb = lam / 8u;
  const uint8_t domain = 0;
  uint8_t out[3 * MAX_CSP_BYTES];
  hash_context ctx;
  hash_init(&ctx, lam);
  hash_update(&ctx, &domain, 1);
  hash_update(&ctx, pk, lb);
  hash_update(&ctx, pk + lb, lb);
  hash_update(&ctx, msg, msg_len);
  hash_final(&ctx);
  hash_squeeze(&ctx, out, 3u * lb);
  hash_clear(&ctx);
  memcpy(mu, out, 2u * lb);
  memcpy(bavc_s, out + 2u * lb, lb);
}

int main(int argc, char **argv) {
  if (argc != 6) die("usage: recover_key <pk> <msg> <sig_s> <sig_f> <out_sk>");
  uint8_t *pk = NULL, *msg = NULL, *sigs = NULL, *sigf = NULL;
  size_t pk_len   = read_all(argv[1], &pk);
  size_t msg_len  = read_all(argv[2], &msg);
  size_t sigs_len = read_all(argv[3], &sigs);
  size_t sigf_len = read_all(argv[4], &sigf);

  const sig_paramset_t *ps = sig_get_paramset(LYNXER_160S);
  const sig_paramset_t *pf = sig_get_paramset(LYNXER_160F);
  const unsigned int lam = ps->csp;
  const unsigned int lb  = lam / 8u;
  const unsigned int ehb = ell_hat_bytes(pf);

  if (pk_len != 40 || sigs_len != ps->sig_size || sigf_len != pf->sig_size) {
    die("unexpected input sizes");
  }

  uint8_t mu[2 * MAX_CSP_BYTES], bavc_s[MAX_CSP_BYTES];
  compute_mu_s(mu, bavc_s, pk, msg, msg_len, lam);

  const uint8_t *iv_s = sig_iv(sigs, ps);
  const uint8_t *iv_f = sig_iv(sigf, pf);
  const int iv_match  = (memcmp(iv_s, iv_f, IV_SIZE) == 0) ? 1 : 0;

  uint16_t delta_s[MAX_TAU], delta_f[MAX_TAU];
  if (!decode_all_chall_3(delta_s, sig_chall3(sigs, ps), ps) ||
      !decode_all_chall_3(delta_f, sig_chall3(sigf, pf), pf)) {
    die("challenge decoding failed");
  }

  /* 1. Reconstruct all opened internal nodes of the S tree from sig_s alone. */
  uint8_t *s_mask = (uint8_t *)calloc((2u * ps->L - 1u + 7u) / 8u, 1);
  uint8_t *keys_s = (uint8_t *)calloc(2u * ps->L - 1u, lb);
  if (!s_mask || !keys_s) die("oom");
  if (!reconstruct_tree_nodes(s_mask, keys_s, sig_decom(sigs, ps), delta_s, iv_s, bavc_s, ps)) {
    die("S BAVC tree reconstruction failed");
  }

  /* 2. Reconstruct all opened leaves of the F tree via unmodified bavc_reconstruct. */
  bavc_rec_t rec_f;
  rec_f.h = (uint8_t *)malloc(2u * lb);
  rec_f.s = (uint8_t *)malloc((pf->L - pf->tau) * lb);
  if (!rec_f.h || !rec_f.s) die("oom");
  if (!bavc_reconstruct(&rec_f, sig_decom(sigf, pf), delta_f, iv_f, mu, bavc_s, pf)) {
    die("F bavc_reconstruct failed");
  }

  /* 3. For each F VOLE instance alpha, test whether S exposed the parent p of F's hidden leaf. */
  unsigned int exposed_parents = 0;
  unsigned int verified_leaves = 0;
  int key_recovered = 0;
  uint8_t recovered_k[20];
  memset(recovered_k, 0, sizeof(recovered_k));

  const uint8_t *decom_f = sig_decom(sigf, pf);
  unsigned int opened_offset = 0;
  for (unsigned int alpha = 0; alpha < pf->tau; ++alpha) {
    const unsigned int n_alpha = bavc_max_node_index(alpha, pf->tau1, pf->k);
    const unsigned int leaf0   = pos_in_tree(alpha, delta_f[alpha], pf);
    const unsigned int id_leaf = leaf0 + 1u;
    const unsigned int p_id    = id_leaf / 2u;   /* in [L_f/2, L_f - 1] < L_s/2 */
    const unsigned int p0      = p_id - 1u;

    if (!ptr_get_bit(s_mask, p0)) {
      exposed_parents++;
      uint8_t left[MAX_CSP_BYTES], right[MAX_CSP_BYTES], com_chk[2 * MAX_CSP_BYTES];
      tccr_hash_x0_x1(NODE(keys_s, p0, lb), bavc_s, iv_f, left, right, lam);
      const uint8_t *sd_hidden = ((id_leaf & 1u) == 0u) ? left : right;
      prg_2_lambda(sd_hidden, iv_f, 0, com_chk, lam);

      if (memcmp(com_chk, decom_f + alpha * 2u * lb, 2u * lb) == 0) {
        verified_leaves++;
        if (!key_recovered) {
          /* Reconstruct u_alpha = XOR_{j=0}^{n_alpha-1} PRG(sd_{alpha,j}, iv_f, tweak). */
          const uint8_t tweak = (uint8_t)((2u * lam + 127u) / 128u);
          uint8_t u_alpha[256], prg_out[256], u0[256], witness[60];
          memset(u_alpha, 0, ehb);

          for (unsigned int j = 0; j < n_alpha; ++j) {
            const uint8_t *sd_j = NULL;
            if (j < delta_f[alpha]) {
              sd_j = rec_f.s + (opened_offset + j) * lb;
            } else if (j == delta_f[alpha]) {
              sd_j = sd_hidden;
            } else {
              sd_j = rec_f.s + (opened_offset + j - 1u) * lb;
            }
            prg(sd_j, iv_f, tweak, prg_out, lam, ehb);
            xor_u8_array(u_alpha, prg_out, u_alpha, ehb);
          }

          if (alpha == 0u) {
            memcpy(u0, u_alpha, ehb);
          } else {
            xor_u8_array(u_alpha, sig_c(sigf, alpha - 1u, pf), u0, ehb);
          }

          /* witness = d XOR u0[0 .. lenwit/8 - 1]; first 20 bytes are raw secret key k. */
          xor_u8_array(sig_d(sigf, pf), u0, witness, pf->lenwit / 8u);
          memcpy(recovered_k, witness, lb);

          /* Public-key check: OWF(recovered_k, pk.iv_owf) == pk.t */
          uint8_t y_check[20];
          owf_160(recovered_k, pk, y_check);
          if (memcmp(y_check, pk + lb, lb) == 0) {
            uint8_t sk_out[40];
            memcpy(sk_out, pk, lb);
            memcpy(sk_out + lb, recovered_k, lb);
            write_all(argv[5], sk_out, 40);
            key_recovered = 1;
          }
        }
      }
    }
    opened_offset += (n_alpha - 1u);
  }

  printf("iv_match=%d exposed_parents=%u/%u verified_hidden_leaves=%u/%u key_recovered=%d\n",
         iv_match, exposed_parents, pf->tau, verified_leaves, pf->tau, key_recovered);

  free(rec_f.h);
  free(rec_f.s);
  free(keys_s);
  free(s_mask);
  free(pk);
  free(msg);
  free(sigs);
  free(sigf);
  return key_recovered ? 0 : 2;
}
EOF

# 3. Compile unmodified Reference Lynxer-160s, Lynxer-160f, and the pure-public recovery binary.
CORE_SRCS="bavc.c drng.c enc.c prg.c fields.c instances.c lynx_matrices.c quicksilver.c owf.c random_oracle.c tccr.c universal_hashing.c utils.c voleith_impl.c vole.c auxfunc.c"
DS="$REF/Lynxer-160s"
DF="$REF/Lynxer-160f"
CFLAGS="-std=c99 -O2 -march=native -w -DXOF_PSEUDO"

mkdir -p "$tmp/obj_s" "$tmp/obj_f"
for src in $CORE_SRCS; do
  # shellcheck disable=SC2086
  "$CC" $CFLAGS -I"$DS" -c "$DS/$src" -o "$tmp/obj_s/${src%.c}.o" || {
    echo "NOT CONFIRMED $ID: build failed for Lynxer-160s/$src"; exit 1
  }
  if cmp -s "$DS/$src" "$DF/$src"; then
    cp "$tmp/obj_s/${src%.c}.o" "$tmp/obj_f/${src%.c}.o"
  else
    # shellcheck disable=SC2086
    "$CC" $CFLAGS -I"$DF" -c "$DF/$src" -o "$tmp/obj_f/${src%.c}.o" || {
      echo "NOT CONFIRMED $ID: build failed for Lynxer-160f/$src"; exit 1
    }
  fi
done
# shellcheck disable=SC2086
"$CC" $CFLAGS -I"$DS" -c "$DS/SIG_AlgorithmInstance.c" -o "$tmp/obj_s/SIG_AlgorithmInstance.o" &&
"$CC" $CFLAGS -I"$DF" -c "$DF/SIG_AlgorithmInstance.c" -o "$tmp/obj_f/SIG_AlgorithmInstance.o" || {
  echo "NOT CONFIRMED $ID: build failed for SIG_AlgorithmInstance.c"; exit 1
}

# shellcheck disable=SC2086
"$CC" $CFLAGS -I"$DS" -DTARGET_PARAMID=LYNXER_160S \
  "$tmp/cli.c" "$tmp"/obj_s/*.o -o "$tmp/cli_160s" || {
  echo "NOT CONFIRMED $ID: link failed for cli_160s"; exit 1
}
# shellcheck disable=SC2086
"$CC" $CFLAGS -I"$DF" -DTARGET_PARAMID=LYNXER_160F \
  "$tmp/cli.c" "$tmp"/obj_f/*.o -o "$tmp/cli_160f" || {
  echo "NOT CONFIRMED $ID: link failed for cli_160f"; exit 1
}

REC_OBJS=""
for src in $CORE_SRCS; do
  REC_OBJS="$REC_OBJS $tmp/obj_s/${src%.c}.o"
done
# shellcheck disable=SC2086
"$CC" $CFLAGS -I"$DS" \
  "$tmp/recover_key.c" $REC_OBJS -o "$tmp/recover_key" || {
  echo "NOT CONFIRMED $ID: link failed for recover_key"; exit 1
}

# 4. Generate one shared Lynxer-160 key pair via unmodified sig_keygen.
printf 'Lynxer cross-profile deterministic-mode message M1' > "$tmp/msg1.bin"
printf 'Fresh forged message M2 never signed by victim'     > "$tmp/msg2.bin"
printf 'Altered control message M3'                         > "$tmp/msg3.bin"

"$tmp/cli_160s" keygen "sign-14-12-keygen-seed" "$tmp/pk.bin" "$tmp/sk.bin" || {
  echo "NOT CONFIRMED $ID: keygen failed"; exit 1
}

# 5. Positive case: optional deterministic mode (rho = 0^20) on same key + same msg1 across 160s and 160f.
"$tmp/cli_160s" sign-det "$tmp/sk.bin" "$tmp/msg1.bin" "$tmp/sig_s_det.bin" || {
  echo "NOT CONFIRMED $ID: deterministic 160s sign failed"; exit 1
}
"$tmp/cli_160f" sign-det "$tmp/sk.bin" "$tmp/msg1.bin" "$tmp/sig_f_det.bin" || {
  echo "NOT CONFIRMED $ID: deterministic 160f sign failed"; exit 1
}

"$tmp/cli_160s" verify "$tmp/pk.bin" "$tmp/msg1.bin" "$tmp/sig_s_det.bin" || {
  echo "NOT CONFIRMED $ID: honest deterministic 160s sig rejected"; exit 1
}
"$tmp/cli_160f" verify "$tmp/pk.bin" "$tmp/msg1.bin" "$tmp/sig_f_det.bin" || {
  echo "NOT CONFIRMED $ID: honest deterministic 160f sig rejected"; exit 1
}

det_out=$("$tmp/recover_key" "$tmp/pk.bin" "$tmp/msg1.bin" "$tmp/sig_s_det.bin" "$tmp/sig_f_det.bin" "$tmp/sk_rec.bin")
det_rc=$?
echo "deterministic (rho=0^20): $det_out"
[ "$det_rc" -eq 0 ] || { echo "NOT CONFIRMED $ID: deterministic recovery failed"; exit 1; }
echo "$det_out" | grep -Fq 'iv_match=1' || { echo "NOT CONFIRMED $ID: deterministic IV did not match"; exit 1; }
echo "$det_out" | grep -Fq 'key_recovered=1' || { echo "NOT CONFIRMED $ID: key_recovered!=1"; exit 1; }

cmp -s "$tmp/sk.bin" "$tmp/sk_rec.bin" || {
  echo "NOT CONFIRMED $ID: recovered sk differs from ground-truth sk"; exit 1
}
echo "ground-truth secret key check: exact 40/40-byte sk match (including exact 20-byte raw key k)"

# Forge fresh message M2 using ONLY recovered sk_rec on BOTH 160s and 160f, verify with untouched sig_verify.
"$tmp/cli_160s" sign-rand "sign-14-12-forge-s" "$tmp/sk_rec.bin" "$tmp/msg2.bin" "$tmp/forge_s.bin" || {
  echo "NOT CONFIRMED $ID: forging 160s sig failed"; exit 1
}
"$tmp/cli_160f" sign-rand "sign-14-12-forge-f" "$tmp/sk_rec.bin" "$tmp/msg2.bin" "$tmp/forge_f.bin" || {
  echo "NOT CONFIRMED $ID: forging 160f sig failed"; exit 1
}

"$tmp/cli_160s" verify "$tmp/pk.bin" "$tmp/msg2.bin" "$tmp/forge_s.bin" || {
  echo "NOT CONFIRMED $ID: untouched 160s sig_verify rejected forgery"; exit 1
}
"$tmp/cli_160f" verify "$tmp/pk.bin" "$tmp/msg2.bin" "$tmp/forge_f.bin" || {
  echo "NOT CONFIRMED $ID: untouched 160f sig_verify rejected forgery"; exit 1
}

# Wrong-message rejection controls on untouched sig_verify.
if "$tmp/cli_160s" verify "$tmp/pk.bin" "$tmp/msg3.bin" "$tmp/forge_s.bin"; then
  echo "NOT CONFIRMED $ID: 160s accepted forgery on wrong message"; exit 1
fi
if "$tmp/cli_160f" verify "$tmp/pk.bin" "$tmp/msg3.bin" "$tmp/forge_f.bin"; then
  echo "NOT CONFIRMED $ID: 160f accepted forgery on wrong message"; exit 1
fi
echo "fresh-message forgery M2: Lynxer-160s sig_verify=0, Lynxer-160f sig_verify=0 (wrong-message controls rejected)"

# 6. Negative control: ordinary NGCC randomized sig_sign on same key + same msg1 across 160s and 160f.
"$tmp/cli_160s" sign-rand "sign-14-12-rand-s" "$tmp/sk.bin" "$tmp/msg1.bin" "$tmp/sig_s_rand.bin" || {
  echo "NOT CONFIRMED $ID: randomized 160s sign failed"; exit 1
}
"$tmp/cli_160f" sign-rand "sign-14-12-rand-f" "$tmp/sk.bin" "$tmp/msg1.bin" "$tmp/sig_f_rand.bin" || {
  echo "NOT CONFIRMED $ID: randomized 160f sign failed"; exit 1
}

rand_out=$("$tmp/recover_key" "$tmp/pk.bin" "$tmp/msg1.bin" "$tmp/sig_s_rand.bin" "$tmp/sig_f_rand.bin" "$tmp/sk_rand.bin")
rand_rc=$?
echo "randomized control (NGCC sig_sign): $rand_out"
[ "$rand_rc" -ne 0 ] &&
echo "$rand_out" | grep -Fq 'iv_match=0' &&
echo "$rand_out" | grep -Fq 'verified_hidden_leaves=0/' &&
echo "$rand_out" | grep -Fq 'key_recovered=0' || {
  echo "NOT CONFIRMED $ID: randomized control unexpectedly succeeded"
  exit 1
}

echo "CONFIRMED sign-14-12: same-key Lynxer-160s/160f deterministic signing (rho=0^20) shares (r,iv,mu,s), recovers exact 20-byte secret key k, and forges fresh messages accepted (0) by unmodified sig_verify on both 160s and 160f; randomized NGCC sig_sign control yields iv_match=0 and 0 recovery (outside single-profile EUF-CMA)"
exit 0
