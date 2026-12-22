#!/usr/bin/env sh
# kem-16-5 (HARE): hqc_pke_encrypt() samples (r2, e, r1) instead of
# Algorithm 4's specified order (e, r1, r2) on the single stateful ctx_theta stream.
#
# Checks:
#  1. Spec & source across all 12 submitted trees ({Reference,Optimized}_Implementation/
#     HARE-{128,256,384,512}/kr and Additional_Implementation/HARE-{128,256,384,512}/
#     kr-arm-sve): verifies Algorithm 4 lines 5-8 (when spec is present), confirms
#     _shared/hare_core/ref/hqc.c is the sole hqc.c compiled by all 12 trees (and checks
#     cmake/HareAddInstance.cmake if present), verifies w_e != w_r on all 4 sets,
#     verifies Algorithm 3 (y, x) control in hqc_pke_keygen, and verifies (r2, e, r1)
#     order in hqc_pke_encrypt (:109-117).
#  2. Builds all 4 Reference instances (and all 4 Optimized AVX2 instances on AVX2+PCLMUL
#     hosts) directly from kem-16/Implementations and Test_Vectors/Implementations/...
#     in a temporary directory (no CMake/Makefiles or src/ symlinks) and runs 10 trials
#     per build (80 trials across all 8 x86 builds):
#     - baseline kem_enc -> kem_dec: 80/80 match;
#     - control (r2, e, r1): 80/80 byte-identical ciphertext and kem_dec accept;
#     - Ref == Opt byte-for-byte equivalence across all 4 sets;
#     - Algorithm 4 (e, r1, r2): 80/80 ciphertext differs, 80/80 hqc_pke_decrypt recovers
#       exact message m, 80/80 Algorithm 4 re-encryption self-agrees, yet 0/80 match in
#       unmodified kem_dec (80/80 return -1 and output exact implicit-rejection key K_bar).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-16-5
CC=${CC:-gcc}

command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem16_encrypt_sample_order.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

IMPL="$ROOT/kem-16/Implementations and Test_Vectors/Implementations"
CORE="$IMPL/_shared/hare_core"
APIPKC="$IMPL/_shared/api_pkc"
HQC="$CORE/ref/hqc.c"
CMAKE_INC="$ROOT/kem-16/Implementations and Test_Vectors/cmake/HareAddInstance.cmake"

bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

[ -f "$HQC" ] || bad "$HQC not found"
[ -f "$APIPKC/auxfunc.c" ] && [ -f "$APIPKC/drng.c" ] || bad "shared api_pkc sources missing"

# 1. Spec check (if spec file is present)
if command -v pdftotext >/dev/null 2>&1 && [ -f "$ROOT/kem-16/kem-16-spec.pdf" ]; then
  p10=$(pdftotext -f 10 -l 10 "$ROOT/kem-16/kem-16-spec.pdf" -)
  PYTHONDONTWRITEBYTECODE=1 python3 -B - "$p10" <<'PY' || bad "Algorithm 4 (e, r1, r2) order not confirmed on p. 10 of kem-16-spec.pdf"
import re, sys
txt = sys.argv[1]
m = re.search(r"Algorithm 4.*?Algorithm 5", txt, re.S)
assert m, "Algorithm 4 block missing"
blk = m.group(0)
i_init = blk.find("XOF.Init")
i_e = blk.find("Rwe")
i_r1 = blk.find("r1")
i_r2 = blk.find("r2")
assert 0 <= i_init < i_e < i_r1 < i_r2, (i_init, i_e, i_r1, i_r2)
PY
elif [ -f "$ROOT/kem-16/kem-16-spec.md" ]; then
  PYTHONDONTWRITEBYTECODE=1 python3 -B - "$ROOT/kem-16/kem-16-spec.md" <<'PY' || bad "Algorithm 4 (e, r1, r2) order not confirmed in kem-16-spec.md"
import re, sys
txt = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"\*\*Algorithm 4\*\*.*?\*\*Algorithm 5\*\*", txt, re.S)
assert m, "Algorithm 4 block missing"
blk = m.group(0)
i_init = blk.find("XOF.Init")
i_e = blk.find("w_e")
i_r1 = blk.find(r"\mathbf{r}_1")
i_r2 = blk.find(r"\mathbf{r}_2")
assert 0 <= i_init < i_e < i_r1 < i_r2, (i_init, i_e, i_r1, i_r2)
PY
fi

# 2. Source verification across all 12 submitted trees
hqc_count=$(find "$IMPL" -name 'hqc.c' | wc -l | tr -d ' ')
[ "$hqc_count" -eq 1 ] || bad "expected exactly 1 hqc.c under Implementations, found $hqc_count"

if [ -f "$CMAKE_INC" ]; then
  grep -Fq 'list(REMOVE_ITEM ref_src ${HARE_CORE_ROOT}/ref/hqc.c)' "$CMAKE_INC" && \
    bad "HareAddInstance.cmake unexpectedly removes ref/hqc.c"
  grep -Fq 'file(GLOB ref_src ${HARE_CORE_ROOT}/ref/*.c)' "$CMAKE_INC" || \
    bad "HareAddInstance.cmake does not glob ref/*.c"
fi

tree_count=0
for spec in \
  "Reference_Implementation:kr" \
  "Optimized_Implementation:kr" \
  "Additional_Implementation:kr-arm-sve"
do
  tree=${spec%%:*}
  sub=${spec#*:}
  for pair in "128:79:145" "256:131:224" "384:193:361" "512:259:449"; do
    lvl=${pair%%:*}
    rest=${pair#*:}
    wr=${rest%%:*}
    we=${rest#*:}
    p="$IMPL/$tree/HARE-$lvl/$sub/parameters.h"
    [ -f "$p" ] || bad "missing $p"
    grep -q "^#define PARAM_OMEGA_R $wr$" "$p" || bad "$p: PARAM_OMEGA_R != $wr"
    grep -q "^#define PARAM_OMEGA_E $we$" "$p" || bad "$p: PARAM_OMEGA_E != $we"
    tree_count=$((tree_count + 1))
  done
done
[ "$tree_count" -eq 12 ] || bad "expected 12 HARE trees, found $tree_count"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$HQC" <<'PY' || bad "hqc.c sampling lines differ from expected"
import sys
lines = open(sys.argv[1], encoding="utf-8").read().splitlines()

# Clean control: hqc_pke_keygen samples (y, x) matching Algorithm 3
assert "xof_init(&dk_xof_ctx, seed_dk, SEED_BYTES);" in lines[46]
assert "vect_sample_fixed_weight1(&dk_xof_ctx, y, PARAM_OMEGA);" in lines[47]
assert "vect_sample_fixed_weight1(&dk_xof_ctx, x, PARAM_OMEGA);" in lines[48]

# Defect: hqc_pke_encrypt (:109-117) samples (r2, e, r1) instead of Algorithm 4's (e, r1, r2)
assert "xof_init(&theta_xof_ctx, theta, SEED_BYTES);" in lines[108]
assert "vect_sample_fixed_weight2(&theta_xof_ctx, r2, PARAM_OMEGA_R);" in lines[114]
assert "vect_sample_fixed_weight2(&theta_xof_ctx, e, PARAM_OMEGA_E);" in lines[115]
assert "vect_sample_fixed_weight2(&theta_xof_ctx, r1, PARAM_OMEGA_R);" in lines[116]
PY
echo "source: all 12 trees share _shared/hare_core/ref/hqc.c (w_r/w_e = 79/145, 131/224, 193/361, 259/449); hqc_pke_keygen matches Alg. 3 (y, x) while hqc_pke_encrypt (:109-117) samples (r2, e, r1)"

# 3. Write self-contained C driver in $tmp
cat >"$tmp/driver.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "code.h"
#include "compression.h"
#include "drng.h"
#include "gf2x.h"
#include "hqc.h"
#include "parameters.h"
#include "parsing.h"
#include "symmetric.h"
#include "vector.h"

DRNG_ctx drng_algorithm;

int kem_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kem_enc(unsigned char *, unsigned long long, unsigned char *, unsigned long long *,
            unsigned char *, unsigned long long *);
int kem_dec(unsigned char *, unsigned long long, unsigned char *, unsigned long long,
            unsigned char *, unsigned long long *);

static void fill_drng_seed(unsigned char out[48], unsigned int tag, unsigned int trial)
{
    for (unsigned int i = 0; i < 48; i++) {
        out[i] = (unsigned char)((tag * 89u + trial * 31u + i * 17u + 3u) & 0xFFu);
    }
}

/* Re-implements hqc_pke_encrypt using only HARE's unmodified primitives, with
 * selectable sampling order on the single stateful theta_xof_ctx stream:
 *   spec_order == 0: code order (r2, e, r1)  [control]
 *   spec_order == 1: Alg. 4 order (e, r1, r2) [specification]
 */
static void pke_encrypt_ordered(ciphertext_pke_t *c_pke, const uint8_t *ek_pke,
                                const uint8_t *m, const uint8_t *theta, int spec_order)
{
    shake256_xof_ctx theta_xof_ctx = {0};
    uint64_t h[VEC_N_SIZE_64] = {0};
    uint64_t s[VEC_N_SIZE_64] = {0};
    uint64_t r1[VEC_N_SIZE_64] = {0};
    uint64_t r2[VEC_N_SIZE_64] = {0};
    uint64_t e[VEC_N_SIZE_64] = {0};
    uint64_t tmp[VEC_N_SIZE_64] = {0};
    uint64_t v[VEC_N_SIZE_64] = {0};

    memset(c_pke, 0, sizeof(*c_pke));
    xof_init(&theta_xof_ctx, theta, SEED_BYTES);
    hqc_ek_pke_from_string(h, s, ek_pke);

    if (spec_order == 0) {
        vect_sample_fixed_weight2(&theta_xof_ctx, r2, PARAM_OMEGA_R);
        vect_sample_fixed_weight2(&theta_xof_ctx, e, PARAM_OMEGA_E);
        vect_sample_fixed_weight2(&theta_xof_ctx, r1, PARAM_OMEGA_R);
    } else {
        vect_sample_fixed_weight2(&theta_xof_ctx, e, PARAM_OMEGA_E);
        vect_sample_fixed_weight2(&theta_xof_ctx, r1, PARAM_OMEGA_R);
        vect_sample_fixed_weight2(&theta_xof_ctx, r2, PARAM_OMEGA_R);
    }

    vect_mul(c_pke->u, r2, h);
    vect_add(c_pke->u, r1, c_pke->u, VEC_N_SIZE_64);

    code_encode(v, m);
    vect_mul(tmp, r2, s);
    vect_add(tmp, e, tmp, VEC_N_SIZE_64);
    vect_truncate(tmp);
    vect_add(v, v, tmp, VEC_N1N2_SIZE_64);

    ciphertext_compress(c_pke->m_tilde, c_pke->v2, v);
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
    unsigned int trials = 10;
    const char *dump_path = NULL;
    FILE *fd = NULL;

    if (argc >= 2) trials = (unsigned int)atoi(argv[1]);
    if (argc >= 3) {
        dump_path = argv[2];
        fd = fopen(dump_path, "wb");
        if (!fd) return 2;
    }

    static uint8_t ek[PUBLIC_KEY_BYTES];
    static uint8_t dk[SECRET_KEY_BYTES];
    static uint8_t ct_base[CIPHERTEXT_BYTES];
    static uint8_t ct_ctrl[CIPHERTEXT_BYTES];
    static uint8_t ct_spec[CIPHERTEXT_BYTES];
    static uint8_t ct_spec_reenc[CIPHERTEXT_BYTES];

    unsigned int base_ok = 0;
    unsigned int ctrl_ct_eq = 0;
    unsigned int ctrl_dec_ok = 0;
    unsigned int spec_ct_diff = 0;
    unsigned int spec_pke_dec_ok = 0;
    unsigned int spec_self_reenc_ok = 0;
    unsigned int spec_kem_dec_match = 0;
    unsigned int spec_kem_dec_rc_neg1 = 0;
    unsigned int spec_kem_dec_kbar = 0;

    for (unsigned int t = 0; t < trials; t++) {
        unsigned char seed_kg[48], seed_enc[48];
        unsigned long long ekl = PUBLIC_KEY_BYTES, dkl = SECRET_KEY_BYTES;
        unsigned long long ctl = CIPHERTEXT_BYTES, ssl = SHARED_SECRET_BYTES;
        uint8_t ss_base[SHARED_SECRET_BYTES], ss_dec[SHARED_SECRET_BYTES];
        uint8_t m[PARAM_SECURITY_BYTES], salt[SALT_BYTES], m_dec[PARAM_SECURITY_BYTES];
        uint8_t h_ek[SEED_BYTES], K_theta[SHARED_SECRET_BYTES + SEED_BYTES];
        uint8_t K_theta_p[SHARED_SECRET_BYTES + SEED_BYTES], K_bar[SHARED_SECRET_BYTES];
        ciphertext_kem_t c_ctrl_t, c_spec_t, c_spec_reenc_t;
        ciphertext_pke_t c_pke_parsed;
        uint8_t salt_parsed[SALT_BYTES];

        fill_drng_seed(seed_kg, 1u, t);
        fill_drng_seed(seed_enc, 2u, t);

        /* Keygen + unmodified baseline encapsulation */
        init_random_number(&drng_algorithm, seed_kg, 48);
        if (kem_keygen(ek, &ekl, dk, &dkl) != 0) return 10;

        init_random_number(&drng_algorithm, seed_enc, 48);
        if (kem_enc(ek, ekl, ss_base, &ssl, ct_base, &ctl) != 0) return 11;

        /* Recover exact (m, salt, K, theta) consumed by kem_enc */
        init_random_number(&drng_algorithm, seed_enc, 48);
        prng_get_bytes(m, PARAM_SECURITY_BYTES);
        prng_get_bytes(salt, SALT_BYTES);
        hash_h(h_ek, ek);
        hash_g(K_theta, h_ek, m, salt);
        if (memcmp(K_theta, ss_base, SHARED_SECRET_BYTES) != 0) return 12;
        const uint8_t *theta = K_theta + SHARED_SECRET_BYTES;
        const uint8_t *dk_pke = dk + PUBLIC_KEY_BYTES;
        const uint8_t *sigma = dk + PUBLIC_KEY_BYTES + SEED_BYTES;

        /* 1. Baseline unmodified kem_dec */
        ssl = SHARED_SECRET_BYTES;
        if (kem_dec(dk, dkl, ct_base, ctl, ss_dec, &ssl) == 0 &&
            memcmp(ss_dec, ss_base, SHARED_SECRET_BYTES) == 0) {
            base_ok++;
        }

        /* 2. Control: code order (r2, e, r1) */
        memset(&c_ctrl_t, 0, sizeof(c_ctrl_t));
        pke_encrypt_ordered(&c_ctrl_t.c_pke, ek, m, theta, 0);
        memcpy(c_ctrl_t.salt, salt, SALT_BYTES);
        hqc_c_kem_to_string(ct_ctrl, &c_ctrl_t);
        if (memcmp(ct_ctrl, ct_base, CIPHERTEXT_BYTES) == 0) ctrl_ct_eq++;
        ssl = SHARED_SECRET_BYTES;
        if (kem_dec(dk, dkl, ct_ctrl, ctl, ss_dec, &ssl) == 0 &&
            memcmp(ss_dec, ss_base, SHARED_SECRET_BYTES) == 0) {
            ctrl_dec_ok++;
        }

        /* 3. Algorithm 4 order: (e, r1, r2) */
        memset(&c_spec_t, 0, sizeof(c_spec_t));
        pke_encrypt_ordered(&c_spec_t.c_pke, ek, m, theta, 1);
        memcpy(c_spec_t.salt, salt, SALT_BYTES);
        hqc_c_kem_to_string(ct_spec, &c_spec_t);
        if (memcmp(ct_spec, ct_base, CIPHERTEXT_BYTES) != 0) spec_ct_diff++;

        /* PKE-decrypt preservation check via unmodified hqc_pke_decrypt */
        memset(&c_pke_parsed, 0, sizeof(c_pke_parsed));
        hqc_c_kem_from_string(&c_pke_parsed, salt_parsed, ct_spec);
        memset(m_dec, 0, sizeof(m_dec));
        if (hqc_pke_decrypt(m_dec, dk_pke, &c_pke_parsed) == 0 &&
            memcmp(m_dec, m, PARAM_K) == 0 &&
            memcmp(salt_parsed, salt, SALT_BYTES) == 0) {
            spec_pke_dec_ok++;
        }

        /* Algorithm 4 self-consistency check (re-encrypt with Algorithm 4 order) */
        hash_g(K_theta_p, h_ek, m_dec, salt_parsed);
        memset(&c_spec_reenc_t, 0, sizeof(c_spec_reenc_t));
        pke_encrypt_ordered(&c_spec_reenc_t.c_pke, ek, m_dec, K_theta_p + SHARED_SECRET_BYTES, 1);
        memcpy(c_spec_reenc_t.salt, salt_parsed, SALT_BYTES);
        hqc_c_kem_to_string(ct_spec_reenc, &c_spec_reenc_t);
        if (memcmp(ct_spec_reenc, ct_spec, CIPHERTEXT_BYTES) == 0 &&
            memcmp(K_theta_p, ss_base, SHARED_SECRET_BYTES) == 0) {
            spec_self_reenc_ok++;
        }

        /* Unmodified kem_dec on Algorithm 4 ciphertext: must reject and output K_bar */
        hash_j(K_bar, h_ek, sigma, ct_spec);
        ssl = SHARED_SECRET_BYTES;
        int rc = kem_dec(dk, dkl, ct_spec, ctl, ss_dec, &ssl);
        if (rc == -1) spec_kem_dec_rc_neg1++;
        if (memcmp(ss_dec, ss_base, SHARED_SECRET_BYTES) == 0) spec_kem_dec_match++;
        if (memcmp(ss_dec, K_bar, SHARED_SECRET_BYTES) == 0) spec_kem_dec_kbar++;

        if (fd) {
            write_exact(fd, ek, PUBLIC_KEY_BYTES);
            write_exact(fd, ct_base, CIPHERTEXT_BYTES);
            write_exact(fd, ss_base, SHARED_SECRET_BYTES);
            write_exact(fd, ct_spec, CIPHERTEXT_BYTES);
            write_exact(fd, K_bar, SHARED_SECRET_BYTES);
        }
    }

    if (fd) fclose(fd);

    printf("trials=%u base_ok=%u/%u ctrl_ct_eq=%u/%u ctrl_dec_ok=%u/%u "
           "spec_ct_diff=%u/%u spec_pke_dec_ok=%u/%u spec_self_ok=%u/%u "
           "spec_kem_match=%u/%u spec_kem_rc_neg1=%u/%u spec_kem_kbar=%u/%u\n",
           trials, base_ok, trials, ctrl_ct_eq, trials, ctrl_dec_ok, trials,
           spec_ct_diff, trials, spec_pke_dec_ok, trials, spec_self_reenc_ok, trials,
           spec_kem_dec_match, trials, spec_kem_dec_rc_neg1, trials, spec_kem_dec_kbar, trials);
    return 0;
}
EOF

# Detect AVX2 + PCLMULQDQ support for Optimized x86 builds
opt_ok=1
for f in avx2 pclmulqdq; do
  if [ ! -r /proc/cpuinfo ] || ! grep -qiw "$f" /proc/cpuinfo; then
    opt_ok=0
  fi
done

build_one() {
  kind=$1
  lvl=$2
  if [ "$kind" = "ref" ]; then
    I="$IMPL/Reference_Implementation/HARE-$lvl/kr"
    "$CC" -std=c99 -O2 -w -DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1 \
      -I"$I" -I"$CORE/common" -I"$CORE/ref" -I"$APIPKC" \
      "$tmp/driver.c" "$CORE"/common/*.c "$CORE"/ref/*.c \
      "$I/KEM_AlgorithmInstance.c" "$APIPKC/auxfunc.c" "$APIPKC/drng.c" \
      -o "$tmp/bin_ref_$lvl" >"$tmp/cc_ref_$lvl.log" 2>&1
  else
    I="$IMPL/Optimized_Implementation/HARE-$lvl/kr"
    "$CC" -std=c99 -O3 -march=x86-64 -mavx2 -mpclmul -fomit-frame-pointer -w \
      -DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1 -DHARE_X86_OPTIMIZED=1 \
      -DHARE_X86_AVX2_VECTOR=1 -DHARE_X86_PCLMUL_GF=1 -DHARE_X86_PCLMUL_GF2X=1 \
      -DHARE_X86_SELECTED_GF2X=1 -DHARE_X86_AVX2_RM=1 -DHARE_X86_RS_ERASURE=1 \
      -I"$I" -I"$CORE/common" -I"$CORE/ref" -I"$CORE/x86_64/avx256" -I"$APIPKC" \
      "$tmp/driver.c" "$CORE"/common/*.c \
      "$CORE/ref/compression_kr.c" "$CORE/ref/hqc.c" "$CORE/ref/parsing.c" \
      "$CORE"/x86_64/avx256/*.c \
      "$I/KEM_AlgorithmInstance.c" "$APIPKC/auxfunc.c" "$APIPKC/drng.c" \
      -o "$tmp/bin_opt_$lvl" >"$tmp/cc_opt_$lvl.log" 2>&1
  fi
}

# 4. Build all 4 Reference + (when supported) 4 Optimized AVX2 binaries in parallel
builds="ref:128 ref:256 ref:384 ref:512"
if [ "$opt_ok" -eq 1 ]; then
  builds="$builds opt:128 opt:256 opt:384 opt:512"
else
  echo "note: CPU lacks AVX2/PCLMULQDQ; skipping Optimized x86 builds (running all 4 Reference sets)"
fi

for b in $builds; do
  build_one "${b%%:*}" "${b#*:}" &
done
wait

for b in $builds; do
  kind=${b%%:*}
  lvl=${b#*:}
  if [ ! -x "$tmp/bin_${kind}_${lvl}" ]; then
    cat "$tmp/cc_${kind}_${lvl}.log" >&2
    bad "build failed for HARE-$lvl ($kind)"
  fi
done

# 5. Run all builds in parallel (10 trials each) and verify results in Python
TRIALS=10
for b in $builds; do
  kind=${b%%:*}
  lvl=${b#*:}
  (
    rc=0
    "$tmp/bin_${kind}_${lvl}" "$TRIALS" "$tmp/dump_${kind}_${lvl}.bin" \
      >"$tmp/out_${kind}_${lvl}.txt" 2>"$tmp/err_${kind}_${lvl}.txt" || rc=$?
    printf '%d\n' "$rc" >"$tmp/rc_${kind}_${lvl}.txt"
  ) &
done
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp" "$opt_ok" "$TRIALS" <<'PY'
import os
import re
import sys

tmp = sys.argv[1]
opt_ok = int(sys.argv[2])
TRIALS = int(sys.argv[3])
LEVELS = [128, 256, 384, 512]
KINDS = [("ref", "Ref")] + ([("opt", "Opt-AVX2")] if opt_ok else [])

tot_trials = 0
tot_base = 0
tot_ctrl_eq = 0
tot_ctrl_dec = 0
tot_spec_diff = 0
tot_spec_pke = 0
tot_spec_self = 0
tot_spec_match = 0
tot_spec_neg1 = 0
tot_spec_kbar = 0
ref_opt_eq = 0

for lvl in LEVELS:
    dumps = {}
    for kind, label in KINDS:
        rc_p = os.path.join(tmp, f"rc_{kind}_{lvl}.txt")
        rc = int(open(rc_p, encoding="utf-8").read().strip())
        assert rc == 0, f"HARE-{lvl} {label} exited with code {rc}"
        out_p = os.path.join(tmp, f"out_{kind}_{lvl}.txt")
        err_p = os.path.join(tmp, f"err_{kind}_{lvl}.txt")
        err = open(err_p, encoding="utf-8").read().strip()
        if err:
            raise AssertionError(f"HARE-{lvl} {label} stderr: {err}")
        line = open(out_p, encoding="utf-8").read().strip()
        assert line, f"HARE-{lvl} {label} produced empty output"
        print(f"HARE-{lvl} {label}: {line}")

        kv = dict(re.findall(r"([A-Za-z0-9_]+)=([0-9/]+)", line))
        t_str = f"{TRIALS}/{TRIALS}"
        assert kv["base_ok"] == t_str
        assert kv["ctrl_ct_eq"] == t_str
        assert kv["ctrl_dec_ok"] == t_str
        assert kv["spec_ct_diff"] == t_str
        assert kv["spec_pke_dec_ok"] == t_str
        assert kv["spec_self_ok"] == t_str
        assert kv["spec_kem_match"] == f"0/{TRIALS}"
        assert kv["spec_kem_rc_neg1"] == t_str
        assert kv["spec_kem_kbar"] == t_str

        tot_trials += TRIALS
        tot_base += TRIALS
        tot_ctrl_eq += TRIALS
        tot_ctrl_dec += TRIALS
        tot_spec_diff += TRIALS
        tot_spec_pke += TRIALS
        tot_spec_self += TRIALS
        tot_spec_neg1 += TRIALS
        tot_spec_kbar += TRIALS

        dumps[kind] = open(os.path.join(tmp, f"dump_{kind}_{lvl}.bin"), "rb").read()

    if opt_ok:
        assert dumps["ref"] == dumps["opt"], f"Ref != Opt mismatch at HARE-{lvl}"
        ref_opt_eq += 1

n_builds = len(LEVELS) * len(KINDS)
extra = f"Ref==Opt={ref_opt_eq}/4, " if opt_ok else ""
print(
    f"SUMMARY ({tot_trials} trials across {n_builds} builds): {extra}"
    f"base_ok={tot_base}/{tot_trials}, ctrl_(r2,e,r1)_ct_eq={tot_ctrl_eq}/{tot_trials}, "
    f"ctrl_(r2,e,r1)_dec_ok={tot_ctrl_dec}/{tot_trials}, "
    f"alg4_(e,r1,r2)_ct_diff={tot_spec_diff}/{tot_trials}, "
    f"alg4_pke_decrypt_ok={tot_spec_pke}/{tot_trials}, "
    f"alg4_self_reenc_ok={tot_spec_self}/{tot_trials}, "
    f"alg4_kem_dec_match={tot_spec_match}/{tot_trials}, "
    f"alg4_kem_dec_rc_neg1={tot_spec_neg1}/{tot_trials}, "
    f"alg4_kem_dec_Kbar={tot_spec_kbar}/{tot_trials}"
)
print(
    f"CONFIRMED kem-16-5: hqc_pke_encrypt() samples (r2, e, r1) instead of Algorithm 4's "
    f"(e, r1, r2); Algorithm 4 ciphertexts PKE-decrypt cleanly ({tot_spec_pke}/{tot_trials}) "
    f"yet fail FO re-encryption in unmodified kem_dec (0/{tot_trials} match, "
    f"{tot_spec_kbar}/{tot_trials} K_bar) vs {tot_ctrl_dec}/{tot_trials} for code-order control"
)
PY
