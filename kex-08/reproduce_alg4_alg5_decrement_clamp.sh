#!/usr/bin/env sh
# Standalone reproducibility witness for kex-08-12 (Low / Confirmed / Design):
# PKC Forum MZERHSFOFOPGDWPBKN5AP772OBDJLFVM — kex-08-spec.pdf Algorithms 4 and 5
# decrement s_k <- s_k - e_k BEFORE clamping s'_k <- max(min(s_k, e_k), 0) on
# NGCC-I (NIIKE-lv128, B=35) and NGCC-II (NIIKE-lv256, B=70), whereas all 7
# submitted C configurations evaluate the bundled group action BEFORE decrementing
# (and NGCC-III NIIKE-lv512 uses non-iterative Algorithms 8-9).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kex-08-12

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/ngcc_kex08_12.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM

# 1. Source audit across all 7 submitted NIIKE configurations + exact keyspace calculation
python3 -B - "$ROOT" <<'PY'
import math, re, sys
from pathlib import Path

root = Path(sys.argv[1])
impl = root / "kex-08" / "Implementations and Test_Vectors" / "Implementations"
ref = impl / "Reference_Implementation"
opt = impl / "Optimized_Implementation"
add = impl / "Additional_Implementation"

for label, tree in (("Reference", ref), ("Optimized", opt)):
    bp = (tree / "protocols" / "bundleprotocols.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    for fn in ("niike_PublicKey", "niike_SecretAgreement"):
        m = re.search(rf"void {fn}\(.*?\n\}}", bp, re.S)
        assert m, f"{label} missing {fn}"
        body = m.group(0)
        pos_act = body.find("bundleeval_action_stra(")
        pos_dec = body.find("copysk[j] -= TORSION_ODD_POWERS[j];")
        assert 0 < pos_act < pos_dec, f"{label} {fn}: expected action before decrement"

v8 = (add / "NIIKE-lv128" / "protocols" / "v8protocols.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
assert "memcpy(action[0], s, sizeof(secretkey_t));" in v8
assert "action[i][j] = action[i - 1][j] - TORSION_ODD_POWERS[j];" in v8

configs_checked = 0
for tree_name, tree, levels in (
    ("Reference", ref, ("NIIKE-lv128", "NIIKE-lv256", "NIIKE-lv512")),
    ("Optimized", opt, ("NIIKE-lv128", "NIIKE-lv256", "NIIKE-lv512")),
    ("Additional", add, ("NIIKE-lv128",)),
):
    for lv in levels:
        ps = (tree / lv / "precomp" / "include" / "protocol_setup.h").read_text(encoding="utf-8")
        tc = (tree / lv / "precomp" / "torsion_constants.c").read_text(encoding="utf-8")
        assert "ITERATIONS" in ps and "TORSION_ODD_POWERS" in tc
        configs_checked += 1
assert configs_checked == 7

spec_md = root / "kex-08" / "kex-08-spec.md"
if spec_md.is_file():
    st = spec_md.read_text(encoding="utf-8", errors="replace")
    assert "s_k \\leftarrow s_k - e_k" in st
    assert "s_k' \\leftarrow \\max(\\min(s_k, e_k), 0)" in st
    assert "s_k' = \\min(s_k, 0)" in st

e_lv128 = [4, 1, 1, 2] + [1] * 45
ks1_spec = sum(math.log2(35 * e + 1) for e in e_lv128)
ks1_bug  = sum(math.log2(34 * e + 1) for e in e_lv128)
z1_bits  = sum(math.log2(e + 1) for e in e_lv128)

e_lv256_spec = [1, 3, 2] + [1] * 80
ks2_spec = sum(math.log2(70 * e + 1) for e in e_lv256_spec)
ks2_bug  = sum(math.log2(69 * e + 1) for e in e_lv256_spec)
e_lv256_c = [6] + e_lv256_spec
ks2_c    = sum(math.log2(70 * e + 1) for e in e_lv256_c)
ks2_cbug = sum(math.log2(69 * e + 1) for e in e_lv256_c)

print(f"[1/3] Source audit PASS: all 7 NIIKE configurations evaluate group action before decrementing")
print(f"[2/3] Sampled tuple unchanged; effective-action upper bound under literal Alg 4/5 (not a distinct-public-key count):")
print(f"  NGCC-I  (lv128, n=49, B=35): 2^{ks1_spec:.4f} -> 2^{ks1_bug:.4f} (reduction {ks1_spec-ks1_bug:.4f} bits; 2^{z1_bits:.2f} sampled keys collapse to zero action)")
print(f"  NGCC-II (lv256, §5.5 n=83, B=70): 2^{ks2_spec:.4f} -> 2^{ks2_bug:.4f} (reduction {ks2_spec-ks2_bug:.4f} bits; C n=84: 2^{ks2_c:.2f} -> 2^{ks2_cbug:.2f})")
print("  No strict Eq. (4.1) or applicable-NGCC-target conclusion is inferred")
assert abs(ks1_spec - 256.2758) < 0.001 and abs(ks1_bug - 254.2829) < 0.001
assert abs(ks2_spec - 512.9902) < 0.001 and abs(ks2_bug - 511.2913) < 0.001
PY

# 2. Live C verification on unmodified NIIKE-lv128 (isolated forked workers run concurrently in ~3s!)
cat <<'EOF' >"$TMP/test_alg45.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "protocols_helper.h"
#include "bundleprotocols.h"
#include "bundleprotocol_constants.h"
#include "protocol_setup.h"
#include "torsion_constants.h"
#include "fp2.h"

static void niike_PublicKey_alg4_literal(bundlevertex_t *out, secretkey_t s) {
    secretkey_t copysk;
    memcpy(copysk, s, sizeof(secretkey_t));
    bundlevertex_t R[2];
    R[0] = bundle_base_cycle;
    for (int i = 0; i < ITERATIONS; i++) {
        for (int j = 0; j < P_LEN + M_LEN; j++) {
            copysk[j] -= TORSION_ODD_POWERS[j];
        }
        bundlevertex_swapshift(&(R[1]), &(R[0]), CYCLE_LENGTH);
        bundleeval_action_stra(R, copysk, CYCLE_LENGTH);
    }
    *out = R[0];
}

static void niike_SecretAgreement_alg5_literal(fp2_t *out, const bundlevertex_t *in, secretkey_t s) {
    secretkey_t copysk;
    memcpy(copysk, s, sizeof(secretkey_t));
    bundlevertex_t R[2];
    R[0] = *in;
    for (int i = 0; i < ITERATIONS; i++) {
        for (int j = 0; j < P_LEN + M_LEN; j++) {
            copysk[j] -= TORSION_ODD_POWERS[j];
        }
        int tasklength = (ITERATIONS - i >= CYCLE_LENGTH) ? CYCLE_LENGTH : (ITERATIONS - i);
        bundlevertex_swapshift(&(R[1]), &(R[0]), tasklength);
        bundleeval_action_stra(R, copysk, tasklength);
    }
    ec_point_t resA24;
    get_point_from_bundle(&resA24, &(R[0].A24), 0);
    ec_curve_t result;
    A24_to_AC(&result, &resA24);
    ec_j_inv(out, &result);
}

static void niike_SecretAgreement_alg5_repaired(fp2_t *out, const bundlevertex_t *in, secretkey_t s) {
    secretkey_t copysk;
    memcpy(copysk, s, sizeof(secretkey_t));
    bundlevertex_t R[2];
    R[0] = *in;
    for (int i = 0; i < ITERATIONS; i++) {
        int tasklength = (ITERATIONS - i >= CYCLE_LENGTH) ? CYCLE_LENGTH : (ITERATIONS - i);
        bundlevertex_swapshift(&(R[1]), &(R[0]), tasklength);
        bundleeval_action_stra(R, copysk, tasklength);
        for (int j = 0; j < P_LEN + M_LEN; j++) {
            copysk[j] -= TORSION_ODD_POWERS[j];
        }
    }
    ec_point_t resA24;
    get_point_from_bundle(&resA24, &(R[0].A24), 0);
    ec_curve_t result;
    A24_to_AC(&result, &resA24);
    ec_j_inv(out, &result);
}

static void write_file(const char *path, const void *buf, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(buf, 1, n, f) != n) exit(2);
    fclose(f);
}
static void read_file(const char *path, void *buf, size_t n) {
    FILE *f = fopen(path, "rb");
    if (!f || fread(buf, 1, n, f) != n) exit(2);
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc < 3) return 1;
    const char *mode = argv[1], *dir = argv[2];
    char p[512];

    secretkey_t sk_zero = {0}, sk_small = {0}, sk_a = {0}, sk_a_shifted = {0}, sk_b = {0};
    for (int j = 0; j < P_LEN + M_LEN; j++) {
        sk_small[j] = TORSION_ODD_POWERS[j];
        sk_a[j] = (j % 5) + 1;
        int sh = (int)sk_a[j] - (int)TORSION_ODD_POWERS[j];
        sk_a_shifted[j] = (sh > 0) ? sh : 0;
        sk_b[j] = ((j * 3 + 2) % 7) + 1;
    }

    if (strcmp(mode, "pk_zero_c") == 0) {
        bundlevertex_t pk; uint8_t enc[4160];
        niike_PublicKey(&pk, sk_zero); encode_bundlevertex(enc, &pk);
        snprintf(p, sizeof(p), "%s/pk_zero_c.bin", dir); write_file(p, enc, 4160);
    } else if (strcmp(mode, "pk_small_alg4") == 0) {
        bundlevertex_t pk; uint8_t enc[4160];
        niike_PublicKey_alg4_literal(&pk, sk_small); encode_bundlevertex(enc, &pk);
        snprintf(p, sizeof(p), "%s/pk_small_alg4.bin", dir); write_file(p, enc, 4160);
    } else if (strcmp(mode, "pk_small_c") == 0) {
        bundlevertex_t pk; uint8_t enc[4160];
        niike_PublicKey(&pk, sk_small); encode_bundlevertex(enc, &pk);
        snprintf(p, sizeof(p), "%s/pk_small_c.bin", dir); write_file(p, enc, 4160);
    } else if (strcmp(mode, "pka_c") == 0) {
        bundlevertex_t pk; uint8_t enc[4160];
        niike_PublicKey(&pk, sk_a); encode_bundlevertex(enc, &pk);
        snprintf(p, sizeof(p), "%s/pka_c.bin", dir); write_file(p, enc, 4160);
    } else if (strcmp(mode, "pka_alg4") == 0) {
        bundlevertex_t pk; uint8_t enc[4160];
        niike_PublicKey_alg4_literal(&pk, sk_a); encode_bundlevertex(enc, &pk);
        snprintf(p, sizeof(p), "%s/pka_alg4.bin", dir); write_file(p, enc, 4160);
    } else if (strcmp(mode, "pka_shifted") == 0) {
        bundlevertex_t pk; uint8_t enc[4160];
        niike_PublicKey(&pk, sk_a_shifted); encode_bundlevertex(enc, &pk);
        snprintf(p, sizeof(p), "%s/pka_shifted.bin", dir); write_file(p, enc, 4160);
    } else if (strcmp(mode, "pkb_c") == 0) {
        bundlevertex_t pk; uint8_t enc[4160];
        niike_PublicKey(&pk, sk_b); encode_bundlevertex(enc, &pk);
        snprintf(p, sizeof(p), "%s/pkb_c.bin", dir); write_file(p, enc, 4160);
    } else if (strcmp(mode, "ss_ac") == 0) {
        uint8_t enc[4160], ss[64]; bundlevertex_t pkb; fp2_t jv;
        snprintf(p, sizeof(p), "%s/pkb_c.bin", dir); read_file(p, enc, 4160);
        decode_bundlevertex(&pkb, enc); niike_SecretAgreement(&jv, &pkb, sk_a); fp2_encode(ss, &jv);
        snprintf(p, sizeof(p), "%s/ss_ac.bin", dir); write_file(p, ss, 64);
    } else if (strcmp(mode, "ss_bc") == 0) {
        uint8_t enc[4160], ss[64]; bundlevertex_t pka; fp2_t jv;
        snprintf(p, sizeof(p), "%s/pka_c.bin", dir); read_file(p, enc, 4160);
        decode_bundlevertex(&pka, enc); niike_SecretAgreement(&jv, &pka, sk_b); fp2_encode(ss, &jv);
        snprintf(p, sizeof(p), "%s/ss_bc.bin", dir); write_file(p, ss, 64);
    } else if (strcmp(mode, "ss_aalg5") == 0) {
        uint8_t enc[4160], ss[64]; bundlevertex_t pkb; fp2_t jv;
        snprintf(p, sizeof(p), "%s/pkb_c.bin", dir); read_file(p, enc, 4160);
        decode_bundlevertex(&pkb, enc); niike_SecretAgreement_alg5_literal(&jv, &pkb, sk_a); fp2_encode(ss, &jv);
        snprintf(p, sizeof(p), "%s/ss_aalg5.bin", dir); write_file(p, ss, 64);
    } else if (strcmp(mode, "ss_balg4") == 0) {
        uint8_t enc[4160], ss[64]; bundlevertex_t pka4; fp2_t jv;
        snprintf(p, sizeof(p), "%s/pka_alg4.bin", dir); read_file(p, enc, 4160);
        decode_bundlevertex(&pka4, enc); niike_SecretAgreement(&jv, &pka4, sk_b); fp2_encode(ss, &jv);
        snprintf(p, sizeof(p), "%s/ss_balg4.bin", dir); write_file(p, ss, 64);
    } else if (strcmp(mode, "ss_arep") == 0) {
        uint8_t enc[4160], ss[64]; bundlevertex_t pkb; fp2_t jv;
        snprintf(p, sizeof(p), "%s/pkb_c.bin", dir); read_file(p, enc, 4160);
        decode_bundlevertex(&pkb, enc); niike_SecretAgreement_alg5_repaired(&jv, &pkb, sk_a); fp2_encode(ss, &jv);
        snprintf(p, sizeof(p), "%s/ss_arep.bin", dir); write_file(p, ss, 64);
    } else if (strcmp(mode, "check") == 0) {
        uint8_t pk_zero[4160], pk_sm_alg4[4160], pk_sm_c[4160];
        uint8_t pka_c[4160], pka_alg4[4160], pka_sh[4160];
        uint8_t ss_ac[64], ss_bc[64], ss_aalg5[64], ss_balg4[64], ss_arep[64];
        snprintf(p, sizeof(p), "%s/pk_zero_c.bin", dir); read_file(p, pk_zero, 4160);
        snprintf(p, sizeof(p), "%s/pk_small_alg4.bin", dir); read_file(p, pk_sm_alg4, 4160);
        snprintf(p, sizeof(p), "%s/pk_small_c.bin", dir); read_file(p, pk_sm_c, 4160);
        snprintf(p, sizeof(p), "%s/pka_c.bin", dir); read_file(p, pka_c, 4160);
        snprintf(p, sizeof(p), "%s/pka_alg4.bin", dir); read_file(p, pka_alg4, 4160);
        snprintf(p, sizeof(p), "%s/pka_shifted.bin", dir); read_file(p, pka_sh, 4160);
        snprintf(p, sizeof(p), "%s/ss_ac.bin", dir); read_file(p, ss_ac, 64);
        snprintf(p, sizeof(p), "%s/ss_bc.bin", dir); read_file(p, ss_bc, 64);
        snprintf(p, sizeof(p), "%s/ss_aalg5.bin", dir); read_file(p, ss_aalg5, 64);
        snprintf(p, sizeof(p), "%s/ss_balg4.bin", dir); read_file(p, ss_balg4, 64);
        snprintf(p, sizeof(p), "%s/ss_arep.bin", dir); read_file(p, ss_arep, 64);

        /* Verify pk_sm_alg4 equals byte-for-byte the zero-action public key niike_PublicKey(0)
         * (which rotates bundle_base_cycle by ITERATIONS mod CYCLE_LENGTH without isogeny steps). */
        int collapse_ok = (memcmp(pk_sm_alg4, pk_zero, 4160) == 0) &&
                          (memcmp(pk_sm_c, pk_zero, 4160) != 0);
        int shifted_eq = (memcmp(pka_alg4, pka_sh, 4160) == 0) &&
                         (memcmp(pka_alg4, pka_c, 4160) != 0);
        int c_agree = (memcmp(ss_ac, ss_bc, 64) == 0);
        int cross_alg5_c = (memcmp(ss_aalg5, ss_bc, 64) == 0);
        int cross_c_alg4 = (memcmp(ss_balg4, ss_ac, 64) == 0);
        int repaired_agree = (memcmp(ss_arep, ss_bc, 64) == 0);

        printf("  collapse_to_zero_pk=%d alg4_eq_C_shifted=%d honest_C_agree=%d cross_interop=(%d,%d) post_clamp_repaired_agree=%d\n",
               collapse_ok, shifted_eq, c_agree, cross_alg5_c, cross_c_alg4, repaired_agree);
        return (collapse_ok && shifted_eq && c_agree && !cross_alg5_c && !cross_c_alg4 && repaired_agree) ? 0 : 1;
    }
    return 0;
}
EOF

IMPL="$ROOT/kex-08/Implementations and Test_Vectors/Implementations"
if [ "$(uname -m)" = "x86_64" ] && grep -qw bmi2 /proc/cpuinfo 2>/dev/null && grep -qw adx /proc/cpuinfo 2>/dev/null; then
    ln -s "$IMPL/Optimized_Implementation" "$TMP/niike"
    NT="$TMP/niike"
    GF_SRCS="$NT/NIIKE-lv128/gf/fp.c $NT/NIIKE-lv128/gf/fp2.c $NT/NIIKE-lv128/gf/bundle_fp2.c $NT/NIIKE-lv128/gf/fp255.c $NT/NIIKE-lv128/gf/fp255.S"
    GF_INC="-I$NT/NIIKE-lv128/gf/include"
    ARCH_FL="-march=native"
else
    ln -s "$IMPL/Reference_Implementation" "$TMP/niike"
    NT="$TMP/niike"
    GF_SRCS="$NT/gf/bundle_fp2.c $NT/NIIKE-lv128/gf/fp.c $NT/NIIKE-lv128/gf/fp2.c"
    GF_INC="-I$NT/gf/include"
    ARCH_FL=""
fi

gcc -O3 $ARCH_FL -std=gnu99 -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -DRADIX_64 \
    -I"$NT/common/include" $GF_INC \
    -I"$NT/NIIKE-lv128/precomp/include" -I"$NT/NIIKE-lv128/ec/include" -I"$NT/ec/include" \
    -I"$NT/NIIKE-lv128/protocols/include" -I"$NT/protocols/include" \
    "$TMP/test_alg45.c" "$NT/common/drng.c" \
    "$NT/ec/bundle_ec.c" "$NT/ec/bundle_kps.c" \
    "$NT/ec/bundle_xisog.c" "$NT/ec/bundle_xeval.c" "$NT/ec/bundle_poly-mul.c" \
    "$NT/ec/bundle_poly-redc.c" "$NT/ec/ec.c" "$NT/protocols/bundleprotocols.c" \
    "$NT/NIIKE-lv128/precomp/torsion_constants.c" "$NT/NIIKE-lv128/precomp/protocol_constants.c" \
    "$NT/NIIKE-lv128/precomp/bundleprotocol_constants.c" \
    $GF_SRCS \
    "$NT/NIIKE-lv128/ec/bundle_dac.c" "$NT/NIIKE-lv128/protocols/bundleprotocols_internal.c" \
    -lm -o "$TMP/test_alg45"

ulimit -s 16384 2>/dev/null || true
for m in pk_zero_c pk_small_alg4 pk_small_c pka_c pka_alg4 pka_shifted pkb_c; do
    "$TMP/test_alg45" "$m" "$TMP" &
done
wait

for m in ss_ac ss_bc ss_aalg5 ss_balg4 ss_arep; do
    "$TMP/test_alg45" "$m" "$TMP" &
done
wait

"$TMP/test_alg45" check "$TMP"
echo "[3/3] Live NIIKE-lv128 differential verification PASS (0 cross-peer agreement under literal Alg 4/5 vs 100% post-clamp agreement)"
echo "CONFIRMED $ID: literal Algorithms 4/5 collapse [0,e_k] to zero action and fail interoperability with all 7 submitted C trees; sampled tuple unchanged, effective-action upper bound reduced, no strict Eq. (4.1)/target conclusion"
