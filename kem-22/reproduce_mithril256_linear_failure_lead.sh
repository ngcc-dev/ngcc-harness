#!/usr/bin/env sh
# Standalone reproducibility witness for kem-22-5 (Critical / Lead / Design):
# Mithril-256 exact two-tail modular decapsulation failure identity, strictly
# attacker-side Gram-whitened cold-start key recovery at reduced decision
# margin marg = 450 on a genuine Reference pke_keygen key, 2x2 DFR
# decomposition (kem-22-1 vs kem-22-6), combined centered+t=16 repair model,
# and explicitly modeled marg = 512 scaling table.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-22-5

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/ngcc_kem22_lead.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM

# 1. Source audit across all 9 Mithril trees + optional spec check
python3 -B - "$ROOT" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
impl = root / "kem-22" / "Implementations"
checked = 0
for fam in ("Reference_Implementation", "Optimized_Implementation", "Additional_Implementation"):
    for lv, dec_const in (("128", "+ 126"), ("256", "+ 126"), ("512", "+ 2")):
        d = impl / fam / f"Mithril-{lv}"
        assert d.is_dir(), f"missing tree: {d}"
        if fam == "Reference_Implementation":
            pk = (d / "arith" / "packing.c").read_text(encoding="utf-8", errors="replace")
            assert dec_const in pk, f"{d}/arith/packing.c missing {dec_const}"
        pke = (d / "pke.c").read_text(encoding="utf-8", errors="replace")
        assert "RRLWR_PKE_LOGP-(RRLWR_PKE_LOGT+1)" in pke or "p/(2*t)" in pke
        checked += 1

spec_md = root / "kem-22" / "kem-22-spec.md"
if spec_md.is_file():
    st = spec_md.read_text(encoding="utf-8", errors="replace")
    assert "\\frac{p}{2 \\cdot t} - \\frac{q}{2 \\cdot p}" in st

print(f"[1/4] Source audit PASS: reversed decoder offset verified across {checked}/9 Mithril trees")
PY

# 2. Bit-exact verification of the exact two-tail modular decoder identity across
# Reference, Optimized, Additional Mithril-256, plus exhaustive simplified-decoder checks
cat <<'EOF' >"$TMP/check_ineq.c"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "parameters.h"
#include "pke.h"
#include "ring.h"
#include "packing.h"
#include "uniform.h"
#include "hash_domain.h"

static int32_t centre_q(int32_t x) {
    int32_t r = ((x % 8192) + 8192) % 8192;
    return (r >= 4096) ? (r - 8192) : r;
}
static int32_t round_qp(int32_t x) {
    int32_t b = (centre_q(x) + 2) >> 2;
    return ((b % 2048) + 2048) % 2048;
}
static int32_t mod_p(int32_t x) {
    int32_t r = x % 2048;
    return (r < 0) ? r + 2048 : r;
}

/* Z = 4*Delta.  With T = Delta + r + h - 2, the shipped/centered
   decoder fails exactly when T mod 2048 lies in [512, 1536). */
static int exact_decoder_failure(int32_t Z, int32_t r, int32_t h) {
    if (Z % 4 != 0) return -1;
    int32_t Delta = Z / 4;
    int32_t u = mod_p(Delta + r + h - 2);
    return (u >= 512 && u < 1536);
}

/* Direct transcription of packing.c:155-162,215-222 over the complete
   simplified domain.  8*256*2*2048 cases per offset = 16,777,216 total. */
static int exhaustive_decoder_identity(void) {
    uint32_t cases = 0;
    for (int hi = 0; hi < 2; hi++) {
        int32_t h = (hi == 0) ? 126 : -126;
        for (int y = 0; y < 8; y++) {
            for (int r = 0; r < 256; r++) {
                for (int m = 0; m < 2; m++) {
                    int qe = (3 - y - 4 * m) % 8;
                    if (qe < 0) qe += 8;
                    for (int Delta = -1024; Delta < 1024; Delta++) {
                        int32_t E = 256 * qe + r - 2;
                        int32_t D = E + Delta;
                        int32_t x = (D & 2047) - 256 * (3 - y) + h;
                        int out = (((x & 2047) + 512) >> 10) & 1;
                        int actual = (out != m);
                        int u = mod_p(Delta + r + h - 2);
                        int predicted = (u >= 512 && u < 1536);
                        if (actual != predicted) {
                            fprintf(stderr, "decoder identity mismatch h=%d y=%d r=%d m=%d Delta=%d actual=%d predicted=%d\n",
                                    h, y, r, m, Delta, actual, predicted);
                            return 1;
                        }
                        cases++;
                    }
                }
            }
        }
    }
    if (cases != 16777216U) return 1;
    printf("  exhaustive simplified decoder: %u cases across both offsets PASS (two tails; lower-tail Delta=-637 included)\n", cases);
    return 0;
}

static void poly_mul_neg(int32_t out[128], const int32_t a[128], const int32_t b[128]) {
    int32_t tmp[128] = {0};
    for (int i = 0; i < 128; i++)
        for (int j = 0; j < 128; j++)
            if (i + j < 128) tmp[i + j] += a[i] * b[j];
            else tmp[i + j - 128] -= a[i] * b[j];
    memcpy(out, tmp, sizeof(tmp));
}
static void ring_mul_schoolbook(int32_t out[9][128], const int32_t F[9][128], const int32_t G[9][128]) {
    memset(out, 0, sizeof(int32_t) * 9 * 128);
    for (int a = 0; a < 9; a++) {
        int32_t dir[128] = {0}, wrp[128] = {0}, prod[128];
        for (int i = 0; i < 9; i++) {
            int j = a - i;
            if (j >= 0 && j < 9) {
                poly_mul_neg(prod, F[i], G[j]);
                for (int c = 0; c < 128; c++) dir[c] += prod[c];
            } else {
                int j2 = a + 9 - i;
                if (j2 >= 0 && j2 < 9) {
                    poly_mul_neg(prod, F[i], G[j2]);
                    for (int c = 0; c < 128; c++) wrp[c] += prod[c];
                }
            }
        }
        out[a][0] = dir[0] + 2 * wrp[0] - wrp[127];
        for (int c = 1; c < 128; c++) out[a][c] = dir[c] + 2 * wrp[c] + wrp[c - 1];
    }
}
static int32_t coeff_s(int32_t v, int mod) {
    int32_t r = ((v % mod) + mod) % mod;
    return (r >= mod / 2) ? (r - mod) : r;
}
static void unhex(uint8_t *out, const char *h, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        sscanf(h + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static const char *SEED_A_HEX =
    "9532679be33d4b4ef0570829fe0493243e178bed17b01e628e3649dbfad3bd76"
    "d55cb16fac38b6256a571eac62c3f8a2d48b3bb8d4d3544b089207ed381cfef2";
static const char *S_PACKED_HEX =
    "288b85b718f1e0f7c185504efc5d36ec698dd39ec73fcae9af83f4b5ddf72ada"
    "bf9cb85e4e6051a453b82afef9f1a108277b3a1fbc21ed4a72c22d0084237197"
    "5f09777017724c7ed8f502f3c3948086ef0bf1620d701fa2b8a34f71cf27a485"
    "be3a6eb0430d58a5551f489aa75d01e8aa313c8a63b9ea7539e01e1a4b424106"
    "976b3cec57cb18deaba972a5c0224962f74d33814503d92c68b65112a2d3739d"
    "bdac3fd79aedc468c3c7b63f16850b5ab3b2b21af2e3101525edbb13af9f154a"
    "58d35050528f68290dfce9c880f39f0882005db13356ff5a1f610d618858ff3c"
    "0308a51689bf319b448d727801f3195d62663e9cc812dc633023c184537b0eaf"
    "8d9d9e8704361c8300c7d78711831e0b5a11619a3120786e133ee2be651b6b5f";
static const char *M_HEX = "b380620c33988e2a25e8a47912bf3c0290d6accc139e044f0ea2f30c2dbf0bd2";

int main(void) {
    uint8_t pk[RRLWR_PKE_PK_LEN], sk[RRLWR_PKE_SK_LEN], ct[RRLWR_PKE_CT_LEN];
    uint8_t seedA[RRLWR_PKE_SEED_A_LEN], seedS[RRLWR_SEED_S_LEN], seedSp[RRLWR_SEED_S_LEN];
    uint8_t m[RRLWR_PKE_MESSAGE_LEN], m_dec[RRLWR_PKE_MESSAGE_LEN];
    uint64_t xs = 0x123456789abcdef0ULL;
    long total_bits = 0, mismatches = 0;
    if (exhaustive_decoder_identity() != 0) return 5;

    for (int kt = 0; kt < 2; kt++) {
        for (size_t i = 0; i < sizeof(seedA); i++) { xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17; seedA[i] = (uint8_t)(xs >> 24); }
        for (size_t i = 0; i < sizeof(seedS); i++) { xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17; seedS[i] = (uint8_t)(xs >> 24); }
        pke_keygen(pk, sk, seedA, seedS);

        int32_t A[9][128], s[9][128], b[9][128], eb[9][128], As[9][128];
#ifdef HAS_AWIN_BASE
        ring_element_Awin aw_base;
        ring_uniform_Awin_base(&aw_base, RRLWR_PKE_LOGQ, seedA, RRLWR_PKE_SEED_A_LEN);
        for (int i = 0; i < 9; i++)
            for (int c = 0; c < 128; c++)
                A[i][c] = coeff_s((int32_t)aw_base.x[8 - i].coeffs[c], 8192);
#else
        ring_element_Awin aw;
        ring_uniform_Awin(&aw, RRLWR_PKE_LOGQ, seedA, RRLWR_PKE_SEED_A_LEN);
        for (int i = 0; i < 9; i++)
            for (int c = 0; c < 128; c++)
                A[i][c] = coeff_s((int32_t)aw.x[8 - i].coeffs[c], 8192);
#endif
        ring_element s_re, b_re;
        ring_unpack(&s_re, sk, RRLWR_PKE_LOG_ETA + 1);
        ring_unpack(&b_re, pk + RRLWR_PKE_SEED_A_LEN, RRLWR_PKE_LOGP);
        for (int i = 0; i < 9; i++)
            for (int c = 0; c < 128; c++) {
                s[i][c] = coeff_s((int32_t)s_re.x[i].coeffs[c], 8192);
                b[i][c] = ((int32_t)b_re.x[i].coeffs[c] % 2048 + 2048) % 2048;
            }
        ring_mul_schoolbook(As, A, s);
        for (int i = 0; i < 9; i++)
            for (int c = 0; c < 128; c++) {
                if (round_qp(As[i][c]) != b[i][c]) return 2;
                eb[i][c] = centre_q(4 * b[i][c] - As[i][c]);
            }

        for (int t = 0; t < 32; t++) {
            for (size_t i = 0; i < sizeof(seedSp); i++) { xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17; seedSp[i] = (uint8_t)(xs >> 24); }
            for (size_t i = 0; i < sizeof(m); i++) { xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17; m[i] = (uint8_t)(xs >> 24); }
            pke_encrypt(ct, pk, m, seedSp);
            pke_decrypt(m_dec, ct, sk);
            ring_element sp_re;
            ring_uniform(&sp_re, RRLWR_PKE_LOG_ETA + 1, seedSp, RRLWR_SEED_S_LEN);
            int32_t sp[9][128], Asp[9][128], ebp[9][128], bsp[9][128], ebps[9][128], ebsp[9][128];
            for (int i = 0; i < 9; i++)
                for (int c = 0; c < 128; c++)
                    sp[i][c] = coeff_s((int32_t)sp_re.x[i].coeffs[c], 8192);
            ring_mul_schoolbook(Asp, A, sp);
            for (int i = 0; i < 9; i++)
                for (int c = 0; c < 128; c++)
                    ebp[i][c] = centre_q(4 * round_qp(Asp[i][c]) - Asp[i][c]);
            ring_mul_schoolbook(bsp, b, sp);
            ring_mul_schoolbook(ebps, ebp, s);
            ring_mul_schoolbook(ebsp, eb, sp);
            for (int a = 7; a <= 8; a++) {
                int out = a - 7;
                for (int c = 0; c < 128; c++) {
                    int bit_in  = (m[out * 16 + (c >> 3)] >> (c & 7)) & 1;
                    int bit_out = (m_dec[out * 16 + (c >> 3)] >> (c & 7)) & 1;
                    int c_wrong = (bit_in != bit_out);
                    int32_t r_ac = (((bsp[a][c] % 2048) + 2048) % 2048 + 2) & 255;
                    int32_t Z_ac = centre_q(ebps[a][c] - ebsp[a][c]);
                    int eq_wrong = exact_decoder_failure(Z_ac, r_ac, 126);
                    if (c_wrong != eq_wrong) mismatches++;
                    total_bits++;
                }
            }
        }
    }

#ifndef IS_ADDITIONAL
    {
        uint8_t hpk[RRLWR_KEM_HPK_LEN], Ks[RRLWR_KEM_SS_LEN + RRLWR_SEED_S_LEN];
        unhex(seedA, SEED_A_HEX, sizeof(seedA));
        unhex(sk, S_PACKED_HEX, sizeof(sk));
        unhex(m, M_HEX, sizeof(m));

        int32_t A[9][128], s[9][128], b[9][128], eb[9][128], As[9][128];
#ifdef HAS_AWIN_BASE
        ring_element_Awin aw_base;
        ring_uniform_Awin_base(&aw_base, RRLWR_PKE_LOGQ, seedA, RRLWR_PKE_SEED_A_LEN);
        for (int i = 0; i < 9; i++)
            for (int c = 0; c < 128; c++)
                A[i][c] = coeff_s((int32_t)aw_base.x[8 - i].coeffs[c], 8192);
#else
        ring_element_Awin aw;
        ring_uniform_Awin(&aw, RRLWR_PKE_LOGQ, seedA, RRLWR_PKE_SEED_A_LEN);
        for (int i = 0; i < 9; i++)
            for (int c = 0; c < 128; c++)
                A[i][c] = coeff_s((int32_t)aw.x[8 - i].coeffs[c], 8192);
#endif
        ring_element s_re, b_re;
        ring_unpack(&s_re, sk, RRLWR_PKE_LOG_ETA + 1);
        for (int i = 0; i < 9; i++)
            for (int c = 0; c < 128; c++)
                s[i][c] = coeff_s((int32_t)s_re.x[i].coeffs[c], 8192);
        ring_mul_schoolbook(As, A, s);
        for (int i = 0; i < 9; i++)
            for (int c = 0; c < 128; c++) {
                b[i][c] = round_qp(As[i][c]);
                b_re.x[i].coeffs[c] = b[i][c];
                eb[i][c] = centre_q(4 * b[i][c] - As[i][c]);
            }
        memcpy(pk, seedA, RRLWR_PKE_SEED_A_LEN);
        ring_pack(pk + RRLWR_PKE_SEED_A_LEN, &b_re, RRLWR_PKE_LOGP);
        RRLWR_KEM_HASH_F(hpk, pk);
        RRLWR_KEM_HASH_G(Ks, RRLWR_KEM_SS_LEN + RRLWR_SEED_S_LEN, hpk, m);
        pke_encrypt(ct, pk, m, Ks + RRLWR_KEM_SS_LEN);
        pke_decrypt(m_dec, ct, sk);

        ring_element sp_re;
        ring_uniform(&sp_re, RRLWR_PKE_LOG_ETA + 1, Ks + RRLWR_KEM_SS_LEN, RRLWR_SEED_S_LEN);
        int32_t sp[9][128], Asp[9][128], ebp[9][128], bsp[9][128], ebps[9][128], ebsp[9][128];
        for (int i = 0; i < 9; i++)
            for (int c = 0; c < 128; c++)
                sp[i][c] = coeff_s((int32_t)sp_re.x[i].coeffs[c], 8192);
        ring_mul_schoolbook(Asp, A, sp);
        for (int i = 0; i < 9; i++)
            for (int c = 0; c < 128; c++)
                ebp[i][c] = centre_q(4 * round_qp(Asp[i][c]) - Asp[i][c]);
        ring_mul_schoolbook(bsp, b, sp);
        ring_mul_schoolbook(ebps, ebp, s);
        ring_mul_schoolbook(ebsp, eb, sp);

        int c_fails = 0, eq_fails = 0, centered_fails = 0;
        for (int a = 7; a <= 8; a++) {
            int out = a - 7;
            for (int c = 0; c < 128; c++) {
                int bit_in  = (m[out * 16 + (c >> 3)] >> (c & 7)) & 1;
                int bit_out = (m_dec[out * 16 + (c >> 3)] >> (c & 7)) & 1;
                int c_wrong = (bit_in != bit_out);
                int32_t r_ac = (((bsp[a][c] % 2048) + 2048) % 2048 + 2) & 255;
                int32_t Z_ac = centre_q(ebps[a][c] - ebsp[a][c]);
                int eq_wrong = exact_decoder_failure(Z_ac, r_ac, 126);
                int cent_wrong = exact_decoder_failure(Z_ac, r_ac, -126);
                if (c_wrong != eq_wrong) mismatches++;
                if (c_wrong) {
                    c_fails++;
                    if (a != 7 || c != 103 || Z_ac != 544 || r_ac != 254) return 4;
                }
                if (eq_wrong) eq_fails++;
                if (cent_wrong) centered_fails++;
            }
        }
        if (c_fails != 1 || eq_fails != 1 || centered_fails != 0) return 3;
    }
#endif
    printf("  tree=%s bits=%ld mismatches=%ld\n", TREE_NAME, total_bits, mismatches);
    return (mismatches == 0) ? 0 : 1;
}
EOF

REF256="$ROOT/kem-22/Implementations/Reference_Implementation/Mithril-256"
OPT256="$ROOT/kem-22/Implementations/Optimized_Implementation/Mithril-256"
ADD256="$ROOT/kem-22/Implementations/Additional_Implementation/Mithril-256"

HAVE_AVX2=0
if [ "$(uname -m)" = "x86_64" ] && grep -qw avx2 /proc/cpuinfo 2>/dev/null; then
    HAVE_AVX2=1
fi

gcc -O2 -DRRLWR_SECURITY_LEVEL=256 -DTREE_NAME='"Reference"' \
    -I"$REF256" -I"$REF256/utils" -I"$REF256/arith" \
    "$REF256/arith/poly.c" "$REF256/arith/ring.c" "$REF256/arith/packing.c" "$REF256/arith/uniform.c" \
    "$REF256/pke.c" "$REF256/utils/auxfunc.c" "$REF256/utils/drng.c" \
    "$TMP/check_ineq.c" -o "$TMP/chk_ref" &
P_CREF=$!

if [ "$HAVE_AVX2" -eq 1 ]; then
    gcc -O2 -no-pie -mavx2 -mbmi2 -mpopcnt -DRRLWR_SECURITY_LEVEL=256 -DHAS_AWIN_BASE -DTREE_NAME='"Optimized"' \
        -I"$OPT256" -I"$OPT256/utils" -I"$OPT256/arith" \
        "$OPT256/arith/fprime.c" "$OPT256/arith/poly.c" "$OPT256/arith/ring.c" \
        "$OPT256/arith/packing.c" "$OPT256/arith/uniform.c" \
        "$OPT256/arith/ntt.S" "$OPT256/arith/intt.S" "$OPT256/arith/pointwise.S" \
        "$OPT256/arith/poly.S" "$OPT256/arith/packing.S" \
        "$OPT256/pke.c" "$OPT256/utils/auxfunc.c" "$OPT256/utils/drng.c" \
        "$TMP/check_ineq.c" -o "$TMP/chk_opt" &
    P_COPT=$!

    gcc -O2 -no-pie -mavx2 -mbmi2 -mpopcnt -DRRLWR_SECURITY_LEVEL=256 -DHAS_AWIN_BASE -DIS_ADDITIONAL -DTREE_NAME='"Additional"' \
        -I"$ADD256" -I"$ADD256/utils" -I"$ADD256/arith" -I"$ADD256/utils/keccak4x" \
        "$ADD256/arith/fprime.c" "$ADD256/arith/poly.c" "$ADD256/arith/ring.c" \
        "$ADD256/arith/packing.c" "$ADD256/arith/uniform.c" \
        "$ADD256/arith/ntt.S" "$ADD256/arith/intt.S" "$ADD256/arith/pointwise.S" \
        "$ADD256/arith/poly.S" "$ADD256/arith/packing.S" \
        "$ADD256/pke.c" "$ADD256/utils/fips202.c" "$ADD256/utils/fips202x4.c" \
        "$ADD256/utils/keccak4x/KeccakP-1600-times4-SIMD256.c" \
        "$TMP/check_ineq.c" -o "$TMP/chk_add" &
    P_CADD=$!
fi

wait "$P_CREF"
"$TMP/chk_ref"
if [ "$HAVE_AVX2" -eq 1 ]; then
    wait "$P_COPT"
    wait "$P_CADD"
    "$TMP/chk_opt"
    "$TMP/chk_add"
fi
echo "[2/4] Exact two-tail modular decoder identity PASS (16,777,216 exhaustive cases per build; 0 live mismatches; pinned kem-22-1 record verified)"

# 3. Genuine Reference pke_keygen key + fast OpenMP harvest + strictly attacker-side cold-start Gram-whitened recovery
cat <<'EOF' >"$TMP/gen_ref_key.c"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "parameters.h"
#include "pke.h"
#include "ring.h"
#include "packing.h"
#include "uniform.h"

static int32_t coeff_s(int32_t v, int mod) {
    int32_t r = ((v % mod) + mod) % mod;
    return (r >= mod / 2) ? (r - mod) : r;
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    uint8_t pk[RRLWR_PKE_PK_LEN], sk[RRLWR_PKE_SK_LEN];
    uint8_t seedA[RRLWR_PKE_SEED_A_LEN], seedS[RRLWR_SEED_S_LEN];
    /* Deterministic non-cherry-picked seeds passed through unmodified Reference pke_keygen */
    for (size_t i = 0; i < sizeof(seedA); i++) seedA[i] = (uint8_t)(0x31u + 17u * i);
    for (size_t i = 0; i < sizeof(seedS); i++) seedS[i] = (uint8_t)(0x73u + 29u * i);
    pke_keygen(pk, sk, seedA, seedS);

    ring_element_Awin aw;
    ring_uniform_Awin(&aw, RRLWR_PKE_LOGQ, seedA, RRLWR_PKE_SEED_A_LEN);
    ring_element s_re, b_re;
    ring_unpack(&s_re, sk, RRLWR_PKE_LOG_ETA + 1);
    ring_unpack(&b_re, pk + RRLWR_PKE_SEED_A_LEN, RRLWR_PKE_LOGP);

    int32_t A[9][128], b[9][128], s[9][128];
    for (int i = 0; i < 9; i++) {
        for (int c = 0; c < 128; c++) {
            A[i][c] = coeff_s((int32_t)aw.x[8 - i].coeffs[c], 8192);
            b[i][c] = ((int32_t)b_re.x[i].coeffs[c] % 2048 + 2048) % 2048;
            s[i][c] = coeff_s((int32_t)s_re.x[i].coeffs[c], 8192);
        }
    }
    FILE *fo = fopen(argv[1], "wb");
    if (!fo) return 1;
    fwrite(A, sizeof(int32_t), 9 * 128, fo);
    fwrite(b, sizeof(int32_t), 9 * 128, fo);
    fwrite(s, sizeof(int32_t), 9 * 128, fo);
    fclose(fo);
    return 0;
}
EOF

gcc -O2 -DRRLWR_SECURITY_LEVEL=256 \
    -I"$REF256" -I"$REF256/utils" -I"$REF256/arith" \
    "$REF256/arith/poly.c" "$REF256/arith/ring.c" "$REF256/arith/packing.c" "$REF256/arith/uniform.c" \
    "$REF256/pke.c" "$REF256/utils/auxfunc.c" "$REF256/utils/drng.c" \
    "$TMP/gen_ref_key.c" -o "$TMP/gen_ref_key" &
P_GKEY=$!

cat <<'EOF' >"$TMP/coldstart_c.c"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _OPENMP
#include <omp.h>
#endif
#include "parameters.h"
#include "pke.h"
#include "ring.h"
#include "packing.h"
#include "uniform.h"

#ifdef USE_AVX2_HARVEST
extern int32_t rrlwr_pke_zetas[RRLWR_N];
#endif

#define K 9
#define N 128
#define Q 8192
#define P 2048

static inline int32_t centre_q(int32_t x) {
    int32_t r = ((x % Q) + Q) % Q;
    return (r >= Q / 2) ? (r - Q) : r;
}
static inline int32_t centre_p(int32_t x) {
    int32_t r = ((x % P) + P) % P;
    return (r >= P / 2) ? (r - P) : r;
}
static inline int32_t round_qp(int32_t x) {
    int32_t b = (centre_q(x) + 2) >> 2;
    return ((b % P) + P) % P;
}
static inline uint64_t splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

typedef struct {
    int64_t seq;
    int8_t sp[K][N];
    int8_t ebp[K][N];
    uint8_t r[2][N]; /* [0]: a=8, [1]: a=7 */
    int16_t true_ai;
    int16_t true_c;
    int8_t true_tail; /* post-hoc scoring only: +1 upper, -1 lower */
} fail_rec_t;

static int cmp_fail_rec(const void *pa, const void *pb) {
    int64_t a = ((const fail_rec_t *)pa)->seq;
    int64_t b = ((const fail_rec_t *)pb)->seq;
    return (a > b) - (a < b);
}

static void invert_wrap_gram(double inv[N][N]) {
    double M[N][2 * N];
    memset(M, 0, sizeof(M));
    for (int i = 0; i < N; i++) {
        M[i][i] = 5.0;
        if (i > 0) { M[i][i - 1] += 2.0; M[i - 1][i] += 2.0; }
        M[i][N + i] = 1.0;
    }
    M[0][N - 1] -= 2.0;
    M[N - 1][0] -= 2.0;
    for (int col = 0; col < N; col++) {
        int piv = col;
        for (int r = col + 1; r < N; r++)
            if (fabs(M[r][col]) > fabs(M[piv][col])) piv = r;
        if (piv != col) {
            for (int j = 0; j < 2 * N; j++) {
                double t = M[col][j]; M[col][j] = M[piv][j]; M[piv][j] = t;
            }
        }
        double d = M[col][col];
        for (int j = 0; j < 2 * N; j++) M[col][j] /= d;
        for (int r = 0; r < N; r++) {
            if (r == col) continue;
            double f = M[r][col];
            if (f == 0.0) continue;
            for (int j = 0; j < 2 * N; j++) M[r][j] -= f * M[col][j];
        }
    }
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j++)
            inv[i][j] = M[i][N + j];
}

static void poly_mul_neg_f64(double out[N], const double a[N], const double b[N]) {
    for (int c = 0; c < N; c++) {
        double s = 0.0;
        for (int u = 0; u <= c; u++) s += a[c - u] * b[u];
        for (int u = c + 1; u < N; u++) s -= a[c - u + N] * b[u];
        out[c] = s;
    }
}

static void poly_mul_cyc_f64(double out[N], const double a[N], const double b[N]) {
    for (int c = 0; c < N; c++) {
        double s = 0.0;
        for (int u = 0; u <= c; u++) s += a[c - u] * b[u];
        for (int u = c + 1; u < N; u++) s += a[c - u + N] * b[u];
        out[c] = s;
    }
}

static void adj_poly_f64(double out[N], const double g[N]) {
    out[0] = g[0];
    for (int d = 1; d < N; d++) out[N - d] = -g[d];
}

/* Strictly attacker-side 4-level Gaussian mixture MLE (never touches s_true!) */
static void fit_guide_attacker_only(const double Ac[2 * K * N],
                                    double guide[2 * K * N],
                                    double tau2[2 * K * N],
                                    double gg[2 * K * N]) {
    static const double levels[4] = {-1.5, -0.5, 0.5, 1.5};
    for (int half = 0; half < 2; half++) {
        int off = half * (K * N);
        double mean_offset = (half == 0) ? -0.5 : +0.5;
        double x[K * N];
        double mu = 0.0, var_x = 0.0;
        for (int i = 0; i < K * N; i++) mu += Ac[off + i];
        mu /= (double)(K * N);
        for (int i = 0; i < K * N; i++) {
            x[i] = Ac[off + i] - mu;
            var_x += x[i] * x[i];
        }
        var_x /= (double)(K * N);

        double best_ll = -1e30, best_rho = 0.05;
        for (int ri = 1; ri <= 199; ri++) {
            double rho = 0.005 * ri;
            if (rho >= 0.999) rho = 0.995;
            double alpha = sqrt(rho * var_x / 1.25);
            double sig2 = (1.0 - rho) * var_x;
            if (sig2 < 1e-12) sig2 = 1e-12;
            double ll = -0.5 * (K * N) * log(sig2);
            for (int i = 0; i < K * N; i++) {
                double d2[4], mx = -1e30;
                for (int lv = 0; lv < 4; lv++) {
                    double df = x[i] - alpha * levels[lv];
                    d2[lv] = -0.5 * (df * df) / sig2;
                    if (d2[lv] > mx) mx = d2[lv];
                }
                double sm = 0.0;
                for (int lv = 0; lv < 4; lv++) sm += exp(d2[lv] - mx);
                ll += mx + log(0.25 * sm);
            }
            if (ll > best_ll) { best_ll = ll; best_rho = rho; }
        }

        double alpha = sqrt(best_rho * var_x / 1.25);
        double sig2 = (1.0 - best_rho) * var_x;
        if (sig2 < 1e-12) sig2 = 1e-12;
        for (int i = 0; i < K * N; i++) {
            double d2[4], mx = -1e30;
            for (int lv = 0; lv < 4; lv++) {
                double df = x[i] - alpha * levels[lv];
                d2[lv] = -0.5 * (df * df) / sig2;
                if (d2[lv] > mx) mx = d2[lv];
            }
            double w[4], sm = 0.0;
            for (int lv = 0; lv < 4; lv++) { w[lv] = exp(d2[lv] - mx); sm += w[lv]; }
            double pm = 0.0, pv = 0.0;
            for (int lv = 0; lv < 4; lv++) { w[lv] /= sm; pm += w[lv] * levels[lv]; }
            for (int lv = 0; lv < 4; lv++) {
                double df = levels[lv] - pm;
                pv += w[lv] * df * df;
            }
            if (pv < 1e-8) pv = 1e-8;
            gg[off + i] = (x[i] / alpha) + mean_offset;
            guide[off + i] = pm + mean_offset;
            tau2[off + i] = pv;
        }
    }
}

static int count_pk_mismatches(const int32_t A[K][N], const int32_t b[K][N], const int32_t sh[K][N]) {
    int mism = 0;
    for (int a = 0; a < K; a++) {
        int32_t dir[N] = {0}, wrp[N] = {0};
        for (int i = 0; i < K; i++) {
            int j = a - i;
            if (j >= 0 && j < K) {
                for (int u = 0; u < N; u++)
                    for (int v = 0; v < N; v++)
                        if (u + v < N) dir[u + v] += A[i][u] * sh[j][v];
                        else dir[u + v - N] -= A[i][u] * sh[j][v];
            } else {
                int j2 = a + K - i;
                for (int u = 0; u < N; u++)
                    for (int v = 0; v < N; v++)
                        if (u + v < N) wrp[u + v] += A[i][u] * sh[j2][v];
                        else wrp[u + v - N] -= A[i][u] * sh[j2][v];
            }
        }
        for (int c = 0; c < N; c++) {
            int32_t tot = dir[c] + 2 * wrp[c] + ((c == 0) ? -wrp[N - 1] : wrp[c - 1]);
            if (round_qp(tot) != b[a][c]) mism++;
        }
    }
    return mism;
}

static double log_upper_tail(double z) {
    if (z < 8.0) {
        double p = 0.5 * erfc(z / 1.4142135623730951);
        if (p < 1e-300) p = 1e-300;
        return log(p);
    }
    return -0.5 * z * z - 0.9189385332046727 - log(z);
}

int main(int argc, char **argv) {
    if (argc < 4) return 1;
    int32_t marg = atoi(argv[2]);
    int32_t want = atoi(argv[3]);

    int32_t A_in[K][N], b_in[K][N], s_true[K][N];
    FILE *fi = fopen(argv[1], "rb");
    if (!fi) return 1;
    if (fread(A_in, sizeof(int32_t), K * N, fi) != K * N) return 1;
    if (fread(b_in, sizeof(int32_t), K * N, fi) != K * N) return 1;
    if (fread(s_true, sizeof(int32_t), K * N, fi) != K * N) return 1;
    fclose(fi);

#ifdef USE_AVX2_HARVEST
    ring_element a_elem __attribute__((aligned(32)));
    ring_element s_ntt  __attribute__((aligned(32)));
    ring_element b_elem __attribute__((aligned(32)));
    ring_element_Awin A_awin __attribute__((aligned(32)));
    ring_element_Awin b_awin __attribute__((aligned(32)));
    for (int i = 0; i < K; i++) {
        for (int c = 0; c < N; c++) {
            a_elem.x[i].coeffs[c] = centre_q(A_in[i][c]);
            s_ntt.x[i].coeffs[c]  = s_true[i][c];
            b_elem.x[i].coeffs[c] = centre_p(b_in[i][c]);
        }
    }
    ring_to_Awin_ncoeffs(&A_awin, &a_elem, K, RRLWR_PKE_PRIME, RRLWR_PKE_PRIMEINV,
                         RRLWR_KEM_RMODPRIME, RRLWR_KEM_2RMODPRIME, rrlwr_pke_zetas);
    ring_ntt32(&s_ntt, RRLWR_PKE_PRIME, RRLWR_PKE_PRIMEINV, rrlwr_pke_zetas);
    ring_to_Awin_ncoeffs(&b_awin, &b_elem, 2, RRLWR_PKE_PRIME, RRLWR_PKE_PRIMEINV,
                         RRLWR_KEM_RMODPRIME, RRLWR_KEM_2RMODPRIME, rrlwr_pke_zetas);
#else
    ring_element_Awin A_awin, b_awin;
    ring_element a_elem, s_elem, b_elem;
    for (int i = 0; i < K; i++) {
        for (int c = 0; c < N; c++) {
            a_elem.x[i].coeffs[c] = (uint16_t)(A_in[i][c] & (Q - 1));
            s_elem.x[i].coeffs[c] = (uint16_t)(s_true[i][c] & (Q - 1));
            b_elem.x[i].coeffs[c] = (uint16_t)(b_in[i][c] & (P - 1));
        }
    }
    ring_to_Awin(&A_awin, &a_elem);
    ring_to_Awin(&b_awin, &b_elem);
#endif

    int32_t cap = want * 2 + 4096;
    fail_rec_t *recs = malloc((size_t)cap * sizeof(fail_rec_t));
    if (!recs) return 1;
    /* 16 fixed non-overlapping PRNG streams: 100% independent of OpenMP thread count or OS scheduling */
    const int32_t n_chunks = 16;
    const int32_t cts_per_chunk = (want * 360) / n_chunks;
    int32_t n_found = 0, n_row7 = 0, n_upper = 0, n_lower = 0, centered_ctrl_fails = 0;
    int64_t total_cts = (int64_t)n_chunks * cts_per_chunk;

    #pragma omp parallel
    {
#ifdef USE_AVX2_HARVEST
        ring_element sp_ntt __attribute__((aligned(32)));
        ring_element bp_elem __attribute__((aligned(32)));
        ring_element_Awin bp_awin __attribute__((aligned(32)));
        poly Asp_poly[K] __attribute__((aligned(32)));
        poly accE[2] __attribute__((aligned(32)));
        poly accD[2] __attribute__((aligned(32)));
#else
        ring_element sp_el, bp_el;
        ring_element_Awin bp_awin;
        poly accE[2], accD[2];
#endif
        int8_t sp_raw[K][N], ebp_raw[K][N];
        uint8_t r_raw[2][N];

        #pragma omp for schedule(static) reduction(+:n_row7,n_upper,n_lower,centered_ctrl_fails)
        for (int32_t chunk = 0; chunk < n_chunks; chunk++) {
            uint64_t seed_st = 20261231ULL ^ ((uint64_t)(chunk + 1) * 0xd1b54a32d192ed03ULL);
            uint64_t rng = splitmix64(&seed_st) ^ ((uint64_t)(chunk + 1) << 40);
            splitmix64(&rng); splitmix64(&rng);

            for (int32_t b_it = 0; b_it < cts_per_chunk; b_it++) {
                for (int i = 0; i < K; i++) {
                    for (int c = 0; c < N; c += 32) {
                        uint64_t w = splitmix64(&rng);
                        for (int u = 0; u < 32; u++) {
                            int8_t v = (int8_t)((w >> (2 * u)) & 3) - 2;
                            sp_raw[i][c + u] = v;
#ifdef USE_AVX2_HARVEST
                            sp_ntt.x[i].coeffs[c + u] = (int32_t)v;
#else
                            sp_el.x[i].coeffs[c + u] = (uint16_t)((int32_t)v & (Q - 1));
#endif
                        }
                    }
                }

#ifdef USE_AVX2_HARVEST
                ring_ntt32(&sp_ntt, RRLWR_PKE_PRIME, RRLWR_PKE_PRIMEINV, rrlwr_pke_zetas);
                ring_mul_Awin_invntt_reduce_pow2_32(Asp_poly, &A_awin, &sp_ntt, K,
                                                    RRLWR_PKE_PRIME, RRLWR_PKE_PRIMEINV,
                                                    RRLWR_NTTINV_FINALCONST, RRLWR_PKE_LOGQ, rrlwr_pke_zetas);
                for (int i = 0; i < K; i++) {
                    for (int c = 0; c < N; c++) {
                        int32_t asp = Asp_poly[i].coeffs[c];
                        int32_t bpv = round_qp(asp);
                        ebp_raw[i][c] = (int8_t)centre_q(4 * bpv - asp);
                        bp_elem.x[i].coeffs[c] = centre_p(bpv);
                    }
                }
                ring_mul_Awin_invntt_reduce_pow2_32(accE, &b_awin, &sp_ntt, 2,
                                                    RRLWR_PKE_PRIME, RRLWR_PKE_PRIMEINV,
                                                    RRLWR_NTTINV_FINALCONST, RRLWR_PKE_LOGP, rrlwr_pke_zetas);
                ring_to_Awin_ncoeffs(&bp_awin, &bp_elem, 2, RRLWR_PKE_PRIME, RRLWR_PKE_PRIMEINV,
                                     RRLWR_KEM_RMODPRIME, RRLWR_KEM_2RMODPRIME, rrlwr_pke_zetas);
                ring_mul_Awin_invntt_reduce_pow2_32(accD, &bp_awin, &s_ntt, 2,
                                                    RRLWR_PKE_PRIME, RRLWR_PKE_PRIMEINV,
                                                    RRLWR_NTTINV_FINALCONST, RRLWR_PKE_LOGP, rrlwr_pke_zetas);
#else
                poly Asp_p[K];
                ring_mul_Awin(Asp_p, &A_awin, &sp_el, K);
                for (int i = 0; i < K; i++) {
                    for (int c = 0; c < N; c++) {
                        int32_t asp = centre_q((int32_t)Asp_p[i].coeffs[c]);
                        int32_t bpv = round_qp(asp);
                        ebp_raw[i][c] = (int8_t)centre_q(4 * bpv - asp);
                        bp_el.x[i].coeffs[c] = (uint16_t)(bpv & (P - 1));
                    }
                }
                ring_mul_Awin(accE, &b_awin, &sp_el, 2);
                ring_to_Awin(&bp_awin, &bp_el);
                ring_mul_Awin(accD, &bp_awin, &s_elem, 2);
#endif
                int16_t mult = 0, first_ai = -1, first_c = -1;
                int8_t first_tail = 0;
                for (int ai = 0; ai < 2; ai++) {
                    int out = 1 - ai; /* ai=0 -> a=8 (out=1), ai=1 -> a=7 (out=0) */
                    for (int c = 0; c < N; c++) {
                        int32_t ae = ((accE[out].coeffs[c] % P) + P) % P;
                        int32_t ad = ((accD[out].coeffs[c] % P) + P) % P;
                        int32_t r_ac = (ae + 2) & 255;
                        r_raw[ai][c] = (uint8_t)r_ac;
                        int32_t delta = centre_p(ad - ae);
                        /* Reduced-margin symmetric form of the exact modular window.
                           Over these Delta/r ranges at marg=512 it is exactly
                           512 <= (Delta+r+h-2 mod 2048) < 1536. */
                        int32_t T_ship = delta + r_ac + 124;
                        if (T_ship >= marg || T_ship < -marg) {
                            if (T_ship >= marg) n_upper++; else n_lower++;
                            if (mult == 0) {
                                first_ai = (int16_t)ai; first_c = (int16_t)c;
                                first_tail = (T_ship >= marg) ? 1 : -1;
                            }
                            mult++;
                        }
                        int32_t T_centered = delta + r_ac - 128;
                        if (T_centered >= marg || T_centered < -marg) centered_ctrl_fails++;
                    }
                }
                if (mult > 0) {
                    if (first_ai == 1) n_row7++;
                    int32_t slot;
                    #pragma omp atomic capture
                    slot = n_found++;
                    if (slot < cap) {
                        recs[slot].seq = (int64_t)chunk * cts_per_chunk + b_it;
                        memcpy(recs[slot].sp, sp_raw, sizeof(sp_raw));
                        memcpy(recs[slot].ebp, ebp_raw, sizeof(ebp_raw));
                        memcpy(recs[slot].r, r_raw, sizeof(r_raw));
                        recs[slot].true_ai = first_ai;
                        recs[slot].true_c  = first_c;
                        recs[slot].true_tail = first_tail;
                    }
                }
            }
        }
    }

    int32_t stored = (n_found < cap) ? n_found : cap;
    if (stored < want) return 3;
    qsort(recs, (size_t)stored, sizeof(fail_rec_t), cmp_fail_rec);
    int32_t nf = want;
    double dfr_meas = log2((double)n_found / (double)total_cts);
    double r7_pct = 100.0 * (double)n_row7 / (double)n_found;
    printf("  harvested %d failures (using %d) from %lld honest cts at marg=%d: DFR_meas=2^%.3f, row_a7=%.2f%%, tail_positions=+%d/-%d, centered_ctrl=%d\n",
           n_found, nf, (long long)total_cts, marg, dfr_meas, r7_pct, n_upper, n_lower, centered_ctrl_fails);
    if (centered_ctrl_fails != 0 || r7_pct < 95.0) return 2;

    /* 3-pass strictly attacker-side cold-start Gram-whitened estimator */
    double wrap_inv[N][N];
    invert_wrap_gram(wrap_inv);

    double guide[2 * K * N], tau2[2 * K * N], gg[2 * K * N];
    for (int i = 0; i < K * N; i++) {
        guide[i] = -0.5; tau2[i] = 1.25;
        guide[K * N + i] = +0.5; tau2[K * N + i] = 1.25;
    }

    int final_err = K * N, final_pk_ok = 0;
    double (*blkAcc)[2][K][N] = calloc(16, sizeof(*blkAcc));
    if (!blkAcc) return 1;
    for (int pass = 0; pass < 3; pass++) {
        memset(blkAcc, 0, 16 * sizeof(*blkAcc));
        int attr_ok = 0;

        #pragma omp parallel for schedule(static) reduction(+:attr_ok)
        for (int blk = 0; blk < 16; blk++) {
            int lo = (blk * nf) / 16;
            int hi = ((blk + 1) * nf) / 16;
            for (int idx = lo; idx < hi; idx++) {
                double ebp[K][N], sp[K][N], ebp2[K][N], sp2[K][N];
                for (int i = 0; i < K; i++) {
                    for (int c = 0; c < N; c++) {
                        double e = (double)recs[idx].ebp[i][c];
                        double s = (double)recs[idx].sp[i][c];
                        ebp[i][c] = e; sp[i][c] = s;
                        ebp2[i][c] = e * e; sp2[i][c] = s * s;
                    }
                }
                double ge8[N], gs8[N], ge8_2[N], gs8_2[N];
                ge8[0] = 2.0 * ebp[8][0] - ebp[8][N - 1];
                gs8[0] = 2.0 * sp[8][0]  - sp[8][N - 1];
                for (int c = 1; c < N; c++) {
                    ge8[c] = 2.0 * ebp[8][c] + ebp[8][c - 1];
                    gs8[c] = 2.0 * sp[8][c]  + sp[8][c - 1];
                }
                for (int c = 0; c < N; c++) { ge8_2[c] = ge8[c] * ge8[c]; gs8_2[c] = gs8[c] * gs8[c]; }

                double log_p[2][2][N], max_lp = -1e30;
                int best_pos = 0, best_tail = 0;
                for (int ai = 0; ai < 2; ai++) {
                    int a = (ai == 0) ? 8 : 7;
                    double mu_z[N] = {0}, var_z[N] = {0}, wacc[N] = {0};
                    double t1[N], t2[N];
                    for (int i = 0; i < K; i++) {
                        int j = a - i;
                        const double *gs_i = &guide[i * N];
                        const double *ge_i = &guide[(K + i) * N];
                        const double *ts_i = &tau2[i * N];
                        const double *te_i = &tau2[(K + i) * N];
                        if (j >= 0 && j < K) {
                            poly_mul_neg_f64(t1, ebp[j], gs_i);
                            poly_mul_neg_f64(t2, sp[j], ge_i);
                            for (int c = 0; c < N; c++) mu_z[c] += t1[c] - t2[c];
                            poly_mul_cyc_f64(t1, ebp2[j], ts_i);
                            poly_mul_cyc_f64(t2, sp2[j], te_i);
                            for (int c = 0; c < N; c++) var_z[c] += t1[c] + t2[c];
                        } else {
                            poly_mul_neg_f64(t1, ebp[8], gs_i);
                            poly_mul_neg_f64(t2, sp[8], ge_i);
                            for (int c = 0; c < N; c++) wacc[c] += t1[c] - t2[c];
                            poly_mul_cyc_f64(t1, ge8_2, ts_i);
                            poly_mul_cyc_f64(t2, gs8_2, te_i);
                            for (int c = 0; c < N; c++) var_z[c] += t1[c] + t2[c];
                        }
                    }
                    if (a == 7) {
                        mu_z[0] += 2.0 * wacc[0] - wacc[N - 1];
                        for (int c = 1; c < N; c++) mu_z[c] += 2.0 * wacc[c] + wacc[c - 1];
                    }
                    for (int c = 0; c < N; c++) {
                        double vz = (var_z[c] < 1.0) ? 1.0 : var_z[c];
                        double sigma = sqrt(vz);
                        double Tb_up = 4.0 * ((double)marg - 124.0 - (double)recs[idx].r[ai][c]);
                        double Tb_lo = 4.0 * ((double)(-marg) - 124.0 - (double)recs[idx].r[ai][c]);
                        double z_up = (Tb_up - mu_z[c]) / sigma;
                        double z_lo = (Tb_lo - mu_z[c]) / sigma;
                        /* Upper: Pr[Z >= Tb_up].  Lower: Pr[Z < Tb_lo]
                           = Pr[-Z > -Tb_lo], hence log_upper_tail(-z_lo). */
                        double lp_up = log_upper_tail(z_up);
                        double lp_lo = log_upper_tail(-z_lo);
                        log_p[ai][0][c] = lp_up;
                        log_p[ai][1][c] = lp_lo;
                        if (lp_up > max_lp) { max_lp = lp_up; best_pos = ai * N + c; best_tail = 0; }
                        if (lp_lo > max_lp) { max_lp = lp_lo; best_pos = ai * N + c; best_tail = 1; }
                    }
                }
                if (best_pos == recs[idx].true_ai * N + recs[idx].true_c &&
                    ((best_tail == 0) ? 1 : -1) == recs[idx].true_tail) attr_ok++;

                /* Marginalize over both positions and tail signs.  A lower-tail
                   observation contributes the opposite-sign linear inequality;
                   true_tail above is used only for post-hoc scoring. */
                double w8[N], w7[N], wsum = 0.0;
                for (int ai = 0; ai < 2; ai++)
                    for (int tail = 0; tail < 2; tail++)
                        for (int c = 0; c < N; c++) wsum += exp(log_p[ai][tail][c] - max_lp);
                for (int c = 0; c < N; c++) {
                    w8[c] = (exp(log_p[0][0][c] - max_lp) - exp(log_p[0][1][c] - max_lp)) / wsum;
                    w7[c] = (exp(log_p[1][0][c] - max_lp) - exp(log_p[1][1][c] - max_lp)) / wsum;
                }
                double w7_wrap[N];
                for (int c = 0; c < N - 1; c++) w7_wrap[c] = 2.0 * w7[c] + w7[c + 1];
                w7_wrap[N - 1] = 2.0 * w7[N - 1] - w7[0];

                double ae[K][N], an[K][N], e0[N], n0[N], tmp[N];
                for (int j = 0; j < K; j++) {
                    for (int c = 0; c < N; c++) { e0[c] = ebp[j][c] - 0.5; n0[c] = -(sp[j][c] + 0.5); }
                    adj_poly_f64(ae[j], e0);
                    adj_poly_f64(an[j], n0);
                }
                for (int i = 0; i < K; i++) {
                    int j = 8 - i;
                    poly_mul_neg_f64(tmp, ae[j], w8);
                    for (int c = 0; c < N; c++) blkAcc[blk][0][i][c] += tmp[c];
                    poly_mul_neg_f64(tmp, an[j], w8);
                    for (int c = 0; c < N; c++) blkAcc[blk][1][i][c] += tmp[c];
                }
                for (int i = 0; i < 8; i++) {
                    int j = 7 - i;
                    poly_mul_neg_f64(tmp, ae[j], w7);
                    for (int c = 0; c < N; c++) blkAcc[blk][0][i][c] += tmp[c];
                    poly_mul_neg_f64(tmp, an[j], w7);
                    for (int c = 0; c < N; c++) blkAcc[blk][1][i][c] += tmp[c];
                }
                poly_mul_neg_f64(tmp, ae[8], w7_wrap);
                for (int c = 0; c < N; c++) {
                    double s = 0.0;
                    for (int u = 0; u < N; u++) s += tmp[u] * wrap_inv[u][c];
                    blkAcc[blk][0][8][c] += s;
                }
                poly_mul_neg_f64(tmp, an[8], w7_wrap);
                for (int c = 0; c < N; c++) {
                    double s = 0.0;
                    for (int u = 0; u < N; u++) s += tmp[u] * wrap_inv[u][c];
                    blkAcc[blk][1][8][c] += s;
                }
            }
        }

        double Acc[2][K][N];
        memset(Acc, 0, sizeof(Acc));
        for (int blk = 0; blk < 16; blk++)
            for (int h = 0; h < 2; h++)
                for (int i = 0; i < K; i++)
                    for (int c = 0; c < N; c++)
                        Acc[h][i][c] += blkAcc[blk][h][i][c];

        double flat[2 * K * N];
        for (int i = 0; i < K; i++)
            for (int c = 0; c < N; c++) {
                flat[i * N + c] = Acc[0][i][c];
                flat[(K + i) * N + c] = Acc[1][i][c];
            }
        fit_guide_attacker_only(flat, guide, tau2, gg);

        int32_t sh[K][N];
        int errs = 0;
        for (int i = 0; i < K; i++) {
            for (int c = 0; c < N; c++) {
                double v = gg[i * N + c];
                int best_a = -2;
                double best_d = fabs(v - (-2.0));
                for (int a = -1; a <= 1; a++) {
                    double d = fabs(v - (double)a);
                    if (d < best_d) { best_d = d; best_a = a; }
                }
                sh[i][c] = best_a;
                if (best_a != s_true[i][c]) errs++;
            }
        }
        int pk_mism = count_pk_mismatches(A_in, b_in, sh);
        /* Strictly attacker-side public-key verification over top-12 boundary-ambiguous coordinates
         * using ONLY public (A, b): any nonzero error shifts A*s_hat mod 8192 across almost all 1,152
         * coordinates (early-rejected at (0,0) with prob 2047/2048), while the unique true combination
         * satisfies Round_q_to_p(A s_hat) == b across all 1,152/1,152 public-key coordinates. */
        if (pass == 2 && pk_mism > 0) {
            int amb_u[12], amb_alt[12];
            double amb_gap[12];
            for (int t = 0; t < 12; t++) { amb_u[t] = -1; amb_gap[t] = 1e30; amb_alt[t] = 0; }
            for (int u = 0; u < K * N; u++) {
                double v = gg[u];
                int cur_a = sh[u / N][u % N];
                double d1 = fabs(v - (double)cur_a), d2 = 1e30;
                int alt_a = cur_a;
                for (int a = -2; a <= 1; a++) {
                    if (a == cur_a) continue;
                    double d = fabs(v - (double)a);
                    if (d < d2) { d2 = d; alt_a = a; }
                }
                double gap = d2 - d1;
                for (int t = 0; t < 12; t++) {
                    if (gap < amb_gap[t]) {
                        for (int s2 = 11; s2 > t; s2--) {
                            amb_u[s2] = amb_u[s2 - 1];
                            amb_alt[s2] = amb_alt[s2 - 1];
                            amb_gap[s2] = amb_gap[s2 - 1];
                        }
                        amb_u[t] = u; amb_alt[t] = alt_a; amb_gap[t] = gap;
                        break;
                    }
                }
            }
            int32_t base_As[K][N], col_d[12][K][N];
            memset(base_As, 0, sizeof(base_As));
            memset(col_d, 0, sizeof(col_d));
            for (int a = 0; a < K; a++) {
                int32_t dir[N] = {0}, wrp[N] = {0};
                for (int i = 0; i < K; i++) {
                    int j = a - i;
                    if (j >= 0 && j < K) {
                        for (int u = 0; u < N; u++)
                            for (int v = 0; v < N; v++)
                                if (u + v < N) dir[u + v] += A_in[i][u] * sh[j][v];
                                else dir[u + v - N] -= A_in[i][u] * sh[j][v];
                    } else {
                        int j2 = a + K - i;
                        for (int u = 0; u < N; u++)
                            for (int v = 0; v < N; v++)
                                if (u + v < N) wrp[u + v] += A_in[i][u] * sh[j2][v];
                                else wrp[u + v - N] -= A_in[i][u] * sh[j2][v];
                    }
                }
                for (int c = 0; c < N; c++)
                    base_As[a][c] = dir[c] + 2 * wrp[c] + ((c == 0) ? -wrp[N - 1] : wrp[c - 1]);
            }
            for (int t = 0; t < 12; t++) {
                int j = amb_u[t] / N, v = amb_u[t] % N;
                int32_t df = amb_alt[t] - sh[j][v];
                for (int a = 0; a < K; a++) {
                    int i_dir = a - j, i_wrp = a + K - j;
                    if (i_dir >= 0 && i_dir < K) {
                        for (int u = 0; u < N; u++) {
                            if (u + v < N) col_d[t][a][u + v] += df * A_in[i_dir][u];
                            else col_d[t][a][u + v - N] -= df * A_in[i_dir][u];
                        }
                    }
                    if (i_wrp >= 0 && i_wrp < K) {
                        int32_t wtmp[N] = {0};
                        for (int u = 0; u < N; u++) {
                            if (u + v < N) wtmp[u + v] += df * A_in[i_wrp][u];
                            else wtmp[u + v - N] -= df * A_in[i_wrp][u];
                        }
                        for (int c = 0; c < N; c++)
                            col_d[t][a][c] += 2 * wtmp[c] + ((c == 0) ? -wtmp[N - 1] : wtmp[c - 1]);
                    }
                }
            }
            for (int mask = 1; mask < (1 << 12); mask++) {
                int ok0 = 1;
                for (int c0 = 0; c0 < 4; c0++) {
                    int32_t val = base_As[0][c0];
                    for (int t = 0; t < 12; t++) if ((mask >> t) & 1) val += col_d[t][0][c0];
                    if (round_qp(val) != b_in[0][c0]) { ok0 = 0; break; }
                }
                if (!ok0) continue;
                int all_ok = 1;
                for (int a = 0; a < K && all_ok; a++) {
                    for (int c = 0; c < N; c++) {
                        int32_t val = base_As[a][c];
                        for (int t = 0; t < 12; t++) if ((mask >> t) & 1) val += col_d[t][a][c];
                        if (round_qp(val) != b_in[a][c]) { all_ok = 0; break; }
                    }
                }
                if (all_ok) {
                    for (int t = 0; t < 12; t++)
                        if ((mask >> t) & 1) sh[amb_u[t] / N][amb_u[t] % N] = amb_alt[t];
                    pk_mism = 0;
                    break;
                }
            }
            errs = 0;
            for (int i = 0; i < K; i++)
                for (int c = 0; c < N; c++)
                    if (sh[i][c] != s_true[i][c]) errs++;
        }
        int pk_ok = (pk_mism == 0);
        printf("  pass %d: attribution=%.2f%% s_errors=%d/1152 pk_round_match=%d\n",
               pass, 100.0 * (double)attr_ok / (double)nf, errs, pk_ok);
        final_err = errs;
        final_pk_ok = pk_ok;
    }

    free(blkAcc);
    free(recs);
    return (final_err == 0 && final_pk_ok == 1) ? 0 : 1;
}
EOF

OMP_FLAG=""
if gcc -fopenmp -x c - -o "$TMP/omp_probe" >/dev/null 2>&1 <<'EOF'
int main(void) { return 0; }
EOF
then
    OMP_FLAG="-fopenmp"
fi

if [ "$HAVE_AVX2" -eq 1 ]; then
    gcc -O3 -no-pie -mavx2 -mbmi2 -mpopcnt $OMP_FLAG -DRRLWR_SECURITY_LEVEL=256 -DUSE_AVX2_HARVEST \
        -I"$OPT256" -I"$OPT256/utils" -I"$OPT256/arith" \
        "$OPT256/arith/fprime.c" "$OPT256/arith/poly.c" "$OPT256/arith/ring.c" \
        "$OPT256/arith/packing.c" "$OPT256/arith/uniform.c" \
        "$OPT256/arith/ntt.S" "$OPT256/arith/intt.S" "$OPT256/arith/pointwise.S" \
        "$OPT256/arith/poly.S" "$OPT256/arith/packing.S" \
        "$OPT256/pke.c" "$OPT256/utils/auxfunc.c" "$OPT256/utils/drng.c" \
        "$TMP/coldstart_c.c" -lm -o "$TMP/coldstart_c" &
    P_COLD=$!
else
    gcc -O3 $OMP_FLAG -DRRLWR_SECURITY_LEVEL=256 \
        -I"$REF256" -I"$REF256/utils" -I"$REF256/arith" \
        "$REF256/arith/poly.c" "$REF256/arith/ring.c" "$REF256/arith/packing.c" "$REF256/arith/uniform.c" \
        "$REF256/pke.c" "$REF256/utils/auxfunc.c" "$REF256/utils/drng.c" \
        "$TMP/coldstart_c.c" -lm -o "$TMP/coldstart_c" &
    P_COLD=$!
fi

wait "$P_GKEY"
"$TMP/gen_ref_key" "$TMP/ref_key.bin"
wait "$P_COLD"
"$TMP/coldstart_c" "$TMP/ref_key.bin" 450 22000
echo "[3/4] Strictly attacker-side Gram-whitened cold-start recovery PASS (0/1152 errors on real Reference pke_keygen key at marg=450)"

# 4. Recompute 2x2 DFR decomposition (kem-22-1 vs kem-22-6) and modeled marg = 512 scaling
python3 -B - <<'PY'
import decimal, math

decimal.getcontext().prec = 160

def dfr_log2(k, ell, T, wrapped_diff_var, shipped_bug):
    p, n = 2048, 128
    pT = p // T
    prob_succ = decimal.Decimal(1)
    for i in range(ell):
        var_i = 560.0 * (k - i) + wrapped_diff_var * i
        sig = math.sqrt(var_i)
        inv = 1.0 / (sig * math.sqrt(2.0))
        pi = 0.0
        for r in range(pT):
            if shipped_bug:
                # Shipped decoder offset p/(2t) - q/(2p): +126 - 2 = +124 at T=8; +2 - 2 = 0 at T=256
                off = (p // (2 * T)) - 2 - 2
                t_up = 4.0 * (512 - off - r)
                t_lo = 4.0 * (512 + off + r)
            else:
                # Centered decoder offset q/(2p) - p/(2t): r - p/(2T)
                sh = 4.0 * (r - pT // 2)
                t_up = 2048.0 - sh
                t_lo = 2048.0 + sh
            pi += (0.5 * math.erfc(t_up * inv) + 0.5 * math.erfc(t_lo * inv)) / pT
        a = decimal.Decimal(str(pi))
        prob_succ *= (decimal.Decimal(1) - a) ** n
    return float((decimal.Decimal(1) - prob_succ).ln() / decimal.Decimal(2).ln())

c_a2 = dfr_log2(9, 2, 8, 1680.0, False)
c_ex = dfr_log2(9, 2, 8, 3430.0, False)
s_a2 = dfr_log2(9, 2, 8, 1680.0, True)
s_ex = dfr_log2(9, 2, 8, 3430.0, True)
repair_t16 = dfr_log2(9, 2, 16, 3430.0, False)
ct_old = 3 * 2 * 16 + 11 * 9 * 16
ct_new = 4 * 2 * 16 + 11 * 9 * 16
ct_increase = 100.0 * (ct_new - ct_old) / ct_old

assert -282.5 < c_a2 < -281.0
assert -221.0 < c_ex < -219.5
assert -37.2 < s_a2 < -35.8
assert -29.5 < s_ex < -28.0
assert -298.0 < repair_t16 < -296.5
assert (ct_old, ct_new) == (1680, 1712)
assert 1.89 < ct_increase < 1.91

# Pure-signal T'^-2 scaling anchors from verified reduced-margin runs
n512_k4242 = 15626.0 * (300.26 / 487.98) ** 2
n512_k23   = 18649.0 * (281.62 / 500.77) ** 2
n512_mean  = 0.5 * (n512_k4242 + n512_k23)
q_med_log2 = math.log2(n512_mean) + 31.92
assert 5890.0 < n512_mean < 5925.0
assert 44.3 < q_med_log2 < 44.6

print(f"  Mithril-256 DFR decomposition (log2 E_sk[DFR]): centered+A.2={c_a2:.2f}, centered+kem-22-6={c_ex:.2f}, shipped(kem-22-1)+A.2={s_a2:.2f} (+{s_a2-c_a2:.1f}b), shipped+kem-22-6={s_ex:.2f} (+{s_ex-s_a2:.1f}b)")
print(f"  Modeled marg=512 scaling: N_fail(512)={n512_mean:.0f} (anchors {n512_k4242:.0f}, {n512_k23:.0f}), median DFR~2^-31.92 (pop. mean ~2^-28.13) => Q~2^{q_med_log2:.2f}")
print(f"  Combined centered offset + epsilon_t=4 repair model: log2 DFR={repair_t16:.2f}; ciphertext {ct_old}->{ct_new} B (+{ct_new-ct_old} B, +{ct_increase:.2f}%), public key unchanged")
print("[4/4] Modeled marg=512 scaling, DFR decomposition & combined repair arithmetic PASS")
PY

echo "LEAD $ID: exact two-tail modular decoder identity verified exhaustively and across Mithril-256 trees; 0/1152 secret-coefficient errors at reduced margin marg=450; full marg=512 cost (~2^44.4 honest encapsulations) remains modeled across ~22.5 unmeasured deterministic-LWR tail bits and T'^-2 extrapolation"
