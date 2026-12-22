#!/usr/bin/env sh
# kex-07-9: poly_tomsg() in pack.c centers at floor(q/2) = (q-1)/2 and compares
# t < q instead of Section 4.1 Noise2Pt's (q+1)/2 (mod+- q) and t < q - 1,
# contradicting both the specification and poly.c:poly_add_vinv's (q+1)/2 center
# across all 18 submitted NEV-AKE trees (9 Reference, 9 AVX2; q = 769, 1409).
#
# Verifies pack.c and poly.c across all 18 NEV-AKE trees, computes exact q^4
# mismatch combinatorics for q = 769 and q = 1409, and compiles representative
# Reference and AVX2 builds (NEV-AKE-C1 and NEV-AKE-R1) plus patched Section 4.1
# controls in a temporary directory. Never writes into the repository; works
# identically from ngcc1 or ngcc-harness.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kex-07-9

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc_kex07_tomsg.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. Source verification across all 18 NEV-AKE trees + exact q^4 combinatorics
python3 -B - "$ROOT" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
base = root / "kex-07" / "Implementations and Test_Vectors" / "Implementations"
ref_dirs = sorted((base / "Reference_Implementation").glob("NEV-AKE-*"))
avx_dirs = sorted((base / "Optimized_Implementation" / "avx2").glob("NEV-AKE-*"))
assert len(ref_dirs) == 9, f"expected 9 Reference NEV-AKE trees, found {len(ref_dirs)}"
assert len(avx_dirs) == 9, f"expected 9 AVX2 NEV-AKE trees, found {len(avx_dirs)}"

for d in ref_dirs:
    pk = (d / "pack.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    pl = (d / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "r = r - PARAM_Q / 2;" in pk, f"{d}/pack.c missing PARAM_Q / 2"
    assert "t = (t - PARAM_Q);" in pk and "t = t - PARAM_Q;" in pk, f"{d}/pack.c missing t - PARAM_Q"
    assert "const uint16_t qdiv2 = (PARAM_Q + 1) / 2;" in pl, f"{d}/poly.c missing poly_add_vinv (PARAM_Q + 1) / 2"

for d in avx_dirs:
    pk = (d / "pack.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    pl = (d / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert pk.count("const __m256i hfq = _mm256_set1_epi16(PARAM_Q / 2);") == 2, f"{d}/pack.c missing hfq = PARAM_Q / 2"
    assert "v = _mm256_sub_epi16(u, q16x);" in pk, f"{d}/pack.c missing NTT_DIM==64 sub q16x"
    assert "u0 = _mm256_sub_epi16(u0, q16x);" in pk and "u1 = _mm256_sub_epi16(u1, q16x);" in pk, f"{d}/pack.c missing NTT_DIM==128 sub q16x"
    assert "#define Q_HALF (PARAM_Q + 1) / 2" in pl, f"{d}/poly.c missing poly_add_vinv Q_HALF"

print("source: all 18 NEV-AKE trees (9 Reference, 9 AVX2) verified (pack.c uses PARAM_Q/2 and <PARAM_Q; poly.c poly_add_vinv uses (PARAM_Q+1)/2)")

def exact_q4(q):
    h = (q - 1) // 2
    def conv_interval(arr, lo, hi):
        n = len(arr)
        out = [0] * (n + h)
        ps = [0] * (n + 1)
        acc = 0
        for i, v in enumerate(arr):
            acc += v
            ps[i + 1] = acc
        for s in range(n + h):
            a = s - hi
            if a < 0:
                a = 0
            b = s - lo
            if b >= n:
                b = n - 1
            if a <= b:
                out[s] = ps[b + 1] - ps[a]
        return out
    intervals = [(-1, 1, h), (0, h, h), (1, 0, h - 1)]
    cur = {0: [1]}
    for _ in range(4):
        nxt = {}
        for d_prev, arr in cur.items():
            for d_val, lo, hi in intervals:
                c = conv_interval(arr, lo, hi)
                k = d_prev + d_val
                if k not in nxt:
                    nxt[k] = c
                else:
                    dst = nxt[k]
                    for i, v in enumerate(c):
                        dst[i] += v
        cur = nxt
    m01 = m10 = 0
    for td, arr in cur.items():
        for ts, cnt in enumerate(arr):
            if not cnt:
                continue
            bs = ts < q - 1
            bc = (ts + td) < q
            if (not bs) and bc:
                m01 += cnt
            elif bs and (not bc):
                m10 += cnt
    return q ** 4, m01, m10

expected = {
    769: (349707832321, 871166088, 264831104),
    1409: (3941340648961, 5359914568, 1630246464),
}
for q, (etot, em01, em10) in expected.items():
    tot, m01, m10 = exact_q4(q)
    assert (tot, m01, m10) == (etot, em01, em10), f"q={q} mismatch: {(tot, m01, m10)}"
    p = (m01 + m10) / tot
    p512 = (1.0 - (1.0 - p) ** 128) * 100.0
    p1024 = (1.0 - (1.0 - p) ** 256) * 100.0
    p2048 = (1.0 - (1.0 - p) ** 512) * 100.0
    print(f"exact q={q}: m01={m01}/{tot} ({m01/tot*100:.4f}%), m10={m10}/{tot} ({m10/tot*100:.4f}%), "
          f"total={m01+m10}/{tot} ({p*100:.4f}%/bit; n=512/1024/2048: {p512:.2f}%/{p1024:.2f}%/{p2048:.2f}%)")
PY

# 2. Generate patched Section 4.1 pack.c copies (Ref and AVX2) in $tmp
python3 -B - "$ROOT" "$tmp" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
tmp = Path(sys.argv[2])
base = root / "kex-07" / "Implementations and Test_Vectors" / "Implementations"

# Patch Reference pack.c: |(x - (q+1)/2) mod+- q| via caddq(caddq(x) - 1) - PARAM_Q / 2, threshold PARAM_Q - 1
ref_pk = (base / "Reference_Implementation" / "NEV-AKE-C1" / "pack.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
old_flip = "\tr = caddq(x);\n\n\tr = r - PARAM_Q / 2;"
new_flip = "\tr = caddq(x);\n\tr = caddq(r - 1);\n\tr = r - PARAM_Q / 2;"
assert ref_pk.count(old_flip) == 1
ref_pk = ref_pk.replace(old_flip, new_flip)
assert ref_pk.count("t = (t - PARAM_Q);") == 1
assert ref_pk.count("t = t - PARAM_Q;") == 1
ref_pk = ref_pk.replace("t = (t - PARAM_Q);", "t = (t - (PARAM_Q - 1));")
ref_pk = ref_pk.replace("t = t - PARAM_Q;", "t = t - (PARAM_Q - 1);")
(tmp / "pack_ref_patched.c").write_text(ref_pk, encoding="utf-8")

# Patch AVX2 pack.c: same exact mod+- q centering and PARAM_Q - 1 threshold for NTT_DIM == 64 and 128
avx_pk = (base / "Optimized_Implementation" / "avx2" / "NEV-AKE-C1" / "pack.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
old_vflip = "\tv = _mm256_add_epi16(v, mask);\n\n\tv = _mm256_sub_epi16(v, hfq);"
new_vflip = (
    "\tv = _mm256_add_epi16(v, mask);\n"
    "\tv = _mm256_sub_epi16(v, _mm256_set1_epi16(1));\n"
    "\tmask = _mm256_srai_epi16(v, 15);\n"
    "\tmask = _mm256_and_si256(mask, q16x);\n"
    "\tv = _mm256_add_epi16(v, mask);\n\n"
    "\tv = _mm256_sub_epi16(v, hfq);"
)
assert avx_pk.count(old_vflip) == 1
avx_pk = avx_pk.replace(old_vflip, new_vflip)

old_64 = "        v = _mm256_add_epi16(v, mask);\n\n        v = _mm256_sub_epi16(v, hfq);"
new_64 = (
    "        v = _mm256_add_epi16(v, mask);\n"
    "        v = _mm256_sub_epi16(v, _mm256_set1_epi16(1));\n"
    "        mask = _mm256_srai_epi16(v, 15);\n"
    "        mask = _mm256_and_si256(mask, q16x);\n"
    "        v = _mm256_add_epi16(v, mask);\n\n"
    "        v = _mm256_sub_epi16(v, hfq);"
)
assert avx_pk.count(old_64) == 4
avx_pk = avx_pk.replace(old_64, new_64)
assert avx_pk.count("v = _mm256_sub_epi16(u, q16x);") == 1
avx_pk = avx_pk.replace("v = _mm256_sub_epi16(u, q16x);", "v = _mm256_sub_epi16(u, _mm256_set1_epi16(PARAM_Q - 1));")
assert avx_pk.count("u0 = _mm256_sub_epi16(u0, q16x);") == 1
assert avx_pk.count("u1 = _mm256_sub_epi16(u1, q16x);") == 1
avx_pk = avx_pk.replace("u0 = _mm256_sub_epi16(u0, q16x);", "u0 = _mm256_sub_epi16(u0, _mm256_set1_epi16(PARAM_Q - 1));")
avx_pk = avx_pk.replace("u1 = _mm256_sub_epi16(u1, q16x);", "u1 = _mm256_sub_epi16(u1, _mm256_set1_epi16(PARAM_Q - 1));")
(tmp / "pack_avx_patched.c").write_text(avx_pk, encoding="utf-8")
PY

# 3. Build C witness driver in $tmp
cat <<'EOF' >"$tmp/witness.c"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "api.h"
#include "poly.h"
#include "pack.h"
#include "owpke.h"
#include "owkem.h"
#include "kat_test/drng.h"

DRNG_ctx drng_algorithm;

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static uint16_t spec_abs_modpm(int16_t w) {
    int r = w % PARAM_Q;
    if (r < 0) r += PARAM_Q;
    int d = (r - (PARAM_Q + 1) / 2) % PARAM_Q;
    if (d < 0) d += PARAM_Q;
    if (d > (PARAM_Q - 1) / 2) d -= PARAM_Q;
    return (uint16_t)(d < 0 ? -d : d);
}

static void spec_poly_tomsg(uint8_t msg[SEED_BYTES], const poly *x) {
    memset(msg, 0, SEED_BYTES);
#if NTT_DIM == 64
    for (int i = 0; i < SEED_BYTES / 2; i++) {
        for (int j = 0; j < 2; j++) {
            for (int k = 0; k < 8; k++) {
                uint32_t t = spec_abs_modpm(x->coeffs[64 * i + 8 * j + k])
                           + spec_abs_modpm(x->coeffs[64 * i + 8 * j + k + 16])
                           + spec_abs_modpm(x->coeffs[64 * i + 8 * j + k + 32])
                           + spec_abs_modpm(x->coeffs[64 * i + 8 * j + k + 48]);
                if (t < (uint32_t)(PARAM_Q - 1))
                    msg[2 * i + j] |= (uint8_t)(1u << k);
            }
        }
    }
#elif NTT_DIM == 128
    for (int i = 0; i < SEED_BYTES / 4; i++) {
        for (int j = 0; j < 4; j++) {
            for (int k = 0; k < 8; k++) {
                uint32_t t = spec_abs_modpm(x->coeffs[128 * i + 8 * j + k])
                           + spec_abs_modpm(x->coeffs[128 * i + 8 * j + k + 32])
                           + spec_abs_modpm(x->coeffs[128 * i + 8 * j + k + 64])
                           + spec_abs_modpm(x->coeffs[128 * i + 8 * j + k + 96]);
                if (t < (uint32_t)(PARAM_Q - 1))
                    msg[4 * i + j] |= (uint8_t)(1u << k);
            }
        }
    }
#endif
}

static void set_bit0_quad(poly *p, int16_t a, int16_t b, int16_t c, int16_t d) {
    memset(p, 0, sizeof(*p));
#if NTT_DIM == 64
    p->coeffs[0] = a;
    p->coeffs[16] = b;
    p->coeffs[32] = c;
    p->coeffs[48] = d;
#elif NTT_DIM == 128
    p->coeffs[0] = a;
    p->coeffs[32] = b;
    p->coeffs[64] = c;
    p->coeffs[96] = d;
#endif
}

static void spec_ow_dec_poly(uint8_t *out, const uint8_t *ct, const uint8_t *sk) {
    poly fp, vp, tp;
    poly_frombytes(&fp, sk);
    poly_frombytes(&vp, ct);
    poly_mont_mul(&tp, &fp, &vp);
    poly_reduce(&tp);
    poly_invntt(&tp);
    spec_poly_tomsg(out, &tp);
}

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(11 * i + 5);
    init_random_number(&drng_algorithm, seed, 48);

    poly p;
    uint8_t mc[SEED_BYTES], ms[SEED_BYTES];

    /* 1. Exhaustive uniform 4-tuples (w,w,w,w) across [-q, q-1] */
    int pos_vals[8], neg_vals[8];
    int npos = 0, nneg = 0;
    for (int w = -PARAM_Q; w < PARAM_Q; w++) {
        set_bit0_quad(&p, (int16_t)w, (int16_t)w, (int16_t)w, (int16_t)w);
        poly_tomsg(mc, &p);
        spec_poly_tomsg(ms, &p);
        if ((mc[0] & 1) != (ms[0] & 1)) {
            if (w >= 0) {
                if (npos < 8) pos_vals[npos] = w;
                npos++;
            } else {
                if (nneg < 8) neg_vals[nneg] = w;
                nneg++;
            }
        }
    }

    /* 2. Upper-boundary 1->0 witness: ((3q-3)/4, (3q-3)/4, (3q-3)/4, (3q+1)/4) */
    int16_t wlo = (3 * PARAM_Q - 3) / 4;
    int16_t whi = (3 * PARAM_Q + 1) / 4;
    set_bit0_quad(&p, wlo, wlo, wlo, whi);
    poly_tomsg(mc, &p);
    spec_poly_tomsg(ms, &p);
    int up_spec = ms[0] & 1, up_code = mc[0] & 1;

    /* 3. mod+- q wrap witness at w = 0: (0, 2, (q+1)/2, (q+1)/2) */
    int16_t hp = (PARAM_Q + 1) / 2;
    set_bit0_quad(&p, 0, 2, hp, hp);
    poly_tomsg(mc, &p);
    spec_poly_tomsg(ms, &p);
    int z0_spec = ms[0] & 1, z0_code = mc[0] & 1;

    /* 4. 50 honest ow_pke_dec decryptions (control) */
    uint8_t pk[PKE_OW_PK_BYTES], sk[PKE_OW_SK_BYTES], ct[PKE_OW_CT_BYTES];
    uint8_t msg[SEED_BYTES], dec_c[SEED_BYTES], dec_s[SEED_BYTES];
    ow_pke_keypair(pk, sk);
    int honest_ok = 0, honest_match = 0;
    for (int t = 0; t < 50; t++) {
        for (int i = 0; i < SEED_BYTES; i++) msg[i] = (uint8_t)xorshift64();
        ow_pke_enc(ct, msg, pk);
        ow_pke_dec(dec_c, ct, sk);
        spec_ow_dec_poly(dec_s, ct, sk);
        if (memcmp(dec_c, msg, SEED_BYTES) == 0) honest_ok++;
        if (memcmp(dec_c, dec_s, SEED_BYTES) == 0) honest_match++;
    }

    /* 5. 1,000 random canonical ciphertexts via ow_pke_dec */
    int pke_mm = 0, pke_01 = 0, pke_10 = 0;
    for (int t = 0; t < 1000; t++) {
        poly rv;
        for (int i = 0; i < PARAM_N; i++) rv.coeffs[i] = (int16_t)(xorshift64() % PARAM_Q);
        poly_tobytes(ct, &rv);
        ow_pke_dec(dec_c, ct, sk);
        spec_ow_dec_poly(dec_s, ct, sk);
        if (memcmp(dec_c, dec_s, SEED_BYTES) != 0) {
            pke_mm++;
            for (int b = 0; b < SEED_BYTES; b++) {
                uint8_t diff = dec_c[b] ^ dec_s[b];
                for (int k = 0; k < 8; k++) {
                    if ((diff >> k) & 1) {
                        if ((dec_s[b] >> k) & 1) pke_10++; else pke_01++;
                    }
                }
            }
        }
    }

    /* 6. 1,000 random canonical ciphertexts via non-FO ow_kem_dec */
    uint8_t kpk[KEM_OW_PK_BYTES], ksk[KEM_OW_SK_BYTES], kct[KEM_OW_CT_BYTES];
    ow_kem_keygen(kpk, ksk);
    int kem_mm = 0, kem_01 = 0, kem_10 = 0;
    for (int t = 0; t < 1000; t++) {
        poly rv;
        for (int i = 0; i < PARAM_N; i++) rv.coeffs[i] = (int16_t)(xorshift64() % PARAM_Q);
        poly_tobytes(kct, &rv);
        ow_kem_dec(dec_c, kct, ksk);
        spec_ow_dec_poly(dec_s, kct, ksk);
        if (memcmp(dec_c, dec_s, SEED_BYTES) != 0) {
            kem_mm++;
            for (int b = 0; b < SEED_BYTES; b++) {
                uint8_t diff = dec_c[b] ^ dec_s[b];
                for (int k = 0; k < 8; k++) {
                    if ((diff >> k) & 1) {
                        if ((dec_s[b] >> k) & 1) kem_10++; else kem_01++;
                    }
                }
            }
        }
    }

    printf("q=%d n=%d uni_pos=%d(", PARAM_Q, PARAM_N, npos);
    for (int i = 0; i < npos && i < 8; i++) printf("%s%d", i ? "," : "", pos_vals[i]);
    printf(") uni_neg=%d(", nneg);
    for (int i = 0; i < nneg && i < 8; i++) printf("%s%d", i ? "," : "", neg_vals[i]);
    printf(") upper=(%d,%d,%d,%d:spec=%d,code=%d) w0=(spec=%d,code=%d) "
           "honest=%d/50(match=%d/50) pke_rand=%d/1000(0to1=%d,1to0=%d) owkem_rand=%d/1000(0to1=%d,1to0=%d)\n",
           wlo, wlo, wlo, whi, up_spec, up_code, z0_spec, z0_code,
           honest_ok, honest_match, pke_mm, pke_01, pke_10, kem_mm, kem_01, kem_10);
    return 0;
}
EOF

I="$ROOT/kex-07/Implementations and Test_Vectors/Implementations"
srcs_no_pack='poly.c ntt.c owpke.c owkem.c verify.c sample.c symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c kat_test/rng.c kat_test/drng.c'
rf='-O3 -march=native -fomit-frame-pointer -std=c99 -w -DUSE_ICCS -I. -Isymmetrics -Ikat_test'
af='-Wno-incompatible-pointer-types -mavx2 -mpopcnt -mbmi2 -msse2 -march=native -mtune=native -O3 -fomit-frame-pointer -std=c99 -w -DUSE_ICCS -I. -Isymmetrics -Ikat_test'

has_avx2=0
grep -qw avx2 /proc/cpuinfo 2>/dev/null && has_avx2=1

build_one() {
    kind=$1; dir=$2; p=$3; pack_src=$4; out=$5
    if [ "$kind" = ref ]; then
        (cd "$I/Reference_Implementation/$dir" && \
            gcc $rf -DPARAMS="$p" -o "$out" "$tmp/witness.c" "$pack_src" $srcs_no_pack) >"$out.cc" 2>&1
    else
        (cd "$I/Optimized_Implementation/avx2/$dir" && \
            gcc $af -DPARAMS="$p" -o "$out" "$tmp/witness.c" "$pack_src" $srcs_no_pack) >"$out.cc" 2>&1
    fi
}

pids=""
for spec in NEV-AKE-C1:7 NEV-AKE-R1:4; do
    d=${spec%:*}; p=${spec#*:}
    build_one ref "$d" "$p" pack.c "$tmp/ref_${d}_sub" & pids="$pids $!:ref_${d}_sub"
    build_one ref "$d" "$p" "$tmp/pack_ref_patched.c" "$tmp/ref_${d}_pat" & pids="$pids $!:ref_${d}_pat"
    if [ "$has_avx2" = 1 ]; then
        build_one avx "$d" "$p" pack.c "$tmp/avx_${d}_sub" & pids="$pids $!:avx_${d}_sub"
        build_one avx "$d" "$p" "$tmp/pack_avx_patched.c" "$tmp/avx_${d}_pat" & pids="$pids $!:avx_${d}_pat"
    fi
done
for item in $pids; do
    pid=${item%%:*}; lbl=${item#*:}
    if ! wait "$pid"; then
        cat "$tmp/$lbl.cc" >&2
        echo "FAIL $ID: build $lbl failed" >&2
        exit 1
    fi
done

check_sub() {
    lbl=$1; out=$2; q=$3; u0=$4; u1=$5; n0=$6; n1=$7; wlo=$8; whi=$9
    echo "$lbl: $out"
    printf '%s\n' "$out" | grep -Fq "q=$q n=512 uni_pos=2($u0,$u1) uni_neg=2($n0,$n1) upper=($wlo,$wlo,$wlo,$whi:spec=1,code=0) w0=(spec=1,code=1) honest=50/50(match=50/50) " || {
        echo "FAIL $ID: $lbl submitted output mismatch" >&2; exit 1;
    }
    python3 -B - "$lbl" "$out" <<'PY'
import re, sys
lbl, out = sys.argv[1], sys.argv[2]
m = re.search(r"pke_rand=(\d+)/1000\(0to1=(\d+),1to0=(\d+)\) owkem_rand=(\d+)/1000\(0to1=(\d+),1to0=(\d+)\)", out)
assert m, f"{lbl}: could not parse random counts"
pm, p01, p10, km, k01, k10 = map(int, m.groups())
assert pm > 100 and p01 > 0 and p10 > 0, f"{lbl}: unexpected pke_rand {(pm, p01, p10)}"
assert km > 100 and k01 > 0 and k10 > 0, f"{lbl}: unexpected owkem_rand {(km, k01, k10)}"
PY
}

check_pat() {
    lbl=$1; out=$2; q=$3; wlo=$4; whi=$5
    echo "$lbl: $out"
    printf '%s\n' "$out" | grep -Fq "q=$q n=512 uni_pos=0() uni_neg=0() upper=($wlo,$wlo,$wlo,$whi:spec=1,code=1) w0=(spec=1,code=1) honest=50/50(match=50/50) pke_rand=0/1000(0to1=0,1to0=0) owkem_rand=0/1000(0to1=0,1to0=0)" || {
        echo "FAIL $ID: $lbl patched control did not match Section 4.1 with 0 diffs" >&2; exit 1;
    }
}

for spec in NEV-AKE-C1:769:192:193:-577:-576:576:577 NEV-AKE-R1:1409:352:353:-1057:-1056:1056:1057; do
    IFS=: read -r d q u0 u1 n0 n1 wlo whi <<EOF
$spec
EOF
    r_sub=$("$tmp/ref_${d}_sub")
    r_pat=$("$tmp/ref_${d}_pat")
    check_sub "Ref $d (submitted)" "$r_sub" "$q" "$u0" "$u1" "$n0" "$n1" "$wlo" "$whi"
    check_pat "Ref $d (patched)  " "$r_pat" "$q" "$wlo" "$whi"
    if [ "$has_avx2" = 1 ]; then
        a_sub=$("$tmp/avx_${d}_sub")
        a_pat=$("$tmp/avx_${d}_pat")
        check_sub "AVX $d (submitted)" "$a_sub" "$q" "$u0" "$u1" "$n0" "$n1" "$wlo" "$whi"
        check_pat "AVX $d (patched)  " "$a_pat" "$q" "$wlo" "$whi"
        [ "$r_sub" = "$a_sub" ] || { echo "FAIL $ID: Ref and AVX2 submitted outputs differed for $d" >&2; exit 1; }
    fi
done

if [ "$has_avx2" = 0 ]; then
    echo "note: AVX2 runtime checks skipped (CPU lacks AVX2)"
fi
echo "CONFIRMED $ID: pack.c flips both decoding boundaries (0->1 and 1->0) vs Section 4.1 across all 18 NEV-AKE trees; patched controls match Section 4.1 with 0 diffs"
exit 0
