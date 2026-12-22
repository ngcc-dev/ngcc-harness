#!/usr/bin/env sh
# sign-02-8 (BiT): bit_sig_sign reuses y_2 verbatim across check_reject_sample_z0z1
# retries across all six BiT trees (and all six embedded BiT copies in kex-03),
# diverging from normative Figure 5 and Lemma 2 alongside a provably false
# per-coefficient mask-reuse claim in spec §6.1 (physical p. 32).
#
# Checks:
#  1. Source verification across all 6 sign-02 trees (and all 6 embedded kex-03
#     BiT trees when kex-03/Implementations is present).
#  2. Exact §6.1 per-coefficient collision math (i=1 and i=30) and Lemma 2
#     entropy deficit vs H_inf(y_0, y_1) and log2(|w_1|) via python3 -B.
#  3. Runtime execution of unmodified vs patched (full-y) Reference BiT-128 and
#     BiT-256 built in a temporary directory with read-only linker wrappers:
#       - Unmodified: 100% y_2 reuse on z0z1 retries, 0% on later retries,
#         0 w_1 collisions, all signatures verify.
#       - Patched control: 0% y_2 reuse on z0z1 and later retries, all
#         signatures verify, and output signature digest differs from unmodified.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-02-8

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign02_y2_reuse.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. Source inspection across all 6 sign-02 trees (and 6 embedded kex-03 BiT trees if present)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$ROOT" << 'PY' || bad "source inspection failed"
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])

def check_tree(path: pathlib.Path, is_avx: bool) -> int:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    m = re.search(r"if\s*\(\s*check_reject_sample_z0z1\b[^{]*\{([^}]*)\}", text, re.S)
    if not m:
        raise SystemExit(f"missing check_reject_sample_z0z1 block in {path}")
    body = m.group(1)
    line_no = text[:m.start()].count("\n") + 1
    if is_avx:
        if "polyvecy_sample_y0y1_avx(" not in body or "polyvecy_sample_y2_avx(" in body:
            raise SystemExit(f"unexpected AVX2 z0z1 block in {path}:{line_no}")
    else:
        if "polyvecy_sample_y0(" not in body or "polyvecy_sample_y1(" not in body or "polyvecy_sample_triangular(" in body:
            raise SystemExit(f"unexpected Ref z0z1 block in {path}:{line_no}")
    for fn in (r"check_reject_sample_z2", r"(?:poly_)?check_reject_highbits_w1_sparse",
               r"check_reject_norm", r"check_reject_hint_range"):
        ml = re.search(rf"if\s*\(\s*{fn}\b[^{{]*\{{([^}}]*)\}}", text, re.S)
        if not ml:
            raise SystemExit(f"missing {fn} block in {path}")
        lb = ml.group(1)
        if is_avx:
            if "polyvecy_sample_y0y1_avx(" not in lb or "polyvecy_sample_y2_avx(" not in lb:
                raise SystemExit(f"expected full y0y1+y2 resample in {fn} in {path}")
        else:
            if "polyvecy_sample_triangular(" not in lb:
                raise SystemExit(f"expected full polyvecy_sample_triangular in {fn} in {path}")
    return line_no

sign_base = root / "sign-02" / "Implementations"
sign_lines = []
for impl, suffix, is_avx in [
    ("Reference_Implementation", "", False),
    ("Optimized_Implementation", "-avx2", True),
]:
    for lvl in (128, 256, 512):
        p = sign_base / impl / f"BiT-{lvl}{suffix}" / "sign.c"
        if not p.is_file():
            raise SystemExit(f"missing {p}")
        ln = check_tree(p, is_avx)
        tag = f"BiT-{lvl}" + ("-Opt" if is_avx else "-Ref")
        sign_lines.append(f"{tag}:{ln}")

print("source(sign-02): 6/6 trees reuse y_2 on check_reject_sample_z0z1 while resampling full y on all 4 later rejections (" + ", ".join(sign_lines) + ")")

kex_base = root / "kex-03" / "Implementations"
if kex_base.is_dir():
    kex_lines = []
    for impl, is_avx in [
        ("Reference_Implementation", False),
        ("Optimized_Implementation", True),
    ]:
        for lvl in (128, 256, 512):
            p = kex_base / impl / "Common" / "primitives" / "sig" / f"BiT-{lvl}" / "sign.c"
            if not p.is_file():
                raise SystemExit(f"missing embedded kex-03 copy {p}")
            ln = check_tree(p, is_avx)
            tag = f"BiT-{lvl}" + ("-Opt" if is_avx else "-Ref")
            kex_lines.append(f"{tag}:{ln}")
    print("source(kex-03):  6/6 embedded BiT copies carry the identical y_2-reuse branch (" + ", ".join(kex_lines) + ")")
PY

# 2. Analytic check of spec §6.1 per-coefficient collision claim and Lemma 2 entropy deficit
PYTHONDONTWRITEBYTECODE=1 python3 -B - << 'PY' || bad "analytic check failed"
import math

params = [
    ("BiT-128", 256,  3, 3, 26881,  8,   1024, 682),
    ("BiT-256", 512,  3, 3, 119297, 16,  4096, 5517),
    ("BiT-512", 1024, 3, 3, 520193, 16,  8192, 69481),
]

for name, d, n, m, q, g10, g11, g2 in params:
    num = sum((g10 - abs(k)) ** 2 for k in range(-(g10 - 1), g10))
    den = g10 ** 4
    p1 = num / den
    log2_p30 = 30.0 * math.log2(p1)
    h_inf_y01 = d * int(math.log2(g10)) + m * d * int(math.log2(g11))
    h2_max = ((q - 1) + (g2 >> 1)) // g2
    log2_w1 = n * d * math.log2(h2_max)
    log2_rqn = n * d * math.log2(q)
    deficit = log2_rqn - h_inf_y01
    print(
        f"analytic({name}): sec6.1 i=1 Pr[dy_0,0=0]={num}/{den} ({100.0*p1:.3f}%), "
        f"i=30=2^{log2_p30:.1f}; H_inf(y0,y1)={h_inf_y01} bits vs log2|w1|={log2_w1:.1f} bits; "
        f"Lemma2 log2|R_q^n|={log2_rqn:.1f} bits -> deficit={deficit:.1f} bits"
    )
    if name == "BiT-128":
        assert num == 344 and den == 4096 and h_inf_y01 == 8448
        assert abs(deficit - 2852.6) < 0.2 and abs(log2_p30 - (-107.2)) < 0.1
    elif name == "BiT-256":
        assert num == 2736 and den == 65536 and h_inf_y01 == 20480
        assert abs(deficit - 5423.4) < 0.2 and abs(log2_p30 - (-137.5)) < 0.1
    else:
        assert num == 2736 and den == 65536 and h_inf_y01 == 44032
        assert abs(deficit - 14301.2) < 0.2 and abs(log2_p30 - (-137.5)) < 0.1
PY

# 3. Runtime harness: read-only linker wrapper comparing unmodified vs patched full-y control
cat > "$tmp/driver.c" << 'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "drng.h"
#include "params.h"
#include "polyvec.h"
#include "sample.h"
#include "sign.h"

DRNG_ctx drng_algorithm;

/* Linker-wrapped real functions */
extern void __real_polyveck_compute_w_ntt(
    polyveck *w, const poly_matrix_ntt *A_0_ntt, const polyveck_ntt *b_ntt,
    const polyvecl_ntt *y1_ntt, const poly_ntt *y0_ntt, const polyvecy *y);
extern void __real_polyveck_highbits(polyveck *w1, const polyveck *w);
extern int __real_check_reject_sample_z0z1(
    const polyvecy *z, const polyvecl *c_s, const poly *c_poly,
    const sparse_challenge *c_sparse, const unsigned char *seed, uint16_t *nonce);

/* Per-signature observation state */
#define MAX_TRACK_ITERS 256
static int g_in_sign = 0;
static int g_iter = 0;
static int g_last_rej_z0z1 = 0;
static int g_cur_streak = 0;
static int g_sig_had_z0z1 = 0;
static poly g_prev_y2[BIT_K];
static uint64_t g_w1_hashes[MAX_TRACK_ITERS];
static int g_w1_count = 0;

/* Aggregate statistics */
static unsigned long g_total_iters = 0;
static unsigned long g_sigs_with_z0z1 = 0;
static unsigned long g_z0z1_retries = 0;
static unsigned long g_z0z1_y2_reused = 0;
static unsigned long g_later_retries = 0;
static unsigned long g_later_y2_reused = 0;
static unsigned long g_max_streak = 0;
static unsigned long g_w1_collisions = 0;

static uint64_t fnv1a_update(uint64_t h, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

void __wrap_polyveck_compute_w_ntt(
    polyveck *w, const poly_matrix_ntt *A_0_ntt, const polyveck_ntt *b_ntt,
    const polyvecl_ntt *y1_ntt, const poly_ntt *y0_ntt, const polyvecy *y)
{
    if (g_in_sign) {
        g_total_iters++;
        if (g_iter > 0) {
            int same_y2 = 1;
            for (int k = 0; k < BIT_K; k++) {
                if (memcmp(&y->vec[1 + BIT_L + k], &g_prev_y2[k], sizeof(poly)) != 0) {
                    same_y2 = 0;
                    break;
                }
            }
            if (g_last_rej_z0z1) {
                g_z0z1_retries++;
                if (same_y2) {
                    g_z0z1_y2_reused++;
                    g_cur_streak++;
                    if ((unsigned long)g_cur_streak > g_max_streak) {
                        g_max_streak = (unsigned long)g_cur_streak;
                    }
                } else {
                    g_cur_streak = 0;
                }
            } else {
                g_later_retries++;
                if (same_y2) {
                    g_later_y2_reused++;
                }
                g_cur_streak = 0;
            }
        } else {
            g_cur_streak = 0;
        }
        for (int k = 0; k < BIT_K; k++) {
            g_prev_y2[k] = y->vec[1 + BIT_L + k];
        }
        g_iter++;
        g_last_rej_z0z1 = 0;
    }
    __real_polyveck_compute_w_ntt(w, A_0_ntt, b_ntt, y1_ntt, y0_ntt, y);
}

void __wrap_polyveck_highbits(polyveck *w1, const polyveck *w) {
    __real_polyveck_highbits(w1, w);
    if (g_in_sign) {
        uint64_t h = fnv1a_update(14695981039346656037ULL, w1, sizeof(*w1));
        for (int i = 0; i < g_w1_count; i++) {
            if (g_w1_hashes[i] == h) {
                g_w1_collisions++;
                break;
            }
        }
        if (g_w1_count < MAX_TRACK_ITERS) {
            g_w1_hashes[g_w1_count++] = h;
        }
    }
}

int __wrap_check_reject_sample_z0z1(
    const polyvecy *z, const polyvecl *c_s, const poly *c_poly,
    const sparse_challenge *c_sparse, const unsigned char *seed, uint16_t *nonce)
{
    int rej = __real_check_reject_sample_z0z1(z, c_s, c_poly, c_sparse, seed, nonce);
    if (g_in_sign && rej) {
        g_last_rej_z0z1 = 1;
        g_sig_had_z0z1 = 1;
    }
    return rej;
}

int main(int argc, char **argv) {
    int nsigs = (argc > 1) ? atoi(argv[1]) : 200;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0xA5 ^ (i * 13));
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) {
        fprintf(stderr, "DRNG init failed\n");
        return 2;
    }

    unsigned char pk[BIT_PUBLICKEYBYTES];
    unsigned char sk[BIT_SECRETKEYBYTES];
    unsigned char sig[BIT_SIGNBYTES];
    unsigned long long pklen = 0, sklen = 0, siglen = 0;

    if (bit_sig_keygen(pk, &pklen, sk, &sklen) != 0) {
        fprintf(stderr, "keygen failed\n");
        return 2;
    }

    uint64_t sig_digest = 14695981039346656037ULL;
    unsigned char msg[32];
    for (int s = 0; s < nsigs; s++) {
        memset(msg, 0, sizeof(msg));
        msg[0] = (unsigned char)(s & 0xFF);
        msg[1] = (unsigned char)((s >> 8) & 0xFF);
        msg[2] = 0x5A;

        g_in_sign = 1;
        g_iter = 0;
        g_last_rej_z0z1 = 0;
        g_cur_streak = 0;
        g_sig_had_z0z1 = 0;
        g_w1_count = 0;

        int rc = bit_sig_sign(sk, sklen, msg, sizeof(msg), sig, &siglen);
        g_in_sign = 0;
        if (rc != 0 || siglen != BIT_SIGNBYTES) {
            fprintf(stderr, "sign failed at %d\n", s);
            return 2;
        }
        if (g_sig_had_z0z1) g_sigs_with_z0z1++;
        if (bit_sig_verify(sig, siglen, msg, sizeof(msg), pk, pklen) != 0) {
            fprintf(stderr, "verify failed at %d\n", s);
            return 2;
        }
        sig_digest = fnv1a_update(sig_digest, sig, (size_t)siglen);
    }

    printf("RESULT %s nsigs=%d iters=%lu sigs_with_z0z1=%lu z0z1_retries=%lu z0z1_y2_reused=%lu later_retries=%lu later_y2_reused=%lu max_streak=%lu w1_collisions=%lu digest=%016llx\n",
           TAG, nsigs, g_total_iters, g_sigs_with_z0z1,
           g_z0z1_retries, g_z0z1_y2_reused,
           g_later_retries, g_later_y2_reused,
           g_max_streak, g_w1_collisions,
           (unsigned long long)sig_digest);
    return 0;
}
EOF

build_and_run_level() {
    lvl=$1
    nsigs=$2
    src_dir="$ROOT/sign-02/Implementations/Reference_Implementation/BiT-$lvl"
    patch_sign="$tmp/sign_${lvl}_patched.c"

    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$src_dir/sign.c" "$patch_sign" << 'PY' || bad "patching BiT-$lvl sign.c failed"
import pathlib, re, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
pat = re.compile(
    r"(if\s*\(\s*check_reject_sample_z0z1\b[^{]*\{\s*)"
    r"polyvecy_sample_y0\(&y,\s*temp_seed_y,\s*&nonce_y\);\s*"
    r"polyvecy_sample_y1\(&y,\s*temp_seed_y,\s*&nonce_y\);"
)
patched, n = pat.subn(r"\1polyvecy_sample_triangular(&y, temp_seed_y, &nonce_y);", src, count=1)
if n != 1:
    raise SystemExit(f"expected 1 z0z1 substitution, got {n}")
pathlib.Path(sys.argv[2]).write_text(patched, encoding="utf-8")
PY

    common_srcs="auxfunc.c drng.c fips202.c ntt.c poly.c polyvec.c sample.c symmetric.c packing.c"
    wrap_flags="-Wl,--wrap=polyveck_compute_w_ntt -Wl,--wrap=polyveck_highbits -Wl,--wrap=check_reject_sample_z0z1"

    # Build unmodified and patched in parallel
    (
        set --
        for f in $common_srcs; do set -- "$@" "$src_dir/$f"; done
        gcc -std=c99 -O2 -w -DTAG="\"BiT-$lvl-UNMOD\"" -I"$src_dir" \
            "$tmp/driver.c" "$src_dir/sign.c" "$@" $wrap_flags -o "$tmp/run_${lvl}_unmod"
    ) &
    pid1=$!
    (
        set --
        for f in $common_srcs; do set -- "$@" "$src_dir/$f"; done
        gcc -std=c99 -O2 -w -DTAG="\"BiT-$lvl-PATCHED\"" -I"$src_dir" \
            "$tmp/driver.c" "$patch_sign" "$@" $wrap_flags -o "$tmp/run_${lvl}_patch"
    ) &
    pid2=$!
    wait "$pid1" || bad "BiT-$lvl unmodified build failed"
    wait "$pid2" || bad "BiT-$lvl patched build failed"

    out_u=$("$tmp/run_${lvl}_unmod" "$nsigs") || bad "BiT-$lvl unmodified run failed"
    out_p=$("$tmp/run_${lvl}_patch" "$nsigs") || bad "BiT-$lvl patched run failed"
    printf '%s\n%s\n' "$out_u" "$out_p"

    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$lvl" "$out_u" "$out_p" << 'PY' || bad "BiT-$lvl assertions failed"
import sys
lvl, u_line, p_line = sys.argv[1], sys.argv[2], sys.argv[3]
def parse(line):
    d = {}
    for tok in line.split()[2:]:
        k, v = tok.split("=", 1)
        d[k] = v if k == "digest" else int(v)
    return d
u, p = parse(u_line), parse(p_line)
assert u["z0z1_retries"] > 0, f"BiT-{lvl} unmod saw 0 z0z1 retries"
assert u["z0z1_y2_reused"] == u["z0z1_retries"], f"BiT-{lvl} unmod did not reuse y_2 on 100% of z0z1 retries"
assert u["later_y2_reused"] == 0, f"BiT-{lvl} unmod unexpectedly reused y_2 on later retries"
assert u["w1_collisions"] == 0, f"BiT-{lvl} unmod had unexpected w_1 collision"
assert p["z0z1_retries"] > 0, f"BiT-{lvl} patched saw 0 z0z1 retries"
assert p["z0z1_y2_reused"] == 0, f"BiT-{lvl} patched unexpectedly reused y_2 on z0z1 retries"
assert p["later_y2_reused"] == 0, f"BiT-{lvl} patched unexpectedly reused y_2 on later retries"
assert u["digest"] != p["digest"], f"BiT-{lvl} patched digest unexpectedly matched unmodified"
PY
}

build_and_run_level 128 300
build_and_run_level 256 200

echo "CONFIRMED $ID: all 6 sign-02 trees (and embedded kex-03 copies) reuse y_2 verbatim on 100% of z0z1 retries (0% in patched full-y control), diverging from Figure 5 and Lemma 2 alongside the false §6.1 per-coefficient reuse claim"
exit 0
