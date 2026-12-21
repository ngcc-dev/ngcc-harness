#!/bin/sh
# kem-41 (Cortex-M4 SimpleDecoding XOR f2): in all six ARM Cortex-M4 trees
# (ZEN-128, ZEN-256 and ZEN-512, both ref/ and m4/), pke_dec adds f2 on every
# delta == 0 slot of SimpleDecoding:
#   - ref/pke.c zeroes idx0/idx1 when t1[i] == 0 without masking the XOR term,
#     so every delta == 0 slot XORs f2[j] into t2[j].
#   - m4/pke.c explicitly mirrors that bug with `t1[0] ^= (int16_t)(delta ^ 1u);`.
# Across k wrap slots, the spurious term is (ZEN_N4 - k) * f2 mod 2 = (k mod 2) * f2:
# even k cancels (passing zero-wrap KATs), while every odd k (including k = 1,
# which SimpleDecoding is designed to correct) flips m to m ^ f2.
#
# Verifies:
# 1. Source check across all 6 Cortex-M4 pke.c files.
# 2. Runtime execution of UNMODIFIED ref/pke.c (x3) and UNMODIFIED m4/pke.c (x3,
#    linked with portable C equivalents for the ARM ASM NTT/radix16 kernels)
#    plus 1-line fixed controls for both, against Reference_Implementation on
#    exact wrap counts k = 0, 1, 2, 3.
# 3. Exact honest single-wrap DFR calculation (2^-66.87, 2^-92.58, 2^-95.96)
#    showing ZEN-128 falls well above the 2^-80 query bound without boosting.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id="kem-41-13"
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $id: python3 unavailable"; exit 77; }

R="kem-41/Implementations/Reference_Implementation"
M="kem-41/Implementations/Optimized_Implementation/ARM CortexM-4"
[ -d "$R/ZEN_128" ] && [ -d "$M/ZEN_128/crypto_kem/ZEN-128/ref" ] || bad "Cortex-M4/Reference trees not found"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

PYTHONDONTWRITEBYTECODE=1 SCRATCH="$scratch" python3 -B - <<'PY' || exit 1
import math, os, re, subprocess

W = os.environ["SCRATCH"]
R = os.path.abspath("kem-41/Implementations/Reference_Implementation")
M = os.path.abspath("kem-41/Implementations/Optimized_Implementation/ARM CortexM-4")

# 1. Source verification across all 6 Cortex-M4 pke.c files
expected = [
    ("128", 195, 201, 169),
    ("256", 196, 202, 168),
    ("512", 194, 200, 166),
]
for lvl, r_m, r_x, m_l in expected:
    rf = f"{M}/ZEN_{lvl}/crypto_kem/ZEN-{lvl}/ref/pke.c"
    mf = f"{M}/ZEN_{lvl}/crypto_kem/ZEN-{lvl}/m4/pke.c"
    rl = open(rf).readlines()
    ml = open(mf).readlines()
    assert "mask1 = 0u - (unsigned int)(uint16_t)t1[i];" in rl[r_m - 1], f"{rf}:{r_m} changed"
    assert "t2[j] ^= (f2[(j + ZEN_N2 - idx0) & (ZEN_N2 - 1)] & (-mask1))" in rl[r_x - 1], f"{rf}:{r_x} changed"
    assert "t1[0] ^= (int16_t)(delta ^ 1u);" in ml[m_l - 1], f"{mf}:{m_l} changed"
print("source: all 6 Cortex-M4 trees (ref/ x3 and m4/ x3) unconditionally XOR f2 on every delta == 0 slot")

# 2. Compile and run UNMODIFIED ref/pke.c (x3) and UNMODIFIED m4/pke.c (x3) + fixed controls
open(f"{W}/ref_extra.c", "w").write(r'''
#include "params.h"
#include "poly.h"
#include "ntt.h"
#include "drng.h"
DRNG_ctx drng_algorithm;

int zen_count_wraps(unsigned char *sk, unsigned char *ct) {
    int16_t f[ZEN_N], t0[ZEN_N], t1[ZEN_N];
    poly_secretkey_unpack(f, sk);
    poly_ciphertext_unpack(t0, ct);
    poly_decompress(t0);
    poly_ntt(t0);
    poly_basemul_ntt(t1, t0, f);
    poly_intt(t1);
    for (unsigned i = 0; i < ZEN_N2; i++) t0[i] = montgomery_reduce((t1[i + ZEN_N2] - t1[i]) * MONT);
    for (unsigned i = ZEN_N2; i < ZEN_N; i++) t0[i] = montgomery_reduce((t1[i - ZEN_N2] + t1[i]) * MONT);
    int wraps = 0;
    for (unsigned i = 0; i < ZEN_N4; i++)
        wraps += (t0[i] & 1) ^ (t0[i + ZEN_N4] & 1) ^ (t0[i + 2*ZEN_N4] & 1) ^ (t0[i + 3*ZEN_N4] & 1);
    return wraps;
}
''')

open(f"{W}/hal_stub.c", "w").write('#include "drng.h"\nDRNG_ctx drng_algorithm;\nvoid hal_send_str(const char *s){(void)s;}\n')

open(f"{W}/m4_shim.c", "w").write(r'''
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "radix16_r2.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
void hal_send_str(const char *s) { (void)s; }

extern void ref_poly_ntt(int16_t *a);
extern void ref_poly_basemul_ntt(int16_t *r, int16_t *a, int16_t *b);
extern void ref_poly_intt(int16_t *a);
extern int16_t ref_montgomery_reduce(int32_t a);

void baseinv_asm(void){} void basemul_mq_asm(void){} void check_poly_inv_Zq_asm(void){}
void FastInversion(void){} void pointwise_add(void){} void poly_ciphertext_pack(void){}
void poly_compress(void){} void poly_generate_e(void){} void poly_generate_f(void){}
void poly_generate_g(void){} void poly_generate_gf(void){} void poly_generate_s(void){}
void poly_generate_se(void){} void poly_mul385_asm(void){} void poly_publickey_pack(void){}
void poly_publickey_unpack(void){} void poly_reduce_mq_asm(void){} void poly_secretkey_pack(void){}
void poly_unpack_f2_asm(void){} void poly_xor4_radix16(void){} void small_ntt_mq_asm_769(void){}
int get_random_number(DRNG_ctx *d, unsigned char *b, unsigned long long n){(void)d;(void)b;(void)n;return 0;}

static void do_cp(int16_t *t0, int16_t *t1) {
    int16_t tmp[ZEN_N];
    for (unsigned i = 0; i < ZEN_N2; i++) tmp[i] = ref_montgomery_reduce((int32_t)(t1[i + ZEN_N2] - t1[i]) * (-171));
    for (unsigned i = ZEN_N2; i < ZEN_N; i++) tmp[i] = ref_montgomery_reduce((int32_t)(t1[i - ZEN_N2] + t1[i]) * (-171));
    memcpy(t0, tmp, sizeof(tmp));
    for (unsigned i = 0; i < ZEN_N2; i++) t1[i] = (t0[i] & 1) ^ (t0[i + ZEN_N2] & 1);
}
#if ZEN_N == 2048
void poly_ntt(int16_t *a) { ref_poly_ntt(a); }
void poly_basemul_ntt(int16_t *r, int16_t *a, int16_t *b) { ref_poly_basemul_ntt(r, a, b); }
void poly_intt(int16_t *a) { ref_poly_intt(a); }
void poly_cp(int16_t *t0, int16_t *t1) { do_cp(t0, t1); }
#else
void small_ntt_asm_769(int16_t *a, const uint32_t *z) { (void)z; ref_poly_ntt(a); }
void basemul_asm(int16_t *r, const int16_t *a, const int16_t *b, const uint32_t *z) { (void)z; ref_poly_basemul_ntt(r, (int16_t*)a, (int16_t*)b); }
void small_invntt_asm_769(int16_t *a, const uint32_t *z) { (void)z; ref_poly_intt(a); }
void update_cp_asm(int16_t *t0, int16_t *t1) { do_cp(t0, t1); }
#endif

static inline uint32_t get_bit(const uint32_t *a, size_t idx) { return (a[idx >> 3] >> (4u * (idx & 7u))) & 1u; }
void r2_radix16_pack(uint32_t *out, const int16_t *in, size_t n) {
    memset(out, 0, R2_RADIX16_WORDS(n) * sizeof(uint32_t));
    for (size_t i = 0; i < n; i++) out[i >> 3] |= ((uint32_t)in[i] & 1u) << (4u * (i & 7u));
}
void r2_radix16_frombytes(uint32_t *out, const uint8_t *in, size_t n) {
    memset(out, 0, R2_RADIX16_WORDS(n) * sizeof(uint32_t));
    for (size_t i = 0; i < n; i++) out[i >> 3] |= (((uint32_t)in[i >> 3] >> (i & 7u)) & 1u) << (4u * (i & 7u));
}
void r2_radix16_tobytes(uint8_t *out, const uint32_t *in, size_t n) {
    memset(out, 0, n >> 3);
    for (size_t i = 0; i < n; i++) out[i >> 3] |= (uint8_t)(get_bit(in, i) << (i & 7u));
}
static void r2_mul_half(uint32_t *res, const uint32_t *a, const uint32_t *b, size_t n2, size_t n4) {
    int16_t prod[2048];
    memset(prod, 0, n2 * sizeof(int16_t));
    for (size_t i = 0; i < n2; i++) {
        if (!get_bit(a, i)) continue;
        for (size_t j = 0; j < n4; j++) prod[(i + j) & (n2 - 1)] ^= (int16_t)get_bit(b, j);
    }
    r2_radix16_pack(res, prod, n4);
}
#if ZEN_N == 512
void r2_radix16_mul_256x128(uint32_t *r, const uint32_t *a, const uint32_t *b) { r2_mul_half(r, a, b, 256, 128); }
#elif ZEN_N == 1024
void r2_radix16_mul_512x256(uint32_t *r, const uint32_t *a, const uint32_t *b) { r2_mul_half(r, a, b, 512, 256); }
#else
void r2_radix16_mul_1024x512(uint32_t *r, const uint32_t *a, const uint32_t *b) { r2_mul_half(r, a, b, 1024, 512); }
#endif
''')

open(f"{W}/drv.c", "w").write(r'''
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long long (*len_fn)(void);
typedef int (*kg_fn)(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *, const unsigned char *);
typedef int (*enc_fn)(unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
typedef int (*dec_fn)(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
typedef void (*pke_enc_fn)(unsigned char *, unsigned char *, unsigned char *, unsigned char *);
typedef void (*pke_dec_fn)(unsigned char *, unsigned char *, unsigned char *);
typedef int (*wc_fn)(unsigned char *, unsigned char *);

typedef struct {
    void *h; len_fn pk_len, sk_len, ct_len, ss_len;
    kg_fn kg; enc_fn enc; dec_fn dec; pke_enc_fn pke_enc; pke_dec_fn pke_dec; wc_fn wc;
} lib_t;

static void load(lib_t *L, const char *p, int pke_only) {
    memset(L, 0, sizeof(*L));
    L->h = dlopen(p, RTLD_NOW | RTLD_LOCAL);
    if (!L->h) { fprintf(stderr, "dlopen %s: %s\n", p, dlerror()); exit(2); }
    L->pke_dec = (pke_dec_fn)dlsym(L->h, "pke_dec");
    if (!pke_only) {
        L->pk_len = (len_fn)dlsym(L->h, "kem_get_pk_len_bytes");
        L->sk_len = (len_fn)dlsym(L->h, "kem_get_sk_len_bytes");
        L->ct_len = (len_fn)dlsym(L->h, "kem_get_ct_len_bytes");
        L->ss_len = (len_fn)dlsym(L->h, "kem_get_ss_len_bytes");
        L->kg = (kg_fn)dlsym(L->h, "kem_keygen_derand");
        L->enc = (enc_fn)dlsym(L->h, "kem_enc");
        L->dec = (dec_fn)dlsym(L->h, "kem_dec");
        L->pke_enc = (pke_enc_fn)dlsym(L->h, "pke_enc");
        L->wc = (wc_fn)dlsym(L->h, "zen_count_wraps");
    }
}

int main(int argc, char **argv) {
    (void)argc;
    const char *label = argv[1];
    size_t mlen = (size_t)strtoul(argv[2], NULL, 0);
    size_t f2off = (size_t)strtoul(argv[3], NULL, 0);
    lib_t ref, cref, cfix, cm4, cm4fix;
    load(&ref, argv[4], 0); load(&cref, argv[5], 0); load(&cfix, argv[6], 0);
    load(&cm4, argv[7], 1); load(&cm4fix, argv[8], 1);

    unsigned long long pklen = ref.pk_len(), sklen = ref.sk_len(), ctlen = ref.ct_len(), sslen = ref.ss_len();
    uint8_t *pk = calloc(1, pklen), *sk = calloc(1, sklen), *ct0 = calloc(1, ctlen), *ct = calloc(1, ctlen), *cur = calloc(1, ctlen);
    uint8_t *m0 = calloc(1, mlen), *mx = calloc(1, mlen), *mr = calloc(1, mlen), *mc = calloc(1, mlen), *mf = calloc(1, mlen), *mm = calloc(1, mlen), *mmf = calloc(1, mlen);
    uint8_t seed[64], eseed[64];
    for (int i = 0; i < 64; i++) { seed[i] = (uint8_t)(0x21 + i); eseed[i] = (uint8_t)(0x61 + i); }
    for (size_t i = 0; i < mlen; i++) m0[i] = (uint8_t)(0x5A + i * 3);

    unsigned long long pkl = pklen, skl = sklen;
    ref.kg(pk, &pkl, sk, &skl, seed);
    ref.pke_enc(pk, m0, eseed, ct0);
    for (size_t i = 0; i < mlen; i++) mx[i] = m0[i] ^ sk[f2off + i];

    int k0 = ref.wc(sk, ct0);
    ref.pke_dec(sk, ct0, mr); cref.pke_dec(sk, ct0, mc); cfix.pke_dec(sk, ct0, mf);
    cm4.pke_dec(sk, ct0, mm); cm4fix.pke_dec(sk, ct0, mmf);

    uint8_t *ss1 = calloc(1, sslen), *ss2 = calloc(1, sslen), *ctk = calloc(1, ctlen);
    unsigned long long l1 = sslen, l2 = sslen, lct = ctlen;
    int self_kem = (cref.enc(pk, pkl, ss1, &l1, ctk, &lct) == 0 && cref.dec(sk, skl, ctk, lct, ss2, &l2) == 0 && memcmp(ss1, ss2, sslen) == 0);
    int ok = (k0 == 0 && self_kem &&
              memcmp(mr, m0, mlen) == 0 && memcmp(mc, m0, mlen) == 0 && memcmp(mf, m0, mlen) == 0 &&
              memcmp(mm, m0, mlen) == 0 && memcmp(mmf, m0, mlen) == 0);
    printf("%s k=0 (honest): all_ok=%d self_kem=%d\n", label, ok, self_kem);

    memcpy(cur, ct0, ctlen);
    int last_pos = -1;
    for (int tk = 1; tk <= 3; tk++) {
        int found = 0;
        for (size_t pos = (size_t)(last_pos + 1); pos < (size_t)ctlen && !found; pos++) {
            for (int d = 1; d <= 255; d++) {
                memcpy(ct, cur, ctlen);
                ct[pos] = cur[pos] ^ (uint8_t)d;
                if (ref.wc(sk, ct) != tk) continue;
                ref.pke_dec(sk, ct, mr);
                if (memcmp(mr, m0, mlen) != 0) continue;
                cref.pke_dec(sk, ct, mc); cfix.pke_dec(sk, ct, mf);
                cm4.pke_dec(sk, ct, mm); cm4fix.pke_dec(sk, ct, mmf);
                const uint8_t *exp = (tk & 1) ? mx : m0;
                int c_ok = (memcmp(mc, exp, mlen) == 0), m_ok = (memcmp(mm, exp, mlen) == 0);
                int f_ok = (memcmp(mf, m0, mlen) == 0), mf_ok = (memcmp(mmf, m0, mlen) == 0);
                printf("%s k=%d (pos=%2zu d=0x%02x): ref==m:1 | cm4_ref==%s:%d | cm4_m4==%s:%d | ref_fix==m:%d | m4_fix==m:%d\n",
                       label, tk, pos, (unsigned)d, (tk & 1) ? "m^f2" : "m   ", c_ok, (tk & 1) ? "m^f2" : "m   ", m_ok, f_ok, mf_ok);
                ok &= (c_ok && m_ok && f_ok && mf_ok);
                memcpy(cur, ct, ctlen);
                last_pos = (int)pos + 5;
                found = 1;
                break;
            }
        }
        if (!found) ok = 0;
    }
    return ok ? 0 : 1;
}
''')
subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", f"{W}/drv.c", "-ldl", "-o", f"{W}/drv"], check=True)

for lvl, mlen, f2off in [("128", 16, 640), ("256", 32, 1280), ("512", 64, 2560)]:
    rd = f"{R}/ZEN_{lvl}"
    cd = f"{M}/ZEN_{lvl}/crypto_kem/ZEN-{lvl}/ref"
    md = f"{M}/ZEN_{lvl}/crypto_kem/ZEN-{lvl}/m4"
    cmn = f"{M}/ZEN_{lvl}/common"

    subprocess.run(["gcc", "-O2", "-fPIC", "-shared", "-std=c99", "-w", f"-I{rd}", f"{W}/ref_extra.c",
                    f"{rd}/auxfunc.c", f"{rd}/drng.c", f"{rd}/sample.c", f"{rd}/ntt.c", f"{rd}/poly.c",
                    f"{rd}/symmetric.c", f"{rd}/pke.c", f"{rd}/KEM_AlgorithmInstance.c", "-o", f"{W}/ref_{lvl}.so"], check=True)
    subprocess.run(["gcc", "-O3", "-fPIC", "-shared", "-std=c99", "-w", f"-I{cd}", f"-I{cmn}", f"{W}/hal_stub.c",
                    f"{cmn}/auxfunc.c", f"{cmn}/drng.c", f"{cd}/sample.c", f"{cd}/ntt.c", f"{cd}/poly.c",
                    f"{cd}/symmetric.c", f"{cd}/pke.c", f"{cd}/KEM_AlgorithmInstance.c", "-o", f"{W}/cref_{lvl}.so"], check=True)

    pke_fixed, nsub = re.subn(
        r"t2\[j\]\s*\^=\s*\(f2\[\(j \+ ZEN_N2 - idx0\) & \(ZEN_N2 - 1\)\] & \(-mask1\)\) \| \(f2\[\(j \+ ZEN_N2 - idx1\) & \(ZEN_N2 - 1\)\] & \(~\(-mask1\)\)\);",
        "t2[j] ^= (((f2[(j + ZEN_N2 - idx0) & (ZEN_N2 - 1)] & (-mask1)) | (f2[(j + ZEN_N2 - idx1) & (ZEN_N2 - 1)] & (~(-mask1)))) & (0u - (unsigned int)(uint16_t)t1[i]));",
        open(f"{cd}/pke.c").read(), count=1)
    assert nsub == 1
    open(f"{W}/cfix_{lvl}.c", "w").write(pke_fixed)
    subprocess.run(["gcc", "-O3", "-fPIC", "-shared", "-std=c99", "-w", f"-I{cd}", f"-I{cmn}", f"{W}/hal_stub.c",
                    f"{cmn}/auxfunc.c", f"{cmn}/drng.c", f"{cd}/sample.c", f"{cd}/ntt.c", f"{cd}/poly.c",
                    f"{cd}/symmetric.c", f"{W}/cfix_{lvl}.c", f"{cd}/KEM_AlgorithmInstance.c", "-o", f"{W}/cfix_{lvl}.so"], check=True)

    ntt_src = open(f"{rd}/ntt.c").read()
    for a, b in [("montgomery_reduce(", "ref_montgomery_reduce("), ("void poly_ntt(", "void ref_poly_ntt("),
                 ("void poly_basemul_ntt(", "void ref_poly_basemul_ntt("), ("void poly_intt(", "void ref_poly_intt(")]:
        ntt_src = ntt_src.replace(a, b)
    open(f"{W}/rntt_{lvl}.c", "w").write(ntt_src)
    subprocess.run(["gcc", "-O2", "-fPIC", "-std=c99", "-w", f"-I{rd}", "-c", f"{W}/rntt_{lvl}.c", "-o", f"{W}/rntt_{lvl}.o"], check=True)

    m4_poly = open(f"{md}/poly.c").read()
    unp = ['#include <stdint.h>\n#include <string.h>\n#include "params.h"\n']
    for fn in ("poly_secretkey_unpack", "poly_ciphertext_unpack", "poly_decompress"):
        unp.append(re.search(rf"void {fn}\s*\([^)]*\)\s*\{{.*?\n\}}", m4_poly, re.S).group(0))
    open(f"{W}/unp_{lvl}.c", "w").write("\n".join(unp))

    subprocess.run(["gcc", "-O3", "-fPIC", "-shared", "-std=c99", "-w", f"-I{md}", f"-I{cmn}",
                    f"{md}/pke.c", f"{W}/m4_shim.c", f"{W}/rntt_{lvl}.o", f"{W}/unp_{lvl}.c", "-o", f"{W}/cm4_{lvl}.so"], check=True)
    m4_fix, nsub2 = re.subn(r"\s*t1\[0\]\s*\^=\s*\(int16_t\)\(delta \^ 1u\);", "\n", open(f"{md}/pke.c").read(), count=1)
    assert nsub2 == 1
    open(f"{W}/m4fix_{lvl}.c", "w").write(m4_fix)
    subprocess.run(["gcc", "-O3", "-fPIC", "-shared", "-std=c99", "-w", f"-I{md}", f"-I{cmn}",
                    f"{W}/m4fix_{lvl}.c", f"{W}/m4_shim.c", f"{W}/rntt_{lvl}.o", f"{W}/unp_{lvl}.c", "-o", f"{W}/cm4fix_{lvl}.so"], check=True)

    subprocess.run([f"{W}/drv", f"ZEN-{lvl}", str(mlen), str(f2off),
                    f"{W}/ref_{lvl}.so", f"{W}/cref_{lvl}.so", f"{W}/cfix_{lvl}.so",
                    f"{W}/cm4_{lvl}.so", f"{W}/cm4fix_{lvl}.so"], check=True)

# 3. Pure-Python exact single-wrap DFR calculation (uniform-message model of spec §5.3)
def dist_add(a, b):
    out = {}
    for k1, v1 in a.items():
        for k2, v2 in b.items():
            out[k1 + k2] = out.get(k1 + k2, 0.0) + v1 * v2
    return {k: v for k, v in out.items() if v > 1e-160}

def dist_pow(d, e):
    res = {0: 1.0}
    base = dict(d)
    while e > 0:
        if e & 1: res = dist_add(res, base)
        e >>= 1
        if e > 0: base = dist_add(base, base)
    return res

def dist_B(k):
    d = {0: 1.0}
    b1 = {-1: 0.25, 0: 0.5, 1: 0.25}
    for _ in range(k): d = dist_add(d, b1)
    return d

def dist_S(a): return {-1: a, 0: 1.0 - 2 * a, 1: a}

e_comp = {}
for x in range(769):
    y = int((x * 256 + 769 / 2) / 769)
    z = int((y * 769 + 256 / 2) / 256)
    e = (z - x) % 769
    if e >= 769 / 2: e -= 769
    e_comp[e] = e_comp.get(e, 0.0) + 1.0 / 769

params = [
    ("ZEN-128", 512,  dist_add(dist_B(1), dist_S(1/8)), dist_B(1),    dist_add(dist_B(1), dist_S(3/32)), dist_B(2), -66.87),
    ("ZEN-256", 1024, dist_S(3/16),                     dist_S(1/8),  dist_B(1),                         dist_B(1), -92.58),
    ("ZEN-512", 2048, dist_S(3/32),                     dist_S(3/32), dist_S(1/8),                       dist_S(1/8), -95.96),
]
for name, n, dg, df, ds, de, exp_log2 in params:
    du = dist_add(de, e_comp)
    pair_gs = {}
    for s0, ps0 in ds.items():
        for s2, ps2 in ds.items():
            a, b, ps = s0 - s2, -(s0 + s2), ps0 * ps2
            for g0, pg0 in dg.items():
                for g2, pg2 in dg.items():
                    v = g0 * a + g2 * b
                    pair_gs[v] = pair_gs.get(v, 0.0) + ps * pg0 * pg2
    term_gs = dist_add(pair_gs, pair_gs)
    term_fum = {}
    for m in (0, 1):
        pp = {}
        for u0, pu0 in du.items():
            for u2, pu2 in du.items():
                a, b, pu = u0 - u2, -(u0 + u2 - m), pu0 * pu2
                for f0, pf0 in df.items():
                    for f2, pf2 in df.items():
                        v = f0 * a + f2 * b
                        pp[v] = pp.get(v, 0.0) + pu * pf0 * pf2
        pm = dist_add(pp, pp)
        for k, v in pm.items(): term_fum[k] = term_fum.get(k, 0.0) + 0.5 * v
    z = dist_pow(dist_add(term_gs, term_fum), n // 4)
    p1 = sum(v for k, v in z.items() if abs(k) >= 385)
    log2_dfr = math.log2(n * p1)
    print(f"single-wrap DFR {name}: Pr[|Z_0|>=385]=2^{math.log2(p1):.2f} -> E[wraps]=2^{log2_dfr:.2f}")
    assert abs(log2_dfr - exp_log2) < 0.05
PY

echo "ATTACK $id CONFIRMED: all 6 Cortex-M4 trees (ref/ x3 and m4/ x3) decode odd-wrap ciphertexts (k=1,3) to m^f2 while canceling on even k (k=0,2) and Reference + fixed controls recover m; honest single-wrap DFR collapses to 2^-66.87 (ZEN-128), 2^-92.58 (ZEN-256), 2^-95.96 (ZEN-512)"
exit 0
