#!/bin/sh
# kem-19-16 (Lore, GH #620): lore_poly_pack_q_split (poly.c) and overflow-bit
# packing in pack_sk and pack_ciphertext_ntt (indcpa.c) branch on coeff < 255,
# (total_overflow_bits % 8) == 0, coeff == 256, and secret-length overflow bit
# streams across all 24/24 Reference, AVX2, and NEON trees on:
#   (1) long-term secret s_crt_ntt in pack_sk during kem_keygen, and
#   (2) secret-key-derived unpublished re-encryption cmp during kem_dec FO
#       re-encryption on invalid/chosen ciphertexts.
# (pack_pk_ntt in kem_keygen and pack_ciphertext_ntt in kem_enc serialize
# directly returned public outputs pk and ct, and are not secret leaks.)
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-19-16"
fail() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

CLANG=""
for c in "${CLANG_BIN:-}" /usr/bin/clang clang; do
    [ -n "$c" ] || continue
    if command -v "$c" >/dev/null 2>&1 && "$c" --version 2>/dev/null | grep -q 'Target: x86_64'; then
        CLANG=$c
        break
    fi
done
[ -n "$CLANG" ] || { printf 'SKIP %s: x86_64 clang unavailable\n' "$ID"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem19_pack_q_split.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$ROOT/kem-19/Implementations and Test_Vectors/Implementations" "$TMP/_impl"
IMPL="$TMP/_impl"

# 1. All-24-tree source audit (8 Reference + 8 AVX + 8 NEON)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || fail "24-tree source audit failed"
import hashlib, pathlib, re, sys

impl = pathlib.Path(sys.argv[1])
trees = sorted(p.parent for p in impl.rglob("poly.c") if "Lore-L" in str(p))
assert len(trees) == 24, f"expected 24 Lore trees, found {len(trees)}"

def extract_fn(txt: str, name: str) -> str:
    m = re.search(rf"\b{name}\s*\([^)]*\)\s*\{{", txt)
    assert m, f"missing {name}"
    i = m.end() - 1
    depth = 0
    for k in range(i, len(txt)):
        if txt[k] == "{":
            depth += 1
        elif txt[k] == "}":
            depth -= 1
            if depth == 0:
                body = txt[m.start() : k + 1]
                body = re.sub(r"//.*", "", body)
                body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
                return re.sub(r"\s+", " ", body).strip()
    raise AssertionError(f"unclosed {name}")

p_hashes = set()
sk_hashes = set()
for t in trees:
    ptxt = (t / "poly.c").read_text(encoding="utf-8", errors="replace")
    itxt = (t / "indcpa.c").read_text(encoding="utf-8", errors="replace")
    pfn = extract_fn(ptxt, "lore_poly_pack_q_split")
    skfn = extract_fn(itxt, "pack_sk")
    ctfn = extract_fn(itxt, "pack_ciphertext_ntt")
    assert "if (coeff < 255)" in pfn and "if (coeff == 256)" in pfn
    assert "lore_poly_pack_q_split(" in skfn and "for (size_t k = 0; k < bits_written; k++)" in skfn
    assert "lore_poly_pack_q_split(" in ctfn and "for (size_t k = 0; k < bits_written; k++)" in ctfn
    p_hashes.add(hashlib.sha256(pfn.encode()).hexdigest()[:12])
    sk_hashes.add(hashlib.sha256(skfn.encode()).hexdigest()[:12])

assert len(p_hashes) == 1 and len(sk_hashes) == 1, (p_hashes, sk_hashes)
print(f"source: verified identical lore_poly_pack_q_split ({next(iter(p_hashes))}), pack_sk ({next(iter(sk_hashes))}), and pack_ciphertext_ntt q_poly split loop across all 24/24 Ref/AVX/NEON trees")
PY

# Create constant-time wire-compatible patched lore_poly_pack_q_split control in $TMP
D2="$IMPL/Reference_Implementation/Lore-SHAKE/Lore-L2"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$D2/poly.c" "$TMP/poly_pat_L2.c" <<'PY'
import pathlib, sys

txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").replace("\r\n", "\n")
start = txt.index("size_t lore_poly_pack_q_split(")
end = txt.index("/*************************************************\n* Name:        lore_poly_unpack_q_split")
rep = """size_t lore_poly_pack_q_split(unsigned char main_buf[LORE_N], unsigned char *overflow_buf, const poly *p) {
    uint32_t total_overflow_bits = 0;
    const size_t ovf_bytes = LORE_N / 8 + 1;
    memset(overflow_buf, 0, ovf_bytes);

    for (int j = 0; j < LORE_N; ++j) {
        int32_t coeff = (int32_t)barrett_reduce(p->coeffs[j]);
        coeff += (coeff >> 31) & LORE_Q;
        uint32_t ge255 = (uint32_t)((254 - coeff) >> 31);
        uint32_t eq256 = (uint32_t)((255 - coeff) >> 31);
        __asm__ __volatile__("" : "+r"(ge255), "+r"(eq256));
        main_buf[j] = (unsigned char)(((uint32_t)coeff & ~ge255) | (0xFFU & ge255));

        uint32_t target_byte = total_overflow_bits >> 3;
        uint32_t target_bit = total_overflow_bits & 7U;
        uint32_t bit_val = eq256 & 1U;
        uint32_t shift_mask = 0U;
        for (uint32_t s = 0; s < 8U; ++s) {
            uint32_t eq_s = 0U - (uint32_t)(((target_bit ^ s) - 1U) >> 31);
            __asm__ __volatile__("" : "+r"(eq_s));
            shift_mask |= (bit_val << s) & eq_s;
        }
        for (size_t b = 0; b < ovf_bytes; ++b) {
            uint32_t eq_b = 0U - (uint32_t)((((uint32_t)b ^ target_byte) - 1U) >> 31);
            __asm__ __volatile__("" : "+r"(eq_b));
            overflow_buf[b] |= (unsigned char)(shift_mask & eq_b & ge255);
        }
        total_overflow_bits += ge255 & 1U;
    }
    return (size_t)total_overflow_bits;
}

"""
pathlib.Path(sys.argv[2]).write_text(txt[:start] + rep + txt[end:], encoding="utf-8")
PY

# 2. Disassembly check on Reference (-O2, -O3) and AVX (-O3 -mavx2) Lore-SHAKE-L2 under GCC and Clang
AD2="$IMPL/Optimized_Implementation/AVX/Lore-SHAKE-AVX/Lore-L2"
gcc -O2 -DLORE_LEVEL=2 -w -I"$D2" -c "$D2/poly.c" -o "$TMP/ref_gO2.o" &
gcc -O3 -fomit-frame-pointer -DLORE_LEVEL=2 -w -I"$D2" -c "$D2/poly.c" -o "$TMP/ref_gO3.o" &
"$CLANG" -O2 -DLORE_LEVEL=2 -w -I"$D2" -c "$D2/poly.c" -o "$TMP/ref_cO2.o" &
"$CLANG" -O3 -fomit-frame-pointer -DLORE_LEVEL=2 -w -I"$D2" -c "$D2/poly.c" -o "$TMP/ref_cO3.o" &
gcc -O3 -fomit-frame-pointer -mavx2 -DLORE_LEVEL=2 -DLORE_USE_AVX2_SHAKE -w -I"$AD2" -c "$AD2/poly.c" -o "$TMP/avx_gO3.o" &
"$CLANG" -O3 -fomit-frame-pointer -mavx2 -DLORE_LEVEL=2 -DLORE_USE_AVX2_SHAKE -w -I"$AD2" -c "$AD2/poly.c" -o "$TMP/avx_cO3.o" &
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "disassembly check failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])

def count_jcc(name):
    txt = subprocess.check_output(["objdump", "-d", str(tmp / name)], text=True)
    in_fn = False
    hits = 0
    for ln in txt.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", ln)
        if m:
            in_fn = "poly_pack_q_split" in m.group(1)
            continue
        if in_fn and re.search(r"\tj(?!mp\b)[a-z]+\s", ln):
            hits += 1
    return hits

vals = [count_jcc(n) for n in ("ref_gO2.o", "ref_gO3.o", "ref_cO2.o", "ref_cO3.o", "avx_gO3.o", "avx_cO3.o")]
assert all(v >= 4 for v in vals), vals
print(f"disasm Lore-SHAKE-L2 lore_poly_pack_q_split jcc: Ref(gO2={vals[0]}, gO3={vals[1]}, cO2={vals[2]}, cO3={vals[3]}), AVX(gO3={vals[4]}, cO3={vals[5]})")
PY

# 3. Dynamic Valgrind Memcheck: unit lore_poly_pack_q_split (vs CT patch) + live kem_keygen pack_sk & kem_dec invalid-ct FO re-enc
cat > "$TMP/drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "api.h"
#include "bch_codec.h"
#include "drng.h"
#include "indcpa.h"
#include "params.h"
#include "poly.h"

DRNG_ctx drng_algorithm;
static int g_wrap_taint = 0; /* 1: public pack_pk calls; 2: secret pack_sk calls; 3: all FO calls */
static size_t g_wrap_calls = 0;
static int g_decode_calls = 0;
static int g_last_num_err = -999;

extern int __real_decode_bch(struct bch_control *bch, const uint8_t *data, unsigned int len,
                             const uint8_t *recv_ecc, const uint8_t *calc_ecc,
                             const unsigned int *syn, unsigned int *errloc);
int __wrap_decode_bch(struct bch_control *bch, const uint8_t *data, unsigned int len,
                      const uint8_t *recv_ecc, const uint8_t *calc_ecc,
                      const unsigned int *syn, unsigned int *errloc)
{
    int rc = __real_decode_bch(bch, data, len, recv_ecc, calc_ecc, syn, errloc);
    g_decode_calls++;
    g_last_num_err = rc;
    return rc;
}

static int probe_dec_raw(unsigned char *mu, const unsigned char *ct, const unsigned char *sk)
{
    g_decode_calls = 0;
    g_last_num_err = -999;
    indcpa_dec(mu, ct, sk);
    return (g_decode_calls == 1) ? 0 : -1;
}

static int probe_dec(unsigned char *mu, const unsigned char *ct, const unsigned char *sk)
{
    if (probe_dec_raw(mu, ct, sk) != 0) return -1;
    return (g_last_num_err >= 0 && g_last_num_err <= LORE_BCH_T) ? 0 : -1;
}

extern size_t __real_lore_ref_lore_poly_pack_q_split(unsigned char main_buf[LORE_N],
                                                     unsigned char *overflow_buf,
                                                     const poly *p);

size_t __wrap_lore_ref_lore_poly_pack_q_split(unsigned char main_buf[LORE_N],
                                              unsigned char *overflow_buf,
                                              const poly *p)
{
    g_wrap_calls++;
    int do_taint = (g_wrap_taint == 3) ||
                   (g_wrap_taint == 1 && g_wrap_calls <= LORE_K) ||
                   (g_wrap_taint == 2 && g_wrap_calls > LORE_K);
    poly copy = *p;
    if (do_taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(&copy, sizeof(copy));
    }
    size_t bits = __real_lore_ref_lore_poly_pack_q_split(main_buf, overflow_buf, &copy);
    if (do_taint) {
        VALGRIND_MAKE_MEM_DEFINED(main_buf, LORE_N);
    }
    return bits;
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "unit_clean";
    if (strncmp(mode, "unit_", 5) == 0) {
        poly p;
        unsigned char main_buf[LORE_N];
        unsigned char ovf_buf[LORE_N / 8 + 4];
        memset(ovf_buf, 0, sizeof(ovf_buf));
        for (int i = 0; i < LORE_N; i++) {
            p.coeffs[i] = (int16_t)((i * 19 + 240) % LORE_Q);
        }
        if (strcmp(mode, "unit_taint") == 0) {
            VALGRIND_MAKE_MEM_UNDEFINED(&p, sizeof(p));
        }
        size_t nb = __real_lore_ref_lore_poly_pack_q_split(main_buf, ovf_buf, &p);
        VALGRIND_MAKE_MEM_DEFINED(main_buf, sizeof(main_buf));
        VALGRIND_MAKE_MEM_DEFINED(ovf_buf, sizeof(ovf_buf));
        VALGRIND_MAKE_MEM_DEFINED(&nb, sizeof(nb));
        uint32_t h = (uint32_t)nb;
        for (int i = 0; i < LORE_N; i++) h = h * 131U + main_buf[i];
        for (size_t i = 0; i < (nb + 7) / 8; i++) h = h * 131U + ovf_buf[i];
        printf("nb=%zu h=%08x\n", nb, h);
        return 0;
    }

    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x29 + i * 7);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned char pk1[CRYPTO_PUBLICKEYBYTES], sk1[CRYPTO_SECRETKEYBYTES];
    unsigned char pk2[CRYPTO_PUBLICKEYBYTES], sk2[CRYPTO_SECRETKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES];
    unsigned char ss0[CRYPTO_BYTES], ss1[CRYPTO_BYTES];

    /* indcpa_keypair_derand calls public pack_pk_ntt first (indcpa.c:410),
       then secret pack_sk (:411), with LORE_K q_split calls in each. */
    g_wrap_calls = 0;
    if (strcmp(mode, "keygen_public_taint") == 0) g_wrap_taint = 1;
    if (strcmp(mode, "keygen_taint") == 0) g_wrap_taint = 2;
    if (crypto_kem_keypair(pk1, sk1) != 0) return 2;
    g_wrap_taint = 0;
    VALGRIND_MAKE_MEM_DEFINED(pk1, sizeof(pk1));
    VALGRIND_MAKE_MEM_DEFINED(sk1, sizeof(sk1));
    if (strcmp(mode, "keygen_public_taint") == 0 ||
        strcmp(mode, "keygen_taint") == 0 || strcmp(mode, "keygen_clean") == 0) {
        printf("keygen_calls=%zu expected=%d\n", g_wrap_calls, 2 * LORE_K);
        return (g_wrap_calls == 2 * LORE_K) ? 0 : 8;
    }

    if (crypto_kem_keypair(pk2, sk2) != 0) return 3;
    if (crypto_kem_enc(ct, ss0, pk1) != 0) return 4;

    /* Flip 1 byte in cv region to produce an invalid ciphertext within BCH radius t where mu' depends on sk */
    ct[CRYPTO_CIPHERTEXTBYTES - 1] ^= 0x01U;
    unsigned char mu1[LORE_MSG_BYTES], mu2[LORE_MSG_BYTES];
    /* The decapsulation key must remain within BCH radius. The second key is
       only a message-dependence control and may return num_err = -1. */
    if (probe_dec(mu1, ct, sk1) != 0 || probe_dec_raw(mu2, ct, sk2) != 0) return 6;
    if (memcmp(mu1, mu2, sizeof(mu1)) == 0) return 6;

    g_wrap_calls = 0;
    g_decode_calls = 0;
    g_last_num_err = -999;
    g_wrap_taint = (strcmp(mode, "dec_invalid_taint") == 0) ? 3 : 0;
    int rc = crypto_kem_dec(ss1, ct, sk1);
    g_wrap_taint = 0;
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss1, sizeof(ss1));
    printf("dec_calls=%zu expected=%d decode_calls=%d num_err=%d\n",
           g_wrap_calls, LORE_K, g_decode_calls, g_last_num_err);
    int radius_ok = (g_decode_calls == 1 && g_last_num_err >= 0 && g_last_num_err <= LORE_BCH_T);
    return (rc == 0 && memcmp(ss0, ss1, sizeof(ss0)) != 0 &&
            g_wrap_calls == LORE_K && radius_ok) ? 0 : 7;
}
EOF

build_pack_bin() {
    cc="$1"; opt="$2"; poly_c="$3"; out="$4"
    # shellcheck disable=SC2086
    "$cc" $opt -g -w -DLORE_LEVEL=2 -DLORE_USE_API_PKC_DRNG -I"$D2" \
        "$TMP/drv.c" "$D2/kem.c" "$D2/pke.c" "$D2/indcpa.c" "$D2/polyvec.c" \
        "$poly_c" "$D2/ntt.c" "$D2/sampler.c" "$D2/reduce.c" "$D2/symmetric-shake.c" \
        "$D2/fips202.c" "$D2/toomcook.c" "$D2/verify.c" "$D2/bch_codec.c" "$D2/randombytes.c" \
        "$D2/drng.c" -Wl,--wrap=lore_ref_lore_poly_pack_q_split -Wl,--wrap=decode_bch -o "$out"
}

build_pack_bin gcc "-O3 -fomit-frame-pointer" "$D2/poly.c" "$TMP/bin_g" &
build_pack_bin "$CLANG" "-O2" "$D2/poly.c" "$TMP/bin_c" &
build_pack_bin gcc "-O3 -fomit-frame-pointer" "$TMP/poly_pat_L2.c" "$TMP/bin_pat" &
wait

VG="valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0"
$VG "$TMP/bin_g" unit_clean >"$TMP/u_clean.out" 2>"$TMP/u_clean.err" &
$VG "$TMP/bin_g" unit_taint >"$TMP/u_g.out" 2>"$TMP/u_g.err" &
$VG "$TMP/bin_c" unit_taint >"$TMP/u_c.out" 2>"$TMP/u_c.err" &
$VG "$TMP/bin_pat" unit_taint >"$TMP/u_pat.out" 2>"$TMP/u_pat.err" &
$VG "$TMP/bin_g" keygen_clean >"$TMP/kg_clean.out" 2>"$TMP/kg_clean.err" &
$VG "$TMP/bin_g" keygen_public_taint >"$TMP/kg_public.out" 2>"$TMP/kg_public.err" &
$VG "$TMP/bin_g" keygen_taint >"$TMP/kg_taint.out" 2>"$TMP/kg_taint.err" &
$VG "$TMP/bin_g" dec_invalid_clean >"$TMP/fo_clean.out" 2>"$TMP/fo_clean.err" &
$VG "$TMP/bin_g" dec_invalid_taint >"$TMP/fo_taint.out" 2>"$TMP/fo_taint.err" &
wait

cmp -s "$TMP/u_clean.out" "$TMP/u_pat.out" || fail "wire-compatible CT patch altered packed output"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "Valgrind verification failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])

def parse_vg(fn):
    txt = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{fn}: missing ERROR SUMMARY"
    return int(m.group(1)), int(m.group(2)), txt

assert parse_vg("u_clean.err")[:2] == (0, 0)
assert parse_vg("u_pat.err")[:2] == (0, 0)
assert parse_vg("kg_clean.err")[:2] == (0, 0)
assert parse_vg("fo_clean.err")[:2] == (0, 0)

ug = parse_vg("u_g.err")
uc = parse_vg("u_c.err")
kg_public = parse_vg("kg_public.err")
kg = parse_vg("kg_taint.err")
fo = parse_vg("fo_taint.err")
assert ug[0] >= 500 and "lore_poly_pack_q_split" in ug[2], ug[:2]
assert uc[0] >= 500 and "lore_poly_pack_q_split" in uc[2], uc[:2]
assert kg_public[0] > 0 and "pack_pk_ntt" in kg_public[2], kg_public[:2]
assert kg[0] >= 500 and "lore_poly_pack_q_split" in kg[2] and "pack_sk" in kg[2], kg[:2]
assert "pack_pk_ntt" not in kg[2], "secret-only keygen taint leaked into public pack_pk_ntt"
assert fo[0] >= 500 and "lore_poly_pack_q_split" in fo[2] and "pack_ciphertext_ntt" in fo[2], fo[:2]
for fn in ("kg_clean.out", "kg_public.out", "kg_taint.out"):
    out = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    assert "keygen_calls=4 expected=4" in out, (fn, out)
for fn in ("fo_clean.out", "fo_taint.out"):
    out = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"dec_calls=(\d+) expected=(\d+) decode_calls=(\d+) num_err=(-?\d+)", out)
    assert m and m.group(1) == m.group(2) == "2" and m.group(3) == "1", (fn, out)
    assert 0 <= int(m.group(4)) <= 28, (fn, out)
print(
    f"valgrind(Lore-SHAKE-L2): unit_pack_q_split(clean=0/0, gcc_-O3={ug[0]}/{ug[1]}, clang_-O2={uc[0]}/{uc[1]}, CT_wire_patch=0/0); "
    f"public_pack_pk_taint_control={kg_public[0]}/{kg_public[1]} (not a secret finding); "
    f"secret_only_kem_keygen_pack_sk={kg[0]}/{kg[1]}; kem_dec_invalid_ct_FO_pack_ciphertext_ntt={fo[0]}/{fo[1]}; BCH num_err in radius"
)
PY

printf 'CONFIRMED %s: source audit covers all 24/24 Lore trees; representative Lore-SHAKE-L2 builds confirm secret-only pack_sk and invalid-ct FO pack_ciphertext_ntt branches (public pack_pk calls separated; BCH radius asserted; wire-compatible masked unit control = 0/0)\n' "$ID"
exit 0
