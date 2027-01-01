#!/bin/sh
# kem-31-16 (QIMEN-PIKE, GH #619): decrypt() (pike_compressed.c:856-875,
# reached unconditionally from kem_dec at KEM_AlgorithmInstance.c:227 before
# FO validation at :245) passes long-term secret-key scalars
# sk->{deg, alpha, beta, iota} to variable-time GMP ibz_invmod (mpz_invert,
# variable-step Lehmer/binary-extended-GCD) and ibz_mod (mpz_mod) on every
# decapsulation across all 6/6 Reference and Optimized NGCC-{1,2,3} trees,
# where TORSION_D is composite at NGCC-1 (180 bits) and NGCC-3 (831 bits =
# 13 limbs).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-31-16"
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

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem31_dec_gmp_invmod.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$ROOT/kem-31/Implementations/Implementations" "$TMP/_ref"
ln -s "$ROOT/kem-31/Implementations/Optimized_Implementation" "$TMP/_opt"
REF="$TMP/_ref"
OPT="$TMP/_opt"

cat > "$TMP/chk_gmp.c" <<'EOF'
#include <gmp.h>
int main(void) { mpz_t a; mpz_init(a); mpz_clear(a); return 0; }
EOF
gcc "$TMP/chk_gmp.c" -lgmp -o "$TMP/chk_gmp" 2>/dev/null || {
    printf 'SKIP %s: libgmp unavailable\n' "$ID"
    exit 77
}

# 1. Two shared roots / six configurations source audit + TORSION_D checks
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$REF" "$OPT" <<'PY' || fail "shared-root source / TORSION_D audit failed"
import hashlib, pathlib, re, sys

ref, opt = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
for rel in (
    "src/pike/ref/pikex_compressed/pike_compressed.c",
    "src/intbig/ref/generic/intbig.c",
    "src/ngcc/common/KEM_AlgorithmInstance.c",
):
    assert hashlib.sha256((ref / rel).read_bytes()).digest() == hashlib.sha256((opt / rel).read_bytes()).digest(), rel

pc = (ref / "src/pike/ref/pikex_compressed/pike_compressed.c").read_text(encoding="utf-8").splitlines()
assert "ibz_invmod(&deg_alpha_inv, &deg_alpha_inv, &TORSION_PLUS_2POWER);" in pc[861], pc[861]
assert "ibz_invmod(&deg_beta_inv, &deg_beta_inv, &TORSION_PLUS_2POWER);" in pc[862], pc[862]
assert "ibz_mod(&d, &d, &TORSION_D);" in pc[866], pc[866]
assert "ibz_invmod(&d, &d, &TORSION_D);" in pc[874], pc[874]

ib = (ref / "src/intbig/ref/generic/intbig.c").read_text(encoding="utf-8").splitlines()
assert "mpz_mod(*r, *a, *b);" in ib[316], ib[316]
assert "return (mpz_invert(*inv, *a, *mod) ? 1 : 0);" in ib[927], ib[927]

# Parse TORSION_D from both shared roots and check compositeness in every level.
def torsion_info(base):
    info = []
    for lvl in (1, 2, 3):
        tc = (base / f"src/precomp/ref/NGCC_{lvl}/torsion_constants.c").read_text(encoding="utf-8")
        sec64 = tc.split("#elif 8*DIGIT_LEN == 64", 1)[1]
        m = re.search(r"const ibz_t TORSION_D\s*=\s*.*?_mp_d\s*=\s*\(mp_limb_t\[\]\)\s*\{([^}]+)\}", sec64)
        assert m, f"could not parse 64-bit TORSION_D in {base}/NGCC_{lvl}"
        limbs = [int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\b\d+\b", m.group(1))]
        val = 0
        for idx, limb in enumerate(limbs):
            val |= limb << (64 * idx)
        bits = val.bit_length()
        is_prp = pow(2, val - 1, val) == 1
        info.append((lvl, bits, (bits + 63) // 64, is_prp))
    return info

info = torsion_info(ref)
opt_info = torsion_info(opt)
assert opt_info == info, (info, opt_info)
assert info[0][1] == 180 and not info[0][3], info[0]
assert info[1][1] == 283 and info[1][3], info[1]
assert info[2][1] == 831 and info[2][2] == 13 and not info[2][3], info[2]
print(
    f"source+constants: verified byte-identical shared C files and equal Reference/Optimized TORSION_D values across all 6 configurations; "
    f"TORSION_D: NGCC-1={info[0][1]}b(composite), NGCC-2={info[1][1]}b(PRP), NGCC-3={info[2][1]}b/{info[2][2]}limbs(composite)"
)
PY

pike_flags() {
    sr="$1"; ir="$2"; lvl="$3"
    printf '%s' \
        "-DALGORITHM_INSTANCE=\"NGCC-$lvl\" -DNGCC_PIKE_LEVEL=$lvl -DOUTPUT_BLANK_TEST_VECTORS=0 \
        -DPIKE_XOF_BACKEND=2 -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX \
        -I$sr/ngcc/common -I$ir -I$sr/common/generic/include \
        -I$sr/intbig/ref/generic/include -I$sr/quaternion/ref/generic/include \
        -I$sr/precomp/ref/NGCC_$lvl/include -I$sr/klpt/ref/include \
        -I$sr/gf/ref/include -I$sr/ec/ref/include \
        -I$sr/hd/ref/include -I$sr/id2iso/ref/include \
        -I$sr/pike/ref/include -I$sr/pike/ref/pikex_compressed/include"
}

# 2. Disassembly check on decrypt() in pike_compressed.o under GCC (-O2, -O3) and Clang (-O2, -O3)
R1_FLAGS=$(pike_flags "$REF/src" "$REF/include" 1)
# shellcheck disable=SC2086
gcc -O2 -std=gnu11 -w $R1_FLAGS -c "$REF/src/pike/ref/pikex_compressed/pike_compressed.c" -o "$TMP/pc_gO2.o" &
# shellcheck disable=SC2086
gcc -O3 -std=gnu11 -w $R1_FLAGS -c "$REF/src/pike/ref/pikex_compressed/pike_compressed.c" -o "$TMP/pc_gO3.o" &
# shellcheck disable=SC2086
"$CLANG" -O2 -std=gnu11 -w $R1_FLAGS -c "$REF/src/pike/ref/pikex_compressed/pike_compressed.c" -o "$TMP/pc_cO2.o" &
# shellcheck disable=SC2086
"$CLANG" -O3 -std=gnu11 -w $R1_FLAGS -c "$REF/src/pike/ref/pikex_compressed/pike_compressed.c" -o "$TMP/pc_cO3.o" &
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "disassembly check failed"
import pathlib, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
for tag in ("pc_gO2.o", "pc_gO3.o", "pc_cO2.o", "pc_cO3.o"):
    dis = subprocess.check_output(["objdump", "-dr", "--disassemble=decrypt", str(tmp / tag)], text=True)
    n_inv = dis.count("ibz_invmod")
    n_mod = dis.count("ibz_mod")
    assert n_inv >= 3 and n_mod >= 4, (tag, n_inv, n_mod)
print(f"disasm(NGCC-1 decrypt, GCC & Clang -O2/-O3): calls ibz_invmod={n_inv}, ibz_mod={n_mod}")
PY

# 3. Dynamic Valgrind Memcheck:
#    (a) Unmodified intbig.c + torsion_constants.c preamble check across NGCC-1 (GCC & Clang -O2)
#    (b) Live NGCC-1 decrypt() (GCC -O2) tainting ONLY sk->{deg,alpha,beta,iota}, stopping after
#        pike_compressed.c:875 via --wrap=ibz_to_digits so runtime stays ~1.5s while exercising
#        actual keygen/encrypt/sk_decode/decrypt(:832-875)!
cat > "$TMP/drv_live.c" <<'EOF'
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "intbig.h"
#include "pike_compressed.h"
#include "torsion_constants.h"

DRNG_ctx drng_algorithm;
static int g_stop_after_preamble = 0;
static jmp_buf g_jmp;

extern void __real_ibz_to_digits(digit_t *target, const ibz_t *ibz);
void __wrap_ibz_to_digits(digit_t *target, const ibz_t *ibz)
{
    if (g_stop_after_preamble && ibz == &TORSION_D) {
        /* Reached pike_compressed.c:883 immediately after :856-875 GMP secret preamble! */
        longjmp(g_jmp, 1);
    }
    __real_ibz_to_digits(target, ibz);
}

typedef struct {
    unsigned char sk_bytes[PIKE_COMPRESSED_SK_ENCODED_BYTES];
    unsigned char ct_bytes[PIKE_COMPRESSED_CT_ENCODED_BYTES];
} Fixture;

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx_path = argv[2];

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48], enc_seed[PIKE_COMPRESSED_SHARED_SECRET_BYTES], m[PIKE_COMPRESSED_SHARED_SECRET_BYTES];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x21 + i);
        for (int i = 0; i < PIKE_COMPRESSED_SHARED_SECRET_BYTES; i++) {
            enc_seed[i] = (unsigned char)(0x61 + i);
            m[i] = (unsigned char)(0x91 + i);
        }
        if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 3;
        pike_sk_t sk; pike_pk_t pk; pike_ct_t ct;
        memset(&sk, 0, sizeof(sk)); memset(&pk, 0, sizeof(pk)); memset(&ct, 0, sizeof(ct));
        if (keygen(&sk, &pk) != 1) return 4;
        if (encrypt(&ct, &pk, m, sizeof(m), enc_seed, sizeof(enc_seed)) != 1) return 5;
        Fixture fx;
        sk_encode(fx.sk_bytes, &sk);
        ct_encode(fx.ct_bytes, &ct);
        FILE *fp = fopen(fx_path, "wb");
        if (!fp || fwrite(&fx, sizeof(fx), 1, fp) != 1) return 6;
        fclose(fp);
        return 0;
    }

    Fixture fx;
    FILE *fp = fopen(fx_path, "rb");
    if (!fp || fread(&fx, sizeof(fx), 1, fp) != 1) return 7;
    fclose(fp);

    pike_sk_t sk;
    pike_ct_t ct;
    memset(&sk, 0, sizeof(sk));
    memset(&ct, 0, sizeof(ct));
    sk_decode(&sk, fx.sk_bytes);
    ct_decode(&ct, fx.ct_bytes);

    if (strcmp(mode, "taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk.deg, sizeof(sk.deg));
        VALGRIND_MAKE_MEM_UNDEFINED(sk.alpha, sizeof(sk.alpha));
        VALGRIND_MAKE_MEM_UNDEFINED(sk.beta, sizeof(sk.beta));
        VALGRIND_MAKE_MEM_UNDEFINED(sk.iota, sizeof(sk.iota));
    }

    unsigned char m_out[PIKE_COMPRESSED_SHARED_SECRET_BYTES];
    size_t m_len = 0;
    g_stop_after_preamble = 1;
    if (setjmp(g_jmp) == 0) {
        (void)decrypt(m_out, &m_len, &ct, &sk);
        return 8;
    }
    g_stop_after_preamble = 0;
    return 0;
}
EOF

PIKE_COMMON="ngcc/common/KEM_AlgorithmInstance.c ngcc/common/drng.c ngcc/common/auxfunc.c \
common/generic/aes_c.c common/generic/fips202.c common/generic/pike_hash.c \
common/generic/tools.c intbig/ref/generic/intbig.c \
quaternion/ref/generic/algebra.c quaternion/ref/generic/ideal.c \
quaternion/ref/generic/dim4.c quaternion/ref/generic/dim2.c \
quaternion/ref/generic/integers.c quaternion/ref/generic/lattice.c \
quaternion/ref/generic/finit.c quaternion/ref/generic/printer.c \
quaternion/ref/generic/lll.c quaternion/ref/generic/matkermod.c \
klpt/ref/klptx/tools.c gf/ref/gfx/fp2.c gf/ref/gfx/mp.c \
ec/ref/pike_ecx/ec.c ec/ref/ecx/kps.c ec/ref/ecx/xisog.c ec/ref/ecx/xeval.c \
ec/ref/ecx/isog_chains.c ec/ref/pike_ecx/basis.c ec/ref/ecx/biextension.c \
hd/ref/hdx/hd.c hd/ref/hdx/theta_structure.c hd/ref/hdx/theta_isogenies.c \
id2iso/ref/id2isox/id2iso.c pike/ref/pikex_compressed/pike_compressed.c \
gf/ref/NGCC_1/fp_p479.c \
precomp/ref/NGCC_1/gf_constants.c precomp/ref/NGCC_1/torsion_constants.c \
precomp/ref/NGCC_1/endomorphism_action.c precomp/ref/NGCC_1/klpt_constants.c \
precomp/ref/NGCC_1/quaternion_data.c"

R1_SRCS=""
for f in $PIKE_COMMON; do R1_SRCS="$R1_SRCS $REF/src/$f"; done

# shellcheck disable=SC2086
gcc -O2 -g -DNDEBUG -std=gnu11 -w $R1_FLAGS "$TMP/drv_live.c" $R1_SRCS \
    -Wl,--wrap=ibz_to_digits -lgmp -o "$TMP/pike_gcc" &
# shellcheck disable=SC2086
"$CLANG" -O2 -g -DNDEBUG -std=gnu11 -w $R1_FLAGS "$TMP/drv_live.c" $R1_SRCS \
    -Wl,--wrap=ibz_to_digits -lgmp -o "$TMP/pike_clang" &
wait

"$TMP/pike_gcc" gen "$TMP/fx.bin" || fail "NGCC-1 fixture generation failed"

VG="valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0"
$VG "$TMP/pike_gcc" clean "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_g_clean.err" &
$VG "$TMP/pike_gcc" taint "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_g_taint.err" &
$VG "$TMP/pike_clang" clean "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_c_clean.err" &
$VG "$TMP/pike_clang" taint "$TMP/fx.bin" >/dev/null 2>"$TMP/vg_c_taint.err" &
wait

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$TMP" <<'PY' || fail "Valgrind verification failed"
import pathlib, re, sys

tmp = pathlib.Path(sys.argv[1])

def parse_vg(fn):
    txt = (tmp / fn).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"ERROR SUMMARY:\s+(\d+)\s+errors from\s+(\d+)\s+contexts", txt)
    assert m, f"{fn}: missing ERROR SUMMARY"
    has_inv = "ibz_invmod" in txt and ("__gmpz_invert" in txt or "mpz_invert" in txt)
    has_dec = bool(re.search(r"pike_compressed\.c:8[567][0-9]", txt))
    return int(m.group(1)), int(m.group(2)), has_inv, has_dec

assert parse_vg("vg_g_clean.err")[:2] == (0, 0)
assert parse_vg("vg_c_clean.err")[:2] == (0, 0)
gt = parse_vg("vg_g_taint.err")
ct = parse_vg("vg_c_taint.err")
assert gt[0] >= 1500 and gt[2] and gt[3], gt
assert ct[0] >= 1500 and ct[2] and ct[3], ct
print(
    f"valgrind(NGCC-1 decrypt:856-875 GMP preamble on decoded sk): "
    f"clean=0/0; gcc_-O2={gt[0]}/{gt[1]} (ibz_invmod/__gmpz_invert confirmed); "
    f"clang_-O2={ct[0]}/{ct[1]} (ibz_invmod/__gmpz_invert confirmed)"
)
PY

printf 'CONFIRMED %s: decrypt() passes static sk->{deg,alpha,beta,iota} to variable-time GMP ibz_invmod (mpz_invert) and ibz_mod on every kem_dec across all 6/6 QIMEN-PIKE trees (TORSION_D composite 180b/831b at NGCC-1/NGCC-3)\n' "$ID"
exit 0
