#!/bin/sh
# kem-32-11: All six submitted QCTM implementations ({Reference,Optimized}_
# Implementation/QCTM{128,256,512}) expose the secret Goppa key to potential
# cache-timing and branch-trace side channels during crypto_kem_dec (reached
# directly from kem_dec at KEM_AlgorithmInstance.c:138 Opt / :143 Ref QCTM128 /
# :141 Ref QCTM256/512) via byte-identical 2 MiB GF(2^18) gf_log/gf_exp lookup
# tables (gf.h:31-48), 1 MiB secret-indexed gamma->Linv writes/reads
# (goppa.c:29 Ref / :45 Opt; decode.c:112-115 Opt / :650-651 Ref), and
# secret-dependent branches in syndrome, Euclidean, polynomial degree/
# evaluation/division, and key deserialization routines.
#
# Checks (selected $CC, default gcc, at -O3; no physical cache measurement):
#   1. Source verification across all 6 Ref & Opt trees: byte-identity of gf.h
#      (SHA-256 b6013e0405a22a41...), EXT_DEGREE=18 (2x 1 MiB tables),
#      gamma->Linv writes/reads, decode.c/poly.c/kem.c/KEM_AlgorithmInstance.c.
#   2. Disassembly (objdump) of Opt QCTM128 decode.c ($CC -O3) confirming
#      gamma->Linv[idx] lookup + bounds/equality branches (decode.c:112-115)
#      and twisted_euclidean zero-skip branch (decode.c:314).
#   3. Valgrind Memcheck (ctgrind) on QCTM128 Ref ($CC -O3) and Opt ($CC -O3)
#      crypto_kem_dec, tainting ONLY sk[0..SECRETKEY_GAMMA_BYTES) and
#      sk[SECRETKEY_S_OFFSET..SECRETKEY_BYTES) with ct and embedded pk defined,
#      vs 0/0 untainted controls (verifying rc=0 and shared-secret match).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-32-11
CC="${CC:-gcc}"

bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2; exit 1; }

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
command -v objdump >/dev/null 2>&1 || { printf 'SKIP %s: objdump unavailable\n' "$ID"; exit 77; }

REF128="$ROOT/kem-32/Implementations/Reference_Implementation/QCTM128"
OPT128="$ROOT/kem-32/Implementations/Optimized_Implementation/QCTM128"
[ -f "$REF128/gf.h" ] && [ -f "$OPT128/gf.h" ] || bad "QCTM sources missing"

# 1. Six-tree source and gf.h byte-identity check
gf_hash=""
if command -v sha256sum >/dev/null 2>&1; then
    gf_hash=$(sha256sum "$REF128/gf.h" | awk '{print $1}')
    [ "$gf_hash" = "b6013e0405a22a4129630907c2f4b0846f629aade7701cf3aa495d7c617c23ab" ] ||
        bad "unexpected Ref QCTM128 gf.h SHA-256: $gf_hash"
fi

for impl in Reference_Implementation Optimized_Implementation; do
    for s in 128 256 512; do
        d="$ROOT/kem-32/Implementations/$impl/QCTM$s"
        [ -f "$d/gf.h" ] && [ -f "$d/goppa.c" ] && [ -f "$d/decode.c" ] && [ -f "$d/poly.c" ] && [ -f "$d/kem.c" ] ||
            bad "$impl/QCTM$s missing sources"
        cmp -s "$REF128/gf.h" "$d/gf.h" || bad "$impl/QCTM$s/gf.h differs from Ref QCTM128"
        grep -Fq 'GF_EXT_DEGREE 18' "$d/scheme_api.h" || bad "$impl/QCTM$s GF_EXT_DEGREE != 18"
        if [ "$impl" = "Reference_Implementation" ]; then
            grep -Eq '(KEM_Decaps|crypto_kem_dec)\(ss, ct, sk\);' "$d/KEM_AlgorithmInstance.c" ||
                bad "$impl/QCTM$s/KEM_AlgorithmInstance.c missing decaps call"
            tr -d '\r' <"$d/goppa.c" | sed -n '29p' | grep -Fq 'gamma->Linv[gf_to_index(L + i)] = i;' ||
                bad "$impl/QCTM$s/goppa.c:29 mismatch"
            tr -d '\r' <"$d/kem.c" | sed -n '360p' | grep -Fq 'gf_inv(eta, poly_coeff(g, GOPPA_DEGREE - 1));' ||
                bad "$impl/QCTM$s/kem.c:360 mismatch"
        else
            grep -Fq 'crypto_kem_dec(ss, ct, sk);' "$d/KEM_AlgorithmInstance.c" ||
                bad "$impl/QCTM$s/KEM_AlgorithmInstance.c missing crypto_kem_dec"
            tr -d '\r' <"$d/goppa.c" | sed -n '45p' | grep -Fq 'gamma->Linv[gf_to_index(L + i)] = i;' ||
                bad "$impl/QCTM$s/goppa.c:45 mismatch"
            tr -d '\r' <"$d/decode.c" | awk '
                NR == 112 && /int pos = gamma->Linv\[idx\];/ { ok1 = 1 }
                NR == 114 && /if \(pos < 0 \|\| pos >= gamma->length \|\|/ { ok2 = 1 }
                NR == 314 && /if \(gf_is_zero\(q\)\)/ { ok3 = 1 }
                END { exit (ok1 && ok2 && ok3) ? 0 : 1 }
            ' || bad "$impl/QCTM$s/decode.c lines differ from archive"
            tr -d '\r' <"$d/kem.c" | sed -n '441p' | grep -Fq 'gf_inv(eta, poly_coeff(g, GOPPA_DEGREE - 1));' ||
                bad "$impl/QCTM$s/kem.c:441 mismatch"
        fi
    done
done

tr -d '\r' <"$REF128/gf.h" | awk '
    NR == 31 && /#define gfelt_mul_nocheck\(x, y\) gf_exp\[_gfelt_modq_1\(\(uint32_t\) gf_log\[x\] \+ gf_log\[y\]\)\]/ { ok1 = 1 }
    NR == 40 && /#define gfelt_inv\(x\) gf_exp\[gf_ord\(\) - gf_log\[x\]\]/ { ok2 = 1 }
    END { exit (ok1 && ok2) ? 0 : 1 }
' || bad "gf.h:31-40 table macros differ from archive"

printf 'source: all 6 Ref/Opt QCTM trees share byte-identical gf.h (%s, 2x 1 MiB GF(2^18) tables), 1 MiB gamma->Linv writes/reads, and secret-dependent decoder/poly branches\n' "${gf_hash:-matched}"

if [ -f "$ROOT/api/drng.c" ] && [ -f "$ROOT/api/drng.h" ]; then
    DRNG_DIR="$ROOT/api"
elif [ -f "$REF128/.api-pkc-kat/drng.c" ] && [ -f "$REF128/.api-pkc-kat/drng.h" ]; then
    DRNG_DIR="$REF128/.api-pkc-kat"
else
    bad "drng.c/drng.h not found under api/ or QCTM128/.api-pkc-kat/"
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kem32_dec_goppa_leaks.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# 2. Disassembly check of Opt QCTM128 decode.c under selected $CC at -O3
cc_tag=$(basename "$CC")
"$CC" -O3 -g -fcommon -w -I"$OPT128" -c "$OPT128/decode.c" -o "$tmp/opt_decode.o"
linv_dis=$(objdump -d -l "$tmp/opt_decode.o" | awk '/decode\.c:112$/,/^$/' | head -n 60)
printf '%s\n' "$linv_dis" | grep -Eq '[[:space:]]j(s|ns|g|ge|l|le|e|ne|a|ae|b|be)[[:space:]]' ||
    bad "Opt $cc_tag -O3 decode.c:112-115 missing Linv bounds/equality branch"
euc_dis=$(objdump -d -l "$tmp/opt_decode.o" | awk '/decode\.c:314$/,/^$/' | head -n 40)
printf '%s\n' "$euc_dis" | grep -Eq '[[:space:]]j(e|ne|z|nz)[[:space:]]' ||
    bad "Opt $cc_tag -O3 decode.c:314 missing twisted_euclidean zero-skip branch"
printf 'disasm (Opt QCTM128 %s -O3): confirmed gamma->Linv[idx] lookup + bounds/equality branches (decode.c:112-115) and twisted_euclidean zero-skip branch (decode.c:314)\n' "$cc_tag"

# Check OpenSSL libcrypto and Valgrind availability
cat >"$tmp/chk_ssl.c" <<'EOF'
#include <openssl/evp.h>
int main(void) { return EVP_aes_256_ecb() == 0; }
EOF
"$CC" "$tmp/chk_ssl.c" -lcrypto -o "$tmp/chk_ssl" 2>/dev/null || {
    printf 'SKIP %s: OpenSSL libcrypto unavailable (source/disasm checks passed)\n' "$ID"
    exit 77
}
if ! command -v valgrind >/dev/null 2>&1 || [ ! -f /usr/include/valgrind/memcheck.h ]; then
    printf 'SKIP %s: valgrind or <valgrind/memcheck.h> unavailable (source/disasm checks passed)\n' "$ID"
    exit 77
fi

# 3. Native fixture generator (Opt QCTM128 generates (pk, sk, ct, ss_honest) in ~1-2s)
cat >"$tmp/opt_gen.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "sizes.h"
#include "scheme_api.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

typedef struct {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES];
    unsigned char ss[CRYPTO_BYTES];
} Fixture;

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    unsigned char seed[48], ss_chk[CRYPTO_BYTES];
    unsigned long long pl = CRYPTO_PUBLICKEYBYTES, sl = CRYPTO_SECRETKEYBYTES;
    unsigned long long cl = CRYPTO_CIPHERTEXTBYTES, s1 = CRYPTO_BYTES, s2 = CRYPTO_BYTES;
    Fixture *fx = (Fixture *)calloc(1, sizeof *fx);
    if (!fx) return 2;
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x41 + i);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    if (kem_keygen(fx->pk, &pl, fx->sk, &sl) != 0) return 3;
    if (kem_enc(fx->pk, pl, fx->ss, &s1, fx->ct, &cl) != 0) return 4;
    if (kem_dec(fx->sk, sl, fx->ct, cl, ss_chk, &s2) != 0) return 5;
    if (memcmp(ss_chk, fx->ss, CRYPTO_BYTES) != 0) return 6;

    FILE *fp = fopen(argv[1], "wb");
    if (!fp || fwrite(fx, sizeof *fx, 1, fp) != 1) return 7;
    fclose(fp);
    free(fx);
    return 0;
}
EOF

# 4. Valgrind Memcheck crypto_kem_dec driver (taints ONLY secret gamma and fallback s; keeps ct and embedded pk defined)
cat >"$tmp/drv_vg.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "sizes.h"
#include "scheme_api.h"

DRNG_ctx drng_algorithm;

typedef struct {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES];
    unsigned char ss[CRYPTO_BYTES];
} Fixture;

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    const char *path = argv[1];
    int taint = atoi(argv[2]);

    Fixture *fx = (Fixture *)calloc(1, sizeof *fx);
    FILE *fp = fopen(path, "rb");
    if (!fx || !fp || fread(fx, sizeof *fx, 1, fp) != 1) return 2;
    fclose(fp);

    VALGRIND_MAKE_MEM_DEFINED(fx, sizeof *fx);
    if (taint) {
        VALGRIND_MAKE_MEM_UNDEFINED(fx->sk, SECRETKEY_GAMMA_BYTES);
        VALGRIND_MAKE_MEM_DEFINED(fx->sk + SECRETKEY_PK_OFFSET, PUBLICKEY_BYTES);
        VALGRIND_MAKE_MEM_UNDEFINED(fx->sk + SECRETKEY_S_OFFSET, SECRETKEY_BYTES - SECRETKEY_S_OFFSET);
        VALGRIND_MAKE_MEM_DEFINED(fx->ct, CRYPTO_CIPHERTEXTBYTES);
    }

    unsigned char ss_out[CRYPTO_BYTES];
    memset(ss_out, 0, sizeof ss_out);
    int rc = crypto_kem_dec(ss_out, fx->ct, fx->sk);
    VALGRIND_MAKE_MEM_DEFINED(ss_out, sizeof ss_out);
    int ok = (rc == 0 && memcmp(ss_out, fx->ss, CRYPTO_BYTES) == 0);
    printf("VG_QCTM taint=%d rc=%d ok=%d\n", taint, rc, ok);
    free(fx);
    return (rc == 0 && ok == 1) ? 0 : 3;
}
EOF

# Compile fixture generator + Opt QCTM128 -O3 + Ref QCTM128 -O3 in parallel
"$CC" -O3 -fcommon -w -DAPI_PKC_KAT_DRNG_BRIDGE -I"$OPT128" -I"$DRNG_DIR" \
    "$tmp/opt_gen.c" "$OPT128/kem.c" "$OPT128/m2e.c" "$OPT128/seeded_keygen.c" \
    "$OPT128/goppa.c" "$OPT128/poly.c" "$OPT128/gf.c" "$OPT128/keccak.c" \
    "$OPT128/decode.c" "$OPT128/roots.c" "$OPT128/permutation.c" "$OPT128/rng.c" \
    "$OPT128/CryptHash_AlgorithmInstance.c" "$OPT128/KEM_AlgorithmInstance.c" \
    "$OPT128/libkeccak.a.headers/SimpleFIPS202.c" "$DRNG_DIR/drng.c" \
    -lcrypto -o "$tmp/opt_gen" >"$tmp/cc_gen.log" 2>&1 &
p_gen=$!

"$CC" -O3 -g -fcommon -w -DAPI_PKC_KAT_DRNG_BRIDGE -I"$OPT128" -I"$DRNG_DIR" \
    "$tmp/drv_vg.c" "$OPT128/kem.c" "$OPT128/m2e.c" "$OPT128/seeded_keygen.c" \
    "$OPT128/goppa.c" "$OPT128/poly.c" "$OPT128/gf.c" "$OPT128/keccak.c" \
    "$OPT128/decode.c" "$OPT128/roots.c" "$OPT128/permutation.c" "$OPT128/rng.c" \
    "$OPT128/CryptHash_AlgorithmInstance.c" "$OPT128/libkeccak.a.headers/SimpleFIPS202.c" \
    "$DRNG_DIR/drng.c" -lcrypto -o "$tmp/vg_opt" >"$tmp/cc_opt.log" 2>&1 &
p_opt=$!

"$CC" -O3 -g -fcommon -w -DAPI_PKC_KAT_DRNG_BRIDGE -I"$REF128" -I"$DRNG_DIR" \
    "$tmp/drv_vg.c" "$REF128/kem.c" "$REF128/m2e.c" "$REF128/seeded_keygen.c" \
    "$REF128/goppa.c" "$REF128/poly.c" "$REF128/gf.c" "$REF128/keccak.c" \
    "$REF128/decode.c" "$REF128/roots.c" "$REF128/permutation.c" "$REF128/rng.c" \
    "$REF128/qctm128_kem_api.c" "$DRNG_DIR/drng.c" \
    -lcrypto -o "$tmp/vg_ref" >"$tmp/cc_ref.log" 2>&1 &
p_ref=$!

wait "$p_gen" || { cat "$tmp/cc_gen.log"; bad "fixture generator build failed"; }
"$tmp/opt_gen" "$tmp/fix.bin" || bad "fixture generation failed"
wait "$p_opt" || { cat "$tmp/cc_opt.log"; bad "Opt QCTM128 build failed"; }
wait "$p_ref" || { cat "$tmp/cc_ref.log"; bad "Ref QCTM128 build failed"; }

# 5. Run Valgrind Memcheck on QCTM128 Ref & Opt crypto_kem_dec (untainted control vs tainted sk) in parallel
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_ref" "$tmp/fix.bin" 0 >"$tmp/vg_ref0.out" 2>"$tmp/vg_ref0.err" & pv1=$!
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_ref" "$tmp/fix.bin" 1 >"$tmp/vg_ref1.out" 2>"$tmp/vg_ref1.err" & pv2=$!
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_opt" "$tmp/fix.bin" 0 >"$tmp/vg_opt0.out" 2>"$tmp/vg_opt0.err" & pv3=$!
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$tmp/vg_opt" "$tmp/fix.bin" 1 >"$tmp/vg_opt1.out" 2>"$tmp/vg_opt1.err" & pv4=$!

wait "$pv1" || { cat "$tmp/vg_ref0.err"; bad "Ref untainted control failed"; }
wait "$pv2" || { cat "$tmp/vg_ref1.err"; bad "Ref tainted decaps failed"; }
wait "$pv3" || { cat "$tmp/vg_opt0.err"; bad "Opt untainted control failed"; }
wait "$pv4" || { cat "$tmp/vg_opt1.err"; bad "Opt tainted decaps failed"; }

vg_errs() { sed -n 's/.*ERROR SUMMARY: \([0-9][0-9,]*\) errors from \([0-9][0-9,]*\) contexts.*/\1\/\2/p' "$1" | tr -d ','; }

r0=$(vg_errs "$tmp/vg_ref0.err")
r1=$(vg_errs "$tmp/vg_ref1.err")
o0=$(vg_errs "$tmp/vg_opt0.err")
o1=$(vg_errs "$tmp/vg_opt1.err")

printf 'valgrind QCTM128 Ref (%s -O3) crypto_kem_dec: untainted=%s (%s); tainted=%s (%s)\n' \
    "$cc_tag" "$r0" "$(cat "$tmp/vg_ref0.out")" "$r1" "$(cat "$tmp/vg_ref1.out")"
printf 'valgrind QCTM128 Opt (%s -O3) crypto_kem_dec: untainted=%s (%s); tainted=%s (%s)\n' \
    "$cc_tag" "$o0" "$(cat "$tmp/vg_opt0.out")" "$o1" "$(cat "$tmp/vg_opt1.out")"

[ "$r0" = "0/0" ] || bad "Ref untainted control expected 0/0, got $r0"
[ "$o0" = "0/0" ] || bad "Opt untainted control expected 0/0, got $o0"
[ "${r1%/*}" -ge 10000000 ] || bad "Ref tainted crypto_kem_dec expected >=10,000,000 errors, got $r1"
[ "${o1%/*}" -ge 5000000 ] || bad "Opt tainted crypto_kem_dec expected >=5,000,000 errors, got $o1"

for pat in 'goppa\.c:29' 'decode\.c:' 'poly\.c:' 'kem\.c:'; do
    grep -Eq "$pat" "$tmp/vg_ref1.err" || bad "Ref tainted crypto_kem_dec missing site matching $pat"
done
for pat in 'goppa\.c:45' 'decode\.c:' 'poly\.c:' 'kem\.c:'; do
    grep -Eq "$pat" "$tmp/vg_opt1.err" || bad "Opt tainted crypto_kem_dec missing site matching $pat"
done

printf 'CONFIRMED %s: 6-tree source audit verified byte-identical 2 MiB gf.h tables and 1 MiB gamma->Linv lookups; under %s -O3, Opt QCTM128 decode.c disasm confirms Linv/zero-skip branches and QCTM128 crypto_kem_dec Valgrind reports %s (Ref) and %s (Opt) secret-dependent table/branch errors vs 0/0 untainted controls (potential cache/branch side channel; no physical cache measurement)\n' \
    "$ID" "$cc_tag" "$r1" "$o1"
exit 0
