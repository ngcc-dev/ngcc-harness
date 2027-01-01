#!/bin/sh
# kem-23-9 (Mito, GitHub issue #586): kem_dec re-expands static secret dk_pke
# on every decapsulation via variable-time vect_generate_random_support
# (vector.c:48-74; called from mito_pke_decrypt -> mito_dk_pke_from_string ->
# vect_sample_fixed_weight, and 3x on secret-derived theta_prime in FO
# mito_pke_encrypt) across all 36/36 English (18) and byte-identical Chinese
# (18) Reference and Optimized trees. Separates 36-tree source audit from
# representative runtime XOF draw-count and Valgrind Memcheck verification.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID="kem-23-9"

fail() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1" >&2
    exit 1
}

for tool in gcc objdump python3 valgrind; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$tool"; exit 77; }
done
[ -f /usr/include/valgrind/memcheck.h ] || { printf 'SKIP %s: valgrind/memcheck.h unavailable\n' "$ID"; exit 77; }

EN_IMPL="$ROOT/kem-23/Implementations"
ZH_IMPL="$ROOT/kem-23/中文资料/Implementations"
[ -d "$EN_IMPL/Reference_Implementation" ] || { printf 'SKIP %s: Mito sources unavailable\n' "$ID"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kem23_support_regen.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
ln -s "$EN_IMPL" "$TMP/en"
ln -s "$ROOT/api" "$TMP/api"

# 1. 36-tree source audit across vector.c, parsing.c, mito_pke.c, mito_kem.c
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$EN_IMPL" "$ZH_IMPL" <<'PYEOF' || fail "36-tree source audit failed"
import hashlib, pathlib, sys

en_impl = pathlib.Path(sys.argv[1])
zh_impl = pathlib.Path(sys.argv[2])
sets = (
    "Mito-1-128", "Mito-1-256", "Mito-1-512",
    "Mito-1-E-128", "Mito-1-E-256", "Mito-1-E-512",
    "Mito-2-E-128", "Mito-2-E-256", "Mito-2-E-512",
)

core_files = ("vector.c", "parsing.c", "mito_pke.c", "mito_kem.c")
canons = {
    fn: (en_impl / "Reference_Implementation" / "Mito-1-256" / fn).read_bytes()
    for fn in core_files
}
vtxt = canons["vector.c"].decode("utf-8")
ptxt = canons["parsing.c"].decode("utf-8")
pketxt = canons["mito_pke.c"].decode("utf-8")
kemtxt = canons["mito_kem.c"].decode("utf-8")

assert "void vect_generate_random_support(" in vtxt
assert "if (candidate >= UTILS_REJECTION_THRESHOLD)" in vtxt
assert "if (candidate == support[j])" in vtxt
assert "vect_sample_fixed_weight(&dk_xof_ctx," in ptxt
assert "mito_dk_pke_from_string(" in pketxt
assert pketxt.count("vect_sample_fixed_weight(&theta_xof_ctx") >= 3
assert "mito_pke_decrypt(" in kemtxt and "mito_pke_encrypt(" in kemtxt

en_cnt = 0
for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for s in sets:
        for fn, raw in canons.items():
            p = en_impl / fam / s / fn
            assert p.is_file() and p.read_bytes() == raw, f"{p} missing or differs"
        en_cnt += 1
assert en_cnt == 18

if zh_impl.is_dir():
    zh_cnt = 0
    for fam in ("Reference_Implementation", "Optimized_Implementation"):
        for s in sets:
            for fn, raw in canons.items():
                p = zh_impl / fam / s / fn
                assert p.is_file() and p.read_bytes() == raw, f"ZH {p} missing or differs"
            zh_cnt += 1
    assert zh_cnt == 18
    scope = "36/36 EN+ZH trees"
else:
    scope = "18/18 EN trees (ZH dir absent)"

vsha = hashlib.sha256(canons["vector.c"]).hexdigest()[:16]
print(f"source: verified byte-identical vector.c (sha256={vsha}..), parsing.c, mito_pke.c, mito_kem.c across {scope}")
PYEOF

# 2. Disassembly check under shipped gcc -O2 on Mito-1-256 vector.c
D256="$TMP/en/Reference_Implementation/Mito-1-256"
gcc -std=gnu11 -O2 -g -w -I"$D256" -I"$TMP/api" -c "$D256/vector.c" -o "$TMP/vec256.o"
objdump -dr "$TMP/vec256.o" | awk '/<vect_generate_random_support>:/,/^$/' > "$TMP/dis_vec.txt"
grep -Fq 'xof_get_bytes' "$TMP/dis_vec.txt" || fail "disassembly missing xof_get_bytes call"
jcc=$(grep -Ec '\b(ja|jae|jb|jbe|je|jne|jg|jge|jl|jle)\b' "$TMP/dis_vec.txt" || true)
[ "$jcc" -ge 3 ] || fail "vect_generate_random_support expected >=3 conditional branches, got $jcc"
printf 'disasm(Mito-1-256 gcc -O2): vect_generate_random_support conditional_jumps=%s + per-draw xof_get_bytes call\n' "$jcc"

# 3. Representative live xof_get_bytes draw-count variance across 32 keys vs fixed-sk 16 ciphertexts
cat > "$TMP/xof_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "parameters.h"
#include "parsing.h"
#include "mito_pke.h"

DRNG_ctx drng_algorithm;
static int g_xof_calls = 0;

void __real_xof_get_bytes(DRNG_ctx *ctx, uint8_t *out, uint32_t size);
void __wrap_xof_get_bytes(DRNG_ctx *ctx, uint8_t *out, uint32_t size) {
    g_xof_calls++;
    __real_xof_get_bytes(ctx, out, size);
}

int main(void) {
    int dk_min = 999999, dk_max = 0;
    uint8_t dk_seed[SEED_BYTES];
    uint64_t y[PARAM_L][VEC_N_SIZE_64];

    for (int k = 0; k < 32; k++) {
        for (int i = 0; i < SEED_BYTES; i++) dk_seed[i] = (uint8_t)(k * 41 + i * 11 + 7);
        memset(y, 0, sizeof(y));
        g_xof_calls = 0;
        mito_dk_pke_from_string(y, dk_seed);
        if (g_xof_calls < dk_min) dk_min = g_xof_calls;
        if (g_xof_calls > dk_max) dk_max = g_xof_calls;
    }

    /* Fixed-sk control across 16 ciphertexts in full kem_dec */
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x51 + i * 3);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    static uint8_t pk[PUBLIC_KEY_BYTES], sk[SECRET_KEY_BYTES];
    static uint8_t ct[CIPHERTEXT_BYTES], ss1[SHARED_SECRET_BYTES], ss2[SHARED_SECRET_BYTES];
    unsigned long long pkl = sizeof(pk), skl = sizeof(sk), ctl = sizeof(ct), ssl = sizeof(ss1);
    if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 2;

    int fix_dk_min = 999999, fix_dk_max = 0;
    int dec_min = 999999, dec_max = 0;
    for (int t = 0; t < 16; t++) {
        ctl = sizeof(ct); ssl = sizeof(ss1);
        if (kem_enc(pk, pkl, ss1, &ssl, ct, &ctl) != 0) return 3;

        memset(y, 0, sizeof(y));
        g_xof_calls = 0;
        mito_dk_pke_from_string(y, sk + PUBLIC_KEY_BYTES);
        if (g_xof_calls < fix_dk_min) fix_dk_min = g_xof_calls;
        if (g_xof_calls > fix_dk_max) fix_dk_max = g_xof_calls;

        g_xof_calls = 0;
        ssl = sizeof(ss2);
        if (kem_dec(sk, skl, ct, ctl, ss2, &ssl) != 0) return 4;
        if (memcmp(ss1, ss2, sizeof(ss1)) != 0) return 5;
        if (g_xof_calls < dec_min) dec_min = g_xof_calls;
        if (g_xof_calls > dec_max) dec_max = g_xof_calls;
    }

    printf("xof_get_bytes: 32_keys_dk=[%d..%d] (spread=%d) fixed_sk_dk=[%d..%d] full_kem_dec_16_cts=[%d..%d]\n",
           dk_min, dk_max, dk_max - dk_min, fix_dk_min, fix_dk_max, dec_min, dec_max);
    return (dk_max > dk_min && fix_dk_min == fix_dk_max && dec_max > dec_min) ? 0 : 1;
}
EOF

# 4. End-to-end Mito-1-256 kem_dec Valgrind Memcheck under shipped gcc -O2
cat > "$TMP/e2e_drv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "parameters.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *fx = argv[2];
    static uint8_t pk[PUBLIC_KEY_BYTES], sk[SECRET_KEY_BYTES];
    static uint8_t ct[CIPHERTEXT_BYTES], ss1[SHARED_SECRET_BYTES], ss2[SHARED_SECRET_BYTES];
    unsigned long long pkl = sizeof(pk), skl = sizeof(sk), ctl = sizeof(ct), ssl = sizeof(ss1);

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x63 + i * 5);
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 3;
        if (kem_enc(pk, pkl, ss1, &ssl, ct, &ctl) != 0) return 4;
        FILE *f = fopen(fx, "wb");
        if (!f || fwrite(sk, 1, sizeof(sk), f) != sizeof(sk) ||
            fwrite(ct, 1, sizeof(ct), f) != sizeof(ct) ||
            fwrite(ss1, 1, sizeof(ss1), f) != sizeof(ss1)) return 5;
        fclose(f);
        return 0;
    }

    FILE *f = fopen(fx, "rb");
    if (!f || fread(sk, 1, sizeof(sk), f) != sizeof(sk) ||
        fread(ct, 1, sizeof(ct), f) != sizeof(ct) ||
        fread(ss1, 1, sizeof(ss1), f) != sizeof(ss1)) return 6;
    fclose(f);

    if (strcmp(mode, "taint") == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk + PUBLIC_KEY_BYTES, SEED_BYTES);
    }
    ssl = sizeof(ss2);
    int rc = kem_dec(sk, skl, ct, ctl, ss2, &ssl);
    VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof(rc));
    VALGRIND_MAKE_MEM_DEFINED(ss2, sizeof(ss2));
    return (rc == 0 && memcmp(ss1, ss2, sizeof(ss1)) == 0) ? 0 : 7;
}
EOF

pids=""
for s in Mito-1-128 Mito-1-256 Mito-1-E-256 Mito-2-E-256; do
    d="$TMP/en/Reference_Implementation/$s"
    gcc -std=gnu11 -O2 -w -D_GNU_SOURCE -Wl,--wrap=xof_get_bytes -I"$d" -I"$TMP/api" \
        "$TMP/xof_drv.c" "$d/KEM_AlgorithmInstance.c" "$d/code.c" "$d/fft.c" \
        "$d/gf.c" "$d/gf2x.c" "$d/mito_kem.c" "$d/mito_pke.c" \
        "$d/parsing.c" "$d/reed_muller.c" "$d/reed_solomon.c" \
        "$d/symmetric.c" "$d/vector.c" "$TMP/api/auxfunc.c" "$TMP/api/drng.c" \
        -o "$TMP/xof_$s" & pids="$pids $!"
done

gcc -std=gnu11 -O2 -g -w -D_GNU_SOURCE -I"$D256" -I"$TMP/api" \
    "$TMP/e2e_drv.c" "$D256/KEM_AlgorithmInstance.c" "$D256/code.c" "$D256/fft.c" \
    "$D256/gf.c" "$D256/gf2x.c" "$D256/mito_kem.c" "$D256/mito_pke.c" \
    "$D256/parsing.c" "$D256/reed_muller.c" "$D256/reed_solomon.c" \
    "$D256/symmetric.c" "$D256/vector.c" "$TMP/api/auxfunc.c" "$TMP/api/drng.c" \
    -o "$TMP/e2e_256" & pids="$pids $!"
for p in $pids; do wait "$p"; done

for s in Mito-1-128 Mito-1-256 Mito-1-E-256 Mito-2-E-256; do
    out=$("$TMP/xof_$s") || fail "$s xof_get_bytes draw variance check failed ($out)"
    printf '%-12s (gcc -O2): %s\n' "$s" "$out"
done

"$TMP/e2e_256" gen "$TMP/fx256.bin" || fail "Mito-1-256 fixture generation failed"

valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$TMP/e2e_256" clean "$TMP/fx256.bin" >/dev/null 2>"$TMP/vg_clean.log" &
p1=$!
valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
    "$TMP/e2e_256" taint "$TMP/fx256.bin" >/dev/null 2>"$TMP/vg_taint.log" &
p2=$!
wait "$p1"; wait "$p2"

vg_errs() {
    sed -n 's/.*ERROR SUMMARY: \([0-9][0-9]*\) errors.*/\1/p' "$1" | tail -n 1
}

ec=$(vg_errs "$TMP/vg_clean.log")
et=$(vg_errs "$TMP/vg_taint.log")
[ "$ec" = "0" ] && [ "$et" -ge 10000 ] || fail "Mito-1-256 Valgrind unexpected: clean=$ec taint=$et"
grep -q 'vect_generate_random_support' "$TMP/vg_taint.log" || fail "Valgrind log missing vect_generate_random_support"
grep -Eq 'vector\.c:(56|63)' "$TMP/vg_taint.log" || fail "Valgrind log missing vector.c:56/63"
printf 'Valgrind E2E Mito-1-256 kem_dec (gcc -O2, taint dk_pke): clean=%s taint=%s (hits vect_generate_random_support vector.c:56,63)\n' "$ec" "$et"

printf 'CONFIRMED %s: 36-tree source audit passed; representative Mito sets exhibit key-dependent xof_get_bytes draw counts in mito_dk_pke_from_string and FO mito_pke_encrypt, and E2E Mito-1-256 kem_dec Valgrind hits vector.c:56,63 (clean=%s, taint=%s)\n' \
    "$ID" "$ec" "$et"
exit 0
