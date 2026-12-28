#!/bin/sh
# kex-01-3 (extended): ADKEX kex_generate_pass1_msg_a discards pkb_len_bytes
# before fixed-size DKE_CCA_enc_derand reads across all 9 byte-identical KEX
# wrappers (Reference, Optimized, and AArch64 NEON x ADKEX-{128,256,512}).
#   1. Verifies all 9 KEX_AlgorithmInstance.c copies are byte-identical,
#      kex_generate_pass1_msg_a (:62-77) discards (void)pkb_len_bytes; (:69)
#      before calling ADKEX_pass1_msg_a_derand (:72), and dkecca.c:60 copies
#      DKE_SEEDBYTES from pk + DKE_PKBYTES - DKE_SEEDBYTES in all 9 KEX trees.
#   2. Builds Reference ADKEX-128 under GCC AddressSanitizer in a temporary
#      directory and confirms:
#      - full-length 800-byte pkb completes an honest 2-pass handshake cleanly
#        with matching non-zero 32-byte shared secrets (control);
#      - 799-byte pkb (pkb_len_bytes=799) passed to kex_generate_pass1_msg_a
#        triggers ASan heap-buffer-overflow READ of size 32 at dkecca.c:60
#        (DKE_CCA_enc_derand).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kex-01-3
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

IMPL="$ROOT/kex-01/Implementations"
REF128_DIR="$IMPL/Reference_Implementation/ADKEX-128"
REF128="$REF128_DIR/KEX_AlgorithmInstance.c"
[ -f "$REF128" ] || bad "missing $REF128"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. Source audit across all 9 KEX-wrapper trees
find "$IMPL" -name KEX_AlgorithmInstance.c | sort >"$tmp/kex_files"
kex_count=$(wc -l <"$tmp/kex_files" | tr -d ' ')
[ "$kex_count" -eq 9 ] || bad "expected 9 KEX_AlgorithmInstance.c files, found $kex_count"
while IFS= read -r f; do
    cmp -s "$REF128" "$f" || bad "$f differs from Reference ADKEX-128 KEX_AlgorithmInstance.c"
done <"$tmp/kex_files"

tr -d '\r' <"$REF128" | awk '
    NR == 62 && /^int kex_generate_pass1_msg_a\(/ { ok_fn = 1 }
    NR == 69 && /\(void\)pkb_len_bytes;/ { ok_void = 1 }
    NR == 72 && /ADKEX_pass1_msg_a_derand\(m1, sta, pkb, coins\);/ { ok_call = 1 }
    NR == 77 && /^\}$/ { ok_end = 1 }
    END { exit (ok_fn && ok_void && ok_call && ok_end) ? 0 : 1 }
' || bad "unexpected kex_generate_pass1_msg_a structure in $REF128"

while IFS= read -r f; do
    dke="$(dirname -- "$f")/dkecca.c"
    [ -f "$dke" ] || bad "missing $dke"
    tr -d '\r' <"$dke" | awk '
        NR == 60 && /memcpy\(buf \+ DKE_SEEDBYTES, pk \+ DKE_PKBYTES - DKE_SEEDBYTES, DKE_SEEDBYTES\);/ { ok = 1 }
        END { exit ok ? 0 : 1 }
    ' || bad "$dke:60 missing DKE_SEEDBYTES tail-of-pk memcpy"
done <"$tmp/kex_files"

echo "source: 9/9 KEX_AlgorithmInstance.c byte-identical (pass1 :62-77 discards pkb_len_bytes at :69 before :72 ADKEX_pass1_msg_a_derand); 9/9 dkecca.c:60 read DKE_SEEDBYTES from pk + DKE_PKBYTES - DKE_SEEDBYTES"

# 2. Build ASan witness driver for Reference ADKEX-128
cat <<'EOF' >"$tmp/drv.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    if (argc != 2) {
        return 2;
    }
    const char *mode = argv[1];
    unsigned long long pk_cap = kex_get_pk_len_bytes();
    unsigned long long sk_cap = kex_get_sk_len_bytes();
    unsigned long long sta_cap = kex_get_sta_len_bytes();
    unsigned long long stb_cap = kex_get_stb_len_bytes();
    unsigned long long ss_cap = kex_get_ss_len_bytes();
    unsigned long long msg_cap = kex_get_total_msg_len_bytes();

    if (pk_cap != 800ULL || ss_cap != 32ULL) {
        return 2;
    }

    unsigned char seed[55];
    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (unsigned char)(0x21 + i);
    }
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) {
        return 3;
    }

    unsigned char dummy[1] = {0};
    unsigned char *pkb = malloc((size_t)pk_cap);
    unsigned char *skb = malloc((size_t)sk_cap);
    unsigned char *sta = malloc((size_t)sta_cap);
    unsigned char *stb = malloc((size_t)stb_cap);
    unsigned char *m1 = malloc((size_t)msg_cap);
    unsigned char *m2 = malloc((size_t)msg_cap);
    unsigned char *ssa = malloc((size_t)ss_cap);
    unsigned char *ssb = malloc((size_t)ss_cap);
    if (!pkb || !skb || !sta || !stb || !m1 || !m2 || !ssa || !ssb) {
        return 2;
    }

    unsigned long long pkal = 0, skal = 0, stal = sta_cap;
    unsigned long long pkbl = pk_cap, skbl = sk_cap, stbl = stb_cap;
    unsigned long long m1l = msg_cap, m2l = msg_cap;
    unsigned long long ssal = ss_cap, ssbl = ss_cap;

    if (kex_init_a(dummy, &pkal, dummy, &skal, sta, &stal) != 0) return 4;
    if (kex_init_b(pkb, &pkbl, skb, &skbl, stb, &stbl) != 0) return 5;
    if (pkbl != 800ULL) return 5;

    if (strcmp(mode, "control") == 0) {
        if (kex_generate_pass1_msg_a(dummy, 0, pkb, pkbl, sta, &stal, m1, &m1l) != 0) return 6;
        if (kex_generate_pass2_msg_b(skb, skbl, dummy, 0, m1, m1l, stb, &stbl, m2, &m2l) != 1) return 7;
        if (kex_derive_ss_a(dummy, 0, pkb, pkbl, m2, m2l, sta, stal, ssa, &ssal) != 0) return 8;
        if (kex_derive_ss_b(skb, skbl, dummy, 0, m1, m1l, stb, stbl, ssb, &ssbl) != 0) return 9;
        if (ssal != ss_cap || ssbl != ss_cap || memcmp(ssa, ssb, (size_t)ss_cap) != 0) return 10;
        int nonzero = 0;
        for (unsigned long long i = 0; i < ss_cap; i++) {
            if (ssa[i] != 0) {
                nonzero = 1;
                break;
            }
        }
        if (!nonzero) return 11;
        printf("control_ok pk_len=%llu m1_len=%llu m2_len=%llu ss_len=%llu agree=1 nonzero=1\n",
               pkbl, m1l, m2l, ssal);
    } else if (strcmp(mode, "short_pkb_799") == 0) {
        unsigned char *short_pkb = malloc(799);
        if (!short_pkb) return 2;
        memcpy(short_pkb, pkb, 799);
        int rc = kex_generate_pass1_msg_a(dummy, 0, short_pkb, 799ULL, sta, &stal, m1, &m1l);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        free(short_pkb);
        return 12;
    } else {
        return 2;
    }

    free(pkb); free(skb); free(sta); free(stb);
    free(m1); free(m2); free(ssa); free(ssb);
    return 0;
}
EOF

(
    cd "$REF128_DIR"
    gcc -O1 -g -std=c99 -w -fsanitize=address -fno-omit-frame-pointer -fcommon \
        -DADKEX_MODE=128 -DDKE_MODE=128 -DDKE_HASH=0 -DDKE_RANDOM=0 -DDKE_FORCE_SCALAR \
        -I. -o "$tmp/w128" "$tmp/drv.c" \
        sm3.c dke_sm3.c dke_hash.c reduce.c ntt.c poly.c polyvec.c random_sampling.c \
        dke_utils.c packing.c verify.c dkecpa.c dkecca.c drng.c auxfunc.c \
        adkex_derand.c KEX_AlgorithmInstance.c
) >"$tmp/cc.log" 2>&1 || { cat "$tmp/cc.log" >&2; bad "ADKEX-128 ASan build failed"; }

# 3. Run full-length 800-byte pkb control
ctrl=$(ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=0 "$tmp/w128" control 2>&1) \
    || { printf '%s\n' "$ctrl" >&2; bad "full-length 800-byte pkb control failed"; }
printf '%s\n' "$ctrl" | grep -q '^control_ok pk_len=800 ' || bad "unexpected control output: $ctrl"
echo "control ADKEX-128: $ctrl"

# 4. Run 799-byte pkb pass-1 OOB-read check
set +e
out=$(ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=0 "$tmp/w128" short_pkb_799 2>&1)
rc=$?
set -e
[ "$rc" -ne 0 ] || bad "short_pkb_799 returned exit=0 (expected ASan abort)"
printf '%s\n' "$out" | grep -q 'AddressSanitizer: heap-buffer-overflow' || {
    printf '%s\n' "$out" >&2
    bad "short_pkb_799 missing AddressSanitizer heap-buffer-overflow"
}
printf '%s\n' "$out" | grep -q 'READ of size 32 ' || {
    printf '%s\n' "$out" >&2
    bad "short_pkb_799 missing READ of size 32"
}
printf '%s\n' "$out" | grep -q 'DKE_CCA_enc_derand' || {
    printf '%s\n' "$out" >&2
    bad "short_pkb_799 missing DKE_CCA_enc_derand frame"
}
printf '%s\n' "$out" | grep -q 'dkecca\.c:60' || {
    printf '%s\n' "$out" >&2
    bad "short_pkb_799 missing dkecca.c:60 frame"
}
printf '%s\n' "$out" | grep -q 'kex_generate_pass1_msg_a' || {
    printf '%s\n' "$out" >&2
    bad "short_pkb_799 missing kex_generate_pass1_msg_a frame"
}

read_line=$(printf '%s\n' "$out" | grep -m1 'READ of size 32')
frame_line=$(printf '%s\n' "$out" | grep -m1 'dkecca\.c:60')
echo "asan ADKEX-128/short_pkb_799: $read_line | $(echo "$frame_line" | sed 's/^[[:space:]]*//')"

echo "CONFIRMED $ID: 9/9 ADKEX KEX wrappers are byte-identical and discard pkb_len_bytes in kex_generate_pass1_msg_a (:69); Reference ADKEX-128 under ASan triggers heap-buffer-overflow READ of size 32 at dkecca.c:60 (DKE_CCA_enc_derand) on 799-byte pkb while the 800-byte honest 2-pass control passes cleanly"
exit 0
