#!/bin/sh
# kex-02-7 (extended): AFS-KEX discards caller-supplied key, message, and state
# length arguments across all six handshake/derivation functions in all 15
# byte-identical KEX_AlgorithmInstance.c trees.
#   1. Verifies all 15 KEX_AlgorithmInstance.c copies are byte-identical,
#      discard input lengths (including pkb_len_bytes at line 149) and discard
#      m4/m4_len_bytes at lines 259-260 without setting *m4_len_bytes, and
#      verifies kem.c:92 PREFIXHASHBYTES memcpy across all 15 trees.
#   2. Builds Reference AFS_KEX_C128, C256, and C512 under GCC AddressSanitizer
#      in a temporary directory and confirms:
#      - full-length honest 4-pass handshakes (passing m4 to kex_derive_ss_a)
#        succeed cleanly while pass 4 leaves m4l=0xDEADBEEF12345678 untouched;
#      - 1-byte pkb (pkb_len_bytes=1) in kex_generate_pass1_msg_a triggers ASan
#        heap-buffer-overflow READ of size 17/33/65 at kem.c:92 from
#        KEX_AlgorithmInstance.c:154;
#      - on C128, 1-byte inputs also trigger ASan heap-buffer-overflow READ on
#        pass 2 (m1_len_bytes=1, pka_len_bytes=1), pass 3 (m2_len_bytes=1),
#        pass 4 (m3_len_bytes=1), and kex_derive_ss_a (sta_len_bytes=1).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kex-02-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

IMPL="$ROOT/kex-02/Implementations and Test_Vectors/Implementations"
REF="$IMPL/Reference_Implementation"
REF128="$REF/AFS_KEX_C128/KEX_AlgorithmInstance.c"
[ -f "$REF128" ] || bad "missing $REF128"

# 1. Source audit across all 15 submitted trees
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT INT TERM

find "$IMPL" -name KEX_AlgorithmInstance.c | sort >"$tmp/kex_files"
kex_count=$(wc -l <"$tmp/kex_files" | tr -d ' ')
[ "$kex_count" -eq 15 ] || bad "expected 15 KEX_AlgorithmInstance.c files, found $kex_count"
while IFS= read -r f; do
    cmp -s "$REF128" "$f" || bad "$f differs from Reference C128 KEX_AlgorithmInstance.c"
done <"$tmp/kex_files"

awk '
    NR == 141 && /^int kex_generate_pass1_msg_a\(/ { ok_fn = 1 }
    NR == 149 && /\(void\)pkb_len_bytes;/ { ok_p1 = 1 }
    NR == 154 && /crypto_kem_enc_derand\(m1,/ { ok_enc = 1 }
    NR == 259 && /\(void\)m4;/ { ok_m4 = 1 }
    NR == 260 && /\(void\)m4_len_bytes;/ { ok_m4l = 1 }
    NR == 273 && /return 1;/ { ok_p4ret = 1 }
    /\(void\)ska_len_bytes;/ { c_ska++ }
    /\(void\)skb_len_bytes;/ { c_skb++ }
    /\(void\)pka_len_bytes;/ { c_pka++ }
    /\(void\)pkb_len_bytes;/ { c_pkb++ }
    /\(void\)m1_len_bytes;/ { c_m1++ }
    /\(void\)m2_len_bytes;/ { c_m2++ }
    /\(void\)m3_len_bytes;/ { c_m3++ }
    /\(void\)sta_len_bytes;/ { c_sta++ }
    /\(void\)stb_len_bytes;/ { c_stb++ }
    END {
        exit (ok_fn && ok_p1 && ok_enc && ok_m4 && ok_m4l && ok_p4ret &&
              c_ska == 3 && c_skb == 3 && c_pka == 3 && c_pkb == 3 &&
              c_m1 == 1 && c_m2 == 1 && c_m3 == 1 &&
              c_sta == 1 && c_stb == 2) ? 0 : 1
    }
' "$REF128" || bad "unexpected discarded-length pattern in $REF128"

find "$IMPL" -name kem.c | sort >"$tmp/kem_files"
kem_count=$(wc -l <"$tmp/kem_files" | tr -d ' ')
[ "$kem_count" -eq 15 ] || bad "expected 15 kem.c files, found $kem_count"
while IFS= read -r f; do
    awk 'NR == 92 && /memcpy\(buf\+.*,pk,PREFIXHASHBYTES\);/ { ok = 1 } END { exit ok ? 0 : 1 }' "$f" \
        || bad "$f:92 missing PREFIXHASHBYTES memcpy"
done <"$tmp/kem_files"

echo "source: 15/15 KEX_AlgorithmInstance.c byte-identical (pass1 :149 discards pkb_len_bytes before :154 crypto_kem_enc_derand; pass4 :259-260 discards m4/m4_len_bytes without writing *m4_len_bytes; all 6 functions discard input lengths); 15/15 kem.c:92 copy PREFIXHASHBYTES from pk"

# 2. Build ASan witness drivers for Reference C128, C256, and C512
cat <<'EOF' >"$tmp/drv.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static void seed_drng(unsigned char base)
{
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) {
        seed[i] = (unsigned char)(base + i);
    }
    init_random_number(&drng_algorithm, seed, sizeof(seed));
}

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

    unsigned char *pka = malloc(pk_cap);
    unsigned char *ska = malloc(sk_cap);
    unsigned char *sta = malloc(sta_cap);
    unsigned char *pkb = malloc(pk_cap);
    unsigned char *skb = malloc(sk_cap);
    unsigned char *stb = malloc(stb_cap);
    unsigned char *m1 = malloc(msg_cap);
    unsigned char *m2 = malloc(msg_cap);
    unsigned char *m3 = malloc(msg_cap);
    unsigned char *m4 = malloc(msg_cap);
    unsigned char *ssa = malloc(ss_cap);
    unsigned char *ssb = malloc(ss_cap);
    if (!pka || !ska || !sta || !pkb || !skb || !stb ||
        !m1 || !m2 || !m3 || !m4 || !ssa || !ssb) {
        return 2;
    }

    const unsigned long long M4L_SENTINEL = 0xDEADBEEF12345678ULL;
    unsigned long long pkal = pk_cap, skal = sk_cap, stal = sta_cap;
    unsigned long long pkbl = pk_cap, skbl = sk_cap, stbl = stb_cap;
    unsigned long long m1l = msg_cap, m2l = msg_cap, m3l = msg_cap, m4l = M4L_SENTINEL;
    unsigned long long ssal = ss_cap, ssbl = ss_cap;

    seed_drng(0x11);
    if (kex_init_a(pka, &pkal, ska, &skal, sta, &stal) != 0) return 2;
    if (kex_init_b(pkb, &pkbl, skb, &skbl, stb, &stbl) != 0) return 2;

    if (strcmp(mode, "control") == 0) {
        if (kex_generate_pass1_msg_a(ska, skal, pkb, pkbl, sta, &stal, m1, &m1l) != 0) return 3;
        if (kex_generate_pass2_msg_b(skb, skbl, pka, pkal, m1, m1l, stb, &stbl, m2, &m2l) != 0) return 4;
        if (kex_generate_pass3_msg_a(ska, skal, pkb, pkbl, m2, m2l, sta, &stal, m3, &m3l) != 0) return 5;
        if (kex_generate_pass4_msg_b(skb, skbl, pka, pkal, m3, m3l, stb, &stbl, m4, &m4l) != 1) return 6;
        if (m4l != M4L_SENTINEL) return 11;
        if (kex_derive_ss_a(ska, skal, pkb, pkbl, m4, m4l, sta, stal, ssa, &ssal) != 0) return 7;
        if (kex_derive_ss_b(skb, skbl, pka, pkal, m3, m3l, stb, stbl, ssb, &ssbl) != 0) return 8;
        if (ssal != ss_cap || ssbl != ss_cap || memcmp(ssa, ssb, ss_cap) != 0) return 9;
        printf("control_ok pk_len=%llu sk_len=%llu m1_len=%llu m2_len=%llu m3_len=%llu m4_len_untouched=1 ss_len=%llu\n",
               pkbl, skbl, m1l, m2l, m3l, ssal);
    } else if (strcmp(mode, "pass1_short_pkb") == 0) {
        unsigned char *short_pkb = malloc(1);
        short_pkb[0] = 0x42;
        int rc = kex_generate_pass1_msg_a(ska, skal, short_pkb, 1, sta, &stal, m1, &m1l);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        free(short_pkb);
        return 10;
    } else if (strcmp(mode, "pass2_short_m1") == 0) {
        unsigned char *short_m1 = malloc(1);
        short_m1[0] = 0x42;
        int rc = kex_generate_pass2_msg_b(skb, skbl, pka, pkal, short_m1, 1, stb, &stbl, m2, &m2l);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        free(short_m1);
        return 10;
    } else if (strcmp(mode, "pass2_short_pka") == 0) {
        if (kex_generate_pass1_msg_a(ska, skal, pkb, pkbl, sta, &stal, m1, &m1l) != 0) return 3;
        unsigned char *short_pka = malloc(1);
        short_pka[0] = 0x42;
        int rc = kex_generate_pass2_msg_b(skb, skbl, short_pka, 1, m1, m1l, stb, &stbl, m2, &m2l);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        free(short_pka);
        return 10;
    } else if (strcmp(mode, "pass3_short_m2") == 0) {
        if (kex_generate_pass1_msg_a(ska, skal, pkb, pkbl, sta, &stal, m1, &m1l) != 0) return 3;
        unsigned char *short_m2 = malloc(1);
        short_m2[0] = 0x42;
        int rc = kex_generate_pass3_msg_a(ska, skal, pkb, pkbl, short_m2, 1, sta, &stal, m3, &m3l);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        free(short_m2);
        return 10;
    } else if (strcmp(mode, "pass4_short_m3") == 0) {
        if (kex_generate_pass1_msg_a(ska, skal, pkb, pkbl, sta, &stal, m1, &m1l) != 0) return 3;
        if (kex_generate_pass2_msg_b(skb, skbl, pka, pkal, m1, m1l, stb, &stbl, m2, &m2l) != 0) return 4;
        unsigned char *short_m3 = malloc(1);
        short_m3[0] = 0x42;
        int rc = kex_generate_pass4_msg_b(skb, skbl, pka, pkal, short_m3, 1, stb, &stbl, m4, &m4l);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        free(short_m3);
        return 10;
    } else if (strcmp(mode, "derive_short_sta") == 0) {
        if (kex_generate_pass1_msg_a(ska, skal, pkb, pkbl, sta, &stal, m1, &m1l) != 0) return 3;
        if (kex_generate_pass2_msg_b(skb, skbl, pka, pkal, m1, m1l, stb, &stbl, m2, &m2l) != 0) return 4;
        if (kex_generate_pass3_msg_a(ska, skal, pkb, pkbl, m2, m2l, sta, &stal, m3, &m3l) != 0) return 5;
        if (kex_generate_pass4_msg_b(skb, skbl, pka, pkal, m3, m3l, stb, &stbl, m4, &m4l) != 1) return 6;
        unsigned char *short_sta = malloc(1);
        short_sta[0] = 0x42;
        int rc = kex_derive_ss_a(ska, skal, pkb, pkbl, m4, m4l, short_sta, 1, ssa, &ssal);
        printf("UNEXPECTED_RETURN rc=%d\n", rc);
        free(short_sta);
        return 10;
    } else {
        return 2;
    }

    free(pka); free(ska); free(sta); free(pkb); free(skb); free(stb);
    free(m1); free(m2); free(m3); free(m4); free(ssa); free(ssb);
    return 0;
}
EOF

for L in 128 256 512; do
    if [ "$L" -eq 128 ]; then
        defs="-DBWKEM128_INTERNAL_COMPAT -DBWKEM_C128_USE_ICCS_AUXFUNC"
    else
        defs="-DBWKEM_C${L}_USE_ICCS_AUXFUNC"
    fi
    (
        cd "$REF/AFS_KEX_C$L"
        # shellcheck disable=SC2086
        gcc -O2 -g -std=c99 -w -fsanitize=address -fno-omit-frame-pointer -I. $defs \
            -o "$tmp/w$L" "$tmp/drv.c" \
            BWcoding.c cbd.c indcpa.c kem.c ntt.c poly.c polyvec.c randombytes_api.c reduce.c \
            symmetric-iccs.c verify.c auxfunc.c drng.c KEX_AlgorithmInstance.c
    ) >"$tmp/cc$L.log" 2>&1 &
done
wait

for L in 128 256 512; do
    [ -x "$tmp/w$L" ] || { cat "$tmp/cc$L.log" >&2; bad "C$L ASan build failed"; }
done

run_expect_asan() {
    bin=$1 mode=$2 pat1=$3 pat2=$4 pat3=$5 label=$6
    set +e
    out=$(ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=0 "$bin" "$mode" 2>&1)
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || bad "$label returned exit=0 (expected ASan abort)"
    printf '%s\n' "$out" | grep -q 'AddressSanitizer: heap-buffer-overflow' || {
        printf '%s\n' "$out" >&2
        bad "$label missing AddressSanitizer heap-buffer-overflow"
    }
    printf '%s\n' "$out" | grep -qE "$pat1" || {
        printf '%s\n' "$out" >&2
        bad "$label missing pattern '$pat1'"
    }
    printf '%s\n' "$out" | grep -qE "$pat2" || {
        printf '%s\n' "$out" >&2
        bad "$label missing pattern '$pat2'"
    }
    if [ -n "$pat3" ]; then
        printf '%s\n' "$out" | grep -qE "$pat3" || {
            printf '%s\n' "$out" >&2
            bad "$label missing pattern '$pat3'"
        }
    fi
    read_line=$(printf '%s\n' "$out" | grep -m1 'READ of size')
    frame_line=$(printf '%s\n' "$out" | grep -m1 -E 'kem\.c:92|indcpa\.c:[0-9]+|KEX_AlgorithmInstance\.c:[0-9]+')
    echo "asan $label: $read_line | $(echo "$frame_line" | sed 's/^[[:space:]]*//')"
}

# 3. Full-length controls + pass1 1-byte pkb across C128, C256, C512
for spec in "128:17:1568" "256:33:3136" "512:65:6272"; do
    L=${spec%%:*}
    rest=${spec#*:}
    pref=${rest%%:*}
    pklen=${rest#*:}
    ctrl=$(ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=0 "$tmp/w$L" control 2>&1) \
        || { printf '%s\n' "$ctrl" >&2; bad "C$L full-length control failed"; }
    printf '%s\n' "$ctrl" | grep -q "control_ok pk_len=$pklen .* m4_len_untouched=1 " || bad "C$L unexpected control output: $ctrl"
    echo "control AFS_KEX_C$L: $ctrl"
    run_expect_asan "$tmp/w$L" pass1_short_pkb "READ of size $pref " "kem\.c:92" "KEX_AlgorithmInstance\.c:154" "C$L/pass1_short_pkb"
done

# 4. Pass 2, pass 3, pass 4, and derive_ss_a short inputs on Reference C128
run_expect_asan "$tmp/w128" pass2_short_m1 "READ of size " "indcpa\.c:104" "KEX_AlgorithmInstance\.c:177" "C128/pass2_short_m1"
run_expect_asan "$tmp/w128" pass2_short_pka "READ of size 17 " "kem\.c:92" "KEX_AlgorithmInstance\.c:187" "C128/pass2_short_pka"
run_expect_asan "$tmp/w128" pass3_short_m2 "READ of size " "indcpa\.c:104" "KEX_AlgorithmInstance\.c:217" "C128/pass3_short_m2"
run_expect_asan "$tmp/w128" pass4_short_m3 "READ of size 1 " "KEX_AlgorithmInstance\.c:264" "" "C128/pass4_short_m3"
run_expect_asan "$tmp/w128" derive_short_sta "READ of size 16 " "KEX_AlgorithmInstance\.c:291" "" "C128/derive_short_sta"

echo "CONFIRMED $ID: all 15 AFS-KEX wrappers ignore input lengths and leave *m4_len_bytes unset in pass 4; ASan confirms heap-buffer-overflow READ on 1-byte pkb at kem.c:92 (sizes 17/33/65 for C128/C256/C512) and on C128 pass 2/3/4/derive short inputs, while full-length 4-pass controls (passing m4 to kex_derive_ss_a) succeed cleanly with *m4_len_bytes untouched"
exit 0
