#!/bin/sh
set -eu

# Standalone witness for hash-06-2:
# Verifies Cuishen §3.5 and §8.3 XOF defects against the frozen Round-1
# specification and Reference Cuishen-512 and Cuishen-768 sources:
# 1) §8.3 claims XOF is "realized through domain separation" yet reuses the
#    exact finalization key K(M) with constants [2j]_n, [2j+1]_n and no start j.
# 2) X_1(M) = E_{K(M)}([2]_n) || E_{K(M)}([3]_n) matches Cuishen-512("") and
#    Cuishen-512("abc") bit-for-bit (and Trunc_768(X_1("abc")) == Cuishen-768).
# 3) Direct 64-round inversion of Octarx-256 and Octarx-512 recovers [2]_n from
#    Out_1, confirming bijectivity (Pr[n-bit block collision] = 0).

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SPEC="$ROOT/hash-06/hash-06-spec.pdf"
REF512="$ROOT/hash-06/Cuishen/Implementations/Reference_Implementation/Cuishen-512"
REF768="$ROOT/hash-06/Cuishen/Implementations/Reference_Implementation/Cuishen-768"

[ -f "$REF512/CryptHash_Cuishen-512.c" ] || { echo "missing Cuishen-512 source" >&2; exit 1; }
[ -f "$REF768/CryptHash_Cuishen-768.c" ] || { echo "missing Cuishen-768 source" >&2; exit 1; }

if [ -f "$SPEC" ] && command -v pdftotext >/dev/null 2>&1; then
    pdftotext -f 27 -l 27 "$SPEC" - | tr '\n' ' ' | grep -qi "realized through domain *separation" || {
        echo "expected §8.3 domain separation text on physical p. 27" >&2; exit 1;
    }
    echo "SPEC_CHECK: hash-06-spec.pdf phys p. 27 (§8.3 XOF domain-separation prose) verified"
fi

if grep -rqi "xof" "$ROOT/hash-06/Cuishen/Implementations/"; then
    echo "unexpected XOF reference in Implementations/" >&2; exit 1
fi
echo "TREE_CHECK: no XOF implementation files under hash-06/Cuishen/Implementations/"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/test_512.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "CryptHash_Cuishen-512.c"

static uint64_t rotr64_local(uint64_t x, int r) { return (x >> r) | (x << (64 - r)); }

static void octarx256_decrypt(const uint64_t ct[4],
                              const uint64_t master_key[MASTER_KEY_WORDS],
                              const uint64_t counter[2], uint64_t pt[4]) {
    uint64_t round_keys[ROUND_KEY_WORDS];
    uint64_t s[4], prev[4];
    key_schedule(master_key, round_keys, counter);
    copy_words_256(s, ct);
    for (int r = ROUNDS - 1; r >= 0; --r) {
        const uint64_t *rk = round_keys + r * 4;
        uint64_t x2 = s[0], x3 = s[1];
        uint64_t t = x2 ^ x3;
        uint64_t x0 = rotr64_local(s[2] - rotl64(t ^ rk[3], D), A);
        uint64_t x1 = rotr64_local(s[3] - rotl64(t ^ rk[2], C), B);
        prev[0] = x0 ^ rk[0] ^ PI[r];
        prev[1] = x1 ^ rk[1];
        prev[2] = x2;
        prev[3] = x3;
        copy_words_256(s, prev);
    }
    copy_words_256(pt, s);
}

static void build_final_key_512(const unsigned char *msg, unsigned long long bits,
                                uint64_t key[MASTER_KEY_WORDS], uint64_t counter[2]) {
    uint64_t t[4], b[4];
    unsigned char key_bytes[MASTER_KEY_WORDS * 8];
    copy_words_256(t, IV_1);
    copy_words_256(b, IV_2);
    /* Both "" (0 bits) and "abc" (24 bits) fit in the short-message tail (< 1024 bits). */
    counter[0] = 0;
    counter[1] = (uint64_t)bits;
    memset(key_bytes, 0, sizeof(key_bytes));
    for (int i = 0; i < 4; ++i) {
        store64_be(key_bytes + 8 * i, t[i]);
        store64_be(key_bytes + 32 + 8 * i, b[i]);
    }
    if (bits != 0ULL) copy_partial_bits(key_bytes + 64, msg, bits);
    load1280_be(key_bytes, key);
}

static void print_hex(const unsigned char *buf, int n) {
    for (int i = 0; i < n; i++) printf("%02x", buf[i]);
}

int main(void) {
    const struct { const char *label; const unsigned char *msg; unsigned long long bits; const char *pfx; } cases[2] = {
        {"empty", (const unsigned char *)"", 0ULL, "babcf10a17748ef651c8ffd57a60991b"},
        {"abc",   (const unsigned char *)"abc", 24ULL, "569999e639d7e71c688e96ef8b33d4b5"},
    };
    for (int ci = 0; ci < 2; ci++) {
        unsigned char dig[64], x1_bytes[64];
        if (CryptHash(512, cases[ci].msg, cases[ci].bits, dig) != 0) return 1;
        uint64_t key[MASTER_KEY_WORDS], counter[2], c2[4], c3[4], y2[4], y3[4], inv2[4];
        build_final_key_512(cases[ci].msg, cases[ci].bits, key, counter);
        make_const256(c2, 2); make_const256(c3, 3);
        octarx_encrypt(c2, key, counter, y2);
        octarx_encrypt(c3, key, counter, y3);
        for (int i = 0; i < 4; i++) {
            store64_be(x1_bytes + 8 * i, y2[i]);
            store64_be(x1_bytes + 32 + 8 * i, y3[i]);
        }
        if (memcmp(dig, x1_bytes, 64) != 0) {
            fprintf(stderr, "Cuishen-512(%s) mismatch with X_1\n", cases[ci].label); return 1;
        }
        char hex32[33];
        for (int i = 0; i < 16; i++) sprintf(hex32 + 2 * i, "%02x", dig[i]);
        if (strcmp(hex32, cases[ci].pfx) != 0) {
            fprintf(stderr, "prefix mismatch: got %s expected %s\n", hex32, cases[ci].pfx); return 1;
        }
        octarx256_decrypt(y2, key, counter, inv2);
        if (memcmp(inv2, c2, sizeof(c2)) != 0) {
            fprintf(stderr, "Octarx-256 64-round inversion failed\n"); return 1;
        }
        printf("CUISHEN_512(%s): X_1==CryptHash (64/64 B), prefix=", cases[ci].label);
        print_hex(dig, 16);
        printf("..., Octarx-256_inv(Out_1)==[2]_256 OK\n");
    }
    return 0;
}
EOF

cat > "$TMP/test_768.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "CryptHash_Cuishen-768.c"

static uint64_t rotr64_local(uint64_t x, int r) { return (x >> r) | (x << (64 - r)); }

static void octarx512_decrypt(const uint64_t ct[8],
                              const uint64_t master_key[MASTER_KEY_WORDS],
                              const uint64_t counter[2], uint64_t pt[8]) {
    uint64_t round_keys[ROUND_KEY_WORDS];
    uint64_t s[8], prev[8];
    key_schedule(master_key, round_keys, counter);
    copy_words_512(s, ct);
    for (int r = ROUNDS - 1; r >= 0; --r) {
        const uint64_t *rk = round_keys + r * 8;
        uint64_t x4 = s[0], x5 = s[1], x6 = s[2], x7 = s[3];
        uint64_t t = x4 ^ x5 ^ x6 ^ x7;
        uint64_t x0 = rotr64_local(s[4] - rotl64(t ^ rk[7], H), A);
        uint64_t x1 = rotr64_local(s[5] - rotl64(t ^ rk[6], G), B);
        uint64_t x2 = rotr64_local(s[6] - rotl64(t ^ rk[5], F), C);
        uint64_t x3 = rotr64_local(s[7] - rotl64(t ^ rk[4], E), D);
        prev[0] = x0 ^ rk[0] ^ E_CONST[r];
        prev[1] = x1 ^ rk[1];
        prev[2] = x2 ^ rk[2];
        prev[3] = x3 ^ rk[3];
        prev[4] = x4; prev[5] = x5; prev[6] = x6; prev[7] = x7;
        copy_words_512(s, prev);
    }
    copy_words_512(pt, s);
}

int main(void) {
    const unsigned char *msg = (const unsigned char *)"abc";
    unsigned long long bits = 24ULL;
    unsigned char dig[96], x1_bytes[128];
    if (CryptHash(768, msg, bits, dig) != 0) return 1;
    uint64_t key[MASTER_KEY_WORDS], counter[2], c2[8], c3[8], y2[8], y3[8], inv2[8];
    unsigned char key_bytes[MASTER_KEY_WORDS * 8];
    counter[0] = 0; counter[1] = (uint64_t)bits;
    memset(key_bytes, 0, sizeof(key_bytes));
    for (int i = 0; i < 8; i++) {
        store64_be(key_bytes + 8 * i, IV_1[i]);
        store64_be(key_bytes + 64 + 8 * i, IV_2[i]);
    }
    copy_partial_bits(key_bytes + 128, msg, bits);
    load1536_be(key_bytes, key);
    make_const512(c2, 2); make_const512(c3, 3);
    octarx_encrypt(c2, key, counter, y2);
    octarx_encrypt(c3, key, counter, y3);
    for (int i = 0; i < 8; i++) {
        store64_be(x1_bytes + 8 * i, y2[i]);
        store64_be(x1_bytes + 64 + 8 * i, y3[i]);
    }
    if (memcmp(dig, x1_bytes, 96) != 0) {
        fprintf(stderr, "Cuishen-768(abc) mismatch with Trunc_768(X_1)\n"); return 1;
    }
    octarx512_decrypt(y2, key, counter, inv2);
    if (memcmp(inv2, c2, sizeof(c2)) != 0) {
        fprintf(stderr, "Octarx-512 64-round inversion failed\n"); return 1;
    }
    printf("CUISHEN_768(abc): Trunc_768(X_1)==CryptHash (96/96 B), Octarx-512_inv(Out_1)==[2]_512 OK\n");
    printf("ATTACK hash-06-2 Cuishen CONFIRMED (XOF domain-separation collision & bijective CTR stream)\n");
    return 0;
}
EOF

cc -O2 -I"$REF512" "$TMP/test_512.c" -o "$TMP/test_512"
cc -O2 -I"$REF768" "$TMP/test_768.c" -o "$TMP/test_768"
"$TMP/test_512"
"$TMP/test_768"
