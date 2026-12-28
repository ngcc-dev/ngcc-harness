#!/bin/sh
# hash-01-3: Reference AFS-TrEDM-{512,768,1024} public internal interface
# afs_tredm_hash(int digest_len_bits, ...) dispatches rate, capacity, and IV
# at runtime for 512/768/1024 bits (afs_tredm.c:296-344) while calling
# afs_p1600_g() / afs_p1600_h() whose round count AFS_P1600_SPLIT_ROUNDS is
# fixed at compile time from DIGEST_BIT_LENGTH (afs_p1600.h:30-51,
# afs_p1600.c:56-65, afs_tredm.c:159,165).
#
# This standalone witness verifies live on unmodified submitted sources:
#   1. Reference AFS-TrEDM-{512,768,1024} built with shipped -std=c99 -O2:
#      - Public CryptHash() rejects mismatched digest_len_bits with -11
#        (scope boundary a).
#      - Matching-length afs_tredm_hash() returns 0 and matches CryptHash()
#        byte-for-byte; unsupported length 256 returns -1.
#      - Mismatched afs_tredm_hash(768) and (1024) in Ref-512 silently return 0
#        with wrong 12-round digests matching -DAFS_TREDM_TIERED_SPLIT_ROUNDS=6U
#        builds byte-for-byte (instead of specified 20/24 rounds).
#      - Mismatched afs_tredm_hash(512) and (768) in Ref-1024 silently return 0
#        with wrong 24-round digests matching -DAFS_TREDM_TIERED_SPLIT_ROUNDS=12U
#        builds byte-for-byte, and mismatched calls in Ref-768 silently return 0
#        with wrong 20-round digests matching -DAFS_TREDM_TIERED_SPLIT_ROUNDS=10U.
#   2. Optimized AFS-TrEDM-{512,768,1024} built with shipped
#      -std=c99 -O3 -DAFS_TREDM_OPT64_PORTABLE=1:
#      - Matching-length afs_tredm_hash() matches canonical Reference digests.
#      - Mismatched digest_len_bits is rejected with -1
#        (AFS_TREDM_BAD_DIGEST_LENGTH) (scope boundary b).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

ID="hash-01-3"
IMPL="hash-01/AFS-TrEDM/Implementations"
REF="$IMPL/Reference_Implementation"
OPT="$IMPL/Optimized_Implementation"

CC="${CC:-cc}"
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "SKIP $ID: C compiler '$CC' not found"
    exit 77
fi

# Static checks on submitted README, Reference sources, and Optimized Makefiles
grep -Fq "public internal hash" "$IMPL/README.txt" || {
    echo "FAIL $ID: expected public internal hash description in $IMPL/README.txt"
    exit 1
}

for d in 512 768 1024; do
    for f in CryptHash_AlgorithmInstance.c CryptHash_AlgorithmInstance.h \
             afs_sbox64.c afs_lmds1600_s6.c afs_p1600.c afs_p1600.h \
             afs_tredm.c afs_tredm.h; do
        [ -f "$REF/AFS-TrEDM-$d/$f" ] || { echo "FAIL $ID: missing $REF/AFS-TrEDM-$d/$f"; exit 1; }
    done
    grep -Fq "OPT_DEFINES := -DAFS_TREDM_OPT64_PORTABLE=1" "$OPT/AFS-TrEDM-$d/Makefile" || {
        echo "FAIL $ID: unexpected OPT_DEFINES in $OPT/AFS-TrEDM-$d/Makefile"
        exit 1
    }
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

cat > "$tmp/driver.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "CryptHash_AlgorithmInstance.h"
#include "afs_tredm.h"

static void print_hex(const unsigned char *buf, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        printf("%02x", (unsigned)buf[i]);
    }
}

int main(int argc, char **argv)
{
    const char *api;
    const char *msg_kind;
    int digest_bits;
    const unsigned char *msg;
    unsigned long long msg_bits;
    unsigned char out[128];
    int rc;

    if (argc != 4) {
        fprintf(stderr, "usage: %s <CryptHash|afs_tredm_hash> <digest_bits> <abc|empty>\n", argv[0]);
        return 2;
    }

    api = argv[1];
    digest_bits = atoi(argv[2]);
    msg_kind = argv[3];

    if (strcmp(msg_kind, "abc") == 0) {
        msg = (const unsigned char *)"abc";
        msg_bits = 24ULL;
    } else if (strcmp(msg_kind, "empty") == 0) {
        msg = (const unsigned char *)"";
        msg_bits = 0ULL;
    } else {
        fprintf(stderr, "unknown message kind: %s\n", msg_kind);
        return 2;
    }

    memset(out, 0xA5, sizeof(out));

    if (strcmp(api, "CryptHash") == 0) {
        rc = CryptHash(digest_bits, msg, msg_bits, out);
    } else if (strcmp(api, "afs_tredm_hash") == 0) {
        rc = afs_tredm_hash(digest_bits, msg, msg_bits, out);
    } else {
        fprintf(stderr, "unknown api: %s\n", api);
        return 2;
    }

    printf("%d ", rc);
    if (rc == 0 && (digest_bits == 512 || digest_bits == 768 || digest_bits == 1024)) {
        print_hex(out, (size_t)(digest_bits / 8));
    } else {
        printf("none");
    }
    putchar('\n');
    return 0;
}
EOF

build_ref() {
    inst="$1"
    outbin="$2"
    extra="${3:-}"
    dir="$REF/AFS-TrEDM-$inst"
    # shellcheck disable=SC2086
    "$CC" -std=c99 -O2 -w $extra -I"$dir" \
        "$tmp/driver.c" \
        "$dir/CryptHash_AlgorithmInstance.c" \
        "$dir/afs_sbox64.c" \
        "$dir/afs_lmds1600_s6.c" \
        "$dir/afs_p1600.c" \
        "$dir/afs_tredm.c" \
        -o "$outbin"
}

build_opt() {
    inst="$1"
    outbin="$2"
    dir="$OPT/AFS-TrEDM-$inst"
    "$CC" -std=c99 -O3 -w -DAFS_TREDM_OPT64_PORTABLE=1 \
        -I"$dir" -I"$OPT/common/s6" \
        "$tmp/driver.c" \
        "$dir/CryptHash_AlgorithmInstance.c" \
        "$dir/afs_sbox64.c" \
        "$OPT/common/s6/afs_lmds1600_s6_opt64.c" \
        "$dir/afs_p1600.c" \
        "$dir/afs_tredm.c" \
        -o "$outbin"
}

# Build unmodified Reference instances (shipped -std=c99 -O2)
build_ref 512  "$tmp/ref512"
build_ref 768  "$tmp/ref768"
build_ref 1024 "$tmp/ref1024"

# Build explicit split-round reference controls to prove exact round-count identity
build_ref 768  "$tmp/ref768_r12"  "-DAFS_TREDM_TIERED_SPLIT_ROUNDS=6U"
build_ref 1024 "$tmp/ref1024_r12" "-DAFS_TREDM_TIERED_SPLIT_ROUNDS=6U"
build_ref 512  "$tmp/ref512_r20"  "-DAFS_TREDM_TIERED_SPLIT_ROUNDS=10U"
build_ref 1024 "$tmp/ref1024_r20" "-DAFS_TREDM_TIERED_SPLIT_ROUNDS=10U"
build_ref 512  "$tmp/ref512_r24"  "-DAFS_TREDM_TIERED_SPLIT_ROUNDS=12U"
build_ref 768  "$tmp/ref768_r24"  "-DAFS_TREDM_TIERED_SPLIT_ROUNDS=12U"

# Build unmodified Optimized instances under shipped -DAFS_TREDM_OPT64_PORTABLE=1
build_opt 512  "$tmp/opt512"
build_opt 768  "$tmp/opt768"
build_opt 1024 "$tmp/opt1024"

fail() {
    echo "FAIL $ID: $1" >&2
    exit 1
}

hex_prefix() {
    printf '%s' "$1" | cut -c1-32
}

for msg in abc empty; do
    # Canonical Reference digests via CryptHash()
    set -- $("$tmp/ref512" CryptHash 512 "$msg")
    [ "$1" = "0" ] || fail "ref512 CryptHash(512, $msg) returned $1"
    canon512="$2"

    set -- $("$tmp/ref768" CryptHash 768 "$msg")
    [ "$1" = "0" ] || fail "ref768 CryptHash(768, $msg) returned $1"
    canon768="$2"

    set -- $("$tmp/ref1024" CryptHash 1024 "$msg")
    [ "$1" = "0" ] || fail "ref1024 CryptHash(1024, $msg) returned $1"
    canon1024="$2"

    # Scope boundary (a): public CryptHash() rejects mismatched digest_len_bits with -11
    for pair in "ref512 768" "ref512 1024" "ref768 512" "ref768 1024" "ref1024 512" "ref1024 768"; do
        # shellcheck disable=SC2086
        set -- $pair
        bin="$1"; req="$2"
        set -- $("$tmp/$bin" CryptHash "$req" "$msg")
        [ "$1" = "-11" ] || fail "$bin CryptHash($req, $msg) returned $1 (expected -11)"
    done

    # Matching-length control: afs_tredm_hash(d) matches CryptHash(d) byte-for-byte
    set -- $("$tmp/ref512" afs_tredm_hash 512 "$msg")
    [ "$1" = "0" ] && [ "$2" = "$canon512" ] || fail "ref512 afs_tredm_hash(512, $msg) mismatch"

    set -- $("$tmp/ref768" afs_tredm_hash 768 "$msg")
    [ "$1" = "0" ] && [ "$2" = "$canon768" ] || fail "ref768 afs_tredm_hash(768, $msg) mismatch"

    set -- $("$tmp/ref1024" afs_tredm_hash 1024 "$msg")
    [ "$1" = "0" ] && [ "$2" = "$canon1024" ] || fail "ref1024 afs_tredm_hash(1024, $msg) mismatch"

    # Unsupported length control: afs_tredm_hash(256) returns -1 (AFS_TREDM_BAD_DIGEST_LENGTH)
    set -- $("$tmp/ref512" afs_tredm_hash 256 "$msg")
    [ "$1" = "-1" ] || fail "ref512 afs_tredm_hash(256, $msg) returned $1 (expected -1)"

    # Core defect 1: Ref-512 afs_tredm_hash(768) returns 0 with 12-round digest (not 20r)
    set -- $("$tmp/ref512" afs_tredm_hash 768 "$msg")
    [ "$1" = "0" ] || fail "ref512 afs_tredm_hash(768, $msg) returned $1"
    r512_768="$2"
    set -- $("$tmp/ref768_r12" CryptHash 768 "$msg")
    [ "$1" = "0" ] || fail "ref768_r12 CryptHash(768, $msg) returned $1"
    exp768_r12="$2"
    [ "$r512_768" != "$canon768" ] || fail "ref512 afs_tredm_hash(768, $msg) unexpectedly matched 20r canonical"
    [ "$r512_768" = "$exp768_r12" ] || fail "ref512 afs_tredm_hash(768, $msg) did not match 12r build"

    # Core defect 2: Ref-512 afs_tredm_hash(1024) returns 0 with 12-round digest (not 24r)
    set -- $("$tmp/ref512" afs_tredm_hash 1024 "$msg")
    [ "$1" = "0" ] || fail "ref512 afs_tredm_hash(1024, $msg) returned $1"
    r512_1024="$2"
    set -- $("$tmp/ref1024_r12" CryptHash 1024 "$msg")
    [ "$1" = "0" ] || fail "ref1024_r12 CryptHash(1024, $msg) returned $1"
    exp1024_r12="$2"
    [ "$r512_1024" != "$canon1024" ] || fail "ref512 afs_tredm_hash(1024, $msg) unexpectedly matched 24r canonical"
    [ "$r512_1024" = "$exp1024_r12" ] || fail "ref512 afs_tredm_hash(1024, $msg) did not match 12r build"

    # Core defect 3: Ref-768 afs_tredm_hash(512) & (1024) return 0 with 20-round digests
    set -- $("$tmp/ref768" afs_tredm_hash 512 "$msg")
    [ "$1" = "0" ] || fail "ref768 afs_tredm_hash(512, $msg) returned $1"
    r768_512="$2"
    set -- $("$tmp/ref512_r20" CryptHash 512 "$msg")
    [ "$1" = "0" ] || fail "ref512_r20 CryptHash(512, $msg) returned $1"
    [ "$r768_512" != "$canon512" ] && [ "$r768_512" = "$2" ] || fail "ref768 afs_tredm_hash(512, $msg) check failed"

    set -- $("$tmp/ref768" afs_tredm_hash 1024 "$msg")
    [ "$1" = "0" ] || fail "ref768 afs_tredm_hash(1024, $msg) returned $1"
    r768_1024="$2"
    set -- $("$tmp/ref1024_r20" CryptHash 1024 "$msg")
    [ "$1" = "0" ] || fail "ref1024_r20 CryptHash(1024, $msg) returned $1"
    [ "$r768_1024" != "$canon1024" ] && [ "$r768_1024" = "$2" ] || fail "ref768 afs_tredm_hash(1024, $msg) check failed"

    # Core defect 4: Ref-1024 afs_tredm_hash(512) & (768) return 0 with 24-round digests
    set -- $("$tmp/ref1024" afs_tredm_hash 512 "$msg")
    [ "$1" = "0" ] || fail "ref1024 afs_tredm_hash(512, $msg) returned $1"
    r1024_512="$2"
    set -- $("$tmp/ref512_r24" CryptHash 512 "$msg")
    [ "$1" = "0" ] || fail "ref512_r24 CryptHash(512, $msg) returned $1"
    exp512_r24="$2"
    [ "$r1024_512" != "$canon512" ] || fail "ref1024 afs_tredm_hash(512, $msg) unexpectedly matched 12r canonical"
    [ "$r1024_512" = "$exp512_r24" ] || fail "ref1024 afs_tredm_hash(512, $msg) did not match 24r build"

    set -- $("$tmp/ref1024" afs_tredm_hash 768 "$msg")
    [ "$1" = "0" ] || fail "ref1024 afs_tredm_hash(768, $msg) returned $1"
    r1024_768="$2"
    set -- $("$tmp/ref768_r24" CryptHash 768 "$msg")
    [ "$1" = "0" ] || fail "ref768_r24 CryptHash(768, $msg) returned $1"
    [ "$r1024_768" != "$canon768" ] && [ "$r1024_768" = "$2" ] || fail "ref1024 afs_tredm_hash(768, $msg) check failed"

    # Scope boundary (b): Optimized builds under shipped -DAFS_TREDM_OPT64_PORTABLE=1 reject mismatches with -1
    set -- $("$tmp/opt512" afs_tredm_hash 512 "$msg")
    [ "$1" = "0" ] && [ "$2" = "$canon512" ] || fail "opt512 afs_tredm_hash(512, $msg) mismatch"
    set -- $("$tmp/opt768" afs_tredm_hash 768 "$msg")
    [ "$1" = "0" ] && [ "$2" = "$canon768" ] || fail "opt768 afs_tredm_hash(768, $msg) mismatch"
    set -- $("$tmp/opt1024" afs_tredm_hash 1024 "$msg")
    [ "$1" = "0" ] && [ "$2" = "$canon1024" ] || fail "opt1024 afs_tredm_hash(1024, $msg) mismatch"

    for pair in "opt512 768" "opt512 1024" "opt768 512" "opt768 1024" "opt1024 512" "opt1024 768"; do
        # shellcheck disable=SC2086
        set -- $pair
        bin="$1"; req="$2"
        set -- $("$tmp/$bin" afs_tredm_hash "$req" "$msg")
        [ "$1" = "-1" ] || fail "$bin afs_tredm_hash($req, $msg) returned $1 (expected -1)"
    done

    if [ "$msg" = "abc" ]; then
        echo "Message \"abc\" (24 bits):"
        echo "  Canonical CryptHash(512,  12r): $(hex_prefix "$canon512")..."
        echo "  Canonical CryptHash(768,  20r): $(hex_prefix "$canon768")..."
        echo "  Canonical CryptHash(1024, 24r): $(hex_prefix "$canon1024")..."
        echo "  Ref-512  CryptHash(768):        rc=-11 (guarded)"
        echo "  Ref-512  afs_tredm_hash(512):   rc=0 matches CryptHash(512) byte-for-byte"
        echo "  Ref-512  afs_tredm_hash(768):   rc=0 $(hex_prefix "$r512_768")... != 20r canon, == 12r SPLIT=6U byte-for-byte"
        echo "  Ref-512  afs_tredm_hash(1024):  rc=0 $(hex_prefix "$r512_1024")... != 24r canon, == 12r SPLIT=6U byte-for-byte"
        echo "  Ref-768  afs_tredm_hash(512):   rc=0 $(hex_prefix "$r768_512")... != 12r canon, == 20r SPLIT=10U byte-for-byte"
        echo "  Ref-768  afs_tredm_hash(1024):  rc=0 $(hex_prefix "$r768_1024")... != 24r canon, == 20r SPLIT=10U byte-for-byte"
        echo "  Ref-1024 afs_tredm_hash(512):   rc=0 $(hex_prefix "$r1024_512")... != 12r canon, == 24r SPLIT=12U byte-for-byte"
        echo "  Ref-1024 afs_tredm_hash(768):   rc=0 $(hex_prefix "$r1024_768")... != 20r canon, == 24r SPLIT=12U byte-for-byte"
        echo "  Opt-{512,768,1024} (-DAFS_TREDM_OPT64_PORTABLE=1): matching lengths == canon, all 6 mismatched calls return rc=-1"
    fi
done

echo "CONFIRMED $ID: Reference AFS-TrEDM-{512,768,1024} afs_tredm_hash() silently returns 0 with compile-time round counts on all 6 mismatched digest_len_bits calls (12r in Ref-512, 20r in Ref-768, 24r in Ref-1024, verified byte-for-byte against SPLIT_ROUNDS controls on \"abc\" and empty); CryptHash() returns -11 and shipped Optimized (-DAFS_TREDM_OPT64_PORTABLE=1) returns -1"
exit 0
