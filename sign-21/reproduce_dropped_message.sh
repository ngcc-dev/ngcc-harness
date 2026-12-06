#!/bin/sh
# sign-21: in the default -DXOF_PSEUDO build, hash_update (xof.h) returns without copying its input when
# the realloc that grows its buffer fails. hash_mu_s then hashes the message as if it were empty, and a
# signature on "" verifies for a long message.
#
# 1. Source check: the silent return in all 8 reference copies of xof.h, the message as the last
#    hash_update of hash_mu_s, and -DXOF_PSEUDO as the Makefile default.
# 2. For each reference set, a driver linked with the unmodified sources and -Wl,--wrap=realloc signs ""
#    once, then fails the one realloc that would hold a 1 MiB message M: the signature on "" verifies for
#    M and for M with a bit flipped; a signer whose realloc fails returns 0 with a signature that verifies
#    for "" only. Control: without the failure the signature on "" is rejected for M.
#    By default the four fast ("f") sets run, about a minute; the "s" sets share xof.h and hash_mu_s
#    (source check above). NGCC_LONG=1 runs all eight sets and adds the check for ReSolveD-alpha-256f with a
#    300 MiB message, RLIMIT_AS and no injected failure (about 5 minutes and 1 GB of memory).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-21-5
cand=sign-21
prefix=ReSolveD-alpha
cc=${CC:-cc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }

ref=$cand/Implementations/Reference_Implementation
sets="160f 160s 256f 256s 384f 384s 512f 512s"
n=0
for s in $sets; do
    d="$ref/$prefix-$s"
    grep -qF 'static inline void hash_update(hash_context *ctx, const uint8_t *data, size_t size) {' "$d/xof.h" &&
    grep -qF 'uint8_t *new_msg = (uint8_t *)realloc(ctx->msg, new_cap);' "$d/xof.h" &&
    grep -A2 -F 'if (!new_msg) {' "$d/xof.h" | grep -qF 'return;' &&
    grep -qF 'hash_update(&ctx, msg, msglen);' "$d/voleith_impl.c" &&
    n=$((n + 1))
done
if [ "$n" -ne 8 ]; then
    echo "NOT CONFIRMED $id: silent realloc return or message update found in $n of 8 sets"; exit 1
fi
# Default backend: the candidate Makefiles (XOF ?= PSEUDO); the harness copy has only the uniform Makefile.
if [ -f "$ref/$prefix-256f/Makefile" ]; then
    m=0
    for s in $sets; do
        grep -qF 'XOF ?= PSEUDO' "$ref/$prefix-$s/Makefile" && grep -qF 'CFLAGS += -DXOF_PSEUDO' "$ref/$prefix-$s/Makefile" && m=$((m + 1))
    done
    [ "$m" -eq 8 ] || { echo "NOT CONFIRMED $id: -DXOF_PSEUDO is the default in $m of 8 candidate Makefiles"; exit 1; }
else
    grep -qF -- '-DXOF_PSEUDO' "$cand/Makefile" || { echo "NOT CONFIRMED $id: uniform Makefile does not select -DXOF_PSEUDO"; exit 1; }
fi
echo "source: hash_update returns without copying when realloc fails (xof.h), msg is the last update of hash_mu_s, -DXOF_PSEUDO is the default, in all 8 sets"

if [ "${NGCC_LONG:-0}" = 1 ]; then run_sets=$sets; else run_sets="160f 256f 384f 512f"; fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

build() {
    d="$ref/$prefix-$1"
    files=""; for f in "$d"/*.c; do case "$f" in */KAT_SIG.c) ;; *) files="$files $f" ;; esac; done
    # Flags of the candidate Makefile default (CFLAGS ?= -O3 -march=native; -std=c99 -DXOF_PSEUDO).
    # shellcheck disable=SC2086
    "$cc" -O3 -march=native -std=c99 -DXOF_PSEUDO -w -I"$d" -Wl,--wrap=realloc \
        -o "$tmp/t$1" "$here/reproduce_dropped_message.c" $files > "$tmp/build$1.log" 2>&1
}
set -- $run_sets
while [ $# -gt 0 ]; do
    for k in 1 2 3; do
        [ $# -gt 0 ] || break
        build "$1" &
        shift
    done
    wait
done

status=0
for s in $run_sets; do
    if [ ! -x "$tmp/t$s" ]; then
        cat "$tmp/build$s.log"; echo "NOT CONFIRMED $id $prefix-$s: build failed"; status=1; continue
    fi
    "$tmp/t$s" "$prefix-$s" > "$tmp/out" 2>/dev/null
    rc=$?
    sed 's/^/  /' "$tmp/out"
    if [ "$rc" -eq 0 ]; then
        echo "ATTACK $id $prefix-$s CONFIRMED: with the message buffer's realloc failed, one signature on \"\" verifies for a 1 MiB message and its one-bit variant"
    else
        echo "NOT CONFIRMED $id $prefix-$s: see output above"; status=1
    fi
done
if [ "${NGCC_LONG:-0}" = 1 ] && [ -x "$tmp/t256f" ]; then
    "$tmp/t256f" "$prefix-256f" rlimit > "$tmp/out" 2>/dev/null
    rc=$?
    sed 's/^/  /' "$tmp/out"
    if [ "$rc" -eq 0 ]; then
        echo "ATTACK $id $prefix-256f CONFIRMED (RLIMIT_AS, 300 MiB message, no injection)"
    else
        echo "NOT CONFIRMED $id $prefix-256f (RLIMIT_AS): see output above"; status=1
    fi
fi
exit "$status"
