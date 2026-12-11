#!/bin/sh
# sign-18-8 (signer side): the squeeze helper zero-fills its output and returns nothing when its own
# buffer allocation fails (symmetric_iccs.c:21-38). The signer's per-zone "sign-known" stream comes from
# it through derive_bytes and gf_stream_refill, which return no status (origami_ref.c:115-132, 255-266).
#
# Origami-128, reference and optimized trees, Makefile flags (-std=c11 -O3). The driver fails only the
# helper's malloc during the first refill of one zone's stream (attempt 0, block 0), one zone per run.
# For a leaking zone sig_sign must return 0, the signature must verify (and be rejected for another
# message), the zone's vinegar must read zero in the public view, and every secret sampled position must
# hold (1, 0, ..., 0). Controls: an unfaulted signature verifies, and NCTL = 40 unfaulted signatures
# show no zero-vinegar zone. NGCC_LONG=1 adds Origami-256.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-18-8
cc=${CC:-gcc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }

impl='sign-18/Implementations and Test_Vectors/Implementations'
src() { tr -d '\r' <"$1" | grep -Fxq "$2"; }
levels=128
[ "${NGCC_LONG:-0}" = 1 ] && levels="128 256"
for l in $levels; do
    for t in Reference Optimized; do
        d="$impl/${t}_Implementation/Origami-$l"
        c=origami_ref.c; [ $t = Optimized ] && c=origami_opt.c
        src "$d/symmetric_iccs.c" '    uint8_t *tmp = (uint8_t *)malloc(need ? need : 1);' &&
        src "$d/symmetric_iccs.c" '        memset(out, 0, outlen);' &&
        src "$d/$c" 'static void derive_bytes(uint8_t *out, size_t outlen,' &&
        src "$d/$c" 'static void gf_stream_refill(gf_stream_t *gs) {' &&
        src "$d/$c" '    gf_stream_init(&gs, skx->sk_seed, SEED_LENGTH_PRIVATE, "sign-known",' &&
        src "$d/$c" '        if (i == 0 && u == 0) u = 1;' ||
        { echo "NOT CONFIRMED $id: $t Origami-$l sources differ from the archive"; exit 1; }
    done
done
echo "source: the squeeze helper zero-fills on a failed allocation and returns void; the sign-known stream ignores it"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
status=0
for l in $levels; do
    for t in Reference Optimized; do
        d="$impl/${t}_Implementation/Origami-$l"
        if [ $t = Reference ]; then c=origami_ref.c; x='-DORIGAMI_OPT=REF'
        else c=origami_opt.c; x='-DORIGAMI_OPT=OPT -DORIGAMI_OPTIMIZED_PROFILE'; fi
        # shellcheck disable=SC2086
        "$cc" -std=c11 -O3 -w -D_DEFAULT_SOURCE $x -I"$d" -Wl,--wrap=malloc -Wl,--wrap=shake_squeeze \
            -o "$tmp/$t-$l" "$here/reproduce_zero_vinegar.c" "$d/SIG_AlgorithmInstance.c" "$d/drng.c" \
            "$d/auxfunc.c" "$d/symmetric_iccs.c" "$d/$c" "$d/aes.c" >"$tmp/$t-$l.log" 2>&1 &
    done
    wait
    for t in Reference Optimized; do
        b="$tmp/$t-$l"
        [ -x "$b" ] || { cat "$b.log"; echo "NOT CONFIRMED $id $t Origami-$l: build failed"; status=1; continue; }
        ("$b" >"$b.out" 2>/dev/null; echo $? >"$b.rc") &
    done
    wait
    for t in Reference Optimized; do
        b="$tmp/$t-$l"
        [ -f "$b.rc" ] || continue
        sed 's/^/  /' "$b.out"
        if [ "$(cat "$b.rc")" = 0 ]; then
            echo "ATTACK $id $t Origami-$l CONFIRMED: a failed sign-known allocation gives an accepted signature with zero vinegar that marks the zone's sampled positions"
        else
            echo "NOT CONFIRMED $id $t Origami-$l: exit $(cat "$b.rc")"; status=1
        fi
    done
done
exit "$status"
