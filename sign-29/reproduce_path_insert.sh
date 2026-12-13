#!/bin/sh
# sign-29-3 extension: Tins256 accepts junk nodes inserted where the opening path ends.
#   sig_verify: path_size = (sn_len_bytes - NTemp) / NODE_SIZE, then proof, p_mid and aux are
#   parsed after NODE_SIZE * path_size path bytes (SIG_TINS256.c:354-369); bavc_rec copies only
#   the revealed nodes it needs from path (bavc_commit.c:244-250) and nothing compares that count
#   with path_size. Honest signatures usually carry fewer than T_OPEN = 255 nodes.
# Builds the reference and optimized Tins256 trees with their README commands (gcc -O2, and
# -march=native -O2) in a temporary directory; NGCC_LONG=1 adds the additional tree (OpenMP)
# and more signatures. Controls: honest signatures verify; a flipped last path byte, the same
# junk node appended at the end, and the inserted-node signature on another message reject.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-29-3
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
# ngcc1 keeps all trees under sign-29/Implementations; the harness keeps the optimized and
# additional trees under sign-29/tins/Implementations.
tree() { for r in sign-29/Implementations sign-29/tins/Implementations; do [ -d "$r/$1" ] && { echo "$r/$1"; return 0; }; done; return 1; }
drv=$here/reproduce_path_insert.c
[ -f "$drv" ] || bad "driver missing"
for d in Reference_Implementation/Tins256 Optimized_Implementation/Tins256_opt Additional_Implementation/Tins256_add; do
    p=$(tree "$d") || bad "$d not found"
    grep -qF 'path_size = (sn_len_bytes - NTemp) / NODE_SIZE;' "$p/SIG_TINS256.c" &&
        grep -qF 'memcpy(path, sn + pos, NODE_SIZE * path_size);' "$p/SIG_TINS256.c" &&
        grep -qF 'memcpy((tree[i]), (path[offset]), NODE_SIZE);' "$p/bavc_commit.c" &&
        grep -qF 'void bavc_rec(int challenge_poits[TAU], node *path, commitment proof[TAU],' "$p/bavc_commit.c" ||
        bad "$p differs from the archive"
done
echo 'source: path_size comes from sn_len_bytes; bavc_rec(challenge, path, ...) takes no path length and copies only revealed nodes (all three Tins256 trees)'
t=$(mktemp -d) || exit 2
trap 'rm -rf -- "$t"' EXIT HUP INT TERM
src='ff_arith.c SIG_TINS256.c drng.c bavc_commit.c auxfunc.c'
nsig=3
[ "${NGCC_LONG:-0}" = 1 ] && nsig=6
run() { # label dir flags
    (cd "$(tree "$2")" && gcc $3 -w -I. -o "$t/$1" "$drv" $src -lm) >"$t/$1.cc" 2>&1 || { echo "build failed" >"$t/$1.out"; return; }
    OMP_NUM_THREADS=1 "$t/$1" $nsig >"$t/$1.out" 2>&1; echo "rc=$?" >>"$t/$1.out"
}
run reference Reference_Implementation/Tins256 -O2 &
run optimized Optimized_Implementation/Tins256_opt '-march=native -O2' &
wait
labels='reference optimized'
if [ "${NGCC_LONG:-0}" = 1 ]; then
    run additional Additional_Implementation/Tins256_add '-O2 -fopenmp'
    labels="$labels additional"
fi
for l in $labels; do
    sed 's/^/  /' "$t/$l.out"
    grep -q '^rc=0$' "$t/$l.out" || bad "Tins256 $l: no accepted insertion or a control failed"
    s=$(grep '^SUMMARY' "$t/$l.out")
    echo "ATTACK $ID Tins256 $l CONFIRMED: ${s#SUMMARY }"
done
exit 0
