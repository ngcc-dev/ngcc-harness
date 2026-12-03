#!/bin/sh
# sign-03: CEDRUS+C-512s enforces WOTS+C digit sum 1566 where Algorithm 5 requires 1565.
#
# 1. Source: for all eight sets in both trees, sum(w_j - 1) from SPX_WOTS_W_ARRAY, WANTED_CHECKSUM,
#    the digit sum the code enforces (wots.c tests the complementary sum) and the specified
#    s = floor(sum(w_j - 1) / 2). Only 512s (sum 3131, odd) differs.
# 2. Runtime (reference 512s): build the unmodified tree ("code") and a copy whose only change is
#    WANTED_CHECKSUM 1566, i.e. digit sum 1565 as Algorithm 5 specifies ("spec"). Sign one message
#    with each from the same seed (same key) and verify with both. About 90 s.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-03-4
cc=${CC:-cc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }
impl=sign-03/Implementations

odd=""
for t in Reference_Implementation Optimized_Implementation; do
    for s in 160f 160s 256f 256s 384f 384s 512f 512s; do
        h="$impl/$t/CEDRUSC-$s/params/params-cedrusc-sm3-$s.h"
        grep -q 'csum += wots_w\[i\] - 1u\{0,1\} - ' "$impl/$t/CEDRUSC-$s/wots.c" ||
            { echo "NOT CONFIRMED $id: complementary checksum not found in $t/CEDRUSC-$s/wots.c"; exit 1; }
        row=$(awk '/#define SPX_WOTS_W_ARRAY/ { sub(/.*\{/, ""); sub(/\}.*/, ""); n = split($0, w, ",");
                                                 for (i = 1; i <= n; i++) tot += w[i] - 1 }
                   /#define WANTED_CHECKSUM/ { want = $3 }
                   END { printf "%d %d %d %d", tot, want, tot - want, int(tot / 2) }' "$h")
        set -- $row
        echo "$t $s: sum(w-1)=$1 WANTED_CHECKSUM=$2 code digit sum=$3 specified s=$4"
        [ "$3" -ne "$4" ] && odd="$odd $t/$s"
    done
done
[ "$odd" = " Reference_Implementation/512s Optimized_Implementation/512s" ] ||
    { echo "NOT CONFIRMED $id: differing sets:$odd"; exit 1; }

d="$impl/Reference_Implementation/CEDRUSC-512s"
grep -qF '#define WANTED_CHECKSUM  1565' "$d/params/params-cedrusc-sm3-512s.h" ||
    { echo "NOT CONFIRMED $id: WANTED_CHECKSUM line changed"; exit 1; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
for v in code spec; do
    mkdir -p "$tmp/$v/params"
    for f in "$d"/*.c "$d"/*.h; do [ "${f##*/}" = params.h ] || ln -s "$PWD/$f" "$tmp/$v/"; done
    cp "$d/params.h" "$tmp/$v/"
done
cp "$d/params/params-cedrusc-sm3-512s.h" "$tmp/code/params/"
sed 's/^#define WANTED_CHECKSUM  1565 /#define WANTED_CHECKSUM  1566 /' "$d/params/params-cedrusc-sm3-512s.h" \
    > "$tmp/spec/params/params-cedrusc-sm3-512s.h"
srcs="address.c auxfunc.c counters.c drng.c hash_sm3.c merkle.c fors.c randombytes.c SIG_AlgorithmInstance.c thash_sm3_simple.c utils.c utilsx1.c wots.c wotsx1.c sign.c"
for v in code spec; do
    # shellcheck disable=SC2086
    ( cd "$tmp/$v" && "$cc" -O3 -w -DPARAMS=cedrusc-sm3-512s -I. -o x $srcs "$here/reproduce_digit_sum_512s.c" ) ||
        { echo "NOT CONFIRMED $id: build failed"; exit 1; }
    "$tmp/$v/x" sign 1 > "$tmp/$v.sig" || { echo "NOT CONFIRMED $id: $v signing failed"; exit 1; }
done
cc_=$("$tmp/code/x" verify < "$tmp/code.sig"); ss_=$("$tmp/spec/x" verify < "$tmp/spec.sig")
cs_=$("$tmp/code/x" verify < "$tmp/spec.sig"); sc_=$("$tmp/spec/x" verify < "$tmp/code.sig")
samepk=no; [ "$(cut -d' ' -f1 "$tmp/code.sig")" = "$(cut -d' ' -f1 "$tmp/spec.sig")" ] && samepk=yes
echo "512s runtime (same key: $samepk): code sig/code verifier $cc_; spec sig/spec verifier $ss_; spec sig/code verifier $cs_; code sig/spec verifier $sc_"
if [ "$samepk" = yes ] && [ "$cc_" = accept ] && [ "$ss_" = accept ] && [ "$cs_" = reject ] && [ "$sc_" = reject ]; then
    echo "ATTACK $id CEDRUS+C-512s CONFIRMED: code enforces digit sum 1566, Algorithm 5 specifies 1565; the submitted verifier rejects a signature made to the specification"
else
    echo "NOT CONFIRMED $id: unexpected verification results"; exit 1
fi
