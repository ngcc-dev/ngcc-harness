#!/bin/sh
# sign-07-3 at CS-256 and CS-512: the verifier-visible z2' = z2 - c_r*b_0 + rounding (spec p. 22;
# cs.c:126-129) carries the hidden chunk signs times the secret b_0 = t0, outside the bimodal rejection.
# For each set, on ordinary signatures accepted by the unmodified CS_Verify:
#   stage 1 (public only): chunk signs from z0 make sum z2'(x) chat(x^-1) correlate with s2 - t0;
#   stage 2 (own t0 standing in for the stage-1 output): signs from <z2', c_i t0> make
#            sum z1(x) ghat(x^-1) correlate with s1;
#   both against random-sign controls, plus the naive signature count of each stage;
#   completion: s1 and pk alone give an equivalent key whose fresh-message signature verifies
#            (one changed s1 coefficient fails the public check).
# Default: CS-256 (8,000 signatures) and the completion at both sets, about 1 minute.
# NGCC_LONG=1 adds CS-512 (12,000 signatures) and CS-256 with the ExpandS nonce of sign-07-4 repaired
# in a temporary copy (8,000 signatures), about 5 minutes more.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-07-3
ref=sign-07/Implementations/Reference_Implementation
opt=sign-07/Implementations/Optimized_Implementation
c=$here/reproduce_compressed_leak_higher_sets.c
fail() { echo "NOT CONFIRMED $id: $*"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }
[ -f "$c" ] && [ -f sign-07/patches/common/NTT.h ] || { echo "SKIP $id: witness or patches/common/NTT.h missing"; exit 77; }
for t in "$ref/CS-256" "$ref/CS-512" "$opt/CS-256" "$opt/CS-512"; do
    grep -Fq 'fail = SampleSign(y, &c, coordinates, s, rhoprime, kappa++);' "$t/cs.c" &&
    grep -Fq 'ScalarMulVector(b, c, coordinates, t0);' "$t/cs.c" &&
    grep -Fq 'SubVector(y + l + 1, y + l + 1, b);' "$t/cs.c" &&
    grep -Fq 'HighBitsZ2Vector(y + l + 1, w, y + l + 1);' "$t/cs.c" &&
    grep -Fq 'AddorSubPoly(&y[0], &y[0], &t, bit);' "$t/sampling.c" || fail "cited lines changed in $t"
done
grep -Eq '^#define lambda 256' "$ref/CS-256/params.h" && grep -Eq '^#define lambda 512' "$ref/CS-512/params.h" ||
    fail "parameter selection changed"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-cs-leak.XXXXXX") || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
inc=$(pwd)/sign-07/patches/common
build() { # dir out
    files=$(cd "$1" && ls ./*.c | grep -v -e '^\./KAT_SIG\.c$' -e '^\./SIG_AlgorithmInstance\.c$')
    # shellcheck disable=SC2086
    (cd "$1" && TMPDIR=$tmp gcc -O2 -fcommon -w -Wno-implicit-int -std=gnu17 -I. -I"$inc" -include string.h \
        -o "$tmp/$2" "$c" $files -lm) > "$tmp/cc.$2" 2>&1 || { cat "$tmp/cc.$2"; return 1; }
}
num() { sed -n "s/^stats: $1 .* r=[-+0-9.]* Z= *\([-+0-9.]*\).*/\1/p" "$2"; }
gt() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a > b) }'; }
absle() { awk -v a="$1" -v b="$2" 'BEGIN { if (a < 0) a = -a; exit !(a <= b) }'; }

build "$ref/CS-256" cs256 || fail "build CS-256"
build "$ref/CS-512" cs512 || fail "build CS-512"

stats() { # binary label nsig
    "$tmp/$1" stats "$3" 21 > "$tmp/$2.out" || fail "$2 signing"
    cat "$tmp/$2.out"
    z1=$(num 'stage1 T1 (z0 signs) vs s2-t0' "$tmp/$2.out"); r1=$(num 'stage1 random-sign control' "$tmp/$2.out")
    z2=$(num 'stage2 T2 (signs from t0) vs s1' "$tmp/$2.out"); r2=$(num 'stage2 random-sign control' "$tmp/$2.out")
    gt "$z1" 4 && gt "$z2" 4 && absle "$r1" 4 && absle "$r2" 4 ||
        fail "$2: stage 1 Z=$z1 (control $r1), stage 2 Z=$z2 (control $r2)"
    echo "ATTACK $id $2 CONFIRMED: stage 1 Z=$z1 (control $r1), stage 2 Z=$z2 (control $r2)"
}
complete() { # binary label
    "$tmp/$1" complete 21 0 > "$tmp/$2.c0" || { cat "$tmp/$2.c0"; fail "$2 completion"; }
    if "$tmp/$1" complete 21 1 > "$tmp/$2.c1"; then fail "$2: changed s1 completed"; fi
    echo "$2 $(cat "$tmp/$2.c0")"; echo "$2 control, one changed s1 coefficient: $(cat "$tmp/$2.c1")"
}

stats cs256 CS-256 8000
complete cs256 CS-256
complete cs512 CS-512
echo "ATTACK $id CS-256/CS-512 CONFIRMED: s1 and pk complete an equivalent key that forges at both sets"

[ "${NGCC_LONG:-0}" = 1 ] || exit 0
stats cs512 CS-512 12000
mkdir "$tmp/fix" && cp "$ref/CS-256"/*.c "$ref/CS-256"/*.h "$tmp/fix/" || fail "copy"
# sign-07-4 repaired in the copy: the nonce moves into the SEEDBYTES+2 bytes that seed the expander
awk '{ print } /rho\[HBYTES \+ 1\] = nonce >> 8;/ && !done { print "    rho[SEEDBYTES] = nonce & 0xFF;"; print "    rho[SEEDBYTES + 1] = nonce >> 8;"; done = 1 }' \
    "$ref/CS-256/sampling.c" > "$tmp/fix/sampling.c"
[ "$(grep -c 'rho\[SEEDBYTES\] = nonce & 0xFF;' "$tmp/fix/sampling.c")" = 1 ] || fail "nonce repair not applied"
build "$tmp/fix" cs256fix || fail "build repaired copy"
stats cs256fix "CS-256 (ExpandS nonce repaired)" 8000
