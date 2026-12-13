#!/bin/sh
# kem-40 (sign branch): ring_samp builds each coefficient of the encryption
# noise s as "s[u]=sign? value : -value;" (kem.c:86), with sign taken from a
# PRNG seeded by the encryption coins; in decapsulation the coins are
# H(m' || H(pk)) of the decrypted message. GCC 15.2 at the submitted flags
# (-std=c99 -Ofast -fopenmp) compiles the selection into "and $0x1,%edi; je"
# in yuanyang-512, so re-encryption branches on 512 coin bits.
#
# Valgrind memcheck witness: the driver marks the secret key undefined (the
# embedded public key stays defined) and decapsulates an honest and a
# one-bit-flipped ciphertext. Requires the report at ring_samp (kem.c:86) for
# yuanyang-512 at the submitted flags; controls: the same set at -O2 (cmove)
# and an unmarked run report nothing there. NGCC_LONG=1 also requires no
# report for yuanyang-1024/-2048 at the submitted flags (cmove) and checks the
# optimized yuanyang-512. About 10 seconds (25 with NGCC_LONG=1).
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-40-9
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v valgrind >/dev/null 2>&1 || { echo "SKIP $ID: valgrind unavailable"; exit 77; }
printf '#include <valgrind/memcheck.h>\n' | gcc -E -x c - >/dev/null 2>&1 ||
    { echo "SKIP $ID: valgrind/memcheck.h unavailable"; exit 77; }
printf 'int main(void){return 0;}\n' | gcc -fopenmp -x c - -o /dev/null 2>/dev/null ||
    { echo "SKIP $ID: gcc -fopenmp unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
drv=$here/reproduce_sign_branch.c
[ -f "$drv" ] || bad "driver $drv missing"
I=kem-40/Implementations
for d in "$I"/*_Implementation/yuanyang-*; do
    grep -Fq 's[u]=sign? value : -value;' "$d/kem.c" && grep -Fq 'int sign=random&1,value=0;' "$d/kem.c" &&
        grep -Fq 'ring_samp(s,e,&rng);' "$d/kem.c" || bad "$d/kem.c differs from the archive"
done
M="$I/Reference_Implementation/yuanyang-512/Makefile"
if [ -f "$M" ]; then
    grep -Fq 'CFLAGS ?= -std=c99 -Wpedantic -Wall -Wextra -Ofast -fopenmp' "$M" || bad "submitted CFLAGS differ"
else  # trees without the candidate Makefiles: the uniform Makefile records the flags
    grep -Fq 'The candidate flags -fopenmp/-Ofast are not used.' kem-40/Makefile || bad "kem-40/Makefile differs"
fi
echo 'source: kem.c:86 sign selection in all six trees; submitted CFLAGS -std=c99 ... -Ofast -fopenmp'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
SRCS="prng.c auxfunc.c drng.c ntt.c codec.c poly_inv_ntt.c KEM_AlgorithmInstance.c kem.c kem-keygen.c"
# run <tree> <set> <tag> <flags...>: build, run memcheck, print count of ring_samp reports
run() {
    T=$1; S=$2; tag=$3; shift 3
    D="$I/${T}_Implementation/$S"
    gcc -std=gnu11 -O1 -g -w -I"$D" -c "$drv" -o "$scratch/drv_$tag.o" &&
        (cd "$D" && gcc -std=c99 -w "$@" -g -I. $SRCS "$scratch/drv_$tag.o" -o "$scratch/$tag" -lm) \
        >"$scratch/cc_$tag" 2>&1 || { cat "$scratch/cc_$tag"; bad "$T $S $* build failed"; }
    NGCC_VG_SECRET=${VGS-1} valgrind --error-limit=no "$scratch/$tag" >"$scratch/out_$tag" 2>"$scratch/vg_$tag" ||
        bad "$T $S run failed"
    grep -Fq 'honest_rc=0 honest_key_ok=1 tampered_rc=0 tampered_key_differs=1' "$scratch/out_$tag" ||
        { cat "$scratch/out_$tag"; bad "$T $S round trip differs"; }
    grep -A1 'Conditional jump' "$scratch/vg_$tag" | grep -c 'ring_samp (kem.c:86)'
}
status=0
n=$(run Reference yuanyang-512 r512fast -Ofast -fopenmp)
echo "yuanyang-512 reference, -Ofast -fopenmp: $n memcheck branch reports at ring_samp (kem.c:86)"
c=$(run Reference yuanyang-512 r512o2 -O2)
echo "yuanyang-512 reference, -O2 (control): $c"
u=$(VGS= run Reference yuanyang-512 r512plain -Ofast -fopenmp)
echo "yuanyang-512 reference, -Ofast -fopenmp, nothing marked secret (control): $u"
objdump -d -l --no-show-raw-insn "$scratch/r512fast" | awk '/kem.c:86$/{p=1;next} /^\/.*:[0-9]+/{p=0} p' |
    grep -E 'j[a-z]+ ' | sed 's/^/  -Ofast kem.c:86: /'
[ "$n" -ge 1 ] && [ "$c" = 0 ] && [ "$u" = 0 ] || { echo "NOT CONFIRMED $ID yuanyang-512: reports $n, controls $c/$u"; status=1; }
if [ "${NGCC_LONG:-0}" = 1 ]; then
    o=$(run Optimized yuanyang-512 o512fast -Ofast -fopenmp); echo "yuanyang-512 optimized, -Ofast -fopenmp: $o"
    [ "$o" -ge 1 ] || { echo "NOT CONFIRMED $ID optimized yuanyang-512"; status=1; }
    for S in 1024 2048; do
        x=$(run Reference yuanyang-$S r${S}fast -Ofast -fopenmp)
        echo "yuanyang-$S reference, -Ofast -fopenmp (control, cmove expected): $x"
        [ "$x" = 0 ] || { echo "NOT CONFIRMED $ID yuanyang-$S: unexpected branch"; status=1; }
    done
fi
[ "$status" = 0 ] && echo "ATTACK $ID yuanyang-512 CONFIRMED: at the submitted -Ofast flags decapsulation's re-encryption branches on the sign bit of every s coefficient (kem.c:86); -O2 and unmarked controls clean"
exit "$status"
