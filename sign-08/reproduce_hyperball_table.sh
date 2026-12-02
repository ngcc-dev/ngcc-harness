#!/bin/sh
# sign-08-9: the DARTS Gaussian table stores interval masses, while the
# acceptance test exp(-((k+r)^2 - k^2)/512) needs point masses, so expandY does
# not return a mask uniform on the hyperball.
#
#   (a) source: one 64-entry table in all 15 sampler.c and 6 samplerx4.c
#       copies; it fits half-Gaussian interval masses at sigma 16, not point
#       masses.
#   (b) reference DARTS128 built twice: unchanged, and with a control table of
#       point masses at the same precision and cutoff. For a law uniform on a
#       ball E[cos 4theta] = 0 for any two coordinates. The statistic is taken
#       on masks from polyfixveclk_sample_hyperball and on the public z1 of
#       verified signatures (one key per process).
# The archived table must give a clearly positive statistic in both, and the
# control none. The statistic does not depend on the key; this shows that the
# signatures do not follow the specified law, not that they leak the key.
# About a minute on 14 cores.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-08-9: gcc unavailable'; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo 'SKIP sign-08-9: python3 unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-08-9: $1"; exit 1; }
py="python3 -B $here/reproduce_hyperball_table.py"

$py check sign-08/Implementations || bad 'table check failed'
ref=sign-08/Implementations/Reference_Implementation/DARTS128
grep -q 'exp_in = sqr->limb48\[1\] - ((x\*x) << (68 - 48));' "$ref/sampler.c" || bad 'acceptance test differs'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
mkdir "$scratch/ctl"
$py control "$ref/sampler.c" "$scratch/ctl/sampler.c" || bad 'control table not written'
srcs='sign.c packing.c polyvec.c poly.c ntt.c reduce.c encoding.c polyfix.c polymat.c fft.c fixpoint.c symmetric.c fips202.c drng.c auxfunc.c'
build() { # output sampler.c
    files=
    for f in $srcs; do files="$files $ref/$f"; done
    # shellcheck disable=SC2086
    gcc -O2 -std=gnu99 -fcommon -w -I"$ref" "$here/reproduce_hyperball_table.c" $files "$2" -lm -o "$1"
}
build "$scratch/archived" "$ref/sampler.c" || bad 'build failed'
build "$scratch/control" "$scratch/ctl/sampler.c" || bad 'control build failed'

jobs="$scratch/jobs"
: > "$jobs"
for arm in archived control; do
    for j in 1 2 3 4 5 6 7; do
        echo "$arm mask 6000 $((100 + j))" >> "$jobs"
        echo "$arm sig 2000 $((200 + j))" >> "$jobs"
    done
done
cores=$(nproc 2>/dev/null || echo 4)
xargs -P "$cores" -L 1 sh -c 'd="$0"; arm=$1; shift; r=$("$d/$arm" "$@") && echo "$arm $r"' "$scratch" < "$jobs" > "$scratch/out" ||
    bad 'a driver failed'
$py combine < "$scratch/out"
