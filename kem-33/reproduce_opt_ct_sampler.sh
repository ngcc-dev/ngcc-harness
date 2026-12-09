#!/bin/sh
# kem-33-1 (optimized trees): optimized decapsulation also re-expands the
# private support from its seed with a rejection sampler whose XOF use depends
# on the seed. Builds qube-1/3/4/5 with the CMake flags, without -flto so that
# the XOF call can be counted through --wrap (the sampler's decisions do not
# change), and counts XOF requests for 256 private seeds per set.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-33-1
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: optimized tree is x86-64/AVX2 only"; exit 77 ;; esac
grep -q '\bavx2\b' /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 unavailable"; exit 77; }

opt=kem-33/Implementations/Optimized_Implementation
x=$opt/src/x86
grep -Fq 'vect_sample_fixed_weight1(&dk_xof_ctx, (__m256i *)y, PARAM_OMEGA_Y1);' "$x/parsing.c" &&
    grep -Fq '} while (support[i] >= UTILS_REJECTION_THRESHOLD);' "$x/vector.c" &&
    grep -Fq 'if (support[k] == support[i]) {' "$x/vector.c" &&
    grep -Fq 'qube_dk_pke_from_string((uint64_t *)y, dk_pke);' "$x/qube-3/qube.c" ||
    bad 'parsing.c, vector.c or qube.c differs from the archive'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
for p in 1 3 4 5; do
    P=$x/qube-$p
    gcc -O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -std=c99 -mavx -mbmi -mpclmul \
        -Wno-incompatible-pointer-types -D_GNU_SOURCE -w -Wl,--wrap=xof_get_bytes \
        -I"$P" -I"$opt/src/common" -I"$x" -I"$opt/lib/fips202" -I"$opt/lib/api_pkc" \
        -I"$opt/lib/bitpolymul_x86" -I"$opt/benchmark" \
        "$here/reproduce_opt_ct_sampler.c" "$opt"/src/common/*.c "$x"/*.c "$opt"/lib/api_pkc/*.c \
        "$opt"/lib/bitpolymul_x86/*.c "$opt/lib/fips202/fips202.c" "$P"/*.c -o "$scratch/s-$p" ||
        bad "qube-$p failed to build"
    out=$("$scratch/s-$p") || bad "qube-$p run failed"
    echo "qube-$p: $out"
    case "$out" in *repeat_ok=1*) ;; *) bad "qube-$p count not repeatable" ;; esac
    case "$out" in *' one=0 '*|*' two=0 '*) bad "qube-$p XOF use did not vary" ;; esac
    echo "ATTACK $id qube-$p CONFIRMED: private-seed-dependent XOF requests during decapsulation key re-expansion"
done
exit 0
