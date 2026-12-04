#!/bin/sh
# sign-27-1: a signature whose auxiliary curve coefficient E_aux_A is 2 or -2
# (a singular Montgomery curve) aborts an assertion-enabled verifier at
# encode_verification.c:220 and makes the submitted CMake Release build
# (-O3 -DNDEBUG) loop forever in find_nqr_factor. The all-zero signature
# aborts the assertion-enabled build and is rejected by the Release build.
# Default: SQIsignTriangle_lvl1 reference. NGCC_LONG=1: all eight trees.
# NGCC_HANG_SECS sets the hang bound (default 10 s).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-27-1
I=sign-27/Implementations
HANG=${NGCC_HANG_SECS:-10}
for t in cmake cc timeout; do
    command -v $t >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done
printf '#include <gmp.h>\nint main(void){return 0;}\n' | cc -x c - -o /dev/null -lgmp >/dev/null 2>&1 \
    || { echo "SKIP $ID: GMP development files not found"; exit 77; }

fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }

E=sqisigntriangle/src/verification/ref/lvlx/encode_verification.c
B=sqisigntriangle/src/ec/ref/lvlx/basis.c
ref1=$I/Reference_Implementation/SQIsignTriangle_lvl1
for pat in 'int valid_curve UNUSED = ec_curve_init_from_A(&E_aux, &sig->E_aux_A);' \
           'assert(valid_curve);' \
           '(void)ec_curve_to_basis_2f_to_hint(&full_basis, &E_aux, TORSION_EVEN_POWER);'; do
    grep -qF "$pat" "$ref1/$E" || fail "encode_verification.c changed ($pat)"
done
grep -qF 'found = !fp2_is_square(&t0);' "$ref1/$B" && grep -qF '} while (!found);' "$ref1/$B" \
    || fail "find_nqr_factor changed"
# The public harness omits the submitted CMake files and build.sh; this witness
# needs them to build the submitted Release configuration.
[ -f "$ref1/CMakeLists.txt" ] && [ -f "$ref1/build.sh" ] ||
    { echo "SKIP sign-27-1: the submitted CMake build files are not in this tree (use the full candidate checkout)"; exit 77; }
for fam in Reference Optimized; do for l in 1 2 5 6; do
    d=$I/${fam}_Implementation/SQIsignTriangle_lvl$l
    cmp -s "$ref1/$E" "$d/$E" && cmp -s "$ref1/$B" "$d/$B" || fail "$d differs from lvl1 reference"
    grep -qF -- '-DCMAKE_BUILD_TYPE=Release' "$d/build.sh" || fail "$d/build.sh changed"
done; done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
drv=$here/reproduce_singular_aux_curve.c

# Build a copy of tree $1 with its own CMakeLists.txt, build type $2, and link the
# driver in place of KAT_SIG.c. Prints the driver path.
build() {
    src=$tmp/$(basename "$1"); bt=$2
    [ -d "$src" ] || cp -R "$1" "$src"
    tgt=$(grep -o 'KAT_SIG_SQIsignTriangle_lvl[0-9]*' "$src/CMakeLists.txt" | head -1)
    bd=$tmp/$(basename "$1")-$bt
    cmake -S "$src" -B "$bd" -DCMAKE_BUILD_TYPE=$bt -DENABLE_STRICT=OFF \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >"$bd.log" 2>&1 || return 1
    cmake --build "$bd" --target "$tgt" -j "${NGCC_JOBS:-8}" >>"$bd.log" 2>&1 || return 1
    ( cd "$bd" || exit 1
      link=$(sed 's/-Wl,--dependency-file=[^ ]*//' "CMakeFiles/$tgt.dir/link.txt")
      ccmd=${link%% *}
      flags=$(echo "$link" | awk '{for (i = 2; i <= NF && $i ~ /^-[OD]/; i++) printf "%s ", $i}')
      $ccmd $flags -I"$src" -c "$drv" -o drv.o || exit 1
      link=$(echo "$link" | sed -e "s#CMakeFiles/$tgt.dir/KAT_SIG.c.o#drv.o#" -e "s#-o $tgt #-o drv #")
      sh -c "$link" ) >>"$bd.log" 2>&1 || return 1
    echo "$bd/drv"
}

trees="$I/Reference_Implementation/SQIsignTriangle_lvl1"
[ "${NGCC_LONG:-0}" = 1 ] && trees=$(for f in Reference Optimized; do for l in 1 2 5 6; do
    echo $I/${f}_Implementation/SQIsignTriangle_lvl$l; done; done)

for d in $trees; do
    name="$(basename "$d" | sed 's/SQIsignTriangle_//') $(basename "$(dirname "$d")" | sed 's/_Implementation//' | tr 'A-Z' 'a-z')"
    rel=$(build "$d" Release) || fail "$name: Release build failed"
    dbg=$(build "$d" None) || fail "$name: assertion-enabled build failed"
    # The submitted Release build defines NDEBUG for the verifier; the None build does not.
    grep -q 'encode_verification.c' "$(dirname "$rel")/compile_commands.json" || fail "$name: no compile database"
    grep '"command"' "$(dirname "$rel")/compile_commands.json" | grep 'encode_verification.c' | grep -q -- '-DNDEBUG' \
        || fail "$name: Release build lacks -DNDEBUG"
    grep '"command"' "$(dirname "$dbg")/compile_commands.json" | grep 'encode_verification.c' | grep -q -- '-DNDEBUG' \
        && fail "$name: None build defines NDEBUG"

    out=$("$rel" control 2>&1) || fail "$name: honest control failed: $out"
    t=$(echo "$out" | sed -n 's/.*honest sig_verify=0 (\([0-9.]*\) s).*/\1/p')
    out=$("$rel" zero 2>&1); rc=$?
    [ $rc -eq 0 ] && echo "$out" | grep -q 'crafted sig_verify=-1' || fail "$name: Release all-zero (rc=$rc)"
    for m in a2 am2; do
        timeout "$HANG" "$rel" $m >"$tmp/o" 2>&1; rc=$?
        [ $rc -eq 124 ] || fail "$name: Release E_aux_A $m returned within ${HANG}s (rc=$rc): $(tail -1 "$tmp/o")"
        "$dbg" $m >"$tmp/o" 2>&1; rc=$?
        [ $rc -eq 134 ] && grep -q 'encode_verification.c:220.*valid_curve' "$tmp/o" \
            || fail "$name: assertion build E_aux_A $m (rc=$rc)"
    done
    "$dbg" zero >"$tmp/o" 2>&1; rc=$?
    [ $rc -eq 134 ] && grep -q 'encode_verification.c:216' "$tmp/o" || fail "$name: assertion build all-zero (rc=$rc)"
    echo "ATTACK $ID $name CONFIRMED: E_aux_A = 2 and -2 abort the assertion build at encode_verification.c:220 and run past ${HANG}s in the -DNDEBUG Release build (honest verify ${t}s; all-zero rejected there)"
done
