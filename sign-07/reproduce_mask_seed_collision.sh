#!/bin/sh
# sign-07-6: CS_Sign derives the 2*lambda-bit mask seed rhoprime = H(K || rnd || mu)
# (cs.c:91-95), but ExpandMask copies only its first SEEDBYTES = lambda/8 bytes
# (sampling.c:668-676). Two signing calls whose rhoprime agree in those lambda
# bits and that are accepted at the same attempt publish the same mask y; the
# pair is found from public data and gives the signing key.
#
# Checks the cited lines in all six trees, then builds each reference set with
# the Makefile's flags (-O2 -fcommon -w, the harness NTT.h stand-in) and
# pseudoXOF wrapped at link time. The wrapper changes only the hash output that
# becomes rhoprime, to simulate the birthday event without a 2^64 search:
#   pairs   signatures 2t, 2t+1 share the lower half of rhoprime, upper halves own
#   hpairs  control: they share the upper half instead
#   low     the lower half reduced to 16 bits (upper half unchanged): a public
#           birthday search at reduced width; high is the same for the upper half
#   guess   the lower half reduced to 12 bits; the attacker enumerates the seeds
#           offline and recovers the key from single signatures
# The attacker side uses only public data: LSB(z0 - c), sorted, then exact
# division for s1, an equivalent key built from s1 and the public key, and a
# fresh-message signature made with it by the unmodified CS_Sign, which
# CS_Verify must accept (and reject for a changed message).
# About 40 s; NGCC_LONG=1 runs every mode at all three levels (several minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
root=$(pwd)
id=sign-07-6
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=sign-07/Implementations
[ -d "$impl/Reference_Implementation/CS-128" ] && [ -f sign-07/patches/common/NTT.h ] || bad "tree not found"
for d in "$impl"/Reference_Implementation/CS-* "$impl"/Optimized_Implementation/CS-*; do
    grep -Fq 'get_random_number(&drng_algorithm, buf + SEEDBYTES, HBYTES * 8);' "$d/cs.c" &&
        grep -Fq 'H(rhoprime, HBYTES, buf, 2 * HBYTES + SEEDBYTES);' "$d/cs.c" &&
        grep -Fq 'ExpandMask(y, rhoprime, kappa);' "$d/cs.c" &&
        grep -Fq 'fail = SampleSign(y, &c, coordinates, s, rhoprime, kappa++);' "$d/cs.c" &&
        grep -Fq 'memcpy(rhoprime, rho, SEEDBYTES);' "$d/sampling.c" &&
        grep -Fq 'H(v, 2 * a0 * b0 * n / 8, rhoprime, SEEDBYTES + 2);' "$d/sampling.c" &&
        grep -Fq 'memcpy(rho, seed, HBYTES);' "$d/sampling.c" &&
        grep -Fq '#define HBYTES (lambda / 4)' "$d/params.h" &&
        grep -Fq '#define SEEDBYTES (lambda / 8)' "$d/params.h" || bad "$d differs from the archive"
done
echo 'source: all six trees hash K || rnd || mu to HBYTES = lambda/4 bytes and expand the masks from its first SEEDBYTES = lambda/8 bytes'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
get() { printf '%s\n' "$1" | tail -n 1 | tr ' ' '\n' | sed -n "s/^$2=//p"; }
gline() { printf '%s\n' "$1" | sed -n 's/^guess: //p' | tr ' ' '\n' | sed -n "s/^$2=//p"; }
src='SIG_AlgorithmInstance.c auxfunc.c bits-hints.c conversion.c cs.c drng.c encodings.c ntt.c sampling.c'
long=${NGCC_LONG:-0}
for v in 128 256 512; do
    d=$impl/Reference_Implementation/CS-$v
    (cd "$d" && TMPDIR=$scratch gcc -O2 -w -fpermissive -fcommon -I. -I"$root/sign-07/patches/common" \
        -Wl,--wrap=pseudoXOF -o "$scratch/cs$v" "$here/reproduce_mask_seed_collision.c" $src -lm) >"$scratch/cc" 2>&1 ||
        { cat "$scratch/cc"; bad "CS-$v build failed"; }
done
run() { # level mode count
    out=$("$scratch/cs$1" "$2" "$3" 2>&1) || bad "CS-$1 $2 run failed: $out"
    printf 'CS-%s %s: %s\n' "$1" "$2" "$(printf '%s\n' "$out" | tail -n 1)"
}
for v in 128 256 512; do
    case $v in 128) np=200 ;; 256) np=100 ;; *) np=50 ;; esac
    [ "$long" = 1 ] && np=$((np * 4))
    run $v pairs $np
    m=$(get "$out" public_matches)
    [ "$m" -ge 1 ] && [ "$(get "$out" s1_equals_key)" = "$m" ] && [ "$(get "$out" s1_solved)" = "$m" ] &&
        [ "$(get "$out" same_attempt_pairs)" = "$m" ] && [ "$(get "$out" false_matches)" = 0 ] ||
        bad "CS-$v: lower-half pairs did not give the key from public data"
    [ "$(get "$out" forgery_accepted)" = 1 ] && [ "$(get "$out" changed_message_rejected)" = 1 ] ||
        bad "CS-$v: the equivalent key did not sign a fresh message that verifies"
    pairs=$m
    run $v hpairs $np
    [ "$(get "$out" same_attempt_pairs)" -ge 1 ] && [ "$(get "$out" public_matches)" = 0 ] ||
        bad "CS-$v control: pairs sharing only the upper half shared a mask"
    if [ "$v" = 128 ] || [ "$long" = 1 ]; then
        run $v low 2048
        [ "$(get "$out" lower_half_collisions)" -ge 1 ] && m=$(get "$out" public_matches) && [ "$m" -ge 1 ] &&
            [ "$(get "$out" s1_equals_key)" = "$m" ] && [ "$(get "$out" false_matches)" = 0 ] &&
            [ "$(get "$out" forgery_accepted)" = 1 ] || bad "CS-$v: the reduced-width public search failed"
        low="; a 16-bit stand-in for the seed found $m same-mask pairs among 2048 signatures by sorting, all giving the key"
        run $v high 2048
        [ "$(get "$out" upper_half_collisions)" -ge 1 ] && [ "$(get "$out" public_matches)" = 0 ] ||
            bad "CS-$v control: upper-half collisions shared a mask"
        run $v guess 256
        printf '%s\n' "$out" | grep '^guess:'
        h=$(gline "$out" fingerprint_hits)
        [ "$h" -ge 1 ] && [ "$(gline "$out" true_seed_hits)" = "$h" ] && [ "$(gline "$out" first_attempt_signatures)" = "$h" ] &&
            [ "$(gline "$out" solved)" -ge 1 ] && [ "$(gline "$out" s1_equals_key)" = "$(gline "$out" solved)" ] ||
            bad "CS-$v: offline seed enumeration did not recover the key"
        low="$low; enumerating a 12-bit stand-in found the seed of every first-attempt signature and the key from single signatures"
    else
        low=
    fi
    echo "ATTACK $id CS-$v CONFIRMED: $pairs of $np seed pairs agreeing only in the first $v bits shared the mask, were matched by the public LSB(z0 - c), and gave s1 and a verifying fresh-message signature; upper-half pairs never matched$low"
done
exit 0
