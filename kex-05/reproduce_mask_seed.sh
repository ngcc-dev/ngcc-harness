#!/bin/sh
# kex-05 Loom: the embedded Shuttle signer keeps a lambda-bit masking seed
# (seed_y = ExpandSigningSeeds(K||rnd||mu||kappa), SEEDBYTES = LAMBDA/8), and
# Loom sends each party's signature in clear in m3 / m4. A passive observer who
# stores Q handshakes under one identity key tests each seed guess against all
# Q signatures with one evaluation of T(pk, seed), about 2^lambda/Q guesses.
#
# Checks: the Loom signer sources are byte-identical to the submitted SHUTTLE
# files of the same level (reference: every sig/*.c; optimized: every sig/*.c
# except poly_ntt.c), SEEDBYTES = LAMBDA/8 and the seed squeeze in all six
# trees, and the two signing calls whose output loom_auth_write copies into
# m3 / m4. Then builds the unmodified LoomKEX-128, -256 and -512 reference
# sources (harness flags) with the driver; a link-time wrapper of
# expand_signing_seeds records each seed (evaluation only) and, in the
# reduced-width model, keeps its low 12 bits (16 with NGCC_LONG=1). Per level:
#   reduced  n sessions; from pk and the wire m3 / m4 only, all 2^12 seeds are
#            enumerated against both parties' tables; every found signature
#            gives s1, and the first is completed to an equivalent key whose
#            fresh-message signature the unmodified verifier accepts
#   control  shipped width, same enumeration: nothing found; the true seed of
#            each checked signature hits its own entry, a changed seed misses
# About 70 seconds (two jobs); NGCC_LONG=1 uses 16 bits and 256 sessions (about 15 minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-05-14
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
loomi="kex-05/Implementations and Test_Vectors/Implementations"
shut="sign-23/Implementation codes and test vectors/Shuttle 算法实现源代码及测试向量/Implementations"
[ -f "$loomi/Reference_Implementation/LoomKEX-128/sig/sign.c" ] || bad "Loom tree not found"
[ -f "$shut/Reference_Implementation/SHUTTLE-128/sign.c" ] || bad "Shuttle tree not found"
for t in Reference_Implementation Optimized_Implementation; do
    for L in 128 256 512; do
        d="$loomi/$t/LoomKEX-$L"; s="$shut/$t/SHUTTLE-$L"; n=0
        for f in "$d"/sig/*.c; do
            b=$(basename "$f")
            [ "$t/$b" = Optimized_Implementation/poly_ntt.c ] && continue
            cmp -s "$f" "$s/$b" || bad "$t LoomKEX-$L sig/$b differs from SHUTTLE-$L/$b"
            n=$((n + 1))
        done
        grep -q '^#define SEEDBYTES (LAMBDA / 8)' "$d/loom/sigparams.h" &&
        grep -Fq 'xof256_squeeze(&ctx, seedY, SEEDBYTES);' "$d/sig/polyvec.c" &&
        grep -Fq 'expand_signing_seeds(seedY, masterK, rnd, mu, kappa);' "$d/sig/sign.c" &&
        grep -Fq 'ret = crypto_sign_signature_rnd(sig, &siglen, sig_msg, sig_msglen, ctx->authenticator.self_privkey, rnd);' "$d/loom/loom.c" &&
        grep -Fq 'ret = crypto_sign_signature_rnd(sig, &siglen_out, sig_msg, sig_msglen, ctx->authenticator.self_privkey, rnd);' "$d/loom/loom.c" &&
        grep -Fq 'memcpy(msg + LOOM_IDLENBYTES + idlen + LOOM_SIGLENBYTES, sig, siglen);' "$d/loom/loom.c" ||
            bad "$t LoomKEX-$L: cited lines changed"
        echo "source: $t LoomKEX-$L: $n sig/*.c files byte-identical to SHUTTLE-$L; SEEDBYTES = LAMBDA/8; both signatures copied into m3/m4 in clear"
    done
done

if [ "${NGCC_LONG:-0}" = 1 ]; then w=16; n=256; else w=12; n=64; fi
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ref="$loomi/Reference_Implementation"
KEM='cbd.c indcpa.c kem_cpaf.c msgenc.c ntt.c poly.c poly_invq.c polyvec.c reduce.c verify.c'
SIG='rounding.c polyvec.c sampler.c sampler_u.c irs.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c'
build() { # level mode qset
    L=$1; M=$2; Qs=$3; o="$scratch/o$L"; mkdir -p "$o"
    d="$scratch/src$L"; ln -s "$PWD/$ref/LoomKEX-$L" "$d" || exit 2   # the tree path contains spaces
    CF="-O2 -std=gnu11 -fwrapv -fno-strict-aliasing -D_GNU_SOURCE -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -DLOOM_MODE=$M"
    INC="-I$d/loom -I$d/kem -I$d/sig"
    {
        for f in loom.c prf_mac.c state_serialize.c drng.c auxfunc.c symmetric-iccs.c KEX_LoomKEX-$L.c; do
            gcc $CF $INC -c "$d/loom/$f" -o "$o/l_$f.o" || return 1; done
        for f in $KEM; do gcc $CF $INC -c "$d/kem/$f" -o "$o/k_$f.o" || return 1; done
        for f in $SIG; do gcc $CF $INC -c "$d/sig/$f" -o "$o/s_$f.o" || return 1; done
        gcc $CF $INC -c "$d/sig/ntt/$Qs/ntt_ref.c" -o "$o/s_ntt_ref.o" &&
        gcc $CF $INC -c "$here/reproduce_mask_seed.c" -o "$o/drv.o" &&
        gcc "$o"/*.o -o "$scratch/loom$L" -lm -Wl,--wrap=shuttle${L}_ref_expand_signing_seeds
    } >"$scratch/b$L.log" 2>&1
}
for v in 128:1:q15361n256 256:3:q61441n512 512:5:q59393n1024; do
    L=${v%%:*}; r=${v#*:}
    build "$L" "${r%%:*}" "${r#*:}" || { tail -20 "$scratch/b$L.log"; bad "LoomKEX-$L build failed"; }
    # two jobs: the reduced-width run and the shipped-width control
    "$scratch/loom$L" mask "$w" "$w" "$n" >"$scratch/r$L" 2>&1 & p1=$!
    "$scratch/loom$L" mask 0 "$w" 8 >"$scratch/c$L" 2>&1 & p2=$!
    wait "$p1" || bad "LoomKEX-$L reduced-width run failed"
    wait "$p2" || bad "LoomKEX-$L control run failed"
done
val() { sed -n "s/^RESULT $2.* $3=\([-0-9]*\).*/\1/p" "$1" | head -1; }
for L in 128 256 512; do
    r=$scratch/r$L; c=$scratch/c$L
    grep -v '^RESULT' "$r" | sed "s/^/LoomKEX-$L reduced: /"
    grep -v '^RESULT' "$c" | sed "s/^/LoomKEX-$L control: /"
    [ "$(val "$r" check done)" = "$n" ] && [ "$(val "$r" check identity)" = 1 ] ||
        bad "LoomKEX-$L: sessions or identity failed at $w bits"
    [ "$(val "$c" check done)" = 8 ] && [ "$(val "$c" check identity)" = 1 ] ||
        bad "LoomKEX-$L: sessions or identity failed at the shipped width"
    for p in 0 1; do
        f=$(val "$r" "enum party=$p" found); s=$(val "$r" "enum party=$p" solved)
        [ "$f" = "$n" ] && [ "${s:-0}" -ge 1 ] && [ "$(val "$r" "enum party=$p" completion)" = 0 ] &&
        [ "$(val "$r" "enum party=$p" forgery)" = 1 ] && [ "$(val "$r" "enum party=$p" changed)" = 1 ] &&
        [ "$(val "$r" "enum party=$p" oracle)" = 1 ] || bad "LoomKEX-$L party $p: search found=$f solved=$s"
        [ "$(val "$c" "enum party=$p" found)" = 0 ] || bad "LoomKEX-$L party $p: control found a shipped-width seed"
    done
    fa=$(val "$r" "enum party=0" first); fb=$(val "$r" "enum party=1" first)
    echo "ATTACK $id LoomKEX-$L CONFIRMED: with seed_y cut to $w bits, enumerating 2^$w seeds against the m3 and m4 signatures of $n passively observed handshakes found every signature's seed (first hits after $fa and $fb guesses); each found signature with c' invertible gave the identity key's s1, and the completed equivalent keys of both parties signed fresh messages that verify (changed messages rejected); shipped-width control: 0 found, true seeds hit their own entries"
done
echo "model: at the shipped width the search needs about 2^lambda/Q evaluations of T(pk, seed): 2^64, 2^192 and 2^448 for Q = 2^64 handshakes at Loom-128, -256 and -512"
exit 0
