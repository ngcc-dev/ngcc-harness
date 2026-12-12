#!/bin/sh
# sign-14-10: the Lynxer-160 constraint for the second S-box, x*v2 = x^(2^67)
# with x = L0(k) + c2, holds for every v2 when x = 0. With the invertible L0 of
# the specification, k* = L0^-1(c2) is public, v1 is fixed by the strict first
# constraint, and the output constraint becomes GF(2)-linear in v2.
#   Source: both 160-bit reference trees (identical quicksilver.c, owf.c and
#   lynx_matrices.c) and both optimized trees encode S2 this way.
#   Runtime: a temporary copy of the Lynxer-160f tree is built with the
#   Makefile flags in three modes: as built; with L0..L2 read at their stored
#   row stride (the invertible matrices that the specification samples); and
#   additionally with the specification's second constant c2 in S2. For each
#   key pair the driver keeps only the public key, solves for (k*, v1, v2),
#   signs a fresh message with the tree's own prover and verifies it with the
#   tree's own verifier; changed-message and flipped-witness controls must be
#   rejected and k* must not be a Lynx preimage.
#   Default: Lynxer-160f, 200 keys and 2 full forgeries per mode (about 30 s).
#   NGCC_LONG=1: 2000 keys and 20 forgeries per mode, and Lynxer-160s too
#   (about 11 minutes, one process).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-14-10
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
ref=sign-14/Implementations/Reference_Implementation
opt=sign-14/Implementations/Optimized_Implementation
[ -d "$ref/Lynxer-160f" ] && [ -d "$ref/Lynxer-160s" ] || bad "Lynxer-160 trees not found"

need() { # need <count> <file> <fixed string>
    n=$(grep -cF -- "$3" "$2") || n=0
    [ "$n" = "$1" ] || bad "$2: expected $1 line(s) with: $3"
}
for s in 160f 160s; do
    d=$ref/Lynxer-$s
    need 4 "$d/quicksilver.c" '// Constraint 0: v1 * (k + c0) = 1'
    need 2 "$d/quicksilver.c" '// Constraint 1: (L0(k) + c0)^(2^67) = (L0(k) + c0) * v2'
    need 6 "$d/quicksilver.c" '// Constraint 2: L1(v1) * L2(v2) + L3(k) + L3(v1) + L3(v2) = y'
    need 1 "$d/quicksilver.c" 'bf160_t L0k_plus_c0 = bf160_add(L0k, c0);'
    need 1 "$d/quicksilver.c" 'bf160_t c0_frob67 = c0;'
    need 1 "$d/quicksilver.c" 'bf160_t b_c = bf160_mul(key_v2, bf160_add(key_L0k, bf160_mul(delta, c0)));'
    need 1 "$d/owf.c" 'bf160_t v2  = bf160_s2(bf160_add(L0k, c0));'
    need 1 "$d/owf.c" 'bf160_t v2  = bf160_s2(bf160_add(lynx_L160(L0, k), c0));'
    need 1 "$d/lynx_matrices.c" '  load_fixed_l3(mats);'
    need 1 "$d/lynx_matrices.h" 'uint64_t L0[LYNX_MAX_CSP][LYNX_MAX_WORDS];'
    need 1 "$opt/Lynxer-$s/owf_proof.inc" 'state->add_constraint(qs_v2 * qs_s2_input + qs_frob67_s2);'
    need 2 "$opt/Lynxer-$s/owf_proof.inc" 'state->add_inverse_constraints(qs_s1_input, qs_v1);'
    for f in quicksilver.c owf.c lynx_matrices.c voleith_impl.c; do
        cmp -s "$ref/Lynxer-160f/$f" "$d/$f" || bad "$f differs between Lynxer-160f and -$s"
    done
done
echo "source: Lynxer-160s/f reference and optimized trees check S2 as v2*x + x^(2^67) with x = L0(k) + c (no x != 0 condition), S1 strictly as v1*(k + c0) = 1"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
keys=200 forge=2 sets=160f
[ "${NGCC_LONG:-0}" = 1 ] && { keys=2000 forge=20 sets="160f 160s"; }

for s in $sets; do
    P=LYNXER_$(echo "$s" | tr 'a-z' 'A-Z')
    for mode in asbuilt stride spec; do
        b=$scratch/$mode-$s
        cp -R "$ref/Lynxer-$s" "$b" || bad "copy failed"
        if [ "$mode" != asbuilt ]; then
            # Store L0..L2 at the stride that owf.c and quicksilver.c read.
            sed 's|^  load_fixed_l3(mats);$|&\
  { uint64_t* Lq[3] = {\&mats->L0[0][0], \&mats->L1[0][0], \&mats->L2[0][0]}; for (int q = 0; q < 3; ++q) for (unsigned int r = 0; r < lambda; ++r) memmove(Lq[q] + r * mats->words, Lq[q] + r * LYNX_MAX_WORDS, mats->words * sizeof(uint64_t)); }|' \
                "$b/lynx_matrices.c" >"$b/x" && mv "$b/x" "$b/lynx_matrices.c"
            need 1 "$b/lynx_matrices.c" 'memmove(Lq[q] + r * mats->words'
        fi
        if [ "$mode" = spec ]; then
            # S2 input L0(k) + c2 with the second sampled constant (Sec. 5.5.2 line 4).
            sed 's|bf160_add(L0k, c0));|bf160_add(L0k, bf160_load(mats.C1)));|; s|bf160_add(lynx_L160(L0, k), c0));|bf160_add(lynx_L160(L0, k), bf160_load(mats.C1)));|' \
                "$b/owf.c" >"$b/x" && mv "$b/x" "$b/owf.c"
            sed 's|bf160_t L0k_plus_c0 = bf160_add(L0k, c0);|bf160_t L0k_plus_c0 = bf160_add(L0k, bf160_load(mats.C1));|; s|bf160_t c0_frob67 = c0;|bf160_t c0_frob67 = bf160_load(mats.C1);|; s|bf160_add(key_L0k, bf160_mul(delta, c0)));|bf160_add(key_L0k, bf160_mul(delta, bf160_load(mats.C1))));|' \
                "$b/quicksilver.c" >"$b/x" && mv "$b/x" "$b/quicksilver.c"
            need 2 "$b/owf.c" 'bf160_load(mats.C1)));'
            need 3 "$b/quicksilver.c" 'bf160_load(mats.C1)'
            extra=-DNULLB_SPEC_C2
        else
            extra=
        fi
        (cd "$b" && gcc -O3 -march=native -std=c99 -DXOF_PSEUDO -I. -DLYNX_PARAM="$P" $extra -o drv \
            "$here/reproduce_lynx160_null_branch.c" bavc.c drng.c enc.c prg.c fields.c instances.c \
            lynx_matrices.c quicksilver.c owf.c random_oracle.c tccr.c universal_hashing.c utils.c \
            voleith_impl.c vole.c auxfunc.c SIG_AlgorithmInstance.c) >"$scratch/cc" 2>&1 ||
            { tail -20 "$scratch/cc"; bad "Lynxer-$s $mode build failed"; }
        out=$("$b/drv" "$keys" "$forge") || { echo "$out"; bad "Lynxer-$s $mode driver failed"; }
        echo "$out" | grep '^key ' | head -3 | sed "s/^/Lynxer-$s $mode: /"
        res=$(echo "$out" | grep '^RESULT ') || { echo "$out"; bad "Lynxer-$s $mode: no result"; }
        l0=$(echo "$out" | grep '^RANKS ' | sed 's/^RANKS L0: *//; s/ v2-map:.*//')
        vm=$(echo "$out" | grep '^RANKS ' | sed 's/.* v2-map: *//')
        eval "$(echo "$res" | sed 's/^RESULT //; s/[^ ]*=/r_&/g')"
        [ "$r_honest" = "$forge/$forge" ] || [ "$r_honest" = "2/2" ] || bad "Lynxer-$s $mode: honest signatures failed ($res)"
        if [ "$mode" = asbuilt ]; then
            [ "$l0" = "100:$keys" ] && [ "$r_zero_input" = 0 ] && [ "$r_forged" = 0 ] || bad "Lynxer-$s as built: zero S2 input reachable ($res)"
            echo "Lynxer-$s as built: L0 as read has rank 100 for $keys/$keys keys and c0 is outside its image for all of them, so the zero S2 input is unreachable; honest signatures $r_honest"
            continue
        fi
        [ "$l0" = "160:$keys" ] && [ "$r_zero_input" = "$keys" ] || bad "Lynxer-$s $mode: L0 not invertible ($res)"
        [ "$r_relation_zero" = "$r_witness" ] && [ "$r_not_preimage" = "$r_witness" ] || bad "Lynxer-$s $mode: witness check failed ($res)"
        [ "$r_forged" -ge 1 ] && [ "$r_accepted" = "$r_forged" ] || bad "Lynxer-$s $mode: forged signature rejected ($res)"
        [ "$r_changed_msg_rejected" = "$r_forged" ] && [ "$r_v2_bitflip_rejected" = "$r_forged" ] || bad "Lynxer-$s $mode: a control was accepted ($res)"
        pct=$(awk "BEGIN { printf \"%.1f\", 100 * $r_witness / $keys }")
        lo=$((keys / 2)) hi=$((keys * 7 / 10))
        [ "$r_witness" -ge "$lo" ] && [ "$r_witness" -le "$hi" ] || bad "Lynxer-$s $mode: witness rate $pct% outside 50-70% ($res)"
        echo "Lynxer-$s $mode: public-key-only witness for $r_witness/$keys keys ($pct%), all three constraints zero, k* not a preimage; L0 rank 160 for all keys, rank of the v2 system (count) $vm"
        echo "Lynxer-$s $mode: $r_accepted/$r_forged fresh-message forgeries accepted by sig_verify; changed message rejected $r_changed_msg_rejected/$r_forged, flipped v2 bit rejected $r_v2_bitflip_rejected/$r_forged; honest $r_honest"
    done
done
echo "ATTACK $id Lynxer-160 CONFIRMED: with the specified invertible L0 (and c2), a public-key-only witness on the zero S2 input forges fresh messages for about 61% of keys; the submitted build reads L0 at rank 100 and does not reach it"
exit 0
