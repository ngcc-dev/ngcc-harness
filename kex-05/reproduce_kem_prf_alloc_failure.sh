#!/bin/sh
# kex-05 Loom (ICCS build): the KEM's noise PRF wrapper weaver_iccs_prf
# (loom/symmetric-iccs.c:55-62) returns void and drops the pseudoXOF status.
# poly_getnoise_eta1 decodes the stack buffer it passed to prf() (kem/poly.c:
# 116-121), so a failed helper allocation gives s_i = s_(i-1);
# crypto_kem_keypair returns 0 (kem/kem_cpaf.c:50-56), and crypto_loom_init
# (loom/loom.c:310) sends the public key in msg1 (:316).
#
# Checks the cited lines in the reference and optimized trees, then builds the
# unmodified LoomKEX-128, -256 and -512 reference sources as the harness does
# (LOOM_MODE 1/3/5) with malloc wrapped; the failures are armed only inside
# the initiator's KEM key generation in pass 1. Per level: an unfaulted
# session (control) and a session with prf calls 1..K-1 failing. Required:
# every KEX call succeeds and the two session keys agree in both; the faulted
# key has one distinct secret polynomial, and the key derived from msg1, msg2
# and that polynomial alone equals the session key (not in the control).
# With NGCC_LONG=1, at LoomKEX-128 an attacker holding only msg1 builds the
# rank-one instance with the tree's own gen_matrix and NTT, solves it by
# lattice reduction (fpylll; set NGCC_PYTHON, or a mamba env "sage"), and
# derives the session key from msg1, msg2 and the solution (about 30
# minutes); control: the same steps on an unfaulted session find nothing.
# Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-05
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
ref="kex-05/Implementations and Test_Vectors/Implementations/Reference_Implementation"
opt="kex-05/Implementations and Test_Vectors/Implementations/Optimized_Implementation"
for L in 128 256 512; do
    for t in "$ref" "$opt"; do
        d="$t/LoomKEX-$L"
        grep -Fqx '#define prf(OUT, OUTBYTES, KEY, NONCE) weaver_iccs_prf(OUT, OUTBYTES, KEY, NONCE)' "$d/loom/symmetric.h" &&
        sed -n 55,62p "$d/loom/symmetric-iccs.c" | grep -Fq '  pseudoXOF((unsigned long long)outlen * 8, extkey, (unsigned long long)sizeof(extkey) * 8, out);' &&
        grep -Fq 'void weaver_iccs_prf(uint8_t *out, size_t outlen, const uint8_t key[WEAVER_SYMBYTES], uint8_t nonce)' "$d/loom/symmetric-iccs.c" &&
        grep -Fq '  prf(buf, sizeof(buf), seed, nonce);' "$d/kem/poly.c" &&
        grep -Fq '    poly_getnoise_eta1(&skpv.vec[i], noiseseed, nonce++);' "$d/kem/indcpa.c" &&
        grep -Fq '  indcpa_keypair_derand(pk, sk, coins); // no longer need pkhash' "$d/kem/kem_cpaf.c" &&
        grep -Fq '    ret = crypto_kem_keypair(ctx->self_exch, ctx->secret.skkem);' "$d/loom/loom.c" &&
        grep -Fq '    memcpy(msg1 + LOOM_SPIBYTES, ctx->self_exch, ctx->self_exchlen);' "$d/loom/loom.c" &&
        grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/loom/auxfunc.c" ||
            bad "$d differs from the archive"
    done
done
echo 'source: all six LoomKEX trees map prf() to weaver_iccs_prf, which drops the pseudoXOF status; poly_getnoise_eta1 decodes its stack buffer anyway, and crypto_loom_init sends the key in msg1'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
KEM='cbd.c indcpa.c kem_cpaf.c msgenc.c ntt.c poly.c poly_invq.c polyvec.c reduce.c verify.c'
SIG='rounding.c sign.c polyvec.c sampler.c sampler_u.c irs.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c'
for v in 128:1:q15361n256:kem128 256:3:q61441n512:kem256 512:5:q59393n1024:kem512; do
    L=${v%%:*}; r=${v#*:}; M=${r%%:*}; r=${r#*:}; Qs=${r%%:*}; ns=loom_${r#*:}_ref; o="$scratch/o$L"; mkdir -p "$o"
    d="$scratch/src$L"; ln -s "$PWD/$ref/LoomKEX-$L" "$d" || exit 2   # the tree path contains spaces
    CF="-O2 -std=gnu11 -fwrapv -fno-strict-aliasing -D_GNU_SOURCE -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -DLOOM_MODE=$M"
    INC="-I$d/loom -I$d/kem -I$d/sig"
    (
        for f in loom.c prf_mac.c state_serialize.c drng.c auxfunc.c symmetric-iccs.c KEX_LoomKEX-$L.c; do
            gcc $CF $INC -c "$d/loom/$f" -o "$o/l_$f.o" || exit 1; done
        for f in $KEM; do gcc $CF $INC -c "$d/kem/$f" -o "$o/k_$f.o" || exit 1; done
        for f in $SIG; do gcc $CF $INC -c "$d/sig/$f" -o "$o/s_$f.o" || exit 1; done
        gcc $CF $INC -c "$d/sig/ntt/$Qs/ntt_ref.c" -o "$o/s_ntt_ref.o" &&
        gcc $CF $INC -c "$here/reproduce_kem_prf_alloc_failure.c" -o "$o/drv.o" &&
        gcc "$o"/*.o -o "$scratch/loom$L" -lm -Wl,--wrap=malloc,--wrap=${ns}_keypair,--wrap=${ns}_poly_getnoise_eta1
    ) >"$scratch/b$L.log" 2>&1 &
    [ "$L" = 256 ] && wait
done
wait
for L in 128 256 512; do [ -x "$scratch/loom$L" ] || { tail -20 "$scratch/b$L.log"; bad "LoomKEX-$L build failed"; }; done

for L in 128 256 512; do
    out=$("$scratch/loom$L" 2>/dev/null) || bad "LoomKEX-$L run failed"
    echo "$out" | sed "s/^/LoomKEX-$L /"
    k=$(echo "$out" | sed -n 's/^LoomKEX: n=[0-9]* k=\([0-9]*\) .*/\1/p')
    f=$((k - 1))
    echo "$out" | grep -Eq "^control: rc=0,[0-9]+,[0-9]+,[0-9]+,0,0 session_keys_agree=1 prf_calls=$k failed=0 distinct=$k/$k s0_only_key_gives_session_key=0\$" ||
        bad "LoomKEX-$L control differs"
    echo "$out" | grep -Eq "^fail calls 1\\.\\.K-1: rc=0,[0-9]+,[0-9]+,[0-9]+,0,0 session_keys_agree=1 prf_calls=$k failed=$f distinct=1/$k s0_only_key_gives_session_key=1\$" ||
        bad "LoomKEX-$L faulted session differs"
    echo "ATTACK $id LoomKEX-$L CONFIRMED: with $f failed prf allocations in the initiator's pass-1 KEM key generation every KEX call succeeds and the parties agree on a key, the initiator's KEM secret is (s0, ..., s0), and s0 with msg1 and msg2 gives the session key"
done

[ "${NGCC_LONG:-0}" = 1 ] || exit 0
py=
for c in "${NGCC_PYTHON:-}" python3; do
    [ -n "$c" ] && $c -B -c 'import fpylll' 2>/dev/null && { py=$c; break; }
done
if [ -z "$py" ] && command -v mamba >/dev/null 2>&1 &&
   mamba run -n sage python -B -c 'import fpylll' 2>/dev/null; then
    py='mamba run -n sage python'
fi
[ -n "$py" ] || { echo "SKIP $id recovery: fpylll unavailable (set NGCC_PYTHON)"; exit 77; }
t="$scratch/loom128"
for c in fault control; do
    w="$scratch/$c"; mkdir -p "$w"
    if [ $c = control ]; then NGCC_CONTROL=1 "$t" gen "$w"; else "$t" gen "$w"; fi >"$w/gen" 2>/dev/null || bad "LoomKEX-128 gen failed"
    mb=$([ $c = control ] && echo 20 || echo 60)
    PYTHONDONTWRITEBYTECODE=1 $py -B "$here/reproduce_kem_rank1_solve.py" "$w/inst.txt" "$w/s0.txt" 150 2 3 $mb >"$w/solve" 2>&1
    rs=$?
    "$t" check "$w" >"$w/check" 2>/dev/null
    echo "LoomKEX-128 $c: $(cat "$w/gen") | $(tail -n 1 "$w/solve") | $(cat "$w/check")"
    if [ $c = fault ]; then
        [ $rs = 0 ] && grep -Fqx 'check: session_key_from_msg1_msg2=1 s0_equals_owner=1' "$w/check" || bad "LoomKEX-128 recovery failed"
    else
        [ $rs != 0 ] || bad "LoomKEX-128 control unexpectedly solved"
    fi
done
echo "ATTACK $id LoomKEX-128 CONFIRMED: s0 solved from the public key in msg1 alone, with msg2, gives the initiator's session key"
exit 0
