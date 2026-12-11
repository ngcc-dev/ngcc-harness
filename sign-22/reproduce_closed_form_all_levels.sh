#!/bin/sh
# sign-22-4 at Rhyme-SHAKE-128, -256, -384 and -512: the Appendix A closed-form
# envelope with a central-first fixed order makes v = -c, and least squares on
# public signature data recovers the secret tail; a zero-commitment forgery on a
# fresh message is then accepted by the untouched verifier.  The shipped-envelope
# signer is the control.  Default: the arithmetic at all four levels and the
# recovery at Rhyme-SHAKE-128 (about 2 minutes); NGCC_LONG=1 repeats the recovery
# at -256, -384 and -512 (about 40 minutes on two cores).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
base="sign-22/Implementations and Test_Vectors/Implementations/Reference_Implementation/Rhyme-SHAKE"
command -v gcc >/dev/null 2>&1 || { echo "SKIP sign-22-4: gcc not found"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP sign-22-4: python3 not found"; exit 77; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-sign-22-4.XXXXXX") || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
fail=0
if [ "${NGCC_LONG:-0}" = 1 ]; then levels="128 256 384 512"; else levels=128; fi

for L in 128 256 384 512; do
    d="$base/Rhyme-SHAKE-$L"
    grep -qF 'uint64_t A_q60 = mul_hi64_shift(RHYME_M_Q60, rho_y, 62);' "$d/src/sampler.c" &&
    grep -qF 'int32_t vv = V[t];' "$d/src/sampler.c" &&
    grep -qF 'uint64_t term = mul_hi64_shift(P[t], rho_z, 65);' "$d/src/sampler.c" &&
    grep -qF 'int sz_ok = Sample_Z(&z1, &v, &c, &y1, &rejst);' "$d/src/sign.c" &&
    grep -qF '/* z_bottom = y_bottom + s_tail * v  (exact over Z, cached shat) */' "$d/src/sign.c" &&
    grep -qF 'RansEncPutSymbol(&rans, &ptr, &T->esyms[hi]);' "$d/src/encoding.c" || {
        echo "NOT CONFIRMED sign-22-4: cited Rhyme-SHAKE-$L source lines changed"; exit 1; }
done

# 1. Appendix A arithmetic from the shipped tables (code convention: std-based Gaussians)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$base" >"$tmp/env" <<'PY' || { echo "NOT CONFIRMED sign-22-4: envelope check failed"; exit 1; }
import math, re, sys
for L in (128, 256, 384, 512):
    t = open(f"{sys.argv[1]}/Rhyme-SHAKE-{L}/include/params_tables.h").read()
    b = t[t.index(f"#if RHYME_MODE == {L}"):]
    g = lambda n: int(re.search(rf"#define RHYME_{n}\s+(\d+)", b).group(1))
    arr = lambda n: [int(x) for x in re.findall(r"-?\d+", re.search(rf"{n}\[\d+\]\s*=\s*\{{([^}}]*)\}}", b).group(1).replace("ULL", ""))]
    B1, R, sy = g("B0"), g("R"), g("SIGMAY")
    ratio = lambda y, v: math.exp(-((y + v) ** 2 - y * y) / (2 * sy * sy))
    req = closed = 0
    for c in (0, 1):
        V, P = arr(f"rhyme_v_{c}"), [p / 2 ** 63 for p in arr(f"rhyme_p63_{c}")]
        req = max(req, max(sum(p * ratio(y, v) for v, p in zip(V, P) if abs(y + v) <= B1) for y in range(-(B1 + R), B1 + R + 1)))
        Rc = max(V)
        closed = max(closed, P[V.index(-Rc)] * ratio(B1 + Rc, -Rc))
    print(L, f"{req:.6f}", f"{closed:.3e}", round(closed * 2 ** 60), "ok" if closed < 1e-4 * req else "bad")
PY
while read -r L req closed q60 ok; do
    [ "$ok" = ok ] || { echo "NOT CONFIRMED sign-22-4: Rhyme-SHAKE-$L closed form $closed is not far below $req"; exit 1; }
    eval "mcl_$L=$q60"; eval "env_$L='closed form $closed against required $req'"
    echo "Rhyme-SHAKE-$L: Appendix A closed-form M = $closed; the cumulative condition needs M >= $req"
done <"$tmp/env"

build() {  # build <level> <closed|shipped|pristine> <out>
    w="$tmp/src-$1-$2"; mkdir "$w"; cp -r "$base/Rhyme-SHAKE-$1"/include "$base/Rhyme-SHAKE-$1"/src "$base/Rhyme-SHAKE-$1"/*.c "$base/Rhyme-SHAKE-$1"/*.h "$w"/
    S="$w/src/sampler.c"; E="$w/src/encoding.c"; def=
    if [ "$2" != pristine ]; then
        def=-DNGCC_COLLECT
        # signer only: restart attempts whose z1 overruns the encoder table (sign-22-5)
        sed -i 's|RansEncPutSymbol(&rans, &ptr, &T->esyms\[hi\]);|if (hi >= (uint32_t)T->nsym) { err = 1; break; } RansEncPutSymbol(\&rans, \&ptr, \&T->esyms[hi]);|' "$E"
        grep -qF 'if (hi >= (uint32_t)T->nsym) { err = 1; break; }' "$E" || return 1
    fi
    if [ "$2" = closed ]; then
        eval "m=\$mcl_$1"
        # Appendix A closed form (Q4.60) and a central-first order: c=0: 0,-2,+2,...; c=1: -1,+1,-3,...
        sed -i "s|mul_hi64_shift(RHYME_M_Q60, rho_y, 62)|mul_hi64_shift(${m}ULL, rho_y, 62)|" "$S"
        sed -i 's|int32_t vv = V\[t\];|unsigned tt = (vl \& 1) ? (t == 0 ? vl / 2 : ((t \& 1) ? vl / 2 - (t + 1) / 2 : vl / 2 + t / 2)) : ((t \& 1) ? vl / 2 + t / 2 : vl / 2 - 1 - t / 2); int32_t vv = V[tt];|; s|mul_hi64_shift(P\[t\], rho_z, 65)|mul_hi64_shift(P[tt], rho_z, 65)|' "$S"
        grep -qF "${m}ULL" "$S" && grep -qF 'P[tt]' "$S" || return 1
    fi
    (cd "$w" && gcc -O3 -std=c99 -w -I. -Iinclude -Isrc/keygen -DRHYME_NO_AES -DRHYME_MODE=$1 -DOUTPUT_BLANK_TEST_VECTORS=0 $def \
        -o "$3" "$here/reproduce_closed_form_all_levels.c" src/poly.c src/ntt.c src/ntt_tables.c src/sampler.c \
        src/encoding.c src/packing.c src/sign.c src/zpntt.c src/symmetric-shake.c src/fips202.c rhyme_xof.c \
        src/keygen/kg_main.c src/keygen/kg_solver.c src/keygen/kg_zint.c src/keygen/kg_ntt.c src/keygen/kg_primes.c \
        randombytes.c drng.c auxfunc.c -lm) >"$tmp/cc.log" 2>&1
}

for L in $levels; do
    case $L in 128) n=40000;; 256) n=100000;; 384) n=100000;; 512) n=160000;; esac
    n=${NGCC_RHYME_SIGS:-$n}
    build $L closed "$tmp/closed" && build $L shipped "$tmp/shipped" && build $L pristine "$tmp/attack" || {
        cat "$tmp/cc.log"; echo "NOT CONFIRMED sign-22-4: Rhyme-SHAKE-$L build failed"; exit 1; }
    "$tmp/closed" "$tmp/c$L" 1 "$n" & "$tmp/shipped" "$tmp/s$L" 1 "$n"; wait
    a=$("$tmp/attack" "$tmp/c$L" 1); ra=$?
    b=$("$tmp/attack" "$tmp/s$L" 1); rb=$?
    case $b in *"forgery=accepted"*) rb=0;; esac
    if [ $ra -eq 0 ] && [ $rb -ne 0 ]; then
        eval "e=\$env_$L"
        echo "ATTACK sign-22-4 Rhyme-SHAKE-$L CONFIRMED: $e; $(echo "$a" | sed 's/^level=[0-9]* //')"
        echo "  control, shipped envelope and order, same key: $(echo "$b" | sed 's/^level=[0-9]* //')"
    else
        echo "$a"; echo "$b"; echo "NOT CONFIRMED sign-22-4 Rhyme-SHAKE-$L"; fail=1
    fi
    rm -rf "$tmp"/src-* "$tmp/closed" "$tmp/shipped" "$tmp/attack"
done
exit $fail
