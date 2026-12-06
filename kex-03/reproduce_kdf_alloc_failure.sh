#!/bin/sh
# kex-03 CreTAKE: derive_session_key() ends with an unchecked call to the
# contest pseudoXOF. If one of its two allocations fails, the key buffer is
# left unwritten, kex_generate_pass2_msg_b still returns 1 ("finished") and
# kex_derive_ss_a / kex_derive_ss_b return 0. The responder's key is the old
# content of its state buffer stb, which kex_derive_ss_b erased to zero at the
# end of the previous session.
#
# Checks the cited lines in all 50 KEX_AlgorithmInstance.c files, builds the
# 25 reference instances with the Makefile flags (-std=c99 -O2) and
# malloc/pseudoXOF wrapped, and runs, per instance: an unfaulted control; the
# responder's next session in the same stb with KDF allocation #0 or #1
# failing (key must be 64 zero bytes); a fresh stb holding 0xA5 (key must be
# 0xA5..); the initiator's KDF failing (key must be its old 0xA5 buffer); an
# unfaulted session again. Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-03-16
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kex-03/Implementations
n=0
for f in "$impl"/*_Implementation/CreTAKE*/CreTAKE-*/KEX_AlgorithmInstance.c; do
    grep -Fq '	pseudoXOF(K_LEN * 8, in, off * 8, outK);' "$f" &&
    grep -Fq '	derive_session_key(stb, ' "$f" &&
    grep -Fq '	derive_session_key(ssa, ' "$f" &&
    grep -Fq '	memcpy(ssb, stb, stb_len_bytes);' "$f" &&
    grep -Fq '	secure_bzero(stb, stb_len_bytes);' "$f" || bad "$f differs from the archive"
    n=$((n + 1))
done
[ "$n" = 50 ] || bad "found $n KEX_AlgorithmInstance.c files, expected 50"
a="$impl/Reference_Implementation/CreTAKE128/CreTAKE-K2K-PLAC128/auxfunc.c"
grep -Fq 'cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);' "$a" &&
grep -Fq 'K = (unsigned char *)malloc((output_len_bits + 255) / 8);' "$a" || bad 'pseudoXOF allocations changed'
echo "source: all 50 trees drop the session-key pseudoXOF status; kex_derive_ss_b copies stb to ssb and erases stb"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ref=$impl/Reference_Implementation
prim=$ref/Common/primitives
CF='-std=c99 -O2 -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0'
lib() { # <primitive dir> <archive> <sources...>
    d=$1; out=$2; shift 2; o="$out.d"; mkdir -p "$o"
    for s in "$@"; do gcc $CF -I"$d" -c "$d/$s" -o "$o/${s%.c}.o" || return 1; done
    ar rcs "$out" "$o"/*.o
}
kemdir() { # instance name -> KEM directory
    case $1 in
        *PLAC512Star*) echo POLARLAC-512-Star ;;
        *PLAC*) echo POLARLAC-$(echo "$1" | sed -n 's/.*PLAC\([0-9]*\).*/\1/p') ;;
        *ZEN*) echo ZEN_$(echo "$1" | sed -n 's/.*ZEN\([0-9]*\).*/\1/p') ;;
    esac
}
P='auxfunc.c drng.c fips202.c symmetric.c sample.c poly.c pke.c polar.c ntt.c fft.c KEM_AlgorithmInstance.c'
Z='auxfunc.c drng.c sample.c ntt.c poly.c symmetric.c pke.c KEM_AlgorithmInstance.c'
B='SIG_AlgorithmInstance.c auxfunc.c drng.c fips202.c ntt.c poly.c polyvec.c sample.c sign.c symmetric.c packing.c'
jobs=0
for k in POLARLAC-128 POLARLAC-256 POLARLAC-512 POLARLAC-512-Star ZEN_128 ZEN_256 ZEN_512 BiT-128 BiT-256 BiT-512; do
    case $k in POLARLAC*) s=$P; t=kem ;; ZEN*) s=$Z; t=kem ;; BiT*) s=$B; t=sig ;; esac
    # shellcheck disable=SC2086
    lib "$prim/$t/$k" "$scratch/lib$k.a" $s >"$scratch/lib$k.log" 2>&1 &
    jobs=$((jobs + 1)); [ $jobs -lt 3 ] || { wait; jobs=0; }
done
wait
for k in POLARLAC-128 POLARLAC-256 POLARLAC-512 POLARLAC-512-Star ZEN_128 ZEN_256 ZEN_512 BiT-128 BiT-256 BiT-512; do
    [ -f "$scratch/lib$k.a" ] || { cat "$scratch/lib$k.log"; bad "$k library build failed"; }
done
build() { # <instance dir> <output>
    d=$1; name=$(basename "$d"); K=$(kemdir "$name"); bit=$(echo "$name" | sed -n 's/.*BiT\([0-9]*\).*/\1/p')
    I="-I$d -I$prim/kem/$K"; L="$scratch/lib$K.a"
    [ -z "$bit" ] || { I="$I -I$prim/sig/BiT-$bit"; L="$L $scratch/libBiT-$bit.a"; }
    srcs=$(cd "$d" && ls *.c | grep -v '^test_' | grep -v '^KAT_KEX\.c$' | sed "s|^|$d/|")
    # shellcheck disable=SC2086
    gcc $CF $I -o "$2" "$here/reproduce_kdf_alloc_failure.c" $srcs $L -Wl,--wrap=malloc,--wrap=pseudoXOF -lm
}
jobs=0
for d in "$ref"/CreTAKE*/CreTAKE-*; do
    name=$(basename "$d")
    build "$d" "$scratch/$name" >"$scratch/$name.log" 2>&1 &
    jobs=$((jobs + 1)); [ $jobs -lt 3 ] || { wait; jobs=0; }
done
wait
ok=0
for d in "$ref"/CreTAKE*/CreTAKE-*; do
    name=$(basename "$d")
    [ -x "$scratch/$name" ] || { cat "$scratch/$name.log"; bad "$name build failed"; }
    out=$("$scratch/$name" 2>/dev/null) || bad "$name run failed"
    printf '%s\n' "$out" | sed "s/^/$name: /"
    for w in \
        'control: pass2=1 derive_a=0 derive_b=0 keys agree 1 key all-zero 0 stb erased 1' \
        'B reused stb, KDF malloc #0 fails: pseudoXOF=-2 pass2=1 derive_b=0 responder key all-zero 1 initiator derive_a=0 keys agree 0' \
        'B reused stb, KDF malloc #1 fails: pseudoXOF=-2 pass2=1 derive_b=0 responder key all-zero 1 initiator derive_a=0 keys agree 0' \
        'B fresh stb=A5, KDF malloc #1 fails: pseudoXOF=-2 pass2=1 derive_b=0 responder key all-A5 1' \
        'A KDF malloc #0 fails: pseudoXOF=-2 derive_a=0 initiator key all-A5 1 responder derive_b=0 keys agree 0' \
        'A KDF malloc #1 fails: pseudoXOF=-2 derive_a=0 initiator key all-A5 1 responder derive_b=0 keys agree 0' \
        'unfaulted again: pass2=1 derive_a=0 derive_b=0 keys agree 1 key all-zero 0'; do
        printf '%s\n' "$out" | grep -Fqx -- "$w" || bad "$name: missing '$w'"
    done
    echo "ATTACK $id $name CONFIRMED: with one session-key KDF allocation failing, pass 2 returns 1 and kex_derive_ss_b returns 0 with the 64-byte zero key in a reused state buffer; kex_derive_ss_a returns 0 with its old buffer"
    ok=$((ok + 1))
done
[ "$ok" = 25 ] || bad "$ok of 25 instances confirmed"
exit 0
