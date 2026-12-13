#!/bin/sh
# sign-04-2 follow-up: one FORC instance rebuilt from its own signatures.
# set_chain_addr writes one byte (address.c:79-82), so an instance has 256
# chains. The driver signs random digests with the submitted fors_sign at one
# fixed address until every chain has been disclosed, rebuilds all leaves,
# roots and the FORC public key from the signatures, PK.seed and the address,
# and signs a fresh digest; the submitted fors_pk_from_sig must return the
# signer's key. Control: the same rebuild one signature earlier gives another
# key and a rejected forgery. Default: 160f (three keys), 160s and 256f, about
# 20 s. NGCC_LONG=1: all eight sets, two at a time, about 6 minutes.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-04-2
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_forc_rebuild.c
[ -f "$drv" ] || bad "driver $drv missing"
ref=sign-04/Implementations/Reference_Implementation

if [ "${NGCC_LONG:-0}" = 1 ]; then
    sets="160f 160s 256f 256s 384f 384s 512f 512s"
else
    sets="160f 160s 256f"
fi
for s in 160f 160s 256f 256s 384f 384s 512f 512s; do
    d="$ref/CEDRUSALPHA-$s"
    [ -f "$d/fors.c" ] || bad "$d not found"
    grep -Fq '((unsigned char *)addr)[SPX_OFFSET_CHAIN_ADDR] = chain;' "$d/address.c" || bad "$s set_chain_addr differs"
    grep -Fq '#define SPX_OFFSET_CHAIN_ADDR 27' "$d/sm3_offsets.h" || bad "$s chain offset differs"
    grep -Fq 'set_chain_addr(fors_leaf_addr, indices[i] + idx_offset);//???' "$d/fors.c" || bad "$s fors_sign differs"
    grep -Fq 'fors_gen_node(leaf,sig,1+lengths[i],SPX_FORS_W,pub_seed,fors_leaf_addr);' "$d/fors.c" || bad "$s fors_pk_from_sig differs"
    grep -Fq 'indices[i] ^= ((m[offset >> 3] >> (offset & 0x7)) & 0x1) << j;' "$d/fors.c" || bad "$s message_to_indices differs"
done
echo "source: set_chain_addr keeps one byte of i*2^a + j in all eight reference sets"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for s in $sets; do
    d="$ref/CEDRUSALPHA-$s"
    (cd "$d" && gcc -std=c99 -O2 -w -I. -o "$scratch/fr$s" "$drv" fors.c address.c utils.c \
        utilsx1.c thash_sm3_simple.c hash_sm3.c auxfunc.c) >"$scratch/cc$s" 2>&1 || { cat "$scratch/cc$s"; bad "$s build failed"; }
done

run() {
    s=$1; keys=1; [ "$s" = 160f ] && keys=3
    "$scratch/fr$s" $keys >"$scratch/out$s" 2>&1
    echo $? >"$scratch/rc$s"
}
set -- $sets
while [ $# -gt 0 ]; do
    run "$1" & p1=$!
    p2=
    if [ $# -gt 1 ]; then run "$2" & p2=$!; fi
    wait $p1; [ -n "$p2" ] && wait $p2
    shift; [ $# -gt 0 ] && shift
done

fail=0
for s in $sets; do
    sed "s/^/CEDRUSALPHA-$s /" "$scratch/out$s"
    if [ "$(cat "$scratch/rc$s")" = 0 ] &&
       ! grep -q 'DIFFERS\|MATCHES\|rejected by fors_pk_from_sig\|control.*forgery ACCEPTED' "$scratch/out$s"; then
        n=$(sed -n 's/^key 0: \([0-9]*\) signatures.*/\1/p' "$scratch/out$s")
        echo "ATTACK $id CEDRUSALPHA-$s CONFIRMED: $n FORC signatures at one instance rebuild its key; a fresh-digest FORC forgery verifies; one signature fewer fails"
    else
        echo "NOT CONFIRMED $id: CEDRUSALPHA-$s rebuild or control failed"
        fail=1
    fi
done
exit $fail
