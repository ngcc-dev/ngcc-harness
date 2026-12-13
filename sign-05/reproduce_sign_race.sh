#!/bin/sh
# sign-05-11: Chinith vole_commit takes the signer's ui rows and its tree workspace from the
# file-scope cache g_vole_scratch (vole.c), which every signing and verifying call shares
# without a lock. The signer's mask u is ui row 0, and the signature carries d = w XOR u
# (sig_impl.c). When another call writes the cache in between, the signature's d is the
# signer's witness masked with the other call's values:
#   two keys:  the holder of key A, from its own signature and key B's signature of the same
#              moment, computes B's witness as d_B ^ d_A ^ w_A;
#   sign+verify: d of the victim's signature is its witness XOR a row that the verifier computed
#              from a signature the attacker submitted; the attacker recomputes those rows by
#              running the verifier on that signature, and tests each candidate against pk.
# Candidate sources are compiled unmodified with the Makefile flags (-O3 -flto=auto -DNDEBUG);
# only drng.c is compiled with get_random_number renamed, so that the driver serialises the
# ICCS DRBG with a mutex. The sign+verify test also links a second binary, the attacker's own
# verifier, from a copy of vole.c with one added call that records r_workspace and qtmp after
# each convert_to_vole; that binary is never run concurrently.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-05-11
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
top=sign-05/Implementations
drv=$here/reproduce_sign_race.c
[ -f "$drv" ] || bad "driver missing"
n=0
for d in "$top"/Reference_Implementation/*/ "$top"/Optimized_Implementation/*/; do
    grep -Fq 'static vole_scratch_cache_t g_vole_scratch = {0};' "$d/vole.c" &&
        grep -Fq 'vole_cache_reserve(&g_vole_scratch.ui, &g_vole_scratch.ui_cap, ui_need);' "$d/vole.c" ||
        bad "$d/vole.c differs from the archive"
    n=$((n + 1))
done
[ "$n" = 28 ] || bad "expected 28 trees, found $n"
grep -Fq 'xor_u8_array(witness, u, signature_d(params, sig), ell_bytes);' \
    "$top/Reference_Implementation/sm4th_d3_128f_loose/sig_impl.c" || bad "sig_impl.c differs"
echo 'source: vole_commit takes ui and r_workspace from the static g_vole_scratch in all 14 reference and 14 optimized trees; d = witness ^ u'

t=$(mktemp -d) || exit 2
trap 'rm -rf -- "$t"' EXIT HUP INT TERM
I=sm4th_d3_128f_loose
# build <tree> <dir>: race binary and attacker-verifier (oracle) binary in <dir>
build() {
    cp -R "$top/$1/$I" "$2" || return 1
    (
        cd "$2" || exit 1
        if [ "$1" = Reference_Implementation ]; then
            # Makefile: CFLAGS = -O2 -std=c11 -pedantic -Wall -Wextra -I. -I./utils_sm4 -include fallbacks.h
            # -DSM4_SBOX_TABLE, plus -DNDEBUG -O3 -flto=auto; SOURCES as below plus drng.c and vole.c
            cf='-O2 -std=c11 -pedantic -w -I. -I./utils_sm4 -include fallbacks.h -DSM4_SBOX_TABLE -DNDEBUG -O3 -flto=auto'
            df='-DSM4_SBOX_TABLE'
            src='auxfunc.c bavc.c compat.c fields.c owf.c params.c prg.c random_oracle.c sig_impl.c sig_timing.c sm4_witness.c sm4th_d3_128f_loose.c sm4th_d3_128f_loose_AlgorithmInstance.c sm4th_sm4_128.c universal_hashing.c utils.c utils_sm4/sm4_affine.c utils_sm4/sm4_core.c utils_sm4/sm4_ecb.c utils_sm4/sm4_sbox.c'
            asm=
        else
            # Makefile (make -n KAT_SIG on x86-64): -O3 -std=c11 -pedantic -Wall -Wextra -I. -I./utils_sm4 -include
            # fallbacks.h -DNDEBUG -march=native -flto=auto -mpclmul ... and utils_sm4/sm4_asm.S
            cf='-O3 -std=c11 -pedantic -w -I. -I./utils_sm4 -include fallbacks.h -DNDEBUG -march=native -flto=auto -mpclmul -DSM4TH_FIELD_PCLMUL -DSBOX_TABLE -DSM4_SBOX_TABLE -DPRG_ACCE=1 -DSM4TH_ENABLE_SM4_ACCE=1 -DSM4TH_ENABLE_HYGON_CIS=0'
            df='-march=native -mpclmul -DSM4TH_FIELD_PCLMUL -DSBOX_TABLE -DSM4_SBOX_TABLE -DPRG_ACCE=1 -DSM4TH_ENABLE_SM4_ACCE=1 -DSM4TH_ENABLE_HYGON_CIS=0'
            src='auxfunc.c bavc.c compat.c fields.c owf.c params.c prg.c random_oracle.c sig_impl.c sig_timing.c universal_hashing.c utils.c utils_sm4/sm4_affine.c utils_sm4/sm4_core.c utils_sm4/sm4_sbox.c sm4_witness.c utils_sm4/sm4_ecb.c sm4th_sm4_128.c sm4th_d3_128f_loose.c sm4th_d3_128f_loose_AlgorithmInstance.c'
            gcc -c -x assembler-with-cpp -o sm4_asm.o utils_sm4/sm4_asm.S || exit 1
            asm=sm4_asm.o
        fi
        sed '/const unsigned int ki = convert_to_vole(params, sd_precomp_i, true/{N;s/$/\n    { extern void (*ngcc_oracle_hook)(const uint8_t*, size_t, const uint8_t*, size_t); if (ngcc_oracle_hook) ngcc_oracle_hook(r_workspace, r_workspace_need, qtmp, qtmp_need); }/;}' \
            vole.c >vole_oracle.c
        [ "$(grep -c ngcc_oracle_hook vole_oracle.c)" = 1 ] || exit 1
        gcc $cf -Dget_random_number=ngcc_real_get_random_number -c -o drng_w.o drng.c &&
        gcc -O2 -std=c11 -w -I. -I./utils_sm4 -DNDEBUG $df -DNON_EM -DINSTANCE_HEADER="\"$I.h\"" \
            -DPARAMS_FN=sm4th_params_d3_f -DUNPACK_FN=${I}_unpack_private_key -DUNPACKED_T=${I}_unpacked_private_key_t \
            -pthread -c -o race.o "$drv" &&
        { gcc $cf -pthread -o race race.o drng_w.o $src vole.c $asm -lm & 
          gcc $cf -pthread -o oracle race.o drng_w.o $src vole_oracle.c $asm -lm; r=$?; wait $! && [ $r = 0 ]; }
    ) >"$2.log" 2>&1
}
run_tree() {
    tree=$1 label=$2 d=$t/$label
    build "$tree" "$d" || { cat "$d.log"; bad "$label build failed"; }
    out=$("$d/race" serial 8) || bad "$label serial run failed"
    echo "$label one thread: $out"
    case "$out" in *'rc0_but_invalid=0/0 '*'A_recovers_B_K0..K3=0 '*) ;; *) bad "$label single-thread control failed" ;; esac
    ok=0 try=0
    while [ $ok = 0 ] && [ $try -lt 3 ]; do
        try=$((try + 1))
        out=$("$d/race" two 16) || bad "$label two-key run failed"
        echo "$label two keys: $out"
        echo "$out" | grep -q 'equals sk_B; new message signed rc=0, verify under pk_B rc=0' && ok=1
    done
    [ $ok = 1 ] || bad "$label: no two-key recovery in $try runs"
    echo "ATTACK $ID $I $label CONFIRMED: key A's holder recovered key B from two concurrent signatures and signed a new message under pk_B"
    ok=0 try=0
    while [ $ok = 0 ] && [ $try -lt 3 ]; do
        try=$((try + 1))
        rm -f "$d/dump"
        o1=$("$d/race" signver 32 "$d/dump") || bad "$label sign+verify run failed"
        [ -s "$d/dump" ] || { echo "$label sign+verify: $o1"; continue; }
        o2=$("$d/oracle" oracle 1 "$d/dump") || bad "$label oracle failed"
        echo "$label sign+verify: $o1"
        echo "  $o2"
        echo "$o2" | grep -q "equals the victim's sk; new message signed rc=0, verify under the victim's pk rc=0" && ok=1
    done
    [ $ok = 1 ] || bad "$label: no verifier-side recovery in $try runs"
    echo "ATTACK $ID $I $label CONFIRMED: a party that only submitted a signature for verification recovered the concurrent signer's key and signed a new message"
}
run_tree Reference_Implementation reference
if [ "${NGCC_LONG:-0}" = 1 ]; then
    if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw pclmulqdq /proc/cpuinfo 2>/dev/null; then
        run_tree Optimized_Implementation optimized
    else
        echo "SKIP optimized tree: CPU lacks AVX2/PCLMUL"
    fi
fi
exit 0
