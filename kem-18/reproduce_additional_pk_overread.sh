#!/bin/sh
# kem-18-8: the additional Loong384 and Loong512 implementations read one
# byte past an exactly sized public key in kem_enc.
#
# decode_11bit_lsb loads 4 bytes at src+8 for each 11-byte group
# (Additional_Implementation/Loong{384,512}/poly.c:677 and :812). The packed
# matrix B ends the public key, so its last group reads pk[PK], one byte
# past the key. Built
# with the trees' makefile flags (gcc -O3 -march=native -fomit-frame-pointer),
# kem_enc on an honest key placed so that it ends at an inaccessible page must
# fault, and must round-trip with one byte of slack; the reference trees
# must round-trip in both placements. Loong384 is also run under gcc ASan
# with an exactly sized heap key and must report a 4-byte READ at poly.c:677.
# (ASan does not flag Loong512: 10640 is a multiple of its 8-byte granule.)
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-18-8
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: x86-64 only"; exit 77 ;; esac
impl=kem-18/Implementations
for n in 384 512; do
    grep -qF 'uint32_t w1 = *(const uint32_t*)(src + 8); // bits 64–95 (we use 64–87)' "$impl/Additional_Implementation/Loong$n/poly.c" &&
    grep -qF 'decode_11bit_lsb(pk+SEED_BYTES+(K1*N*DB/8)' "$impl/Additional_Implementation/Loong$n/KEM_Loong.c" ||
        bad "cited Loong$n source lines differ"
done
s=$(mktemp -d) || exit 2
trap 'rm -rf -- "$s"' EXIT HUP INT TERM
cat >"$s/drv.c" <<'C'
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "KEM_Loong.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
/* argv[1]: slack after the key before a PROT_NONE page, or "heap" for an exact malloc */
int main(int argc, char **argv) {
  unsigned char seed[48]; for (int i = 0; i < 48; i++) seed[i] = (unsigned char)i;
  init_random_number(&drng_algorithm, seed, sizeof seed);
  size_t PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes(), CT = kem_get_ct_len_bytes(), SS = kem_get_ss_len_bytes();
  unsigned char *pk0 = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), *a = malloc(SS), *b = malloc(SS), *pk;
  unsigned long long l1, l2, l3, l4, l5;
  if (kem_keygen(pk0, &l1, sk, &l2)) return 2;
  if (!strcmp(argv[1], "heap")) pk = pk0;
  else {
    size_t sl = (size_t)atol(argv[1]), pg = (size_t)sysconf(_SC_PAGESIZE), span = ((PK + sl + pg - 1) / pg) * pg;
    unsigned char *m = mmap(NULL, span + pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED || mprotect(m + span, pg, PROT_NONE)) return 2;
    pk = m + span - sl - PK; memcpy(pk, pk0, PK);
  }
  int r = kem_enc(pk, PK, a, &l3, ct, &l4) | kem_dec(sk, SK, ct, CT, b, &l5);
  printf("pk=%zu rc=%d ss_equal=%d\n", PK, r, !memcmp(a, b, SS));
  return r || memcmp(a, b, SS);
}
C
build() { # dir out flags...
    d=$1 o=$2; shift 2
    (cd "$d" && gcc "$@" -w -I. "$s/drv.c" auxfunc.c drng.c poly.c KEM_Loong.c -o "$o") >"$s/cc.log" 2>&1 ||
        { cat "$s/cc.log"; bad "build $o failed"; }
}
mk='-O3 -march=native -fomit-frame-pointer'
for n in 384 512; do
    for t in Additional Reference; do
        # shellcheck disable=SC2086
        build "$PWD/$impl/${t}_Implementation/Loong$n" "$s/$t$n" $mk
        o1=$("$s/$t$n" 1 2>&1) || bad "$t Loong$n with one byte of slack failed: $o1"
        "$s/$t$n" 0 >"$s/o" 2>&1; rc=$?
        if [ $t = Reference ]; then
            [ $rc -eq 0 ] || { cat "$s/o"; bad "reference Loong$n control failed at a page end"; }
            echo "Reference Loong$n: exact key at a page end: $(cat "$s/o")"
        else
            [ $rc -ge 128 ] || { cat "$s/o"; bad "additional Loong$n did not fault at a page end (rc=$rc)"; }
            echo "Additional Loong$n: exact key at a page end: kem_enc dies with signal $((rc - 128)); one byte of slack: $o1"
        fi
    done
done
if gcc -fsanitize=address -o "$s/p" -x c - <<'C' 2>/dev/null && "$s/p"
int main(void){return 0;}
C
then
    build "$PWD/$impl/Additional_Implementation/Loong384" "$s/asan" -O1 -g -march=native -fsanitize=address -fno-omit-frame-pointer
    ASAN_OPTIONS=detect_leaks=0 "$s/asan" heap >/dev/null 2>"$s/e"
    grep -q 'heap-buffer-overflow' "$s/e" && grep -q '^READ of size 4' "$s/e" && grep -q 'in decode_11bit_lsb .*Loong384/poly.c:677' "$s/e" &&
        grep -q '0 bytes after 6444-byte region' "$s/e" || { cat "$s/e"; bad "no ASan READ past the Loong384 key"; }
    echo 'Additional Loong384 gcc ASan, exact 6444-byte heap key: heap-buffer-overflow READ of size 4 at poly.c:677, 0 bytes after the region'
else
    echo 'SKIP ASan part: AddressSanitizer unavailable; the page-end faults above stand'
fi
echo "ATTACK $id Loong384 CONFIRMED: kem_enc reads one byte past an exactly sized public key"
echo "ATTACK $id Loong512 CONFIRMED: kem_enc reads one byte past an exactly sized public key"
exit 0
