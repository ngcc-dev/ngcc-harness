/* sign-19-12: the reference Phoenix-SM3 trees expand H_msg, the GWOTS+C bitmask and the H2
 * index pool with mgf1_sm3 (sm3_drng.c:227-231), a void wrapper that drops the status of the
 * contest pseudoXOF. pseudoXOF returns before writing when its input copy fails (auxfunc.c:486-491),
 * so the caller's stack buffer keeps old bytes and sig_sign still returns 0.
 *
 * Linked with -Wl,--wrap=pseudoXOF,--wrap=malloc. For call index i of one sig_sign, the pseudoXOF
 * wrapper makes that call's first allocation (its input copy) fail. The DRNG state is restored
 * before every signing call, so each run repeats the control signature (same optrand, same calls)
 * up to the failing call, and every index must fire exactly once. One signature per index, every
 * index of the signing call; prints the output size of each failing call with rc and verify. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "SIG_AlgorithmInstance.h"
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
static int count = -1, target = -1, fail_next, fired;
static unsigned long long last_bits;
void *__wrap_malloc(size_t n) { if (fail_next) { fail_next = 0; fired++; return NULL; } return __real_malloc(n); }
int __wrap_pseudoXOF(unsigned long long ob, const unsigned char *m, unsigned long long mb, unsigned char *o)
{
    if (count >= 0 && count++ == target) { fail_next = 1; last_bits = ob; }
    int r = __real_pseudoXOF(ob, m, mb, o);
    fail_next = 0;
    return r;
}
int main(void)
{
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 9);
    init_random_number(&drng_algorithm, seed, 48);
    unsigned long long pkl = sig_get_pk_len_bytes(), skl = sig_get_sk_len_bytes(), snl = sig_get_sn_len_bytes(), l;
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *s = calloc(snl, 1), m[32];
    if (sig_keygen(pk, &pkl, sk, &skl)) return 3;
    memset(m, 'b', 32);
    DRNG_ctx saved = drng_algorithm;
    l = snl; count = 0; target = -1;
    int r0 = sig_sign(sk, skl, m, 32, s, &l); int n = count; count = -1;
    int v0 = sig_verify(pk, pkl, s, l, m, 32);
    printf("control: sign rc=%d, %d pseudoXOF calls, verify=%d\n", r0, n, v0);
    int err = 0, valid = 0, invalid = 0, missed = 0;
    for (int i = 0; i < n; i++) {
        memset(s, 0, snl); l = snl; fired = 0; last_bits = 0; drng_algorithm = saved;
        count = 0; target = i; int rs = sig_sign(sk, skl, m, 32, s, &l); count = -1;
        if (fired != 1) { missed++; continue; }
        int v = rs == 0 ? sig_verify(pk, pkl, s, l, m, 32) : 99;
        if (rs) err++; else if (v == 0) valid++; else { invalid++; printf("  failing call %d (%llu output bits): sign rc=%d verify=%d\n", i, last_bits, rs, v); }
    }
    printf("summary: %d single failures of one signature: %d returned an error, %d gave a valid signature, %d gave rc=0 with an invalid signature, %d did not fire\n", n, err, valid, invalid, missed);
    return !(r0 == 0 && v0 == 0 && missed == 0 && err == 0 && invalid > 0);
}
