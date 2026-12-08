/* Driver for kem-34/reproduce_reject_key_constant.sh, built against one
 * Rudraksh2 tree with -DKEMH="KEM_lwekemNNN.h". It makes one key pair, checks
 * N honest round trips, decapsulates six different invalid ciphertexts and
 * prints how many of their keys are distinct, equal to H(z), and equal to the
 * Algorithm 15 value H(c, z), computed as the reference tree does (ct || z). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include KEMH
#include "drng.h"
#include "params.h"
#include "symmetric.h"

DRNG_ctx drng_algorithm;

#define PK KEM_PUBLICKEYBYTES
#define SK KEM_SECRETKEYBYTES
#define CT KEM_CIPHERTEXTBYTES
#define SS KEM_SSBYTES
#define ZOFF (KEM_SECRETKEYBYTES - KEM_SYMBYTES)
#define NINV 6

int main(int argc, char **argv)
{
	static uint8_t pk[PK], sk[SK], ct[CT], bad[NINV][CT], k[SS], kd[SS], rk[NINV][SS], hz[SS], hcz[SS],
		cz[CT + KEM_SYMBYTES], seed[64];
	unsigned long long l1, l2;
	int n = argc > 1 ? atoi(argv[1]) : 50, ok = 0, distinct = 0, eqhz = 0, eqhcz = 0, eqk = 0;

	for (int i = 0; i < 64; i++)
		seed[i] = (uint8_t) (17 * i + 1);
	init_random_number(&drng_algorithm, seed, sizeof seed);
	if (kem_keygen(pk, &l1, sk, &l2) != 0)
		return 2;
	for (int i = 0; i < n; i++) {
		if (kem_enc(pk, PK, k, &l1, ct, &l2) != 0 || kem_dec(sk, SK, ct, CT, kd, &l1) != 0)
			return 2;
		ok += memcmp(k, kd, SS) == 0;
	}
	/* six different invalid ciphertexts; ct and k are the last honest pair */
	for (int j = 0; j < NINV; j++)
		memcpy(bad[j], ct, CT);
	bad[0][0] ^= 0x01;
	bad[1][CT - 1] ^= 0x80;
	bad[2][CT / 2] ^= 0x10;
	memset(bad[3], 0, CT);
	memset(bad[4], 0xa5, CT);
	get_random_number(&drng_algorithm, bad[5], 8ULL * CT);

	hash_h(hz, sk + ZOFF, KEM_SYMBYTES);
	for (int j = 0; j < NINV; j++) {
		int seen = 0;
		if (kem_dec(sk, SK, bad[j], CT, rk[j], &l1) != 0)
			return 2;
		memcpy(cz, bad[j], CT);
		memcpy(cz + CT, sk + ZOFF, KEM_SYMBYTES);
		hash_h(hcz, cz, (CT + KEM_SYMBYTES)); /* the macro does not parenthesise its length */
		eqhz += memcmp(rk[j], hz, SS) == 0;
		eqhcz += memcmp(rk[j], hcz, SS) == 0;
		eqk += memcmp(rk[j], k, SS) == 0;
		for (int i = 0; i < j; i++)
			seen |= memcmp(rk[i], rk[j], SS) == 0;
		distinct += !seen;
	}
	printf("roundtrip=%d/%d invalid=%d distinct=%d eqHz=%d eqHcz=%d eqK=%d Hz=", ok, n, NINV, distinct, eqhz,
	       eqhcz, eqk);
	for (int i = 0; i < 8; i++)
		printf("%02x", hz[i]);
	printf("\n");
	return 0;
}
