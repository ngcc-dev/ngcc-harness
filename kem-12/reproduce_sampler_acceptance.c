/*
 * kem-12-4 driver: one CTL key generation through the NGCC KEM API.
 *
 * Built with the shipped keygen.c it prints the result of kem_keygen. Built
 * with the witness's copy of keygen.c and -DCTL_ENFORCE_EMBED_CHECK=1, the
 * copy itself prints how many sampled (f, g) pairs reached the embedding test
 * of Algorithm 7, step 6, and how many passed, then exits.
 */
#include <stdio.h>
#include <stdlib.h>
#include "drng.h"

DRNG_ctx drng_algorithm;

int kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes,
	unsigned char *sk, unsigned long long *sk_len_bytes);

int
main(void)
{
	static unsigned char pk[1 << 16], sk[1 << 16], seed[48];
	unsigned long long pk_len, sk_len;
	int i, rc;

	for (i = 0; i < 48; i ++) {
		seed[i] = (unsigned char)i;
	}
	init_random_number(&drng_algorithm, seed, 48);
	rc = kem_keygen(pk, &pk_len, sk, &sk_len);
	printf("keygen=%d pk=%llu sk=%llu\n", rc, pk_len, sk_len);
	return 0;
}
