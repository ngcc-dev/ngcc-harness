/* kex-08: NIIKE-lv512 encodes the never-written imaginary half of F_{p^2}
 * values into public keys and shared secrets.
 *
 * Built with the unmodified sources of one NIIKE level (lv512, and lv128 as
 * the control). The class-group walk inside niike_SecretAgreement takes
 * about a day at lv512, so the link replaces it (-Wl,--wrap) by its last
 * three lines: the j-invariant of the first curve of the received vertex.
 * kex_derive_ss_a / kex_derive_ss_b, decode_bundlevertex, ec_j_inv,
 * fp2_encode and encode_bundlevertex are the submitted functions.
 *
 * Each call runs after the stack below main has been filled with a
 * different byte, standing in for two processes or call histories:
 *   pk: encode_bundlevertex of the public base vertex, twice;
 *   ss: kex_derive_ss_a and kex_derive_ss_b on that public key, so both
 *       compute the same j-invariant.
 * Output: RESULT <level> half=<bytes> pk_lower_equal=<0|1>
 *   pk_upper_equal=<0|1> ss_lower_equal=<0|1> ss_upper_equal=<0|1>
 * where lower/upper are the first and second FP_ENCODED_BYTES of every
 * encoded F_{p^2} element.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEX_AlgorithmInstance.h"
#include "bundleprotocol_constants.h"
#include "bundleprotocols.h"
#include "bundleprotocols_internal.h"
#include "drng.h"
#include "encode_sizes.h"
#include "protocols_helper.h"

DRNG_ctx drng_algorithm;

void __wrap_niike_SecretAgreement(fp2_t *out, const bundlevertex_t *in, secretkey_t s)
{
	/* bundleprotocols.c: the statements after the walk, applied to the input */
	ec_point_t resA24;
	ec_curve_t result;
	(void)s;
	get_point_from_bundle(&resA24, &(in->A24), 0);
	A24_to_AC(&result, &resA24);
	ec_j_inv(out, &result);
}

__attribute__((noinline)) static void poison(unsigned char v)
{
	volatile unsigned char buf[512 * 1024];
	for (size_t i = 0; i < sizeof buf; i++)
		buf[i] = v;
}

static int halves_equal(const unsigned char *a, const unsigned char *b, size_t n_elems, int upper)
{
	const size_t h = FP_ENCODED_BYTES;
	for (size_t e = 0; e < n_elems; e++)
		if (memcmp(a + e * 2 * h + (upper ? h : 0), b + e * 2 * h + (upper ? h : 0), h))
			return 0;
	return 1;
}

int main(void)
{
	const size_t PK = PUBLICKEY_BYTES, SS = SHAREDKEY_BYTES, SK = SECRETKEY_BYTES;
	unsigned char *pk1 = calloc(1, PK), *pk2 = calloc(1, PK), *sk = calloc(1, SK);
	unsigned char *ss1 = calloc(1, SS), *ss2 = calloc(1, SS);
	unsigned long long l = 0;
	if (!pk1 || !pk2 || !sk || !ss1 || !ss2 || PK % FP2_ENCODED_BYTES || SS != FP2_ENCODED_BYTES)
		return 2;

	poison(0x11);
	encode_bundlevertex(pk1, &bundle_base_cycle);
	poison(0x22);
	encode_bundlevertex(pk2, &bundle_base_cycle);

	poison(0x33);
	kex_derive_ss_a(sk, SK, pk1, PK, NULL, 0, NULL, 0, ss1, &l);
	poison(0x44);
	kex_derive_ss_b(sk, SK, pk1, PK, NULL, 0, NULL, 0, ss2, &l);

	printf("RESULT %s half=%d pk_lower_equal=%d pk_upper_equal=%d ss_lower_equal=%d ss_upper_equal=%d\n",
	       ALGORITHM_INSTANCE, (int)FP_ENCODED_BYTES, halves_equal(pk1, pk2, PK / FP2_ENCODED_BYTES, 0),
	       halves_equal(pk1, pk2, PK / FP2_ENCODED_BYTES, 1), halves_equal(ss1, ss2, 1, 0),
	       halves_equal(ss1, ss2, 1, 1));
	return 0;
}
