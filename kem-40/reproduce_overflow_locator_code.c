/*
 * kem-40: the overflow locator of yy_decrypt_ciphertext (kem.c:205-226) applies a wrong index
 * when a second shift passes its containment test. Driver for reproduce_overflow_locator_code.sh.
 *
 * stdin (from reproduce_overflow_locator_code.py): the 512 coefficients of f, the 256 bits of
 * fbar = f^-1 mod (X^256 + 1, 2), then one record per overflow position j: j, the predicted
 * index (OR of the passing shifts 1..255), and 512 ciphertext symbols. The submitted
 * yy_kem_expand_private_key and yy_decrypt_ciphertext run unmodified. The ciphertext tail is zero,
 * so the returned message is H(blind || 44); the driver finds the index o for which
 * blind = Low(fbar X^j) xor Low(fbar X^o).
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "yy_kem_inner.h"
#include "codec.h"
#include "auxfunc.h"

#define SEC ((int)YUANYANG_D / 4)
#define HH ((int)YUANYANG_D / 2)
#define WEAK_J 5

int yy_decrypt_ciphertext(uint8_t message[YUANYANG_D / 32], const unsigned char *ct,
	unsigned long long ct_len_bytes, yy_kem_expanded_sk *sk);

static yy_kem_expanded_sk ex;

static int applied(int j, const uint8_t *msg)
{
	for (int o = -1; o < HH; o++) {
		uint8_t blind[SEC / 8 + 1], dig[64];
		memset(blind, 0, sizeof blind);
		for (int i = 0; i < HH / 2; i++) {
			int b = ex.finvint[((i - j) % HH + HH) % HH];
			if (o >= 0)
				b ^= ex.finvint[((i - o) % HH + HH) % HH];
			blind[i / 8] |= (uint8_t)(b << (i % 8));
		}
		blind[SEC / 8] = 44;
		pseudohash(512, blind, SEC + 8, dig);
		if (memcmp(dig, msg, SEC / 8) == 0)
			return o;
	}
	return -2;
}

int main(void)
{
	int v, j, pred, n = 0, agree = 0, corrected = 0, wrong = 0, weak_o = -3;
	uint16_t sym[YUANYANG_D + SEC / 16];
	uint8_t ct[4096], msg[YUANYANG_D / 32];

	memset(&ex, 0, sizeof ex);
	for (int i = 0; i < YUANYANG_D; i++) {
		if (scanf("%d", &v) != 1)
			return 2;
		ex.compact.f[i] = (int8_t)v;
	}
	for (int i = 0; i < HH; i++) {
		if (scanf("%d", &v) != 1)
			return 2;
		ex.finvint[i] = (uint8_t)v;
	}
	yy_kem_expand_private_key(&ex, &ex.compact);
	while (scanf("%d %d", &j, &pred) == 2) {
		for (int i = 0; i < YUANYANG_D; i++) {
			if (scanf("%d", &v) != 1)
				return 2;
			sym[i] = (uint16_t)v;
		}
		memset(ct, 0, sizeof ct);
		/* encoder and tail layout of yy_encode_message (kem.c:143-145), tail u = 0 */
		yuanyang_encode_uniform(sym, YUANYANG_D, (YUANYANG_Q - 1) / 3 + 2, 1, ct);
		yy_decrypt_ciphertext(msg, ct, yy_get_ciphertext_bytes(), &ex);
		int o = applied(j, msg);
		n++;
		agree += (o == pred);
		if (o == j)
			corrected++;
		else
			wrong++;
		if (j == WEAK_J)
			weak_o = o;
	}
	printf("%d single-overflow ciphertexts: index applied by kem.c equals the OR of the shifts that pass "
		"the containment test in %d; corrected %d, wrong %d; overflow at j=%d applied index %d\n",
		n, agree, corrected, wrong, WEAK_J, weak_o);
	if (n == HH && agree == n && weak_o == WEAK_J + HH / 2 && corrected >= HH / 2) {
		printf("ATTACK kem-40-8 YuanYang.KEM-512 CONFIRMED: one overflow at position %d is "
			"corrected at position %d, a false shift accepted by the containment test; "
			"%d other positions are corrected (control)\n", WEAK_J, weak_o, corrected);
		return 0;
	}
	printf("NOT CONFIRMED kem-40-8: decryption results differ from the containment-test prediction\n");
	return 1;
}
