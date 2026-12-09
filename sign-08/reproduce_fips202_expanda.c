/*
 * DARTS FIPS202 additional implementation: cross-tree driver (sign-08-3).
 *
 * Linked against one FIPS202 tree (reference or AVX2) by
 * sign-08/reproduce_fips202_expanda.sh.  It replaces the tree's OpenSSL
 * randombytes() with a fixed splitmix64 stream, so no OpenSSL is needed.
 *
 *   drv gen <n> <seed> <file>   n key pairs, one signed message each, KAT-style records
 *   drv open <file> [flip]      crypto_sign_open over every record; "flip" mutates
 *                               the last signature byte (negative control)
 * open prints "records=<n> open_ok=<k> msg_match=<m>".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"
#include "randombytes.h"

static uint64_t rng_state;

int randombytes(uint8_t *out, size_t outlen)
{
	while (outlen--) {
		uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
		z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
		*out++ = (uint8_t)(z ^ (z >> 31));
	}
	return 0;
}

static void hexline(FILE *f, const char *tag, const uint8_t *p, size_t n)
{
	fprintf(f, "%s = ", tag);
	for (size_t i = 0; i < n; i++)
		fprintf(f, "%02X", p[i]);
	fputc('\n', f);
}

static int hv(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	c |= 0x20;
	return (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}

static size_t unhex(const char *s, uint8_t *o, size_t max)
{
	size_t n = 0;
	while (hv(s[0]) >= 0 && hv(s[1]) >= 0 && n < max) {
		o[n++] = (uint8_t)(hv(s[0]) << 4 | hv(s[1]));
		s += 2;
	}
	return n;
}

static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
static uint8_t sm[CRYPTO_SIGNATUREBYTES + 4096], m2[CRYPTO_SIGNATUREBYTES + 4096], msg[4096];
static char line[1 << 16];

int main(int argc, char **argv)
{
	if (argc >= 5 && !strcmp(argv[1], "gen")) {
		int n = atoi(argv[2]);
		FILE *f = fopen(argv[4], "w");
		size_t smlen;
		if (f == NULL)
			return 2;
		rng_state = strtoull(argv[3], NULL, 10);
		for (int i = 0; i < n; i++) {
			size_t mlen = 33;
			randombytes(msg, mlen);
			if (crypto_sign_keypair(pk, sk) != 0 ||
			    crypto_sign_sign(sm, &smlen, msg, mlen, sk) != 0)
				return 3;
			fprintf(f, "count = %d\nmlen = %zu\n", i, mlen);
			hexline(f, "msg", msg, mlen);
			hexline(f, "pk", pk, sizeof pk);
			hexline(f, "sm", sm, smlen);
			fputc('\n', f);
		}
		return fclose(f) != 0;
	}
	if (argc >= 3 && !strcmp(argv[1], "open")) {
		int flip = argc > 3 && !strcmp(argv[3], "flip");
		int n = 0, ok = 0, match = 0, havepk = 0;
		size_t mlen = 0, smlen, m2len;
		FILE *f = fopen(argv[2], "r");
		if (f == NULL)
			return 2;
		while (fgets(line, sizeof line, f)) {
			if (!strncmp(line, "msg = ", 6)) {
				mlen = unhex(line + 6, msg, sizeof msg);
			} else if (!strncmp(line, "pk = ", 5)) {
				havepk = unhex(line + 5, pk, sizeof pk) == sizeof pk;
			} else if (!strncmp(line, "sm = ", 5)) {
				smlen = unhex(line + 5, sm, sizeof sm);
				if (!havepk || smlen == 0)
					return 3;
				if (flip)
					sm[smlen - 1] ^= 1;
				n++;
				if (crypto_sign_open(m2, &m2len, sm, smlen, pk) == 0) {
					ok++;
					match += m2len == mlen && !memcmp(m2, msg, mlen);
				}
				havepk = 0;
			}
		}
		fclose(f);
		printf("records=%d open_ok=%d msg_match=%d\n", n, ok, match);
		return 0;
	}
	fprintf(stderr, "usage: %s gen <n> <seed> <file> | open <file> [flip]\n", argv[0]);
	return 2;
}
