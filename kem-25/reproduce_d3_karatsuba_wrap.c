/* kem-25 NEV-D3 witness driver: compares the submitted poly_mont_mul with an exact
 * product in Z_q[y]/(y^16 - NTT_Y[j]/2^16), slot by slot, and runs honest KEM round
 * trips with the ICCS DRBG seeded per call. Built with -DPARAMS=9 -DUSE_ICCS against
 * the reference or AVX2 sources. With -DEXACT_MUL it defines an exact poly_mont_mul
 * for owpke.c (poly.c is then built with -Dpoly_mont_mul=cand_poly_mont_mul). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "pack.h"
#include "cca.h"
#include "kat_test/drng.h"

DRNG_ctx drng_algorithm;
extern int16_t NTT_Y[NTT_DIM];
#define M (PARAM_N / NTT_DIM)
#define Q PARAM_Q

static uint32_t rinv; /* 2^-16 mod q */
static uint32_t m32(int32_t x) { x %= Q; return (uint32_t)(x < 0 ? x + Q : x); }

/* r_k = 2^-16 (sum_{i+l=k} a_i b_l + NTT_Y[j] 2^-16 sum_{i+l=k+16} a_i b_l) mod q in slot j */
static void exact_mul(int16_t *r, const int16_t *a, const int16_t *b)
{
	static int32_t ar[M][NTT_DIM], br[M][NTT_DIM], lo[M][NTT_DIM], hi[M][NTT_DIM];
	int j, i, l;
	for (i = 0; i < M; i++)
		for (j = 0; j < NTT_DIM; j++) { ar[i][j] = (int32_t)m32(a[i * NTT_DIM + j]); br[i][j] = (int32_t)m32(b[i * NTT_DIM + j]); }
	memset(lo, 0, sizeof lo);
	memset(hi, 0, sizeof hi);
	for (i = 0; i < M; i++)
		for (l = 0; l < M; l++) {
			int32_t *d = i + l < M ? lo[i + l] : hi[i + l - M];
			for (j = 0; j < NTT_DIM; j++) d[j] += ar[i][j] * br[l][j];
		}
	for (i = 0; i < M; i++)
		for (j = 0; j < NTT_DIM; j++) {
			uint32_t y = (uint32_t)(((uint64_t)m32(NTT_Y[j]) * rinv) % Q);
			uint32_t x = ((uint32_t)lo[i][j] % Q + y * ((uint32_t)hi[i][j] % Q)) % Q;
			r[i * NTT_DIM + j] = (int16_t)((x * rinv) % Q);
		}
}

#ifdef EXACT_MUL
void poly_mont_mul(poly *r, const poly *a, const poly *b) { exact_mul(r->coeffs, a->coeffs, b->coeffs); }
#define CAND_MUL cand_poly_mont_mul
#else
#define CAND_MUL poly_mont_mul
#endif
void CAND_MUL(poly *r, const poly *a, const poly *b);

/* xoshiro256** for test operands only */
static uint64_t s[4];
static uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }
static uint64_t nx(void)
{
	uint64_t r = rotl(s[1] * 5, 7) * 9, t = s[1] << 17;
	s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = rotl(s[3], 45);
	return r;
}
static void sd(uint64_t x)
{
	int i;
	for (i = 0; i < 4; i++) {
		uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
		z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
		s[i] = z ^ (z >> 31);
	}
}
static int16_t uq(void) { return (int16_t)(((nx() >> 32) * (uint64_t)Q) >> 32); }

static void seed_drbg(char tag, uint64_t a, uint64_t b)
{
	unsigned char seed[48];
	memset(seed, 0, sizeof seed);
	memcpy(seed, "NGCC-kem25-D3", 13);
	seed[13] = (unsigned char)tag;
	memcpy(seed + 16, &a, 8);
	memcpy(seed + 24, &b, 8);
	init_random_number(&drng_algorithm, seed, sizeof seed);
}

/* number of coefficients where the candidate product differs from the exact one mod q */
static int cmp_mul(const poly *a, const poly *b, int *pos)
{
	static poly rc;
	static int16_t rx[PARAM_N];
	int i, n = 0;
	CAND_MUL(&rc, a, b);
	exact_mul(rx, a->coeffs, b->coeffs);
	for (i = 0; i < PARAM_N; i++)
		if ((int16_t)m32(rc.coeffs[i]) != rx[i]) { if (!n) *pos = i; n++; }
	return n;
}

static uint64_t fnv(const uint8_t *p, size_t n)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	while (n--) h = (h ^ *p++) * 0x100000001b3ULL;
	return h;
}

int main(int argc, char **argv)
{
	static uint8_t pk[KEM_CCA_PK_BYTES], sk[KEM_CCA_SK_BYTES], ct[KEM_CCA_CT_BYTES];
	static poly a, b;
	const char *mode = argc > 1 ? argv[1] : "";
	uint64_t i, k;
	int j, pos;
	{
		uint64_t r = 1, base = 65536 % Q, e = Q - 2;
		while (e) { if (e & 1) r = r * base % Q; base = base * base % Q; e >>= 1; }
		rinv = (uint32_t)r;
	}
	if (!strcmp(mode, "selftest")) {
		/* operands in [-200, 200] cannot wrap: every product must agree */
		long bad = 0;
		sd(1);
		for (i = 0; i < 1000; i++) {
			for (j = 0; j < PARAM_N; j++) { a.coeffs[j] = (int16_t)(nx() % 401) - 200; b.coeffs[j] = (int16_t)(nx() % 401) - 200; }
			bad += cmp_mul(&a, &b, &pos) != 0;
		}
		printf("selftest: %ld of 1000 small-operand products differ\n", bad);
		return bad != 0;
	}
	if (!strcmp(mode, "trip") && argc == 5) {
		/* key k (DRBG seed 'K',k), honest encapsulations t..t+n-1 (seed 'E',k,t), kem_cca_dec status */
		uint64_t kk = strtoull(argv[2], 0, 0), t = strtoull(argv[3], 0, 0), n = strtoull(argv[4], 0, 0);
		uint8_t ss1[SEED_BYTES], ss2[SEED_BYTES];
		seed_drbg('K', kk, 0);
		kem_cca_keygen(pk, sk);
		poly_frombytes(&a, sk);
		for (i = t; i < t + n; i++) {
			int rc, w;
			seed_drbg('E', kk, i);
			kem_cca_enc(ss1, ct, pk);
			memset(ss2, 0, sizeof ss2);
			rc = kem_cca_dec(ss2, ct, sk);
			poly_frombytes(&b, ct);
			w = cmp_mul(&a, &b, &pos);
			printf("key=%llu enc=%llu pk=%016llx sk=%016llx ct=%016llx dec=%d same_key=%d fv_wrap=%d",
			       (unsigned long long)kk, (unsigned long long)i, (unsigned long long)fnv(pk, sizeof pk),
			       (unsigned long long)fnv(sk, POLY_BYTES), (unsigned long long)fnv(ct, sizeof ct), rc,
			       !rc && !memcmp(ss1, ss2, sizeof ss1), w != 0);
			if (w) printf(" block=%d slot=%d", pos / NTT_DIM, pos % NTT_DIM);
			printf("\n");
		}
		return 0;
	}
	if (!strcmp(mode, "mulrate") && argc == 6) {
		/* decapsulation product f * v: f from real keys, v uniform in [0, q) */
		uint64_t k0 = strtoull(argv[2], 0, 0), nk = strtoull(argv[3], 0, 0), nc = strtoull(argv[4], 0, 0), vs = strtoull(argv[5], 0, 0);
		uint64_t tot = 0, bad = 0, other = 0;
		for (k = k0; k < k0 + nk; k++) {
			seed_drbg('K', k, 0);
			kem_cca_keygen(pk, sk);
			poly_frombytes(&a, sk);
			sd(vs ^ (k * 0x100000001b3ULL));
			for (i = 0; i < nc; i++, tot++) {
				for (j = 0; j < PARAM_N; j++) b.coeffs[j] = uq();
				if (cmp_mul(&a, &b, &pos)) {
					bad++;
					other += pos / NTT_DIM != 3 && pos / NTT_DIM != 11;
					printf("wrap key=%llu call=%llu block=%d slot=%d\n", (unsigned long long)k, (unsigned long long)i, pos / NTT_DIM, pos % NTT_DIM);
				}
			}
		}
		printf("mulrate: %llu of %llu products wrap, %llu outside blocks 3 and 11\n", (unsigned long long)bad, (unsigned long long)tot, (unsigned long long)other);
		return 0;
	}
	fprintf(stderr, "usage: selftest | trip key enc n | mulrate key0 nkeys ncalls seed\n");
	return 2;
}
