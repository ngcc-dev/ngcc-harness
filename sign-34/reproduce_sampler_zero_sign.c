/*
 * sign-34: the sign branch of sampler_zero as a key-information channel.
 *
 * Linked against the unmodified YuanYang.DSA-512 reference sources with
 * -Wl,--wrap=yuanyang_samplerz_large_zero.  The wrapper calls the real
 * sampler and keeps one bit per call: whether it returned through the
 * bit == 1 accepted path (x >= 1) or the bit == 0 early return (x <= 0).
 * That is the outcome of the branch at sampler.c:422 and of the table load at
 * :441 in the final loop iteration, i.e. a perfect branch-trace oracle.
 *
 * The estimator sees only these bits and the public (s1, s2), with s2
 * recomputed from the public key, message and signature as the verifier does.
 * It estimates A00 = L E[s1 * adj(b0)] / (D Cov(x,b)), and from it
 * f f* + g g* = (sigma^2 - 1) - A00 A00* (the submitted key expansion,
 * keygen/perturbation.c:91-98 and :199-214).  The secret key is read only
 * to score the estimate.
 *
 * Controls: s1 against the x1 bits (A01 = 0, p0 does not depend on x1), and
 * the estimate scored against the A00 of an unrelated key.
 *
 * usage: reproduce_sampler_zero_sign N
 */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "prng.h"
#include "sampler.h"
#include "yuanyang_inner.h"

extern DRNG_ctx drng_algorithm;

#define D ((int)YUANYANG_D)
#define L 4.0
#define SIGMA_SQ ((69.76 / 1.026) * (69.76 / 1.026))

static int rec_x[2 * YUANYANG_D];
static size_t rec_idx;

int __real_yuanyang_samplerz_large_zero(int *out, prng *rng);

int
__wrap_yuanyang_samplerz_large_zero(int *out, prng *rng)
{
	int rc = __real_yuanyang_samplerz_large_zero(out, rng);

	/* pre_sampler draws x0[u], x1[u] alternately: 2D calls per attempt. */
	rec_x[rec_idx] = *out;
	rec_idx = (rec_idx + 1) % (2 * YUANYANG_D);
	return rc;
}

static void
seed_drbg(uint64_t s)
{
	unsigned char seed[64];

	for (int i = 0; i < 64; i++) {
		s ^= s << 13;
		s ^= s >> 7;
		s ^= s << 17;
		seed[i] = (unsigned char)(s >> 24);
	}
	init_random_number(&drng_algorithm, seed, sizeof seed);
}

static int
drbg_bytes(void *ctx, unsigned char *buf, unsigned long long len)
{
	return get_random_number((DRNG_ctx *)ctx, buf, 8u * len);
}

/* out[t] = sum_j a[j+t] b[j] in Z[X]/(X^D+1), i.e. a * adj(b). */
static void
adj_corr(double *out, const double *a, const double *b)
{
	for (int t = 0; t < D; t++) {
		double s = 0.0;

		for (int j = 0; j + t < D; j++) {
			s += a[j + t] * b[j];
		}
		for (int j = D - t; j < D; j++) {
			s -= a[j + t - D] * b[j];
		}
		out[t] = s;
	}
}

/* Pearson correlation over coefficients 1..D-1 (the constant term is excluded). */
static double
corr_nc(const double *a, const double *b)
{
	double ma = 0, mb = 0, sab = 0, saa = 0, sbb = 0;

	for (int i = 1; i < D; i++) {
		ma += a[i];
		mb += b[i];
	}
	ma /= D - 1;
	mb /= D - 1;
	for (int i = 1; i < D; i++) {
		sab += (a[i] - ma) * (b[i] - mb);
		saa += (a[i] - ma) * (a[i] - ma);
		sbb += (b[i] - mb) * (b[i] - mb);
	}
	return sab / sqrt(saa * sbb);
}

static double
rms_nc(const double *a)
{
	double s = 0;

	for (int i = 1; i < D; i++) {
		s += a[i] * a[i];
	}
	return sqrt(s / (D - 1));
}

static int
make_key(uint64_t seed, unsigned char *pk, unsigned long long *pklen,
	unsigned char *sk, unsigned long long *sklen, yuanyang_expanded_sk *esk,
	uint16_t *h)
{
	seed_drbg(seed);
	if (sig_keygen(pk, pklen, sk, sklen) != 0
		|| yuanyang_decode_public_key(h, pk, *pklen) != 0
		|| yuanyang_decode_private_key(esk, sk, *sklen) != 0) {
		return -1;
	}
	return 0;
}

static double
fpr_to_double(fpr x)
{
	return (double)(int64_t)x.v / 8796093022208.0; /* 2^43 */
}

int
main(int argc, char **argv)
{
	long n = argc > 1 ? atol(argv[1]) : 10000;
	unsigned long long pklen = sig_get_pk_len_bytes();
	unsigned long long sklen = sig_get_sk_len_bytes();
	unsigned long long snlen;
	unsigned char *pk = malloc(pklen), *sk = malloc(sklen);
	unsigned char *pk2 = malloc(pklen), *sk2 = malloc(sklen);
	unsigned char *sn = malloc(sig_get_sn_len_bytes());
	static yuanyang_expanded_sk esk, esk2;
	uint16_t h[YUANYANG_D], h2[YUANYANG_D];
	static double s1d[YUANYANG_D], s2d[YUANYANG_D], b0d[YUANYANG_D], b1d[YUANYANG_D];
	static double c00[YUANYANG_D], c11[YUANYANG_D], c01[YUANYANG_D], tmp[YUANYANG_D];
	static double sum_s1[YUANYANG_D], sum_s2[YUANYANG_D], sum_b0[YUANYANG_D], sum_b1[YUANYANG_D];
	static double a00[YUANYANG_D], a11[YUANYANG_D], a01[YUANYANG_D], sym[YUANYANG_D];
	static double t00[YUANYANG_D], t11[YUANYANG_D], o00[YUANYANG_D];
	static double fd[YUANYANG_D], gd[YUANYANG_D], ff[YUANYANG_D], gg[YUANYANG_D];
	static double u_true[YUANYANG_D], u_est[YUANYANG_D];
	long verified = 0, bad = 0;

	if (pk == NULL || sk == NULL || pk2 == NULL || sk2 == NULL || sn == NULL) {
		return 2;
	}

	/* Public distribution constant of the zero-centred sampler, run alone. */
	double cxb, pb;
	{
		prng r;
		double sx = 0, sb = 0, sxb = 0;
		long m = 2000000;

		seed_drbg(0x5eed0001);
		prng_init(&r, drbg_bytes, &drng_algorithm);
		for (long k = 0; k < m; k++) {
			int x;

			if (yuanyang_samplerz_large_zero(&x, &r) != 0) {
				return 3;
			}
			sx += x;
			sb += (x >= 1);
			sxb += (x >= 1) ? x : 0;
		}
		pb = sb / m;
		cxb = sxb / m - (sx / m) * pb;
		printf("sampler alone: P(x>=1) = %.4f, Cov(x, [x>=1]) = %.4f (%ld draws)\n",
			pb, cxb, m);
	}

	if (make_key(0x2026120801, pk2, &pklen, sk2, &sklen, &esk2, h2) != 0
		|| make_key(0x2026120802, pk, &pklen, sk, &sklen, &esk, h) != 0) {
		printf("NOT CONFIRMED sign-34-7: key generation failed\n");
		return 1;
	}
	for (int i = 0; i < D; i++) {
		t00[i] = fpr_to_double(esk.A_hat[0 * D + i]);
		t11[i] = fpr_to_double(esk.A_hat[3 * D + i]);
		o00[i] = fpr_to_double(esk2.A_hat[0 * D + i]);
		fd[i] = esk.compact.f[i];
		gd[i] = esk.compact.g[i];
	}
	adj_corr(ff, fd, fd);
	adj_corr(gg, gd, gd);
	for (int i = 0; i < D; i++) {
		u_true[i] = ff[i] + gg[i];
	}

	seed_drbg(0x2026120803);
	uint64_t ms = 0x9e3779b97f4a7c15ULL;
	for (long k = 0; k < n; k++) {
		unsigned char msg[32];
		int16_t s1[YUANYANG_D];
		uint16_t c[YUANYANG_D], hs1[YUANYANG_D];
		unsigned char seed[32];

		for (int i = 0; i < 32; i++) {
			ms ^= ms << 13;
			ms ^= ms >> 7;
			ms ^= ms << 17;
			msg[i] = (unsigned char)ms;
		}
		rec_idx = 0;
		snlen = sig_get_sn_len_bytes();
		if (sig_sign(sk, sklen, msg, sizeof msg, sn, &snlen) != 0 || rec_idx != 0) {
			bad++;
			continue;
		}
		if (k < 100) {
			verified += sig_verify(pk, pklen, sn, snlen, msg, sizeof msg) == 0;
		}
		/* Public reconstruction of (s1, s2), as vrfy.c:50-57 does. */
		if (yuanyang_decode_signature_s1(s1, sn, snlen) != 0
			|| yuanyang_hash_message_with_public_key(seed, msg, sizeof msg, h) != 0
			|| yuanyang_hash_to_challenge(c, sn, seed) != 0) {
			bad++;
			continue;
		}
		yuanyang_mul_mod_xn_plus_1(hs1, h, s1);
		for (int i = 0; i < D; i++) {
			unsigned t = ((unsigned)c[i] + (unsigned)hs1[i]) % YUANYANG_Q;

			s1d[i] = s1[i];
			s2d[i] = yuanyang_center_lift_q((uint16_t)t);
			b0d[i] = rec_x[2 * i] >= 1;
			b1d[i] = rec_x[2 * i + 1] >= 1;
			sum_s1[i] += s1d[i];
			sum_s2[i] += s2d[i];
			sum_b0[i] += b0d[i];
			sum_b1[i] += b1d[i];
		}
		adj_corr(tmp, s1d, b0d);
		for (int i = 0; i < D; i++) c00[i] += tmp[i];
		adj_corr(tmp, s2d, b1d);
		for (int i = 0; i < D; i++) c11[i] += tmp[i];
		adj_corr(tmp, s1d, b1d);
		for (int i = 0; i < D; i++) c01[i] += tmp[i];
	}
	long m = n - bad;
	if (m < 1000 || verified != (n < 100 ? n : 100)) {
		printf("NOT CONFIRMED sign-34-7: %ld signatures, %ld of the first verified\n",
			m, verified);
		return 1;
	}

	/* Centre: E[(s - Es) * adj(b - Eb)] = E[s * adj(b)] - Es * adj(Eb). */
	{
		static double ms1[YUANYANG_D], ms2[YUANYANG_D], mb0[YUANYANG_D], mb1[YUANYANG_D];

		for (int i = 0; i < D; i++) {
			ms1[i] = sum_s1[i] / m;
			ms2[i] = sum_s2[i] / m;
			mb0[i] = sum_b0[i] / m;
			mb1[i] = sum_b1[i] / m;
		}
		adj_corr(tmp, ms1, mb0);
		for (int i = 0; i < D; i++) a00[i] = L * (c00[i] / m - tmp[i]) / (D * cxb);
		adj_corr(tmp, ms2, mb1);
		for (int i = 0; i < D; i++) a11[i] = L * (c11[i] / m - tmp[i]) / (D * cxb);
		adj_corr(tmp, ms1, mb1);
		for (int i = 0; i < D; i++) a01[i] = L * (c01[i] / m - tmp[i]) / (D * cxb);
	}

	/* u_est = (sigma^2 - 1) - A00 * adj(A00), with A00 made self-adjoint. */
	sym[0] = a00[0];
	for (int i = 1; i < D; i++) {
		sym[i] = 0.5 * (a00[i] - a00[D - i]);
	}
	adj_corr(u_est, sym, sym);
	double se = 0, maxe = 0;
	int exact = 0;
	for (int i = 0; i < D; i++) {
		u_est[i] = (i == 0 ? SIGMA_SQ - 1.0 : 0.0) - u_est[i];
		double e = u_est[i] - u_true[i];
		se += e * e;
		if (fabs(e) > maxe) maxe = fabs(e);
		exact += lrint(u_est[i]) == lrint(u_true[i]);
	}
	double r00 = corr_nc(a00, t00), r11 = corr_nc(a11, t11);
	double rctl = corr_nc(a00, o00), ru = corr_nc(u_est, u_true);
	printf("%ld signatures (%ld of the first %ld verified); key A00 constant %.2f, non-constant rms %.3f\n",
		m, verified, n < 100 ? n : 100, t00[0], rms_nc(t00));
	printf("A00 estimate: constant %.2f, r(non-constant) = %.4f; unrelated-key control r = %.4f\n",
		a00[0], r00, rctl);
	printf("A11 estimate: r(non-constant) = %.4f; control s1 vs x1 bits: A01 rms %.3f vs A00 rms %.3f\n",
		r11, rms_nc(a01), rms_nc(a00));
	printf("f f* + g g*: true constant %.0f, estimate %.1f; r(non-constant) = %.4f, RMSE %.2f, max error %.1f, %d/%d coefficients exact after rounding\n",
		u_true[0], u_est[0], ru, sqrt(se / D), maxe, exact, D);

	int ok = r00 > 0.9 && r11 > 0.9 && ru > 0.9 && fabs(rctl) < 0.3
		&& rms_nc(a01) < 0.5 * rms_nc(a00);
	if (!ok) {
		printf("NOT CONFIRMED sign-34-7: estimate or control outside bounds\n");
		return 1;
	}
	printf("ATTACK sign-34-7 yuanyang-512 CONFIRMED: perfect sign-branch trace + %ld public signatures give A00 (r=%.3f) and f f*+g g* (RMSE %.2f, %d/%d exact); unrelated-key r=%.3f\n",
		m, r00, sqrt(se / D), exact, D, rctl);
	return 0;
}
