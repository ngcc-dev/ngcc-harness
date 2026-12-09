/*
 * YuanYang.DSA Delta1 cosine witness driver (sign-34-8).
 *
 * Built by sign-34/reproduce_theta_cosine.sh in two forms.
 *
 * -DTHETA_GRID: linked with one tree's fpr.c.  Evaluates fpr_cos_2pi_q62(c),
 *   the cosine that theta_div_q62() uses, against cos(2 pi c) on the grid
 *   c = k/1000 + 1/7000, |c| <= 2000.  Control: the same file's fpr_cos_2pi()
 *   on the same grid.
 *
 * default: linked with an unmodified reference tree and
 *   -Wl,--wrap=fpr_cos_2pi_q62, so every call from theta_div_q62() passes
 *   through a read-only recorder that returns the original value.  One key
 *   signs N messages.  For each sampling attempt (2d calls) it accumulates, in
 *   double precision,
 *     Lc = sum ln(min(1, 1 + (code - 1) * den))        implemented Delta1
 *     Lf = sum ln(1 + (cos(2 pi c) - 1) * den)         same constant, true cosine
 *     Ls = sum ln(1 + (cos(2 pi c) - 1) * 2/(1/r + r + 2)), r = exp(-2 pi^2 eta^2)
 *   where den is the tree's theta_den[0].  With -DNOWRAP the recorder is
 *   omitted (identity control).
 *
 * usage: drv N seed eta
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdint.h>
#include "yuanyang_inner.h"

#define FPR_SCALE 8796093022208.0          /* 2^43 */
#define Q62_SCALE 4611686018427387904.0    /* 2^62 */

#ifdef THETA_GRID
int main(void)
{
	long n = 0, bad = 0;
	double maxd = 0, maxctl = 0;
	const double cs[] = { 0.25, 0.5, 1.5, 37.5 };

	for (unsigned i = 0; i < sizeof cs / sizeof cs[0]; i++) {
		fpr x;
		x.v = (uint64_t)(int64_t)llround(cs[i] * FPR_SCALE);
		printf("c=%g code=%+.6f cos(2*pi*c)=%+.6f\n", cs[i],
			(double)fpr_cos_2pi_q62(x).v / Q62_SCALE, cos(2 * M_PI * cs[i]));
	}
	for (int64_t k = -2000000; k <= 2000000; k++) {
		double c = (double)k / 1000.0 + 1.0 / 7000.0, d, e;
		fpr x;
		x.v = (uint64_t)(int64_t)llround(c * FPR_SCALE);
		d = fabs((double)fpr_cos_2pi_q62(x).v / Q62_SCALE - cos(2 * M_PI * c));
		e = fabs((double)(int64_t)fpr_cos_2pi(x).v / FPR_SCALE - cos(2 * M_PI * c));
		n++;
		bad += d > 0.01;
		if (d > maxd) maxd = d;
		if (e > maxctl) maxctl = e;
	}
	printf("grid n=%ld wrong=%.1f%% max=%.3f control_max=%.1e\n", n, 100.0 * bad / n, maxd, maxctl);
	return 0;
}
#else
#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

#ifndef NOWRAP
static double den_code, den_spec;
static long ncalls, nwrong, nbig, k, natt;
static double Lc, Lf, Ls;
static double s[4], s2[4];

fpr_q62 __real_fpr_cos_2pi_q62(fpr x);

fpr_q62 __wrap_fpr_cos_2pi_q62(fpr x)
{
	fpr_q62 r = __real_fpr_cos_2pi_q62(x);
	double c = (double)(int64_t)x.v / FPR_SCALE;
	double code = (double)r.v / Q62_SCALE;
	double t = cos(2 * M_PI * c);

	ncalls++;
	nwrong += fabs(code - t) > 0.01;
	nbig += fabs(c) > 1.41421356;
	if (code < 1.0)
		Lc += log1p((code - 1.0) * den_code);
	Lf += log1p((t - 1.0) * den_code);
	Ls += log1p((t - 1.0) * den_spec);
	if (++k == 2 * (long)YUANYANG_D) {
		double v[4] = { Lc - Lf, Lf, Ls, Lf - Ls };
		for (int i = 0; i < 4; i++) {
			s[i] += v[i];
			s2[i] += v[i] * v[i];
		}
		natt++;
		k = 0;
		Lc = Lf = Ls = 0;
	}
	return r;
}

static double sd(int i)
{
	double m = s[i] / natt, v = s2[i] / natt - m * m;
	return v > 0 ? sqrt(v) : 0;
}
#endif

int main(int argc, char **argv)
{
	int n = argc > 1 ? atoi(argv[1]) : 100, ok = 0;
	double eta = argc > 3 ? atof(argv[3]) : 1.026;
	unsigned char seed[48] = { 0 }, m[16];
	static unsigned char pk[40000], sk[200000], sn[40000];
	unsigned long long pl = sizeof pk, sl = sizeof sk, nl;
	uint32_t h = 2166136261u;

#ifndef NOWRAP
	double r = exp(-2 * M_PI * M_PI * eta * eta);
	den_spec = 2.0 / (1.0 / r + r + 2.0);
	den_code = (double)fpr_q62_yuanyang_theta_den[0].v / Q62_SCALE;
#else
	(void)eta;
#endif
	seed[0] = (unsigned char)(argc > 2 ? atoi(argv[2]) : 1);
	seed[1] = 0x5a;
	init_random_number(&drng_algorithm, seed, 48);
	if (sig_keygen(pk, &pl, sk, &sl))
		return 2;
	for (int i = 0; i < n; i++) {
		memset(m, 0, sizeof m);
		m[0] = (unsigned char)i;
		m[1] = (unsigned char)(i >> 8);
		nl = sizeof sn;
		if (sig_sign(sk, sl, m, sizeof m, sn, &nl))
			return 2;
		if (i == 0)
			for (unsigned long long j = 0; j < nl; j++)
				h = (h ^ sn[j]) * 16777619u;
		ok += sig_verify(pk, pl, sn, nl, m, sizeof m) == 0;
	}
	printf("firstsig=%08x verified=%d/%d\n", h, ok, n);
#ifndef NOWRAP
	if (natt == 0)
		return 2;
	printf("calls=%ld attempts=%ld wrong=%.1f%% beyond_sqrt2=%.1f%%\n",
		ncalls, natt, 100.0 * nwrong / ncalls, 100.0 * nbig / ncalls);
	printf("sd_cos_error=%.2e sd_correction=%.2e sd_spec=%.2e sd_constant_error=%.2e mean_cos_error=%.2e\n",
		sd(0), sd(1), sd(2), sd(3), s[0] / natt);
#endif
	return 0;
}
#endif
