/* kem-25 NEV-D3 witness driver: secret-key recovery from rejected honest ciphertexts, one NTT
 * slot at a time.  Built with -DPARAMS=9 -DUSE_ICCS (and -DIS_AVX2 for the AVX2 tree) against
 * the unmodified sources, with OpenMP.
 *
 * A key comes from kem_cca_keygen under a seeded ICCS DRBG; f is its NTT-domain secret
 * (poly_frombytes(sk), as in ow_pke_dec).  Decapsulation computes f*v slot by slot, and an
 * honest ciphertext v is uniform in [0,q) there.  The oracle is simulated white-box: v is
 * drawn uniformly for one slot j and kept when poly_mont_mul's block-3/11 sums (sB, r11) leave
 * int16; every kept v is then re-checked with the unmodified poly_mont_mul against an exact
 * product.  Decoys (rejections caused by other slots) are uniform v.
 *
 * Recovery of the 16 coefficients of the slot (no knowledge of f is used):
 *  1. middle pairs (4,5),(6,7),(8,9),(10,11): add3 = X(a,va)^2 + X(b,vb)^2 + X(a+b,va+vb)^2,
 *     X(c,v) = montgomery_reduce(c v), summed over all samples through histograms for all q^2
 *     pairs and normalised by its exact mean and variance under uniform v; keep the top K;
 *  2. t9 = X_a^2 + X_b^2 + (X_s - X_a - X_b)^2 over the samples for the K survivors, with
 *     the exact uniform mean; the best pair is taken;
 *  3. C = t0_11 - t2_3 from the recovered middle; samples with |C| >= TAG are kept (TAG = 0
 *     keeps all); each outer coefficient k in 0..3, 12..15 is scored by d^2 + 2 sgn C d with d
 *     its own Karatsuba terms, then the best 4-tuple per side among the top 12 each.
 *
 * Modes:  selftest IMPL                              predicate vs unmodified code near the boundary
 *         recover IMPL KEYSEED SLOT NWRAPS D TAG SEED   prints the result; exit 0 iff 16/16
 *         control IMPL KEYSEED SLOT NSAMP SEED          same recovery on uniform v (no wraps) */
#include <immintrin.h>
#include <math.h>
#include <omp.h>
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
void poly_mont_mul(poly *r, const poly *a, const poly *b);
#define Q PARAM_Q
#ifdef IS_AVX2
#define AVX 1
#else
#define AVX 0
#endif

/* ---------- scalar arithmetic as in reduce.h ---------- */
static inline int32_t mr(int32_t a)
{
	int16_t t = (int16_t)((int16_t)a * QINV);
	return (int16_t)((a - (int32_t)t * Q) >> 16);
}
static inline int32_t bar(int32_t a)
{
	int16_t x = (int16_t)a, t = (int16_t)(((int32_t)20159 * x + (1 << 25)) >> 26);
	return (int16_t)(x - t * Q);
}
static inline int32_t mul4r3(const int32_t a[4], const int32_t b[4])
{
	return mr((a[0] + a[1] + a[2] + a[3]) * (b[0] + b[1] + b[2] + b[3])) - mr((a[0] + a[2]) * (b[0] + b[2]))
	       - mr((a[1] + a[3]) * (b[1] + b[3])) - mr((a[0] + a[1]) * (b[0] + b[1])) - mr((a[2] + a[3]) * (b[2] + b[3]))
	       + mr(a[0] * b[0]) + mr(a[1] * b[1]) + mr(a[2] * b[2]) + mr(a[3] * b[3]);
}
/* blocks 3 and 11 of one slot of poly_mont_mul leave int16 (sB before montgomery_reduce, r11 at the output) */
static int wraps_311(const int32_t f[16], const int32_t v[16], int16_t y)
{
	int32_t fs0[4], fs1[4], vs0[4], vs1[4], t03, t011, t23, t211, t13, t111, sA, sB, r11;
	int i;
	for (i = 0; i < 4; i++) {
		fs0[i] = f[i] + f[8 + i]; fs1[i] = f[4 + i] + f[12 + i]; vs0[i] = v[i] + v[8 + i]; vs1[i] = v[4 + i] + v[12 + i];
		if (AVX) { fs0[i] = bar(fs0[i]); fs1[i] = bar(fs1[i]); vs0[i] = bar(vs0[i]); vs1[i] = bar(vs1[i]); }
	}
	t03 = mul4r3(f, v); t011 = mul4r3(f + 4, v + 4); t23 = mul4r3(f + 8, v + 8); t211 = mul4r3(f + 12, v + 12);
	t13 = mul4r3(fs0, vs0); t111 = mul4r3(fs1, vs1);
	sA = t011 + t13 - t03 - t23; sB = t111 - t011 - t211 + t23; r11 = sA + mr(t211 * y);
	return sB < -32768 || sB > 32767 || r11 < -32768 || r11 > 32767;
}
/* exact slot product mod q, as poly_mont_mul should return it: 2^-16 (lo_k + Y 2^-16 hi_k) */
static int64_t rinv;
static int real_wrong(const poly *F, int j, const int32_t v[16])
{
	static poly V, R;
	int64_t lo[16] = {0}, hi[16] = {0}, ym;
	int i, l, bad = 0;
	memset(&V, 0, sizeof V);
	for (i = 0; i < 16; i++) V.coeffs[i * NTT_DIM + j] = (int16_t)v[i];
	poly_mont_mul(&R, F, &V);
	for (i = 0; i < 16; i++)
		for (l = 0; l < 16; l++) {
			int64_t p = (int64_t)F->coeffs[i * NTT_DIM + j] * v[l];
			if (i + l < 16) lo[i + l] += p; else hi[i + l - 16] += p;
		}
	ym = ((NTT_Y[j] % Q + Q) % Q) * rinv % Q;
	for (i = 0; i < 16; i++) {
		int64_t x = ((lo[i] % Q + Q) % Q + ym * ((hi[i] % Q + Q) % Q)) % Q, g = R.coeffs[i * NTT_DIM + j] % Q;
		x = x * rinv % Q; if (g < 0) g += Q;
		bad |= g != x;
	}
	return bad;
}

/* ---------- 16-lane generator (same arithmetic in AVX2 lanes) ---------- */
typedef struct { __m256i a, aq; } cst;
typedef struct { cst s0, s1, s2, s3, s01, s23, s02, s13, s0123; } k4;
typedef struct { k4 f0, f4, f8, f12, fs0, fs1; cst y; } kslot;
static cst mkc(int32_t a) { cst c; c.a = _mm256_set1_epi16((int16_t)a); c.aq = _mm256_set1_epi16((int16_t)(a * QINV)); return c; }
static k4 mk4(const int32_t a[4])
{
	k4 k;
	k.s0 = mkc(a[0]); k.s1 = mkc(a[1]); k.s2 = mkc(a[2]); k.s3 = mkc(a[3]);
	k.s01 = mkc(a[0] + a[1]); k.s23 = mkc(a[2] + a[3]); k.s02 = mkc(a[0] + a[2]); k.s13 = mkc(a[1] + a[3]);
	k.s0123 = mkc(a[0] + a[1] + a[2] + a[3]);
	return k;
}
static inline __m256i mrv(cst c, __m256i b)
{
	__m256i t = _mm256_mullo_epi16(b, c.aq);
	return _mm256_sub_epi16(_mm256_mulhi_epi16(c.a, b), _mm256_mulhi_epi16(t, _mm256_set1_epi16(Q)));
}
static inline __m256i mul4v(const k4 *k, __m256i b0, __m256i b1, __m256i b2, __m256i b3)
{
	__m256i b02 = _mm256_add_epi16(b0, b2), b13 = _mm256_add_epi16(b1, b3), r;
	r = mrv(k->s0123, _mm256_add_epi16(b02, b13));
	r = _mm256_sub_epi16(r, mrv(k->s02, b02)); r = _mm256_sub_epi16(r, mrv(k->s13, b13));
	r = _mm256_sub_epi16(r, mrv(k->s01, _mm256_add_epi16(b0, b1))); r = _mm256_sub_epi16(r, mrv(k->s23, _mm256_add_epi16(b2, b3)));
	r = _mm256_add_epi16(r, mrv(k->s0, b0)); r = _mm256_add_epi16(r, mrv(k->s1, b1));
	r = _mm256_add_epi16(r, mrv(k->s2, b2)); return _mm256_add_epi16(r, mrv(k->s3, b3));
}
static inline __m256i barv(__m256i x)
{
	__m256i d = _mm256_srai_epi16(_mm256_add_epi16(_mm256_mulhi_epi16(x, _mm256_set1_epi16(20159)), _mm256_set1_epi16(512)), 10);
	return _mm256_sub_epi16(x, _mm256_mullo_epi16(d, _mm256_set1_epi16(Q)));
}
static void mkslot(kslot *K, const int32_t f[16], int16_t y)
{
	int32_t fs0[4], fs1[4];
	int i;
	for (i = 0; i < 4; i++) {
		fs0[i] = f[i] + f[8 + i]; fs1[i] = f[4 + i] + f[12 + i];
		if (AVX) { fs0[i] = bar(fs0[i]); fs1[i] = bar(fs1[i]); }
	}
	K->f0 = mk4(f); K->f4 = mk4(f + 4); K->f8 = mk4(f + 8); K->f12 = mk4(f + 12);
	K->fs0 = mk4(fs0); K->fs1 = mk4(fs1); K->y = mkc(y);
}
typedef struct { __m256i s0, s1, s2, s3; } vrng; /* xoshiro256+ in four 64-bit lanes */
static inline __m256i vnext(vrng *r)
{
	__m256i res = _mm256_add_epi64(r->s0, r->s3), t = _mm256_slli_epi64(r->s1, 17);
	r->s2 = _mm256_xor_si256(r->s2, r->s0); r->s3 = _mm256_xor_si256(r->s3, r->s1);
	r->s1 = _mm256_xor_si256(r->s1, r->s2); r->s0 = _mm256_xor_si256(r->s0, r->s3);
	r->s2 = _mm256_xor_si256(r->s2, t);
	r->s3 = _mm256_or_si256(_mm256_slli_epi64(r->s3, 45), _mm256_srli_epi64(r->s3, 19));
	return res;
}
static uint64_t smix(uint64_t *x)
{
	uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL; z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return z ^ (z >> 31);
}
static void vseed(vrng *r, uint64_t seed)
{
	uint64_t x = seed, a[16];
	int i;
	for (i = 0; i < 16; i++) a[i] = smix(&x);
	r->s0 = _mm256_loadu_si256((__m256i *)a); r->s1 = _mm256_loadu_si256((__m256i *)(a + 4));
	r->s2 = _mm256_loadu_si256((__m256i *)(a + 8)); r->s3 = _mm256_loadu_si256((__m256i *)(a + 12));
}
static inline __m256i vuq(vrng *r) /* floor(x q / 2^32), x 32 random bits, 16 lanes */
{
	const __m256i q = _mm256_set1_epi16(Q);
	__m256i rh = vnext(r), rl = vnext(r), lo = _mm256_mullo_epi16(rh, q), s = _mm256_add_epi16(lo, _mm256_mulhi_epu16(rl, q));
	return _mm256_add_epi16(_mm256_add_epi16(_mm256_mulhi_epu16(rh, q), _mm256_set1_epi16(1)),
	                        _mm256_cmpeq_epi16(_mm256_max_epu16(s, lo), s));
}
static inline __m256i w32(__m256i x, int h) { return _mm256_cvtepi16_epi32(h ? _mm256_extracti128_si256(x, 1) : _mm256_castsi256_si128(x)); }
static unsigned batch(const kslot *K, vrng *r, __m256i v[16])
{
	__m256i vs0[4], vs1[4], t03, t011, t23, t211, t13, t111, m11, off = _mm256_set1_epi32(32768);
	unsigned m = 0;
	int i, h;
	for (i = 0; i < 16; i++) v[i] = vuq(r);
	for (i = 0; i < 4; i++) {
		vs0[i] = _mm256_add_epi16(v[i], v[8 + i]); vs1[i] = _mm256_add_epi16(v[4 + i], v[12 + i]);
		if (AVX) { vs0[i] = barv(vs0[i]); vs1[i] = barv(vs1[i]); }
	}
	t03 = mul4v(&K->f0, v[0], v[1], v[2], v[3]); t011 = mul4v(&K->f4, v[4], v[5], v[6], v[7]);
	t23 = mul4v(&K->f8, v[8], v[9], v[10], v[11]); t211 = mul4v(&K->f12, v[12], v[13], v[14], v[15]);
	t13 = mul4v(&K->fs0, vs0[0], vs0[1], vs0[2], vs0[3]); t111 = mul4v(&K->fs1, vs1[0], vs1[1], vs1[2], vs1[3]);
	m11 = mrv(K->y, t211);
	for (h = 0; h < 2; h++) {
		__m256i a = _mm256_add_epi32(_mm256_sub_epi32(_mm256_sub_epi32(_mm256_add_epi32(w32(t011, h), w32(t13, h)), w32(t03, h)), w32(t23, h)), w32(m11, h));
		__m256i b = _mm256_add_epi32(_mm256_sub_epi32(_mm256_sub_epi32(w32(t111, h), w32(t011, h)), w32(t211, h)), w32(t23, h));
		__m256i o = _mm256_or_si256(_mm256_srli_epi32(_mm256_add_epi32(a, off), 16), _mm256_srli_epi32(_mm256_add_epi32(b, off), 16));
		m |= (unsigned)_mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpgt_epi32(o, _mm256_setzero_si256()))) << (8 * h);
	}
	return m;
}

/* ---------- key ---------- */
static poly F;
static void load_key(uint64_t ks)
{
	static uint8_t pk[KEM_CCA_PK_BYTES], sk[KEM_CCA_SK_BYTES];
	unsigned char seed[48];
	memset(seed, 0, sizeof seed);
	memcpy(seed, "NGCC-kem25-D3-recovery", 22);
	memcpy(seed + 24, &ks, 8);
	init_random_number(&drng_algorithm, seed, sizeof seed);
	kem_cca_keygen(pk, sk);
	poly_frombytes(&F, sk);
}

/* ---------- samples: genuine wraps of slot j, deterministic in (seed, chunk) ---------- */
typedef struct { int16_t v[16]; } smp;
#define CHUNK_BATCHES (1L << 21) /* 2^25 slot trials per chunk */
static smp *collect(const int32_t f[16], int j, long want, uint64_t seed, unsigned long long *trials)
{
	smp *out = malloc(sizeof(smp) * (want + 4096));
	long have = 0, c0 = 0;
	const int P = 64;
	kslot K;
	mkslot(&K, f, NTT_Y[j]);
	*trials = 0;
	while (have < want) {
		static smp buf[64][256];
		static int nb[64];
		int c;
#pragma omp parallel for schedule(dynamic, 1)
		for (c = 0; c < P; c++) {
			vrng r; __m256i v[16]; long b;
			vseed(&r, seed ^ ((uint64_t)(c0 + c) * 0xd6e8feb86659fd93ULL));
			nb[c] = 0;
			for (b = 0; b < CHUNK_BATCHES; b++) {
				unsigned m = batch(&K, &r, v);
				if (m) {
					int l, i; int16_t t[16][16];
					for (i = 0; i < 16; i++) _mm256_storeu_si256((__m256i *)t[i], v[i]);
					for (l = 0; l < 16; l++) if (((m >> l) & 1) && nb[c] < 256) { for (i = 0; i < 16; i++) buf[c][nb[c]].v[i] = t[i][l]; nb[c]++; }
				}
			}
		}
		for (c = 0; c < P && have < want; c++) {
			int i;
			for (i = 0; i < nb[c] && have < want; i++) out[have++] = buf[c][i];
			*trials += (unsigned long long)CHUNK_BATCHES * 16;
		}
		c0 += P;
	}
	return out;
}

/* ---------- recovery ---------- */
static int16_t *X1, *X2; /* X1[c*Q+v] = mr(c v); X2[s*2Q+t] = mr(s t) */
static double m1[Q], mu1[Q], s1[Q], mu2[2 * Q], s2[2 * Q];
static void tables(void)
{
	int c;
	X1 = malloc(sizeof(int16_t) * Q * Q); X2 = malloc(sizeof(int16_t) * 4 * Q * Q);
#pragma omp parallel for
	for (c = 0; c < Q; c++) {
		double a = 0, b = 0, d = 0; int v;
		for (v = 0; v < Q; v++) { double x = mr(c * v); X1[c * Q + v] = (int16_t)x; a += x; b += x * x; d += x * x * x * x; }
		m1[c] = a / Q; mu1[c] = b / Q; s1[c] = d / Q - mu1[c] * mu1[c];
	}
#pragma omp parallel for
	for (c = 0; c < 2 * Q; c++) {
		double b = 0, d = 0; int t;
		for (t = 0; t < 2 * Q; t++) {
			double x = mr(c * t), w = t <= 2 * Q - 2 ? (double)(t < Q ? t + 1 : 2 * Q - 1 - t) / ((double)Q * Q) : 0;
			X2[c * 2 * Q + t] = (int16_t)x; b += w * x * x; d += w * x * x * x * x;
		}
		mu2[c] = b; s2[c] = d - b * b;
	}
}
typedef struct { int a, b; double z; } pc;
static int cmp_pc(const void *x, const void *y) { double a = ((const pc *)x)->z, b = ((const pc *)y)->z; return a < b ? 1 : a > b ? -1 : 0; }
static float kth(float *a, long n, long k) /* k-th largest, destroys a */
{
	long lo = 0, hi = n - 1;
	while (lo < hi) {
		float p = a[(lo + hi) / 2]; long i = lo, j = hi;
		while (i <= j) { while (a[i] > p) i++; while (a[j] < p) j--; if (i <= j) { float t = a[i]; a[i] = a[j]; a[j] = t; i++; j--; } }
		if (k - 1 <= j) hi = j; else if (k - 1 >= i) lo = i; else break;
	}
	return a[k - 1];
}
/* samples: genuine g[0..NG) interleaved with decoys: sample n is genuine iff n % D == 0 */
static const smp *G; static long NG, D; static uint64_t DSEED;
static smp *S; /* all NG*D samples, materialised by recover() */
static inline void gen_sample(long n, int32_t v[16])
{
	int k;
	if (n % D == 0) { for (k = 0; k < 16; k++) v[k] = G[n / D].v[k]; return; }
	{ uint64_t x = DSEED ^ (uint64_t)n * 0x9e3779b97f4a7c15ULL; for (k = 0; k < 16; k++) v[k] = (int32_t)(((smix(&x) >> 32) * Q) >> 32); }
}
static inline void sample(long n, int32_t v[16]) { int k; for (k = 0; k < 16; k++) v[k] = S[n].v[k]; }
static int recover(const int32_t f[16], int tag, long K, int rec[16], int verbose)
{
	long N = NG * D, n;
	int p, k, tot = 0;
	static double H[8][Q], HS[4][2 * Q];
	S = realloc(S, sizeof(smp) * N);
	for (n = 0; n < N; n++) { int32_t v[16]; gen_sample(n, v); for (k = 0; k < 16; k++) S[n].v[k] = (int16_t)v[k]; }
	memset(H, 0, sizeof H); memset(HS, 0, sizeof HS);
	for (n = 0; n < N; n++) {
		int32_t v[16]; sample(n, v);
		for (p = 0; p < 8; p++) H[p][v[4 + p]] += 1;
		for (p = 0; p < 4; p++) HS[p][v[4 + 2 * p] + v[5 + 2 * p]] += 1;
	}
	for (p = 0; p < 4; p++) {
		int ka = 4 + 2 * p, kb = ka + 1, c, ta = (Q - f[ka]) % Q, tb = (Q - f[kb]) % Q;
		static double Sa[Q], Sb[Q], Ss[2 * Q];
		float *z = malloc(sizeof(float) * Q * Q), *zc = malloc(sizeof(float) * Q * Q), thr;
		pc *top = malloc(sizeof(pc) * (K + 64));
		long idx, nt = 0, r1 = 1, r2 = 1, j;
#pragma omp parallel for
		for (c = 0; c < Q; c++) {
			double a = 0, b = 0; int v;
			for (v = 0; v < Q; v++) { double x = X1[c * Q + v]; a += H[2 * p][v] * x * x; b += H[2 * p + 1][v] * x * x; }
			Sa[c] = a; Sb[c] = b;
		}
#pragma omp parallel for
		for (c = 0; c < 2 * Q - 1; c++) {
			double a = 0; int t;
			for (t = 0; t < 2 * Q - 1; t++) { double x = X2[c * 2 * Q + t]; a += HS[p][t] * x * x; }
			Ss[c] = a;
		}
#pragma omp parallel for
		for (idx = 0; idx < (long)Q * Q; idx++) {
			int a = (int)(idx / Q), b = (int)(idx % Q), s = a + b;
			double var = s1[a] + s1[b] + s2[s];
			z[idx] = var > 0 ? (float)((Sa[a] + Sb[b] + Ss[s] - N * (mu1[a] + mu1[b] + mu2[s])) / sqrt(N * var)) : -1e30f;
		}
		for (idx = 0; idx < (long)Q * Q; idx++) { r1 += z[idx] > z[(long)f[ka] * Q + f[kb]]; r2 += z[idx] > z[(long)ta * Q + tb]; }
		memcpy(zc, z, sizeof(float) * Q * Q);
		thr = kth(zc, (long)Q * Q, K);
		for (idx = 0; idx < (long)Q * Q && nt < K; idx++) if (z[idx] >= thr) { top[nt].a = (int)(idx / Q); top[nt].b = (int)(idx % Q); nt++; }
		/* stage 2 */
#pragma omp parallel for schedule(dynamic, 8)
		for (j = 0; j < nt; j++) {
			int a = top[j].a, b = top[j].b, s = a + b, v;
			const int16_t *ra = X1 + (long)a * Q, *rb = X1 + (long)b * Q, *rs = X2 + (long)s * 2 * Q;
			double pre[2 * Q + 1], ea = 0, eb = 0, mu, sum = 0, sum2 = 0, mean, var;
			long m;
			pre[0] = 0;
			for (v = 0; v < 2 * Q; v++) pre[v + 1] = pre[v] + rs[v];
			for (v = 0; v < Q; v++) { ea += ra[v] * (pre[v + Q] - pre[v]); eb += rb[v] * (pre[v + Q] - pre[v]); }
			mu = 2 * mu1[a] + 2 * mu1[b] + mu2[s] - 2 * ea / ((double)Q * Q) - 2 * eb / ((double)Q * Q) + 2 * m1[a] * m1[b];
			for (m = 0; m < N; m++) {
				int32_t vv[16]; double xa, xb, d, g;
				sample(m, vv);
				xa = ra[vv[ka]]; xb = rb[vv[kb]]; d = rs[vv[ka] + vv[kb]] - xa - xb; g = xa * xa + xb * xb + d * d;
				sum += g; sum2 += g * g;
			}
			mean = sum / N; var = sum2 / N - mean * mean;
			top[j].z = var > 0 ? (mean - mu) / sqrt(var / N) : -1e300;
		}
		qsort(top, nt, sizeof(pc), cmp_pc);
		rec[ka] = top[0].a; rec[kb] = top[0].b;
		if (verbose)
			printf("  pair (%d,%d): stage 1 true rank %ld, twin (q-a,q-b) rank %ld of %ld; stage 2 best z=%.1f, runner-up z=%.1f -> %s\n",
			       ka, kb, r1, r2, (long)Q * Q, top[0].z, top[1].z, rec[ka] == f[ka] && rec[kb] == f[kb] ? "true pair" : "wrong");
		free(z); free(zc); free(top);
	}
	/* stage 3 */
	{
		int32_t (*tv)[16] = malloc(sizeof(int32_t[16]) * N);
		double *C = malloc(sizeof(double) * N);
		long nt = 0, ngt = 0;
		static double sc[16][Q];
		int best[16][12];
		for (n = 0; n < N; n++) {
			int32_t v[16], c; sample(n, v);
			c = mul4r3(rec + 4, v + 4) - mul4r3(rec + 8, v + 8);
			if (tag == 0 || c >= tag || c <= -tag) { memcpy(tv[nt], v, sizeof v); C[nt] = c; nt++; ngt += n % D == 0; }
		}
		if (verbose && tag) printf("  tagging |C| >= %d keeps %ld of %ld genuine and %ld of %ld decoys\n", tag, ngt, NG, nt - ngt, N - NG);
		for (k = 0; k < 16; k++) {
			int part = k < 4 ? k + 8 : k - 8, c, i;
			double sg = k < 4 ? 1.0 : -1.0;
			if (k >= 4 && k < 12) continue;
#pragma omp parallel for
			for (c = 0; c < Q; c++) {
				double acc = 0; long m;
				for (m = 0; m < nt; m++) {
					int32_t fs = c + rec[part], vs = tv[m][k] + tv[m][part];
					if (AVX) { fs = bar(fs); vs = bar(vs); }
					double d = (double)mr(fs * vs) - (double)mr(c * tv[m][k]);
					acc += d * d + 2.0 * sg * C[m] * d;
				}
				sc[k][c] = acc;
			}
			for (i = 0; i < 12; i++) { int bc = -1; for (c = 0; c < Q; c++) { int u, dup = 0; for (u = 0; u < i; u++) dup |= best[k][u] == c; if (!dup && (bc < 0 || sc[k][c] > sc[k][bc])) bc = c; } best[k][i] = bc; }
		}
		for (int side = 0; side < 2; side++) {
			int b = side ? 12 : 0, cc, bestc = 0;
			double sg = side ? -1.0 : 1.0, bs = -1e300, *s4 = malloc(sizeof(double) * 20736);
#pragma omp parallel for schedule(dynamic, 16)
			for (cc = 0; cc < 20736; cc++) {
				int32_t fq[4], fp[4]; int z, x = cc; double acc = 0; long m;
				for (z = 0; z < 4; z++) { fq[z] = best[b + z][x % 12]; x /= 12; fp[z] = side ? rec[4 + z] : rec[8 + z]; }
				for (m = 0; m < nt; m++) {
					int32_t fsum[4], vsum[4], vm[4];
					for (z = 0; z < 4; z++) {
						vm[z] = tv[m][b + z]; fsum[z] = fq[z] + fp[z]; vsum[z] = vm[z] + (side ? tv[m][4 + z] : tv[m][8 + z]);
						if (AVX) { fsum[z] = bar(fsum[z]); vsum[z] = bar(vsum[z]); }
					}
					{ double d = (double)(mul4r3(fsum, vsum) - mul4r3(fq, vm)); acc += d * d + 2.0 * sg * C[m] * d; }
				}
				s4[cc] = acc;
			}
			for (cc = 0; cc < 20736; cc++) if (s4[cc] > bs) { bs = s4[cc]; bestc = cc; }
			for (k = 0; k < 4; k++) { rec[b + k] = best[b + k][bestc % 12]; bestc /= 12; }
			free(s4);
		}
		free(tv); free(C);
	}
	for (k = 0; k < 16; k++) tot += rec[k] == f[k];
	return tot;
}

int main(int argc, char **argv)
{
	const char *mode = argc > 2 ? argv[1] : "";
	int k;
	{ int64_t r = 1, b = 65536 % Q, e = Q - 2; while (e) { if (e & 1) r = r * b % Q; b = b * b % Q; e >>= 1; } rinv = r; }
	if (!strcmp(mode, "selftest")) {
		/* hill-climb v towards sB = +-32768 and r11 = +-32768 for a real key slot; every visited state
		 * near the boundary must give wraps_311 == (unmodified poly_mont_mul differs from exact) */
		long n = 0, pos = 0, bad = 0, ci;
		uint64_t x = 99;
		load_key(1);
		for (ci = 0; ci < 160; ci++) {
			int j = (int)(ci * 37 % NTT_DIM), site = (int)(ci % 4), step;
			int32_t f[16], v[16];
			double ob = -1e9;
			for (k = 0; k < 16; k++) { f[k] = F.coeffs[k * NTT_DIM + j]; v[k] = (int32_t)(((smix(&x) >> 32) * Q) >> 32); }
			for (step = 0; step < 20000 && ob < 33500; step++) {
				int32_t w[16], fs0[4], fs1[4], vs0[4], vs1[4], t011, t23, t211, sA, sB, r11; double o;
				int i;
				memcpy(w, v, sizeof w);
				w[smix(&x) % 16] = (int32_t)(((smix(&x) >> 32) * Q) >> 32);
				for (i = 0; i < 4; i++) {
					fs0[i] = f[i] + f[8 + i]; fs1[i] = f[4 + i] + f[12 + i]; vs0[i] = w[i] + w[8 + i]; vs1[i] = w[4 + i] + w[12 + i];
					if (AVX) { fs0[i] = bar(fs0[i]); fs1[i] = bar(fs1[i]); vs0[i] = bar(vs0[i]); vs1[i] = bar(vs1[i]); }
				}
				t011 = mul4r3(f + 4, w + 4); t23 = mul4r3(f + 8, w + 8); t211 = mul4r3(f + 12, w + 12);
				sA = t011 + mul4r3(fs0, vs0) - mul4r3(f, w) - t23; sB = mul4r3(fs1, vs1) - t011 - t211 + t23; r11 = sA + mr(t211 * NTT_Y[j]);
				o = site == 0 ? sB : site == 1 ? -sB : site == 2 ? r11 : -r11;
				if (o >= ob) {
					ob = o; memcpy(v, w, sizeof v);
					if (ob > 31500) { int p = wraps_311(f, v, NTT_Y[j]), r = real_wrong(&F, j, v); n++; pos += r; bad += p != r; }
				}
			}
		}
		printf("selftest: %ld near-boundary products, %ld wrong in the unmodified poly_mont_mul, %ld disagree with the block-3/11 test\n", n, pos, bad);
		return bad != 0 || pos == 0 || pos == n;
	}
	if (!strcmp(mode, "recover") && argc == 9) {
		uint64_t ks = strtoull(argv[3], 0, 0), seed = strtoull(argv[8], 0, 0);
		int j = atoi(argv[4]), tag = atoi(argv[7]), rec[16], tot;
		long want = atol(argv[5]), i, ver = 0;
		unsigned long long trials;
		int32_t f[16];
		double t0 = omp_get_wtime();
		smp *g;
		D = atol(argv[6]); DSEED = seed * 0x100000001b3ULL;
		load_key(ks);
		for (k = 0; k < 16; k++) f[k] = F.coeffs[k * NTT_DIM + j];
		g = collect(f, j, want, seed, &trials);
		for (i = 0; i < want; i++) { int32_t v[16]; for (k = 0; k < 16; k++) v[k] = g[i].v[k]; ver += real_wrong(&F, j, v); }
		printf("%s key %llu slot %d: %ld simulated rejections in %llu slot trials (%.2e per slot, 1/%.0f per ciphertext over 128 slots); %ld of %ld are wrong products of the unmodified poly_mont_mul (%.0f s)\n",
		       argv[2], (unsigned long long)ks, j, want, trials, (double)want / trials, (double)trials / want / 128, ver, want, omp_get_wtime() - t0);
		if (ver != want) return 3;
		tables();
		G = g; NG = want;
		if (D > 1) printf("  mixed with %ld uniform decoys (slot unknown among %ld)\n", want * (D - 1), D);
		tot = recover(f, tag, D > 1 ? 10000 : 1000, rec, 1);
		printf("  recovered:");
		for (k = 0; k < 16; k++) printf(" %d%s", rec[k], rec[k] == f[k] ? "" : "*");
		printf("\n  %s: %d/16 coefficients of slot %d equal the secret key's (%.0f s)\n", argv[2], tot, j, omp_get_wtime() - t0);
		return tot == 16 ? 0 : 1;
	}
	if (!strcmp(mode, "control") && argc == 7) {
		/* the same recovery on uniform v that do not wrap */
		uint64_t ks = strtoull(argv[3], 0, 0), x = strtoull(argv[6], 0, 0);
		int j = atoi(argv[4]), rec[16], tot;
		long want = atol(argv[5]), i = 0;
		int32_t f[16];
		smp *g = malloc(sizeof(smp) * want);
		load_key(ks);
		for (k = 0; k < 16; k++) f[k] = F.coeffs[k * NTT_DIM + j];
		while (i < want) {
			int32_t v[16];
			for (k = 0; k < 16; k++) v[k] = (int32_t)(((smix(&x) >> 32) * Q) >> 32);
			if (wraps_311(f, v, NTT_Y[j])) continue;
			for (k = 0; k < 16; k++) g[i].v[k] = (int16_t)v[k];
			i++;
		}
		tables();
		G = g; NG = want; D = 1;
		tot = recover(f, 0, 1000, rec, 0);
		printf("control %s key %llu slot %d: %ld uniform non-wrapping samples give %d/16 coefficients\n", argv[2], (unsigned long long)ks, j, want, tot);
		return tot >= 16;
	}
	fprintf(stderr, "usage: selftest IMPL | recover IMPL KEY SLOT NWRAPS D TAG SEED | control IMPL KEY SLOT N SEED\n");
	return 2;
}
