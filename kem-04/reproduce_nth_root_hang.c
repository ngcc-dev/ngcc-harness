/* kem-04: ffi_elt_nth_root(e, 0) returns e^2, so q_polynomial_left_div
 * never terminates when the divisor has q-degree 0.
 *
 * Built with the unmodified sources of one BAG-Piglet tree, linked with
 * -Wl,--wrap=q_polynomial_left_div so that the divisor degree of the last
 * call is recorded. The program
 *   1. generates a key pair and decapsulates an honest ciphertext (control);
 *   2. builds a ciphertext from the public key alone: u = 0, so the decoder
 *      input is v and does not depend on the secret key; v vanishes on the
 *      error part and its prefix makes the inner Gabidulin interpolation
 *      end with V1 of q-degree 0;
 *   3. decapsulates it in a child process with a time limit.
 * Each decapsulation runs in a child; SIGALRM after LIMIT seconds reports
 * a hang together with the degree of the divisor being processed.
 * Output: RESULT <set> honest=<status> crafted=<status> deg_b=<d> calls=<n>
 *   <status> is ok (returned; honest key correct), hang, sigN or rcN.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "KEM_AlgorithmInstance.h"
#include "auxfunc.h"
#include "drng.h"
#include "ffi_elt.h"
#include "ffi_field.h"
#include "ffi_vec.h"
#include "parameters.h"
#include "parsing.h"
#include "q_polynomial.h"

#ifndef PIGLET_LABEL
#define PIGLET_LABEL "BAG-Piglet"
#endif
#ifndef LIMIT
#define LIMIT 3
#endif

DRNG_ctx drng_algorithm;

int __real_q_polynomial_left_div(q_polynomial *q, q_polynomial *r, const q_polynomial *a,
                                 const q_polynomial *b);
static volatile int last_deg_b = -9, n_calls = 0;
static int report_fd = -1;

int __wrap_q_polynomial_left_div(q_polynomial *q, q_polynomial *r, const q_polynomial *a,
                                 const q_polynomial *b)
{
	last_deg_b = b->degree;
	n_calls++;
	return __real_q_polynomial_left_div(q, r, a, b);
}

static void put_int(char *buf, size_t *n, int v)
{
	char t[16];
	int k = 0;
	if (v < 0) {
		buf[(*n)++] = '-';
		v = -v;
	}
	do {
		t[k++] = (char)('0' + v % 10);
		v /= 10;
	} while (v && k < 15);
	while (k)
		buf[(*n)++] = t[--k];
}

static void on_alarm(int sig)
{
	char buf[64];
	size_t n = 0;
	(void)sig;
	put_int(buf, &n, last_deg_b);
	buf[n++] = ' ';
	put_int(buf, &n, n_calls);
	buf[n++] = '\n';
	if (write(report_fd, buf, n) < 0)
		_exit(98);
	_exit(99);
}

/* Returns 0 ok, 1 hang, 2 wrong key, 3 other; fills deg/calls on hang. */
static int run_dec(unsigned char *sk, unsigned long long skl, unsigned char *ct, unsigned long long ctl,
                   const unsigned char *ss_ref, unsigned long long ssl, char *status, size_t sl, int *deg,
                   int *calls)
{
	int fds[2];
	if (pipe(fds))
		return 3;
	fflush(stdout);
	pid_t pid = fork();
	if (pid < 0)
		return 3;
	if (pid == 0) {
		close(fds[0]);
		report_fd = fds[1];
		signal(SIGALRM, on_alarm);
		alarm(LIMIT);
		unsigned char ss[64];
		unsigned long long got = 0;
		int rc = kem_dec(sk, skl, ct, ctl, ss, &got);
		alarm(0);
		if (rc != 0)
			_exit(10 + (rc & 0x7f));
		if (ss_ref && (got != ssl || memcmp(ss, ss_ref, ssl)))
			_exit(6);
		_exit(0);
	}
	close(fds[1]);
	char buf[64] = {0};
	ssize_t r = read(fds[0], buf, sizeof buf - 1);
	close(fds[0]);
	int st = 0;
	waitpid(pid, &st, 0);
	*deg = -9;
	*calls = 0;
	if (WIFSIGNALED(st)) {
		snprintf(status, sl, "sig%d", WTERMSIG(st));
		return 3;
	}
	if (WEXITSTATUS(st) == 99 && r > 0) {
		sscanf(buf, "%d %d", deg, calls);
		snprintf(status, sl, "hang");
		return 1;
	}
	if (WEXITSTATUS(st) == 0) {
		snprintf(status, sl, "ok");
		return 0;
	}
	snprintf(status, sl, "rc%d", WEXITSTATUS(st));
	return WEXITSTATUS(st) == 6 ? 2 : 3;
}

/* Ciphertext from pk only. g is expanded from the public seed pk[0..15]
 * exactly as bag_piglet_pke_decrypt does. A is the q-polynomial of
 * q-degree k' = PARAM_K_Gabidulin vanishing on g[0..k'-1]. With u = 0 and a
 * zero error part, the decoder sees z[i] = v[i]^(2^eps); v[i] is chosen so
 * that z[i] = c * A(g[i]) for k' <= i < n' and 0 below k'. */
static void build_ct(unsigned char *ct, const unsigned char *pk)
{
	unsigned char *xof = malloc(SEEDEXPANDER_MAX_LENGTH);
	if (!xof)
		abort();
	if (pseudoXOF(8ULL * SEEDEXPANDER_MAX_LENGTH, pk, 8ULL * SEEDEXPANDER_SEED_BYTES, xof) != 0)
		abort();
	ffi_vec g = {0}, gp = {0}, zero_k = {0}, v = {0};
	ffi_vec_set_length(&g, PARAM_N * PARAM_N_1);
	ffi_vec_set_g_using_shake(&g, PARAM_N * PARAM_N_1, PARAM_N_, xof);
	ffi_vec_set_length(&gp, PARAM_N_);
	for (unsigned i = 0; i < PARAM_N_; i++)
		ffi_vec_set_coeff(&gp, &g.data[i], i);

	q_polynomial A = {0}, I = {0};
	ffi_vec_set_zero(&zero_k, PARAM_K_Gabidulin);
	if (q_polynomial_init(&A, PARAM_K_Gabidulin) || q_polynomial_init(&I, PARAM_K_Gabidulin - 1))
		abort();
	q_polynomial_set_interpolate_vect_and_zero(&A, &I, &gp, &zero_k, PARAM_K_Gabidulin);

	ffi_elt c = {0}, one = {0}, prod = {0};
	ffi_elt_set_one(&one);
	ffi_elt_set_one(&c);
	ffi_elt_mul(&prod, &A.values.data[PARAM_K_Gabidulin], &c);
	if (ffi_elt_is_zero(&prod) || memcmp(&prod, &one, sizeof one) == 0) {
		ffi_elt_set_zero(&c);
		c.value[0] = 2;
	}

	ffi_vec_set_zero(&v, PARAM_N * PARAM_N_1);
	for (unsigned i = PARAM_K_Gabidulin; i < PARAM_N_; i++) {
		ffi_elt ev = {0}, z = {0};
		q_polynomial_evaluate(&ev, &A, &gp.data[i]);
		ffi_elt_mul(&z, &c, &ev);
		for (unsigned s = 0; s < PARAM_M - PARAM_epsilon; s++)
			ffi_elt_sqr(&z, &z);
		ffi_vec_set_coeff(&v, &z, i);
	}
	ffi_vec u[PARAM_N_1] = {{0}};
	for (int k = 0; k < PARAM_N_1; k++)
		ffi_vec_set_zero(&u[k], PARAM_N);
	memset(ct, 0, CCAKEM_CT_SIZE);
	bag_piglet_cipher_to_string(ct, u, &v);

	for (int k = 0; k < PARAM_N_1; k++)
		ffi_vec_clear(&u[k]);
	ffi_vec_clear(&v);
	ffi_vec_clear(&zero_k);
	ffi_vec_clear(&gp);
	ffi_vec_clear(&g);
	q_polynomial_clear(&A);
	q_polynomial_clear(&I);
	free(xof);
}

int main(void)
{
	unsigned long long pkl = kem_get_pk_len_bytes(), skl = kem_get_sk_len_bytes();
	unsigned long long ctl = kem_get_ct_len_bytes(), ssl = kem_get_ss_len_bytes();
	unsigned char *pk = malloc(pkl), *sk = malloc(skl), *ct = malloc(ctl), *ct2 = malloc(ctl);
	unsigned char ss[64], seed[48];
	char st_h[16], st_c[16];
	int dh, ch, dc, cc;

	if (!pk || !sk || !ct || !ct2 || ssl > sizeof ss)
		return 2;
	for (int i = 0; i < 48; i++)
		seed[i] = (unsigned char)(0x5a ^ i);
	if (init_random_number(&drng_algorithm, seed, sizeof seed))
		return 2;
	ffi_field_init();
	unsigned long long a = 0, b = 0;
	if (kem_keygen(pk, &a, sk, &b) || kem_enc(pk, pkl, ss, &a, ct, &b))
		return 2;
	int rh = run_dec(sk, skl, ct, ctl, ss, ssl, st_h, sizeof st_h, &dh, &ch);
	build_ct(ct2, pk); /* uses pk only */
	int rc = run_dec(sk, skl, ct2, ctl, NULL, ssl, st_c, sizeof st_c, &dc, &cc);
	(void)rh;
	(void)rc;
	printf("RESULT %s honest=%s crafted=%s deg_b=%d calls=%d limit=%ds\n", PIGLET_LABEL, st_h, st_c, dc, cc,
	       LIMIT);
	free(pk);
	free(sk);
	free(ct);
	free(ct2);
	return 0;
}
