/* ReSolveD-alpha chall3 budget with the shipped reference decoder (utils.c) and
 * GF(2^BITS) arithmetic (fields.c). Built with -DPID=<parameter id> -DBITS=<lambda>.
 * 1. Which chall3 bits DecodeAllChall_3 reads and which the grinding check forces to 0.
 * 2. A false witness leaves the verifier residual E*D^2 + e1*D + e0 with E != 0; the
 *    prover chooses a1, a0 so that it vanishes at two admissible D (degree 2), and a
 *    degree-1 residual (E = 0) vanishes at one. */
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include "instances.h"
#include "utils.h"
#include "fields.h"
#define C2(a,b) a##b
#define C(a,b) C2(a,b)
#define FT C(C(bf,BITS),_t)
#define F(op) C(C(bf,BITS),_##op)
#define NB (BITS/8)
/* voleith_impl.c:258-265, checked with grep -F by the caller */
static bool check_challenge_3(const uint8_t* chall_3, unsigned int start, unsigned int lambda) {
  for (unsigned int bit_i = start; bit_i != lambda; ++bit_i)
    if (ptr_get_bit(chall_3, bit_i)) return false;
  return true;
}
static unsigned long long st = 0x243F6A8885A308D3ULL;
static unsigned char rb(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return (unsigned char)(st >> 29); }
static FT rnd(void) { unsigned char b[NB]; for (int i = 0; i < NB; i++) b[i] = rb(); return F(load)(b); }
static FT adm(unsigned lam, unsigned w) { unsigned char b[NB]; for (int i = 0; i < NB; i++) b[i] = rb();
  for (unsigned i = lam - w; i < lam; i++) ptr_set_bit(b, i, 0); return F(load)(b); }
static int eq(FT a, FT b) { unsigned char x[NB], y[NB]; F(store)(x, a); F(store)(y, b); return !memcmp(x, y, NB); }
/* verifier: a0' = qtilde(D) + a1*D, with qtilde(D) = E*D^2 + e1*D + e0 known to the prover */
static int acc(FT E, FT e1, FT e0, FT a1, FT a0, FT D) {
  FT q = F(add)(F(add)(F(mul)(E, F(mul)(D, D)), F(mul)(e1, D)), e0);
  return eq(F(add)(q, F(mul)(a1, D)), a0);
}
int main(void) {
  const sig_paramset_t* p = sig_get_paramset(PID);
  unsigned lam = p->csp, w = p->POWLevel, dec = 0, zero = 0, both = 0;
  for (unsigned j = 0; j < lam; j++) {
    unsigned char c[NB]; uint16_t d[128]; memset(c, 0, NB); memset(d, 0, sizeof d); ptr_set_bit(c, j, 1);
    decode_all_chall_3(d, c, p);
    int u = 0; for (unsigned i = 0; i < p->tau; i++) u |= d[i] != 0;
    int z = !check_challenge_3(c, lam - w, lam);
    dec += u; zero += z; both += u && z;
  }
  FT E = rnd(), e1 = rnd(), e0 = rnd(), z1 = adm(lam, w), z2 = adm(lam, w);
  FT a1 = F(add)(F(mul)(E, F(add)(z1, z2)), e1), a0 = F(add)(F(mul)(E, F(mul)(z1, z2)), e0);
  int r1 = acc(E, e1, e0, a1, a0, z1), r2 = acc(E, e1, e0, a1, a0, z2); unsigned long hits = 0;
  for (int t = 0; t < 100000; t++) hits += acc(E, e1, e0, a1, a0, adm(lam, w));
  unsigned char one[NB]; memset(one, 0, NB); one[0] = 1;   /* degree-1 control: E = 0 */
  FT Z = F(zero)(), b1 = F(add)(e1, F(load)(one)), b0 = F(add)(e0, z1);
  int c1 = acc(Z, e1, e0, b1, b0, z1), c2 = acc(Z, e1, e0, b1, b0, z2);
  /* lambda w decoded zero overlap root1 root2 random-hits deg1-root deg1-second */
  printf("%u %u %u %u %u %d %d %lu %d %d\n", lam, w, dec, zero, both, r1, r2, hits, c1, c2);
  return 0;
}
