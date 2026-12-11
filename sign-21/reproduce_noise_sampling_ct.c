/* ReSolveD-alpha reference trees: expand the noise vector once with the secret
 * seed marked undefined for Valgrind Memcheck. Built with -DPID=<parameter id>. */
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "instances.h"
#include "rsd.h"
int main(int argc, char** argv) {
  const int control = argc > 1 && strcmp(argv[1], "control") == 0;
  const sig_paramset_t* p = sig_get_paramset(PID);
  unsigned char seed_sk[64], seed_pk[64], wit[2048];
  for (unsigned i = 0; i < sizeof seed_sk; i++) { seed_sk[i] = (unsigned char)(17 * i + 5); seed_pk[i] = (unsigned char)i; }
  if (!control) VALGRIND_MAKE_MEM_UNDEFINED(seed_sk, p->csp / 8);
  rsd_extend_witness(wit, seed_sk, seed_pk, p);
  printf("noise blocks %u\n", p->rsd_noise_weight);
  return 0;
}
