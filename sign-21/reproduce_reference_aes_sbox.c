/* ReSolveD-alpha reference trees: two PRG calls under two secret keys, marked
 * undefined for Valgrind Memcheck, as in noise sampling (rsd.c:42) and the BAVC
 * tree. Built with -DCSP=<160|256|384|512>. */
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "prg.h"
int main(int argc, char** argv) {
  const int control = argc > 1 && strcmp(argv[1], "control") == 0;
  unsigned char k1[64], k2[64], iv[16] = {1, 2, 3}, out[64];
  unsigned s = 0;
  for (unsigned i = 0; i < sizeof k1; i++) { k1[i] = (unsigned char)(17 * i + 5); k2[i] = (unsigned char)(29 * i + 3); }
  if (!control) { VALGRIND_MAKE_MEM_UNDEFINED(k1, sizeof k1); VALGRIND_MAKE_MEM_UNDEFINED(k2, sizeof k2); }
  prg(k1, iv, 0, out, CSP, CSP / 8);
  VALGRIND_MAKE_MEM_DEFINED(out, sizeof out); s += out[0];
  prg(k2, iv, 0, out, CSP, CSP / 8);
  VALGRIND_MAKE_MEM_DEFINED(out, sizeof out); s += out[0];
  printf("checksum %u\n", s);
  return 0;
}
