/* kex-07 (Pt2noise parity block) driver: NEV-AKE sessions between the
 * submitted code and a copy whose Pt2noise puts the parity block last (Fig. 6).
 * The copy's symbols carry the prefix spec_ (objcopy); both share the DRBG and
 * hash objects. Key generation does not use Pt2noise, so one key pair per
 * party (from the submitted kex_init_a/b) serves both. usage: ./x sessions */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
typedef unsigned long long ull;
DRNG_ctx drng_algorithm;
#define DECL(p) \
 int p##kex_generate_pass1_msg_a(unsigned char*,ull,unsigned char*,ull,unsigned char*,ull*,unsigned char*,ull*); \
 int p##kex_generate_pass2_msg_b(unsigned char*,ull,unsigned char*,ull,unsigned char*,ull,unsigned char*,ull*,unsigned char*,ull*); \
 int p##kex_derive_ss_a(unsigned char*,ull,unsigned char*,ull,unsigned char*,ull,unsigned char*,ull,unsigned char*,ull*); \
 int p##kex_derive_ss_b(unsigned char*,ull,unsigned char*,ull,unsigned char*,ull,unsigned char*,ull,unsigned char*,ull*);
DECL() DECL(spec_)
int kex_init_a(unsigned char*,ull*,unsigned char*,ull*,unsigned char*,ull*);
int kex_init_b(unsigned char*,ull*,unsigned char*,ull*,unsigned char*,ull*);
ull kex_get_pk_len_bytes(void), kex_get_sk_len_bytes(void), kex_get_sta_len_bytes(void), kex_get_stb_len_bytes(void),
    kex_get_ss_len_bytes(void), kex_get_total_msg_len_bytes(void);
struct impl {
  int (*p1)(unsigned char*,ull,unsigned char*,ull,unsigned char*,ull*,unsigned char*,ull*);
  int (*p2)(unsigned char*,ull,unsigned char*,ull,unsigned char*,ull,unsigned char*,ull*,unsigned char*,ull*);
  int (*da)(unsigned char*,ull,unsigned char*,ull,unsigned char*,ull,unsigned char*,ull,unsigned char*,ull*);
  int (*db)(unsigned char*,ull,unsigned char*,ull,unsigned char*,ull,unsigned char*,ull,unsigned char*,ull*);
};
int main(int argc, char **argv)
{
  const struct impl I[2] = {{kex_generate_pass1_msg_a, kex_generate_pass2_msg_b, kex_derive_ss_a, kex_derive_ss_b},
                            {spec_kex_generate_pass1_msg_a, spec_kex_generate_pass2_msg_b, spec_kex_derive_ss_a, spec_kex_derive_ss_b}};
  const char *nm[2] = {"submitted", "parity-last"};
  int T = argc > 1 ? atoi(argv[1]) : 20;
  ull PK = kex_get_pk_len_bytes(), SK = kex_get_sk_len_bytes(), STA = kex_get_sta_len_bytes(), STB = kex_get_stb_len_bytes();
  ull SS = kex_get_ss_len_bytes(), TOT = kex_get_total_msg_len_bytes(), a, b, c;
  unsigned char *pka = malloc(PK), *ska = malloc(SK), *pkb = malloc(PK), *skb = malloc(SK);
  unsigned char *sta = malloc(STA + 64), *stb = malloc(STB + 64), *m1 = malloc(TOT), *m2 = malloc(TOT);
  unsigned char *ssa = malloc(SS + 64), *ssb = malloc(SS + 64), seed[48];
  for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(13 * i + 2);
  init_random_number(&drng_algorithm, seed, 48);
  int agree[2][2] = {{0}};
  for (int t = 0; t < T; t++) {
    a = PK; b = SK; c = STA; kex_init_a(pka, &a, ska, &b, sta, &c);
    a = PK; b = SK; c = STB; kex_init_b(pkb, &a, skb, &b, stb, &c);
    for (int x = 0; x < 2; x++) for (int y = 0; y < 2; y++) {
      ull m1l = TOT, m2l = TOT, l;
      memset(sta, 0, STA); memset(stb, 0, STB); memset(ssa, 0x11, SS); memset(ssb, 0x22, SS);
      l = STA; I[x].p1(ska, SK, pkb, PK, sta, &l, m1, &m1l);
      l = STB; I[y].p2(skb, SK, pka, PK, m1, m1l, stb, &l, m2, &m2l);
      l = SS; I[x].da(ska, SK, pkb, PK, m2, m2l, sta, STA, ssa, &l);
      l = SS; I[y].db(skb, SK, pka, PK, m1, m1l, stb, STB, ssb, &l);
      agree[x][y] += memcmp(ssa, ssb, SS) == 0;
    }
  }
  for (int x = 0; x < 2; x++) for (int y = 0; y < 2; y++)
    printf("initiator=%s responder=%s agree=%d/%d\n", nm[x], nm[y], agree[x][y], T);
  return 0;
}
