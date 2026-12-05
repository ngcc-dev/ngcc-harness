/* kex-01 ADKEX: kex_derive_ss_a leaves st_A = sk_e || ss_s || m1 in the
 * caller's buffer, although Figure 1 ends with "erase sk_e, m1". Runs honest
 * sessions through the unmodified KEX API and checks, per session:
 *   kept   st_A is byte-identical before and after kex_derive_ss_a
 *   rederive  a later copy of st_A, with the public m2 and pk_B, gives ss_A again
 *   control   the same copy with sk_e and m1 zeroed (the Figure 1 erasure) does not
 *   stB kept  st_B (ss_e || ss_s || T) is unchanged by kex_derive_ss_b and re-derives ss_B */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "KEX_AlgorithmInstance.h"
#include "ADKEX_parameters.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
#define PK (ADKEX_PKBITS / 8)
#define SK (ADKEX_SKBITS / 8)
#define SS (ADKEX_SSBITS / 8)
#define STA (ADKEX_STA_MAX_BITS / 8)
#define STB (ADKEX_STB_MAX_BITS / 8)
#define M1 (ADKEX_M1_BITS / 8)
#define M2 (ADKEX_M2_BITS / 8)
static uint8_t pk[PK], sk[SK], m1[M1], m2[M2], sta[STA], sta0[STA], cp[STA];
static uint8_t stb[STB], stb0[STB], cpb[STB], ssa[SS], ssb[SS], ssr[SS];

static void seed(int t)
{
    uint8_t s[48];
    for (int i = 0; i < 48; i++) s[i] = (uint8_t)(t * 59 + i * 17 + 2);
    init_random_number(&drng_algorithm, s, 48);
}

int main(void)
{
    unsigned long long L;
    const int R = 8;
    int agree = 0, kept = 0, red = 0, ctl = 0, keptb = 0, redb = 0;

    seed(1000);
    kex_init_b(pk, &L, sk, &L, stb, &L);
    for (int r = 0; r < R; r++) {
        seed(r);
        kex_generate_pass1_msg_a(NULL, 0, pk, PK, sta, &L, m1, &L);
        kex_generate_pass2_msg_b(sk, SK, NULL, 0, m1, M1, stb, &L, m2, &L);
        memcpy(sta0, sta, STA); memcpy(stb0, stb, STB);
        kex_derive_ss_a(NULL, 0, pk, PK, m2, M2, sta, STA, ssa, &L);
        kex_derive_ss_b(sk, SK, NULL, 0, m1, M1, stb, STB, ssb, &L);
        agree += !memcmp(ssa, ssb, SS);
        kept += !memcmp(sta, sta0, STA);
        keptb += !memcmp(stb, stb0, STB);

        memcpy(cp, sta, STA); memset(ssr, 0, SS);           /* later reader of st_A */
        kex_derive_ss_a(NULL, 0, pk, PK, m2, M2, cp, STA, ssr, &L);
        red += !memcmp(ssr, ssa, SS);

        memcpy(cp, sta, STA);                                /* Figure 1 erasure */
        memset(cp + ADKEX_STA_OFF_SK_E_BITS / 8, 0, SK);
        memset(cp + ADKEX_STA_OFF_M1_BITS / 8, 0, M1);
        kex_derive_ss_a(NULL, 0, pk, PK, m2, M2, cp, STA, ssr, &L);
        ctl += memcmp(ssr, ssa, SS) != 0;

        memcpy(cpb, stb, STB); memset(ssr, 0, SS);           /* later reader of st_B */
        kex_derive_ss_b(NULL, 0, NULL, 0, NULL, 0, cpb, STB, ssr, &L);
        redb += !memcmp(ssr, ssb, SS);
    }
    printf("%s st_A=%d bytes (sk_e %d, ss_s %d, m1 %d), st_B=%d bytes, %d sessions\n",
           ADKEX_LABEL, STA, SK, SS, M1, STB, R);
    printf("honest ss_A==ss_B %d/%d\n", agree, R);
    printf("st_A unchanged by kex_derive_ss_a %d/%d\n", kept, R);
    printf("retained st_A + m2 + pk_B gives ss_A %d/%d\n", red, R);
    printf("control: after erasing sk_e and m1, ss_A not derived %d/%d\n", ctl, R);
    printf("st_B unchanged by kex_derive_ss_b %d/%d\n", keptb, R);
    printf("retained st_B alone gives ss_B %d/%d\n", redb, R);
    return 0;
}
