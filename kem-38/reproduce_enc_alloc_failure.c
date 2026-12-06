/* kem-38-9: UVW kem_enc discards the status of init_random_number(&drng_h1, ...)
 *
 * Built against the unmodified sources with -Wl,--wrap=malloc. The unmodified
 * KEM_AlgorithmInstance.c is #included so that the attacker below can call its
 * static helpers (the same expansion, hash and unpacking code as kem_enc).
 *
 * When armed, the wrapper fails the first SEEDLEN-byte (55-byte) allocation
 * inside one kem_enc call: the seed buffer of SM3_DRNG_Instantiate in drng.c,
 * reached through init_random_number(&drng_h1, seed_h1, 32). The context is
 * left all-zero, so the coins (r, e) are the same for every message.
 *
 * The attacker uses only the ciphertext: it expands (r0, e0) from an all-zero
 * DRNG_ctx, computes m = c2 XOR H3(r0, e0) and K = H4(m, c1, c2).
 * Controls: unfaulted encapsulations (attacker must fail, receiver must agree).
 * The m that kem_enc drew is read from a copy of drng_algorithm for scoring.
 * usage: reproduce_enc_alloc_failure [nodec]   (nodec skips the receiver's kem_dec) */
#include "KEM_AlgorithmInstance.c"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static int armed;
static size_t n_alloc, fail_at;

void *__wrap_malloc(size_t n)
{
    if (armed) {
        n_alloc++;
        if (n == SEEDLEN) {
            armed = 0;
            fail_at = n_alloc;
            return NULL;
        }
    }
    return __real_malloc(n);
}

static void rbg(int tag)
{
    unsigned char s[48];
    for (int i = 0; i < 48; i++) s[i] = (unsigned char)(i * 29 + tag * 101 + 7);
    init_random_number(&drng_algorithm, s, 48);
}

/* public data only: the ciphertext and the all-zero DRNG state */
static int attacker_key(const unsigned char *ct, unsigned char *m, unsigned char *ss)
{
    static gf_elem_t r0[UVW_K], e0[UVW_N];
    static kem_ciphertext_t k;
    unsigned char mask0[UVW_M / 8];
    DRNG_ctx z;

    memset(&z, 0, sizeof z);
    generate_random_matrix(r0, UVW_K, &z);
    sample_error_vector(e0, UVW_N, UVW_W, &z);
    if (kem_hash(H3_PREFIX, (unsigned char *)r0, UVW_K * sizeof(gf_elem_t) * 8,
                 (unsigned char *)e0, UVW_N * sizeof(gf_elem_t) * 8, NULL, 0, UVW_M, mask0) != 0)
        return -1;
    uvw_unpack_ct(&k, ct);
    for (int i = 0; i < UVW_M / 8; i++) m[i] = k.c2[i] ^ mask0[i];
    return kem_hash(H4_PREFIX, m, UVW_M, (unsigned char *)k.c1, sizeof(k.c1) * 8,
                    (unsigned char *)k.c2, sizeof(k.c2) * 8, 512, ss);
}

int main(int argc, char **argv)
{
    int with_dec = !(argc > 1 && !strcmp(argv[1], "nodec"));
    unsigned long long L = kem_get_pk_len_bytes(), a, b, sl, cl, ol;
    unsigned char *pk = malloc(kem_get_pk_len_bytes()), *sk = malloc(kem_get_sk_len_bytes());
    unsigned char *ct = malloc(kem_get_ct_len_bytes());
    unsigned char ss[64], so[64], sa[64], m_true[UVW_M / 8], m_att[UVW_M / 8];

    if (!pk || !sk || !ct) return 2;
    rbg(1);
    if (kem_keygen(pk, &a, sk, &b) != 0) { puts("keygen failed"); return 2; }
    for (int fault = 0; fault <= 1; fault++) {
        for (int t = 0; t < 2; t++) {
            rbg(10 + t);
            DRNG_ctx copy = drng_algorithm;
            get_random_bytes_from(&copy, m_true, sizeof m_true);   /* the m kem_enc will draw */
            memset(ss, 0, sizeof ss);
            n_alloc = 0; fail_at = 0; armed = fault;
            int rc = kem_enc(pk, L, ss, &sl, ct, &cl);
            armed = 0;
            int ak = attacker_key(ct, m_att, sa) == 0 && !memcmp(sa, ss, 64);
            printf("%s trial=%d enc_rc=%d failed_alloc=%zu attacker_key=%d m_recovered=%d",
                   fault ? "fault  " : "control", t, rc, fail_at, ak, !memcmp(m_att, m_true, sizeof m_true));
            if (with_dec) {
                int rd = kem_dec(sk, kem_get_sk_len_bytes(), ct, kem_get_ct_len_bytes(), so, &ol);
                printf(" dec_rc=%d receiver_agrees=%d", rd, rd == 0 && !memcmp(so, ss, 64));
            }
            printf("\n");
        }
    }
    return 0;
}
