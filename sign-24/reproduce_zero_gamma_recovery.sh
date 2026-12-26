#!/bin/sh
# sign-24-10: Normative Section 6 (Alg. 6.2/6.4/6.7/6.8) and all six submitted
# Sigurd implementations sample each 16-bit interactive-check masking scalar
# gamma_vec[s] without excluding zero. Whenever gamma_vec[s] == 0 (probability
# 2^-16 per slot), gamma_s * e_hat_prime[TAIL_INTERACTIVE_OFFSET + s] vanishes
# and p_poly[s] exposes 144 independent GF(2)-linear witness equations.
#
# Default mode (~5-12 s):
#   1. Source checks across all six Reference and Optimized sig_core.c trees.
#   2. Forced-zero end-to-end witness recovery, unwrapped fresh-message forgery,
#      and negative controls (untouched nonzero-gamma signatures and one-block-
#      altered forgery) across all six unmodified trees via -Wl,--wrap=pseudoXOF.
#   3. Natural zero-gamma rate sampling directly through unmodified auxfunc.c
#      pseudoXOF using the three SIG{128,256,512}:intercheck labels.
#
# Optional --natural mode:
#   Runs a 100% unmodified, zero-wrapper natural recovery on Optimized Sigurd-128
#   (built with shipped OPT_CFLAGS including -flto): parallel worker processes
#   collect 4 natural gamma_vec[s] == 0 signatures under one key pair, recover
#   all 1,302 witness bits from public data alone, and verify an accepted
#   fresh-message forgery and rejected altered-witness control.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID="sign-24-10"
IMPL="$ROOT/sign-24/Implementations"
DO_NATURAL=0

for arg in "$@"; do
    case "$arg" in
        --natural) DO_NATURAL=1 ;;
        -h|--help)
            echo "Usage: sh sign-24/reproduce_zero_gamma_recovery.sh [--natural]"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc not found"; exit 77; }

HAS_AVX2=0
if gcc -march=native -dM -E -x c /dev/null 2>/dev/null | grep -q '__AVX2__'; then
    HAS_AVX2=1
fi

check_grep() {
    grep -Fq -- "$2" "$1" || { echo "NOT CONFIRMED $ID: $1 missing expected pattern: $2"; exit 1; }
}

echo "== Static source checks across all six Sigurd trees =="
for tree in Reference_Implementation Optimized_Implementation; do
    for lvl in 128 256 512; do
        f="$IMPL/$tree/Sigurd-$lvl/sig_core.c"
        check_grep "$f" 'gamma_vec[i] = load_u16_be(stream + (word_index++ * 2u));'
        check_grep "$f" 'scalar_mul_raw(&gamma_e, gamma, &e_hat_prime[TAIL_INTERACTIVE_OFFSET + s]);'
        check_grep "$f" 'if (!raw_equals(&temp, &rv_out[s]) || p_poly[s].coeffs[5] != 0u)'
        if awk '/^static void hash_to_rand_InterCheck\(/,/^}/ { print }' "$f" | grep -Eq 'gamma_vec\[i\][[:space:]]*==[[:space:]]*0|while[[:space:]]*\('; then
            echo "NOT CONFIRMED $ID: $f appears to exclude zero in hash_to_rand_InterCheck"
            exit 1
        fi
    done
done
echo "   all 6/6 Reference and Optimized sig_core.c trees load unchecked 16-bit gamma_vec[s]"

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${TMPDIR%/}/ngcc-sigurd-zero-gamma.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

# ---------------------------------------------------------------------------
# C driver 1: Forced-zero end-to-end recovery & forgery (all 6 trees)
# Linked directly against unmodified shipped .c files using -Wl,--wrap=pseudoXOF.
# ---------------------------------------------------------------------------
cat <<'EOF' > "$WORK/forced_driver.c"
#define _POSIX_C_SOURCE 200809L
#include "sig_core.h"
#include "SIG_AlgorithmInstance.h"
#include "auxfunc.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

DRNG_ctx drng_algorithm;

#if SIGURD_LEVEL == 128
#define INTERCHECK_LABEL "SIG128:intercheck"
#define REQUIRED_HITS 4
#define EFF_COEFFS 10
#elif SIGURD_LEVEL == 256
#define INTERCHECK_LABEL "SIG256:intercheck"
#define REQUIRED_HITS 8
#define EFF_COEFFS 11
#elif SIGURD_LEVEL == 512
#define INTERCHECK_LABEL "SIG512:intercheck"
#define REQUIRED_HITS 16
#define EFF_COEFFS 11
#else
#error "Unsupported SIGURD_LEVEL"
#endif

#define W64 ((M + 1 + 63) / 64)

static int g_force_slot = -1;

int __real_pseudoXOF(unsigned long long output_len_bits, const unsigned char *msg,
                     unsigned long long msg_len_bits, unsigned char *output);

int __wrap_pseudoXOF(unsigned long long output_len_bits, const unsigned char *msg,
                     unsigned long long msg_len_bits, unsigned char *output)
{
    int rc = __real_pseudoXOF(output_len_bits, msg, msg_len_bits, output);
    if (rc == 0 && g_force_slot >= 0 && g_force_slot < SIGMA_REPETITIONS) {
        size_t l = strlen(INTERCHECK_LABEL);
        unsigned long long exp_in_bits = (unsigned long long)(l + HASH_DIGEST_LENGTH) * 8ULL;
        unsigned long long exp_out_bits =
            (unsigned long long)SIGMA_REPETITIONS * (unsigned long long)(ROWS + 1) * 16ULL;
        if (msg_len_bits == exp_in_bits && output_len_bits == exp_out_bits &&
            memcmp(msg, INTERCHECK_LABEL, l) == 0) {
            size_t off = (size_t)g_force_slot * (size_t)(ROWS + 1) * 2u;
            output[off] = 0u;
            output[off + 1u] = 0u;
        }
    }
    return rc;
}

/* GF(2^16) arithmetic mod x^16 + x^5 + x^3 + x^2 + 1 (0x002D) via log/exp tables. */
static uint16_t g_gf_log[65536];
static uint16_t g_gf_exp[131072];
static int g_gf_ready = 0;

static uint16_t gf_mul_x(uint16_t v)
{
    return (uint16_t)((v << 1) ^ ((v & 0x8000u) ? 0x002Du : 0u));
}

static void gf_init(void)
{
    uint32_t i;
    uint16_t x = 1u;
    if (g_gf_ready) return;
    g_gf_log[0] = 0u;
    for (i = 0; i < 65535u; ++i) {
        g_gf_exp[i] = x;
        g_gf_exp[i + 65535u] = x;
        g_gf_log[x] = (uint16_t)i;
        x = gf_mul_x(x);
    }
    g_gf_ready = 1;
}

static uint16_t gf_mul(uint16_t a, uint16_t b)
{
    if (!a || !b) return 0u;
    return g_gf_exp[(uint32_t)g_gf_log[a] + (uint32_t)g_gf_log[b]];
}

typedef struct {
    uint64_t (*piv)[W64];
    int *has;
    int rank;
    int incons;
} GF2System;

static void gf2_init(GF2System *sys)
{
    sys->piv = calloc(M, sizeof(*sys->piv));
    sys->has = calloc(M, sizeof(*sys->has));
    sys->rank = 0;
    sys->incons = 0;
    if (!sys->piv || !sys->has) {
        fprintf(stderr, "OOM in gf2_init\n");
        exit(2);
    }
}

static void gf2_free(GF2System *sys)
{
    free(sys->piv);
    free(sys->has);
}

static void setbit(uint64_t *row, int c) { row[c >> 6] ^= 1ULL << (c & 63); }
static int getbit(const uint64_t *row, int c) { return (int)((row[c >> 6] >> (c & 63)) & 1ULL); }

static void gf2_add_row(GF2System *sys, uint64_t *row)
{
    int w;
    for (w = 0; w < W64; ++w) {
        while (row[w]) {
            int col = w * 64 + __builtin_ctzll(row[w]);
            int q;
            if (col >= M) {
                ++sys->incons;
                return;
            }
            if (!sys->has[col]) {
                memcpy(sys->piv[col], row, sizeof(uint64_t) * W64);
                sys->has[col] = 1;
                ++sys->rank;
                return;
            }
            for (q = w; q < W64; ++q) row[q] ^= sys->piv[col][q];
        }
    }
}

static void gf2_seed_public_constraints(GF2System *sys, unsigned long (*H_bits)[M],
                                        const unsigned long *y_bits)
{
    uint64_t row[W64];
    int b, i, k;
    for (b = 0; b < embded_num; ++b) {
        memset(row, 0, sizeof(row));
        for (i = 0; i < M; ++i) {
            if (H_bits[b][i] & 1u) setbit(row, i);
        }
        if (y_bits[b] & 1u) setbit(row, M);
        gf2_add_row(sys, row);
    }
    for (i = 0; i < COLS; ++i) {
        memset(row, 0, sizeof(row));
        for (k = 0; k < 6; ++k) setbit(row, 6 * i + k);
        setbit(row, M);
        gf2_add_row(sys, row);
    }
}

/* Inject equations from one p_poly[slot] assuming gamma_vec[slot] == 0. */
static int gf2_add_zero_gamma_slot(GF2System *sys, const RawGF2EX H_hat[ROWS][COLS],
                                   const uint16_t y_hat[ROWS], const uint16_t r_ch[ROWS],
                                   const RawGF2EX *p_poly, int *hi_nonzero_out)
{
    uint16_t (*A)[6] = calloc(COLS, sizeof(*A));
    uint16_t (*col_eq)[6][EFF_COEFFS] = calloc(COLS, sizeof(*col_eq));
    uint64_t row[W64];
    uint16_t p0 = 0;
    int i, col, d, off, c, bit;
    int hi_nz = 0;
    int before = sys->rank;

    if (!A || !col_eq) {
        fprintf(stderr, "OOM in gf2_add_zero_gamma_slot\n");
        exit(2);
    }

    for (i = 0; i < ROWS; ++i) {
        uint16_t rv = r_ch[i];
        if (!rv) continue;
        p0 ^= gf_mul(rv, y_hat[i]);
        for (col = 0; col < COLS; ++col) {
            for (d = 0; d < 6; ++d) {
                uint16_t h = H_hat[i][col].coeffs[d];
                if (h) A[col][d] ^= gf_mul(rv, h);
            }
        }
    }

    for (c = EFF_COEFFS; c < RAW_POLY_LEN; ++c) {
        if (p_poly->coeffs[c] != 0u) ++hi_nz;
    }
    if (hi_nonzero_out) *hi_nonzero_out += hi_nz;

    for (col = 0; col < COLS; ++col) {
        for (off = 0; off < 6; ++off) {
            for (d = 0; d < 6; ++d) {
                int deg = d + off;
                uint16_t v = A[col][d];
                if (!v) continue;
                if (deg < RAW_POLY_LEN) {
                    col_eq[col][off][deg] ^= v;
                } else {
                    /* Only occurs for RAW_POLY_LEN == 10, deg == 10: y^10 = y^4 + y^3 + x*y + 1 */
                    col_eq[col][off][4] ^= v;
                    col_eq[col][off][3] ^= v;
                    col_eq[col][off][1] ^= gf_mul_x(v);
                    col_eq[col][off][0] ^= v;
                }
            }
        }
    }

    for (c = 0; c < EFF_COEFFS; ++c) {
        uint16_t rhs = (uint16_t)(p_poly->coeffs[c] ^ ((c == 5) ? p0 : 0u));
        for (bit = 0; bit < 16; ++bit) {
            memset(row, 0, sizeof(row));
            for (col = 0; col < COLS; ++col) {
                for (off = 0; off < 6; ++off) {
                    if ((col_eq[col][off][c] >> bit) & 1u) setbit(row, 6 * col + off);
                }
            }
            if ((rhs >> bit) & 1u) setbit(row, M);
            gf2_add_row(sys, row);
        }
    }

    free(A);
    free(col_eq);
    return sys->rank - before;
}

typedef struct {
    RawGF2EX e_eval, v_eval;
    unsigned char root[total_groups][HASH_DIGEST_LENGTH];
    RawGF2EX p_poly[SIGMA_REPETITIONS], rv[SIGMA_REPETITIONS];
    RawGF2EX G[6], w[N_PRIME_LEN], open[opennum];
    unsigned char hashes[MERKLE_MAX_PROOF_HASHES][HASH_DIGEST_LENGTH];
    size_t nh;
    uint16_t gamma[SIGMA_REPETITIONS];
    uint16_t rch[SIGMA_REPETITIONS][ROWS];
} Transcript;

static int replay_public(Transcript *T, const unsigned char *pk, const unsigned char *sn,
                         unsigned long long snl, const unsigned char *msg, size_t mlen,
#ifdef IS_OPT
                         const RawNZTerms H_arg[ROWS][COLS],
#else
                         RawGF2EX H_arg[ROWS][COLS],
#endif
                         uint16_t y_hat[ROWS])
{
    unsigned char fsin[FS_COMMITMENT_INPUT_BYTES];
    RawGF2EX z, delta, vc1, vc2;
    VerifierWorkspace *vws = calloc(1, sizeof(*vws));
    int ok;
    if (!vws) return -1;
    if (sig_deserialize_signature(sn, snl, &T->e_eval, &T->v_eval, T->root, T->p_poly, T->rv,
                                  T->G, T->w, T->hashes, &T->nh, T->open) != 0) {
        free(vws);
        return -1;
    }
    memset(fsin, 0, HASH_DIGEST_LENGTH);
    memcpy(fsin + HASH_DIGEST_LENGTH, pk, PK_LEN_BYTES);
    sig_init_verifier_workspace(vws);
    ok = Verifier(vws, msg, mlen, fsin, H_arg, y_hat, &T->e_eval, &T->v_eval, T->root,
                  T->p_poly, T->rv, T->G, T->w, T->hashes, T->nh, T->open,
                  &z, &delta, &vc1, &vc2);
    memcpy(T->gamma, vws->gamma_vec, sizeof(T->gamma));
    memcpy(T->rch, vws->rand_challenges_flat, sizeof(T->rch));
    free(vws);
    return ok ? 0 : -2;
}

static int forge_with_witness(const unsigned char *pk, const unsigned long *ebits,
                              const char *msg, unsigned char *sn, unsigned long long *snl,
#ifdef IS_OPT
                              const RawNZTerms H_arg[ROWS][COLS],
#else
                              RawGF2EX H_arg[ROWS][COLS],
#endif
                              uint16_t y_hat[ROWS])
{
    unsigned char fsin[FS_COMMITMENT_INPUT_BYTES];
    ProverWorkspace *pws = calloc(1, sizeof(*pws));
    RawGF2EX *eh = calloc(N_PRIME_LEN, sizeof(RawGF2EX));
    RawGF2EX ye[ROWS], z, ee, ve, delta;
    ProverOutputs out;
    int rc;
    if (!pws || !eh) { free(pws); free(eh); return -1; }
    embed_e_raw(eh, ebits);
    Compute_YE_Raw(ye, H_arg, eh);
    memset(fsin, 0, HASH_DIGEST_LENGTH);
    memcpy(fsin + HASH_DIGEST_LENGTH, pk, PK_LEN_BYTES);
    memset(&out, 0, sizeof(out));
    memset(&z, 0, sizeof(z));
    memset(&ee, 0, sizeof(ee));
    memset(&ve, 0, sizeof(ve));
    memset(&delta, 0, sizeof(delta));
    sig_init_prover_workspace(pws);
#ifdef PROVER_EBITS
    Prover(pws, (const unsigned char *)msg, strlen(msg), fsin, (unsigned long *)ebits,
           H_arg, y_hat, eh, ye, &z, &ee, &ve, &delta, &out);
#else
    Prover(pws, (const unsigned char *)msg, strlen(msg), fsin,
           H_arg, y_hat, eh, ye, &z, &ee, &ve, &delta, &out);
#endif
    rc = sig_serialize_signature(sn, snl, &out);
    free(pws);
    free(eh);
    return rc;
}

int main(int argc, char **argv)
{
    const char *label = argc > 1 ? argv[1] : "Sigurd";
    unsigned keyseed = argc > 2 ? (unsigned)atoi(argv[2]) : 1u;
    unsigned char seed[48], H_seed[SEED_BYTES], H_seed2[SEED_BYTES], e_seed[SEED_BYTES];
    unsigned char *pk = malloc(PK_LEN_BYTES);
    unsigned char *sk = malloc(SK_LEN_BYTES);
    unsigned char *sn = malloc(sig_get_sn_len_bytes() + 64);
    unsigned long long pkl = 0, skl = 0, snl = 0;
    unsigned long (*H_bits)[M] = calloc(embded_num, sizeof(*H_bits));
    unsigned long *y_bits = calloc(embded_num, sizeof(unsigned long));
    unsigned long *e_true = calloc(M, sizeof(unsigned long));
    unsigned long *e_rec = calloc(M, sizeof(unsigned long));
    RawGF2EX (*H_hat)[COLS] = calloc(ROWS, sizeof(*H_hat));
#ifdef IS_OPT
    RawNZTerms (*H_terms)[COLS] = calloc(ROWS, sizeof(*H_terms));
#endif
    uint16_t y_hat[ROWS];
    Transcript *T = calloc(1, sizeof(*T));
    GF2System ctrl_sys, atk_sys;
    int i, k, hi_nz = 0, pk_rank = 0;
    int match = 0, onehot = 1, forged_rc, bad_rc;

    if (!pk || !sk || !sn || !H_bits || !y_bits || !e_true || !e_rec || !H_hat || !T
#ifdef IS_OPT
        || !H_terms
#endif
    ) {
        fprintf(stderr, "allocation failed\n");
        return 2;
    }

    gf_init();
    for (i = 0; i < 48; ++i) seed[i] = (unsigned char)(keyseed * 131u + (unsigned)i * 19u + 7u);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    g_force_slot = -1;
    if (sig_keygen(pk, &pkl, sk, &skl) != 0) { fprintf(stderr, "sig_keygen failed\n"); return 2; }
    /* Ground truth kept strictly outside the solver. */
    sig_unpack_secret_key(sk, H_seed2, e_seed);
    random_e(e_true, e_seed);

    /* Public-key-only setup. */
    sig_unpack_public_key(pk, H_seed, y_bits);
    random_H(H_bits, H_seed);
    embed_H_raw(H_hat, H_bits);
    embed_y_raw(y_hat, y_bits);
#ifdef IS_OPT
    precompute_H_hat_terms(H_terms, H_hat);
#define H_ARG H_terms
#else
#define H_ARG H_hat
#endif

    /* Negative control: REQUIRED_HITS nonzero-gamma slots from an untouched signature
     * inject REQUIRED_HITS*144 > DoF equations and must produce an inconsistent system. */
    gf2_init(&ctrl_sys);
    gf2_seed_public_constraints(&ctrl_sys, H_bits, y_bits);
    {
        const char *cmsg = "sign-24-10 untouched control message";
        int added = 0, s;
        g_force_slot = -1;
        if (sig_sign(sk, skl, (unsigned char *)cmsg, strlen(cmsg), sn, &snl) != 0) return 2;
        if (replay_public(T, pk, sn, snl, (const unsigned char *)cmsg, strlen(cmsg), H_ARG, y_hat) != 0) return 1;
        for (s = 0; s < SIGMA_REPETITIONS && added < REQUIRED_HITS; ++s) {
            if (T->gamma[s] == 0u) continue;
            gf2_add_zero_gamma_slot(&ctrl_sys, H_hat, y_hat, T->rch[s], &T->p_poly[s], NULL);
            ++added;
        }
        if (added < REQUIRED_HITS || ctrl_sys.incons == 0) {
            fprintf(stderr, "FAIL %s: untouched control did not become inconsistent (added=%d incons=%d)\n",
                    label, added, ctrl_sys.incons);
            return 1;
        }
    }
    gf2_free(&ctrl_sys);

    /* Attack: collect REQUIRED_HITS signatures with forced gamma_vec[slot] == 0 at varying slots. */
    gf2_init(&atk_sys);
    gf2_seed_public_constraints(&atk_sys, H_bits, y_bits);
    pk_rank = atk_sys.rank;

#if SIGURD_LEVEL == 512
    {
        typedef struct {
            int idx;
            int slot;
            RawGF2EX p_poly;
            uint16_t rch[ROWS];
        } HitData;
        int fds[4][2], w;
        pid_t pids[4];
        HitData collected[REQUIRED_HITS];
        int got = 0;

        for (w = 0; w < 4; ++w) {
            if (pipe(fds[w]) != 0) return 2;
            pids[w] = fork();
            if (pids[w] < 0) return 2;
            if (pids[w] == 0) {
                int j;
                close(fds[w][0]);
                for (j = 0; j < 48; ++j) seed[j] = (unsigned char)(keyseed * 131u + (unsigned)w * 41u + (unsigned)j * 19u + 3u);
                init_random_number(&drng_algorithm, seed, sizeof(seed));
                for (j = w * 4; j < (w + 1) * 4; ++j) {
                    char msg[64];
                    int slot = (j * 3 + (int)keyseed) % SIGMA_REPETITIONS;
                    HitData hd;
                    snprintf(msg, sizeof(msg), "sign-24-10 forced-zero k%u hit%d", keyseed, j);
                    g_force_slot = slot;
                    if (sig_sign(sk, skl, (unsigned char *)msg, strlen(msg), sn, &snl) != 0) _exit(2);
                    if (j == 0 && sig_verify(pk, pkl, sn, snl, (unsigned char *)msg, strlen(msg)) != 0) _exit(3);
                    if (replay_public(T, pk, sn, snl, (const unsigned char *)msg, strlen(msg), H_ARG, y_hat) != 0) _exit(4);
                    if (T->gamma[slot] != 0u || T->p_poly[slot].coeffs[5] != 0u) _exit(5);
                    hd.idx = j;
                    hd.slot = slot;
                    hd.p_poly = T->p_poly[slot];
                    memcpy(hd.rch, T->rch[slot], sizeof(hd.rch));
                    if (write(fds[w][1], &hd, sizeof(hd)) != (ssize_t)sizeof(hd)) _exit(6);
                }
                close(fds[w][1]);
                _exit(0);
            }
            close(fds[w][1]);
        }
        for (w = 0; w < 4; ++w) {
            int j, st = 0;
            for (j = 0; j < 4; ++j) {
                size_t off = 0;
                unsigned char *dst = (unsigned char *)&collected[got];
                while (off < sizeof(HitData)) {
                    ssize_t n = read(fds[w][0], dst + off, sizeof(HitData) - off);
                    if (n <= 0) return 1;
                    off += (size_t)n;
                }
                ++got;
            }
            close(fds[w][0]);
            waitpid(pids[w], &st, 0);
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return 1;
        }
        for (i = 0; i < REQUIRED_HITS; ++i) {
            int gain = gf2_add_zero_gamma_slot(&atk_sys, H_hat, y_hat, collected[i].rch, &collected[i].p_poly, &hi_nz);
            if (i < REQUIRED_HITS - 1 && gain != 144) {
                fprintf(stderr, "FAIL %s: hit %d gained %d != 144 equations\n", label, i, gain);
                return 1;
            }
        }
    }
#else
    for (i = 0; i < REQUIRED_HITS; ++i) {
        char msg[64];
        int slot = (i * 3 + (int)keyseed) % SIGMA_REPETITIONS;
        int gain;
        snprintf(msg, sizeof(msg), "sign-24-10 forced-zero k%u hit%d", keyseed, i);
        g_force_slot = slot;
        if (sig_sign(sk, skl, (unsigned char *)msg, strlen(msg), sn, &snl) != 0) return 2;
        if (i == 0 && sig_verify(pk, pkl, sn, snl, (unsigned char *)msg, strlen(msg)) != 0) return 1;
        if (replay_public(T, pk, sn, snl, (const unsigned char *)msg, strlen(msg), H_ARG, y_hat) != 0) return 1;
        if (T->gamma[slot] != 0u || T->p_poly[slot].coeffs[5] != 0u) {
            fprintf(stderr, "FAIL %s: expected gamma[%d]==0 and p_poly.coeffs[5]==0\n", label, slot);
            return 1;
        }
        gain = gf2_add_zero_gamma_slot(&atk_sys, H_hat, y_hat, T->rch[slot], &T->p_poly[slot], &hi_nz);
        if (i < REQUIRED_HITS - 1 && gain != 144) {
            fprintf(stderr, "FAIL %s: hit %d gained %d != 144 equations\n", label, i, gain);
            return 1;
        }
    }
#endif
    g_force_slot = -1;

    if (atk_sys.rank != M || atk_sys.incons != 0 || hi_nz != 0) {
        fprintf(stderr, "FAIL %s: rank=%d/%d incons=%d hi_nz=%d\n", label, atk_sys.rank, M, atk_sys.incons, hi_nz);
        return 1;
    }

    for (i = M - 1; i >= 0; --i) {
        int v = getbit(atk_sys.piv[i], M);
        int j;
        for (j = i + 1; j < M; ++j) {
            if (getbit(atk_sys.piv[i], j)) v ^= (int)e_rec[j];
        }
        e_rec[i] = (unsigned long)v;
    }
    for (i = 0; i < M; ++i) match += (e_rec[i] == e_true[i]);
    for (i = 0; i < COLS; ++i) {
        int w = 0;
        for (k = 0; k < 6; ++k) w += (int)e_rec[6 * i + k];
        if (w != 1) onehot = 0;
    }
    if (match != M || !onehot) {
        fprintf(stderr, "FAIL %s: match=%d/%d onehot=%d\n", label, match, M, onehot);
        return 1;
    }

    /* Unwrapped fresh-message forgery + corrupted-witness negative control. */
    {
        const char *fresh = "SIGN-24-10-FRESH-MESSAGE-FORGERY";
        g_force_slot = -1;
        if (forge_with_witness(pk, e_rec, fresh, sn, &snl, H_ARG, y_hat) != 0) return 1;
        forged_rc = sig_verify(pk, pkl, sn, snl, (unsigned char *)fresh, strlen(fresh));

        for (k = 0; k < 6; ++k) {
            if (e_rec[k]) {
                e_rec[k] = 0;
                e_rec[(k + 1) % 6] = 1;
                break;
            }
        }
        if (forge_with_witness(pk, e_rec, fresh, sn, &snl, H_ARG, y_hat) != 0) return 1;
        bad_rc = sig_verify(pk, pkl, sn, snl, (unsigned char *)fresh, strlen(fresh));
    }

    printf("   %-20s pk_rank=%4d/%4d hits=%2d final=%4d/%4d match=%4d/%4d hi_nz=%d ctrl_incons>0 forged_verify=%d corrupted_verify=%d\n",
           label, pk_rank, M, REQUIRED_HITS, atk_sys.rank, M, match, M, hi_nz, forged_rc, bad_rc);

    gf2_free(&atk_sys);
    free(T);
#ifdef IS_OPT
    free(H_terms);
#endif
    free(H_hat);
    free(e_rec);
    free(e_true);
    free(y_bits);
    free(H_bits);
    free(sn);
    free(sk);
    free(pk);
    return (forged_rc == 0 && bad_rc != 0) ? 0 : 1;
}
EOF

# ---------------------------------------------------------------------------
# C driver 2: Unmodified pseudoXOF natural zero-gamma sampling rate (all 3 tiers)
# ---------------------------------------------------------------------------
cat <<'EOF' > "$WORK/xof_sample.c"
#include "auxfunc.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *name;
    const char *label;
    size_t digest_len;
    int sigma_reps;
    int rows;
    unsigned long trials;
} TierSpec;

typedef struct {
    const TierSpec *spec;
    unsigned long start;
    unsigned long end;
    unsigned long hits;
    long first_trial;
    int first_slot;
} WorkerArg;

static void *sample_worker(void *vp)
{
    WorkerArg *wa = (WorkerArg *)vp;
    const TierSpec *sp = wa->spec;
    size_t l = strlen(sp->label);
    size_t in_len = l + sp->digest_len;
    size_t out_bytes = (size_t)sp->sigma_reps * (size_t)(sp->rows + 1) * 2u;
    unsigned char *in_buf = malloc(in_len);
    unsigned char *out_buf = malloc(out_bytes);
    unsigned long t;

    if (!in_buf || !out_buf) exit(2);
    memcpy(in_buf, sp->label, l);
    wa->hits = 0;
    wa->first_trial = -1;
    wa->first_slot = -1;

    for (t = wa->start; t < wa->end; ++t) {
        int s;
        memset(in_buf + l, 0, sp->digest_len);
        in_buf[l + 0] = (unsigned char)(t & 0xFFu);
        in_buf[l + 1] = (unsigned char)((t >> 8) & 0xFFu);
        in_buf[l + 2] = (unsigned char)((t >> 16) & 0xFFu);
        in_buf[l + 3] = (unsigned char)((t >> 24) & 0xFFu);
        in_buf[l + sp->digest_len - 1] = 0xA5u;
        if (pseudoXOF((unsigned long long)out_bytes * 8ULL, in_buf,
                      (unsigned long long)in_len * 8ULL, out_buf) != 0) {
            exit(2);
        }
        for (s = 0; s < sp->sigma_reps; ++s) {
            size_t off = (size_t)s * (size_t)(sp->rows + 1) * 2u;
            if (out_buf[off] == 0u && out_buf[off + 1u] == 0u) {
                ++wa->hits;
                if (wa->first_trial < 0) {
                    wa->first_trial = (long)t;
                    wa->first_slot = s;
                }
            }
        }
    }
    free(in_buf);
    free(out_buf);
    return NULL;
}

int main(int argc, char **argv)
{
    int nthreads = argc > 1 ? atoi(argv[1]) : 4;
    const TierSpec tiers[3] = {
        { "Sigurd-128", "SIG128:intercheck",  32, 10,  36, 100000UL },
        { "Sigurd-256", "SIG256:intercheck",  64, 16,  74,  32768UL },
        { "Sigurd-512", "SIG512:intercheck", 128, 32, 153,  16384UL }
    };
    unsigned long total_hits = 0, total_slots = 0;
    int ti, ok = 1;

    if (nthreads < 1) nthreads = 1;
    if (nthreads > 16) nthreads = 16;

    for (ti = 0; ti < 3; ++ti) {
        pthread_t th[16];
        WorkerArg wa[16];
        unsigned long hits = 0;
        long first_t = -1;
        int first_s = -1, w;
        unsigned long chunk = (tiers[ti].trials + (unsigned long)nthreads - 1UL) / (unsigned long)nthreads;
        unsigned long slots = tiers[ti].trials * (unsigned long)tiers[ti].sigma_reps;

        for (w = 0; w < nthreads; ++w) {
            wa[w].spec = &tiers[ti];
            wa[w].start = (unsigned long)w * chunk;
            wa[w].end = wa[w].start + chunk;
            if (wa[w].end > tiers[ti].trials) wa[w].end = tiers[ti].trials;
            if (wa[w].start >= wa[w].end) {
                wa[w].hits = 0;
                wa[w].first_trial = -1;
                wa[w].first_slot = -1;
                continue;
            }
            if (pthread_create(&th[w], NULL, sample_worker, &wa[w]) != 0) exit(2);
        }
        for (w = 0; w < nthreads; ++w) {
            if (wa[w].start >= wa[w].end) continue;
            pthread_join(th[w], NULL);
            hits += wa[w].hits;
            if (wa[w].first_trial >= 0 && (first_t < 0 || wa[w].first_trial < first_t)) {
                first_t = wa[w].first_trial;
                first_s = wa[w].first_slot;
            }
        }
        printf("   %-10s trials=%6lu slots=%7lu natural_zero_hits=%2lu (expected %.2f, first trial=%ld slot=%d)\n",
               tiers[ti].name, tiers[ti].trials, slots, hits, (double)slots / 65536.0, first_t, first_s);
        total_hits += hits;
        total_slots += slots;
        if (hits == 0) ok = 0;
    }
    printf("   aggregate  slots=%7lu natural_zero_hits=%2lu (expected %.2f)\n",
           total_slots, total_hits, (double)total_slots / 65536.0);
    return ok ? 0 : 1;
}
EOF

echo "== Part 1: Forced-zero end-to-end recovery, forgery, and controls across all six trees =="
SRCS="SIG_AlgorithmInstance.c sig_core.c rsencode.c rsencode_common.c auxfunc.c drng.c"
OPT_FLAGS="-std=c99 -O3 -DNDEBUG -w -mavx2 -march=native -mtune=native -pthread"
REF_FLAGS="-std=c99 -O2 -w"

CPUS="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
case "$CPUS" in ''|*[!0-9]*) CPUS=4 ;; esac

run_tree() {
    tree="$1"
    lvl="$2"
    tag="$3"
    src="$IMPL/$tree/Sigurd-$lvl"
    bdir="$WORK/build_${tag}"
    mkdir -p "$bdir"
    def_opt=""
    cflags="$REF_FLAGS"
    if [ "$tree" = "Optimized_Implementation" ]; then
        def_opt="-DIS_OPT"
        cflags="$OPT_FLAGS"
    fi
    def_ebits=""
    if grep -Fq 'unsigned char fs_commitment_input[FS_COMMITMENT_INPUT_BYTES], unsigned long e_bits[M],' "$src/sig_core.c"; then
        def_ebits="-DPROVER_EBITS"
    fi
    (
        cd "$src"
        gcc $cflags -DSIGURD_LEVEL="$lvl" $def_opt $def_ebits -I. \
            "$WORK/forced_driver.c" $SRCS \
            -Wl,--wrap=pseudoXOF -lm -o "$bdir/forced"
    )
    "$bdir/forced" "$tag" 1 > "$bdir/out.txt"
}

# Build and run all 6 trees + Part 2 XOF sampler in parallel, then print in deterministic order.
(
    gcc -std=c99 -O2 -w -pthread -I"$IMPL/Reference_Implementation/Sigurd-128" \
        "$WORK/xof_sample.c" "$IMPL/Reference_Implementation/Sigurd-128/auxfunc.c" \
        -o "$WORK/xof_sample" &&
    "$WORK/xof_sample" "$CPUS" > "$WORK/xof_out.txt"
) &
XOF_PID=$!

PIDS=""
TAGS=""
for tree in Reference_Implementation Optimized_Implementation; do
    if [ "$tree" = "Optimized_Implementation" ] && [ "$HAS_AVX2" = 0 ]; then
        echo "   SKIP Optimized_Implementation: CPU lacks AVX2"
        continue
    fi
    short="Ref"
    [ "$tree" = "Optimized_Implementation" ] && short="Opt"
    for lvl in 128 256 512; do
        tag="${short}/Sigurd-${lvl}"
        safe="${short}_${lvl}"
        TAGS="$TAGS $safe"
        ( run_tree "$tree" "$lvl" "$safe" ) &
        PIDS="$PIDS $!"
    done
done

FAIL=0
for pid in $PIDS; do
    wait "$pid" || FAIL=1
done
for safe in $TAGS; do
    if [ -f "$WORK/build_${safe}/out.txt" ]; then
        cat "$WORK/build_${safe}/out.txt"
    fi
done
if [ "$FAIL" != 0 ]; then
    wait "$XOF_PID" || true
    echo "NOT CONFIRMED $ID: forced-zero recovery failed on one or more trees"
    exit 1
fi

echo "== Part 2: Unmodified pseudoXOF natural zero-gamma sampling rate =="
wait "$XOF_PID" || { echo "NOT CONFIRMED $ID: pseudoXOF natural sampling failed"; exit 1; }
cat "$WORK/xof_out.txt"

# ---------------------------------------------------------------------------
# Optional --natural mode: 100% unmodified Opt Sigurd-128 natural recovery
# ---------------------------------------------------------------------------
if [ "$DO_NATURAL" = 1 ]; then
    echo "== Part 3 (--natural): 100% unmodified natural Opt Sigurd-128 witness recovery =="
    if [ "$HAS_AVX2" = 0 ]; then
        echo "SKIP $ID --natural: CPU lacks AVX2 required by Optimized_Implementation/Sigurd-128"
        exit 77
    fi

    cat <<'EOF' > "$WORK/natural_driver.c"
#define _POSIX_C_SOURCE 200809L
#include "sig_core.h"
#include "SIG_AlgorithmInstance.h"
#include "auxfunc.h"

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

DRNG_ctx drng_algorithm;

#define REQUIRED_HITS 4
#define W64 ((M + 1 + 63) / 64)
#define MAX_SIGS_PER_WORKER 60000UL

typedef struct {
    int worker;
    int slot;
    unsigned long sig_num;
    size_t mlen;
    unsigned long long snl;
    char msg[64];
} HitNotice;

static uint16_t gf_mul_x(uint16_t v)
{
    return (uint16_t)((v << 1) ^ ((v & 0x8000u) ? 0x002Du : 0u));
}

static uint16_t gf_mul(uint16_t a, uint16_t b)
{
    uint16_t r = 0;
    int i;
    for (i = 0; i < 16; ++i) {
        if (b & 1u) r ^= a;
        a = gf_mul_x(a);
        b >>= 1;
    }
    return r;
}

static uint64_t g_piv[M][W64];
static int g_has[M], g_rank = 0, g_incons = 0;

static void setbit(uint64_t *row, int c) { row[c >> 6] ^= 1ULL << (c & 63); }
static int getbit(const uint64_t *row, int c) { return (int)((row[c >> 6] >> (c & 63)) & 1ULL); }

static void gf2_add_row(uint64_t *row)
{
    int w;
    for (w = 0; w < W64; ++w) {
        while (row[w]) {
            int col = w * 64 + __builtin_ctzll(row[w]);
            int q;
            if (col >= M) { ++g_incons; return; }
            if (!g_has[col]) {
                memcpy(g_piv[col], row, sizeof(uint64_t) * W64);
                g_has[col] = 1;
                ++g_rank;
                return;
            }
            for (q = w; q < W64; ++q) row[q] ^= g_piv[col][q];
        }
    }
}

/* Recompute gamma_vec[0..9] strictly from public (pk, msg, sn) using unmodified sm3hash + pseudoXOF. */
static int find_zero_gamma_slot_public(const unsigned char *pk, const unsigned char *msg, size_t mlen,
                                       const unsigned char *sn, unsigned long long snl)
{
    static RawGF2EX ee, ve, pp[SIGMA_REPETITIONS], rv[SIGMA_REPETITIONS], G[6], w[N_PRIME_LEN], op[opennum];
    static unsigned char root[total_groups][HASH_DIGEST_LENGTH];
    static unsigned char hashes[MERKLE_MAX_PROOF_HASHES][HASH_DIGEST_LENGTH];
    size_t nh = 0;
    unsigned char mh[HASH_DIGEST_LENGTH], fs_com[HASH_DIGEST_LENGTH], fs_ic[HASH_DIGEST_LENGTH];
    unsigned char buf1[FS_COMMITMENT_INPUT_BYTES + total_groups * HASH_DIGEST_LENGTH];
    unsigned char buf2[HASH_DIGEST_LENGTH * 2 + 2 * sizeof(RawGF2EX)];
    const char *lbl = "SIG128:intercheck";
    unsigned char xof_in[17 + HASH_DIGEST_LENGTH];
    unsigned char stream[SIGMA_REPETITIONS * (ROWS + 1) * 2];
    int s;

    if (sig_deserialize_signature(sn, snl, &ee, &ve, root, pp, rv, G, w, hashes, &nh, op) != 0)
        return -1;
    if (sm3hash(256, msg, (unsigned long long)mlen * 8ULL, mh) != 0) return -1;

    memcpy(buf1, mh, HASH_DIGEST_LENGTH);
    memcpy(buf1 + HASH_DIGEST_LENGTH, pk, PK_LEN_BYTES);
    memcpy(buf1 + FS_COMMITMENT_INPUT_BYTES, root, total_groups * HASH_DIGEST_LENGTH);
    if (sm3hash(256, buf1, (unsigned long long)sizeof(buf1) * 8ULL, fs_com) != 0) return -1;

    memcpy(buf2, mh, HASH_DIGEST_LENGTH);
    memcpy(buf2 + HASH_DIGEST_LENGTH, fs_com, HASH_DIGEST_LENGTH);
    memcpy(buf2 + 2 * HASH_DIGEST_LENGTH, &ee, sizeof(RawGF2EX));
    memcpy(buf2 + 2 * HASH_DIGEST_LENGTH + sizeof(RawGF2EX), &ve, sizeof(RawGF2EX));
    if (sm3hash(256, buf2, (unsigned long long)sizeof(buf2) * 8ULL, fs_ic) != 0) return -1;

    memcpy(xof_in, lbl, 17);
    memcpy(xof_in + 17, fs_ic, HASH_DIGEST_LENGTH);
    if (pseudoXOF((unsigned long long)sizeof(stream) * 8ULL, xof_in,
                  (unsigned long long)sizeof(xof_in) * 8ULL, stream) != 0)
        return -1;

    for (s = 0; s < SIGMA_REPETITIONS; ++s) {
        size_t off = (size_t)s * (size_t)(ROWS + 1) * 2u;
        if (stream[off] == 0u && stream[off + 1u] == 0u) return s;
    }
    return -1;
}

static int forge_opt128(const unsigned char *pk, const unsigned long *ebits, const char *msg,
                        unsigned char *sn, unsigned long long *snl,
                        const RawNZTerms H_terms[ROWS][COLS], uint16_t y_hat[ROWS])
{
    unsigned char fsin[FS_COMMITMENT_INPUT_BYTES];
    ProverWorkspace *pws = calloc(1, sizeof(*pws));
    RawGF2EX *eh = calloc(N_PRIME_LEN, sizeof(RawGF2EX));
    RawGF2EX ye[ROWS], z, ee, ve, delta;
    ProverOutputs out;
    int rc;
    if (!pws || !eh) return -1;
    embed_e_raw(eh, ebits);
    Compute_YE_Raw(ye, H_terms, eh);
    memset(fsin, 0, HASH_DIGEST_LENGTH);
    memcpy(fsin + HASH_DIGEST_LENGTH, pk, PK_LEN_BYTES);
    memset(&out, 0, sizeof(out));
    memset(&z, 0, sizeof(z));
    memset(&ee, 0, sizeof(ee));
    memset(&ve, 0, sizeof(ve));
    memset(&delta, 0, sizeof(delta));
    sig_init_prover_workspace(pws);
    Prover(pws, (const unsigned char *)msg, strlen(msg), fsin, (unsigned long *)ebits,
           H_terms, y_hat, eh, ye, &z, &ee, &ve, &delta, &out);
    rc = sig_serialize_signature(sn, snl, &out);
    free(pws);
    free(eh);
    return rc;
}

int main(int argc, char **argv)
{
    const char *workdir = argc > 1 ? argv[1] : "/tmp";
    int nworkers = argc > 2 ? atoi(argv[2]) : 8;
    unsigned char seed[48], pk[PK_LEN_BYTES], sk[SK_LEN_BYTES];
    unsigned char H_seed[SEED_BYTES], H_seed2[SEED_BYTES], e_seed[SEED_BYTES];
    unsigned long long pkl = 0, skl = 0;
    int pfd[2];
    pid_t pids[32];
    HitNotice hits[REQUIRED_HITS];
    int got = 0, w, i, k;
    struct timespec t0, t1;
    double elapsed;

    if (nworkers < 1) nworkers = 1;
    if (nworkers > 20) nworkers = 20;

    for (i = 0; i < 48; ++i) seed[i] = (unsigned char)(0x42u + (unsigned)i * 17u);
    init_random_number(&drng_algorithm, seed, sizeof(seed));
    if (sig_keygen(pk, &pkl, sk, &skl) != 0) return 2;

    if (pipe(pfd) != 0) return 2;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    for (w = 0; w < nworkers; ++w) {
        pid_t pid = fork();
        if (pid < 0) return 2;
        if (pid == 0) {
            unsigned char *sn = malloc(sig_get_sn_len_bytes() + 64);
            unsigned long long snl = 0;
            unsigned long snum;
            close(pfd[0]);
            for (i = 0; i < 48; ++i) seed[i] = (unsigned char)((unsigned)w * 53u + (unsigned)i * 23u + 11u);
            init_random_number(&drng_algorithm, seed, sizeof(seed));
            for (snum = 1; snum <= MAX_SIGS_PER_WORKER; ++snum) {
                char msg[64];
                int mlen = snprintf(msg, sizeof(msg), "natural-w%02d-s%06lu", w, snum - 1UL);
                int slot;
                if (sig_sign(sk, skl, (unsigned char *)msg, (unsigned long long)mlen, sn, &snl) != 0)
                    _exit(2);
                slot = find_zero_gamma_slot_public(pk, (const unsigned char *)msg, (size_t)mlen, sn, snl);
                if (slot >= 0) {
                    char path[512];
                    FILE *fp;
                    HitNotice notice;
                    if (sig_verify(pk, pkl, sn, snl, (unsigned char *)msg, (unsigned long long)mlen) != 0)
                        _exit(3);
                    snprintf(path, sizeof(path), "%s/hit_w%02d_s%06lu.bin", workdir, w, snum);
                    fp = fopen(path, "wb");
                    if (!fp) _exit(4);
                    if (fwrite(sn, 1, (size_t)snl, fp) != (size_t)snl) _exit(4);
                    fclose(fp);
                    memset(&notice, 0, sizeof(notice));
                    notice.worker = w;
                    notice.slot = slot;
                    notice.sig_num = snum;
                    notice.mlen = (size_t)mlen;
                    notice.snl = snl;
                    memcpy(notice.msg, msg, (size_t)mlen + 1u);
                    if (write(pfd[1], &notice, sizeof(notice)) != (ssize_t)sizeof(notice)) _exit(0);
                }
            }
            _exit(0);
        }
        pids[w] = pid;
    }
    close(pfd[1]);

    while (got < REQUIRED_HITS) {
        ssize_t n = read(pfd[0], &hits[got], sizeof(HitNotice));
        if (n != (ssize_t)sizeof(HitNotice)) break;
        ++got;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    elapsed = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;

    for (w = 0; w < nworkers; ++w) kill(pids[w], SIGTERM);
    close(pfd[0]);
    for (w = 0; w < nworkers; ++w) waitpid(pids[w], NULL, 0);

    if (got < REQUIRED_HITS) {
        fprintf(stderr, "FAIL: collected only %d/%d natural hits\n", got, REQUIRED_HITS);
        return 1;
    }
    printf("   collected %d natural gamma_vec[s]==0 signatures in %.2f s across %d workers\n",
           got, elapsed, nworkers);

    /* Strict public-data-only solver + forgery. */
    {
        unsigned long (*H_bits)[M] = calloc(embded_num, sizeof(*H_bits));
        unsigned long y_bits[embded_num], e_true[M], e_rec[M];
        RawGF2EX (*H_hat)[COLS] = calloc(ROWS, sizeof(*H_hat));
        RawNZTerms (*H_terms)[COLS] = calloc(ROWS, sizeof(*H_terms));
        uint16_t y_hat[ROWS];
        uint64_t row[W64];
        VerifierWorkspace *vws = calloc(1, sizeof(*vws));
        unsigned char *sn = malloc(sig_get_sn_len_bytes() + 64);
        int match = 0, forged_rc, bad_rc;

        sig_unpack_secret_key(sk, H_seed2, e_seed);
        random_e(e_true, e_seed);

        sig_unpack_public_key(pk, H_seed, y_bits);
        random_H(H_bits, H_seed);
        embed_H_raw(H_hat, H_bits);
        embed_y_raw(y_hat, y_bits);
        precompute_H_hat_terms(H_terms, H_hat);

        for (i = 0; i < embded_num; ++i) {
            memset(row, 0, sizeof(row));
            for (k = 0; k < M; ++k) if (H_bits[i][k] & 1u) setbit(row, k);
            if (y_bits[i] & 1u) setbit(row, M);
            gf2_add_row(row);
        }
        for (i = 0; i < COLS; ++i) {
            memset(row, 0, sizeof(row));
            for (k = 0; k < 6; ++k) setbit(row, 6 * i + k);
            setbit(row, M);
            gf2_add_row(row);
        }
        printf("   public-key + one-hot rank: %d/%d\n", g_rank, M);

        for (i = 0; i < REQUIRED_HITS; ++i) {
            char path[512];
            FILE *fp;
            RawGF2EX ee, ve, pp[SIGMA_REPETITIONS], rv[SIGMA_REPETITIONS], G[6], ww[N_PRIME_LEN], op[opennum];
            RawGF2EX z, delta, vc1, vc2;
            unsigned char root[total_groups][HASH_DIGEST_LENGTH];
            unsigned char hashes[MERKLE_MAX_PROOF_HASHES][HASH_DIGEST_LENGTH];
            unsigned char fsin[FS_COMMITMENT_INPUT_BYTES];
            size_t nh = 0;
            uint16_t (*rch)[ROWS];
            uint16_t A[COLS][6], p0 = 0;
            int before = g_rank, r, col, d, off, c, bit;

            snprintf(path, sizeof(path), "%s/hit_w%02d_s%06lu.bin", workdir, hits[i].worker, hits[i].sig_num);
            fp = fopen(path, "rb");
            if (!fp || fread(sn, 1, (size_t)hits[i].snl, fp) != (size_t)hits[i].snl) return 2;
            fclose(fp);

            if (sig_deserialize_signature(sn, hits[i].snl, &ee, &ve, root, pp, rv, G, ww, hashes, &nh, op) != 0)
                return 1;
            memset(fsin, 0, HASH_DIGEST_LENGTH);
            memcpy(fsin + HASH_DIGEST_LENGTH, pk, PK_LEN_BYTES);
            sig_init_verifier_workspace(vws);
            if (!Verifier(vws, (const unsigned char *)hits[i].msg, hits[i].mlen, fsin, H_terms, y_hat,
                          &ee, &ve, root, pp, rv, G, ww, hashes, nh, op, &z, &delta, &vc1, &vc2))
                return 1;
            if (vws->gamma_vec[hits[i].slot] != 0u) return 1;

            rch = (uint16_t (*)[ROWS])vws->rand_challenges_flat;
            memset(A, 0, sizeof(A));
            for (r = 0; r < ROWS; ++r) {
                uint16_t rval = rch[hits[i].slot][r];
                if (!rval) continue;
                p0 ^= gf_mul(rval, y_hat[r]);
                for (col = 0; col < COLS; ++col) {
                    for (d = 0; d < 6; ++d) {
                        uint16_t h = H_hat[r][col].coeffs[d];
                        if (h) A[col][d] ^= gf_mul(rval, h);
                    }
                }
            }
            for (c = 0; c < RAW_POLY_LEN; ++c) {
                uint16_t rhs = (uint16_t)(pp[hits[i].slot].coeffs[c] ^ ((c == 5) ? p0 : 0u));
                for (bit = 0; bit < 16; ++bit) {
                    memset(row, 0, sizeof(row));
                    for (col = 0; col < COLS; ++col) {
                        for (off = 0; off < 6; ++off) {
                            uint16_t acc[RAW_POLY_LEN];
                            memset(acc, 0, sizeof(acc));
                            for (d = 0; d < 6; ++d) {
                                int deg = d + off;
                                uint16_t v = A[col][d];
                                if (!v) continue;
                                if (deg < RAW_POLY_LEN) acc[deg] ^= v;
                                else {
                                    acc[4] ^= v; acc[3] ^= v;
                                    acc[1] ^= gf_mul_x(v); acc[0] ^= v;
                                }
                            }
                            if ((acc[c] >> bit) & 1u) setbit(row, 6 * col + off);
                        }
                    }
                    if ((rhs >> bit) & 1u) setbit(row, M);
                    gf2_add_row(row);
                }
            }
            printf("   hit %d: worker=%d local_sig=%lu slot=%d msg=%s gained=%d rank=%d/%d incons=%d\n",
                   i + 1, hits[i].worker, hits[i].sig_num, hits[i].slot, hits[i].msg,
                   g_rank - before, g_rank, M, g_incons);
        }

        if (g_rank != M || g_incons != 0) return 1;
        for (i = M - 1; i >= 0; --i) {
            int v = getbit(g_piv[i], M);
            int j;
            for (j = i + 1; j < M; ++j) if (getbit(g_piv[i], j)) v ^= (int)e_rec[j];
            e_rec[i] = (unsigned long)v;
        }
        for (i = 0; i < M; ++i) match += (e_rec[i] == e_true[i]);
        if (match != M) return 1;

        {
            const char *fresh = "NATURAL-ZERO-GAMMA-UNMODIFIED-FORGERY";
            unsigned long long fl = 0;
            if (forge_opt128(pk, e_rec, fresh, sn, &fl, H_terms, y_hat) != 0) return 1;
            forged_rc = sig_verify(pk, pkl, sn, fl, (unsigned char *)fresh, strlen(fresh));
            for (k = 0; k < 6; ++k) {
                if (e_rec[k]) { e_rec[k] = 0; e_rec[(k + 1) % 6] = 1; break; }
            }
            if (forge_opt128(pk, e_rec, fresh, sn, &fl, H_terms, y_hat) != 0) return 1;
            bad_rc = sig_verify(pk, pkl, sn, fl, (unsigned char *)fresh, strlen(fresh));
        }
        printf("   natural Opt/Sigurd-128: witness_match=%d/%d forged_verify=%d corrupted_verify=%d\n",
               match, M, forged_rc, bad_rc);
        free(sn); free(vws); free(H_terms); free(H_hat); free(H_bits);
        return (forged_rc == 0 && bad_rc != 0) ? 0 : 1;
    }
}
EOF

    NAT_WORK="$WORK/natural_hits"
    mkdir -p "$NAT_WORK"
    (
        cd "$IMPL/Optimized_Implementation/Sigurd-128"
        gcc -std=c99 -O3 -DNDEBUG -w -mavx2 -march=native -mtune=native -flto \
            -fomit-frame-pointer -funroll-loops -falign-functions=32 \
            -falign-loops=32 -fno-semantic-interposition -pthread \
            -I. "$WORK/natural_driver.c" $SRCS -lm -o "$WORK/natural_opt128"
    )
    NWORKERS="$CPUS"
    [ "$NWORKERS" -gt 20 ] && NWORKERS=20
    "$WORK/natural_opt128" "$NAT_WORK" "$NWORKERS"
fi

echo "CONFIRMED $ID: zero 16-bit gamma_vec[s] exposes 144 witness equations per hit, recovering the signing witness and forging fresh messages"
exit 0
