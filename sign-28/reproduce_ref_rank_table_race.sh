#!/bin/sh
# sign-28-12 (GitHub #527): Unsynchronized cold-start initialization of
# static uint8_t rank_table[8][8][8] in Reference triple_rank8
# (src/quicksilver.c:1122-1142 across all 6 Reference trees; Optimized
# implementations have no rank_table) executes memset(rank_table, 0xff, 512)
# before populating ranks 0..55 and setting initialized = 1. Concurrent
# cold-start calls observe sentinel 0xff (255), indexing cache->t3[255][b]
# (byte offset 18,762 + b = 3 * 6,110 + 432 + b, +12,652 B past
# rsd_row_cache_t, landing at row_caches[row + 3] + 432 + b), corrupting
# QuickSilver proofs and causing unmodified public-API sig_sign to return rc=0
# with invalid signatures rejected by sig_verify.
#
# Checks (using early-stop bad_trials budgets for fast reproduction):
#   1. Source audit across all 6 Reference trees (byte-identical quicksilver.c)
#      and all 6 Optimized trees (no rank_table), plus shipped -O3 objdump
#      check confirming memset(0xff) before populating rank_table.
#   2. Unsanitized shipped-O3 (-O3 -DNDEBUG -std=c11 -pthread, no sanitizer,
#      mutex-serialized DRNG, fresh fork()'d cold process per trial) on
#      unmodified Reference_Implementation/sydo_160f:
#      a) Unpaced unmodified sydo_ref_qs_prove_rsd (all-0xFF witness AND real
#         Hamming-ball witness from sig_keygen): reproduces corrupted proofs vs
#         0 corrupted in warmed and static-const patched controls;
#      b) Unmodified public API sig_sign -> post-join single-threaded sig_verify
#         with delay-only scheduling alignment at sydo_ref_uhash_secpar64_key_init
#         (zero SYDO code/memory changes): reproduces silent rc=0 invalid
#         signatures rejected by sig_verify vs 0 in warmed and static-const
#         patched controls (0 crashes).
#   3. Secondary ThreadSanitizer (-O2 -g -fsanitize=thread) check (when supported)
#      confirming data races on initialized and rank_table.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-28-12
CC=${CC:-gcc}

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

for t in "$CC" objdump python3 xargs; do
    command -v "$t" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$t"; exit 77; }
done

REF_ROOT="$ROOT/sign-28/Implementations/Reference_Implementation"
OPT_ROOT="$ROOT/sign-28/Implementations/Optimized_Implementation"

# 1. Source audit across all 12 SYDO trees
python3 -B - "$REF_ROOT" "$OPT_ROOT" <<'PY' || bad "source audit failed"
import hashlib, pathlib, sys

ref_root = pathlib.Path(sys.argv[1])
opt_root = pathlib.Path(sys.argv[2])
sets = ("sydo_160s", "sydo_160f", "sydo_256s", "sydo_256f", "sydo_512s", "sydo_512f")
qs_hashes = set()

for s in sets:
    qs_path = ref_root / s / "src" / "quicksilver.c"
    raw = qs_path.read_bytes()
    qs_hashes.add(hashlib.sha256(raw).hexdigest())
    lines = raw.decode("utf-8").splitlines()
    assert "cache->t3[triple_rank8(j, k, l)][b]" in lines[852]
    assert "cache->t3[triple_rank8(i, k, l)][b]" in lines[857]
    assert "cache->t3[triple_rank8(i, j, l)][b]" in lines[862]
    assert "cache->t3[triple_rank8(i, j, k)][b]" in lines[867]
    assert "static size_t triple_rank8(size_t i, size_t j, size_t k)" in lines[1121]
    assert "static uint8_t rank_table[8][8][8];" in lines[1122]
    assert "static uint8_t initialized = 0;" in lines[1123]
    assert "if (!initialized) {" in lines[1124]
    assert "memset(rank_table, 0xff, sizeof(rank_table));" in lines[1125]
    assert "initialized = 1;" in lines[1138]
    assert "return rank_table[i][j][k];" in lines[1140]

    for p in (opt_root / s / "src").rglob("*"):
        if p.is_file():
            txt = p.read_text(encoding="utf-8", errors="ignore")
            assert "triple_rank8" not in txt and "rank_table" not in txt, f"{p}: unexpected rank_table"

assert len(qs_hashes) == 1
sha = next(iter(qs_hashes))
assert sha.startswith("fee4555b"), sha
print(f"source: 6/6 Reference quicksilver.c identical ({sha[:8]}), unsynchronized memset(0xff) in triple_rank8 (:1122-1142); 0/6 Optimized affected")
PY

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign28-rank-race.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

RD="$REF_ROOT/sydo_160f"
JOBS=${NGCC_JOBS:-$(nproc 2>/dev/null || echo 4)}

# Create patched copy of quicksilver.c using precomputed static const rank_table[8][8][8]
cp "$RD/src/quicksilver.c" "$tmp/quicksilver_patched.c"
python3 -B - "$tmp/quicksilver_patched.c" <<'PY' || bad "patching quicksilver.c failed"
import pathlib, sys

p = pathlib.Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")

triple_i = [
    5, 4, 4, 4, 3, 3, 3, 3, 3, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
]
triple_j = [
    6, 6, 5, 5, 6, 5, 5, 4, 4, 4, 6, 5, 5, 4, 4, 4, 3, 3, 3,
    3, 6, 5, 5, 4, 4, 4, 3, 3, 3, 3, 2, 2, 2, 2, 2, 6, 5, 5,
    4, 4, 4, 3, 3, 3, 3, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1,
]
triple_k = [
    7, 7, 7, 6, 7, 7, 6, 7, 6, 5, 7, 7, 6, 7, 6, 5, 7, 6, 5,
    4, 7, 7, 6, 7, 6, 5, 7, 6, 5, 4, 7, 6, 5, 4, 3, 7, 7, 6,
    7, 6, 5, 7, 6, 5, 4, 7, 6, 5, 4, 3, 7, 6, 5, 4, 3, 2,
]
tbl = [[[255 for _ in range(8)] for _ in range(8)] for _ in range(8)]
for r in range(56):
    a, b, c = triple_i[r], triple_j[r], triple_k[r]
    for x, y, z in ((a,b,c),(a,c,b),(b,a,c),(b,c,a),(c,a,b),(c,b,a)):
        tbl[x][y][z] = r

rows = []
for i in range(8):
    planes = ["{" + ",".join(str(tbl[i][j][k]) for k in range(8)) + "}" for j in range(8)]
    rows.append("      {" + ", ".join(planes) + "}")
const_fn = (
    "static size_t triple_rank8(size_t i, size_t j, size_t k) {\n"
    "  static const uint8_t rank_table[8][8][8] = {\n"
    + ",\n".join(rows)
    + "\n  };\n  return rank_table[i][j][k];\n}"
)

old_fn = """static size_t triple_rank8(size_t i, size_t j, size_t k) {
  static uint8_t rank_table[8][8][8];
  static uint8_t initialized = 0;
  if (!initialized) {
    memset(rank_table, 0xff, sizeof(rank_table));
    for (size_t rank = 0; rank != 56u; ++rank) {
      size_t a;
      size_t b;
      size_t c;
      triple_from_rank8(rank, &a, &b, &c);
      rank_table[a][b][c] = (uint8_t)rank;
      rank_table[a][c][b] = (uint8_t)rank;
      rank_table[b][a][c] = (uint8_t)rank;
      rank_table[b][c][a] = (uint8_t)rank;
      rank_table[c][a][b] = (uint8_t)rank;
      rank_table[c][b][a] = (uint8_t)rank;
    }
    initialized = 1;
  }
  return rank_table[i][j][k];
}"""
assert old_fn in txt
p.write_text(txt.replace(old_fn, const_fn, 1), encoding="utf-8")
PY

# Driver for unpaced sydo_ref_qs_prove_rsd + delay-aligned public API sig_sign
cat > "$tmp/race_drv.c" <<'EOF'
#define _POSIX_C_SOURCE 200809L
#include "SIG_AlgorithmInstance.h"
#include "lib/drng.h"
#include "src/sydo.h"
#include "src/internal.h"
#include "src/macs.h"
#include "src/rsd.h"
#include "src/quicksilver.h"
#include "src/uhash.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

DRNG_ctx drng_algorithm;

/* Mutex-serialized ICCS DRNG wrapper so concurrent sig_sign does not race on drng_algorithm */
static pthread_mutex_t g_drng_mu = PTHREAD_MUTEX_INITIALIZER;
int __real_get_random_number(DRNG_ctx *ctx, unsigned char *output, unsigned long long bit_len);
int __wrap_get_random_number(DRNG_ctx *ctx, unsigned char *output, unsigned long long bit_len) {
    pthread_mutex_lock(&g_drng_mu);
    int r = __real_get_random_number(ctx, output, bit_len);
    pthread_mutex_unlock(&g_drng_mu);
    return r;
}

/* Delay-only scheduling alignment at sydo_ref_uhash_secpar64_key_init (called once per sig_sign
 * right before emit_membership_constraints_prover -> triple_rank8). Zero SYDO state modified. */
static int g_align_uhash = 0;
static pthread_barrier_t g_uhash_bar;
void __real_sydo_ref_uhash_secpar64_key_init(sydo_ref_uhash_secpar64_key_t *key, uint64_t key64);
void __wrap_sydo_ref_uhash_secpar64_key_init(sydo_ref_uhash_secpar64_key_t *key, uint64_t key64) {
    if (g_align_uhash) {
        pthread_barrier_wait(&g_uhash_bar);
    }
    __real_sydo_ref_uhash_secpar64_key_init(key, key64);
}

static int read_exact(const char *path, void *buf, size_t n) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t got = fread(buf, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
}

static int write_exact(const char *path, const void *buf, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t put = fwrite(buf, 1, n, f);
    fclose(f);
    return put == n ? 0 : -1;
}

typedef struct {
    const sydo_ref_paramset_t *params;
    const uint8_t *pk;
    const uint8_t *chal;
    const uint8_t *wit;
    const uint8_t *macs;
    const uint8_t *gold_proof;
    const uint8_t *gold_check;
    size_t proof_len;
    size_t check_len;
    pthread_barrier_t *bar;
    int corrupted;
    int ok;
} qs_arg_t;

static void *qs_worker(void *vp) {
    qs_arg_t *a = (qs_arg_t *)vp;
    uint8_t proof[256];
    uint8_t check[64];
    pthread_barrier_wait(a->bar);
    bool r = sydo_ref_qs_prove_rsd(a->params, a->pk, a->chal, a->wit, a->macs, proof, check);
    a->ok = r ? 1 : 0;
    a->corrupted = (!r || memcmp(proof, a->gold_proof, a->proof_len) != 0 ||
                    memcmp(check, a->gold_check, a->check_len) != 0) ? 1 : 0;
    return NULL;
}

typedef struct {
    unsigned char *sk;
    unsigned long long sk_len;
    unsigned char *sig;
    unsigned long long sig_len;
    unsigned char msg[32];
    pthread_barrier_t *bar;
    int rc;
} api_arg_t;

static void *api_worker(void *vp) {
    api_arg_t *a = (api_arg_t *)vp;
    pthread_barrier_wait(a->bar);
    a->rc = sig_sign(a->sk, a->sk_len, a->msg, sizeof(a->msg), a->sig, &a->sig_len);
    return NULL;
}

static void init_qs_inputs(const sydo_ref_paramset_t *params, uint8_t *chal, uint8_t *macs) {
    size_t chal_len = sydo_ref_qs_challenge_bytes(params);
    size_t lbytes = sydo_ref_secpar_bytes(params);
    size_t rows_ext = sydo_ref_quicksilver_rows_padded_extended(params);
    for (size_t i = 0; i < chal_len; i++) chal[i] = (uint8_t)(0x41 + (i * 13u));
    for (size_t i = 0; i < rows_ext * lbytes; i++) macs[i] = (uint8_t)(0x17 + ((i * 29u) & 0xffu));
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *dir = argv[2];
    const sydo_ref_paramset_t *params = sydo_ref_get_paramset_by_name("sydo_160f");
    if (!params) return 2;

    size_t lbytes = sydo_ref_secpar_bytes(params);
    size_t proof_len = sydo_ref_qs_proof_bytes(params);
    size_t chal_len = sydo_ref_qs_challenge_bytes(params);
    size_t rows_ext = sydo_ref_quicksilver_rows_padded_extended(params);
    size_t uext_len = sydo_ref_witness_extended_bytes(params) + proof_len;

    char p_pk[512], p_sk[512], p_wff[512], p_whb[512], p_gff[512], p_ghb[512];
    snprintf(p_pk, sizeof(p_pk), "%s/pk.bin", dir);
    snprintf(p_sk, sizeof(p_sk), "%s/sk.bin", dir);
    snprintf(p_wff, sizeof(p_wff), "%s/wff.bin", dir);
    snprintf(p_whb, sizeof(p_whb), "%s/whb.bin", dir);
    snprintf(p_gff, sizeof(p_gff), "%s/gff.bin", dir);
    snprintf(p_ghb, sizeof(p_ghb), "%s/ghb.bin", dir);

    if (strcmp(mode, "prep") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x33 + i);
        init_random_number(&drng_algorithm, seed, 48 * 8);

        unsigned long long pkl = params->public_key_size, skl = params->secret_key_size;
        uint8_t *pk = (uint8_t *)calloc(1, pkl);
        uint8_t *sk = (uint8_t *)calloc(1, skl);
        if (sig_keygen(pk, &pkl, sk, &skl) != 0) return 3;

        uint8_t *chal = (uint8_t *)calloc(1, chal_len);
        uint8_t *macs = (uint8_t *)calloc(1, rows_ext * lbytes);
        uint8_t *wff = (uint8_t *)calloc(1, uext_len);
        uint8_t *whb = (uint8_t *)calloc(1, uext_len);
        init_qs_inputs(params, chal, macs);
        memset(wff, 0xff, uext_len);
        const uint8_t *raw_wit = sk + params->public_key_size + lbytes;
        if (!sydo_ref_rsd_extend_witness(whb, sydo_ref_witness_extended_bytes(params), params, raw_wit))
            return 4;
        for (size_t i = sydo_ref_witness_extended_bytes(params); i < uext_len; i++) whb[i] = (uint8_t)(0x5a + i);

        uint8_t gold[256];
        if (!sydo_ref_qs_prove_rsd(params, pk, chal, wff, macs, gold, gold + proof_len)) return 5;
        if (write_exact(p_gff, gold, proof_len + lbytes) != 0) return 6;
        if (!sydo_ref_qs_prove_rsd(params, pk, chal, whb, macs, gold, gold + proof_len)) return 5;
        if (write_exact(p_ghb, gold, proof_len + lbytes) != 0) return 6;
        if (write_exact(p_pk, pk, pkl) != 0 || write_exact(p_sk, sk, skl) != 0 ||
            write_exact(p_wff, wff, uext_len) != 0 || write_exact(p_whb, whb, uext_len) != 0) return 6;
        free(pk); free(sk); free(chal); free(macs); free(wff); free(whb);
        return 0;
    }

    if (strcmp(mode, "qs") == 0) {
        if (argc < 8) return 2;
        int use_hb = (strcmp(argv[3], "hb") == 0);
        int warmed = atoi(argv[4]);
        int nthreads = atoi(argv[5]);
        int max_trials = atoi(argv[6]);
        int stop_on_hits = atoi(argv[7]);

        uint8_t *pk = (uint8_t *)malloc(params->public_key_size);
        uint8_t *wit = (uint8_t *)malloc(uext_len);
        uint8_t *gold = (uint8_t *)malloc(proof_len + lbytes);
        uint8_t *chal = (uint8_t *)malloc(chal_len);
        uint8_t *macs = (uint8_t *)malloc(rows_ext * lbytes);
        if (read_exact(p_pk, pk, params->public_key_size) != 0 ||
            read_exact(use_hb ? p_whb : p_wff, wit, uext_len) != 0 ||
            read_exact(use_hb ? p_ghb : p_gff, gold, proof_len + lbytes) != 0) return 3;
        init_qs_inputs(params, chal, macs);

        int trials_run = 0, bad_trials = 0, bad_proofs = 0, crashes = 0;
        for (int t = 0; t < max_trials; t++) {
            int pfd[2];
            if (pipe(pfd) != 0) return 4;
            pid_t pid = fork();
            if (pid == 0) {
                close(pfd[0]);
                if (warmed) {
                    uint8_t wp[256], wc[64];
                    sydo_ref_qs_prove_rsd(params, pk, chal, wit, macs, wp, wc);
                }
                pthread_t th[32];
                qs_arg_t args[32];
                pthread_barrier_t bar;
                pthread_barrier_init(&bar, NULL, (unsigned)nthreads);
                for (int i = 0; i < nthreads; i++) {
                    args[i].params = params;
                    args[i].pk = pk;
                    args[i].chal = chal;
                    args[i].wit = wit;
                    args[i].macs = macs;
                    args[i].gold_proof = gold;
                    args[i].gold_check = gold + proof_len;
                    args[i].proof_len = proof_len;
                    args[i].check_len = lbytes;
                    args[i].bar = &bar;
                    args[i].corrupted = 0;
                    args[i].ok = 0;
                    pthread_create(&th[i], NULL, qs_worker, &args[i]);
                }
                int cnt = 0;
                for (int i = 0; i < nthreads; i++) {
                    pthread_join(th[i], NULL);
                    cnt += args[i].corrupted;
                }
                pthread_barrier_destroy(&bar);
                ssize_t wr = write(pfd[1], &cnt, sizeof(cnt));
                (void)wr;
                close(pfd[1]);
                _exit(0);
            }
            close(pfd[1]);
            int cnt = 0;
            ssize_t rd = read(pfd[0], &cnt, sizeof(cnt));
            close(pfd[0]);
            int st = 0;
            waitpid(pid, &st, 0);
            trials_run++;
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || rd != (ssize_t)sizeof(cnt)) {
                crashes++;
            } else if (cnt > 0) {
                bad_trials++;
                bad_proofs += cnt;
                if (stop_on_hits > 0 && bad_trials >= stop_on_hits) break;
            }
        }
        printf("QS kind=%s warmed=%d trials=%d bad_trials=%d bad_proofs=%d total_proofs=%d crashes=%d\n",
               use_hb ? "hb" : "ff", warmed, trials_run, bad_trials, bad_proofs, trials_run * nthreads, crashes);
        free(pk); free(wit); free(gold); free(chal); free(macs);
        return 0;
    }

    if (strcmp(mode, "api") == 0) {
        if (argc < 8) return 2;
        int align = atoi(argv[3]);
        int warmed = atoi(argv[4]);
        int nthreads = atoi(argv[5]);
        int max_trials = atoi(argv[6]);
        int stop_on_hits = atoi(argv[7]);

        uint8_t *pk = (uint8_t *)malloc(params->public_key_size);
        uint8_t *sk = (uint8_t *)malloc(params->secret_key_size);
        if (read_exact(p_pk, pk, params->public_key_size) != 0 ||
            read_exact(p_sk, sk, params->secret_key_size) != 0) return 3;

        int trials_run = 0, bad_trials = 0, invalid_sigs = 0, rc_nonzero = 0, crashes = 0;
        for (int t = 0; t < max_trials; t++) {
            int pfd[2];
            if (pipe(pfd) != 0) return 4;
            pid_t pid = fork();
            if (pid == 0) {
                close(pfd[0]);
                unsigned char seed[48];
                for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x60 + i + (t & 0x3f));
                init_random_number(&drng_algorithm, seed, 48 * 8);

                if (warmed) {
                    unsigned char *wsig = (unsigned char *)malloc(params->signature_size);
                    unsigned long long wlen = params->signature_size;
                    unsigned char wmsg[16] = "warm";
                    g_align_uhash = 0;
                    sig_sign(sk, params->secret_key_size, wmsg, sizeof(wmsg), wsig, &wlen);
                    free(wsig);
                }

                pthread_t th[32];
                api_arg_t args[32];
                pthread_barrier_t start_bar;
                pthread_barrier_init(&start_bar, NULL, (unsigned)nthreads);
                if (align) {
                    pthread_barrier_init(&g_uhash_bar, NULL, (unsigned)nthreads);
                    g_align_uhash = 1;
                }
                for (int i = 0; i < nthreads; i++) {
                    args[i].sk = sk;
                    args[i].sk_len = params->secret_key_size;
                    args[i].sig = (unsigned char *)calloc(1, params->signature_size);
                    args[i].sig_len = params->signature_size;
                    snprintf((char *)args[i].msg, sizeof(args[i].msg), "t%d-w%d-sign28-12", t, i);
                    args[i].bar = &start_bar;
                    args[i].rc = -99;
                    pthread_create(&th[i], NULL, api_worker, &args[i]);
                }
                int res[2] = {0, 0}; /* [invalid_rc0, rc_nonzero] */
                for (int i = 0; i < nthreads; i++) {
                    pthread_join(th[i], NULL);
                }
                g_align_uhash = 0;
                if (align) pthread_barrier_destroy(&g_uhash_bar);
                pthread_barrier_destroy(&start_bar);

                /* Single-threaded post-join sig_verify */
                for (int i = 0; i < nthreads; i++) {
                    if (args[i].rc != 0) {
                        res[1]++;
                    } else {
                        int vr = sig_verify(pk, params->public_key_size,
                                            args[i].sig, args[i].sig_len,
                                            args[i].msg, sizeof(args[i].msg));
                        if (vr != 0) res[0]++;
                    }
                    free(args[i].sig);
                }
                ssize_t wr = write(pfd[1], res, sizeof(res));
                (void)wr;
                close(pfd[1]);
                _exit(0);
            }
            close(pfd[1]);
            int res[2] = {0, 0};
            ssize_t rd = read(pfd[0], res, sizeof(res));
            close(pfd[0]);
            int st = 0;
            waitpid(pid, &st, 0);
            trials_run++;
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || rd != (ssize_t)sizeof(res)) {
                crashes++;
            } else {
                rc_nonzero += res[1];
                if (res[0] > 0) {
                    bad_trials++;
                    invalid_sigs += res[0];
                    if (stop_on_hits > 0 && bad_trials >= stop_on_hits) break;
                }
            }
        }
        printf("API align=%d warmed=%d trials=%d bad_trials=%d invalid_rc0=%d total_sigs=%d rc_nonzero=%d crashes=%d\n",
               align, warmed, trials_run, bad_trials, invalid_sigs, trials_run * nthreads, rc_nonzero, crashes);
        free(pk); free(sk);
        return 0;
    }

    return 2;
}
EOF

# Build unmodified and patched shipped-O3 binaries (NO sanitizer)
mkdir -p "$tmp/obj_common"
R_FLAGS="-O3 -DNDEBUG -std=c11 -pthread -w -I$RD -I$RD/src -I$RD/lib -I$RD/lib/blake2/ref -DHAVE_SYS_RANDOM_H -DHAVE_GETRANDOM -DSYDO_REF_NGCC"
R_COMMON="SIG_AlgorithmInstance.c src/aes.c src/bavc.c src/compat.c src/fields.c src/randomness.c src/sydo.c src/field.c src/hash.c src/macs.c src/primitives.c src/rsd.c src/vole_check.c src/universal_hashing.c src/utils.c src/vole.c lib/auxfunc.c lib/drng.c lib/blake2/ref/blake2b-ref.c"
OBJS=""
: > "$tmp/cmds"
for f in $R_COMMON; do
    o="$tmp/obj_common/$(printf '%s' "$f" | tr '/' '_').o"
    printf '%s %s -c %s/%s -o %s\n' "$CC" "$R_FLAGS" "$RD" "$f" "$o" >> "$tmp/cmds"
    OBJS="$OBJS $o"
done
printf '%s %s -c %s/src/quicksilver.c -o %s/qs_unmod.o\n' "$CC" "$R_FLAGS" "$RD" "$tmp" >> "$tmp/cmds"
printf '%s %s -c %s/quicksilver_patched.c -o %s/qs_pat.o\n' "$CC" "$R_FLAGS" "$tmp" "$tmp" >> "$tmp/cmds"
printf '%s %s -c %s/race_drv.c -o %s/driver.o\n' "$CC" "$R_FLAGS" "$tmp" "$tmp" >> "$tmp/cmds"
xargs -d '\n' -n1 -P"$JOBS" sh -c < "$tmp/cmds" >"$tmp/build.log" 2>&1 || { cat "$tmp/build.log"; bad "Ref -O3 build failed"; }

WRAP="-Wl,--wrap=get_random_number,--wrap=sydo_ref_uhash_secpar64_key_init"
"$CC" -O3 -pthread $WRAP -o "$tmp/race_unmod" "$tmp/driver.o" "$tmp/qs_unmod.o" $OBJS >>"$tmp/build.log" 2>&1 \
    || { cat "$tmp/build.log"; bad "link race_unmod failed"; }
"$CC" -O3 -pthread $WRAP -o "$tmp/race_pat" "$tmp/driver.o" "$tmp/qs_pat.o" $OBJS >>"$tmp/build.log" 2>&1 \
    || { cat "$tmp/build.log"; bad "link race_pat failed"; }

# Verify shipped -O3 disassembly of quicksilver.o emits memset(0xff) (-1) before populating rank_table
objdump -d "$tmp/qs_unmod.o" > "$tmp/qs_unmod.dis" || bad "objdump qs_unmod.o failed"
python3 -B - "$tmp/qs_unmod.dis" <<'PY' || bad "objdump memset(0xff) check failed"
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
# GCC -O3 inlines triple_rank8 or keeps it; memset(rank_table, 0xff, 512) compiles to
# mov $-1,%rax ... rep stos or call memset with $0xff
has_rep_ff = bool(re.search(r"mov\s+\$0xffffffffffffffff,%r|or\s+\$0xffffffffffffffff", txt) and re.search(r"rep stos", txt))
has_call_ff = bool(re.search(r"\$0xff,%esi.*memset", txt, re.S))
assert has_rep_ff or has_call_ff, "expected 0xff memset pattern in qs_unmod.o"
print(f"objdump (GCC -O3 quicksilver.o): rank_table 0xff memset present (rep_stos={int(has_rep_ff)}, call_memset={int(has_call_ff)})")
PY

# Prepare fixtures in a separate child process so test binaries start completely cold
mkdir -p "$tmp/fix"
"$tmp/race_pat" prep "$tmp/fix" || bad "fixture preparation failed"

# 2a. Unpaced unmodified sydo_ref_qs_prove_rsd (all-0xFF & real Hamming-ball witnesses) + controls
"$tmp/race_unmod" qs "$tmp/fix" ff 0 8 400 2 > "$tmp/res_qs_ff.txt" || bad "qs ff run failed"
"$tmp/race_unmod" qs "$tmp/fix" hb 0 12 600 1 > "$tmp/res_qs_hb.txt" || bad "qs hb run failed"
"$tmp/race_unmod" qs "$tmp/fix" ff 1 8 20 0 > "$tmp/res_qs_warm.txt" || bad "qs warm control failed"
"$tmp/race_pat"   qs "$tmp/fix" ff 0 8 20 0 > "$tmp/res_qs_pat.txt" || bad "qs patched control failed"

# 2b. Unmodified public API sig_sign -> post-join sig_verify (delay-only barrier at sydo_ref_uhash_secpar64_key_init)
"$tmp/race_unmod" api "$tmp/fix" 1 0 12 400 1 > "$tmp/res_api_unmod.txt" || bad "api unmod run failed"
"$tmp/race_unmod" api "$tmp/fix" 1 1 8 10 0 > "$tmp/res_api_warm.txt" || bad "api warm control failed"
"$tmp/race_pat"   api "$tmp/fix" 1 0 8 10 0 > "$tmp/res_api_pat.txt" || bad "api patched control failed"

# 3. Secondary ThreadSanitizer check (optional if libtsan available)
TSAN_STATUS="skipped"
if printf 'int main(void){return 0;}\n' | "$CC" -x c -O2 -g -fsanitize=thread -pthread - -o "$tmp/tsan_probe" >/dev/null 2>&1; then
    rm -f "$tmp/tsan_probe"
    mkdir -p "$tmp/obj_tsan"
    T_FLAGS="-O2 -g -fsanitize=thread -DNDEBUG -std=c11 -pthread -w -I$RD -I$RD/src -I$RD/lib -I$RD/lib/blake2/ref -DHAVE_SYS_RANDOM_H -DHAVE_GETRANDOM -DSYDO_REF_NGCC"
    T_OBJS=""
    : > "$tmp/tcmds"
    for f in $R_COMMON src/quicksilver.c; do
        o="$tmp/obj_tsan/$(printf '%s' "$f" | tr '/' '_').o"
        printf '%s %s -c %s/%s -o %s\n' "$CC" "$T_FLAGS" "$RD" "$f" "$o" >> "$tmp/tcmds"
        T_OBJS="$T_OBJS $o"
    done
    printf '%s %s -c %s/race_drv.c -o %s/obj_tsan/driver.o\n' "$CC" "$T_FLAGS" "$tmp" "$tmp" >> "$tmp/tcmds"
    if xargs -d '\n' -n1 -P"$JOBS" sh -c < "$tmp/tcmds" >/dev/null 2>&1 \
        && "$CC" -O2 -g -fsanitize=thread -pthread $WRAP -o "$tmp/race_tsan" "$tmp/obj_tsan/driver.o" $T_OBJS >/dev/null 2>&1; then
        TSAN_OPTIONS="halt_on_error=0:second_deadlock_stack=0" "$tmp/race_tsan" qs "$tmp/fix" ff 0 2 1 0 >/dev/null 2>"$tmp/tsan.err" || true
        if grep -q 'WARNING: ThreadSanitizer: data race' "$tmp/tsan.err" && grep -q 'quicksilver\.c:11' "$tmp/tsan.err"; then
            TSAN_STATUS="confirmed"
        else
            TSAN_STATUS="no-match"
        fi
    fi
fi

python3 -B - "$tmp" "$TSAN_STATUS" <<'PY' || bad "concurrency assertions failed"
import pathlib, sys

tmp = pathlib.Path(sys.argv[1])
tsan = sys.argv[2]

def parse(fn):
    line = (tmp / fn).read_text().strip()
    d = {}
    for tok in line.split()[1:]:
        k, v = tok.split("=")
        d[k] = int(v) if v.isdigit() else v
    return d, line

qff, s_qff = parse("res_qs_ff.txt")
qhb, s_qhb = parse("res_qs_hb.txt")
qwm, s_qwm = parse("res_qs_warm.txt")
qpt, s_qpt = parse("res_qs_pat.txt")
aun, s_aun = parse("res_api_unmod.txt")
awm, s_awm = parse("res_api_warm.txt")
apt, s_apt = parse("res_api_pat.txt")

assert qff["crashes"] == 0 and qff["bad_proofs"] >= 1, f"qs ff failed: {s_qff}"
assert qhb["crashes"] == 0 and qhb["bad_proofs"] >= 1, f"qs hb failed: {s_qhb}"
assert qwm["crashes"] == 0 and qwm["bad_proofs"] == 0, f"qs warm control failed: {s_qwm}"
assert qpt["crashes"] == 0 and qpt["bad_proofs"] == 0, f"qs patched control failed: {s_qpt}"

assert aun["crashes"] == 0 and aun["rc_nonzero"] == 0 and aun["invalid_rc0"] >= 1, f"api unmod failed: {s_aun}"
assert awm["crashes"] == 0 and awm["rc_nonzero"] == 0 and awm["invalid_rc0"] == 0, f"api warm failed: {s_awm}"
assert apt["crashes"] == 0 and apt["rc_nonzero"] == 0 and apt["invalid_rc0"] == 0, f"api patched failed: {s_apt}"

if tsan == "no-match":
    raise AssertionError("TSan ran but did not report quicksilver.c:11xx data race")

print(f"unsanitized -O3 unpaced qs_prove (all-0xFF): {qff['bad_trials']}/{qff['trials']} trials, {qff['bad_proofs']}/{qff['total_proofs']} corrupted proofs (warmed=0/{qwm['total_proofs']}, patched=0/{qpt['total_proofs']})")
print(f"unsanitized -O3 unpaced qs_prove (real Hamming-ball witness): {qhb['bad_trials']}/{qhb['trials']} trials, {qhb['bad_proofs']}/{qhb['total_proofs']} corrupted proofs")
print(f"unsanitized -O3 public API sig_sign (uhash delay-only align): {aun['bad_trials']}/{aun['trials']} trials, {aun['invalid_rc0']}/{aun['total_sigs']} silent rc=0 invalid sigs rejected by sig_verify (warmed=0/{awm['total_sigs']}, patched=0/{apt['total_sigs']}, crashes=0)")
print(f"secondary TSan check: {tsan}")
PY

printf 'CONFIRMED %s: 6/6 Reference trees source-audited (0/6 Optimized affected); on Reference sydo_160f (-O3, unsanitized, early-stop budgets), cold-start rank_table memset(0xff) race corrupts unpaced QuickSilver proofs and produces invalid rc=0 signatures in delay-aligned public-API sig_sign (0 in warmed/static-const controls; TSan=%s)\n' "$ID" "$TSAN_STATUS"
