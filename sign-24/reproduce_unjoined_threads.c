/* sign-24-7: the optimized Sigurd-128 and Sigurd-512 verifiers return
 * from Commitment_Open_Verifier_Raw as soon as one Merkle group fails,
 * without joining the worker threads of the later groups.
 *
 * The join loop (Sigurd-128 sig_core.c:1714-1724, Sigurd-512 :1610-1620)
 * calls pthread_join(threads[i]) and returns 0 when tasks[i].success is 0,
 * so threads i+1 .. total_groups-1 are never joined. A joinable thread that
 * is never joined keeps its stack mapping for the life of the process.
 *
 * Calls only the public API, one call at a time from one thread. One key
 * pair and one honest signature; "bad" is that signature with the first byte
 * of every opened e_hat value (the last opennum * RAW_POLY_BYTES bytes)
 * flipped. Those values are not hashed into any challenge, so the opened
 * positions and proof-hash counts stay valid and every group's Merkle check
 * fails, group 0 included.
 *
 *   leak N     control: N verifications of the genuine signature;
 *              test: N verifications of bad; then N verifications of the
 *              genuine signature on another message (an ordinary rejection);
 *              VmSize growth after each, in KiB and in default thread stacks.
 *   exhaust N  set RLIMIT_AS to the current VmSize + 1 GiB, check that a
 *              256 MiB allocation succeeds (control) and is freed, run up to N
 *              verifications of bad, then try the allocation again and verify
 *              the genuine signature.
 *   crash P N [genuine]
 *              P forked processes, one at a time, each verifying bad (or,
 *              with "genuine", the genuine signature) N times; after each
 *              call the caller clears a 256 KiB local array, sleeps 200 us
 *              and reads the array back, as ordinary caller code reuses the
 *              stack. A SIGSEGV handler reports whether the main thread or
 *              another thread faulted. Prints processes that faulted and
 *              wrong verdicts.
 *   asan N     N verifications of bad, for a sanitizer build. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "drng.h"
#include "sig_core.h"

DRNG_ctx drng_algorithm;

unsigned long long sig_get_pk_len_bytes(void);
unsigned long long sig_get_sk_len_bytes(void);
unsigned long long sig_get_sn_len_bytes(void);
int sig_keygen(unsigned char *pk, unsigned long long *pk_len_bytes,
               unsigned char *sk, unsigned long long *sk_len_bytes);
int sig_sign(unsigned char *sk, unsigned long long sk_len_bytes,
             unsigned char *m, unsigned long long m_len_bytes,
             unsigned char *sn, unsigned long long *sn_len_bytes);
int sig_verify(unsigned char *pk, unsigned long long pk_len_bytes,
               unsigned char *sn, unsigned long long sn_len_bytes,
               unsigned char *m, unsigned long long m_len_bytes);

static unsigned char *pk, *sk, *sn, *bad;
static unsigned long long pkl, skl, snl;
static unsigned char msg[32], alt[32];

static long vmsize_kib(void)
{
    char line[256];
    long v = -1;
    FILE *f = fopen("/proc/self/status", "r");
    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, "VmSize:", 7)) v = atol(line + 7);
    if (f) fclose(f);
    return v;
}

static int verify(unsigned char *s, unsigned char *m)
{
    return sig_verify(pk, pkl, s, snl, m, sizeof msg);
}

static void on_segv(int sig)
{
    /* exit 40: a worker thread faulted; 41: the main thread */
    _exit(syscall(SYS_gettid) == getpid() ? 41 : 40);
    (void)sig;
}

static __attribute__((noinline)) unsigned caller_work(void)
{
    volatile unsigned char buf[256 << 10];
    unsigned sum = 0;
    memset((void *)buf, 0, sizeof buf);
    usleep(200);
    for (size_t i = 0; i < sizeof buf; i += 4096) sum += buf[i];
    return sum;
}

static void leak_run(const char *label, unsigned char *s, unsigned char *m, int n, long stack_kib, int want_accept)
{
    long v0 = vmsize_kib(), dv;
    int k = 0;
    for (int i = 0; i < n; i++)
        k += want_accept ? verify(s, m) == 0 : verify(s, m) != 0;
    dv = vmsize_kib() - v0;
    printf("%s %s %d/%d, VmSize %+ld KiB (%.1f thread stacks)\n", label,
           want_accept ? "accepted" : "rejected", k, n, dv, (double)dv / (double)stack_kib);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "leak";
    int n = argc > 2 ? atoi(argv[2]) : 20;
    unsigned char seed[48];
    pthread_attr_t attr;
    size_t stack = 0;

    for (size_t i = 0; i < sizeof seed; i++) seed[i] = (unsigned char)(0x5a ^ i);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    pkl = sig_get_pk_len_bytes(); skl = sig_get_sk_len_bytes(); snl = sig_get_sn_len_bytes();
    pk = calloc(1, pkl); sk = calloc(1, skl); sn = calloc(1, snl); bad = calloc(1, snl);
    if (!pk || !sk || !sn || !bad) return 2;
    for (size_t i = 0; i < sizeof msg; i++) msg[i] = alt[i] = (unsigned char)i;
    alt[0] ^= 1;
    if (sig_keygen(pk, &pkl, sk, &skl) || sig_sign(sk, skl, msg, sizeof msg, sn, &snl)) return 2;
    memcpy(bad, sn, snl);
    for (unsigned long long k = 0; k < (unsigned long long)opennum; k++)
        bad[snl - (unsigned long long)opennum * RAW_POLY_BYTES + k * RAW_POLY_BYTES] ^= 0x01;
    if (pthread_getattr_default_np(&attr) || pthread_attr_getstacksize(&attr, &stack)) return 2;

    for (int i = 0; i < 3; i++) (void)verify(sn, msg); /* warm the key cache and glibc's stack cache */

    if (!strcmp(mode, "crash")) {
        int procs = n, calls = argc > 3 ? atoi(argv[3]) : 30;
        int genuine = argc > 4 && !strcmp(argv[4], "genuine");
        int worker = 0, mainthr = 0, wrong = 0, other = 0;
        for (int p = 0; p < procs; p++) {
            int st;
            pid_t pid = fork();
            if (pid < 0) return 2;
            if (pid == 0) {
                int w = 0;
                signal(SIGSEGV, on_segv);
                for (int i = 0; i < calls; i++) {
                    int rc = verify(genuine ? sn : bad, msg);
                    w += genuine ? rc != 0 : rc == 0;
                    caller_work();
                }
                _exit(w ? 3 : 0);
            }
            if (waitpid(pid, &st, 0) != pid) return 2;
            if (WIFEXITED(st) && WEXITSTATUS(st) == 40) worker++;
            else if (WIFEXITED(st) && WEXITSTATUS(st) == 41) mainthr++;
            else if (WIFEXITED(st) && WEXITSTATUS(st) == 3) wrong++;
            else if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) other++;
        }
        printf("crash: %s signature, %d processes x %d calls: SIGSEGV in a worker thread %d, in the main thread %d, wrong verdict %d, other abnormal exit %d\n",
               genuine ? "genuine" : "altered", procs, calls, worker, mainthr, wrong, other);
        return 0;
    }
    if (!strcmp(mode, "asan")) {
        int r = 0;
        for (int i = 0; i < n; i++) r += verify(bad, msg) != 0;
        printf("asan: rejected %d/%d, no report\n", r, n);
        return 0;
    }
    if (!strcmp(mode, "exhaust")) {
        struct rlimit rl;
        size_t big = (size_t)256 << 20;
        volatile char *p;
        int r = 0, before, after;
        rl.rlim_cur = rl.rlim_max = (rlim_t)(vmsize_kib() + (1L << 20)) * 1024;
        if (setrlimit(RLIMIT_AS, &rl)) return 2;
        p = malloc(big);
        if (p) p[big - 1] = 1;
        before = p != NULL;
        free((void *)p);
        for (int i = 0; i < n; i++) r += verify(bad, msg) != 0;
        p = malloc(big);
        if (p) p[big - 1] = 1;
        after = p != NULL;
        free((void *)p);
        printf("address-space limit VmSize+1 GiB: 256 MiB malloc before %s; %d/%d rejected; VmSize now %ld MiB of %ld; 256 MiB malloc after %s; genuine signature afterwards %s\n",
               before ? "ok" : "FAILED", r, n, vmsize_kib() / 1024, (long)(rl.rlim_cur >> 20),
               after ? "ok" : "failed", verify(sn, msg) == 0 ? "accepted" : "REJECTED");
        return 0;
    }
    printf("total_groups=%d, default thread stack %zu KiB\n", (int)total_groups, stack >> 10);
    leak_run("control: genuine signature", sn, msg, n, (long)(stack >> 10), 1);
    leak_run("test: opened values altered", bad, msg, n, (long)(stack >> 10), 0);
    leak_run("ordinary: genuine signature, other message", sn, alt, n, (long)(stack >> 10), 0);
    printf("after: genuine signature %s\n", verify(sn, msg) == 0 ? "accepted" : "REJECTED");
    return 0;
}
