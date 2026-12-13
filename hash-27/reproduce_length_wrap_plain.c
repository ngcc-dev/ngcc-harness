/*
 * hash-27 plain-build check: does the reference bit-copy loop write message
 * bytes past the calloc block before it faults?  calloc is wrapped (link with
 * -Wl,--wrap=calloc) so that a 512-byte 0x11 sentinel follows the block; the
 * message is 4096 bytes of 'X' followed by an inaccessible page.
 * Usage: prog DIGEST_BITS LEN.  Prints the calloc size and how many sentinel
 * bytes were overwritten with the message byte when the read faults.
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
int CryptHash(int, const unsigned char *, unsigned long long, unsigned char *);
void *__real_calloc(size_t, size_t);
static unsigned char *sent; static size_t req;
void *__wrap_calloc(size_t a, size_t b) {
    size_t n = a * b, r = (n + 15) & ~(size_t)15;
    unsigned char *p = __real_calloc(1, r + 512);
    if (!p) return p;
    sent = p + r; req = n; memset(sent, 0x11, 512); return p;
}
static void h(int s) {
    int x = 0; for (int i = 0; i < 512; i++) x += sent[i] == 'X';
    char b[128]; int n = snprintf(b, sizeof b, "SIGSEGV: calloc(%zu); %d/512 sentinel bytes now 'X'\n", req, x);
    write(1, b, n); _exit(3);
}
int main(int argc, char **argv) {
    int bits = atoi(argv[1]); unsigned long long L = strtoull(argv[2], 0, 0);
    long pg = sysconf(_SC_PAGESIZE);
    unsigned char *m = mmap(0, 4096 + pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(m, 'X', 4096); mprotect(m + 4096, pg, PROT_NONE);
    static char alt[65536]; stack_t ss = { .ss_sp = alt, .ss_size = sizeof alt }; sigaltstack(&ss, 0);
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = h; sa.sa_flags = SA_ONSTACK;
    sigaction(SIGSEGV, &sa, 0);
    unsigned char d[128];
    int rc = CryptHash(bits, m, L, d);
    printf("returned rc=%d\n", rc); return 0;
}
