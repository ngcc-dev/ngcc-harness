// ReSolveD-alpha optimized trees: run sig::rsd::sample_noise once with the secret
// seed marked undefined for Valgrind Memcheck. Built with -DPSET=<parameter set>.
#include <cstdio>
#include <cstring>
#include <valgrind/memcheck.h>
#include "rsd_owf.hpp"
using P = sig::resolved_alpha::PSET;
int main(int argc, char** argv)
{
    const bool control = argc > 1 && std::strcmp(argv[1], "control") == 0;
    uint8_t seed_sk[P::secpar_bytes];
    for (size_t i = 0; i < sizeof seed_sk; ++i)
        seed_sk[i] = (uint8_t)(17 * i + 5);
    static uint8_t e[2048];
    if (!control)
        VALGRIND_MAKE_MEM_UNDEFINED(seed_sk, sizeof seed_sk);
    sig::rsd::sample_noise<P>(e, seed_sk);
    VALGRIND_MAKE_MEM_DEFINED(e, sizeof e);
    unsigned w = 0;
    for (size_t i = 0; i < sizeof e; ++i)
        w += __builtin_popcount(e[i]);
    std::printf("weight %u\n", w);
    return 0;
}
