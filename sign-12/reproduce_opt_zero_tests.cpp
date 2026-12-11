// Galas optimized trees: unpack a secret key (the signer's first step, which
// recomputes the witness) with the key k marked undefined for Valgrind Memcheck.
// Built with -DPSET=<galas_ngcc_...>.
#include <cstdio>
#include <cstring>
#include <valgrind/memcheck.h>
#include "faest_keys.inc"
using P = faest::galas::PSET;
int main(int argc, char** argv)
{
    const bool control = argc > 1 && std::strcmp(argv[1], "control") == 0;
    constexpr std::size_t iv = faest::FAEST_IV_BYTES<P>, n = faest::FAEST_SECRET_KEY_BYTES<P>;
    uint8_t packed[n];
    for (std::size_t i = 0; i < n; ++i)
        packed[i] = static_cast<uint8_t>(37 * i + 11);
    packed[iv] |= 0x03;   // the two fixed key bits
    static faest::secret_key<P> sk;
    if (!control)
        VALGRIND_MAKE_MEM_UNDEFINED(packed + iv, n - iv);
    bool ok = faest::faest_unpack_secret_key<P>(&sk, packed);
    VALGRIND_MAKE_MEM_DEFINED(&sk, sizeof sk);
    std::printf("unpacked %d\n", ok ? 1 : 0);
    return ok ? 0 : 3;
}
