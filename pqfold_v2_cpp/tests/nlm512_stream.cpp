#include "nlm512.hpp"

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <string>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

int main(int argc, char** argv) {
    std::uint64_t blocks = std::numeric_limits<std::uint64_t>::max();
    if (argc > 2) {
        std::fputs("usage: nlm512_stream [blocks]\n", stderr);
        return 2;
    }
    if (argc == 2) {
        char* end = nullptr;
        errno = 0;
        if (argv[1][0] == '-') { std::fputs("invalid block count\n", stderr); return 2; }
        blocks = std::strtoull(argv[1], &end, 10);
        if (errno || end == argv[1] || *end) {
            std::fputs("invalid block count\n", stderr);
            return 2;
        }
    }
#if defined(_WIN32)
    if (_setmode(_fileno(stdout), _O_BINARY) == -1) {
        std::perror("set binary stdout");
        return 1;
    }
#endif
    for (std::uint64_t i = 0; i < blocks; ++i) {
        pqfold_v2::NlmState state{};
        state[7] = i;
        pqfold_v2::nlm512_permute(state);
        std::array<std::uint8_t, 64> output{};
        for (unsigned w = 0; w < 8; ++w)
            for (unsigned b = 0; b < 8; ++b)
                output[8 * w + b] = static_cast<std::uint8_t>(state[w] >> (56 - 8 * b));
        pqfold_v2::nlm512_clear(state);
        if (std::fwrite(output.data(), 1, output.size(), stdout) != output.size()) {
            std::perror("write stdout");
            return 1;
        }
    }
    if (std::fflush(stdout) != 0) { std::perror("flush stdout"); return 1; }
}
