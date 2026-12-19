#include "os_rng.hpp"
#include "common.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>
#include <string>

#ifdef _WIN32
#include <bcrypt.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <stdlib.h>
#elif defined(__linux__)
#include <cerrno>
#include <cstring>
#include <sys/random.h>
#else
#error Unsupported operating system for OS randomness
#endif

namespace pqfold_v2 {
void os_random(std::span<std::uint8_t> output) {
#ifdef _WIN32
    std::size_t offset = 0;
    while (offset < output.size()) {
        const auto count = static_cast<ULONG>(
            std::min<std::size_t>(output.size() - offset, std::numeric_limits<ULONG>::max()));
        const auto status = BCryptGenRandom(nullptr, output.data() + offset, count, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status < 0) {
            secure_zero(output.data(), output.size());
            throw EntropyError("BCryptGenRandom failed: " +
                                     std::to_string(static_cast<unsigned long>(status)));
        }
        offset += count;
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    if (!output.empty()) arc4random_buf(output.data(), output.size());
#elif defined(__linux__)
    std::size_t offset = 0;
    while (offset < output.size()) {
        const auto count = std::min<std::size_t>(output.size() - offset,
                                                 static_cast<std::size_t>(std::numeric_limits<ssize_t>::max()));
        const auto result = getrandom(output.data() + offset, count, 0);
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0) {
            const int error = errno;
            secure_zero(output.data(), output.size());
            throw EntropyError(result == 0 ? "getrandom returned zero" :
                               std::string("getrandom failed: ") + std::strerror(error));
        }
        offset += static_cast<std::size_t>(result);
    }
#endif
}
void require_extra_entropy(ExtraEntropyFn extra, void* context) {
    if (!extra) return;
    std::array<std::uint8_t, 4096> bytes{};
    pqfold_v2::detail::WipeGuard guard(bytes);
    auto length = bytes.size();
    if (!extra(context, bytes.data(), &length) || length == 0 || length > bytes.size())
        throw EntropyError("extra entropy callback failed");
}
}
