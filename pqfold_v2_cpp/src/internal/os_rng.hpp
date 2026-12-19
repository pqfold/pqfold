#pragma once

#include <cstdint>
#include <span>
#include <stdexcept>

namespace pqfold_v2 {
using ExtraEntropyFn = bool (*)(void*, std::uint8_t*, std::size_t*);
class EntropyError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};
void os_random(std::span<std::uint8_t> output);
void require_extra_entropy(ExtraEntropyFn extra, void* context);
}
