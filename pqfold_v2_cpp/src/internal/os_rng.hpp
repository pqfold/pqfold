#pragma once

#include <cstdint>
#include <span>

namespace pqfold_v2 {
void os_random(std::span<std::uint8_t> output);
}
