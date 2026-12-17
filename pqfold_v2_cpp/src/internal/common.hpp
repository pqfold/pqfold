#pragma once

#include "secure_wipe.hpp"

namespace pqfold_v2 {
inline void secure_zero(void* p, std::size_t n) noexcept {
    pqfold_v2::detail::secure_wipe(p, n);
}
}
