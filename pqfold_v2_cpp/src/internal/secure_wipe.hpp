// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-PI-LABYRINTH-Commercial
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))) || defined(__FreeBSD__) || defined(__OpenBSD__)
#include <string.h>
#endif

namespace pi_labyrinth::detail {

inline void secure_wipe(void* data, std::size_t size) noexcept {
    if (size == 0) return;
#if defined(_WIN32)
    SecureZeroMemory(data, size);
#elif (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))) || defined(__FreeBSD__) || defined(__OpenBSD__)
    explicit_bzero(data, size);
#else
    auto* p = static_cast<volatile std::uint8_t*>(data);
    while (size != 0) {
        *p++ = 0;
        --size;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(data) : "memory");
#else
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
#endif
}

template <typename Container>
class WipeGuard {
public:
    explicit WipeGuard(Container& value) noexcept : value_(value) {}
    ~WipeGuard() { secure_wipe(value_.data(), value_.size() * sizeof(typename Container::value_type)); }
    WipeGuard(const WipeGuard&) = delete;
    WipeGuard& operator=(const WipeGuard&) = delete;
private:
    Container& value_;
};

} // namespace pi_labyrinth::detail
