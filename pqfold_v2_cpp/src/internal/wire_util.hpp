#pragma once

#include "hash_kdf.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string_view>

namespace pqfold_v2::wire {
inline Bytes text(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}
inline void put(std::span<std::uint8_t> out, std::uint64_t value) {
    for (std::size_t i = out.size(); i != 0; --i) {
        out[i - 1] = static_cast<std::uint8_t>(value);
        value >>= 8;
    }
    if (value) throw std::invalid_argument("integer does not fit");
}
inline std::uint64_t get(Bytes in) {
    std::uint64_t value = 0;
    for (const auto b : in) value = (value << 8) | b;
    return value;
}
inline bool zero(Bytes data) {
    return std::all_of(data.begin(), data.end(), [](auto b) { return b == 0; });
}
inline void size(Bytes value, std::size_t n) {
    if (value.size() != n) throw std::invalid_argument("invalid field length");
}
class Writer {
public:
    explicit Writer(std::span<std::uint8_t> out) : out_(out) {}
    void add(Bytes value) {
        if (value.size() > std::numeric_limits<std::uint32_t>::max() ||
            out_.size() - pos_ < 4 || value.size() > out_.size() - pos_ - 4)
            throw std::length_error("frame output too small");
        put(out_.subspan(pos_, 4), value.size());
        pos_ += 4;
        std::copy(value.begin(), value.end(), out_.begin() + pos_);
        pos_ += value.size();
    }
    std::size_t size() const { return pos_; }
    Bytes bytes() const { return out_.first(pos_); }
private:
    std::span<std::uint8_t> out_;
    std::size_t pos_ = 0;
};
template<typename Hash>
void hash_field(Hash& hash, Bytes value) {
    if (value.size() > std::numeric_limits<std::uint32_t>::max())
        throw std::length_error("frame field too large");
    std::array<std::uint8_t, 4> n{};
    put(n, value.size());
    hash.update(n);
    hash.update(value);
}
}
