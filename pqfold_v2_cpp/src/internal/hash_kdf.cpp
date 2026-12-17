#include "hash_kdf.hpp"

#include <limits>
#include <stdexcept>

namespace pqfold_v2 {
std::vector<std::uint8_t> frame(std::initializer_list<Bytes> fields) {
    std::vector<std::uint8_t> output;
    std::size_t total = 0;
    for (const auto field : fields) {
        if (field.size() > std::numeric_limits<std::uint32_t>::max() ||
            output.max_size() - total < 4 ||
            output.max_size() - total - 4 < field.size())
            throw std::length_error("frame field too large");
        total += 4 + field.size();
    }
    output.reserve(total);
    for (const auto field : fields) {
        const auto n = static_cast<std::uint32_t>(field.size());
        output.push_back(static_cast<std::uint8_t>(n >> 24));
        output.push_back(static_cast<std::uint8_t>(n >> 16));
        output.push_back(static_cast<std::uint8_t>(n >> 8));
        output.push_back(static_cast<std::uint8_t>(n));
        output.insert(output.end(), field.begin(), field.end());
    }
    return output;
}
}
