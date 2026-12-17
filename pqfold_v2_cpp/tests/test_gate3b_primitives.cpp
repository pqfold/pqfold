#include "framechain.hpp"
#include "os_rng.hpp"

#include <iostream>
#include <memory>
#include <stdexcept>

namespace {
using namespace pqfold_v2;
Bytes text(const char* value) {
    return {reinterpret_cast<const std::uint8_t*>(value), std::char_traits<char>::length(value)};
}
void check(bool value) {
    if (!value) throw std::runtime_error("Gate 3B primitive assertion failed");
}
template<class F> void reject(F fn) {
    try { fn(); } catch (const std::exception&) { return; }
    throw std::runtime_error("invalid input accepted");
}
Cell576 confirm(const Key32& key, const Key32& context, std::uint64_t nonce) {
    const std::array<std::uint8_t, 512> shard{};
    const auto p = pack_fec(4, 2, 0, 10, 4740, shard);
    return seal_cell(key, 0x21, 1, 0, nonce, context, text("A"), text("B"), p);
}
}

int main() {
    try {
        std::array<std::uint8_t, 64> entropy{};
        os_random(entropy);
        os_random(std::span<std::uint8_t>{});
        const Key32 key{}, context{}, digest{};
        const auto initial = c0_initial(context, 0, text("A"), text("B"));
        const auto c0_plain = pack_c0(1, initial, 0, digest, 0x12345678, 4, 0xffffffffu, {});
        const auto c0_inner = unpack_inner(c0_plain, 0x22, 1, 0);
        check(c0_inner.contrib_ack_digest().size() == 32 &&
              c0_inner.ir_nack_msg_id() == 0x12345678 && c0_inner.ir_nack_missing() == 4);
        reject([&] { (void)c0_inner.stream_type(); });
        const std::array<std::uint8_t, 512> shard{};
        const auto fec = pack_fec(0x11, 0x12345678, 7, 7, 3208, shard, 123, 42, 3, 32768);
        const auto fec_inner = unpack_inner(fec, 0x22, 1, 0);
        check(fec_inner.stream_type() == 0x11 && fec_inner.msg_id() == 0x12345678 &&
              fec_inner.shard_idx() == 7 && fec_inner.k() == 7 && fec_inner.orig_len() == 3208 &&
              fec_inner.shard().size() == 512 && fec_inner.peer_rx_ack == 123 &&
              fec_inner.piggyback_ack().size() == 20 && fec_inner.piggyback_nack_id() == 42 &&
              fec_inner.piggyback_nack_missing() == 3 && fec_inner.piggyback_loss_q16() == 32768);
        reject([&] { (void)fec_inner.ir_nack_msg_id(); });

        const std::array<Cell576, 2> handshakes{confirm(key, context, 1), confirm(key, context, 2)};
        auto chain = std::make_unique<FrameChain>(context, 0, text("A"), text("B"), 1);
        auto damaged = handshakes;
        damaged[1][32] ^= 1;
        reject([&] { chain->import_handshake_nonces(key, context, damaged, 2); });
        check(!chain->locked());
        chain->import_handshake_nonces(key, context, handshakes, 2);
        check(chain->check_and_record_handshake_cell(key, context, 2, handshakes[1]) == ChainStatus::duplicate);
        const auto active = seal_cell(key, 0x22, 1, 0, 1, context, text("A"), text("B"), c0_plain);
        std::array<std::uint8_t, 452> output{};
        check(chain->receive(key, context, active, 0, output).status == ChainStatus::fork_locked);

        auto late = std::make_unique<FrameChain>(context, 0, text("A"), text("B"), 1);
        const auto active_30 = seal_cell(key, 0x22, 1, 0, 30, context, text("A"), text("B"), c0_plain);
        check(late->receive(key, context, active_30, 0, output).status == ChainStatus::new_accept);
        auto forged = confirm(key, context, 30);
        forged[50] ^= 1;
        reject([&] { (void)late->check_and_record_handshake_cell(key, context, 30, forged); });
        check(!late->locked());
        const auto valid = confirm(key, context, 30);
        check(late->check_and_record_handshake_cell(key, context, 30, valid) == ChainStatus::fork_locked);

        auto window = std::make_unique<FrameChain>(context, 0, text("A"), text("B"), 1);
        check(window->check_and_record_handshake_cell(key, context, 1, handshakes[0]) == ChainStatus::new_accept);
        const auto high = confirm(key, context, 257);
        check(window->check_and_record_handshake_cell(key, context, 257, high) == ChainStatus::new_accept);
        check(window->check_and_record_handshake_cell(key, context, 1, handshakes[0]) == ChainStatus::too_old);
        reject([&] { window->import_handshake_nonces(key, context, handshakes, 2); });
        std::cout << "OS RNG, inner-cell fields, and authenticated handshake nonce bridge passed\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n'; return 1;
    }
}
