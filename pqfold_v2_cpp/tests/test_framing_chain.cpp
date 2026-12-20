#include "framechain.hpp"
#include "wire_util.hpp"

#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>

namespace {
using namespace pqfold_v2;
Bytes text(const char* p) {
    return {reinterpret_cast<const std::uint8_t*>(p), std::char_traits<char>::length(p)};
}
void check(bool value) { if (!value) throw std::runtime_error("framing or chain mismatch"); }
template<class F> void reject(F fn) {
    try { fn(); } catch (const std::exception&) { return; }
    throw std::runtime_error("invalid input accepted");
}
Cell576 c0(Bytes parent, std::uint64_t seq, std::uint64_t nonce, Bytes app,
           const Key32& key, const Key32& h0) {
    const Key32 digest{};
    const auto p = pack_c0(seq, parent, 0, digest, 0, 0, 0xffffffffu, app);
    return seal_cell(key, 0x22, 1, 0, nonce, h0, text("A"), text("B"), p);
}
}

int main() {
    try {
        FormatA a{}; a.direction = 2; a.kind = 1;
        auto open = pack_format_a(a);
        check(unpack_format_a(open).kind == 1);
        a.shard[0] = 1; reject([&] { (void)pack_format_a(a); }); a.shard[0] = 0;
        a.prefix[20] = 1; reject([&] { (void)pack_format_a(a); }); a.prefix[20] = 0;
        a.direction = 1; a.kind = 2; a.k = 7; a.orig_len = 3232;
        check(unpack_format_a(pack_format_a(a)).orig_len == 3232);
        a.index = 64; reject([&] { (void)pack_format_a(a); }); a.index = 0;
        a.direction = 2; reject([&] { (void)pack_format_a(a); }); a.direction = 1;
        a.direction = 2; a.kind = 3; a.k = 16; a.orig_len = 7988;
        check(unpack_format_a(pack_format_a(a)).kind == 3);
        a.prefix[51] = 1; reject([&] { (void)pack_format_a(a); });
        const Key32 key{}, h0{};
        const auto initial = c0_initial(h0, 0, text("A"), text("B"));
        const auto cell1 = c0(initial, 1, 1, text("one"), key, h0);
        const auto first_link = c0_link(initial, 1, cell1, 0);
        const auto cell2 = c0(first_link, 2, 2, text("two"), key, h0);
        auto chain = std::make_unique<FrameChain>(h0, 0, text("A"), text("B"), 1);
        std::array<std::uint8_t, 4096> delivery{};
        auto result = chain->receive(key, h0, cell2, 0, delivery);
        check(result.status == ChainStatus::new_accept && result.has_inner &&
              result.inner.c0_seq == 2 && result.delivered == 0);
        check(chain->sack_mask() == 2);
        auto snapshot = chain->clone_for_test();
        const auto fork_cell = c0(initial, 1, 9, text("clone"), key, h0);
        check(snapshot->receive(key, h0, fork_cell, 0, delivery).status == ChainStatus::fork_locked);
        check(!chain->locked() && chain->contiguous() == 0);
        result = chain->receive(key, h0, cell1, 0, delivery);
        check(result.status == ChainStatus::new_accept && result.delivered == 6 &&
              std::equal(delivery.begin(), delivery.begin() + 6, text("onetwo").begin()));
        check(chain->sack_mask() == 0);
        check(chain->receive(key, h0, cell1, 0, delivery).status == ChainStatus::duplicate);
        auto invalid_ack_inner = pack_c0(1, initial, 1, key, 0, 0, 0xffffffffu, text("other"));
        auto invalid_ack_cell = seal_cell(key, 0x22, 1, 0, 10, h0, text("A"), text("B"), invalid_ack_inner);
        auto probe = chain->clone_for_test();
        check(probe->receive(key, h0, invalid_ack_cell, std::numeric_limits<std::uint64_t>::max(), delivery).status ==
              ChainStatus::fork_locked);
        check(!chain->locked() && chain->contiguous() == 2);
        auto corrupted = cell1;
        for (auto position : {std::size_t{1}, std::size_t{20}, std::size_t{575}}) {
            corrupted = cell1; corrupted[position] ^= 1;
            reject([&] { (void)chain->receive(key, h0, corrupted, 0, delivery); });
            check(!chain->locked());
        }
        corrupted = cell1; corrupted.back() ^= 1;
        bool auth_failed = false;
        try { (void)open_cell(key, corrupted, h0, text("A"), text("B")); }
        catch (const CellAuthenticationFailed&) { auth_failed = true; }
        check(auth_failed);
        corrupted = cell1; corrupted[14] = 1;
        bool invalid_header = false;
        try { (void)open_cell(key, corrupted, h0, text("A"), text("B")); }
        catch (const std::invalid_argument&) { invalid_header = true; }
        check(invalid_header);
        const auto chaff = pack_chaff();
        const std::array<std::uint8_t, 8> path_token{1, 2, 3, 4, 5, 6, 7, 8};
        for (const std::uint8_t kind : {std::uint8_t{4}, std::uint8_t{5}}) {
            auto path = pack_path(kind, path_token);
            const auto inner = unpack_inner(path, 0x22, 1, 0);
            check(inner.kind == kind && std::equal(inner.path_token().begin(),
                                                   inner.path_token().end(), path_token.begin()));
            path[1] = 7; reject([&] { (void)unpack_inner(path, 0x22, 1, 0); });
            path[1] = 8; path[10] = 1;
            reject([&] { (void)unpack_inner(path, 0x22, 1, 0); });
            reject([&] { (void)unpack_inner(path, 0x21, 1, 0); });
        }
        const auto chaff_cell = seal_cell(key, 0x22, 1, 0, 3, h0, text("A"), text("B"), chaff);
        check(chain->receive(key, h0, chaff_cell, 0, delivery).status == ChainStatus::new_accept);
        check(chain->receive(key, h0, chaff_cell, 0, delivery).status == ChainStatus::replay);
        auto invalid = chaff; invalid[10] = 1;
        reject([&] { (void)unpack_inner(invalid, 0x22, 1, 0); });
        reject([&] { (void)unpack_inner(chaff, 0x21, 1, 0); });
        reject([&] { (void)seal_cell(key, 0x22, 1, 0, 0, h0, text("A"), text("B"), chaff); });
        reject([&] { (void)seal_cell(key, 0x21, 2, 0, 4, h0, text("A"), text("B"), chaff); });
        reject([&] { (void)seal_cell(key, 0x21, 1, 1, 4, h0, text("A"), text("B"), chaff); });
        reject([&] { (void)seal_cell(key, 0x22, 1, 0, 4, h0, std::array<std::uint8_t, 206>{},
                                     text("B"), chaff); });
        std::array<std::uint8_t, 512> shard{};
        auto fec = pack_fec(4, 2, 0, 10, 4740, shard);
        check(unpack_inner(fec, 0x21, 1, 0).kind == 2);
        const auto hs = seal_cell(key, 0x21, 1, 0, 4, h0, text("A"), text("B"), fec);
        check(open_cell(key, hs, h0, text("A"), text("B")).kind == 2);
        reject([&] { (void)chain->receive(key, h0, hs, 0, delivery); });
        fec[11] = 1; reject([&] { (void)unpack_inner(fec, 0x21, 1, 0); }); fec[11] = 0;
        fec[524] = 1; reject([&] { (void)unpack_inner(fec, 0x21, 1, 0); });
        fec = pack_fec(0x11, 3, 0, 7, 3208, shard);
        check(unpack_inner(fec, 0x22, 1, 0).kind == 2);
        check(unpack_inner(pack_fec(0x12, 4, 0, 15, 7241, shard), 0x22, 2, 1).kind == 2);
        check(unpack_inner(pack_fec(0x13, 4, 0, 29, 14425, shard), 0x22, 2, 1).kind == 2);
        check(unpack_inner(pack_fec(0x11, 3, 0, 7, 3208, shard, 0, 0, 0, 32768),
                           0x22, 1, 0).kind == 2);
        reject([&] { (void)pack_fec(0x11, 3, 0, 7, 3208, shard, 0, 0, 0, 32769); });
        fec[539] = 1; reject([&] { (void)unpack_inner(fec, 0x22, 1, 0); }); fec[539] = 0;
        fec[537] = 0x80; fec[538] = 1; reject([&] { (void)unpack_inner(fec, 0x22, 1, 0); });
        auto plain = pack_c0(1, initial, 0, key, 0, 0, 0xffffffffu, text("x"));
        reject([&] { (void)pack_c0(0, initial, 0, key, 0, 0, 0xffffffffu, {}); });
        reject([&] { (void)pack_c0(1, initial, 0, key, 0, 0, 0xffffffffu, std::array<std::uint8_t, 453>{}); });
        plain[86] = plain[87] = plain[88] = plain[89] = 0;
        reject([&] { (void)unpack_inner(plain, 0x22, 1, 0); });
        plain = pack_c0(1, initial, 0, key, 0, 0, 0xffffffffu, text("x"));
        plain[90] = 1; plain[91] = 0xc5; reject([&] { (void)unpack_inner(plain, 0x22, 1, 0); });
        auto modified_inner = open_cell(key, cell1, h0, text("A"), text("B"));
        modified_inner.raw[90] = 1; modified_inner.raw[91] = 0xc5;
        reject([&] { (void)modified_inner.app(); });
        plain = pack_c0(1, initial, 0, key, 0, 0, 0xffffffffu, text("x"));
        plain[543] = 1; reject([&] { (void)unpack_inner(plain, 0x22, 1, 0); });
        auto extended = pack_c0(1, initial, 0, key, 0, 0, 0xffffffffu, text("x"),
                                std::uint64_t{1} << 63);
        auto parsed = unpack_inner(extended, 0x22, 1, 0);
        check(parsed.sack_mask() == (std::uint64_t{1} << 63) &&
              std::equal(parsed.app().begin(), parsed.app().end(), text("x").begin()));
        extended[90] = 0x81; extended[91] = 0xbd;
        reject([&] { (void)unpack_inner(extended, 0x22, 1, 0); });
        extended = pack_c0(1, initial, 0, key, 0, 0, 0xffffffffu, {}, 2);
        extended[99] = 0;
        reject([&] { (void)unpack_inner(extended, 0x22, 1, 0); });
        reject([&] { (void)pack_c0(1, initial, 0, key, 0, 0, 0xffffffffu,
                                   std::array<std::uint8_t, 445>{}, 2); });
        auto forked = std::make_unique<FrameChain>(h0, 0, text("A"), text("B"), 1);
        (void)forked->receive(key, h0, cell2, 0, delivery);
        const auto clone = c0(initial, 1, 9, text("clone"), key, h0);
        check(forked->receive(key, h0, clone, 0, delivery).status == ChainStatus::fork_locked);
        auto collision = std::make_unique<FrameChain>(h0, 0, text("A"), text("B"), 1);
        (void)collision->receive(key, h0, cell1, 0, delivery);
        const auto conflicting = seal_cell(key, 0x22, 1, 0, 1, h0, text("A"), text("B"), chaff);
        check(collision->receive(key, h0, conflicting, 0, delivery).status == ChainStatus::fork_locked);
        auto reverse_collision = std::make_unique<FrameChain>(h0, 0, text("A"), text("B"), 1);
        (void)reverse_collision->receive(key, h0, conflicting, 0, delivery);
        check(reverse_collision->receive(key, h0, cell1, 0, delivery).status == ChainStatus::fork_locked);
        auto bounded = std::make_unique<FrameChain>(h0, 0, text("A"), text("B"), 1);
        reject([&] { (void)bounded->receive(key, h0, cell1, 0, std::span(delivery).first(1)); });
        check(bounded->contiguous() == 0 && !bounded->locked());
        check(bounded->receive(key, h0, cell1, 0, delivery).status == ChainStatus::new_accept);
        const auto ack_plain = pack_c0(2, first_link, 1, key, 0, 0, 0xffffffffu, {});
        const auto ack_cell = seal_cell(key, 0x22, 1, 0, 20, h0, text("A"), text("B"), ack_plain);
        reject([&] { (void)bounded->receive(key, h0, ack_cell, 0, delivery); });
        check(!bounded->locked());
        auto window = std::make_unique<FrameChain>(h0, 0, text("A"), text("B"), 1);
        for (std::uint64_t nonce = 1000; nonce < 1257; ++nonce) {
            const auto v = seal_cell(key, 0x22, 1, 0, nonce, h0, text("A"), text("B"), chaff);
            check(window->receive(key, h0, v, 0, delivery).status == ChainStatus::new_accept);
        }
        check(window->receive(key, h0, cell1, 0, delivery).status == ChainStatus::new_accept);
        auto link = first_link;
        for (std::uint64_t seq = 2; seq <= 257; ++seq) {
            const auto v = c0(link, seq, seq, {}, key, h0);
            check(window->receive(key, h0, v, 0, delivery).status == ChainStatus::new_accept);
            link = c0_link(link, seq, v, 0);
        }
        check(window->receive(key, h0, cell1, 0, delivery).status == ChainStatus::too_old);
        const auto wrong = c0(initial, 258, 258, {}, key, h0);
        check(window->receive(key, h0, wrong, 0, delivery).status == ChainStatus::fork_locked);
        std::array<std::uint8_t, kC0FecShardSize> c0_shard{};
        auto parity = pack_c0_fec(1, 8, 3, c0_shard);
        check(unpack_inner(parity, 0x22, 1, 0).c0_fec_base() == 1);
        reject([&] { (void)pack_c0_fec(0, 8, 0, c0_shard); });
        reject([&] { (void)pack_c0_fec(1, 0, 0, c0_shard); });
        reject([&] { (void)pack_c0_fec(1, 9, 0, c0_shard); });
        reject([&] { (void)pack_c0_fec(1, 8, 4, c0_shard); });
        reject([&] { (void)pack_c0_fec(std::numeric_limits<std::uint64_t>::max(), 2, 0, c0_shard); });
        reject([&] { (void)unpack_inner(parity, 0x21, 1, 0); });
        reject([&] { (void)seal_cell(key, 0x22, 1, 0, 1, h0, text("A"), text("B"), parity); });
        reject([&] { (void)seal_cell(key, 0x22, 1, 0, kC0FecNonceDomain | 1, h0,
                                     text("A"), text("B"), chaff); });
        auto parity_cell = seal_cell(key, 0x22, 1, 0, kC0FecNonceDomain | 1,
                                     h0, text("A"), text("B"), parity);
        auto parity_chain = std::make_unique<FrameChain>(h0, 0, text("A"), text("B"), 1);
        check(parity_chain->receive(key, h0, parity_cell, 0, delivery).status == ChainStatus::new_accept);
        check(parity_chain->receive(key, h0, cell1, 0, delivery).status == ChainStatus::new_accept);
        check(parity_chain->receive(key, h0, parity_cell, 0, delivery).status == ChainStatus::replay);
        parity_cell[50] ^= 1;
        reject([&] { (void)parity_chain->receive(key, h0, parity_cell, 0, delivery); });
        parity[10] = 4;
        reject([&] { (void)unpack_inner(parity, 0x22, 1, 0); });
        const auto compact = pack_c0(1, initial, 0, key, 0, 0, 0xffffffffu,
                                     std::array<std::uint8_t, 434>{}, 2, true);
        check(unpack_inner(compact, 0x22, 1, 0).c0_fec_enabled());
        check(std::all_of(compact.begin() + 534, compact.end(), [](auto byte) { return byte == 0; }));
        reject([&] { (void)pack_c0(1, initial, 0, key, 0, 0, 0xffffffffu,
                                   std::array<std::uint8_t, 435>{}, 0, true); });
        std::cout << "framing and FrameChain passed\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n'; return 1;
    }
}
