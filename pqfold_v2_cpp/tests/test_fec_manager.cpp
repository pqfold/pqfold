#include "fec_manager.hpp"

#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>
#include <string>

using namespace pqfold_v2;
namespace {
void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
template<class Exception, class Func>
void throws(Func&& func, const char* message) {
    try { func(); } catch (const Exception&) { return; }
    throw std::runtime_error(message);
}
bool matches(FecBytes data, void* context) {
    const auto& expected = *static_cast<const FecBuffer*>(context);
    return std::equal(data.begin(), data.end(), expected.begin(), expected.end());
}
bool reject(FecBytes, void*) { return false; }
void check_recovery() {
    FecBuffer payload(1100);
    for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i);
    FecOutbound tx(payload, 3, 0);
    FecManager manager;
    throws<std::invalid_argument>([&] { manager.open("a", 3, payload.size(), 0, false); }, "cookie gate");
    auto& inbound = manager.open("a", 3, payload.size(), 0, true);
    require(!inbound.nack(149), "early nack");
    require(inbound.nack(150) == 3, "missing nack");
    std::array<std::array<std::uint8_t, 512>, 4> shards{};
    for (unsigned i = 0; i < 3; ++i) require(tx.next_shard(0, shards[i]) == i, "systematic index");
    require(!tx.next_shard(0, shards[3]), "unexpected parity");
    tx.request(1, 150, 7);
    auto cloned_tx = tx.clone_for_test();
    require(tx.next_shard(150, shards[3]) == 3, "incremental parity");
    std::array<std::uint8_t, 512> cloned_shard{};
    require(cloned_tx->next_shard(150, cloned_shard) == 3 && cloned_shard == shards[3], "cloned outbound");
    shards[0][7] ^= 0x80;
    for (unsigned i = 0; i < 3; ++i)
        require(!manager.add("a", i, shards[i], 150, matches, &payload), "accepted poisoned shard");
    auto cloned_manager = manager.clone_for_test();
    auto result = manager.add("a", 3, shards[3], 151, matches, &payload);
    require(result && *result == payload && manager.active() == 0, "poison recovery failed");
    auto cloned_result = cloned_manager->add("a", 3, cloned_shard, 151, matches, &payload);
    require(cloned_result && *cloned_result == payload && cloned_manager->active() == 0, "cloned inbound");
}
void check_budget() {
    FecBuffer payload(1, 42);
    FecOutbound tx(payload, 1, 0);
    std::array<std::uint8_t, 512> shard{};
    require(tx.next_shard(0, shard) == 0, "initial shard");
    tx.request(64, 1, 1);
    tx.request(64, 1, 1);
    for (unsigned i = 1; i < 64; ++i) require(tx.next_shard(1, shard) == i, "new parity");
    require(tx.next_shard(1, shard) == 0, "first repeat");
    require(!tx.next_shard(1, shard), "duplicate feedback changed budget");
    tx.request(64, 2, 2);
    for (unsigned i = 1; i < 64; ++i) require(tx.next_shard(2, shard) == i, "first cycle");
    require(tx.next_shard(2, shard) == 0, "second repeat");
    tx.request(64, 3, 3);
    for (unsigned i = 1; i < 64; ++i) require(tx.next_shard(3, shard) == i, "partial remaining cycle");
    require(!tx.next_shard(3, shard) && tx.repeat_cycles() == 2, "repeat budget");
    throws<FecTimeout>([&] { tx.request(1, 4, 4); }, "missing budget timeout");
    throws<FecTimeout>([&] { tx.request(1, 10000, 3); }, "duplicate bypassed deadline");
    auto collision = std::make_unique<FecOutbound>(payload, 1, 0);
    require(collision->next_shard(0, shard) == 0, "collision setup");
    collision->request(1, 150, 150);
    require(collision->next_shard(150, shard) == 1, "feedback request");
    collision->request_auto(1, 150);
    require(collision->next_shard(150, shard) == 2, "automatic retry collided with feedback ID");
}
void check_limits() {
    FecManager manager;
    for (unsigned i = 0; i < 16; ++i)
        manager.open(std::to_string(i), 1, 1, 0, true);
    throws<std::length_error>([&] { manager.open("overflow", 1, 1, 0, true); }, "memory cap");
    manager.finish("0", 1, false);
    throws<std::invalid_argument>([&] { manager.open("0", 1, 1, 1, true); }, "negative cache");
    manager.open("0", 1, 1, 10001, true);
    require(r_init(7, 0) == 0 && loss_q16(0.5) == 32768, "loss coding");
    LossEstimator loss;
    require(loss.update(1) == 0.25, "loss estimator");
}
void check_rejection() {
    std::array<std::uint8_t, 512> shard{};
    FecManager manager;
    auto& inbound = manager.open("bad", 1, 1, 0, true);
    require(inbound.nack(150) == 1 && !inbound.nack(149), "backwards nack time");
    for (unsigned i = 0; i < 8; ++i)
        require(!manager.add("bad", i, shard, 151, reject, nullptr), "unexpected validation");
    require(manager.active() == 0, "failed candidate limit");
    throws<std::invalid_argument>([&] { manager.open("bad", 1, 1, 151, true); }, "failed message not cached");
    FecInbound fresh(1, 1, 0);
    require(!fresh.add(0, shard, 0, reject, nullptr), "unexpected acceptance");
    shard[0] = 1;
    throws<std::invalid_argument>([&] { fresh.add(0, shard, 0, reject, nullptr); }, "conflicting duplicate");
    throws<FecTimeout>([&] { fresh.nack(10000); }, "missing inbound timeout");
}
void check_nack_scheduler() {
    FecManager manager;
    manager.open("msg", 3, 1100, 0, true);
    require(!manager.next_nack(149), "early scheduler nack");
    const auto first = manager.next_nack(150);
    require(first && first->first == "msg" && first->second == 3, "missing scheduler nack");
    require(!manager.next_nack(151), "duplicate scheduler nack");
    auto cloned = manager.clone_for_test();
    require(!cloned->next_nack(299) && cloned->next_nack(300).has_value(), "cloned nack timer");
}
}
int main() {
    try { check_recovery(); check_budget(); check_limits(); check_rejection(); check_nack_scheduler(); }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
    return 0;
}
