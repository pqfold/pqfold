#include "pqfold_v2.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {
struct Packet {
    std::array<std::uint8_t, PQFOLD_CELL_SIZE> cell{};
    std::array<std::uint8_t, 6> destination{};
    bool from_a = false;
};

struct Duplex {
    pqfold_ctx* a = nullptr;
    pqfold_ctx* b = nullptr;
    std::array<std::uint8_t, 6> addr_a{127, 0, 0, 1, 0x27, 0x11};
    std::array<std::uint8_t, 6> addr_b{127, 0, 0, 1, 0x27, 0x12};
    std::array<std::uint8_t, 6> roam_addr{127, 0, 0, 1, 0x27, 0x13};
    bool a_roamed = false;
    std::vector<std::uint8_t> sent_to_a, sent_to_b;
    std::vector<std::uint8_t> got_at_a, got_at_b;
    std::deque<Packet> delayed;
    std::uint64_t now = 1;
    bool ready = false;
};

Duplex duplex;
std::uint64_t random_state = 0x94d049bb133111ebull;
std::uint64_t exercise_calls = 0;
std::uint64_t total_delivered = 0;
std::uint32_t max_gen = 0;
bool fault_injected = false;

std::uint8_t random_byte()
{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 7;
    random_state ^= random_state << 17;
    return static_cast<std::uint8_t>(random_state);
}

bool status_is_nonfatal(pqfold_status_t status)
{
    return status == PQFOLD_OK || status == PQFOLD_STATUS_NO_DATA ||
           status == PQFOLD_STATUS_REJECTED || status == PQFOLD_STATUS_DUPLICATE ||
           status == PQFOLD_STATUS_REPLAY || status == PQFOLD_STATUS_TOO_OLD ||
           status == PQFOLD_STATUS_BUFFERED || status == PQFOLD_STATUS_TIMEOUT ||
           status == PQFOLD_STATUS_ROLLBACK_REJECTED ||
           status == PQFOLD_STATUS_DEEP_OVERDUE || status == PQFOLD_STATUS_INVALID_ARG;
}

void check_node(pqfold_ctx* ctx)
{
    pqfold_info info{};
    const pqfold_status_t status = pqfold_get_info(ctx, &info);
    if (status != PQFOLD_OK || info.state == PQFOLD_STATE_FORK_LOCKED ||
        info.active_init_buffers > 32 || info.early_c0_buffered > 8) {
        std::cerr << "node invariant failed: status=" << static_cast<int>(status)
                  << " state=" << static_cast<int>(info.state)
                  << " generation=" << info.generation
                  << " init=" << info.active_init_buffers
                  << " early=" << info.early_c0_buffered << '\n';
        std::abort();
    }
    max_gen = std::max(max_gen, info.generation);
}

bool check_prefix(const std::vector<std::uint8_t>& sent,
                  const std::vector<std::uint8_t>& received)
{
    return received.size() <= sent.size() &&
           std::equal(received.begin(), received.end(), sent.begin());
}

void drain_app(pqfold_ctx* ctx, std::vector<std::uint8_t>& expected,
               std::vector<std::uint8_t>& received)
{
    std::array<std::uint8_t, 1024> output{};
    for (;;) {
        std::size_t amount = 0;
        const pqfold_status_t status =
            pqfold_recv(ctx, output.data(), output.size(), &amount);
        if (status == PQFOLD_STATUS_NO_DATA) break;
        if (status != PQFOLD_OK || amount > output.size()) {
            std::cerr << "recv invariant failed: status=" << static_cast<int>(status)
                      << " amount=" << amount << '\n';
            std::abort();
        }
        received.insert(received.end(), output.begin(), output.begin() + amount);
        total_delivered += amount;
        if (!check_prefix(expected, received)) {
            const auto mismatch = std::mismatch(received.begin(), received.end(),
                                                expected.begin(), expected.end());
            const std::size_t offset =
                static_cast<std::size_t>(mismatch.first - received.begin());
            std::cerr << "application prefix invariant failed: expected="
                      << expected.size() << " received=" << received.size()
                      << " offset=" << offset;
            if (offset < received.size())
                std::cerr << " got=" << static_cast<unsigned>(received[offset]);
            if (offset < expected.size())
                std::cerr << " wanted=" << static_cast<unsigned>(expected[offset]);
            std::cerr << '\n';
            std::abort();
        }
    }
}

void deliver(Packet packet, std::uint8_t mode)
{
    const auto& destination = packet.from_a ? duplex.addr_b
        : (duplex.a_roamed ? duplex.roam_addr : duplex.addr_a);
    if (packet.destination != destination) return;
    pqfold_ctx* receiver = packet.from_a ? duplex.b : duplex.a;
    const auto& normal_addr = packet.from_a
        ? (duplex.a_roamed ? duplex.roam_addr : duplex.addr_a) : duplex.addr_b;
    auto& expected = packet.from_a ? duplex.sent_to_b : duplex.sent_to_a;
    auto& received = packet.from_a ? duplex.got_at_b : duplex.got_at_a;
    const std::uint8_t* source = normal_addr.data();
    std::array<std::uint8_t, PQFOLD_CELL_SIZE> damaged = packet.cell;
    unsigned action = mode & 7u;
    if (received.size() < expected.size() && action != 5u) action = 0;
    if (action == 1u) {
        fault_injected = true;
        return;
    }
    if (action == 3u) {
        fault_injected = true;
        const std::size_t pos = (mode >> 3) % damaged.size();
        damaged[pos] ^= static_cast<std::uint8_t>(1u << ((mode >> 1) & 7u));
        packet.cell = damaged;
    } else if (action == 4u) {
        fault_injected = true;
        duplex.delayed.push_back(packet);
        return;
    } else if (action == 5u && packet.from_a) {
        fault_injected = true;
        source = duplex.roam_addr.data();
    } else if (action == 2u) {
        fault_injected = true;
    }
    const pqfold_status_t status = pqfold_rx_cell(
        receiver, packet.cell.data(), source, normal_addr.size(), duplex.now);
    if (!status_is_nonfatal(status)) {
        std::cerr << "rx status was not nonfatal: " << static_cast<int>(status)
                  << " action=" << action << " generation=" << max_gen << '\n';
        std::abort();
    }
    if (packet.from_a && action == 5u && status == PQFOLD_OK)
        duplex.a_roamed = true;
    drain_app(receiver, expected, received);
    if (action == 2u) {
        const pqfold_status_t duplicate = pqfold_rx_cell(
            receiver, packet.cell.data(), source, normal_addr.size(), duplex.now);
        if (!status_is_nonfatal(duplicate)) {
            std::cerr << "duplicate rx status was not nonfatal: "
                      << static_cast<int>(duplicate) << '\n';
            std::abort();
        }
        drain_app(receiver, expected, received);
    }
    check_node(duplex.a);
    check_node(duplex.b);
}

void pump(std::uint8_t mode, unsigned rounds)
{
    for (unsigned round = 0; round < rounds; ++round) {
        std::vector<Packet> ready;
        for (bool from_a : {true, false}) {
            Packet packet;
            std::size_t destination_size = 0;
            const pqfold_status_t status = pqfold_tx_cell_to(
                from_a ? duplex.a : duplex.b, packet.cell.data(), packet.destination.data(),
                packet.destination.size(), &destination_size, duplex.now);
            if (status == PQFOLD_OK && destination_size != packet.destination.size()) std::abort();
            if (status == PQFOLD_OK) {
                packet.from_a = from_a;
                ready.push_back(packet);
            } else if (status != PQFOLD_STATUS_NO_DATA &&
                       !status_is_nonfatal(status)) {
                std::cerr << "tx status was not nonfatal: "
                          << static_cast<int>(status) << '\n';
                std::abort();
            }
        }
        if ((mode & 0x40u) != 0) std::reverse(ready.begin(), ready.end());
        for (const Packet& packet : ready) deliver(packet, mode);
        if (!duplex.delayed.empty() && (mode & 7u) != 4u) {
            Packet packet = duplex.delayed.front();
            duplex.delayed.pop_front();
            deliver(packet, 0);
        }
        ++duplex.now;
        check_node(duplex.a);
        check_node(duplex.b);
    }
}

bool initialize()
{
    static const std::uint8_t id_a[] = "fuzz-duplex-a";
    static const std::uint8_t id_b[] = "fuzz-duplex-b";
    std::array<std::uint8_t, PQFOLD_ED25519_PK_LEN> ed_a{}, ed_b{};
    std::array<std::uint8_t, PQFOLD_MLDSA_PK_LEN> m_a{}, m_b{};
    pqfold_config config_a{}, config_b{};
    pqfold_info info_a{}, info_b{};
    config_a.struct_size = static_cast<std::uint32_t>(sizeof(config_a));
    config_a.abi_version = PQFOLD_ABI_VERSION;
    config_a.node_id = id_a;
    config_a.node_id_len = sizeof(id_a) - 1;
    config_a.role = PQFOLD_ROLE_INITIATOR;
    config_a.flags = PQFOLD_FLAG_FAST_START_1RTT | PQFOLD_FLAG_ALLOW_ROAMING;
    config_a.fold_interval_c0 = 4;
    config_a.deep_interval_epochs = 2;
    config_b = config_a;
    config_b.node_id = id_b;
    config_b.node_id_len = sizeof(id_b) - 1;
    config_b.role = PQFOLD_ROLE_RESPONDER;
    if (pqfold_create(&config_a, &duplex.a) != PQFOLD_OK ||
        pqfold_create(&config_b, &duplex.b) != PQFOLD_OK ||
        pqfold_get_identity(duplex.a, ed_a.data(), m_a.data()) != PQFOLD_OK ||
        pqfold_get_identity(duplex.b, ed_b.data(), m_b.data()) != PQFOLD_OK ||
        pqfold_trust_peer(duplex.a, id_b, sizeof(id_b) - 1, ed_b.data(), m_b.data()) != PQFOLD_OK ||
        pqfold_trust_peer(duplex.b, id_a, sizeof(id_a) - 1, ed_a.data(), m_a.data()) != PQFOLD_OK ||
        pqfold_connect(duplex.a, duplex.addr_b.data(), duplex.addr_b.size(), duplex.now) != PQFOLD_OK)
        return false;
    for (unsigned tick = 0; tick < 2000; ++tick) {
        for (bool from_a : {true, false}) {
            Packet packet;
            std::size_t destination_size = 0;
            const pqfold_status_t status = pqfold_tx_cell_to(
                from_a ? duplex.a : duplex.b, packet.cell.data(), packet.destination.data(),
                packet.destination.size(), &destination_size, duplex.now);
            if (status == PQFOLD_OK) {
                if (destination_size != packet.destination.size() ||
                    packet.destination != (from_a ? duplex.addr_b : duplex.addr_a)) return false;
                packet.from_a = from_a;
                const auto& source = from_a ? duplex.addr_a : duplex.addr_b;
                pqfold_ctx* receiver = from_a ? duplex.b : duplex.a;
                const pqfold_status_t received = pqfold_rx_cell(
                    receiver, packet.cell.data(), source.data(), source.size(), duplex.now);
                if (!status_is_nonfatal(received)) return false;
            } else if (status != PQFOLD_STATUS_NO_DATA) {
                return false;
            }
        }
        if (pqfold_get_info(duplex.a, &info_a) != PQFOLD_OK ||
            pqfold_get_info(duplex.b, &info_b) != PQFOLD_OK ||
            info_a.state == PQFOLD_STATE_FORK_LOCKED ||
            info_b.state == PQFOLD_STATE_FORK_LOCKED) return false;
        if (info_a.state == PQFOLD_STATE_ACTIVE &&
            info_b.state == PQFOLD_STATE_ACTIVE) {
            duplex.ready = true;
            return true;
        }
        duplex.now += 2;
    }
    return false;
}

void reset_duplex()
{
    if (duplex.a != nullptr) pqfold_destroy(duplex.a);
    if (duplex.b != nullptr) pqfold_destroy(duplex.b);
    duplex = Duplex{};
    if (!initialize()) {
        std::cerr << "trusted duplex reset initialization failed\n";
        std::abort();
    }
}

void maybe_reset_duplex(bool force = false)
{
    ++exercise_calls;
    if (force || duplex.sent_to_a.size() + duplex.sent_to_b.size() > 65536 ||
        exercise_calls % 64 == 0)
        reset_duplex();
}

void exercise(const std::uint8_t* data, std::size_t size)
{
    if (!duplex.ready && !initialize()) {
        std::cerr << "trusted duplex initialization failed\n";
        std::abort();
    }
    fault_injected = false;
    if (size == 0) {
        const std::uint8_t action = random_byte();
        pump(action, 1);
        maybe_reset_duplex(fault_injected);
        return;
    }
    const unsigned operations = static_cast<unsigned>(std::min<std::size_t>(size, 24));
    std::size_t offset = 0;
    for (unsigned operation = 0; operation < operations; ++operation) {
        const std::uint8_t command = data[offset++ % size];
        duplex.now += 1u + command % 11u;
        if ((command & 3u) < 2u) {
            const bool from_a = (command & 1u) == 0;
            const std::size_t length = 1u + command % 600u;
            std::vector<std::uint8_t> payload(length);
            for (std::size_t i = 0; i < length; ++i)
                payload[i] = data[(offset + i) % size] ^ static_cast<std::uint8_t>(command + i);
            pqfold_ctx* sender = from_a ? duplex.a : duplex.b;
            const pqfold_status_t status =
                pqfold_send(sender, payload.data(), payload.size(), duplex.now);
            if (status == PQFOLD_OK || status == PQFOLD_STATUS_BUFFERED) {
                auto& sent = from_a ? duplex.sent_to_b : duplex.sent_to_a;
                sent.insert(sent.end(), payload.begin(), payload.end());
            }
            offset = (offset + length) % size;
            pump(0, 4);
        }
        offset = (offset + 1u) % size;
    }
    if (!check_prefix(duplex.sent_to_a, duplex.got_at_a) ||
        !check_prefix(duplex.sent_to_b, duplex.got_at_b)) {
        std::cerr << "clean delivery prefix invariant failed\n";
        std::abort();
    }

    offset = 0;
    for (unsigned operation = 0; operation < operations; ++operation) {
        const std::uint8_t command = data[offset++ % size];
        duplex.now += 1u + command % 11u;
        if ((command & 3u) < 2u) {
            const std::size_t length = 1u + command % 600u;
            offset = (offset + length) % size;
        }
        pump(data[offset % size], 1u + (command & 3u));
        offset = (offset + 1u) % size;
    }
    for (unsigned i = 0; i < 4; ++i) {
        duplex.now += 200;
        pump(0, 2);
    }
    if (!check_prefix(duplex.sent_to_a, duplex.got_at_a) ||
        !check_prefix(duplex.sent_to_b, duplex.got_at_b)) {
        std::cerr << "final application prefix invariant failed\n";
        std::abort();
    }
    maybe_reset_duplex(fault_injected);
}

bool run_file(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) return false;
    std::vector<std::uint8_t> input((std::istreambuf_iterator<char>(file)),
                                    std::istreambuf_iterator<char>());
    if (input.size() > 1u << 20) return false;
    exercise(input.data(), input.size());
    return true;
}

std::size_t parse_count(const char* text, std::size_t fallback)
{
    char* end = nullptr;
    const unsigned long value = std::strtoul(text, &end, 10);
    return end != text && *end == '\0' && value != 0
        ? static_cast<std::size_t>(value) : fallback;
}
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    exercise(data, size);
    return 0;
}

#ifndef PQFOLD_LIBFUZZER
int main(int argc, char** argv)
{
    std::size_t iterations = 200;
    const auto started = std::chrono::steady_clock::now();
    if (argc > 1 && std::string(argv[1]) == "--self-fuzz") {
        if (argc > 2) iterations = parse_count(argv[2], iterations);
        for (int i = 3; i < argc; ++i) {
            if (!run_file(argv[i])) {
                std::cerr << "unable to read corpus file: " << argv[i] << '\n';
                return 1;
            }
        }
    } else if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            if (!run_file(argv[i])) {
                std::cerr << "unable to read corpus file: " << argv[i] << '\n';
                return 1;
            }
        }
        std::cout << "fuzz_duplex_network: corpus replay passed\n";
        return 0;
    }
    std::array<std::uint8_t, 64> input{};
    for (std::size_t i = 0; i < iterations; ++i) {
        for (auto& byte : input) byte = random_byte();
        input[0] = static_cast<std::uint8_t>(i);
        exercise(input.data(), input.size());
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started).count();
    std::cout << "fuzz_duplex_network: " << iterations
              << " live-session mutation rounds passed in " << elapsed
              << " ms; delivered=" << total_delivered
              << " max_gen=" << max_gen << '\n';
    if (total_delivered == 0 || max_gen == 0) std::abort();
    return 0;
}
#endif
