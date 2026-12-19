#include "pqfold_v2.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {
std::uint64_t random_state = 0xd1b54a32d192ed03ull;

struct TrustedPair {
    pqfold_ctx* initiator = nullptr;
    pqfold_ctx* responder = nullptr;
    std::array<std::uint8_t, 8> addr_a{127, 0, 0, 1, 0x27, 0x21, 0, 0};
    std::array<std::uint8_t, 8> addr_b{127, 0, 0, 1, 0x27, 0x22, 0, 0};
    std::uint64_t now = 1;
    std::uint64_t parsed = 0;
    bool ready = false;
};

TrustedPair trusted_pair;

pqfold_status_t tx_cell(pqfold_ctx* ctx, std::uint8_t* cell, std::uint64_t now)
{
    std::array<std::uint8_t, 8> destination{};
    std::size_t destination_size = 0;
    return pqfold_tx_cell_to(ctx, cell, destination.data(), destination.size(),
                             &destination_size, now);
}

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
           status == PQFOLD_STATUS_BUFFERED || status == PQFOLD_STATUS_TIMEOUT;
}

bool initialize_pair()
{
    static const std::uint8_t id_a[] = "fuzz-rx-local";
    static const std::uint8_t id_b[] = "fuzz-rx-peer";
    std::array<std::uint8_t, PQFOLD_ED25519_PK_LEN> ed_a{}, ed_b{};
    std::array<std::uint8_t, PQFOLD_MLDSA_PK_LEN> m_a{}, m_b{};
    pqfold_config config_a{}, config_b{};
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
    if (pqfold_create(&config_a, &trusted_pair.initiator) != PQFOLD_OK ||
        pqfold_create(&config_b, &trusted_pair.responder) != PQFOLD_OK ||
        pqfold_get_identity(trusted_pair.initiator, ed_a.data(), m_a.data()) != PQFOLD_OK ||
        pqfold_get_identity(trusted_pair.responder, ed_b.data(), m_b.data()) != PQFOLD_OK ||
        pqfold_trust_peer(trusted_pair.initiator, id_b, sizeof(id_b) - 1,
                          ed_b.data(), m_b.data()) != PQFOLD_OK ||
        pqfold_trust_peer(trusted_pair.responder, id_a, sizeof(id_a) - 1,
                          ed_a.data(), m_a.data()) != PQFOLD_OK ||
        pqfold_connect(trusted_pair.initiator, trusted_pair.addr_b.data(),
                       trusted_pair.addr_b.size(), trusted_pair.now) != PQFOLD_OK)
        return false;

    for (unsigned tick = 0; tick < 2000; ++tick) {
        for (bool from_a : {true, false}) {
            std::array<std::uint8_t, PQFOLD_CELL_SIZE> cell{};
            pqfold_ctx* sender = from_a ? trusted_pair.initiator : trusted_pair.responder;
            pqfold_ctx* receiver = from_a ? trusted_pair.responder : trusted_pair.initiator;
            const auto& source = from_a ? trusted_pair.addr_a : trusted_pair.addr_b;
            const pqfold_status_t sent =
                tx_cell(sender, cell.data(), trusted_pair.now);
            if (sent == PQFOLD_OK) {
                const pqfold_status_t received = pqfold_rx_cell(
                    receiver, cell.data(), source.data(), source.size(), trusted_pair.now);
                if (!status_is_nonfatal(received)) return false;
            } else if (sent != PQFOLD_STATUS_NO_DATA) {
                return false;
            }
        }
        pqfold_info a{}, b{};
        if (pqfold_get_info(trusted_pair.initiator, &a) != PQFOLD_OK ||
            pqfold_get_info(trusted_pair.responder, &b) != PQFOLD_OK ||
            a.state == PQFOLD_STATE_FORK_LOCKED ||
            b.state == PQFOLD_STATE_FORK_LOCKED) return false;
        if (a.state == PQFOLD_STATE_ACTIVE && b.state == PQFOLD_STATE_ACTIVE) {
            trusted_pair.ready = true;
            return true;
        }
        ++trusted_pair.now;
    }
    return false;
}

bool check_info(pqfold_ctx* ctx)
{
    pqfold_info info{};
    if (pqfold_get_info(ctx, &info) != PQFOLD_OK) return false;
    return info.active_init_buffers <= 32 &&
           info.early_c0_buffered <= 8 &&
           info.state != PQFOLD_STATE_FORK_LOCKED;
}

void note_rx(pqfold_status_t status)
{
    if (status != PQFOLD_STATUS_INVALID_ARG) ++trusted_pair.parsed;
}

void exercise(const std::uint8_t* data, std::size_t size)
{
    std::array<std::uint8_t, PQFOLD_CELL_SIZE> cell{};
    std::array<std::uint8_t, 600> app{}, output{};
    std::array<std::uint8_t, PQFOLD_CELL_SIZE> outgoing{};
    if (!trusted_pair.ready && !initialize_pair()) std::abort();
    if (size == 0) {
        for (auto& byte : cell) byte = random_byte();
    } else {
        for (std::size_t i = 0; i < cell.size(); ++i)
            cell[i] = data[i % size];
    }
    trusted_pair.now += 1u + (size == 0 ? 0u : data[0] % 17u);
    const std::size_t command_count = std::min<std::size_t>(size, 64);
    for (std::size_t i = 0; i < command_count; ++i) {
        const std::uint8_t raw_command = data[i];
        const std::uint8_t command = raw_command % 5u;
        const std::uint64_t delta = 1u + (data[(i + 1) % size] % 17u);
        if ((raw_command & 0x80u) != 0)
            trusted_pair.now = trusted_pair.now < delta ? 0 : trusted_pair.now - delta;
        else
            trusted_pair.now = trusted_pair.now > UINT64_MAX - delta
                ? trusted_pair.now : trusted_pair.now + delta;
        const auto& source = (raw_command & 1u) ? trusted_pair.addr_a : trusted_pair.addr_b;
        pqfold_ctx* target = (raw_command & 1u)
            ? trusted_pair.initiator : trusted_pair.responder;
        switch (command) {
        case 0:
        case 1:
            cell[i % cell.size()] ^= static_cast<std::uint8_t>(1u << (data[i] & 7u));
            note_rx(pqfold_rx_cell(target, cell.data(), source.data(),
                                   source.size(), trusted_pair.now));
            break;
        case 2:
            (void)tx_cell(target, cell.data(), trusted_pair.now);
            break;
        case 3: {
            const std::size_t length = 1u + data[i] % app.size();
            for (std::size_t j = 0; j < length; ++j)
                app[j] = data[(i + j) % size];
            (void)pqfold_send(target, app.data(), length, trusted_pair.now);
            break;
        }
        default: {
            std::size_t received = 0;
            (void)pqfold_recv(target, output.data(), output.size(), &received);
            break;
        }
        }
        if (!check_info(trusted_pair.initiator) ||
            !check_info(trusted_pair.responder)) std::abort();
    }
    const std::uint8_t payload = size == 0 ? 0 : data[0];
    if (pqfold_send(trusted_pair.initiator, &payload, 1, trusted_pair.now) == PQFOLD_OK &&
        tx_cell(trusted_pair.initiator, outgoing.data(), trusted_pair.now) == PQFOLD_OK) {
        note_rx(pqfold_rx_cell(trusted_pair.responder, outgoing.data(),
                               trusted_pair.addr_a.data(), trusted_pair.addr_a.size(),
                               trusted_pair.now));
        std::size_t received = 0;
        (void)pqfold_recv(trusted_pair.responder, output.data(), output.size(), &received);
    }
    if (!check_info(trusted_pair.initiator) ||
        !check_info(trusted_pair.responder)) std::abort();
}

void run_one(const std::uint8_t* data, std::size_t size)
{
    exercise(data, size);
}

bool run_file(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) return false;
    std::vector<std::uint8_t> input((std::istreambuf_iterator<char>(file)),
                                    std::istreambuf_iterator<char>());
    if (input.size() > 1u << 20) return false;
    run_one(input.data(), input.size());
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
    run_one(data, size);
    return 0;
}

#ifndef PQFOLD_LIBFUZZER
int main(int argc, char** argv)
{
    std::size_t iterations = 5000;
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
        std::cout << "fuzz_rx_cell_abi: corpus replay passed\n";
        return 0;
    }
    std::array<std::uint8_t, 576> input{};
    for (std::size_t i = 0; i < iterations; ++i) {
        for (auto& byte : input) byte = random_byte();
        input[0] = static_cast<std::uint8_t>(i);
        input[1] = static_cast<std::uint8_t>(i >> 3);
        input[2] = static_cast<std::uint8_t>(i % 251u);
        run_one(input.data(), input.size());
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started).count();
    std::cout << "fuzz_rx_cell_abi: " << iterations
              << " deterministic cases passed in " << elapsed
              << " ms; parsed=" << trusted_pair.parsed << '\n';
    if (trusted_pair.parsed == 0) std::abort();
    return 0;
}
#endif
