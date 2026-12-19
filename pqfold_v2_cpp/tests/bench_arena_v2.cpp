#include "pqfold_v2.h"
#include "cell_framing.hpp"
#include "common.hpp"
#include "aead_siv.hpp"
#include "ecc_monocypher.hpp"
#include "pq_oqs.hpp"
#include "hash_kdf.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <memory>
#include <queue>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <time.h>
#endif

namespace {
using namespace pqfold_v2;
using Clock = std::chrono::steady_clock;
struct Failure : std::runtime_error { using std::runtime_error::runtime_error; };
struct Timeout : std::runtime_error { using std::runtime_error::runtime_error; };
struct Fork : std::runtime_error { using std::runtime_error::runtime_error; };
void check(bool value, const char* message) {
    if (!value) throw Failure(message);
}
void check_status(pqfold_status_t status, const char* message) {
    if (status == PQFOLD_STATUS_TIMEOUT) throw Timeout(message);
    if (status != PQFOLD_OK) throw Failure(std::string(message) + ": " + std::to_string(status));
}
struct Profile {
    const char* name;
    double loss;
    bool gilbert;
};
constexpr std::array<Profile, 5> profiles{{
    {"iid0", 0.0, false}, {"iid15", 0.15, false}, {"iid30", 0.30, false},
    {"iid45", 0.45, false}, {"gilbert", 0.0, true}
}};
struct Channel {
    Channel(Profile p, std::uint64_t seed, bool immediate = false)
        : profile(p), rng(seed), instant(immediate) {}
    std::optional<unsigned> transmit(bool from_a) {
        if (instant) return 0;
        auto& bad = from_a ? bad_ab : bad_ba;
        if (profile.gilbert && unit(rng) < (bad ? 0.25 : 0.05)) bad = !bad;
        const double probability = profile.gilbert ? (bad ? 0.80 : 0.02) : profile.loss;
        if (unit(rng) < probability) return {};
        return delay(rng);
    }
    Profile profile;
    std::mt19937_64 rng;
    std::uniform_real_distribution<double> unit{0.0, 1.0};
    std::uniform_int_distribution<unsigned> delay{10, 20};
    bool instant, bad_ab = false, bad_ba = false;
};
struct ContextDeleter { void operator()(pqfold_ctx* p) const { pqfold_destroy(p); } };
using Context = std::unique_ptr<pqfold_ctx, ContextDeleter>;
struct Pair {
    Context a, b;
    Pair(unsigned interval, unsigned max_deep, unsigned fold_interval) {
        static constexpr std::array<std::uint8_t, 1> aid{'A'}, bid{'B'};
        pqfold_config ac{}, bc{};
        ac.struct_size = sizeof(ac); bc.struct_size = sizeof(bc);
        ac.abi_version = bc.abi_version = PQFOLD_ABI_VERSION;
        ac.node_id = aid.data(); ac.node_id_len = aid.size(); ac.role = PQFOLD_ROLE_INITIATOR;
        ac.flags = PQFOLD_FLAG_FAST_START_1RTT; ac.deep_interval_epochs = interval;
        ac.max_epochs_without_deep = max_deep; ac.fold_interval_c0 = fold_interval;
        bc.node_id = bid.data(); bc.node_id_len = bid.size(); bc.role = PQFOLD_ROLE_RESPONDER;
        bc.flags = PQFOLD_FLAG_FAST_START_1RTT; bc.deep_interval_epochs = interval;
        bc.max_epochs_without_deep = max_deep;
        pqfold_ctx *p = nullptr, *q = nullptr;
        check_status(pqfold_create(&ac, &p), "create A"); a.reset(p);
        check_status(pqfold_create(&bc, &q), "create B"); b.reset(q);
        std::array<std::uint8_t, PQFOLD_ED25519_PK_LEN> aed{}, bed{};
        std::array<std::uint8_t, PQFOLD_MLDSA_PK_LEN> am{}, bm{};
        check_status(pqfold_get_identity(a.get(), aed.data(), am.data()), "identity A");
        check_status(pqfold_get_identity(b.get(), bed.data(), bm.data()), "identity B");
        check_status(pqfold_trust_peer(a.get(), bid.data(), bid.size(), bed.data(), bm.data()), "trust A");
        check_status(pqfold_trust_peer(b.get(), aid.data(), aid.size(), aed.data(), am.data()), "trust B");
    }
};
struct CellEvent {
    std::uint64_t due, serial;
    bool to_a;
    Cell576 cell;
    bool operator>(const CellEvent& other) const {
        return due > other.due || (due == other.due && serial > other.serial);
    }
};
struct Live {
    Live(bool deep, Profile profile = profiles[0], std::uint64_t seed = 0, bool immediate = true,
         bool auto_connect = true)
        : pair(deep ? 1u : 4u, deep ? 1u : 16u, 20), channel(profile, seed, immediate) {
        if (auto_connect) connect();
    }
    void connect() {
        const std::uint8_t addr = 'B';
        check_status(pqfold_connect(pair.a.get(), &addr, 1, now), "connect");
    }
    pqfold_info info(bool a) const {
        pqfold_info result{};
        check_status(pqfold_get_info(a ? pair.a.get() : pair.b.get(), &result), "info");
        return result;
    }
    void tick() {
        while (!events.empty() && events.top().due <= now) {
            auto event = events.top(); events.pop();
            const std::uint8_t addr = event.to_a ? 'B' : 'A';
            const auto status = pqfold_rx_cell(event.to_a ? pair.a.get() : pair.b.get(),
                                                event.cell.data(), &addr, 1, now);
            if (event.to_a && event.cell[0] == 0x20 && event.cell[11] == 1 && status == PQFOLD_OK)
                hello_retry = true;
            if (status == PQFOLD_STATUS_FORK_LOCKED) { ++forks; throw Fork("unexpected fork lock"); }
            if (status == PQFOLD_STATUS_TIMEOUT) throw Timeout("RX timeout");
            if (status != PQFOLD_OK && status != PQFOLD_STATUS_DUPLICATE &&
                status != PQFOLD_STATUS_REPLAY && status != PQFOLD_STATUS_TOO_OLD &&
                status != PQFOLD_STATUS_BUFFERED && status != PQFOLD_STATUS_REJECTED)
                throw Failure("RX status " + std::to_string(status));
        }
        for (bool from_a : {true, false}) {
            Cell576 cell{};
            const auto status = pqfold_tx_cell(from_a ? pair.a.get() : pair.b.get(), cell.data(), now);
            if (status == PQFOLD_STATUS_NO_DATA) continue;
            if (status == PQFOLD_STATUS_FORK_LOCKED) { ++forks; throw Fork("unexpected fork lock"); }
            if (status == PQFOLD_STATUS_TIMEOUT) throw Timeout("TX timeout");
            if (status != PQFOLD_OK) throw Failure("TX status " + std::to_string(status));
            wire_bytes += cell.size();
            if (const auto delay = channel.transmit(from_a))
                events.push({now + *delay, ++serial, !from_a, cell});
        }
        ++now;
    }
    template<class Predicate> void until(Predicate condition) {
        while (!condition()) {
            if (now >= 120000) throw Timeout("session deadline exceeded, generations " +
                std::to_string(info(true).generation) + "/" + std::to_string(info(false).generation) +
                ", deep overdue " + std::to_string(info(true).deep_overdue) + "/" +
                std::to_string(info(false).deep_overdue));
            tick();
        }
    }
    void init() {
        until([&] { return info(true).state == PQFOLD_STATE_ACTIVE && info(false).state == PQFOLD_STATE_ACTIVE; });
        check(hello_retry, "INIT did not accept HelloRetry");
    }
    void send(bool from_a, const std::vector<std::uint8_t>& data) {
        check_status(pqfold_send(from_a ? pair.a.get() : pair.b.get(), data.data(), data.size(), now), "send");
    }
    void receive(bool at_a, std::vector<std::uint8_t>& target) {
        std::array<std::uint8_t, 16384> data{};
        std::size_t n = 0;
        const auto status = pqfold_recv(at_a ? pair.a.get() : pair.b.get(), data.data(), data.size(), &n);
        if (status == PQFOLD_OK) target.insert(target.end(), data.begin(), data.begin() + n);
        else if (status != PQFOLD_STATUS_NO_DATA) throw Failure("recv status " + std::to_string(status));
    }
    void exchange(const std::vector<std::uint8_t>& a_data, const std::vector<std::uint8_t>& b_data) {
        std::vector<std::uint8_t> at_a, at_b;
        send(true, a_data); send(false, b_data);
        until([&] {
            receive(true, at_a); receive(false, at_b);
            if (at_a.size() > b_data.size() || at_b.size() > a_data.size()) throw Failure("duplicate data");
            return at_a.size() == b_data.size() && at_b.size() == a_data.size();
        });
        check(at_a == b_data && at_b == a_data, "application data mismatch");
    }
    Pair pair;
    Channel channel;
    std::priority_queue<CellEvent, std::vector<CellEvent>, std::greater<CellEvent>> events;
    std::uint64_t now = 60000, serial = 0, wire_bytes = 0;
    unsigned forks = 0;
    bool hello_retry = false;
};
std::vector<std::uint8_t> payload(std::size_t n, unsigned seed) {
    std::vector<std::uint8_t> data(n);
    for (std::size_t i = 0; i < n; ++i) data[i] = static_cast<std::uint8_t>((i + seed) % 251);
    return data;
}
double elapsed_ms(Clock::time_point start) {
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}
double process_cpu_ms() {
#if defined(_WIN32)
    FILETIME creation{}, exit{}, kernel{}, user{};
    check(GetProcessTimes(GetCurrentProcess(), &creation, &exit, &kernel, &user) != 0,
          "GetProcessTimes failed");
    const auto ticks = [](const FILETIME& time) {
        return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
    };
    return static_cast<double>(ticks(kernel) + ticks(user)) / 10000.0;
#else
    timespec elapsed{};
    check(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &elapsed) == 0, "clock_gettime failed");
    return static_cast<double>(elapsed.tv_sec) * 1000.0 + static_cast<double>(elapsed.tv_nsec) / 1000000.0;
#endif
}
double median(std::vector<double> values) {
    check(!values.empty(), "empty measurement");
    std::sort(values.begin(), values.end());
    const auto middle = values.size() / 2;
    return values.size() % 2 ? values[middle] : (values[middle - 1] + values[middle]) / 2;
}
void micro_init(unsigned count) {
    std::vector<double> measurements;
    for (unsigned i = 0; i <= count; ++i) {
        Live session(false, profiles[0], 0, true, false);
        const auto start = Clock::now();
        session.connect();
        session.init();
        if (i) measurements.push_back(elapsed_ms(start));
    }
    std::cout << "CPU init_median_ms " << median(measurements) << " samples " << count << '\n';
}
void micro_cell(unsigned count) {
    Key32 key{}, hash{}, parent{}, digest{};
    const std::array<std::uint8_t, 1> a{'A'}, b{'B'};
    std::array<std::uint8_t, 452> app{};
    const auto inner = pack_c0(1, parent, 0, digest, 0, 0, 0xffffffffu, app);
    std::uint64_t checksum = 0;
    for (unsigned i = 0; i < 100; ++i) {
        const auto cell = seal_cell(key, 0x22, 1, 0, i + 1, hash, a, b, inner);
        checksum += open_cell(key, cell, hash, a, b).c0_seq;
    }
    const auto start = Clock::now();
    for (unsigned i = 0; i < count; ++i) {
        const auto cell = seal_cell(key, 0x22, 1, 0, i + 101, hash, a, b, inner);
        const auto opened = open_cell(key, cell, hash, a, b);
        check(opened.app().size() == app.size(), "C0 payload");
        checksum += opened.c0_seq;
    }
    const auto ms = elapsed_ms(start);
    std::cout << "CPU c0_us " << ms * 1000 / count << " app_MBps " << (count * 452.0) / (ms * 1000)
              << " wire_MBps " << (count * 576.0) / (ms * 1000) << " samples " << count
              << " checksum " << checksum << '\n';
}
void fast_trigger(Live& live, std::uint8_t byte = 0xa5) {
    const std::vector<std::uint8_t> marker{byte};
    live.send(true, marker);
    std::vector<std::uint8_t> received;
    live.until([&] {
        live.receive(false, received);
        check(received.size() <= marker.size(), "duplicate rekey marker");
        return live.info(true).generation >= 1 && live.info(false).generation >= 1 &&
               received.size() == marker.size();
    });
    check(received == marker, "rekey marker mismatch");
}
void fast_fold(Live& live) {
    live.exchange(payload(8192, 1), payload(8192, 2));
    fast_trigger(live);
}
void deep_fold(Live& live, std::span<const std::uint8_t> bytes) {
    check(bytes.size() == 20, "deep fold requires 20 trigger bytes");
    const auto end = live.now + 3000;
    while (live.now < end) {
        if (live.now >= 120000) throw Timeout("session deadline exceeded");
        live.tick();
    }
    for (const auto byte : bytes) live.send(true, std::vector<std::uint8_t>{byte});
    std::vector<std::uint8_t> received;
    live.until([&] {
        live.receive(false, received);
        check(received.size() <= bytes.size(), "duplicate deep trigger bytes");
        const auto a = live.info(true), b = live.info(false);
        return a.generation >= 2 && b.generation >= 2 &&
               !a.deep_overdue && !b.deep_overdue && received.size() == bytes.size();
    });
    check(std::equal(received.begin(), received.end(), bytes.begin()), "deep trigger bytes mismatch");
    check(!live.info(true).deep_overdue && !live.info(false).deep_overdue,
          "DeepKEM contribution is overdue");
}
void micro_fast(unsigned count) {
    std::vector<double> measurements;
    for (unsigned i = 0; i <= count; ++i) {
        Live session(false);
        session.init();
        session.exchange(payload(8192, 1), payload(8192, 2));
        const auto start = Clock::now();
        fast_trigger(session);
        if (i) measurements.push_back(elapsed_ms(start));
    }
    std::cout << "CPU fast_fold_median_ms " << median(measurements) << " samples " << count << '\n';
}
void micro_deep(unsigned count) {
    std::vector<double> measurements;
    for (unsigned i = 0; i <= count; ++i) {
        Live session(true);
        session.init();
        fast_fold(session);
        std::array<std::uint8_t, 20> data{};
        const auto start = Clock::now();
        deep_fold(session, data);
        if (i) measurements.push_back(elapsed_ms(start));
    }
    std::cout << "CPU deep_workload_median_ms " << median(measurements) << " samples " << count << '\n';
}
struct Result {
    bool complete = false;
    double simulated_ms = 0, cpu_ms = 0;
    std::uint64_t wire = 0;
    unsigned forks = 0;
    std::string timeout;
};
Result live_run(Profile profile, std::uint64_t seed, bool deep) {
    const auto start_cpu = process_cpu_ms();
    Result result;
    auto live = std::make_unique<Live>(deep, profile, seed, false);
    try {
        live->init();
        live->exchange(payload(8192, 1), payload(8192, 2));
        const auto final_a = payload(2048, 3);
        const auto final_b = payload(2048, 4);
        fast_trigger(*live, final_a[0]);
        std::size_t offset = 1;
        if (deep) {
            deep_fold(*live, std::span(final_a).subspan(offset, 20));
            offset += 20;
        }
        live->exchange(std::vector<std::uint8_t>(final_a.begin() + offset, final_a.end()), final_b);
        result.simulated_ms = static_cast<double>(live->now - 60000);
        result.complete = true;
    } catch (const Timeout& e) {
        result.timeout = e.what();
    } catch (const Fork& e) {
        result.timeout = e.what();
    }
    result.wire = live->wire_bytes;
    result.forks = live->forks;
    result.cpu_ms = process_cpu_ms() - start_cpu;
    return result;
}
struct ModelFrame {
    std::array<std::uint8_t, 528> bytes{};
    std::size_t length = 0;
    bool from_a = false, received = false, acknowledged = false, sent = false;
    std::uint64_t next_send = 0, rto = 150;
};
struct ModelEvent {
    std::uint64_t due, serial;
    std::size_t index;
    bool ack;
    bool operator>(const ModelEvent& other) const {
        return due > other.due || (due == other.due && serial > other.serial);
    }
};
struct ModelNetwork {
    ModelNetwork(Profile p, std::uint64_t seed, bool ordered)
        : channel(p, seed, false), ordered_stream(ordered) {}
    std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>>
    transfer(const std::vector<std::uint8_t>& from_a, const std::vector<std::uint8_t>& from_b) {
        std::vector<ModelFrame> frames;
        const auto append = [&](const std::vector<std::uint8_t>& data, bool direction) {
            for (std::size_t offset = 0; offset < data.size(); offset += 528) {
                ModelFrame frame;
                frame.from_a = direction;
                frame.length = std::min<std::size_t>(528, data.size() - offset);
                std::copy_n(data.begin() + offset, frame.length, frame.bytes.begin());
                frames.push_back(frame);
            }
        };
        append(from_a, true); append(from_b, false);
        std::priority_queue<ModelEvent, std::vector<ModelEvent>, std::greater<ModelEvent>> events;
        std::size_t outstanding = frames.size();
        while (outstanding) {
            if (now >= 60000) throw Timeout("model deadline exceeded");
            while (!events.empty() && events.top().due <= now) {
                const auto event = events.top(); events.pop();
                auto& frame = frames[event.index];
                if (event.ack) {
                    for (std::size_t i = 0; i < frames.size(); ++i) {
                        auto& acknowledged = frames[i];
                        const bool matches = ordered_stream
                            ? acknowledged.from_a == frame.from_a && i <= event.index
                            : i == event.index;
                        if (matches && !acknowledged.acknowledged) {
                            acknowledged.acknowledged = true;
                            --outstanding;
                        }
                    }
                } else {
                    frame.received = true;
                    auto acknowledged = event.index;
                    if (ordered_stream) {
                        acknowledged = frames.size();
                        for (std::size_t i = 0; i < frames.size(); ++i) {
                            if (frames[i].from_a != frame.from_a) continue;
                            if (!frames[i].received) break;
                            acknowledged = i;
                        }
                    }
                    wire_bytes += 64;
                    if (const auto delay = channel.transmit(!frame.from_a)) {
                        if (acknowledged != frames.size())
                            events.push({now + *delay, ++serial, acknowledged, true});
                    }
                }
            }
            for (const bool direction : {true, false}) {
                std::size_t chosen = frames.size(), first = frames.size(), in_window = 0;
                for (std::size_t i = 0; i < frames.size(); ++i) {
                    auto& frame = frames[i];
                    if (frame.from_a != direction || frame.acknowledged) continue;
                    if (first == frames.size()) first = i;
                    if (++in_window > 32) break;
                    if (frame.sent && now >= frame.next_send && (!ordered_stream || i == first)) {
                        chosen = i; break;
                    }
                }
                if (chosen == frames.size()) {
                    in_window = 0;
                    for (std::size_t i = 0; i < frames.size(); ++i) {
                        const auto& frame = frames[i];
                        if (frame.from_a != direction || frame.acknowledged) continue;
                        if (++in_window > 32) break;
                        if (!frame.sent) { chosen = i; break; }
                    }
                }
                if (chosen == frames.size()) continue;
                auto& frame = frames[chosen];
                wire_bytes += 576;
                if (const auto delay = channel.transmit(direction))
                    events.push({now + *delay, ++serial, chosen, false});
                frame.sent = true;
                frame.next_send = now + frame.rto;
                if (ordered_stream) frame.rto *= 2;
            }
            ++now;
        }
        while (!events.empty()) {
            const auto event = events.top(); events.pop();
            now = std::max(now, event.due);
            if (now >= 60000) throw Timeout("model deadline exceeded");
            if (!event.ack) {
                wire_bytes += 64;
                if (const auto delay = channel.transmit(!frames[event.index].from_a))
                    events.push({now + *delay, ++serial, event.index, true});
            }
        }
        std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>> received;
        for (const auto& frame : frames) {
            check(frame.received, "acknowledged model frame was not received");
            auto& out = frame.from_a ? received.first : received.second;
            out.insert(out.end(), frame.bytes.begin(), frame.bytes.begin() + frame.length);
        }
        check(received.first == from_a && received.second == from_b, "model transport data mismatch");
        return received;
    }
    Channel channel;
    bool ordered_stream;
    std::uint64_t now = 0, serial = 0, wire_bytes = 0;
};
template<class T> void append_bytes(std::vector<std::uint8_t>& out, const T& data) {
    out.insert(out.end(), data.begin(), data.end());
}
struct Agreement {
    Key32 key{};
    std::vector<std::uint8_t> a_flight, b_flight;
};
Agreement agreement(PqBackend& backend, bool authenticate, unsigned generation) {
    EccKey ask{}, bsk{};
    ask[0] = static_cast<std::uint8_t>(17 + generation);
    bsk[0] = static_cast<std::uint8_t>(45 + generation);
    const auto apk = x25519_public_from_private(ask), bpk = x25519_public_from_private(bsk);
    EccKey ashared{}, bshared{};
    check(x25519_dh(ask, bpk, ashared) && x25519_dh(bsk, apk, bshared) && ashared == bshared,
          "model X25519 mismatch");
    const auto kem = backend.mlkem_keypair();
    const auto encaps = backend.mlkem_encaps(kem.first);
    const auto decaps = backend.mlkem_decaps(encaps.first, kem.second);
    check(encaps.second == decaps, "model ML-KEM mismatch");
    Agreement result;
    append_bytes(result.a_flight, apk); append_bytes(result.a_flight, kem.first);
    append_bytes(result.b_flight, bpk); append_bytes(result.b_flight, encaps.first);
    std::vector<std::uint8_t> material;
    append_bytes(material, ashared); append_bytes(material, encaps.second);
    result.key = sha3_256(material);
    if (authenticate) {
        for (bool a : {true, false}) {
            EccKey seed{};
            seed[0] = static_cast<std::uint8_t>(a ? 61 : 73);
            const auto edpk = ed25519_public_from_seed(seed);
            const auto mldsa = backend.mldsa_keypair();
            const auto& message = a ? result.a_flight : result.b_flight;
            const auto edsig = ed25519_sign(seed, message);
            const auto pqsig = backend.mldsa_sign(message, mldsa.second);
            check(ed25519_verify(edpk, message, edsig) &&
                  backend.mldsa_verify(message, pqsig, mldsa.first), "model signature mismatch");
            auto& flight = a ? result.a_flight : result.b_flight;
            append_bytes(flight, edpk); append_bytes(flight, edsig);
            append_bytes(flight, mldsa.first); append_bytes(flight, pqsig);
        }
    }
    return result;
}
std::array<std::uint8_t, 12> model_nonce(bool from_a, std::uint64_t counter) {
    std::array<std::uint8_t, 12> nonce{};
    nonce[0] = from_a ? 1 : 2;
    for (unsigned i = 0; i < 8; ++i) nonce[4 + i] = static_cast<std::uint8_t>(counter >> (8 * i));
    return nonce;
}
std::vector<std::uint8_t> model_seal(const Key32& key, const std::vector<std::uint8_t>& plain,
                                     bool from_a, std::uint64_t& counter) {
    std::vector<std::uint8_t> output;
    for (std::size_t offset = 0; offset < plain.size(); offset += 512) {
        const auto length = std::min<std::size_t>(512, plain.size() - offset);
        std::vector<std::uint8_t> cipher(length + 16);
        const auto nonce = model_nonce(from_a, counter++);
        check(aes256_gcm_siv_seal(key, nonce, {}, std::span(plain).subspan(offset, length), cipher)
              == AeadStatus::ok, "model seal failed");
        append_bytes(output, cipher);
    }
    return output;
}
std::vector<std::uint8_t> model_open(const Key32& key, const std::vector<std::uint8_t>& cipher,
                                     bool from_a, std::uint64_t& counter) {
    std::vector<std::uint8_t> output;
    for (std::size_t offset = 0; offset < cipher.size(); offset += 528) {
        const auto length = std::min<std::size_t>(528, cipher.size() - offset);
        check(length >= 16, "short model ciphertext");
        std::vector<std::uint8_t> plain(length - 16);
        const auto nonce = model_nonce(from_a, counter++);
        check(aes256_gcm_siv_open(key, nonce, {}, std::span(cipher).subspan(offset, length), plain)
              == AeadStatus::ok, "model open failed");
        append_bytes(output, plain);
    }
    return output;
}
void model_exchange(ModelNetwork& network, const Key32& key, std::size_t size,
                    std::uint64_t& seal_a, std::uint64_t& seal_b,
                    std::uint64_t& open_a, std::uint64_t& open_b) {
    const auto a = payload(size, 1), b = payload(size, 2);
    const auto encrypted_a = model_seal(key, a, true, seal_a);
    const auto encrypted_b = model_seal(key, b, false, seal_b);
    const auto received = network.transfer(encrypted_a, encrypted_b);
    check(model_open(key, received.first, true, open_a) == a &&
          model_open(key, received.second, false, open_b) == b, "model application mismatch");
}
Result model_run(Profile profile, std::uint64_t seed, bool tls) {
    const auto start_cpu = process_cpu_ms();
    Result result;
    ModelNetwork network(profile, seed, tls);
    try {
        PqBackend backend;
        auto initial = agreement(backend, tls, 0);
        network.transfer(initial.a_flight, {});
        network.transfer({}, initial.b_flight);
        std::uint64_t seal_a = 0, seal_b = 0, open_a = 0, open_b = 0;
        model_exchange(network, initial.key, 8192, seal_a, seal_b, open_a, open_b);
        auto ratchet = agreement(backend, false, 1);
        network.transfer(ratchet.a_flight, {});
        network.transfer({}, ratchet.b_flight);
        model_exchange(network, ratchet.key, 2048, seal_a, seal_b, open_a, open_b);
        result.simulated_ms = static_cast<double>(network.now);
        result.complete = true;
    } catch (const Timeout& e) {
        result.timeout = e.what();
    }
    result.wire = network.wire_bytes;
    result.cpu_ms = process_cpu_ms() - start_cpu;
    return result;
}
bool print_results(const char* label, Profile profile, const std::vector<Result>& results) {
    std::vector<double> times;
    double time_sum = 0, wire_sum = 0, cpu_sum = 0;
    unsigned forks = 0;
    for (std::size_t i = 0; i < results.size(); ++i) {
        const auto& result = results[i];
        forks += result.forks;
        if (result.complete) {
            times.push_back(result.simulated_ms);
            time_sum += result.simulated_ms;
            wire_sum += static_cast<double>(result.wire);
            cpu_sum += result.cpu_ms;
        } else {
            std::cerr << "RUN_FAIL " << label << ' ' << profile.name << " seed " << (1000 + i)
                      << ' ' << result.timeout << '\n';
        }
    }
    std::cout << "ARENA " << label << ' ' << profile.name << " completed " << times.size() << '/'
              << results.size() << " mean_ms ";
    if (times.empty()) std::cout << "NA median_ms NA wire_bytes NA overhead NA cpu_ms NA";
    else {
        const auto count = static_cast<double>(times.size());
        std::cout << time_sum / count << " median_ms " << median(times) << " wire_bytes "
                  << wire_sum / count << " overhead " << wire_sum / count / 20480.0
                  << " cpu_ms " << cpu_sum / count;
    }
    std::cout << " forks " << forks << '\n';
    return times.size() == results.size() && forks == 0;
}
bool arena(unsigned seeds, unsigned profile_count) {
    bool all_complete = true;
    for (unsigned p = 0; p < profile_count; ++p) {
        for (unsigned participant = 0; participant < 4; ++participant) {
            std::vector<Result> results;
            for (unsigned s = 0; s < seeds; ++s) {
                const auto seed = std::uint64_t{1000} + s;
                if (participant < 2) results.push_back(live_run(profiles[p], seed, participant == 1));
                else results.push_back(model_run(profiles[p], seed, participant == 2));
            }
            const char* labels[] = {"pqfold", "pqfold_hqc", "tls_model", "spqr_model"};
            const bool success = print_results(labels[participant], profiles[p], results);
            all_complete = success && all_complete;
        }
    }
    return all_complete;
}
}

int main(int argc, char** argv) {
    try {
        const auto start = Clock::now();
        const bool smoke = argc == 2 && std::string(argv[1]) == "--smoke";
        check(argc == 1 || smoke, "unknown argument");
        std::cout << std::fixed << std::setprecision(3);
        micro_init(smoke ? 1 : 20);
        micro_cell(smoke ? 200 : 20000);
        micro_fast(smoke ? 1 : 20);
        micro_deep(smoke ? 1 : 10);
        const bool complete = arena(smoke ? 1 : 5, smoke ? 2 : 5);
        const auto runtime = elapsed_ms(start);
        std::cout << "TOTAL elapsed_ms " << runtime << '\n';
        check(!smoke || complete, "smoke arena did not complete without forks");
        check(runtime < (smoke ? 3000.0 : 30000.0), "arena wall-clock limit exceeded");
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "arena error: " << e.what() << '\n';
        return 1;
    }
}
