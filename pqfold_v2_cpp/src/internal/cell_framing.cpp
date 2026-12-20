#include "cell_framing.hpp"
#include "aead_siv.hpp"
#include "common.hpp"
#include "wire_util.hpp"

#include <algorithm>
#include <limits>

namespace pqfold_v2 {
namespace {
void direction_check(std::uint8_t d) {
    if (d != 1 && d != 2)
        throw std::invalid_argument("invalid direction");
}
void phase_check(std::uint8_t p, std::uint8_t d, std::uint32_t g) {
    direction_check(d);
    if ((p != 0x21 && p != kActiveCellPhase) || (p == 0x21 && (d != 1 || g != 0)))
        throw std::invalid_argument("invalid phase");
}
void nack_check(std::uint32_t id, std::uint8_t missing) {
    if (missing > kFecShardCountMax || (!missing && id))
        throw std::invalid_argument("invalid NACK");
}
void check_a(const FormatA &a) {
    direction_check(a.direction);
    if (a.kind == 1) {
        if (a.direction != 2 || a.index || a.k || a.orig_len || !wire::zero(Bytes(a.prefix).subspan(20)) ||
            !wire::zero(a.shard))
            throw std::invalid_argument("invalid HelloRetry");
    } else if (a.kind == 2) {
        if (a.direction != 1 || a.index >= kFecShardCountMax || a.k != 7 || a.orig_len != 3232)
            throw std::invalid_argument("invalid InitA");
    } else if (a.kind == 3) {
        if (a.direction != 2 || a.index >= kFecShardCountMax || a.k != 16 || a.orig_len < 7988 ||
            a.orig_len > 8192 || !wire::zero(Bytes(a.prefix).subspan(32)))
            throw std::invalid_argument("invalid InitB");
    } else
        throw std::invalid_argument("invalid open-cell kind");
}
void fec_check(Bytes p, std::uint8_t phase, std::uint8_t direction, std::uint32_t g) {
    const auto stream = p[1], index = p[6], k = p[7];
    const auto orig = wire::get(p.subspan(8, 3));
    bool valid = false;
    switch (stream) {
    case 4:
        valid = k == 10 && orig >= 4740 && orig <= 4944 && phase == 0x21 && direction == 1 && g == 0;
        break;
    case 0x11:
        valid = k == 7 && orig == 3208 && phase == kActiveCellPhase;
        break;
    case 0x12:
        valid = k == 15 && orig == 7241 && phase == kActiveCellPhase;
        break;
    case 0x13:
        valid = k == 29 && orig == 14425 && phase == kActiveCellPhase;
        break;
    }
    if (!valid || index >= kFecShardCountMax || p[11])
        throw std::invalid_argument("invalid FEC header");
    nack_check(static_cast<std::uint32_t>(wire::get(p.subspan(532, 4))), p[536]);
    if (wire::get(p.subspan(537, 2)) > 32768 || !wire::zero(p.subspan(539, 5)) ||
        (phase == 0x21 && !wire::zero(p.subspan(524, 20))))
        throw std::invalid_argument("invalid FEC ACK");
}
std::array<std::uint8_t, 16> header(std::uint8_t phase, std::uint8_t dir, std::uint32_t generation,
                                    std::uint64_t nonce) {
    phase_check(phase, dir, generation);
    if (!nonce)
        throw std::invalid_argument("zero nonce");
    std::array<std::uint8_t, 16> out{};
    out[0] = phase;
    out[1] = dir;
    wire::put(std::span(out).subspan(2, 4), generation);
    wire::put(std::span(out).subspan(6, 8), nonce);
    return out;
}
std::size_t aad(std::span<std::uint8_t> out, Bytes head, Bytes context, Bytes sender, Bytes receiver) {
    wire::size(context, 32);
    validate_ids(sender, receiver);
    wire::Writer w(out);
    for (auto v : {wire::text("PQFOLD_V2_CELL"), head, context, sender, receiver})
        w.add(v);
    return w.size();
}
} // namespace
Bytes InnerCell::app() const {
    if (kind != 1)
        return {};
    const auto header = wire::get(Bytes(raw).subspan(90, 2));
    const auto offset = (header & 0x8000) ? 100u : 92u;
    const auto length = header & 0x3fff;
    if (length > raw.size() - offset)
        throw std::invalid_argument("invalid C0 app length");
    return Bytes(raw).subspan(offset, static_cast<std::size_t>(length));
}
bool InnerCell::c0_fec_enabled() const {
    if (kind != 1 || raw[0] != 1)
        throw std::invalid_argument("wrong inner-cell kind");
    return (raw[90] & 0x40) != 0;
}
std::uint64_t InnerCell::sack_mask() const {
    if (kind != 1 || raw[0] != 1)
        throw std::invalid_argument("wrong inner-cell kind");
    return (raw[90] & 0x80) ? wire::get(Bytes(raw).subspan(92, 8)) : 0;
}
namespace {
void require_kind(const InnerCell &cell, std::uint8_t kind) {
    if (cell.kind != kind || cell.raw[0] != kind)
        throw std::invalid_argument("wrong inner-cell kind");
}
} // namespace
Bytes InnerCell::contrib_ack_digest() const {
    require_kind(*this, 1);
    return Bytes(raw).subspan(49, 32);
}
std::uint32_t InnerCell::ir_nack_msg_id() const {
    require_kind(*this, 1);
    return static_cast<std::uint32_t>(wire::get(Bytes(raw).subspan(81, 4)));
}
std::uint8_t InnerCell::ir_nack_missing() const {
    require_kind(*this, 1);
    return raw[85];
}
std::uint8_t InnerCell::stream_type() const {
    require_kind(*this, 2);
    return raw[1];
}
std::uint32_t InnerCell::msg_id() const {
    require_kind(*this, 2);
    return static_cast<std::uint32_t>(wire::get(Bytes(raw).subspan(2, 4)));
}
std::uint8_t InnerCell::shard_idx() const {
    require_kind(*this, 2);
    return raw[6];
}
std::uint8_t InnerCell::k() const {
    require_kind(*this, 2);
    return raw[7];
}
std::uint32_t InnerCell::orig_len() const {
    require_kind(*this, 2);
    return static_cast<std::uint32_t>(wire::get(Bytes(raw).subspan(8, 3)));
}
Bytes InnerCell::shard() const {
    require_kind(*this, 2);
    return Bytes(raw).subspan(12, 512);
}
Bytes InnerCell::piggyback_ack() const {
    require_kind(*this, 2);
    return Bytes(raw).subspan(524, 20);
}
std::uint32_t InnerCell::piggyback_nack_id() const {
    require_kind(*this, 2);
    return static_cast<std::uint32_t>(wire::get(Bytes(raw).subspan(532, 4)));
}
std::uint8_t InnerCell::piggyback_nack_missing() const {
    require_kind(*this, 2);
    return raw[536];
}
std::uint16_t InnerCell::piggyback_loss_q16() const {
    require_kind(*this, 2);
    return static_cast<std::uint16_t>(wire::get(Bytes(raw).subspan(537, 2)));
}
Bytes InnerCell::path_token() const {
    if ((kind != 4 && kind != 5) || raw[0] != kind)
        throw std::invalid_argument("wrong inner-cell kind");
    return Bytes(raw).subspan(2, 8);
}
std::uint64_t InnerCell::c0_fec_base() const {
    require_kind(*this, 6);
    return wire::get(Bytes(raw).subspan(1, 8));
}
std::uint8_t InnerCell::c0_fec_k() const {
    require_kind(*this, 6);
    return raw[9];
}
std::uint8_t InnerCell::c0_fec_index() const {
    require_kind(*this, 6);
    return raw[10];
}
Bytes InnerCell::c0_fec_shard() const {
    require_kind(*this, 6);
    return Bytes(raw).subspan(11, kC0FecShardSize);
}
Cell576 pack_format_a(const FormatA &a) {
    check_a(a);
    Cell576 out{};
    out[0] = 0x20;
    out[1] = a.direction;
    wire::put(std::span(out).subspan(2, 4), a.msg_id);
    out[6] = a.index;
    out[7] = a.k;
    wire::put(std::span(out).subspan(8, 3), a.orig_len);
    out[11] = a.kind;
    std::copy(a.prefix.begin(), a.prefix.end(), out.begin() + 12);
    std::copy(a.shard.begin(), a.shard.end(), out.begin() + 64);
    return out;
}
FormatA unpack_format_a(std::span<const std::uint8_t, 576> cell) {
    if (cell[0] != 0x20)
        throw std::invalid_argument("invalid open-cell phase");
    FormatA a{};
    a.direction = cell[1];
    a.msg_id = static_cast<std::uint32_t>(wire::get(cell.subspan(2, 4)));
    a.index = cell[6];
    a.k = cell[7];
    a.orig_len = static_cast<std::uint32_t>(wire::get(cell.subspan(8, 3)));
    a.kind = cell[11];
    std::copy_n(cell.begin() + 12, 52, a.prefix.begin());
    std::copy_n(cell.begin() + 64, 512, a.shard.begin());
    check_a(a);
    return a;
}
Inner544 pack_c0(std::uint64_t seq, Bytes parent, std::uint64_t ack, Bytes digest, std::uint32_t nack_id,
                 std::uint8_t missing, std::uint32_t deep_id, Bytes app, std::uint64_t sack_mask,
                 bool c0_fec) {
    wire::size(parent, 32);
    wire::size(digest, 32);
    nack_check(nack_id, missing);
    if (!seq || !deep_id ||
        app.size() > (c0_fec      ? kC0AppMaxSizeWithFec
                      : sack_mask ? kC0AppMaxSizeWithSack
                                  : kC0AppMaxSize))
        throw std::invalid_argument("invalid C0");
    Inner544 p{};
    p[0] = 1;
    wire::put(std::span(p).subspan(1, 8), seq);
    std::copy(parent.begin(), parent.end(), p.begin() + 9);
    wire::put(std::span(p).subspan(41, 8), ack);
    std::copy(digest.begin(), digest.end(), p.begin() + 49);
    wire::put(std::span(p).subspan(81, 4), nack_id);
    p[85] = missing;
    wire::put(std::span(p).subspan(86, 4), deep_id);
    wire::put(std::span(p).subspan(90, 2), app.size() | (sack_mask ? 0x8000u : 0u) | (c0_fec ? 0x4000u : 0u));
    if (sack_mask)
        wire::put(std::span(p).subspan(92, 8), sack_mask);
    std::copy(app.begin(), app.end(), p.begin() + (sack_mask ? 100 : 92));
    return p;
}
Inner544 pack_fec(std::uint8_t stream, std::uint32_t msg_id, std::uint8_t index, std::uint8_t k,
                  std::uint32_t orig_len, Bytes shard, std::uint64_t ack, std::uint32_t nack_id,
                  std::uint8_t missing, std::uint16_t loss) {
    wire::size(shard, 512);
    nack_check(nack_id, missing);
    Inner544 p{};
    p[0] = 2;
    p[1] = stream;
    wire::put(std::span(p).subspan(2, 4), msg_id);
    p[6] = index;
    p[7] = k;
    wire::put(std::span(p).subspan(8, 3), orig_len);
    std::copy(shard.begin(), shard.end(), p.begin() + 12);
    wire::put(std::span(p).subspan(524, 8), ack);
    wire::put(std::span(p).subspan(532, 4), nack_id);
    p[536] = missing;
    wire::put(std::span(p).subspan(537, 2), loss);
    fec_check(p, stream == 4 ? 0x21 : kActiveCellPhase, 1, 0);
    return p;
}
Inner544 pack_chaff() {
    Inner544 p{};
    p[0] = 3;
    return p;
}
Inner544 pack_c0_fec(std::uint64_t base, std::uint8_t k, std::uint8_t index, Bytes shard) {
    wire::size(shard, kC0FecShardSize);
    if (!base || !k || k > kC0FecDataShardMax || index >= kC0FecParityShardMax ||
        base > std::numeric_limits<std::uint64_t>::max() - (k - 1))
        throw std::invalid_argument("invalid C0 FEC header");
    Inner544 p{};
    p[0] = 6;
    wire::put(std::span(p).subspan(1, 8), base);
    p[9] = k;
    p[10] = index;
    std::copy(shard.begin(), shard.end(), p.begin() + 11);
    return p;
}
Inner544 pack_path(std::uint8_t kind, std::span<const std::uint8_t, 8> token) {
    if (kind != 4 && kind != 5)
        throw std::invalid_argument("invalid path message kind");
    Inner544 p{};
    p[0] = kind;
    p[1] = 8;
    std::copy(token.begin(), token.end(), p.begin() + 2);
    return p;
}
InnerCell unpack_inner(std::span<const std::uint8_t, 544> payload, std::uint8_t phase, std::uint8_t direction,
                       std::uint32_t generation) {
    phase_check(phase, direction, generation);
    const Bytes p(payload);
    InnerCell out{};
    out.kind = p[0];
    if (p[0] == 1 && phase == kActiveCellPhase) {
        out.c0_seq = wire::get(p.subspan(1, 8));
        out.peer_rx_ack = wire::get(p.subspan(41, 8));
        out.deep_ack_id = static_cast<std::uint32_t>(wire::get(p.subspan(86, 4)));
        const auto flags_and_length = wire::get(p.subspan(90, 2));
        const auto n = flags_and_length & 0x3fff;
        const auto offset = (flags_and_length & 0x8000) ? 100u : 92u;
        nack_check(static_cast<std::uint32_t>(wire::get(p.subspan(81, 4))), p[85]);
        if (!out.c0_seq || !out.deep_ack_id || n > p.size() - offset ||
            ((flags_and_length & 0x4000) && n > kC0AppMaxSizeWithFec) ||
            (offset == 100 && !wire::get(p.subspan(92, 8))) || !wire::zero(p.subspan(offset + n)))
            throw std::invalid_argument("invalid C0 payload");
    } else if (p[0] == 2) {
        fec_check(p, phase, direction, generation);
        out.peer_rx_ack = wire::get(p.subspan(524, 8));
    } else if (p[0] == 6 && phase == kActiveCellPhase) {
        const auto base = wire::get(p.subspan(1, 8));
        if (!base || !p[9] || p[9] > kC0FecDataShardMax || p[10] >= kC0FecParityShardMax ||
            base > std::numeric_limits<std::uint64_t>::max() - (p[9] - 1))
            throw std::invalid_argument("invalid C0 FEC header");
    } else if ((p[0] == 4 || p[0] == 5) && phase == kActiveCellPhase && p[1] == 8 &&
               wire::zero(p.subspan(10))) {
    } else if (!(p[0] == 3 && phase == kActiveCellPhase && wire::zero(p.subspan(1))))
        throw std::invalid_argument("invalid inner payload");
    std::copy(p.begin(), p.end(), out.raw.begin());
    return out;
}
Cell576 seal_cell(std::span<const std::uint8_t, 32> key, std::uint8_t phase, std::uint8_t direction,
                  std::uint32_t generation, std::uint64_t nonce, Bytes context, Bytes sender, Bytes receiver,
                  std::span<const std::uint8_t, 544> payload) {
    auto parsed = unpack_inner(payload, phase, direction, generation);
    pqfold_v2::detail::WipeGuard guard(parsed.raw);
    if (((nonce & kC0FecNonceDomain) != 0) != (parsed.kind == 6))
        throw std::invalid_argument("invalid cell nonce domain");
    const auto h = header(phase, direction, generation, nonce);
    std::array<std::uint8_t, 512> ad{};
    const auto n = aad(ad, h, context, sender, receiver);
    Cell576 cell{};
    std::copy(h.begin(), h.end(), cell.begin());
    const auto status = aes256_gcm_siv_seal(key, std::span<const std::uint8_t, 12>(h.data() + 2, 12),
                                            Bytes(ad).first(n), payload, std::span(cell).subspan(16));
    if (status != AeadStatus::ok)
        throw std::runtime_error("cell encryption failed");
    return cell;
}
InnerCell open_cell(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 576> cell,
                    Bytes context, Bytes sender, Bytes receiver) {
    const auto g = static_cast<std::uint32_t>(wire::get(cell.subspan(2, 4)));
    const auto h = header(cell[0], cell[1], g, wire::get(cell.subspan(6, 8)));
    if (!std::equal(h.begin(), h.end(), cell.begin()))
        throw std::invalid_argument("invalid reserved");
    std::array<std::uint8_t, 512> ad{};
    const auto n = aad(ad, h, context, sender, receiver);
    Inner544 plain{};
    pqfold_v2::detail::WipeGuard guard(plain);
    const auto status = aes256_gcm_siv_open(key, std::span<const std::uint8_t, 12>(h.data() + 2, 12),
                                            Bytes(ad).first(n), cell.subspan(16), plain);
    if (status == AeadStatus::authentication_failed)
        throw CellAuthenticationFailed("cell authentication failed");
    if (status != AeadStatus::ok)
        throw std::runtime_error("cell decryption failed");
    auto parsed = unpack_inner(plain, cell[0], cell[1], g);
    if (((wire::get(cell.subspan(6, 8)) & kC0FecNonceDomain) != 0) != (parsed.kind == 6))
        throw std::invalid_argument("invalid cell nonce domain");
    return parsed;
}
} // namespace pqfold_v2
