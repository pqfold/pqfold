#include "duplex.hpp"
#include "combiner.hpp"
#include "common.hpp"
#include "ecc_monocypher.hpp"
#include "os_rng.hpp"

#include <algorithm>

namespace pqfold_v2 {
namespace {
void copy_exact(Bytes source, std::span<std::uint8_t> dest) {
    if (source.size() != dest.size()) throw std::invalid_argument("invalid duplex key size");
    std::copy(source.begin(), source.end(), dest.begin());
}
std::uint32_t read32(Bytes b) {
    return (std::uint32_t(b[0]) << 24) | (std::uint32_t(b[1]) << 16) |
           (std::uint32_t(b[2]) << 8) | b[3];
}
void write32(std::span<std::uint8_t> out, std::uint32_t n) {
    out[0] = static_cast<std::uint8_t>(n >> 24);
    out[1] = static_cast<std::uint8_t>(n >> 16);
    out[2] = static_cast<std::uint8_t>(n >> 8);
    out[3] = static_cast<std::uint8_t>(n);
}
struct Side {
    std::array<std::uint8_t, 3208> payload{};
    Key32 ssx{}, ssm{}, next_x_sk{};
    std::array<std::uint8_t, 3168> next_m_sk{};
    std::uint32_t bind = NO_DEEP_BINDING;
    ~Side() {
        secure_zero(ssx.data(), ssx.size()); secure_zero(ssm.data(), ssm.size());
        secure_zero(next_x_sk.data(), next_x_sk.size()); secure_zero(next_m_sk.data(), next_m_sk.size());
    }
    Bytes ctx() const { return Bytes(payload).subspan(8, 32); }
    Bytes ctm() const { return Bytes(payload).subspan(40, 1568); }
    Bytes xpk() const { return Bytes(payload).subspan(1608, 32); }
    Bytes mpk() const { return Bytes(payload).subspan(1640, 1568); }
    std::unique_ptr<Side> clone() const {
        auto result = std::make_unique<Side>();
        result->payload = payload; result->ssx = ssx; result->ssm = ssm;
        result->next_x_sk = next_x_sk; result->next_m_sk = next_m_sk; result->bind = bind;
        return result;
    }
};
}
struct DuplexFold::State {
    Key32 h0{}, rk{}, x_sk{}, peer_x{}, chain{};
    std::array<std::uint8_t, 3168> m_sk{};
    std::array<std::uint8_t, 1568> peer_m{};
    PqBuffer node, peer;
    std::optional<NlmState> nlm;
    std::unique_ptr<Side> local, remote;
    ~State() {
        secure_zero(rk.data(), rk.size()); secure_zero(x_sk.data(), x_sk.size());
        secure_zero(m_sk.data(), m_sk.size());
        if (nlm) nlm512_clear(*nlm);
    }
};
FoldCandidate::~FoldCandidate() {
    secure_zero(rk_next.data(), rk_next.size());
    if (next_nlm_state) nlm512_clear(*next_nlm_state);
}
DuplexFold::DuplexFold(PqBackend& backend, Role role, std::uint32_t generation,
                       Bytes h0, Bytes rk, Bytes node, Bytes peer, Bytes x_sk, Bytes m_sk,
                       Bytes peer_x, Bytes peer_m, Bytes chain, const NlmState* nlm,
                       ExtraEntropyFn extra, void* ctx)
    : backend_(backend), role_(role), generation_(generation), extra_(extra), extra_ctx_(ctx),
      state_(std::make_unique<State>()) {
    if (role != Role::initiator && role != Role::responder) throw std::invalid_argument("invalid role");
    validate_ids(node, peer);
    copy_exact(h0, state_->h0); copy_exact(rk, state_->rk);
    copy_exact(x_sk, state_->x_sk); copy_exact(m_sk, state_->m_sk);
    copy_exact(peer_x, state_->peer_x); copy_exact(peer_m, state_->peer_m);
    copy_exact(chain, state_->chain);
    state_->node.assign(node.begin(), node.end()); state_->peer.assign(peer.begin(), peer.end());
    if (nlm) state_->nlm = *nlm;
}
DuplexFold::~DuplexFold() = default;
std::unique_ptr<DuplexFold> DuplexFold::clone_for_test() const {
    auto result = std::make_unique<DuplexFold>(backend_, role_, generation_, state_->h0, state_->rk,
        state_->node, state_->peer, state_->x_sk, state_->m_sk, state_->peer_x, state_->peer_m,
        state_->chain, state_->nlm ? &*state_->nlm : nullptr, extra_, extra_ctx_);
    if (state_->local) result->state_->local = state_->local->clone();
    if (state_->remote) result->state_->remote = state_->remote->clone();
    return result;
}
void DuplexFold::random(std::string_view purpose, std::span<std::uint8_t> output) {
    std::array<std::uint8_t, 64> entropy{};
    std::array<std::uint8_t, 4096> extra{};
    pi_labyrinth::detail::WipeGuard eg(entropy);
    pi_labyrinth::detail::WipeGuard xg(extra);
    auto key = hedge_key(state_->rk, state_->h0, generation_, state_->node);
    pi_labyrinth::detail::WipeGuard kg(key);
    os_random(entropy);
    std::optional<Bytes> additional;
    if (extra_) {
        std::size_t length = extra.size();
        if (!extra_(extra_ctx_, extra.data(), &length) || length > extra.size())
            throw std::runtime_error("extra entropy callback failed");
        additional = Bytes(extra).first(length);
    }
    active_hedge_derive(entropy, key, state_->chain, generation_, purpose, additional, output);
}
Bytes DuplexFold::make_contribution(std::uint32_t bind) {
    if (state_->local) {
        if (state_->local->bind != bind) throw std::invalid_argument("local contribution frozen");
        return state_->local->payload;
    }
    const unsigned parity = role_ == Role::initiator ? 1 : 0;
    if (bind != NO_DEEP_BINDING && (!bind || bind % 2 != parity))
        throw std::invalid_argument("invalid deep binding");
    auto s = std::make_unique<Side>();
    s->bind = bind;
    write32(std::span(s->payload).first(4), generation_);
    write32(std::span(s->payload).subspan(4, 4), bind);
    Key32 ephemeral{}, dh{}, seed{};
    std::array<std::uint8_t, 64> keyseed{};
    pi_labyrinth::detail::WipeGuard e(ephemeral), d(dh), sd(seed);
    pi_labyrinth::detail::WipeGuard ks(keyseed);
    random("X25519_ENCAP", ephemeral);
    auto ctx = x25519_public_from_private(ephemeral);
    if (!x25519_dh(ephemeral, state_->peer_x, dh)) throw std::invalid_argument("invalid peer X25519 key");
    s->ssx = normalize_x25519(dh, ctx, state_->peer_x);
    std::copy(ctx.begin(), ctx.end(), s->payload.begin() + 8);
    random("MLKEM_ENCAP", seed);
    auto encaps = backend_.mlkem_encaps_derand(state_->peer_m, seed);
    pi_labyrinth::detail::WipeGuard ss_guard(encaps.second);
    copy_exact(encaps.second, s->ssm);
    std::copy(encaps.first.begin(), encaps.first.end(), s->payload.begin() + 40);
    random("X25519_KEYGEN", s->next_x_sk);
    auto next_x = x25519_public_from_private(s->next_x_sk);
    std::copy(next_x.begin(), next_x.end(), s->payload.begin() + 1608);
    random("MLKEM_KEYGEN", keyseed);
    auto pair = backend_.mlkem_keypair_derand(keyseed);
    pi_labyrinth::detail::WipeGuard sk_guard(pair.second);
    copy_exact(pair.second, s->next_m_sk);
    std::copy(pair.first.begin(), pair.first.end(), s->payload.begin() + 1640);
    state_->local = std::move(s);
    return state_->local->payload;
}
void DuplexFold::receive_contribution(Bytes payload) {
    if (payload.size() != 3208) throw std::invalid_argument("invalid FastContrib length");
    if (state_->remote) {
        if (!std::equal(payload.begin(), payload.end(), state_->remote->payload.begin()))
            throw std::invalid_argument("conflicting FastContrib");
        return;
    }
    const auto bind = read32(payload.subspan(4));
    const unsigned parity = role_ == Role::initiator ? 0 : 1;
    if (read32(payload) != generation_ || (bind != NO_DEEP_BINDING && (!bind || bind % 2 != parity)))
        throw std::invalid_argument("invalid FastContrib generation or binding");
    Key32 next_x{}, probe_secret{}, probe_dh{};
    pi_labyrinth::detail::WipeGuard probe_guard(probe_dh);
    copy_exact(payload.subspan(1608, 32), next_x);
    if (!x25519_dh(probe_secret, next_x, probe_dh) ||
        !backend_.mlkem_public_key_check(payload.subspan(1640, 1568)))
        throw std::invalid_argument("invalid next public keys");
    auto s = std::make_unique<Side>();
    s->bind = bind;
    std::copy(payload.begin(), payload.end(), s->payload.begin());
    Key32 dh{}, ctx{};
    pi_labyrinth::detail::WipeGuard dh_guard(dh);
    copy_exact(s->ctx(), ctx);
    if (!x25519_dh(state_->x_sk, ctx, dh)) throw std::invalid_argument("invalid X25519 ciphertext");
    auto own_x = x25519_public_from_private(state_->x_sk);
    s->ssx = normalize_x25519(dh, ctx, own_x);
    auto ss = backend_.mlkem_decaps(s->ctm(), state_->m_sk);
    pi_labyrinth::detail::WipeGuard ss_guard(ss);
    copy_exact(ss, s->ssm);
    state_->remote = std::move(s);
}
std::unique_ptr<FoldCandidate> DuplexFold::candidate(const DeepContribution* deep) const {
    if (!state_->local || !state_->remote) throw std::invalid_argument("missing contribution");
    const auto& a = *(role_ == Role::initiator ? state_->local : state_->remote);
    const auto& b = *(role_ == Role::initiator ? state_->remote : state_->local);
    const auto id = std::min(a.bind, b.bind);
    if ((id == NO_DEEP_BINDING) != (deep == nullptr) || (deep && deep->deep_id != id))
        throw std::invalid_argument("inconsistent deep contribution");
    auto keys = canonical_public_keys(a.xpk(), a.mpk(), b.xpk(), b.mpk());
    const FastKemComponents components{{{a.ctx(), a.ssx}, {a.ctm(), a.ssm}, {b.ctx(), b.ssx}, {b.ctm(), b.ssm}}};
    auto ss = deep ? combine_epoch_3(state_->h0, generation_, id, deep->epk_hqc, keys,
                                     deep->ct_hqc, deep->ss_hqc, components)
                   : combine_epoch_2(state_->h0, generation_, keys, components);
    pi_labyrinth::detail::WipeGuard guard(ss);
    auto result = std::make_unique<FoldCandidate>();
    if (state_->nlm) {
        result->next_nlm_state = state_->nlm;
        const auto first = frame({a.ctx(), a.ctm()});
        const auto second = frame({b.ctx(), b.ctm()});
        const auto ciphertexts = frame({first, second});
        NlmDeep deep_fields{id, deep ? Bytes(deep->epk_hqc) : Bytes{}, deep ? Bytes(deep->ct_hqc) : Bytes{}};
        auto squeeze = nlm512_step(*result->next_nlm_state, state_->h0, generation_, ciphertexts,
                                   keys, deep ? &deep_fields : nullptr);
        pi_labyrinth::detail::WipeGuard squeeze_guard(squeeze);
        result->rk_next = epoch_key(state_->rk, state_->h0, generation_, ss, squeeze);
    } else result->rk_next = epoch_key(state_->rk, state_->h0, generation_, ss);
    if (deep) result->selected_deep_id = id;
    return result;
}
Key32 DuplexFold::local_digest() const {
    if (!state_->local) throw std::invalid_argument("no local contribution");
    return sha3_256(state_->local->payload);
}
Bytes DuplexFold::next_x_secret() const {
    if (!state_->local) throw std::invalid_argument("no local contribution");
    return state_->local->next_x_sk;
}
Bytes DuplexFold::next_m_secret() const {
    if (!state_->local) throw std::invalid_argument("no local contribution");
    return state_->local->next_m_sk;
}
bool DuplexFold::has_local() const { return static_cast<bool>(state_->local); }
bool DuplexFold::has_remote() const { return static_cast<bool>(state_->remote); }
std::uint32_t DuplexFold::local_bind() const {
    if (!state_->local) throw std::invalid_argument("no local contribution");
    return state_->local->bind;
}
std::uint32_t DuplexFold::remote_bind() const {
    if (!state_->remote) throw std::invalid_argument("no peer contribution");
    return state_->remote->bind;
}
Bytes DuplexFold::peer_next_x() const {
    if (!state_->remote) throw std::invalid_argument("no peer contribution");
    return state_->remote->xpk();
}
Bytes DuplexFold::peer_next_m() const {
    if (!state_->remote) throw std::invalid_argument("no peer contribution");
    return state_->remote->mpk();
}
}
