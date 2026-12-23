//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// ICE over TCP for one connection (include/mcx/ice_tcp.hpp).
//
// The controlling agent checks the pair, then checks it again with USE-CANDIDATE (regular nomination, which RFC 6544
// section 8 requires). The controlled agent answers, and checks the pair itself over the same connection when the first
// check arrives (the triggered check of RFC 8445 section 7.3.1.4). Nothing is retransmitted: TCP does (RFC 6544
// section 7.1). A role conflict (RFC 8445 section 7.3.1.1) cannot be repaired by switching, since only the initiating
// agent opens connections here: it ends the connection.
//
// Value chosen: 8 s for the checks of a connection. RFC 5389 section 7.2.2 suggests 39.5 s for a transaction over TCP;
// a communication over the session does not wait that long.
//
// Specifications: RFC 6544, RFC 8445, RFC 5389, RFC 4571.

#include "mcx/ice_tcp.hpp"

#include "stun.hpp"

#include <openssl/rand.h>

#include <arpa/inet.h>

#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

namespace mcx {
namespace {

using Clock = std::chrono::steady_clock;
constexpr auto kCheckTime = std::chrono::seconds(8);
// RFC 4571 section 2: a 16-bit length before each frame. Application bytes go in frames of at most this size.
constexpr std::size_t kLengthOctets = 2, kFrameMaximum = 16384;
// RFC 5389 section 6: the first two bits of a STUN message are 0, the magic cookie is in octets 4 to 7.
constexpr std::size_t kStunHeader = 20, kCookieOffset = 4;
constexpr std::string_view kCookie = "\x21\x12\xa4\x42";
constexpr unsigned kUnauthorized = 401, kRoleConflict = 487;

//------------------------------------------------------------------------------
// RFC 8839 section 5.4: random ice-char, six bits each.
std::string ice_chars(std::size_t length) {
  static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::vector<unsigned char> bytes(length);
  if (RAND_bytes(bytes.data(), static_cast<int>(length)) != 1) throw std::runtime_error("ICE: no random credentials");
  std::string out;
  for (const auto byte : bytes) out += alphabet[byte & 0x3f];
  return out;
}

//------------------------------------------------------------------------------
// RFC 5389 section 6 (RFC 6544 section 10.1): whether a frame would be read as a STUN message.
bool looks_like_stun(std::string_view frame) {
  return frame.size() >= kStunHeader && (static_cast<unsigned char>(frame[0]) & 0xc0) == 0 &&
         frame.substr(kCookieOffset, kCookie.size()) == kCookie;
}
} // namespace

//------------------------------------------------------------------------------
// RFC 8445 section 5.3: at least 24 random bits in the fragment, 128 in the password.
IceCredentials new_ice_credentials() { return {ice_chars(8), ice_chars(24)}; }

//------------------------------------------------------------------------------
std::uint32_t ice_tcp_priority(bool active) {
  const std::uint32_t local = ((active ? 6u : 4u) << 13) | 8191u;
  return (126u << 24) | (local << 8) | (256u - 1u);
}

//------------------------------------------------------------------------------
struct IceTcp::State {
  IceTcpConfig config;
  stun::Address peer;
  std::uint64_t tie_breaker = 0;
  std::string in, out;
  std::optional<stun::TransactionId> check; // this side's unanswered check
  bool nominating = false;                  // that check has USE-CANDIDATE
  bool checked = false, nominated = false;  // this side's check succeeded; the pair is nominated
  Clock::time_point started = Clock::now();

  void frame(std::string_view payload) {
    out += static_cast<char>(payload.size() >> 8);
    out += static_cast<char>(payload.size() & 0xff);
    out += payload;
  }

  void frame(const std::vector<std::uint8_t> &message) {
    frame(std::string_view(reinterpret_cast<const char *>(message.data()), message.size()));
  }

  // RFC 8445 section 7.2.4: a check: USERNAME "peer's fragment:own fragment", PRIORITY (that of a peer-reflexive
  // candidate, type preference 110), the role, the peer's password for the integrity.
  void send_check(bool nominate) {
    stun::TransactionId id{};
    if (RAND_bytes(id.data(), static_cast<int>(id.size())) != 1) throw std::runtime_error("ICE: no random transaction");
    stun::Builder request(stun::Class::Request, id);
    request.username(config.remote.ufrag + ":" + config.local.ufrag)
        .priority((ice_tcp_priority(config.controlling) & 0x00ffffffu) | (110u << 24));
    if (config.controlling)
      request.ice_controlling(tie_breaker);
    else
      request.ice_controlled(tie_breaker);
    if (nominate) request.use_candidate();
    check = id;
    nominating = nominate;
    frame(request.finish(config.remote.pwd));
  }

  void refuse(const stun::Message &request, unsigned code, const std::string &reason, bool integrity) {
    stun::Builder answer(stun::Class::Error, request.transaction);
    answer.error(code, reason);
    frame(answer.finish(integrity ? std::optional<std::string_view>(config.local.pwd) : std::nullopt));
  }

  // RFC 8445 section 7.3: a check of the peer.
  void request(std::span<const std::uint8_t> bytes, const stun::Message &message) {
    if (message.username != config.local.ufrag + ":" + config.remote.ufrag ||
        !stun::check_integrity(bytes, message, config.local.pwd)) {
      refuse(message, kUnauthorized, "Unauthorized", false);
      throw std::runtime_error("ICE check with other credentials");
    }
    if (config.controlling ? message.ice_controlling.has_value() : message.ice_controlled.has_value()) {
      refuse(message, kRoleConflict, "Role Conflict", true);
      throw std::runtime_error("ICE role conflict");
    }
    stun::Builder answer(stun::Class::Success, message.transaction);
    answer.xor_mapped(peer);
    frame(answer.finish(config.local.pwd));
    if (config.controlling) return;
    if (message.use_candidate) nominated = true;
    if (!checked && !check) send_check(false);
  }

  void stun_message(std::string_view payload) {
    const std::span bytes(reinterpret_cast<const std::uint8_t *>(payload.data()), payload.size());
    const auto message = stun::decode(bytes);
    if (!message) throw std::runtime_error("malformed STUN message on an ICE connection");
    if (message->type == stun::Class::Request) return request(bytes, *message);
    if (message->type == stun::Class::Indication || !check || message->transaction != *check) return; // a keep-alive
    if (message->type == stun::Class::Error)
      throw std::runtime_error("ICE check refused: " + std::to_string(message->error_code.value_or(0)));
    if (!stun::check_integrity(bytes, *message, config.remote.pwd))
      throw std::runtime_error("ICE check answered with other credentials");
    check.reset();
    checked = true;
    if (!config.controlling) return;
    if (nominating)
      nominated = true;
    else
      send_check(true);
  }
};

//------------------------------------------------------------------------------
IceTcp::IceTcp(IceTcpConfig config, const std::string &address, std::uint16_t port) : state_(std::make_unique<State>()) {
  state_->config = std::move(config);
  in_addr ip{};
  if (inet_pton(AF_INET, address.c_str(), &ip) != 1) throw std::runtime_error("ICE peer address");
  state_->peer = {ntohl(ip.s_addr), port};
  if (RAND_bytes(reinterpret_cast<unsigned char *>(&state_->tie_breaker), sizeof(state_->tie_breaker)) != 1)
    throw std::runtime_error("ICE: no random tie-breaker");
  if (state_->config.controlling) state_->send_check(false);
}

IceTcp::~IceTcp() = default;

//------------------------------------------------------------------------------
// RFC 6544 section 10.2: STUN messages are taken out, the rest is the application's byte stream.
std::string IceTcp::received(std::string_view bytes) {
  auto &state = *state_;
  state.in += bytes;
  std::string application;
  std::size_t at = 0;
  while (state.in.size() - at >= kLengthOctets) {
    const std::size_t length = static_cast<unsigned char>(state.in[at]) << 8 | static_cast<unsigned char>(state.in[at + 1]);
    // Before the nomination only STUN comes: a peer that speaks MSRP or TLS at once, without ICE and its frames, is known
    // by its first octets; its "length" would have this side wait for the rest of a frame that never ends.
    const auto begun = std::string_view(state.in).substr(at + kLengthOctets);
    if (!state.nominated && begun.size() >= kCookieOffset + kCookie.size() &&
        begun.substr(kCookieOffset, kCookie.size()) != kCookie)
      throw std::runtime_error("no ICE check on a connection of a session with ICE");
    if (state.in.size() - at - kLengthOctets < length) break;
    const auto payload = std::string_view(state.in).substr(at + kLengthOctets, length);
    at += kLengthOctets + length;
    if (looks_like_stun(payload)) {
      state.stun_message(payload);
    } else if (!payload.empty()) {
      if (!state.nominated) throw std::runtime_error("no ICE check on a connection of a session with ICE");
      application += payload;
    }
  }
  state.in.erase(0, at);
  return application;
}

//------------------------------------------------------------------------------
// RFC 6544 section 10.1: a frame that would be taken for a STUN message is cut before the magic cookie.
void IceTcp::send(std::string_view bytes) {
  if (!selected()) throw std::logic_error("ICE: no selected pair");
  while (!bytes.empty()) {
    auto next = bytes.substr(0, kFrameMaximum);
    if (looks_like_stun(next)) next = next.substr(0, kCookieOffset);
    state_->frame(next);
    bytes.remove_prefix(next.size());
  }
}

std::string &IceTcp::outgoing() { return state_->out; }

bool IceTcp::selected() const { return state_->checked && state_->nominated; }

bool IceTcp::expired() const { return !selected() && Clock::now() - state_->started > kCheckTime; }

} // namespace mcx
