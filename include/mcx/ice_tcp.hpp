//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// ICE over TCP for one MSRP connection of a pre-established session (TS 24.282 clauses 18.3.2.1 and 18.3.2.2 steps 9 e)
// and 12)): the RFC 4571 frames that RFC 6544 puts under everything on the connection, the STUN checks and the
// nomination between an active and a passive host candidate, and the application's bytes (MSRP, or the TLS under it)
// between the two. It holds no socket: the caller gives it what arrived and sends what it has to send.
//
// Specifications: RFC 6544, RFC 8445, RFC 5389, RFC 4571, RFC 8839.

#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace mcx {

//------------------------------------------------------------------------------
// RFC 8839 section 5.4: new credentials of an agent: the username fragment and the password.
struct IceCredentials {
  std::string ufrag, pwd;
};
IceCredentials new_ice_credentials();

//------------------------------------------------------------------------------
// RFC 8445 section 5.1.2.1 with RFC 6544 section 4.2: the priority of the only TCP host candidate of a component:
// direction preference 6 for an active one, 4 for a passive one.
std::uint32_t ice_tcp_priority(bool active);

//------------------------------------------------------------------------------
// What both sides of the connection agreed in SDP. `controlling`: this side is the initiating agent (RFC 8445 section
// 6.1.1), which is also the side that opens the connection here.
struct IceTcpConfig {
  IceCredentials local, remote;
  bool controlling = false;
};

class IceTcp {
public:
  // `address`, `port`: the peer's transport address of the connection (IPv4, dotted), for XOR-MAPPED-ADDRESS.
  IceTcp(IceTcpConfig config, const std::string &address, std::uint16_t port);
  ~IceTcp();
  IceTcp(const IceTcp &) = delete;
  IceTcp &operator=(const IceTcp &) = delete;

  // Bytes received on the connection; returns the application's bytes among them. Throws when the peer does not speak
  // ICE on it, a check has the wrong credentials, or the application's bytes come before the pair is selected.
  std::string received(std::string_view bytes);
  // The application's bytes, in frames that no receiver takes for STUN (RFC 6544 section 10.1); once selected() only.
  void send(std::string_view bytes);
  // What the connection has to send now; the caller takes it.
  std::string &outgoing();
  // The pair is selected: this side's own check succeeded and the controlling side nominated it (RFC 8445 section 8).
  bool selected() const;
  // The checks have not ended in the time a check over TCP has.
  bool expired() const;

private:
  struct State;
  std::unique_ptr<State> state_;
};

} // namespace mcx
