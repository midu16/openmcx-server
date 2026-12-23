//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MSRP media of a communication at a separate participating MCData function: in the path between the client and the
// controlling function, passing on the SEND requests of each to the other.
//
// Specifications: TS 24.582 V19.0.0 (Rel-19) clauses 5.1.1, 6.2, 7.2 and 10.3.3, TS 24.282 V19.7.0 (Rel-19) clauses
// 9.2.3.3, 9.2.4.3 and 10.2.5.3, RFC 4975.
#pragma once
#include "mcx/msrp.hpp"
#include "mcx/protocol.hpp"

#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3.1, 9.2.3.3.2, 9.2.4.3.1, 9.2.4.3.2, 10.2.5.3.1 and 10.2.5.3.2: the SDP offer or answer
// received from one side as it goes to the other: the IP address and port number of `own`, its MSRP URI before the
// received one in "a=path", its "a=setup" and certificate fingerprint; everything else as received ("a=key-mgmt", the
// direction, the accepted types, the file attributes).
std::string relay_sdp(std::string_view received, const MsrpMedia &own);

//------------------------------------------------------------------------------
// TS 24.582 clauses 6.2.1.4.3 and 6.2.2.4.3, 7.2.4.3 (from the client): a SEND request goes on to the controlling
// function, whose response, 200 (OK) or an error, goes back. Clauses 6.2.1.5.3, 6.2.2.5.3 and 7.2.5.3 (from the
// controlling function): it is answered 200 (OK), then goes on to the client. A file is passed on chunk by chunk; an SDS
// message whole, as its MCData signalling may be protected anew (clause 10.3.3), its chunks but the last answered 200 (OK)
// here.
class MediaRelay : public std::enable_shared_from_this<MediaRelay> {
public:
  using Bodies = std::map<std::string, std::string>; // by content type
  using Status = std::pair<unsigned, std::string>;   // of an MSRP response
  struct Hooks {
    // An SDS message about to go on: its bodies, which may be changed; a status other than 200 refuses it.
    std::function<Status(bool from_client, Bodies &bodies)> pass;
    // What happened, for the log: "refused" (a side's error response), "failed" (a connection), "sent" (a message).
    std::function<void(const char *what, bool from_client, unsigned status, const std::string &detail)> report;
    // The client's MSRP media belong to a pre-established session and stay when a connection ends.
    bool client_stays = false;
  };

  MediaRelay(std::shared_ptr<msrp::Endpoint> client, std::shared_ptr<msrp::Endpoint> controller, Hooks hooks);

  // The callbacks for the endpoint facing the client, or the controlling function.
  msrp::Endpoint::Callbacks callbacks(bool client);
  // Polls the endpoints (that of a pre-established session is polled by its owner), passes on what waited for a
  // connection, and answers what the controlling function has not answered in time (408, RFC 4975 section 7.1.1).
  void tick(std::uint64_t now_ms);
  // Whether everything received has gone on and is answered: a release may follow.
  bool drained() const;
  // Ends both connections; of a pre-established session's client only this communication's use of it.
  void close();

  MsrpMedia client_own, controller_own; // this function's media towards each side, for relay_sdp

private:
  // One direction: what the source sent and the destination has yet to take.
  struct Direction {
    std::map<std::string, msrp::Message> partial;           // SDS messages being received, by Message-ID
    std::deque<std::function<void()>> held;                 // until the destination is connected
    std::map<std::string, Status> refused;                  // messages the client refused, whose further chunks may come
  };
  struct Awaited {
    msrp::Message chunk;
    std::uint64_t size = 0, deadline = 0; // size: of the whole message, with its last chunk
  };

  msrp::Endpoint &source(bool from_client) const { return from_client ? *client_ : *controller_; }
  msrp::Endpoint &destination(bool from_client) const { return from_client ? *controller_ : *client_; }
  void received(bool from_client, const msrp::Message &chunk);
  void received_sds(bool from_client, const msrp::Message &chunk);
  void forward(bool from_client, const msrp::Message &message, const msrp::Message &chunk, bool whole);
  void answer(const msrp::Message &chunk, bool from_client, std::uint64_t size, const Status &status);
  std::size_t backlog() const;

  std::shared_ptr<msrp::Endpoint> client_, controller_;
  Hooks hooks_;
  Direction from_client_, from_controller_;
  std::list<Awaited> awaited_;           // the client's chunks waiting for the controlling function's response
  std::deque<msrp::Message> unanswered_; // the controlling function's chunks answered once the client has caught up
  std::uint64_t now_ = 0;
  bool client_lost_ = false, controller_lost_ = false, closed_ = false;
};

} // namespace mcx
