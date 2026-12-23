//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MSRP media of a separate participating MCData function (media_relay.hpp).
//
// Specifications: TS 24.582 V19.0.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), RFC 4975, RFC 4145.

#include "media_relay.hpp"

#include "mcx/mcdata.hpp"

#include <algorithm>
#include <tuple>

namespace mcx {

namespace {

constexpr unsigned ok = 200, timed_out = 408;
constexpr std::uint64_t response_ms = 30000; // RFC 4975 section 7.1.1: the sender waits 30 s for a response
// The chunks of the controlling function taken ahead of the client before their 200 (OK) waits: a file is not held here
// as a whole.
constexpr std::size_t ahead = 32;

//------------------------------------------------------------------------------
// Helper: whether a message is an SDS or a notification (TS 24.582 clause 6.4.1), not a file.
bool sds_content(const std::string &type) {
  return type.starts_with("multipart/") || type == mcdata::signalling_mime || type == mcdata::payload_mime;
}

} // namespace

//------------------------------------------------------------------------------
std::string relay_sdp(std::string_view received, const MsrpMedia &own) {
  std::string out;
  bool media = false;
  while (!received.empty()) {
    const auto end = received.find('\n');
    auto line = received.substr(0, end);
    received = end == std::string_view::npos ? std::string_view{} : received.substr(end + 1);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    if (line.empty()) continue;
    if (line.starts_with("a=setup:") || line.starts_with("a=fingerprint:")) continue; // this function's, below
    if (line.starts_with("c=")) {
      out += "c=IN IP4 " + own.address;
    } else if (line.starts_with("m=message ")) {
      // RFC 3264 section 6: a refused stream (port 0) stays refused.
      const auto format = line.rfind(' ');
      out += "m=message " + (line.starts_with("m=message 0 ") ? "0" : std::to_string(own.port)) +
             (own.secure ? " TCP/TLS/MSRP" : " TCP/MSRP") + std::string(line.substr(format)) + "\r\na=setup:" + own.setup;
      if (!own.fingerprint.empty()) out += "\r\na=fingerprint:" + own.fingerprint;
      media = true;
    } else if (media && line.starts_with("a=path:")) {
      out += "a=path:" + own.path + " " + std::string(line.substr(7));
    } else {
      out += line;
    }
    out += "\r\n";
  }
  return out;
}

//------------------------------------------------------------------------------
MediaRelay::MediaRelay(std::shared_ptr<msrp::Endpoint> client, std::shared_ptr<msrp::Endpoint> controller, Hooks hooks)
    : client_(std::move(client)), controller_(std::move(controller)), hooks_(std::move(hooks)) {}

//------------------------------------------------------------------------------
msrp::Endpoint::Callbacks MediaRelay::callbacks(bool client) {
  msrp::Endpoint::Callbacks out;
  out.chunk = [weak = weak_from_this(), client](const msrp::Message &chunk) {
    if (const auto held = weak.lock(); held && !held->closed_) held->received(client, chunk);
  };
  out.failure = [weak = weak_from_this(), client](std::string_view reason) {
    const auto held = weak.lock();
    if (!held || held->closed_) return;
    (client ? held->client_lost_ : held->controller_lost_) = true;
    held->hooks_.report("failed", client, 0, std::string(reason));
  };
  return out;
}

//------------------------------------------------------------------------------
// TS 24.582 clauses 6.2.1.4.3 to 7.2.5.3: a SEND chunk of either side.
void MediaRelay::received(bool from_client, const msrp::Message &chunk) {
  if (sds_content(chunk.content_type) && !chunk.aborted) return received_sds(from_client, chunk);
  auto &way = from_client ? from_client_ : from_controller_;
  // An aborted SDS message: nothing of it has gone on.
  if (way.partial.erase(chunk.message_id) || sds_content(chunk.content_type))
    return source(from_client).respond(chunk, ok, "OK");
  if (const auto refused = way.refused.find(chunk.message_id); refused != way.refused.end()) {
    source(from_client).respond(chunk, refused->second.first, refused->second.second);
    if (chunk.complete || chunk.aborted) way.refused.erase(refused);
    return;
  }
  forward(from_client, chunk, chunk, false);
}

//------------------------------------------------------------------------------
// An SDS message is received whole, checked and, where needed, protected anew (Hooks::pass), then goes on.
void MediaRelay::received_sds(bool from_client, const msrp::Message &chunk) {
  auto &partial = (from_client ? from_client_ : from_controller_).partial;
  auto held = partial.find(chunk.message_id);
  if (!chunk.complete) {
    if (held == partial.end())
      partial.emplace(chunk.message_id, chunk);
    else
      held->second.body += chunk.body;
    return source(from_client).respond(chunk, ok, "OK");
  }
  auto message = chunk;
  if (held != partial.end()) {
    message = std::move(held->second);
    message.body += chunk.body;
    message.complete = true;
    partial.erase(held);
  }
  auto bodies = message.parts();
  const auto before = bodies;
  if (const auto status = hooks_.pass(from_client, bodies); status.first != ok)
    return source(from_client).respond(chunk, status.first, status.second);
  if (bodies != before) {
    // The form of the message received: the order of its bodies (that of Bodies has the payload first), its boundary
    // parameter quoted or not.
    msrp::SendForm form;
    form.reverse_parts = message.body.find(mcdata::signalling_mime) < message.body.find(mcdata::payload_mime);
    form.quoted_boundary = message.content_type.find("boundary=\"") != std::string::npos;
    std::tie(message.content_type, message.body) =
        msrp::encode_parts(std::vector<std::pair<std::string, std::string>>(bodies.begin(), bodies.end()), form);
  }
  forward(from_client, message, chunk, true);
}

//------------------------------------------------------------------------------
// Passes on a chunk (whole: a message) to the other side and sees to the answer of the chunk received: from the client,
// the controlling function's; to the controlling function, 200 (OK) at once, unless the client is far behind.
void MediaRelay::forward(bool from_client, const msrp::Message &message, const msrp::Message &chunk, bool whole) {
  const auto size = whole ? message.body.size() : chunk.range_end.value_or(chunk.body.size());
  msrp::Endpoint::Answered answered;
  if (from_client) {
    awaited_.push_back({chunk, size, now_ + response_ms});
    answered = [weak = weak_from_this(), id = chunk.transaction](unsigned status, const std::string &comment) {
      const auto held = weak.lock();
      if (!held) return;
      const auto found = std::find_if(held->awaited_.begin(), held->awaited_.end(),
                                      [&id](const Awaited &entry) { return entry.chunk.transaction == id; });
      if (found == held->awaited_.end()) return; // answered 408 already
      const auto entry = std::move(*found);
      held->awaited_.erase(found);
      held->answer(entry.chunk, true, entry.size, {status, comment});
    };
  } else {
    answered = [weak = weak_from_this(), id = message.message_id,
                last = message.complete || message.aborted](unsigned status, const std::string &comment) {
      const auto held = weak.lock();
      if (!held || status == ok) return;
      if (!last) held->from_controller_.refused[id] = {status, comment};
      held->hooks_.report("refused", false, status, comment);
    };
  }
  auto send = [weak = weak_from_this(), from_client, message, whole, answered] {
    const auto held = weak.lock();
    if (!held) return;
    auto &to = held->destination(from_client);
    if (whole)
      to.pass_message(message, answered);
    else
      to.pass_chunk(message, answered);
  };
  auto &way = from_client ? from_client_ : from_controller_;
  if (way.held.empty() && destination(from_client).connected())
    send();
  else
    way.held.push_back(std::move(send));
  if (message.complete) hooks_.report("sent", from_client, 0, std::to_string(size));
  if (from_client) return;
  if (backlog() > ahead)
    unanswered_.push_back(chunk);
  else
    answer(chunk, false, size, {ok, "OK"});
}

//------------------------------------------------------------------------------
// The response to a chunk received, with the REPORT its sender asked for (RFC 4975 section 7.1.2) after the last one.
void MediaRelay::answer(const msrp::Message &chunk, bool from_client, std::uint64_t size, const Status &status) {
  auto &to = source(from_client);
  to.respond(chunk, status.first, status.second);
  if (status.first == ok && chunk.complete) to.report_success(chunk, size);
  if (status.first != ok && from_client) hooks_.report("refused", true, status.first, status.second);
}

//------------------------------------------------------------------------------
std::size_t MediaRelay::backlog() const { return from_controller_.held.size() + client_->queued(); }

//------------------------------------------------------------------------------
void MediaRelay::tick(std::uint64_t now_ms) {
  now_ = now_ms;
  if (closed_) return;
  const auto self = shared_from_this(); // a callback may let go of the relay
  controller_->poll();
  if (!hooks_.client_stays) client_->poll();
  for (const bool from_client : {true, false}) {
    auto &held = (from_client ? from_client_ : from_controller_).held;
    while (!held.empty() && destination(from_client).connected()) {
      const auto send = std::move(held.front());
      held.pop_front();
      send();
    }
  }
  while (!unanswered_.empty() && backlog() <= ahead) {
    const auto chunk = std::move(unanswered_.front());
    unanswered_.pop_front();
    answer(chunk, false, chunk.range_end.value_or(chunk.body.size()), {ok, "OK"});
  }
  while (!awaited_.empty() && now_ >= awaited_.front().deadline) {
    const auto entry = std::move(awaited_.front());
    awaited_.pop_front();
    answer(entry.chunk, true, entry.size, {timed_out, "Request Timeout"});
  }
  // One side's connection ended: the other's ends once it has what was sent to it.
  if (client_lost_ && !hooks_.client_stays && (controller_lost_ || controller_->queued() == 0)) {
    controller_->disconnect();
    client_lost_ = false;
  }
  if (controller_lost_ && !hooks_.client_stays && from_controller_.held.empty() && client_->queued() == 0) {
    client_->disconnect();
    controller_lost_ = false;
  }
}

//------------------------------------------------------------------------------
bool MediaRelay::drained() const {
  const bool to_client = (client_lost_ && !hooks_.client_stays) || (from_controller_.held.empty() && client_->queued() == 0);
  const bool to_controller = controller_lost_ || (from_client_.held.empty() && controller_->queued() == 0);
  return to_client && to_controller;
}

//------------------------------------------------------------------------------
void MediaRelay::close() {
  closed_ = true;
  controller_->close();
  if (!hooks_.client_stays) client_->close();
}

} // namespace mcx
