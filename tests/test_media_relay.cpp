//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MSRP media at a separate participating MCData function (src/mcdata/media_relay.hpp): two MSRP ends with the relay
// between them, on the loopback interface.
//
// Specifications: TS 24.582 V19.0.0 (Rel-19) clauses 6.2, 7.2 and 10.3.3, TS 24.282 V19.7.0 (Rel-19) clause 9.2.3.3.

#include "media_relay.hpp"

#include "mcx/mcdata.hpp"

#include <chrono>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <thread>

namespace {

using mcx::MediaRelay;
using mcx::msrp::Endpoint;
using mcx::msrp::Message;

const std::string signalling = mcx::mcdata::signalling_mime, payload = mcx::mcdata::payload_mime,
                  file = mcx::mcdata::file_mime;

void check(bool condition, const std::string &what) {
  if (!condition) throw std::runtime_error(what);
}

//------------------------------------------------------------------------------
// The client, the relay's two endpoints and the controlling function, connected as after an INVITE: the client and the
// relay connect to the listening end behind them.
struct Path {
  Endpoint client, controller;
  std::shared_ptr<Endpoint> near = std::make_shared<Endpoint>(), far = std::make_shared<Endpoint>();
  std::shared_ptr<MediaRelay> relay;
  std::vector<Message> at_controller, at_client;
  std::vector<unsigned> client_refused, controller_refused;
  std::pair<unsigned, std::string> controller_says{200, "OK"}, client_says{200, "OK"}, pass_says{200, "OK"};
  unsigned client_sent = 0, controller_sent = 0;
  std::uint64_t now = 0;
  bool poll_client = true, poll_controller = true;
  std::size_t most_queued = 0;

  Endpoint::Callbacks end(std::vector<Message> &into, std::vector<unsigned> &refused, unsigned &sent,
                          std::pair<unsigned, std::string> &says) {
    return {[&into](const Message &message) { into.push_back(message); }, [](std::string_view) {}, [&sent] { ++sent; },
            [&says](const Message &) { return says; },
            [&refused](unsigned status, std::string_view) { refused.push_back(status); }};
  }

  Path() {
    MediaRelay::Hooks hooks;
    hooks.pass = [this](bool from_client, MediaRelay::Bodies &bodies) {
      if (pass_says.first == 200)
        if (const auto found = bodies.find(signalling); found != bodies.end())
          found->second += from_client ? "|spk" : "|csk";
      return pass_says;
    };
    hooks.report = [](const char *, bool, unsigned, const std::string &) {};
    relay = std::make_shared<MediaRelay>(near, far, hooks);
    auto near_uri = near->listen("127.0.0.1", relay->callbacks(true));
    const auto controller_uri =
        controller.listen("127.0.0.1", end(at_controller, controller_refused, controller_sent, controller_says));
    const mcx::msrp::Uri client_uri{"127.0.0.1", "client", "tcp", 9};
    // The client has the relay's MSRP URI before the controlling function's in the "a=path" it got.
    const auto path = mcx::msrp::parse_uri(near_uri.text() + " " + controller_uri.text());
    check(path.session == near_uri.session && path.beyond.size() == 1 && path.beyond[0].session == controller_uri.session,
          "an a=path of two MSRP URIs is the first with the other beyond it");
    client.connect(path, client_uri, end(at_client, client_refused, client_sent, client_says));
    auto own = mcx::msrp::Uri{"127.0.0.1", "relay", "tcp", 9};
    own.beyond = {client_uri};
    far->connect(controller_uri, own, relay->callbacks(false));
    until([&] { return client.connected() && near->connected() && controller.connected() && client.queued() == 0; },
          "the connections are bound");
  }

  void step() {
    now += 1;
    if (poll_client) client.poll();
    relay->tick(now);
    if (poll_controller) controller.poll();
    most_queued = std::max(most_queued, near->queued());
  }

  template <typename Condition> void until(Condition condition, const std::string &what, int steps = 20000) {
    for (int count = 0; count < steps; ++count) {
      if (condition()) return;
      step();
      if (count > 200) std::this_thread::sleep_for(std::chrono::microseconds(100));
    }
    throw std::runtime_error("not reached: " + what);
  }
};

//------------------------------------------------------------------------------
// TS 24.582 clause 6.2.1.4.3 with 10.3.3: an SDS of the client in several chunks, its signalling protected anew.
void sds_from_client() {
  Path path;
  const std::string text(5000, 'x');
  path.client.send_parts({{signalling, "sig"}, {payload, text}}, {.success_report = true});
  path.until([&] { return path.client_sent == 1; }, "the client's SDS is answered");
  check(path.at_controller.size() == 1, "one message at the controlling function");
  const auto &message = path.at_controller.front();
  check(message.parts().at(signalling) == "sig|spk" && message.parts().at(payload) == text,
        "the signalling is protected anew and the payload unchanged");
  check(message.from_path.size() == 2 && message.from_path[0].session == "relay" && message.from_path[1].session == "client",
        "the From-Path has the relay before the client");
  check(message.to_path.size() == 1, "the To-Path no longer has the relay");
  check(message.body.find(signalling) < message.body.find(payload), "the bodies keep their order");

  // TS 24.582 clause 6.2.1.4.3 p3: the controlling function's error goes back; the relay's own refusal is not passed on.
  // TS 24.582 clause 6.2.2.4.3 p3: the same relay carries a session.
  path.controller_says = {403, "Forbidden"};
  path.client.send_parts({{signalling, "sig"}, {payload, text}});
  path.until([&] { return path.client_refused.size() == 1; }, "the client learns the refusal");
  check(path.client_refused[0] == 403 && path.client_sent == 1, "with its status");
  path.pass_says = {403, "Forbidden"};
  path.client.send_parts({{signalling, "sig"}, {payload, text}});
  path.until([&] { return path.client_refused.size() == 2; }, "the client learns the relay's refusal");
  check(path.at_controller.size() == 1, "a message refused by the relay does not go on");
}

//------------------------------------------------------------------------------
// The client's SEND waits for the controlling function's response, 408 at the time limit.
void answer_awaited() {
  Path path;
  path.poll_controller = false;
  path.client.send_parts({{signalling, "sig"}, {payload, "text"}});
  for (int count = 0; count < 200; ++count) path.step();
  check(path.client_sent == 0 && path.client_refused.empty(), "no answer before the controlling function's");
  check(!path.relay->drained(), "not drained meanwhile");
  path.now += 31000;
  path.until([&] { return path.client_refused.size() == 1; }, "answered at the time limit");
  check(path.client_refused[0] == 408, "with 408");
}

//------------------------------------------------------------------------------
// TS 24.582 clause 6.2.1.5.3: a SEND of the controlling function is answered, then passed on.
void sds_to_client() {
  Path path;
  path.poll_client = false;
  path.controller.send_parts({{signalling, "sig"}, {payload, "text"}});
  path.until([&] { return path.controller_sent == 1; }, "answered before the client has it");
  check(path.at_client.empty() && !path.relay->drained(), "the client does not have it yet, so the relay is not drained");
  path.poll_client = true;
  path.until([&] { return path.at_client.size() == 1 && path.relay->drained(); }, "the client has it");
  check(path.at_client[0].parts().at(signalling) == "sig|csk", "under the client's key");
  check(path.at_client[0].to_path.size() == 1 && path.at_client[0].from_path.size() == 2, "the paths of a relayed SEND");
}

//------------------------------------------------------------------------------
// TS 24.582 clauses 7.2.4.3 and 7.2.5.3: a file, chunk by chunk; a slow client holds the controlling function back.
void files() {
  std::string content(600000, '\0');
  for (std::size_t at = 0; at < content.size(); ++at) content[at] = static_cast<char>(at * 31 + at / 251);
  Path path;
  path.client.send(file, content);
  path.until([&] { return path.client_sent == 1; }, "the file is answered", 200000);
  check(path.at_controller.size() == 1 && path.at_controller[0].body == content, "the file arrives unchanged");

  path.poll_client = false;
  path.controller.send(file, content);
  for (int count = 0; count < 3000; ++count) path.step();
  check(path.controller_sent == 0, "the controlling function waits for a client that does not read");
  check(path.most_queued < 40, "only some chunks are held");
  path.poll_client = true;
  path.until([&] { return path.at_client.size() == 1 && path.controller_sent == 1; }, "the client has the file", 200000);
  check(path.at_client[0].body == content, "unchanged");

  // Clause 7.2.4.3 p3: the controlling function's error for a chunk goes back to the client.
  path.controller_says = {413, "Stop"};
  path.client.send(file, content);
  path.until([&] { return !path.client_refused.empty(); }, "the client learns the refusal of the file", 200000);
  check(path.client_refused[0] == 413 && path.client_sent == 1, "with its status");
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3.1 and 9.2.3.3.2: the SDP passed on.
void sdp() {
  mcx::MsrpMedia own;
  own.address = "10.0.0.9";
  own.port = 4000;
  own.path = "msrp://10.0.0.9:4000/r;tcp";
  own.setup = "actpass";
  const std::string received = "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=MCData\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n"
                               "a=key-mgmt:mikey AAAA\r\nm=message 9 TCP/MSRP *\r\na=path:msrp://10.0.0.1:9/c;tcp\r\n"
                               "a=setup:active\r\na=accept-types:x/y\r\na=sendonly\r\na=file-selector:name:\"f\" size:3\r\n";
  const auto out = mcx::relay_sdp(received, own);
  for (const auto *line : {"c=IN IP4 10.0.0.9\r\n", "m=message 4000 TCP/MSRP *\r\n",
                           "a=path:msrp://10.0.0.9:4000/r;tcp msrp://10.0.0.1:9/c;tcp\r\n", "a=setup:actpass\r\n",
                           "a=key-mgmt:mikey AAAA\r\n", "a=accept-types:x/y\r\n", "a=sendonly\r\n",
                           "a=file-selector:name:\"f\" size:3\r\n"})
    check(out.find(line) != std::string::npos, std::string("the SDP passed on has ") + line);
  check(out.find("setup:active") == std::string::npos && out.find("c=IN IP4 10.0.0.1") == std::string::npos,
        "and not the other side's role and address");
}

} // namespace

int main() try {
  sdp();
  sds_from_client();
  answer_awaited();
  sds_to_client();
  files();
  std::cout << "media relay: all passed\n";
} catch (const std::exception &error) {
  std::cerr << "FAILED: " << error.what() << '\n';
  return 1;
}
