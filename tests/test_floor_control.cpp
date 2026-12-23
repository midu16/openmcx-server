//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The floor control server of the MCPTT server (TS 24.380 clause 6.3): the floor control arbitration logic
// (FloorArbitrator, src/media/floor.cpp: 'general floor control operation', its timers T1, T2, T3, T7, T8 and T20) and
// the floor control interface towards each floor participant (McpttServer, src/mcptt/floor_control.cpp with
// src/server/media.cpp: 'basic floor control operation towards the floor participant'), driven through the server's
// member functions (harness tests/support/mcptt_server_harness.hpp): floor control messages in on the leg's floor
// control port, out to the client's UDP socket, RTP media in on its media port. The state of each machine after each
// message is checked as the server keeps it (basic_state below); the merge and split of a group call into a
// temporary group session move the instances between the floor control server and the non-controlling function's
// floor participant interface (TS 24.380 clauses 6.3.4.6.3, 6.3.5.8.3, 6.5.5.3.11 and 6.5.5.4.8).
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19).

#include "support/mcptt_server_harness.hpp"

#include "mcx/media.hpp"
#include "mcx/non_controlling.hpp"

using namespace mcx;
using namespace mcptt_test;

namespace {
//------------------------------------------------------------------------------
// The SIP URI of a test user's MCPTT ID ("sip:alice.mcptt@mcx.test" → "sip:alice@mcx.test").
std::string sip_of(const std::string &id) { return "sip:" + id.substr(4, id.find('.') - 4) + "@mcx.test"; }

//------------------------------------------------------------------------------
// The loopback address and port a client sends from.
sockaddr_in loopback(std::uint16_t port) {
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(port);
  return address;
}

//------------------------------------------------------------------------------
// The GMS's group document of the test group (as Services::group_document writes it), with a <participant-type> for
// the members named (TS 24.481 clause 7.2.8; a dispatcher may cancel queued requests and ask for a floor revoke).
void serve_group(const std::vector<std::string> &members, const std::set<std::string> &receive_only = {},
                 const std::set<std::string> &dispatchers = {}) {
  std::string entries;
  for (const auto &member : members)
    entries += "<ls:entry uri=\"" + member + "\"><gi:mcptt-mcptt-id uri=\"" + member + "\"/>" +
               (receive_only.contains(member) ? "<gi:on-network-recvonly/>" : "") +
               (dispatchers.contains(member) ? "<gi:participant-type>Dispatcher</gi:participant-type>" : "") +
               "</ls:entry>";
  services->serve("/xcap-root/org.openmobilealliance.groups/global/byGroupID/" + xcap_segment(group),
                  "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ls:group xmlns:ls=\"urn:oma:xml:poc:list-service\" "
                  "xmlns:oxe=\"urn:oma:xml:xdm:extensions\" xmlns:gi=\"urn:3gpp:ns:mcpttGroupInfo:1.0\">"
                  "<ls:list-service uri=\"" + group + "\"><ls:list>" + entries +
                      "</ls:list><oxe:supported-services><oxe:service enabler=\"urn:urn-7:3gpp-service.ims.icsi.mcptt\"/>"
                      "</oxe:supported-services><gi:protect-media>false</gi:protect-media>"
                      "<gi:protect-floor-control-signalling>false</gi:protect-floor-control-signalling>"
                      "</ls:list-service></ls:group>");
}

//------------------------------------------------------------------------------
// A participant of the call: its leg at the server and the client's floor control and media sockets.
struct Client {
  std::shared_ptr<McServer::Leg> leg;
  std::unique_ptr<UdpSocket> floor, media;
  std::uint16_t sequence = 0;
};

//------------------------------------------------------------------------------
// A group call of the test group at the controlling function, its participants joined with an SDP that negotiated
// the media plane control channel with multiplexing ("mc_floor_ssrc") and, for those named, "mc_queueing".
struct Call {
  std::unique_ptr<McpttServer> server;
  std::shared_ptr<McServer::Session> session;
  std::map<std::string, Client> clients;
  McServer::Leg &leg(const std::string &id) { return *clients.at(id).leg; }
  MediaPlaneController &floor() { return *session->arbitrator; }
};

//------------------------------------------------------------------------------
// Timers that do not expire unless a test ticks the arbitrator past them (the server passes monotonic_ms()).
FloorArbitratorOptions slow_timers() {
  FloorArbitratorOptions options;
  options.max_talk_ms = 120000;
  options.media_idle_ms = 60000;
  options.revoke_grace_ms = 30000;
  options.revoke_retry_ms = 10000;
  options.queue_enabled = true;
  options.grant_retry_ms = 10000;
  options.idle_retry_ms = 0;
  return options;
}

//------------------------------------------------------------------------------
// The leg of a participant joining the call (not yet told the floor state).
Client &join(Call &call, const std::string &id, bool queueing, unsigned index) {
  Client client;
  client.floor = std::make_unique<UdpSocket>("127.0.0.1", 0);
  client.media = std::make_unique<UdpSocket>("127.0.0.1", 0);
  auto leg = std::make_shared<McServer::Leg>();
  leg->dialog = "leg-" + id.substr(4, id.find('.') - 4);
  leg->user = id;
  leg->session = call.session;
  leg->active = true;
  leg->local.control = MediaControl::floor;
  leg->local.floor_ssrc = 0x1000 + index;
  leg->local.queueing = queueing;
  MediaDescription remote;
  remote.control = MediaControl::floor;
  remote.address = remote.floor_address = "127.0.0.1";
  remote.audio_port = client.media->port();
  remote.floor_port = client.floor->port();
  remote.floor_ssrc = 0x2000 + index;
  remote.queueing = queueing;
  leg->remote = remote;
  leg->floor = std::make_unique<UdpSocket>("127.0.0.1", 0);
  leg->audio = std::make_unique<UdpSocket>("127.0.0.1", 0);
  call.server->add_leg(leg);
  client.leg = leg;
  return call.clients[id] = std::move(client);
}

//------------------------------------------------------------------------------
// A call of the members, each served by this server and a member of the group; none told the floor state yet.
Call make_call(const std::vector<std::string> &members, const std::set<std::string> &queueing = {},
               const FloorArbitratorOptions &options = slow_timers(), const std::set<std::string> &receive_only = {},
               const std::set<std::string> &dispatchers = {}) {
  serve_group(members, receive_only, dispatchers);
  Call call;
  call.server = make_server();
  for (const auto &id : members) serve_user(*call.server, id, sip_of(id), {group});
  call.session = std::make_shared<McServer::Session>();
  call.session->group = group;
  call.session->uri = "sip:mcptt@mcx.test;mcptt-session=floor-control";
  call.session->members = members;
  call.session->policy = Json::object();
  call.session->established = true;
  call.session->created = call.session->last_media = call.session->normal_since = monotonic_ms();
  call.session->arbitrator = call.server->make_media_control(members, options);
  call.server->sessions_[group] = call.session;
  unsigned index = 0;
  for (const auto &id : members) join(call, id, queueing.contains(id), index++);
  return call;
}

//------------------------------------------------------------------------------
// Each leg told the floor state as the server does once it is active (initial_floor_state); the Floor Idle read.
void start(Call &call);

//------------------------------------------------------------------------------
// The floor control messages the client received since the last call.
std::vector<FloorPacket> received(Call &call, const std::string &id) {
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  std::vector<FloorPacket> out;
  while (const auto datagram = call.clients.at(id).floor->receive()) out.push_back(decode_floor(datagram->bytes));
  return out;
}

//------------------------------------------------------------------------------
// The RTP packets the client received since the last call.
std::size_t media_received(Call &call, const std::string &id) {
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  std::size_t count = 0;
  while (call.clients.at(id).media->receive()) ++count;
  return count;
}

void start(Call &call) {
  for (auto &[id, client] : call.clients) call.server->initial_floor_state(client.leg, call.session);
  for (auto &[id, client] : call.clients) (void)received(call, id);
}

//------------------------------------------------------------------------------
// A floor control message from the client on its floor control channel (with the SSRC of the channel, clause 4.3.3.1).
void send(Call &call, const std::string &id, FloorPacket packet) {
  auto &leg = call.leg(id);
  packet.ssrc = leg.local.floor_ssrc;
  static_cast<McServer &>(*call.server).media_control_packet(leg, Datagram{encode_floor(packet), loopback(call.clients.at(id).floor->port())});
}

//------------------------------------------------------------------------------
// An RTP media packet with payload from the client (an AMR-WB NO_DATA frame, with the SSRC its Floor Granted gave).
void talk(Call &call, const std::string &id) {
  auto &client = call.clients.at(id);
  RtpPacket packet;
  packet.ssrc = client.leg->audio_ssrc;
  packet.sequence = ++client.sequence;
  packet.timestamp = 320u * client.sequence;
  packet.payload = {0xf7, 0xc0};
  call.server->audio_packet(*client.leg, Datagram{encode_rtp(packet), loopback(client.media->port())});
}

//------------------------------------------------------------------------------
// The arbitration logic's notices due at the time given, sent as the server's tick sends them.
void tick(Call &call, std::uint64_t now) { call.server->notices(*call.session, call.floor().tick(now)); }

//------------------------------------------------------------------------------
// The state of the participant's 'basic floor control operation towards the floor participant' as the server keeps
// it: a leg gone is in 'Start-stop', one this server ended in 'Releasing'; otherwise the general state with the
// participant's place in it ('G: Initialising': 'U: not permitted and initiating'; the floor holder 'U: permitted',
// or 'U: pending Floor Revoke' once revoked; a participant revoked for its media 'U: not permitted but sends media';
// any other 'U: not permitted and Floor Taken' or 'U: not permitted and Floor Idle').
std::string basic_state(Call &call, const McServer::Leg &leg) {
  if (!call.server->legs_.contains(leg.dialog)) return "Start-stop";
  if (call.server->releasing_here(leg)) return "Releasing";
  auto &floor = *leg.session->arbitrator;
  if (floor.state() == FloorState::Initialising) return "U: not permitted and initiating";
  if (floor.owner() == leg.user)
    return floor.state() == FloorState::PendingRevoke ? "U: pending Floor Revoke" : "U: permitted";
  if (leg.sends_without_permission) return "U: not permitted but sends media";
  return floor.owner() ? "U: not permitted and Floor Taken" : "U: not permitted and Floor Idle";
}
std::string basic_state(Call &call, const std::string &id) { return basic_state(call, call.leg(id)); }

//------------------------------------------------------------------------------
// Whether a message of the type is among those received, and the Reject Cause of the first one of the type.
bool has(const std::vector<FloorPacket> &packets, FloorType type) {
  return std::ranges::any_of(packets, [type](const auto &packet) { return packet.type == type; });
}
std::uint16_t cause_of(const std::vector<FloorPacket> &packets, FloorType type) {
  for (const auto &packet : packets)
    if (packet.type == type)
      if (const auto *field = find_floor_field(packet, FloorFieldId::RejectCause)) return read_reject_cause(*field).cause;
  return 0;
}
std::size_t count_of(const std::vector<FloorNotice> &notices, FloorNoticeKind kind) {
  return static_cast<std::size_t>(std::ranges::count_if(notices, [kind](const auto &n) { return n.kind == kind; }));
}

//------------------------------------------------------------------------------
// A Queued Floor Requests message with the purpose Cancel Request and no List of Queued Users (all queued requests,
// TS 24.380 clause 8.2.15).
FloorPacket cancel_request() {
  return {FloorType::QueuedFloorRequests, false, 0, {queued_requests_purpose_field(QueuedRequestsPurpose::CancelRequest)}};
}

//------------------------------------------------------------------------------
// The arbitrator timers of the tests below: T2 1000 ms, T1 200 ms, T3 300 ms, T8 100 ms, T20 60 ms with C20 3, T7
// 100 ms with C7 3.
FloorArbitratorOptions short_timers() {
  FloorArbitratorOptions options;
  options.max_talk_ms = 1000;
  options.media_idle_ms = 200;
  options.revoke_grace_ms = 300;
  options.revoke_retry_ms = 100;
  options.queue_enabled = true;
  options.grant_retry_ms = 60;
  options.max_grant_transmissions = 3;
  options.idle_retry_ms = 100;
  options.max_idle_transmissions = 3;
  return options;
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.3 to 6.3.4.5: the timers of the floor control arbitration logic, each started, restarted and
// stopped where the clauses say, observed by when the arbitrator acts on its expiry.
void ArbitratorTimers() {
  // T7 (Floor Idle) and C7.
  {
    FloorArbitrator floor({"a", "b"}, short_timers());
    floor.start_idle(0);
    // TS 24.380 6.3.4.3.4 p1 1.
    check(floor.tick(99).empty() && count_of(floor.tick(100), FloorNoticeKind::Idle) == 2 && floor.tick(199).empty() &&
              count_of(floor.tick(200), FloorNoticeKind::Idle) == 2 && floor.tick(300).empty(),
          "T7 restarted on its expiry and C7 incremented: Floor Idle three times in all");
  }
  // T1 (End of RTP media) from the grant.
  {
    FloorArbitrator floor({"a", "b", "c"}, short_timers());
    const auto granted = floor.request("a", 0);
    check(count_of(granted, FloorNoticeKind::Granted) == 1 && count_of(granted, FloorNoticeKind::Taken) == 2,
          "Floor Granted, Floor Taken to the others");
    // TS 24.380 6.3.4.4.2 p1 5.
    check(floor.state() == FloorState::Taken && floor.owner() == std::optional<std::string>{"a"}, "'G: Floor Taken'");
    // TS 24.380 6.3.4.4.2 p1 4.
    check(floor.tick(199).empty() && count_of(floor.tick(200), FloorNoticeKind::Idle) == 3,
          "T1 started with the grant: the floor is idle at its expiry");
  }
  // RTP media: T2 (Stop talking) from the first packet, T1 restarted by each; T2 expiry.
  {
    FloorArbitrator floor({"a", "b"}, short_timers());
    (void)floor.request("a", 0);
    floor.media_received("a", 150);
    // TS 24.380 6.3.4.4.5 p1 2. TS 24.380 6.3.4.4.5 p1 5.
    check(floor.tick(349).empty() && floor.state() == FloorState::Taken, "T1 restarted at the RTP packet, 'G: Floor Taken'");
    for (std::uint64_t now = 250; now <= 1050; now += 100) {
      floor.media_received("a", now);
      check(floor.tick(now).empty(), "talking within T1 and T2");
    }
    check(floor.tick(1149).empty(), "T2 not yet expired");
    const auto revoked = floor.tick(1150);
    // TS 24.380 6.3.4.4.5 p1 1.
    check(revoked.size() == 1 && revoked[0].kind == FloorNoticeKind::Revoke && revoked[0].reject_cause == 2,
          "T2 started with the first RTP packet (150 ms): Floor Revoke cause #2 at 1150 ms");
    // TS 24.380 6.3.4.4.4 p1 3. TS 24.380 6.3.4.5.2 p1 3.
    check(floor.state() == FloorState::PendingRevoke, "'G: pending Floor Revoke'");
    // TS 24.380 6.3.4.4.4 p1 1. (T1 would have expired at 1250 ms, 200 ms after the last RTP packet.)
    // TS 24.380 6.3.5.6.2 p1 1. TS 24.380 6.3.5.6.3 p1 2. TS 24.380 6.3.5.6.3 p1 3.
    const auto again = floor.tick(1250);
    check(again.size() == 1 && again[0].kind == FloorNoticeKind::Revoke && floor.owner() == std::optional<std::string>{"a"},
          "T1 stopped; T8 started with the Floor Revoke, which it repeats, still pending");
    check(floor.tick(1349).empty() && floor.tick(1350).size() == 1 && floor.tick(1449).empty() &&
              floor.state() == FloorState::PendingRevoke,
          "T8 restarted on its expiry");
    // TS 24.380 6.3.4.5.2 p1 2.
    check(count_of(floor.tick(1450), FloorNoticeKind::Idle) == 2 && floor.state() == FloorState::Idle,
          "T3 started with the Floor Revoke: the floor is idle at its expiry");
  }
  // T1 expiry stops T2: a later grant's T2 runs from its own first RTP packet.
  for (const bool by_release : {false, true}) {
    FloorArbitrator floor({"a", "b"}, short_timers());
    (void)floor.request("a", 0);
    floor.media_received("a", 50); // T2 until 1050
    if (by_release)
      check(count_of(floor.release("a", 100), FloorNoticeKind::Idle) == 2, "Floor Release: idle");
    else
      check(count_of(floor.tick(250), FloorNoticeKind::Idle) == 2, "T1 expired: idle");
    (void)floor.request("a", 300);
    bool revoked = false;
    for (std::uint64_t now = 400; now <= 1300; now += 100) {
      floor.media_received("a", now);
      revoked = revoked || count_of(floor.tick(now), FloorNoticeKind::Revoke) > 0;
    }
    // TS 24.380 6.3.4.4.3 p1 1. TS 24.380 6.3.4.4.6 p1 2.
    check(!revoked && floor.state() == FloorState::Taken, "the earlier T2 stopped (no revoke at 1050 ms)");
    check(count_of(floor.tick(1400), FloorNoticeKind::Revoke) == 1, "the new T2 from 400 ms");
  }
  // T20 (Floor Granted) and C20 for a floor granted from the queue.
  const auto queued_grant = [](FloorArbitrator &floor) {
    (void)floor.request("a", 0);
    (void)floor.request("b", 10, 0, true);
    const auto granted = floor.release("a", 20);
    check(count_of(granted, FloorNoticeKind::Granted) == 1 && floor.owner() == std::optional<std::string>{"b"},
          "the queued request granted");
  };
  {
    FloorArbitrator floor({"a", "b", "c"}, short_timers());
    queued_grant(floor);
    // TS 24.380 6.3.4.4.2 p1 2. TS 24.380 6.3.4.4.9 p1 2. TS 24.380 6.3.4.4.9 p1 3.
    check(floor.tick(79).empty() && count_of(floor.tick(80), FloorNoticeKind::Granted) == 1 &&
              count_of(floor.tick(140), FloorNoticeKind::Granted) == 1 && floor.tick(200).empty() &&
              floor.state() == FloorState::Taken,
          "T20 started with C20 1, restarted and C20 incremented: Floor Granted three times in all, 'G: Floor Taken'");
  }
  {
    FloorArbitrator floor({"a", "b", "c"}, short_timers());
    queued_grant(floor);
    floor.media_received("b", 50);
    // TS 24.380 6.3.4.4.5 p1 3.
    check(floor.tick(80).empty() && floor.tick(140).empty(), "the RTP packet stopped T20");
  }
  {
    auto options = short_timers();
    options.idle_retry_ms = 0;
    FloorArbitrator floor({"a", "b", "c"}, options);
    queued_grant(floor);
    (void)floor.release("b", 50);
    // TS 24.380 6.3.4.4.6 p1 3.
    check(floor.tick(80).empty() && floor.tick(140).empty(), "the Floor Release stopped T20");
  }
  {
    auto options = short_timers();
    options.max_grant_transmissions = 10;
    options.idle_retry_ms = 0;
    FloorArbitrator floor({"a", "b", "c"}, options);
    queued_grant(floor);
    check(count_of(floor.tick(200), FloorNoticeKind::Granted) == 1, "T20 still running before T1 expires");
    check(count_of(floor.tick(220), FloorNoticeKind::Idle) == 3, "T1 expired (200 ms after the grant)");
    // TS 24.380 6.3.4.4.3 p1 2.
    check(floor.tick(260).empty() && floor.tick(320).empty(), "T1 expiry stopped T20");
  }
  // A pre-emptive request (the implicit floor request of an upgrade to an emergency call arbitrated with
  // pre-emption level 3, McpttServer::floor_rank) and a Floor Revoke Request against the permitted participant: T1
  // and T20 stopped, 'G: pending Floor Revoke'.
  for (const bool by_revoke_request : {false, true}) {
    FloorArbitrator floor({"a", "b", "c"}, short_timers());
    queued_grant(floor); // b permitted at 20 ms with T20 and T1 running
    const auto revoked = by_revoke_request ? floor.revoke("b", 30, revoke_cause_revoked_by_another_client)
                                           : floor.request("c", 30, 0, false, 3);
    check(count_of(revoked, FloorNoticeKind::Revoke) == 1 &&
              revoked[0].reject_cause == (by_revoke_request ? revoke_cause_revoked_by_another_client : 4),
          "Floor Revoke to the permitted participant");
    // TS 24.380 6.3.4.4.12 p1 4. TS 24.380 6.3.4.4.16 p1 4.
    check(floor.state() == FloorState::PendingRevoke, "'G: pending Floor Revoke'");
    // TS 24.380 6.3.4.4.12 p1 2. TS 24.380 6.3.4.4.16 p1 2.
    check(floor.tick(80).empty(), "T20 stopped: no Floor Granted at 80 ms");
    (void)floor.tick(130); // the Floor Revoke repeated on T8
    // TS 24.380 6.3.4.4.12 p1 1. TS 24.380 6.3.4.4.16 p1 1.
    check(floor.tick(220).empty() && floor.owner() == std::optional<std::string>{"b"},
          "T1 stopped: the floor held past 220 ms, the expiry T1 would have had");
  }
  // 'G: pending Floor Revoke': RTP media restarts T1; the Floor Release stops T1 and T3.
  {
    auto options = short_timers();
    options.revoke_grace_ms = 1000;
    FloorArbitrator floor({"a", "b"}, options);
    (void)floor.request("a", 0);
    (void)floor.revoke("a", 20, revoke_cause_revoked_by_another_client);
    (void)floor.tick(120);
    (void)floor.tick(220);
    floor.media_received("a", 260);
    // TS 24.380 6.3.4.5.3 p1 3.
    check(floor.state() == FloorState::PendingRevoke, "RTP media: 'G: pending Floor Revoke' kept");
    (void)floor.tick(320);
    (void)floor.tick(420);
    // TS 24.380 6.3.4.5.3 p1 1.
    check(floor.owner() == std::optional<std::string>{"a"} && count_of(floor.tick(460), FloorNoticeKind::Idle) == 2,
          "T1 restarted by the RTP packet at 260 ms: the floor idle at 460 ms, before T3 (1020 ms)");
  }
  {
    auto options = short_timers();
    options.idle_retry_ms = 0;
    FloorArbitrator floor({"a", "b"}, options);
    (void)floor.request("a", 0);
    (void)floor.revoke("a", 20, revoke_cause_revoked_by_another_client);
    floor.media_received("a", 30);
    check(count_of(floor.release("a", 40), FloorNoticeKind::Idle) == 2, "the Floor Release: idle");
    // TS 24.380 6.3.4.5.4 p1 2. TS 24.380 6.3.4.5.4 p1 3.
    check(floor.tick(230).empty() && floor.tick(320).empty() && floor.tick(5000).empty(),
          "T1 (230 ms) and T3 (320 ms) stopped");
  }
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.1, 6.3.4.2.2 and 6.3.5.1: one 'general floor control operation' per call, created with the
// call; one 'basic floor control operation towards the floor participant' per participant, initialised once its
// leg is active, before the general state machine tells it the floor state.
void InstancesPerCall() {
  auto call = make_call({alice, bob});
  // TS 24.380 6.3.4.2.2 p2 1.
  McServer::User &user = call.server->users_.at(alice_sip);
  McpttInfo info;
  info.request_uri = group;
  Json profile = {{"members", {alice, bob}}};
  const auto created = call.server->create_group_session(user, info, profile, Json::object(), "", false, false, false);
  check(created->arbitrator && created->arbitrator->state() == FloorState::Idle && !created->arbitrator->owner(),
        "a general state machine created with the call");
  info.request_uri = other_group;
  const auto other = call.server->create_group_session(user, info, profile, Json::object(), "", false, false, false);
  // TS 24.380 6.3.4.1 p15.
  check(other->arbitrator && other->arbitrator.get() != created->arbitrator.get(), "one per call");
  (void)call.floor().request(alice, monotonic_ms());
  check(!created->arbitrator->owner() && !other->arbitrator->owner(), "each call arbitrates its own floor");
  (void)call.floor().release(alice, monotonic_ms());

  // TS 24.380 6.3.4.2.2 p2 2.
  call.leg(bob).active = false;
  call.server->initial_floor_state(call.clients.at(bob).leg, call.session);
  check(received(call, bob).empty(), "the general state machine waits for the participant's basic one");
  call.leg(bob).active = true;
  call.server->initial_floor_state(call.clients.at(bob).leg, call.session);
  check(has(received(call, bob), FloorType::Idle), "then the floor state");
  call.server->initial_floor_state(call.clients.at(alice).leg, call.session);
  (void)received(call, alice);
  // TS 24.380 6.3.5.1 p26.
  const auto before = call.leg(alice).floor_sequence;
  send(call, bob, {FloorType::Release, false, 0, {}});
  check(has(received(call, bob), FloorType::Idle) && received(call, alice).empty() &&
            call.leg(alice).floor_sequence == before && call.leg(bob).floor_sequence == before + 1,
        "each participant's instance answers alone, with its own Message Sequence Number");
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5 with clause 6.3.4: the states of the participants' basic state machines (and of the general
// one) along a call: Floor Idle, a grant, media, requests denied or queued, releases, a Floor Revoke Request, media
// without permission and the end of the floor.
void ParticipantStates() {
  auto options = slow_timers();
  options.idle_retry_ms = 5000;
  auto call = make_call({alice, bob, carol, dave}, {carol}, options, {dave}, {alice, bob});
  start(call);
  // TS 24.380 6.3.5.3.2 p1 2.
  for (const auto &id : {alice, bob, carol, dave})
    check(basic_state(call, id) == "U: not permitted and Floor Idle", "Floor Idle: 'U: not permitted and Floor Idle'");
  // T7 expiry: Floor Idle again.
  tick(call, monotonic_ms() + 5000);
  // TS 24.380 6.3.5.3.10 p1 3.
  check(has(received(call, bob), FloorType::Idle) && basic_state(call, bob) == "U: not permitted and Floor Idle",
        "Floor Idle repeated: the state kept");
  for (const auto &id : {alice, carol, dave}) (void)received(call, id);

  // A Floor Release in 'U: not permitted and Floor Idle': its SSRC names the participant (clause 4.3.3.1).
  auto &bob_leg = call.leg(bob);
  static_cast<McServer &>(*call.server).media_control_packet(bob_leg, Datagram{encode_floor({FloorType::Release, true, call.leg(carol).local.floor_ssrc, {}}),
                                              loopback(call.clients.at(bob).floor->port())});
  check(received(call, bob).empty(), "a Floor Release with another SSRC is not the participant's");
  send(call, bob, {FloorType::Release, true, 0, {}});
  const auto released = received(call, bob);
  // TS 24.380 6.3.5.3.7 p1 4. TS 24.380 6.3.5.3.7 p1 6.
  check(has(released, FloorType::Ack) && has(released, FloorType::Idle) &&
            basic_state(call, bob) == "U: not permitted and Floor Idle",
        "the participant's Floor Release (by its SSRC): Floor Ack and Floor Idle, the state kept");

  // A broadcast group call: a Floor Request of a participant that is not the initiator.
  call.session->broadcast = true;
  call.session->initiator = alice;
  send(call, bob, {FloorType::Request, false, 0, {}});
  const auto receive_only = received(call, bob);
  // TS 24.380 6.3.5.3.4 p1 3.
  check(cause_of(receive_only, FloorType::Deny) == 5 && basic_state(call, bob) == "U: not permitted and Floor Idle",
        "broadcast receiver: Floor Deny #5, the state kept");
  call.session->broadcast = false;

  // The grant.
  send(call, alice, {FloorType::Request, false, 0, {}});
  check(has(received(call, alice), FloorType::Granted), "Floor Granted");
  // TS 24.380 6.3.5.3.5 p1 3. TS 24.380 6.3.5.5.2 p1 1.
  check(basic_state(call, alice) == "U: permitted", "the granted participant: 'U: permitted'");
  // TS 24.380 6.3.5.3.3 p1 3. TS 24.380 6.3.5.4.2 p1 2.
  for (const auto &id : {bob, carol, dave})
    check(has(received(call, id), FloorType::Taken) && basic_state(call, id) == "U: not permitted and Floor Taken",
          "Floor Taken: 'U: not permitted and Floor Taken'");

  // RTP media of the permitted participant.
  talk(call, alice);
  // TS 24.380 6.3.5.5.6 p1 2. TS 24.380 6.3.4.4.5 p1 5.
  check(media_received(call, bob) == 1 && basic_state(call, alice) == "U: permitted" &&
            call.floor().state() == FloorState::Taken,
        "the media forwarded; 'U: permitted' and 'G: Floor Taken' kept");
  // A Floor Request of the permitted participant.
  send(call, alice, {FloorType::Request, false, 0, {}});
  // TS 24.380 6.3.5.5.7 p1 3. TS 24.380 6.3.4.4.8 p1 2.
  check(has(received(call, alice), FloorType::Granted) && basic_state(call, alice) == "U: permitted" &&
            call.floor().state() == FloorState::Taken,
        "Floor Granted again; 'U: permitted' and 'G: Floor Taken' kept");

  // Floor Requests while another participant has the floor.
  send(call, bob, {FloorType::Request, false, 0, {}});
  // TS 24.380 6.3.5.4.4 p3 3.
  check(cause_of(received(call, bob), FloorType::Deny) == 1 && basic_state(call, bob) == "U: not permitted and Floor Taken",
        "no queueing: Floor Deny #1, the state kept");
  send(call, dave, {FloorType::Request, false, 0, {}});
  // TS 24.380 6.3.5.4.4 p4 3.
  check(cause_of(received(call, dave), FloorType::Deny) == 5 &&
            basic_state(call, dave) == "U: not permitted and Floor Taken",
        "receive only: Floor Deny #5, the state kept");
  send(call, bob, {FloorType::Release, true, 0, {}});
  const auto taken_again = received(call, bob);
  // TS 24.380 6.3.5.4.5 p1 3.
  check(has(taken_again, FloorType::Ack) && has(taken_again, FloorType::Taken) &&
            basic_state(call, bob) == "U: not permitted and Floor Taken",
        "Floor Release without queueing: Floor Ack and Floor Taken, the state kept");
  send(call, carol, {FloorType::Request, false, 0, {}});
  check(has(received(call, carol), FloorType::QueuePositionInfo) && call.floor().queued_requests().size() == 1,
        "queueing: the request queued");
  send(call, carol, {FloorType::QueuePositionRequest, false, 0, {}});
  // TS 24.380 6.3.5.4.7 p1 3.
  check(has(received(call, carol), FloorType::QueuePositionInfo) &&
            basic_state(call, carol) == "U: not permitted and Floor Taken",
        "Floor Queue Position Info, the state kept");
  send(call, carol, {FloorType::Release, false, 0, {}});
  // TS 24.380 6.3.5.4.5 p2 6.
  check(has(received(call, carol), FloorType::Taken) && call.floor().queued_requests().empty() &&
            basic_state(call, carol) == "U: not permitted and Floor Taken",
        "Floor Release with queueing: the queued request removed, Floor Taken, the state kept");

  // Queued Floor Requests (Cancel Request of a dispatcher): Cancel Result and Cancel Notification.
  send(call, carol, {FloorType::Request, false, 0, {}});
  (void)received(call, carol);
  send(call, bob, cancel_request());
  // TS 24.380 6.3.5.4.13 p1 2.
  check(has(received(call, bob), FloorType::QueuedFloorRequests) &&
            basic_state(call, bob) == "U: not permitted and Floor Taken",
        "Cancel Result: 'U: not permitted and Floor Taken' kept");
  // TS 24.380 6.3.5.4.13 p2 3.
  check(has(received(call, carol), FloorType::QueuedFloorRequests) && call.floor().queued_requests().empty() &&
            basic_state(call, carol) == "U: not permitted and Floor Taken",
        "Cancel Notification: 'U: not permitted and Floor Taken' kept");
  send(call, alice, cancel_request());
  // TS 24.380 6.3.5.5.12 p1 2.
  check(has(received(call, alice), FloorType::QueuedFloorRequests) && basic_state(call, alice) == "U: permitted",
        "Cancel Result to the permitted participant: 'U: permitted' kept");

  // A Floor Revoke Request of a dispatcher against the permitted participant.
  send(call, carol, {FloorType::Request, false, 0, {}});
  (void)received(call, carol);
  send(call, bob, {FloorType::RevokeRequest, false, 0, {revoke_request_user_field(alice)}});
  // TS 24.380 6.3.5.4.15 p1 2.
  check(call.floor().state() == FloorState::PendingRevoke && basic_state(call, bob) == "U: not permitted and Floor Taken",
        "forwarded to the arbitration logic; the requester's state kept");
  const auto revoke = received(call, alice);
  // TS 24.380 6.3.5.5.5 p1 3. TS 24.380 6.3.5.6.2 p1 2.
  check(cause_of(revoke, FloorType::Revoke) == revoke_cause_revoked_by_another_client &&
            basic_state(call, alice) == "U: pending Floor Revoke",
        "Floor Revoke: 'U: pending Floor Revoke'");
  talk(call, alice);
  // TS 24.380 6.3.5.6.4 p1 2.
  check(media_received(call, bob) == 1 && basic_state(call, alice) == "U: pending Floor Revoke",
        "its RTP media forwarded, 'U: pending Floor Revoke' kept");
  // T3 expiry with a queued request: Floor Granted to it, Floor Taken to the revoked participant.
  tick(call, monotonic_ms() + 30000);
  // TS 24.380 6.3.5.6.7 p1 3.
  check(has(received(call, alice), FloorType::Taken) && basic_state(call, alice) == "U: not permitted and Floor Taken",
        "Floor Taken: 'U: not permitted and Floor Taken'");
  // TS 24.380 6.3.5.4.9 p1 4.
  check(has(received(call, carol), FloorType::Granted) && basic_state(call, carol) == "U: permitted",
        "Floor Granted in 'U: not permitted and Floor Taken': 'U: permitted'");
  for (const auto &id : {bob, dave}) (void)received(call, id);

  // RTP media without the permission, T8 (Floor Revoke).
  talk(call, bob);
  // TS 24.380 6.3.5.4.6 p1 3.
  check(cause_of(received(call, bob), FloorType::Revoke) == 3 && media_received(call, alice) == 0 &&
            basic_state(call, bob) == "U: not permitted but sends media",
        "not forwarded, Floor Revoke #3: 'U: not permitted but sends media'");
  const auto t8 = std::max<std::uint64_t>(call.server->floor_options().revoke_retry_ms, 1);
  const auto revoked_at = call.leg(bob).unpermitted_revoke_ms;
  talk(call, bob);
  call.server->unpermitted_media_tick(*call.session, revoked_at + t8 - 1);
  // TS 24.380 6.3.5.7.2 p1 1.
  check(received(call, bob).empty(), "T8 started: no Floor Revoke before its expiry");
  call.server->unpermitted_media_tick(*call.session, revoked_at + t8);
  check(cause_of(received(call, bob), FloorType::Revoke) == 3, "T8 expired, media still sent: Floor Revoke again");
  talk(call, bob);
  call.leg(bob).unpermitted_media_ms = revoked_at + t8 + 1; // the packet's arrival on the test's clock
  call.server->unpermitted_media_tick(*call.session, revoked_at + 2 * t8 - 1);
  check(received(call, bob).empty(), "not before the restarted T8 expires");
  call.server->unpermitted_media_tick(*call.session, revoked_at + 2 * t8);
  // TS 24.380 6.3.5.7.3 p1 2.
  check(cause_of(received(call, bob), FloorType::Revoke) == 3, "T8 restarted on its expiry");
  send(call, bob, {FloorType::Release, false, 0, {}});
  check(has(received(call, bob), FloorType::Taken) && basic_state(call, bob) == "U: not permitted and Floor Taken",
        "Floor Release: back to 'U: not permitted and Floor Taken'");

  // The permitted participant releases: Floor Idle to all.
  send(call, carol, {FloorType::Release, false, 0, {}});
  // TS 24.380 6.3.5.4.3 p1 4.
  check(has(received(call, bob), FloorType::Idle) && basic_state(call, bob) == "U: not permitted and Floor Idle",
        "Floor Idle in 'U: not permitted and Floor Taken': 'U: not permitted and Floor Idle'");
  for (const auto &id : {alice, carol, dave}) (void)received(call, id);

  // RTP media while the floor is idle, of a participant that did not release it: no procedure in clause 6.3.5.3.
  talk(call, dave);
  // TS 24.380 6.3.5.1 p29 2.
  check(received(call, dave).empty() && media_received(call, alice) == 0 &&
            basic_state(call, dave) == "U: not permitted and Floor Idle",
        "media of a participant never granted, the floor idle: discarded, no Floor Revoke");

  // RTP media after the participant's own Floor Release.
  send(call, alice, {FloorType::Request, false, 0, {}});
  send(call, alice, {FloorType::Release, false, 0, {}});
  (void)received(call, alice);
  talk(call, alice);
  // TS 24.380 6.3.5.3.8 p1 3.
  check(cause_of(received(call, alice), FloorType::Revoke) == 3 && basic_state(call, alice) == "U: not permitted but sends media",
        "media after its Floor Release: Floor Revoke #3, 'U: not permitted but sends media'");
  send(call, alice, {FloorType::Release, false, 0, {}});
  for (const auto &id : {alice, bob, carol, dave}) (void)received(call, id);
  talk(call, alice);
  check(received(call, alice).empty() && basic_state(call, alice) == "U: not permitted and Floor Idle",
        "media after the Floor Release in 'U: not permitted but sends media': no Floor Revoke");

  // T2 expiry, then T3 expiry with no queued request: Floor Idle.
  send(call, bob, {FloorType::Request, false, 0, {}});
  talk(call, bob);
  const auto talking = monotonic_ms();
  call.floor().media_received(bob, talking + 110000); // still talking 110 s later (T1 restarted)
  tick(call, talking + 120000);
  check(cause_of(received(call, bob), FloorType::Revoke) == 2 && basic_state(call, bob) == "U: pending Floor Revoke",
        "T2 expired: Floor Revoke #2");
  tick(call, talking + 120000 + 30000);
  // TS 24.380 6.3.5.6.6 p1 3.
  check(has(received(call, bob), FloorType::Idle) && basic_state(call, bob) == "U: not permitted and Floor Idle",
        "Floor Idle in 'U: pending Floor Revoke': 'U: not permitted and Floor Idle'");
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5.5.9 (G-bit '0') with clause 6.3.4.4.3: T1 (End of RTP media) expires with a queued request:
// the permitted participant, sent no Floor Revoke, gets Floor Taken.
void PermittedGetsFloorTaken() {
  auto call = make_call({alice, bob}, {bob});
  start(call);
  send(call, alice, {FloorType::Request, false, 0, {}});
  send(call, bob, {FloorType::Request, false, 0, {}});
  check(basic_state(call, alice) == "U: permitted" && call.floor().queued_requests().size() == 1, "alice talks, bob queued");
  (void)received(call, alice);
  tick(call, monotonic_ms() + 60000);
  const auto taken = received(call, alice);
  // TS 24.380 6.3.5.5.9 p2 2.
  check(has(taken, FloorType::Taken) && !has(taken, FloorType::Revoke) &&
            basic_state(call, alice) == "U: not permitted and Floor Taken",
        "Floor Taken in 'U: permitted': 'U: not permitted and Floor Taken'");
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.6: the dual floor call: alice talks, carol (emergency, pre-emptive) overrides without revoke;
// bob listens to both, dave (when named) only to the overriding participant. The server's local policy allows it.
bool dual_bit(const std::vector<FloorPacket> &packets, FloorType type) {
  for (const auto &packet : packets)
    if (packet.type == type)
      if (const auto *field = find_floor_field(packet, FloorFieldId::FloorIndicator))
        return (read_floor_indicator(*field) & 0x0200) != 0;
  return false;
}
Call dual_call(const FloorArbitratorOptions &options, bool dave_overriding_only = false) {
  auto call = make_call({alice, bob, carol, dave}, {}, options);
  call.server->cfg_["mcptt"]["dual_floor"] =
      dave_overriding_only ? Json{{"overriding_only", Json::array({dave})}} : Json(true);
  start(call);
  send(call, alice, {FloorType::Request, false, 0, {}});
  talk(call, alice);
  for (const auto &id : {alice, bob, carol, dave}) (void)received(call, id), (void)media_received(call, id);
  auto &priority = call.server->priorities_[group];
  priority.emergency = true;
  priority.emergency_users.insert(carol);
  send(call, carol, {FloorType::Request, false, 0, {}});
  return call;
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.4.7 step 3, 6.3.6.2.2 and 6.3.6.3.2: the dual floor is created, Floor Granted with the
// G-bit and a new SSRC to the overriding participant, Floor Taken with the G-bit to the others, Floor Idle first to
// those listening only to the overriding participant; the overridden participant keeps its floor.
void DualFloorStart() {
  // req 24.380:6.3.5.4.10/p1/3.
  // req 24.380:6.3.5.4.10/p1/4.
  // req 24.380:6.3.5.4.3/p1/3.
  // req 24.380:6.3.5.5.4/p1/3.
  // req 24.380:6.3.5.5.8/p1/3.
  // req 24.380:6.3.5.5.9/p1/2.
  // req 24.380:6.3.6.1/p2
  // req 24.380:6.3.6.1/p5
  // req 24.380:6.3.6.1/p7/1.
  // req 24.380:6.3.6.1/p7/2.
  // req 24.380:6.3.6.1/p7/3.
  // req 24.380:6.3.6.2.1/p1
  // req 24.380:6.3.6.2.2/p1/2.
  // req 24.380:6.3.6.2.2/p1/3.
  // req 24.380:6.3.6.3.2/p1/2.
  // req 24.380:6.3.6.3.2/p1/4.
  // req 24.380:6.3.6.3.2/p1/5.
  // req 24.380:6.3.6.3.5/p1/1.
  // req 24.380:6.3.6.3.5/p1/2.
  // req 24.380:6.3.6.3.5/p1/4.
  // req 24.380:6.3.6.3.6/p1/2.
  // req 24.380:6.3.6.3.6/p1/3.
  // req 24.380:6.3.6.3.6/p1/4.
  // req 24.380:6.3.6.3.6/p1/5.
  // req 24.380:6.3.6.3.6/p1/5.#2
  // req 24.380:6.3.6.3.6/p1/6.#2
  // req 24.380:6.3.6.3.6/p1/7.#2
  // req 24.380:6.3.6.3.6/p1/9.
  // req 24.380:6.3.6.3.7/p1/1.#2
  // req 24.380:6.3.6.3.7/p1/2.
  auto call = dual_call(slow_timers(), true);
  const auto granted = received(call, carol);
  check(has(granted, FloorType::Granted) && dual_bit(granted, FloorType::Granted) && call.leg(carol).dual_overriding &&
            call.session->dual && call.session->dual->participant == carol,
        "Floor Granted with the G-bit, 'D: Floor Taken'");
  check(call.leg(carol).audio_ssrc != call.leg(alice).audio_ssrc, "a new SSRC for the overriding participant");
  const auto overridden = received(call, alice);
  check(has(overridden, FloorType::Taken) && dual_bit(overridden, FloorType::Taken) && !has(overridden, FloorType::Revoke) &&
            call.leg(alice).dual_overridden && basic_state(call, alice) == "U: permitted",
        "Floor Taken with the G-bit to the overridden participant, 'U: permitted' kept");
  const auto both = received(call, bob);
  check(has(both, FloorType::Taken) && dual_bit(both, FloorType::Taken) && !has(both, FloorType::Idle) &&
            call.leg(bob).dual_two_sources,
        "Floor Taken with the G-bit to a listener of both");
  const auto only = received(call, dave);
  check(has(only, FloorType::Idle) && has(only, FloorType::Taken), "Floor Idle then Floor Taken to an overriding-only listener");
  check(call.floor().owner() == alice && call.floor().state() == FloorState::Taken, "the general floor stays alice's");

  // TS 24.380 clause 6.3.6.3.5 and clause 6.3.5.5.8: the media of both is forwarded under the listening policy.
  talk(call, carol);
  check(media_received(call, bob) == 1 && media_received(call, alice) == 1 && media_received(call, dave) == 1,
        "the overriding participant's media reaches the listeners and the overridden participant");
  check(call.session->dual->first_media_ms.has_value(), "T12 started by the first RTP packet");
  talk(call, alice);
  check(media_received(call, bob) == 1 && media_received(call, carol) == 1 && media_received(call, dave) == 0,
        "the overridden participant's media reaches all but the overriding-only listeners");

  // TS 24.380 clause 6.3.6.3.7: a Floor Request of the overriding participant is granted again.
  send(call, carol, {FloorType::Request, false, 0, {}});
  const auto again = received(call, carol);
  check(has(again, FloorType::Granted) && dual_bit(again, FloorType::Granted) && call.session->dual,
        "Floor Granted again, 'D: Floor Taken' kept");

  // TS 24.380 clause 6.3.6.3.6: the overriding participant's Floor Release ends the dual floor.
  send(call, carol, {FloorType::Release, true, 0, {}});
  check(!call.session->dual && !call.leg(carol).dual_overriding, "'Start-stop', the indication removed");
  const auto ended = received(call, alice);
  check(has(ended, FloorType::Idle) && dual_bit(ended, FloorType::Idle) && !call.leg(alice).dual_overridden &&
            basic_state(call, alice) == "U: permitted",
        "Floor Idle with the G-bit to the overridden participant, 'U: permitted' kept");
  const auto to_carol = received(call, carol);
  check(has(to_carol, FloorType::Ack), "Floor Ack for the Floor Release that asked for one");
  check(has(to_carol, FloorType::Taken) && basic_state(call, carol) == "U: not permitted and Floor Taken",
        "Floor Taken naming the permitted participant to the overriding one");
  check(has(received(call, dave), FloorType::Taken), "Floor Taken naming the permitted participant to an overriding-only listener");
  const auto to_bob = received(call, bob);
  check(has(to_bob, FloorType::Idle) && dual_bit(to_bob, FloorType::Idle) && !call.leg(bob).dual_two_sources,
        "Floor Idle with the G-bit to a listener of both");
  talk(call, carol);
  check(media_received(call, bob) == 0, "the overriding participant's media no longer forwarded");
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.6.3.3 (T11 expiry) and 6.3.6.3.4 (T12 expiry) with clause 6.3.5.6.5 step 2.
void DualFloorT11() {
  // req 24.380:6.3.6.3.3/p1/1.
  // req 24.380:6.3.6.3.3/p1/2.
  // req 24.380:6.3.6.3.3/p1/3.
  // req 24.380:6.3.6.3.3/p1/4.#2
  // req 24.380:6.3.6.3.3/p1/5.#2
  // req 24.380:6.3.6.3.3/p1/7.
  {
    auto options = slow_timers();
    options.dual_media_idle_ms = 100;
    auto call = dual_call(options, true);
    for (const auto &id : {alice, bob, carol, dave}) (void)received(call, id);
    static_cast<McServer &>(*call.server).service_session_tick(call.session, monotonic_ms() + 150);
    const auto to_alice = received(call, alice), to_dave = received(call, dave);
    check(!call.session->dual && has(to_alice, FloorType::Idle) && dual_bit(to_alice, FloorType::Idle) &&
              has(received(call, carol), FloorType::Taken),
          "T11 expiry: Floor Idle with the G-bit, Floor Taken to the overriding participant");
    check(has(to_dave, FloorType::Idle) && has(to_dave, FloorType::Taken) && basic_state(call, alice) == "U: permitted",
          "an overriding-only listener told the permitted participant, the general floor kept");
  }
}

void DualFloorT12() {
  // req 24.380:6.3.5.6.5/p1/2.
  // req 24.380:6.3.5.6.5/p1/2.#2
  // req 24.380:6.3.6.3.4/p1/1.
  // req 24.380:6.3.6.3.4/p1/2.
  // req 24.380:6.3.6.3.4/p1/3.
  // req 24.380:6.3.6.3.4/p1/3.#2
  // req 24.380:6.3.6.3.4/p1/4.
  // req 24.380:6.3.6.3.4/p1/5.
  // req 24.380:6.3.6.3.4/p1/5.#2
  // req 24.380:6.3.6.3.4/p1/7.
  // req 24.380:6.3.6.3.4/p1/8.
  {
    auto options = slow_timers();
    options.dual_max_talk_ms = 100;
    auto call = dual_call(options, true);
    for (const auto &id : {alice, bob, carol, dave}) (void)received(call, id);
    talk(call, carol);
    static_cast<McServer &>(*call.server).service_session_tick(call.session, monotonic_ms() + 150);
    const auto revoke = received(call, carol);
    check(!call.session->dual && cause_of(revoke, FloorType::Revoke) == 2 && dual_bit(revoke, FloorType::Revoke) &&
              call.leg(carol).dual_revoked,
          "T12 expiry: Floor Revoke #2 with the G-bit");
    check(has(received(call, alice), FloorType::Taken) == false, "the overridden participant keeps its floor");
    check(has(received(call, dave), FloorType::Taken), "Floor Taken to an overriding-only listener");
    send(call, carol, {FloorType::Release, false, 0, {}});
    check(has(received(call, carol), FloorType::Taken) && !call.leg(carol).dual_revoked && call.floor().owner() == alice,
          "Floor Release in 'U: pending Floor Revoke': Floor Taken naming the permitted participant");
  }
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.3.2 with clause 6.3.6.3.9: the overridden participant releases: the overriding one keeps
// talking with the general floor; a second pre-emptive request is arbitrated as before (one dual floor per call).
void DualFloorTakeover() {
  // req 24.380:6.3.4.3.2/p2/1.
  // req 24.380:6.3.4.3.2/p2/2.#2
  // req 24.380:6.3.4.3.2/p2/3.#2
  // req 24.380:6.3.4.3.2/p2/5.
  // req 24.380:6.3.6.3.9/p1/1.
  // req 24.380:6.3.6.3.9/p1/2.
  // req 24.380:6.3.6.3.9/p1/4.
  auto call = dual_call(slow_timers());
  talk(call, carol);
  for (const auto &id : {alice, bob, carol, dave}) (void)received(call, id), (void)media_received(call, id);
  send(call, alice, {FloorType::Release, false, 0, {}});
  check(call.floor().owner() == carol && !call.session->dual && basic_state(call, carol) == "U: permitted",
        "'G: Floor Taken' for the overriding participant, 'Start-stop'");
  check(has(received(call, alice), FloorType::Taken) && !call.leg(alice).dual_overridden,
        "Floor Taken naming the overriding participant to the overridden one");
  check(has(received(call, bob), FloorType::Idle), "Floor Idle to a listener of both");
  talk(call, carol);
  check(media_received(call, bob) == 1, "the overriding participant's media forwarded as the permitted one's");
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.6.3.8: the overriding participant disconnects: Floor Idle with the G-bit to those receiving
// its media, the dual floor released ('Start-stop'); clauses 6.3.6.4.2 and 6.3.6.5.2: the call released during a dual
// floor: no RTP media to the participants, the instance released with the call.
void DualFloorLeft() {
  // req 24.380:6.3.6.3.8/p1/1.
  // req 24.380:6.3.6.3.8/p1/2.
  // req 24.380:6.3.6.3.8/p1/2.#2
  // req 24.380:6.3.6.3.8/p1/3.
  // req 24.380:6.3.6.3.8/p1/4.
  // req 24.380:6.3.6.4.2/p2/1.
  // req 24.380:6.3.6.4.2/p2/2.
  // req 24.380:6.3.6.5.2/p1/1.
  // req 24.380:6.3.6.5.2/p1/2.
  auto call = dual_call(slow_timers());
  auto &server = *call.server;
  const auto bye = [&](const std::string &id) {
    try {
      server.bye(call.leg(id).dialog);
    } catch (const std::exception &) {
    }
  };
  talk(call, carol);
  for (const auto &id : {alice, bob, carol, dave}) (void)received(call, id), (void)media_received(call, id);
  bye(carol);
  talk(call, carol);
  check(media_received(call, bob) == 0, "the overriding participant's media no longer distributed");
  static_cast<McServer &>(server).service_session_tick(call.session, monotonic_ms());
  const auto to_alice = received(call, alice), to_bob = received(call, bob);
  check(!call.session->dual && has(to_alice, FloorType::Idle) && dual_bit(to_alice, FloorType::Idle) &&
            has(to_bob, FloorType::Idle) && dual_bit(to_bob, FloorType::Idle) && !has(to_bob, FloorType::Taken),
        "Floor Idle with the G-bit, 'Start-stop'");
  check(basic_state(call, alice) == "U: permitted", "the overridden participant keeps its floor");

  // A new dual floor, then the call's release.
  auto &priority = server.priorities_[group];
  priority.emergency_users.insert(dave);
  send(call, dave, {FloorType::Request, false, 0, {}});
  check(call.session->dual && call.session->dual->participant == dave, "dave overrides alice without revoke");
  for (const auto &id : {alice, bob, dave}) bye(id);
  talk(call, dave);
  talk(call, alice);
  check(media_received(call, bob) == 0 && media_received(call, alice) == 0,
        "MCPTT call release step 1: no RTP media to the participants");
  for (const auto &id : {alice, bob, carol, dave}) server.leg_disconnected(call.clients.at(id).leg, call.session, 200, true);
  run_tasks(server);
  static_cast<McServer &>(server).service_session_tick(call.session, monotonic_ms());
  check(!call.session->dual, "MCPTT call release step 2: the dual floor instance released");
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.5.3.9 and 6.3.5.4.8 ("R: Implicit floor request" of an upgrade to an emergency group call)
// with clauses 6.3.4.3.6 and 6.3.4.4.12.
void UpgradeAlone() {
  // Alone in the call, nobody sending media: Floor Deny #3 from the arbitration logic.
  {
    auto call = make_call({alice, bob});
    call.server->legs_.erase(call.leg(bob).dialog);
    call.session->dialogs.erase(call.leg(bob).dialog);
    call.server->initial_floor_state(call.clients.at(alice).leg, call.session);
    (void)received(call, alice);
    call.leg(alice).implicit_floor = true;
    static_cast<McServer &>(*call.server).upgrade_floor_request(call.clients.at(alice).leg, call.session);
    // TS 24.380 6.3.5.3.9 p1 2. TS 24.380 6.3.5.3.6 p1 3.
    check(cause_of(received(call, alice), FloorType::Deny) == 3 &&
              basic_state(call, alice) == "U: not permitted and Floor Idle",
          "Floor Deny #3 forwarded, 'U: not permitted and Floor Idle' kept");
  }
}

void UpgradeWhileTaken() {
  // Another participant talks: its floor is revoked with cause #4, the upgraded participant's request queued first.
  {
    auto call = make_call({alice, bob, carol}, {bob});
    start(call);
    send(call, alice, {FloorType::Request, false, 0, {}});
    (void)received(call, alice);
    (void)received(call, bob);
    auto &priority = call.server->priorities_[group];
    priority.emergency = true;
    priority.emergency_users.insert(bob);
    call.leg(bob).implicit_floor = true;
    static_cast<McServer &>(*call.server).upgrade_floor_request(call.clients.at(bob).leg, call.session);
    check(cause_of(received(call, alice), FloorType::Revoke) == 4 && call.floor().state() == FloorState::PendingRevoke,
          "Floor Revoke #4 to the talker, 'G: pending Floor Revoke'");
    // TS 24.380 6.3.5.4.8 p1 2.
    check(has(received(call, bob), FloorType::QueuePositionInfo) &&
              call.floor().queued_requests().front().participant == bob &&
              basic_state(call, bob) == "U: not permitted and Floor Taken",
          "the request queued first, 'U: not permitted and Floor Taken' kept");
  }
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5.5.5 step 2: a Floor Revoke towards a non-controlling function's leg carries the Track Info
// of the client it is for, which the leg stored from that client's Floor Request.
void RevokeTrackInfoStored() {
  const std::string link_user = other_group;
  auto call = make_call({alice});
  call.session->members.push_back(link_user);
  call.session->arbitrator = call.server->make_media_control(call.session->members, slow_timers());
  auto &link = join(call, link_user, false, 7);
  link.leg->function_link = true;
  const TrackInfo track{0, "unknown", {0x11223344}};
  call.clients.at(link_user).leg->local.floor_priority.reset();
  send(call, link_user, {FloorType::Request, false, 0, {track_info_field(track), user_id_field(dave)}});
  check(has(received(call, link_user), FloorType::Granted) && call.floor().owner() == link_user, "granted");
  call.server->notices(*call.session,
                       call.floor().revoke(link_user, monotonic_ms(), revoke_cause_revoked_by_another_client));
  const auto revoke = received(call, link_user);
  const auto found = std::ranges::find_if(revoke, [](const auto &packet) { return packet.type == FloorType::Revoke; });
  const auto *field = found == revoke.end() ? nullptr : find_floor_field(*found, FloorFieldId::TrackInfo);
  // TS 24.380 6.3.5.5.5 p1 2.
  check(field && read_track_info(*field) == track && call.leg(link_user).link_track == track,
        "the Track Info stored with the leg goes with the Floor Revoke");
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.2.2 step 4 with clauses 6.3.4.8 and 6.3.5.10: a call on a temporary group formed by the GMS
// is a temporary group session: the general state machine enters 'G: Initialising', each participant 'U: not
// permitted and initiating', until the final responses are in (floor_initialising_check); then Floor Idle.
void TemporaryGroupInitialising() {
  auto call = make_call({alice, bob});
  auto &server = *call.server;
  McServer::RegroupState regroup;
  regroup.temporary = regroup.controlling = true;
  server.regroups_[group] = regroup;
  McpttInfo info;
  info.request_uri = group;
  const auto session = server.create_group_session(server.users_.at(alice_sip), info, {{"members", {alice, bob}}},
                                                   Json::object(), "", false, false, false);
  // TS 24.380 6.3.4.2.2 p2 4.
  check(session->arbitrator->state() == FloorState::Initialising && session->floor_initialising,
        "a temporary group session: 'G: Initialising'");
  server.regroups_.erase(group);
  // The call's legs move to it, the initiator's not yet active.
  call.session->dialogs.clear();
  for (auto &[id, client] : call.clients) {
    client.leg->session = session;
    session->dialogs.insert(client.leg->dialog);
  }
  server.sessions_[group] = call.session = session;
  call.leg(alice).origin = true;
  call.leg(alice).active = false;
  server.initial_floor_state(call.clients.at(bob).leg, session);
  // TS 24.380 6.3.5.2.2 p4 2. TS 24.380 6.3.5.10.2 p1 1.
  check(received(call, bob).empty() && basic_state(call, bob) == "U: not permitted and initiating",
        "the invited participant: 'U: not permitted and initiating', told nothing");
  call.leg(alice).active = true;
  check(basic_state(call, alice) == "U: not permitted and initiating", "the initiator too");
  server.initial_floor_state(call.clients.at(alice).leg, session);
  // TS 24.380 6.3.5.10.4 p1 3.
  for (const auto &id : {alice, bob})
    check(has(received(call, id), FloorType::Idle) && basic_state(call, id) == "U: not permitted and Floor Idle",
          "'G: Initialising' left without a request: Floor Idle, 'U: not permitted and Floor Idle'");
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.3.5, 6.3.4.6.2, 6.3.5.8.2 and 6.3.5.9.2: the release of a participant and of the call.
// The SIP engine is not started, so the BYE itself cannot go out: what counts is that the server decided it
// (bye() records the dialog, releasing_here) before sending it.
void CallRelease() {
  auto call = make_call({alice, bob, carol});
  start(call);
  auto &server = *call.server;
  const auto bye = [&](const std::string &id) {
    try {
      server.bye(call.leg(id).dialog);
    } catch (const std::exception &) {
    }
  };
  // A participant leaves: call release step 1 towards it ('Releasing'), then step 2 ('Start-stop').
  send(call, alice, {FloorType::Request, false, 0, {}});
  (void)received(call, carol);
  bye(carol);
  // TS 24.380 6.3.5.8.2 p1 6.
  check(basic_state(call, carol) == "Releasing", "MCPTT call release step 1: 'Releasing'");
  talk(call, alice);
  check(media_received(call, bob) == 1 && media_received(call, carol) == 0, "no RTP media to it any more");
  auto carol_leg = call.clients.at(carol).leg;
  server.leg_disconnected(carol_leg, call.session, 200, true);
  run_tasks(server);
  // TS 24.380 6.3.5.9.2 p1 2.
  check(basic_state(call, *carol_leg) == "Start-stop" && !carol_leg->floor && !carol_leg->audio,
        "MCPTT call release step 2: 'Start-stop', its resources released");
  server.ended_here_.erase(carol_leg->dialog);

  // T4 (Inactivity) expires in 'G: Floor Idle': the application and signalling plane releases the call.
  send(call, alice, {FloorType::Release, false, 0, {}});
  check(call.floor().state() == FloorState::Idle, "'G: Floor Idle'");
  const auto inactivity = call.session->policy.value("inactivity_timeout_ms", 60000u);
  try {
    server.supervise_call_timers(group, call.session, call.session->last_media + inactivity);
  } catch (const std::exception &) {
  }
  const auto first = server.session_legs(*call.session).front()->user;
  // TS 24.380 6.3.4.3.5 p1 2.
  check(basic_state(call, first) == "Releasing", "T4 expired: the call release started");
  for (const auto &id : {alice, bob}) bye(id);
  send(call, alice, {FloorType::Request, false, 0, {}});
  talk(call, alice);
  // TS 24.380 6.3.4.6.2 p2 2.
  check(basic_state(call, alice) == "Releasing" && basic_state(call, bob) == "Releasing" &&
            media_received(call, bob) == 0,
        "MCPTT call release step 1 of the call: 'Releasing', no RTP media to the participants");
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.5.2.3 (merge) and 10.1.1.5.2.4 (split) with TS 24.380 clauses 6.3.4.6.3, 6.3.5.8.3,
// 6.5.2.3, 6.5.4.16, 6.5.5.3.11 and 6.5.5.4.8: the group's call joins a temporary group session as a constituent
// group (the controlling function of the temporary group invites this server's non-controlling function), and goes
// on alone when the controlling function leaves.
void merge_and_split(bool talking) {
  {
    auto call = make_call({alice, bob});
    start(call);
    auto &server = *call.server;
    if (talking) {
      send(call, alice, {FloorType::Request, false, 0, {}});
      for (const auto &id : {alice, bob}) (void)received(call, id);
    }
    // The controlling function of the temporary group: a peer whose media are on the loopback address.
    UdpSocket controlling("127.0.0.1", 0), controlling_media("127.0.0.1", 0);
    McServer::Peer peer;
    peer.host = peer.media_host = "127.0.0.1";
    peer.route = "sip:127.0.0.1:5070;transport=tcp";
    peer.service_uri = "sip:temporary-cf@mcx.test";
    peer.controlling = true;
    server.peers_["temporary-cf"] = peer;
    auto invite = request_from("sip:temporary-cf@mcx.test");
    invite.dialog_id = "link-dialog";
    invite.headers.push_back({"Accept-Contact", server.feature_accept()});
    invite.headers.push_back({"Accept-Contact", server.icsi_accept()});
    invite.headers.push_back({"Contact", "<sip:temporary-session@mcx.test>"});
    MediaDescription offer;
    offer.control = MediaControl::floor;
    offer.address = offer.floor_address = "127.0.0.1";
    offer.audio_port = controlling_media.port();
    offer.floor_port = controlling.port();
    offer.floor_ssrc = 0x7777;
    invite.remote_media = offer;
    McpttInfo info;
    info.request_uri = group;
    info.calling_group = "sip:temporary@mcx.test";
    info.calling_user = carol;
    const auto answer = server.non_controlling_invite(invite, "temporary-cf", info);
    check(answer.status_code == 200 && call.session->non_controlling && call.session->nc_merged, "merged: 200 (OK)");
    auto link = server.legs_.at("link-dialog");
    link->active = true;
    auto &relay = *call.session->non_controlling;
    // TS 24.380 6.3.5.8.3 p1 1.
    check(relay.state(alice) == (talking ? NonControllingRelay::State::HasPermission
                                         : NonControllingRelay::State::NoPermission) &&
              relay.state(bob) == NonControllingRelay::State::NoPermission,
          "a floor participant interface for each participant, the talker's with the permission");
    send(call, bob, {FloorType::Request, false, 0, {}});
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    bool upstream = false;
    while (const auto datagram = controlling.receive())
      upstream = upstream || decode_floor(datagram->bytes).type == FloorType::Request;
    // TS 24.380 6.3.4.6.3 p1 2. TS 24.380 6.3.5.8.3 p1 3.
    check(upstream && received(call, bob).empty() && !call.floor().owner(),
          "the call's general and basic state machines ended: the Floor Request goes to the controlling function");

    // The split: the controlling function's BYE.
    server.leg_disconnected(link, call.session, 200, false);
    run_tasks(server);
    // TS 24.380 6.5.4.15 p1 1. TS 24.380 6.5.5.3.11 p1 3. TS 24.380 6.5.5.4.8 p1 3.
    check(!call.session->non_controlling && !link->floor && !link->audio && !server.legs_.contains("link-dialog"),
          "the temporary group session released: the floor control server interface and its participant interfaces "
          "end, with the link's resources");
    if (talking) {
      // TS 24.380 6.5.5.4.8 p1 4.
      check(basic_state(call, alice) == "U: permitted", "the talker: 'U: permitted'");
      // TS 24.380 6.5.5.3.11 p1 5.
      check(basic_state(call, bob) == "U: not permitted and Floor Taken", "the other: 'U: not permitted and Floor Taken'");
    } else {
      // TS 24.380 6.5.5.3.11 p1 4.
      check(has(received(call, bob), FloorType::Idle) && basic_state(call, bob) == "U: not permitted and Floor Idle",
            "nobody talks: Floor Idle, 'U: not permitted and Floor Idle'");
    }
  }
}
void MergeAndSplitTalking() { merge_and_split(true); }
void MergeAndSplitIdle() { merge_and_split(false); }

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.5.6.2 (MCPTT call release step 2 at the non-controlling function): the client's floor
// participant interface ends ('Start-stop').
void ParticipantInterfaceReleased() {
  auto call = make_call({alice, bob, carol});
  call.session->non_controlling = call.server->make_non_controlling();
  call.session->nc_temporary = "sip:temporary@mcx.test";
  for (const auto &id : {alice, bob}) call.session->non_controlling->add(id, false);
  auto bob_leg = call.clients.at(bob).leg;
  call.server->leg_disconnected(bob_leg, call.session, 200, false);
  run_tasks(*call.server);
  // TS 24.380 6.5.5.6.2 p1 2.
  check(!call.session->non_controlling->state(bob) && call.session->non_controlling->state(alice),
        "the leaving client's participant interface ended, the others kept");
}

//------------------------------------------------------------------------------
// TS 24.380 6.5.5.5.3 p1 6.: the MCPTT call release step 1 at the non-controlling function's floor participant
// interface: the BYE decided for a client enters 'P: Releasing', its floor control messages are ignored (step 3).
// (MP-UNIT-3, fixed 2026-12-20.)
void ParticipantReleasingState() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip, {group});
  serve_user(*server, bob, bob_sip, {group});
  auto session = std::make_shared<McServer::Session>();
  session->group = group;
  session->uri = "sip:mcptt@mcx.test;mcptt-session=gap";
  session->members = {alice, bob};
  session->policy = Json::object();
  session->arbitrator = server->make_media_control(session->members, server->floor_options());
  session->non_controlling = server->make_non_controlling();
  session->nc_temporary = "sip:temporary@mcx.test";
  server->sessions_[group] = session;
  for (const auto &id : {alice, bob}) {
    auto leg = std::make_shared<McServer::Leg>();
    leg->dialog = "leg-" + id;
    leg->user = id;
    leg->session = session;
    leg->active = true;
    server->add_leg(leg);
    session->non_controlling->add(id, false);
  }
  // Release step 1 towards bob: this server decides its BYE (the SIP engine is not started, so it cannot go out).
  try {
    server->bye("leg-" + bob);
  } catch (const std::exception &) {
  }
  check(server->releasing_here(*server->legs_.at("leg-" + bob)), "the BYE decided");
  auto &relay = static_cast<NonControllingFloor &>(*session->non_controlling);
  // TS 24.380 clause 6.5.5.5.3 step 6 (and steps 1 and 3: nothing to or from the client any more).
  check(relay.state(bob) == NonControllingRelay::State::Releasing,
        "TS 24.380 6.5.5.5.3 p1 6.: the floor participant interface enters 'P: Releasing'");
  check(relay.from_client(bob, {FloorType::Request, false, 0, {}}).upstream.empty(),
        "its floor control messages are ignored");
}

} // namespace

int main() {
  return run_tests("floor_control", {
                                        {"ArbitratorTimers", ArbitratorTimers},
                                        {"ParticipantReleasingState", ParticipantReleasingState},
                                        {"DualFloorStart", DualFloorStart},
                                        {"DualFloorT11", DualFloorT11},
                                        {"DualFloorT12", DualFloorT12},
                                        {"DualFloorTakeover", DualFloorTakeover},
                                        {"DualFloorLeft", DualFloorLeft},
                                        {"InstancesPerCall", InstancesPerCall},
                                        {"ParticipantStates", ParticipantStates},
                                        {"PermittedGetsFloorTaken", PermittedGetsFloorTaken},
                                        {"UpgradeAlone", UpgradeAlone},
                                        {"UpgradeWhileTaken", UpgradeWhileTaken},
                                        {"RevokeTrackInfoStored", RevokeTrackInfoStored},
                                        {"TemporaryGroupInitialising", TemporaryGroupInitialising},
                                        {"CallRelease", CallRelease},
                                        {"MergeAndSplitTalking", MergeAndSplitTalking},
                                        {"MergeAndSplitIdle", MergeAndSplitIdle},
                                        {"ParticipantInterfaceReleased", ParticipantInterfaceReleased},
                                    });
}
