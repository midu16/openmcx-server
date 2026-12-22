//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// MCVideo transmission control server: the transmission control messages it sends and receives, and the check of
// those the participating function relays (member functions of McvideoServer).
//
// Specifications: TS 24.581 V19.2.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19),
// TS 23.281 V19.10.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19).

#include "mcvideo_server.hpp"

#include "../server/implicit_floor.hpp"

#include <algorithm>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.581 clauses 9.2.5 to 9.2.10 and 9.2.30: send an arbitration notice to a participant as its transmission
// control message. The arbitration is that of the floor arbitrator behind MediaPlaneController; its notices
// become the MCV1 messages of those clauses. Messages are sent without acknowledgement; in a group with
// protect_floor they are SRTCP under the user's CSK with the MCVideo CS-ID 8 (TS 24.281 clause 4.7.1,
// TS 33.180 clause 9.4).
void McvideoServer::send_transmission_notice(Leg &leg, const FloorNotice &notice) {
  using namespace mcx::transmission;
  if (!leg.remote) return; // no SDP answer yet: no transmission control channel (send_notice checks it too)
  Packet packet;
  packet.ssrc = leg.remote->floor_ssrc;
  switch (notice.kind) {
  case FloorNoticeKind::Granted:
    end_notify(leg);
    if (!leg.floor_granted) {
      // SSRCs for the granted user's audio and video, unique in this server: those the answer to an implicit
      // Transmission Request returned in "mc_audio_ssrc" and "mc_video_ssrc" (TS 24.581 clauses 14.3.7 and 14.3.8,
      // the participant uses them, clause 14.4) unless another leg has taken them since, else new ones. TS 24.281 clause
      // 6.3.4.1.3 step 3a: so does the transmitter a non-controlling function reported, with the SSRC of its
      // transmission request (one <ssrc>, annex F.5: taken as the audio SSRC, implicit_audio_ssrc).
      const auto fresh = [this, &leg](std::uint32_t candidate) {
        bool collision;
        do {
          if (!candidate) candidate = random_ssrc();
          collision = false;
          for (const auto &[id, other] : legs_)
            if (other.get() != &leg && (other->audio_ssrc == candidate || other->video_ssrc == candidate))
              collision = true;
          if (collision) candidate = 0;
        } while (collision);
        return candidate;
      };
      leg.audio_ssrc = fresh(std::exchange(leg.implicit_audio_ssrc, 0));
      leg.video_ssrc = fresh(std::exchange(leg.implicit_video_ssrc, 0));
      if (leg.video_ssrc == leg.audio_ssrc) leg.video_ssrc = fresh(0);
      leg.floor_granted = true;
      tc_ending_.erase(leg.user); // a new permission: no server's Transmission End Request pending
    }
    packet.type = Type::Granted;
    leg.granted_priority = notice.priority;
    leg.sends_without_permission = leg.released_floor = false;
    // TS 24.581 clause 14.3.4: granted by the 200 (OK)'s "mc_granted" (grant_implicit_in_answer), no Transmission
    // Granted.
    if (!leg.active && leg.granted_by_answer) return;
    // TS 24.581 clause 9.2.5: the Duration field, the transmission time the arbitrator applies (as TS 24.380
    // clause 6.3.4.4.2 step 1a; TS 24.581 leaves the value open).
    packet.fields = {duration_field_ms(notice.duration_ms), audio_ssrc_field(leg.audio_ssrc),
                     video_ssrc_field(leg.video_ssrc), priority_field(notice.priority)};
    break;
  case FloorNoticeKind::Taken:
    // TS 24.581 clauses 6.3.4.4.2 step 3, 6.3.6.3.3 and 6.3.7.3.3: another participant transmits; the member gets
    // the Media Transmission Notification of the transmission, with its Reception Mode.
    tc_ending_.erase(leg.user);
    transmission_notification(leg, notice.participant);
    return;
  case FloorNoticeKind::ReleaseMultiTalker: return; // MCPTT multi-talker floor control only (TS 24.380 clause 8.2.14)
  case FloorNoticeKind::QueuePosition:
    packet.type = Type::QueuePositionInfo;
    packet.fields = {queue_info_field(notice.queue_position, notice.priority)};
    break;
  case FloorNoticeKind::Denied:
    packet.type = Type::Rejected;
    packet.fields = {reject_cause_field(notice.reject_cause)};
    break;
  case FloorNoticeKind::Revoke:
    // TS 24.581 clause 6.3.4.5.2 step 1: "the Transmission Revoke or Transmission End Request message": the server's
    // Transmission End Request (lab-only tc-end, clause 6.3.4.4.13) is the message of that revoke, sent again while
    // it is pending, with the transmitter's identity and SSRCs (table 9.2.20-1).
    if (tc_ending_.contains(leg.user) && notice.reject_cause != 3) {
      packet.type = Type::EndRequest;
      packet.fields = {transmitting_user_field(leg.user), audio_ssrc_field(leg.audio_ssrc),
                       video_ssrc_field(leg.video_ssrc), reject_cause_field(notice.reject_cause)};
      break;
    }
    packet.type = Type::Revoked;
    packet.fields = {reject_cause_field(notice.reject_cause)};
    break;
  case FloorNoticeKind::Idle:
    // TS 24.581 clause 6.3.4.3.2: nobody transmits; every participant may request. The transmission the participant
    // was told of has ended (end_notify).
    end_notify(leg);
    leg.floor_granted = false;
    tc_ending_.erase(leg.user);
    packet.type = Type::Idle;
    packet.fields = {message_sequence_field(++leg.floor_sequence)};
    break;
  }
  // TS 24.581 clauses 6.5.4.6, 6.5.4.7, 6.5.4.10 and 6.5.4.11: an answer to a request relayed by a non-controlling
  // function carries the request's Track Info, by which that function finds the client; Transmission Idle without
  // one goes to all its clients (clause 6.5.4.8 step 2).
  if (leg.function_link && leg.link_track && packet.type != Type::Idle)
    packet.fields.push_back(track_info_field(*leg.link_track));
  // TS 24.581 clause 6.3.5.4.4 p6 1.b.ii. and third paragraph 2.a.iii.: a participant's own Transmission Request with a
  // Track Info field gets it back in the Transmission Queue Position Info or Transmission Reject answering it.
  else if (!leg.function_link && leg.request_track && returns_request_track(packet.type))
    packet.fields.push_back(track_info_field(*leg.request_track));
  send_transmission(packet, leg);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.4.4.2 step 3 and 6.3.5.7.4 step 3: the Media Transmission Notification of a transmission
// (the transmitter's MCVideo ID and audio and video SSRCs, Permission to Request '0' in a broadcast group call, the
// Transmission Indicator in a broadcast, emergency or imminent peril call), sent by the reception control
// arbitration logic to every other participant (clause 6.3.6.3.3 step 1) with the Reception Mode: '0' (automatic)
// in a broadcast, emergency or imminent peril call, '1' (manual) otherwise; without reception control the server
// sends every transmission to every member, and says so with '0'. The participant is in 'U: not permitted and
// Transmit Taken' (clause 6.3.5.4.2); with automatic reception the transmitter's SSRCs are in its Active SSRC List
// and it receives at once ('U: permitted to receive', clause 6.3.7.3.3 step 5), with manual reception it receives
// once it asks (Receive Media Request, clause 6.3.7.3.4).
void McvideoServer::transmission_notification(Leg &leg, const std::string &transmitter) {
  using namespace mcx::transmission;
  const Leg *granted = nullptr;
  for (const auto &[dialog, other] : legs_)
    if (other->session == leg.session && other->user == transmitter) granted = other.get();
  const auto &state = call_priority(*leg.session);
  const bool broadcast = leg.session->broadcast;
  // The leg to a constituent group's non-controlling function takes every transmission: that function sends the
  // media to all its clients (TS 24.581 clause 6.5.4.12), whose reception control messages have no procedure there.
  const bool automatic =
      leg.function_link || automatic_reception(reception_control(), broadcast, state.emergency, state.imminent);
  leg.floor_granted = false;
  leg.released_floor = false;
  if (!granted || !leg.remote) return;
  if (const auto known = notified_.find(leg.dialog); known != notified_.end() && known->second.user != transmitter)
    end_notify(leg);
  notified_[leg.dialog] = {transmitter, granted->audio_ssrc, granted->video_ssrc};
  std::optional<std::uint16_t> indicator;
  if (broadcast || state.emergency || state.imminent)
    indicator = floor_call_type_bits(broadcast, state.emergency, state.imminent);
  // The transmitter behind a non-controlling function is the user that function named (TS 24.581 clause 6.5.4.2
  // step 1d), not the constituent group its leg stands for.
  auto notification = media_transmission_notification(leg.remote->floor_ssrc, floor_party(*leg.session, transmitter),
                                                      granted->audio_ssrc, granted->video_ssrc, !broadcast, indicator,
                                                      automatic);
  // TS 24.581 clause 6.3.4.4.2 step 3g: the Functional Alias ID the transmitter's Transmission Request carried
  // (clauses 6.3.7.3.3 step 3 and 6.3.7.4.5 step 5: the participant is told it with the notification).
  if (!granted->transmission_alias.empty()) {
    auto alias = functional_alias_field(granted->transmission_alias);
    alias.id = static_cast<std::uint8_t>(Field::FunctionalAlias);
    notification.fields.push_back(std::move(alias));
  }
  send_transmission(notification, leg);
  // TS 24.581 clauses 6.3.7.3.3 and 6.3.7.4.5 (reception.cpp, reception_control.cpp).
  reception_join(leg).notification(leg.dialog, {transmitter, granted->audio_ssrc, granted->video_ssrc}, automatic,
                                   monotonic_ms());
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6.3.8, 6.3.7.3.7 and 6.3.7.4.7 (clause 9.2.29): the transmission the participant was told of
// with a Media Transmission Notification has ended (its transmitter's permission ended: Transmission Idle, a grant to
// another participant or to this one): the Transmission End Notify with the transmitter's identity and SSRCs. The
// participant no longer receives it (the Active SSRC List emptied).
void McvideoServer::end_notify(Leg &leg) {
  using namespace mcx::transmission;
  const auto known = notified_.find(leg.dialog);
  if (known == notified_.end()) return;
  const auto ended = known->second;
  notified_.erase(known);
  // TS 24.581 clauses 6.3.7.3.7 and 6.3.7.4.7 steps 3 to 6 (reception_control.cpp).
  if (leg.session) reception_join(leg).end_notify(leg.dialog, {ended.user, ended.audio_ssrc, ended.video_ssrc},
                                                  monotonic_ms());
  if (!leg.remote || ended.user.empty()) return;
  send_transmission({Type::EndNotify,
                     false,
                     leg.remote->floor_ssrc,
                     {transmitting_user_field(ended.user), audio_ssrc_field(ended.audio_ssrc),
                      video_ssrc_field(ended.video_ssrc)}},
                    leg);
  event("transmission_end_notified", {{"user_id", leg.user}, {"transmitter", ended.user}});
}

//------------------------------------------------------------------------------
// TS 24.581 clause 9.2 with TS 33.180 clause 9.4: encode a transmission control message and send it to the
// participant, as SRTCP when the call's transmission control is protected.
void McvideoServer::send_transmission(const mcx::transmission::Packet &message, Leg &leg) {
  using mcx::transmission::Type;
  // At the controlling function: the call's Transmission Indicator and, in a Transmission Idle or Media Transmission
  // Notification, the participant's next Message Sequence Number (transmission::complete_server_message). The
  // non-controlling function relays the controlling function's fields and numbers its own (clauses 6.5.4.8, 6.5.4.9).
  auto packet = message;
  if (leg.session && !leg.session->non_controlling)
    mcx::transmission::complete_server_message(packet, call_indicator(*leg.session), leg.floor_sequence);
  // TS 24.581 clauses 10.2.3.2 and 10.2.3.3: Transmission Idle and Media Transmission Notification to a participant
  // listening to the conversation's MBMS subchannel go over it, once (src/server/mbms.cpp).
  if (packet.type == Type::Idle || packet.type == Type::MediaTransmissionNotification) {
    std::string kind = packet.type == Type::Idle ? "idle" : "notification";
    if (const auto *field = mcx::transmission::find(packet, mcx::transmission::Field::TransmittingUserId))
      kind += " " + mcx::transmission::read_transmitting_user(*field);
    const auto subchannel = [&packet](std::uint32_t ssrc, std::uint16_t) {
      auto copy = packet;
      copy.ssrc = ssrc;
      copy.ack_required = false;
      return mcx::transmission::encode(copy);
    };
    if (mbms_control(leg, kind, subchannel)) return;
  }
  // Lab-only (tc-ack, lab_commands.cpp): the next message of this type to the participant asks for a Transmission
  // control Ack (the x bit, TS 24.581 clause 9.2.2.1; the server "may" ask, e.g. clauses 6.3.7.3.4 2.d and 6.3.7.4.9
  // 2.). The Ack itself is taken without further action (NOTE 3 of those clauses: an implementation option).
  auto wire = packet;
  if (const auto armed = tc_ack_.find(leg.user); armed != tc_ack_.end() && armed->second.erase(packet.type)) {
    wire.ack_required = true;
    if (armed->second.empty()) tc_ack_.erase(armed);
    event("transmission_ack_requested", {{"user_id", leg.user}, {"type", static_cast<int>(packet.type)}});
  }
  auto bytes = mcx::transmission::encode(wire);
  if (floor_protected(leg)) {
    auto *user = by_id(leg.user);
    auto *keys = user ? floor_keys(*user) : nullptr;
    if (!keys || !keys->floor_ready()) {
      stop_unkeyed_leg(leg, "transmission control security unavailable or expired");
      return;
    }
    try {
      bytes = keys->protect_floor(bytes);
    } catch (const std::exception &error) {
      stop_unkeyed_leg(leg, error.what());
      return;
    }
  }
  if (!send_to_peer(leg, LatchStream::control, bytes)) return;
  event("transmission_control_sent", {{"user_id", leg.user}, {"subtype", bytes[0] & 0x1f}});
}

//------------------------------------------------------------------------------
// TS 24.581 clause 9.2.3.11: the Transmission Indicator of the call's messages (transmission::transmission_indicator):
// broadcast, emergency or imminent peril call, or a temporary group session; none otherwise.
std::optional<std::uint16_t> McvideoServer::call_indicator(const Session &session) {
  const auto &state = call_priority(session);
  return mcx::transmission::transmission_indicator(session.broadcast, state.emergency, state.imminent,
                                                   session.temporary_group);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.5.3.4, 6.3.5.4.4, 6.3.4.3.3 step 1b and 6.3.4.4.7A step 1b: whether the participant's
// Transmission Request is rejected with cause #5 (Receive only): a participant other than the initiator of a broadcast
// group call (on the leg to a non-controlling function, the user it names), or a member whose <entry> in the group
// document has <on-network-recvonly> (TS 24.481; priority_policy.receive_only_users, src/protocol/group_document.cpp):
// its negotiated maximum transmission priority is "receive only" (clause 6.3.5.4.4 third paragraph step 1a ii).
bool McvideoServer::receive_only(const Leg &leg, const Session &session) {
  const auto &requester = leg.function_link ? leg.link_talker : leg.user;
  if (session.broadcast && !requester.empty() && requester != session.initiator) return true;
  if (session.private_call || session.adhoc || leg.function_link) return false;
  return priority_allowed(group_profile(session.group).value("priority_policy", Json::object()), "receive_only_users",
                          leg.user);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.4.3.3 p1 1.a. and 6.3.4.3.6 item 1 ("only one MCVideo client in the MCVideo call"): the
// active participants of the call; the leg to a constituent group's non-controlling function stands for its clients
// and counts as two, and in a video push to or pull from the server (TS 24.281 clauses 12.2.3 and 13.2.3) the server
// is the other party. A leg whose SIP 200 (OK) has been sent, its ACK pending (Leg::answer_sent), is in the call: a
// pulled callee's Transmission Request (TS 24.281 clause 12.2.2.2) can reach the server before the puller's ACK.
std::size_t McvideoServer::active_participants(const Session &session) const {
  std::size_t count = session.server_video.empty() ? 0 : 1;
  for (const auto &[dialog, leg] : legs_)
    if (leg->session.get() == &session && (leg->active || leg->answer_sent)) count += leg->function_link ? 2 : 1;
  return count;
}

//------------------------------------------------------------------------------
// Helper: the leg of the session's transmitting participant, or nullptr.
McvideoServer::Leg *McvideoServer::transmitter_leg(const std::shared_ptr<Session> &session) {
  const auto owner = session->arbitrator->owner();
  for (auto &[dialog, other] : legs_)
    if (owner && other->session == session && other->user == *owner) return other.get();
  return nullptr;
}

//------------------------------------------------------------------------------
// TS 24.581 table 9.2.3.1-1: the User ID and SSRC fields naming the session's transmitter (none when idle).
std::vector<FloorField> McvideoServer::transmitter_fields(const std::shared_ptr<Session> &session) {
  using namespace mcx::transmission;
  // TS 24.281 clause 12.2.3.2.5 step 2: in a one-from-server video pull the server transmits the recording (until
  // it has all been sent): it is the transmitter a Receive Media Request accepts (TS 24.581 clause 6.3.7.3.4).
  if (session->server_video == "stream") {
    if (session->playback.empty()) return {};
    return {transmitting_user_field(session_service_), audio_ssrc_field(0),
            video_ssrc_field(session->playback.front().second.ssrc)};
  }
  const auto *transmitter = transmitter_leg(session);
  if (!transmitter) return {};
  return {transmitting_user_field(floor_party(*session, transmitter->user)), audio_ssrc_field(transmitter->audio_ssrc),
          video_ssrc_field(transmitter->video_ssrc)};
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.4 and 6.3.5: a transmission control message from a participant (Transmission Request,
// Transmission Release, Transmission End Request, Receive Media Request, ...).
void McvideoServer::transmission_packet(Leg &leg, const Datagram &datagram) {
  using namespace mcx::transmission;
  // RFC 4961 (media.latching): from elsewhere than the peer, a candidate latches the channel once it authenticated
  // (SRTCP under the transmission control key) or, in the clear, carried the expected SSRC and decoded.
  if (!eligible(leg) || latch_check(leg, LatchStream::control, datagram) == LatchVerdict::refused) return;
  if (wire_ssrc(datagram.bytes, true) != leg.local.floor_ssrc) return;
  auto *keys = [&]() -> ProtectedCall * {
    auto *served = by_id(leg.user);
    return served ? floor_keys(*served) : nullptr;
  }();
  const auto session = leg.session;
  if (floor_protected(leg) && !keys) throw std::runtime_error("transmission control key unavailable");
  const auto plain = floor_protected(leg) ? keys->unprotect_floor(datagram.bytes) : datagram.bytes;
  // RFC 6263 section 4.3: a client's RTCP keepalive (a receiver report without blocks) latches the channel, and is
  // not a transmission control message.
  if (leg.latch.enabled && is_rtcp_keepalive(plain.data(), plain.size())) {
    status_["floor_keepalives"] = status_.value("floor_keepalives", 0u) + 1;
    latch_source(leg, LatchStream::control, datagram);
    return;
  }
  const auto packet = decode(plain);
  if (packet.ssrc != leg.local.floor_ssrc) return;
  latch_source(leg, LatchStream::control, datagram);
  // TS 24.581 clause 6.5: at the non-controlling function of the group the transmission control server interface
  // relays the message (non_controlling.cpp); the controlling function's messages are the server's (MCV1).
  if (session->non_controlling) return non_controlling_transmission(leg, packet);
  if (!from_participant(packet.type)) throw std::runtime_error("transmission control message not sent by participants");

  // The User ID names the sender, except in a remote request (TS 24.581 clauses 9.2.22 and 9.2.24),
  // where it names the user whose transmission is asked for, and on the leg to a non-controlling function, where it
  // names the user behind it (link_transmission).
  const bool remote = packet.type == Type::RemoteRequest || packet.type == Type::RemoteCancelRequest;
  if (const auto *user = find(packet, Field::UserId);
      user && !remote && !leg.function_link && read_user_id(*user) != leg.user)
    throw std::runtime_error("transmission control identity mismatch");
  auto &arbitrator = *session->arbitrator;
  // 'G: Initialising' (TS 24.380 clause 6.3.4.8, applied to a temporary group session of MCVideo) has no procedure
  // for a message from a participant: it is discarded.
  if (arbitrator.state() == FloorState::Initialising) {
    event("transmission_control_discarded", {{"user_id", leg.user},
                                             {"session_uri", session->uri},
                                             {"state", "initialising"},
                                             {"type", static_cast<int>(packet.type)}});
    return;
  }
  if (leg.function_link && !link_transmission(leg, packet)) return;
  // TS 24.581 clauses 6.3.5.3.7, 6.3.5.4.5, 6.3.5.5.3, 6.3.5.6.5 and 6.3.5.7.4 step 1, 6.3.5.6.8 step 1 (and clause
  // 9.2.2.1 for any message): a message with the first bit of its subtype '1' (Acknowledgment is required) is
  // acknowledged first with a Transmission control Ack: the Message Type of the message, the Source '2' (the
  // controlling MCVideo function) and its Message Name. A Transmission control Ack is never acknowledged.
  if (packet.ack_required && packet.type != Type::Ack) {
    auto ack = transmission_ack(packet.type, 2);
    ack.ssrc = leg.remote->floor_ssrc;
    if (leg.function_link && leg.link_track) ack.fields.push_back(track_info_field(*leg.link_track));
    send_transmission(ack, leg);
    event("transmission_ack_sent", {{"user_id", leg.user}, {"type", static_cast<int>(packet.type)}});
  }
  switch (packet.type) {
  case Type::Request: {
    // TS 24.581 clause 6.5.2.3.3 step 2.a.i.: the request's fields, should it be queued when the call is joined to a
    // temporary group session (move_floor_queue).
    if (!leg.function_link) leg.transmission_request = packet.fields;
    // A constituent group's participant stands for its members (its non-controlling function checks them).
    if (!session->private_call && !session->adhoc && !leg.function_link &&
        !member(group_profile(session->group), leg.user)) {
      disconnect_user(leg.user, session);
      return;
    }
    // TS 24.581 clause 6.3.4.4.2 step 3g: the Functional Alias ID of the request, for the Media Transmission
    // Notification of the transmission it may bring (transmission_notification).
    if (const auto *alias = find(packet, Field::FunctionalAlias))
      leg.transmission_alias.assign(alias->value.begin(), alias->value.end());
    else
      leg.transmission_alias.clear();
    // TS 24.581 clause 6.3.5.4.4 p6 1.b.ii.: the request's Track Info field, for the answers that return it
    // (send_transmission_notice). On the leg to a non-controlling function link_transmission keeps it (link_track).
    if (const auto *track = find(packet, Field::TrackInfo); track && !leg.function_link)
      leg.request_track = read_track_info(*track);
    else
      leg.request_track.reset();
    // TS 24.581 clause 6.3.4.3.3 p1 1.a., 2.a.i.A. and 2.b.: in 'G: Transmit Idle' the request of the only MCVideo
    // client in the call is rejected with cause #3 (Only one participant), the state kept.
    if (!arbitrator.owner() && only_participant_rejected(active_participants(*session), false)) {
      send_notice(leg, {FloorNoticeKind::Denied, leg.user, "", 3});
      event("transmission_rejected", {{"user_id", leg.user}, {"cause", 3}});
      break;
    }
    // TS 24.581 clauses 6.3.5.3.4 and 6.3.5.4.4 (second paragraph): in a broadcast group call only the initiator
    // transmits: another participant's request is rejected with cause #5 (Receive only) and its state kept ('U: not
    // permitted and Transmit Idle' or 'U: not permitted and Transmit Taken'). Clauses 6.3.4.3.3 step 1b and 6.3.4.4.7A
    // step 1b with the "receive only" transmission priority of clause 6.3.5.4.4 (third paragraph, step 1a ii): a
    // participant whose <entry> in the group document has <on-network-recvonly> (TS 24.481) is rejected with cause #5
    // too (steps 2a i of those clauses), the Track Info of a request relayed by a non-controlling function returned
    // with it (send_transmission_notice; clause 6.3.5.4.4 third paragraph step 2a iii).
    if (receive_only(leg, *session)) {
      send_notice(leg, {FloorNoticeKind::Denied, leg.user, "", 5});
      event("transmission_rejected", {{"user_id", leg.user}, {"cause", 5}, {"broadcast", session->broadcast}});
      break;
    }
    std::uint8_t priority = 0;
    if (const auto *field = find(packet, Field::Priority))
      priority = leg.local.floor_priority ? std::min(read_priority(*field), *leg.local.floor_priority) : 0;
    // TS 24.581 clause 4.1.1.2: a request of a user in the emergency (or imminent peril)
    // state of the call pre-empts a normal transmission, as for floor control.
    const auto &current_priority = call_priority(*session);
    const bool emergency_request = current_priority.emergency_users.contains(leg.user);
    const bool imminent_request = !current_priority.emergency && current_priority.imminent_users.contains(leg.user);
    const std::uint8_t preemptive = emergency_request ? 3 : imminent_request ? 2 : 0;
    // Lab-only (tc-reject): the request is rejected with the cause the operator gave (TS 24.581 clause 9.2.6.2),
    // the transmission state unchanged.
    if (const auto armed = tc_reject_.find(leg.user); armed != tc_reject_.end() && arbitrator.owner() != leg.user) {
      const auto cause = armed->second;
      tc_reject_.erase(armed);
      send_transmission({Type::Rejected, false, leg.remote->floor_ssrc, {reject_cause_field(cause)}}, leg);
      event("transmission_rejected", {{"user_id", leg.user}, {"cause", cause}, {"lab", true}});
      break;
    }
    // TS 24.581 clause 6.3.4.4.8: Transmission Granted again, with the transmission time still left; clause 6.3.5.5.7
    // step 1b (as clause 6.3.4.4.5 step 1): timer T4 (Transmission Grant) is stopped.
    if (arbitrator.owner() == leg.user) {
      arbitrator.stop_grant_timer();
      send_notice(leg, {FloorNoticeKind::Granted, leg.user, leg.user, 0, leg.granted_priority, 254,
                        arbitrator.talk_time_remaining(monotonic_ms())});
    } else
      notices(*session, arbitrator.request(leg.user, monotonic_ms(), priority,
                                           leg.local.queueing && leg.remote->queueing, preemptive));
    event("transmission_requested",
          {{"user_id", leg.user}, {"owner", arbitrator.owner().value_or("")}, {"preemptive", preemptive}});
    break;
  }
  case Type::Release:
    leg.released_floor = arbitrator.owner() == leg.user;
    notices(*session, arbitrator.release(leg.user, monotonic_ms()));
    event("transmission_released", {{"user_id", leg.user}});
    break;
  case Type::EndRequest: {
    // TS 24.581 clauses 9.2.20 and 9.2.21: the transmitter ends its transmission (clause 6.3.4.4.6: Transmission End
    // Response, then 'G: Transmit Idle' or the next queued request granted), or a participant without the permission
    // ends its request: a queued one leaves the queue (clause 6.3.5.4.5 second paragraph steps 2 and 3, clause 6.3.5.3.7
    // steps 3 and 4).
    const bool permitted = arbitrator.owner() == leg.user;
    // Clauses 6.3.5.3.7, 6.3.5.4.5 and 6.3.5.7.4 have no Transmission End Response for a participant without the
    // permission, but the participant that sent the request waits for one in 'U: pending end of transmission' (clause
    // 6.2.4.6.4; only T101 expiry C101 times ends that state otherwise, clause 6.2.4.6.3): it is sent first, so that
    // the participant takes the Transmission Idle or Media Transmission Notification below in 'U: has no permission to
    // transmit' (the participant and server clauses disagree here: a spec defect candidate).
    {
      auto fields = transmitter_fields(session);
      // To a non-controlling function, with the Track Info of the client that asked (as the answers of TS 24.581
      // clauses 6.5.4.6 to 6.5.4.11 carry it).
      if (leg.function_link && leg.link_track) fields.push_back(track_info_field(*leg.link_track));
      send_transmission({Type::EndResponse, false, leg.remote->floor_ssrc, std::move(fields)}, leg);
    }
    leg.sends_without_permission = false;
    leg.released_floor = permitted;
    notices(*session, arbitrator.release(leg.user, monotonic_ms()));
    // Without the permission, the participant is told the transmission state: Transmission Idle in 'G: Transmit Idle'
    // (clauses 6.3.5.3.7 step 2 and 6.3.5.7.4 step 2: 'U: not permitted and Transmit Idle'), the Media Transmission
    // Notification of the transmission in 'G: Transmit Taken' (clauses 6.3.5.4.5 steps 2 and 4 and 6.3.5.7.4 step 3:
    // 'U: not permitted and Transmit Taken'). Not on the leg to a non-controlling function, whose clients are told by
    // the messages without Track Info (clauses 6.5.4.8 step 2, 6.5.4.9 step 2).
    if (!permitted && !leg.function_link) {
      if (const auto owner = arbitrator.owner())
        transmission_notification(leg, *owner);
      else
        send_notice(leg, {FloorNoticeKind::Idle, leg.user, "", 0});
    }
    event("transmission_ended", {{"user_id", leg.user}, {"permitted", permitted}});
    break;
  }
  case Type::ReceiveMediaRequest: {
    // TS 24.581 clauses 9.2.14 and 9.2.15: a member accepts the current transmission, or is told why not. The
    // response carries the Result field, 0 rejected or 1 granted (clauses 6.3.6.3.6 and 6.3.6.4.3 steps 1 a) ii) and
    // 2 e) ii), table 9.2.15.1-1, clause 9.2.3.17). Nothing being transmitted, or the requester's own transmission,
    // has no cause of its own in clause 9.2.15.2: cause #255 (other reason, local policy).
    auto fields = transmitter_fields(session);
    auto &reception = reception_join(leg);
    const auto stream = current_stream(session);
    // TS 24.581 clauses 6.3.7.3.4 p2 and 6.3.7.4.10 p2: the reception priority, the lower of the requested and the
    // negotiated one.
    // The Reception Priority field (TS 24.581 clause 9.2.3.19): the value in its first octet.
    const auto *requested = find(packet, Field::ReceptionPriority);
    const auto priority =
        reception_priority(requested && !requested->value.empty() ? std::optional(requested->value[0]) : std::nullopt,
                           leg.local.reception_priority);
    const auto rejected = [&](std::uint16_t cause, bool lab) {
      fields.insert(fields.begin(), {result_field(false), reject_cause_field(cause)});
      send_transmission({Type::ReceiveMediaResponse, false, leg.remote->floor_ssrc, std::move(fields)}, leg);
      event("reception_requested", {{"user_id", leg.user},
                                    {"accepted", false},
                                    {"cause", cause},
                                    {"lab", lab},
                                    {"reception_priority", priority},
                                    {"state", state_name(reception.state(leg.dialog))},
                                    {"c9", reception.c9(leg.dialog)}});
    };
    // TS 24.581 clause 6.3.7.4.10 step 1 a: C9 (Reception Active) at its upper limit: rejected without the arbitration
    // logic, cause #7 (Max no of simultaneous stream to receive is reached, step 3 b iii); the state stays (step 4).
    if (stream && !reception.may_request(leg.dialog)) {
      rejected(7, false);
      break;
    }
    // Lab-only (tc-reject-receive): the reception control arbitration logic decides that the participant cannot
    // receive (TS 24.581 clause 6.3.7.3.4 step 2): Receive Media Response (Rejected), Result #0 and the operator's
    // Reject Cause (#0 insufficient downlink bandwidth, #1 no permission to receive).
    if (const auto armed = tc_reject_receive_.find(leg.user); armed != tc_reject_receive_.end() && !fields.empty()) {
      const auto cause = armed->second;
      tc_reject_receive_.erase(armed);
      rejected(cause, true);
      break;
    }
    if (!stream || arbitrator.owner() == leg.user) {
      rejected(255, false);
      break;
    }
    // TS 24.581 clauses 6.3.7.3.6 and 6.3.7.4.11 (S: Receive Media Response (Granted)).
    reception.granted(leg.dialog, *stream, monotonic_ms());
    fields.insert(fields.begin(), result_field(true));
    send_transmission({Type::ReceiveMediaResponse, false, leg.remote->floor_ssrc, std::move(fields)}, leg);
    event("reception_requested", {{"user_id", leg.user},
                                  {"accepted", true},
                                  {"reception_priority", priority},
                                  {"state", state_name(reception.state(leg.dialog))},
                                  {"c9", reception.c9(leg.dialog)},
                                  {"active_ssrcs", reception.active_ssrcs(leg.dialog)}});
    break;
  }
  case Type::ReceptionEndRequest: {
    // TS 24.581 clauses 9.2.26 and 9.2.27: the member stops receiving the transmission. Clause 6.3.7.4.4: only in 'U:
    // permitted to receive'; in 'U: not permitted to receive' there is no procedure: discarded (clause 6.3.7.1, items 1
    // and 3; clause 6.3.6.1 likewise for the general state). Clause 6.3.7.4.9: the media stops (step 1), the
    // response (step 2), the stream leaves the Active SSRC List (steps 3 to 6): the one the request names by its Video
    // SSRC, else all.
    auto &reception = reception_join(leg);
    if (!reception.may_end(leg.dialog)) {
      event("transmission_control_discarded", {{"user_id", leg.user},
                                               {"session_uri", session->uri},
                                               {"state", state_name(reception.state(leg.dialog))},
                                               {"type", static_cast<int>(packet.type)}});
      break;
    }
    std::optional<ReceptionStream> named;
    if (const auto *video = find(packet, Field::VideoSsrc)) named = ReceptionStream{{}, 0, read_video_ssrc(*video)};
    reception.reception_ended(leg.dialog, named ? &*named : nullptr, monotonic_ms());
    send_transmission({Type::ReceptionEndResponse, false, leg.remote->floor_ssrc, transmitter_fields(session)}, leg);
    event("reception_ended", {{"user_id", leg.user},
                              {"state", state_name(reception.state(leg.dialog))},
                              {"c9", reception.c9(leg.dialog)}});
    break;
  }
  case Type::QueuePositionRequest:
    // After a revoke with cause #7 (Queue the transmission, tc-revoke): the participant, now in 'U: queued
    // transmission' (TS 24.581 clause 6.2.4.5.5 4.b), is queued again: its request is arbitrated anew (granted at once
    // when nobody transmits, clause 6.2.4.9.9; else queued with a Queue Position Info).
    if (tc_requeue_.erase(leg.user) && arbitrator.owner() != leg.user) {
      notices(*session, arbitrator.request(leg.user, monotonic_ms(), leg.granted_priority, true, 0));
      event("transmission_requested", {{"user_id", leg.user}, {"requeued", true}});
      break;
    }
    send_notice(leg, arbitrator.queue_status(leg.user));
    break;
  case Type::EndResponse:
    // TS 24.581 clauses 6.3.5.6.8 and 6.3.4.5.7: the answer to the server's Transmission End Request (tc-end): the
    // permission ends (the media no longer forwarded) and the arbitration goes on (Transmission Idle, or the next
    // queued request granted).
    if (tc_ending_.erase(leg.user)) {
      leg.released_floor = arbitrator.owner() == leg.user;
      notices(*session, arbitrator.release(leg.user, monotonic_ms()));
      event("transmission_ended", {{"user_id", leg.user}, {"by", "server"}});
    }
    break;
  case Type::ReceptionEndResponse:
    // TS 24.581 clauses 6.3.7.3.5 and 6.3.7.4.12: the answer to the server's Media Reception End Request: the downlink
    // resources of the ended reception are released (step 1; the media stopped with the request, clause 6.3.7.4.8),
    // and the participant stays in its state (step 2).
    event("reception_end_answered",
          {{"user_id", leg.user}, {"state", state_name(reception_join(leg).state(leg.dialog))}});
    break;
  case Type::RemoteRequest:
  case Type::RemoteCancelRequest: remote_transmission(leg, packet); break;
  case Type::Ack: break;
  default:
    event("transmission_control_ignored", {{"user_id", leg.user}, {"type", static_cast<int>(packet.type)}});
    break;
  }
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.5.3.9 and 6.3.5.4.8 ("When an ongoing session is upgraded to an emergency group call and ... a
// subsequent SDP offer included the "mc_implicit_request" fmtp attribute"): the implicit Transmission request of the
// upgrade, accepted in the re-INVITE's answer (priority_answer_media), is processed once the answer is sent: in 'G:
// Transmit Idle' it is rejected with cause #3 (Only one participant) when the requester is alone in the call (clause
// 6.3.4.3.6 items 1 and 2), else arbitrated as the participant's request with the pre-emption of its emergency or
// imminent peril state (clause 6.3.4.3.6 item 3: Transmission Granted; clause 6.3.4.4.12: the transmitter revoked
// with cause #4 and the request queued in front, Queue Position Info); a participant that already transmits is
// granted again with the time it has left (clause 6.3.4.4.8). The request is processed once: the flag is cleared.
void McvideoServer::upgrade_floor_request(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) {
  if (session->no_media_control || !leg->remote || !std::exchange(leg->implicit_floor, false)) return;
  auto &arbitrator = *session->arbitrator;
  const auto owner = arbitrator.owner();
  if (owner == leg->user) {
    leg->implicit_audio_ssrc = leg->implicit_video_ssrc = 0;
    send_notice(*leg, {FloorNoticeKind::Granted, leg->user, leg->user, 0, leg->granted_priority, 254,
                       arbitrator.talk_time_remaining(monotonic_ms())});
    event("transmission_requested", {{"user_id", leg->user}, {"implicit", true}, {"upgrade", true}});
    return;
  }
  if (upgrade_floor_outcome(active_participants(*session), owner.has_value()) ==
      UpgradeFloorOutcome::deny_only_participant) {
    leg->implicit_audio_ssrc = leg->implicit_video_ssrc = 0;
    send_notice(*leg, {FloorNoticeKind::Denied, leg->user, "", 3});
    event("transmission_rejected", {{"user_id", leg->user}, {"cause", 3}, {"upgrade", true}});
    return;
  }
  const auto &state = call_priority(*session);
  const bool emergency = state.emergency_users.contains(leg->user);
  const bool imminent = !state.emergency && state.imminent_users.contains(leg->user);
  notices(*session, arbitrator.request(leg->user, monotonic_ms(), 0, leg->local.queueing && leg->remote->queueing,
                                       emergency ? 3 : imminent ? 2 : 0));
  event("transmission_requested",
        {{"user_id", leg->user}, {"implicit", true}, {"upgrade", true}, {"owner", arbitrator.owner().value_or("")}});
}

//------------------------------------------------------------------------------
// TS 23.281 clauses 7.7.1.3.7 and 7.7.1.3.6.3 with TS 24.581 clauses 9.2.22 to 9.2.25: an authorised
// user asks the transmission control server to start, or to end, another
// participant's transmission. A start is arbitrated as that participant's own
// request would be (grant, deny or queue); an end revokes its grant with cause #5.
// The requester is the sender of the request: the Remote ID field has no field ID
// in TS 24.581 table 9.2.3.1-1. The response carries a Result field (TS 24.581 clause 9.2.3.17).
void McvideoServer::remote_transmission(Leg &leg, const mcx::transmission::Packet &packet) {
  using namespace mcx::transmission;
  const bool start = packet.type == Type::RemoteRequest;
  const auto session = leg.session;
  auto &arbitrator = *session->arbitrator;
  const auto *field = find(packet, Field::UserId);
  const auto target = field ? read_user_id(*field) : std::string{};
  Leg *target_leg = nullptr;
  for (auto &[dialog, other] : legs_)
    if (other->session == session && other->user == target && other.get() != &leg && eligible(*other))
      target_leg = other.get();

  // TS 24.484: <allow-revoke-transmit> authorises ending another user's transmission;
  // the MCVideo profile has no element for starting one, so the project profile's
  // "allow_remote_transmit" does (tests/mcvideo/MCVIDEO_PULL_PUSH_TEST.md).
  bool authorised = false;
  try {
    authorised = user_profile(leg.user).value(start ? "allow_remote_transmit" : "allow_revoke_transmit", false);
  } catch (const std::exception &) {
    authorised = false; // no profile: the right is not granted
  }
  bool done = false;
  std::string reason;
  if (!authorised)
    reason = "not authorised";
  else if (!target_leg)
    reason = "no such participant";
  else if (start) {
    if (arbitrator.owner() != target)
      notices(*session, arbitrator.request(target, monotonic_ms(), 0,
                                           target_leg->local.queueing && target_leg->remote->queueing, 0));
    done = arbitrator.owner() == target;
    if (!done) reason = "not granted";
  } else if (arbitrator.owner() != target) {
    reason = "not transmitting";
  } else {
    // Cause #5 (TS 24.581 clause 9.2.10.2): the participant's permission to send is revoked.
    send_notice(*target_leg, {FloorNoticeKind::Revoke, target, target, 5});
    notices(*session, arbitrator.release(target, monotonic_ms()));
    done = true;
  }
  send_transmission(
      {start ? Type::RemoteResponse : Type::RemoteCancelResponse, false, leg.remote->floor_ssrc, {result_field(done)}},
      leg);

  event(start ? "remote_transmission_requested" : "remote_transmission_cancelled",
        {{"user_id", leg.user}, {"target", target}, {"result", done}, {"reason", reason}});
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.4.2: the participating function passes transmission control on
// unchanged. A Remote Transmission (cancel) request from its user is checked first:
// the requester's right is checked here, at its participating function, so an
// unauthorised request is answered with Result 0 (TS 23.281 clause 7.7.1.3.7 leaves the check to "the MCVideo
// server").
bool McvideoServer::refuse_remote_request(Relay &relay, UdpSocket &socket, std::span<const std::uint8_t> plain,
                                          ProtectedCall *csk) {
  using namespace mcx::transmission;
  Packet packet;
  try {
    packet = decode(plain);
  } catch (const std::exception &) {
    return false;
  }
  if (packet.type != Type::RemoteRequest && packet.type != Type::RemoteCancelRequest) return false;
  const bool start = packet.type == Type::RemoteRequest;
  bool authorised = false;
  try {
    authorised = user_profile(relay.user).value(start ? "allow_remote_transmit" : "allow_revoke_transmit", false);
  } catch (const std::exception &) {
    // No user profile: not authorised.
  }

  // Without the client's media (relay_packets checks it too) there is nowhere to answer: the request is dropped.
  if (!relay.client_remote) return true;
  if (authorised) return false;
  const auto &client = *relay.client_remote;
  const auto reply = encode(
      {start ? Type::RemoteResponse : Type::RemoteCancelResponse, false, client.floor_ssrc, {result_field(false)}});
  socket.send(csk ? csk->protect_floor(reply) : reply, client.floor_address, client.floor_port);

  event(start ? "remote_transmission_requested" : "remote_transmission_cancelled",
        {{"user_id", relay.user}, {"result", false}, {"reason", "not authorised"}, {"relayed", false}});
  return true;
}

} // namespace mcx
