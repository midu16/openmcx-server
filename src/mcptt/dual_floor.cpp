//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Dual floor control of the MCPTT floor control server (TS 24.380 clause 6.3.6): a participant requesting the floor
// with a pre-emptive floor priority may talk without revoking the floor of the current speaker (TS 23.379 clause
// 10.9.1.3.2.2). One instance of the 'dual floor control operation' state machine per call (clause 6.3.6.1 NOTE):
// Session::dual, 'D: Floor Taken' while it exists, 'Start-stop' otherwise. The participant interfaces keep their
// indications on the legs (Leg::dual_overriding, dual_overridden, dual_two_sources; clauses 6.3.5.4.3, 6.3.5.4.9,
// 6.3.5.4.10, 6.3.5.5.3, 6.3.5.5.4, 6.3.5.5.9 and 6.3.5.6.5).
//
// Local policy (the server's setting "dual_floor"): true or an object; its "groups" limit it to those groups, its
// "overriding_only" and "overridden_only" list the users that listen to the media of one of the two talkers only
// (clause 6.3.6.3.2 NOTE 2), the others listen to both. A non-controlling function's link listens to both.
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 23.379 V19.11.0 (Rel-19).

#include "mcptt_server.hpp"

#include <algorithm>
#include <utility>

namespace mcx {

namespace {
//------------------------------------------------------------------------------
// Helper: the users a list of the dual floor policy names.
std::set<std::string> policy_users(const Json &policy, const char *name) {
  std::set<std::string> out;
  if (policy.is_object() && policy.contains(name) && policy.at(name).is_array())
    for (const auto &user : policy.at(name))
      if (user.is_string()) out.insert(user.get<std::string>());
  return out;
}
} // namespace

//------------------------------------------------------------------------------
FloorSuccessor McpttServer::dual_successor(const Session::DualFloor &dual) {
  return {dual.participant, dual.priority, dual.preemptive, dual.first_media_ms, dual.last_media_ms};
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.6.3.2 NOTE 2: the list of floor participants that receive the overriding, overridden or both
// transmissions is based on configuration.
McpttServer::DualListening McpttServer::dual_listening(const Session &session, const Leg &leg) const {
  if (!session.dual || leg.function_link) return DualListening::both;
  if (session.dual->overriding_only.contains(leg.user)) return DualListening::overriding_only;
  if (session.dual->overridden_only.contains(leg.user)) return DualListening::overridden_only;
  return DualListening::both;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.6.3.5 step 3 and clause 6.3.5.5.8: the overriding participant's media reaches the
// non-controlling functions, the overridden participant and those listening to it; the overridden participant's
// media reaches the overriding participant and those listening to it.
bool McpttServer::media_reaches(const Leg &from, const Leg &to) const {
  const auto &session = *from.session;
  if (!session.dual) return true;
  const auto listening = dual_listening(session, to);
  if (from.user == session.dual->participant) return listening != DualListening::overridden_only;
  if (from.user == session.dual->overridden) return listening != DualListening::overriding_only;
  return true;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.7 (no multi-talker feature control, the effective priority of the participant with
// permission to send media not pre-emptive, or the group configured for audio cut-in, which allows only the new
// requester's media: NOTE 2, the revoke) step 1 b and step 3: local policy allows media from both talkers; clause
// 6.3.6.2.2: the 'dual floor control operation' is created (step 1), the participant's SSRC stored (step 2), its
// Track Info (step 3) and 'D: Floor Taken' entered (step 4, clause 6.3.6.3.2). Only one such participant per call
// (clause 6.3.6.1 NOTE): another pre-emptive request is arbitrated as before.
bool McpttServer::start_dual_floor(Leg &leg, const std::shared_ptr<Session> &session, std::uint8_t priority,
                                   std::uint8_t preemptive) {
  auto &arbitrator = *session->arbitrator;
  const auto owner = arbitrator.owner();
  if (session->dual || session->private_call || session->adhoc || leg.function_link || !preemptive ||
      arbitrator.state() != FloorState::Taken || !owner || *owner == leg.user ||
      preemptive <= arbitrator.owner_preemptive())
    return false;
  const auto group = group_profile(session->group);
  if (group.contains("multi_talker") || group.value("audio_cut_in", false)) return false;
  const auto dual_policy = cfg_.at(svc_.name).value("dual_floor", Json());
  if (dual_policy.is_boolean() ? !dual_policy.get<bool>() : !dual_policy.is_object()) return false;
  if (dual_policy.is_object() && dual_policy.contains("groups") && !policy_users(dual_policy, "groups").contains(session->group))
    return false;

  const auto now = monotonic_ms();
  const auto timers = arbitrator.dual_timers();
  Session::DualFloor dual;
  dual.participant = leg.user;
  dual.overridden = *owner;
  dual.priority = priority;
  dual.preemptive = preemptive;
  dual.track = leg.function_link ? leg.link_track : std::nullopt;
  dual.t11_ms = timers.t11_ms;
  dual.t12_ms = timers.t12_ms;
  dual.last_media_ms = now; // T11 starts as the state is entered (clause 6.3.6.3.2 step 4)
  dual.overriding_only = policy_users(dual_policy, "overriding_only");
  dual.overridden_only = policy_users(dual_policy, "overridden_only");
  session->dual = std::move(dual);
  arbitrator.set_successor(dual_successor(*session->dual));
  event("dual_floor_started", {{"user_id", leg.user}, {"overridden", *owner}, {"session_uri", session->uri},
                               {"priority", priority}});

  // Clause 6.3.6.3.2 step 1: Floor Granted with T12 in the Duration field, the granted priority, the G-bit, the
  // stored Track Info and a newly generated audio SSRC (send_floor_notice, a leg not yet granted).
  leg.floor_granted = false;
  send_notice(leg, {FloorNoticeKind::Granted, leg.user, leg.user, 0, priority, 254, session->dual->t12_ms, true});
  for (const auto &other : session_legs(*session)) {
    if (other.get() == &leg || !eligible(*other, true)) continue;
    const auto listening = dual_listening(*session, *other);
    if (listening == DualListening::overridden_only) continue;
    // Step 2: Floor Idle to those that will only listen to the overriding participant (step 3 then names it).
    // A non-controlling function gets the Floor Taken of step 3 only: it sends the Floor Idle to its own
    // participants that only listen to the overriding one (NOTE 1).
    if (listening == DualListening::overriding_only) send_notice(*other, {FloorNoticeKind::Idle, other->user, "", 0});
    // Step 3: Floor Taken with the G-bit to the non-controlling functions and to those that will listen to the
    // overriding participant: the overridden participant (clause 6.3.5.5.9: overridden without revoke) and the
    // listeners of both (clause 6.3.5.4.10: listening to media from two sources).
    other->dual_two_sources = listening == DualListening::both && other->user != *owner;
    send_notice(*other, {FloorNoticeKind::Taken, other->user, leg.user, 0, priority, 254, 0, true});
  }
  return true;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.6.3.7: Floor Granted again to the overriding participant, with T12 (what is left of it) in the
// Duration field, the granted priority and the Floor Request's Track Info; the state is kept.
void McpttServer::dual_floor_request(Leg &leg, const Session &session) {
  const auto &dual = *session.dual;
  const auto now = monotonic_ms();
  std::uint64_t left = dual.t12_ms;
  if (dual.first_media_ms) left = now - *dual.first_media_ms >= dual.t12_ms ? 0 : dual.t12_ms - (now - *dual.first_media_ms);
  send_notice(leg, {FloorNoticeKind::Granted, leg.user, leg.user, 0, dual.priority, 254, left, true});
  event("dual_floor_request", {{"user_id", leg.user}, {"session_uri", session.uri}});
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.6.3.5: RTP media of the overriding participant starts T12 (Stop talking dual) if not running
// (step 1) and restarts T11 (End of RTP dual) (step 2); the media distributor forwards it (step 3, media_reaches).
void McpttServer::dual_media(Leg &leg) {
  auto &session = *leg.session;
  if (!session.dual) return;
  const auto now = monotonic_ms();
  if (!session.dual->first_media_ms) session.dual->first_media_ms = now;
  session.dual->last_media_ms = now;
  session.arbitrator->set_successor(dual_successor(*session.dual));
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.6: T11 expiry (clause 6.3.6.3.3), T12 expiry (clause 6.3.6.3.4), and the overriding
// participant's leg gone from the call (clause 6.3.6.3.8: it started to disconnect).
void McpttServer::service_session_tick(const std::shared_ptr<Session> &session, std::uint64_t now) {
  if (!session->dual || !session->arbitrator) return;
  const auto &dual = *session->dual;
  const auto legs = session_legs(*session);
  const bool present = std::any_of(legs.begin(), legs.end(), [&](const auto &leg) {
    return leg->user == dual.participant && leg->dual_overriding && eligible(*leg, true);
  });
  if (!present) return end_dual_floor(session, DualEnd::left);
  if (dual.t11_ms && now >= dual.last_media_ms && now - dual.last_media_ms >= dual.t11_ms)
    return end_dual_floor(session, DualEnd::t11);
  if (dual.first_media_ms && dual.t12_ms && now >= *dual.first_media_ms && now - *dual.first_media_ms >= dual.t12_ms)
    return end_dual_floor(session, DualEnd::t12);
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.6.3.3, 6.3.6.3.4, 6.3.6.3.6 and 6.3.6.3.8: the end of the 'dual floor control operation'.
// The media distributor stops the overriding participant's media (the leg no longer overriding), the instance and
// its timers are released and 'Start-stop' entered; the participants are told:
// - T11 expiry (clause 6.3.6.3.3 step 4), Floor Release (clause 6.3.6.3.6 step 6), the participant leaving (clause
//   6.3.6.3.8 step 2): Floor Idle with the G-bit to the non-controlling functions and those receiving the overriding
//   participant's media (the overridden participant among them, clause 6.3.6.3.6 step 6);
// - T12 expiry (clause 6.3.6.3.4 step 3): Floor Revoke to the overriding participant, Reject Cause #2 (Media burst too
//   long), the G-bit and the stored Track Info; its Floor Release then gets the floor state (clause 6.3.5.6.5 step 2);
// - then, but for the participant leaving, as the general floor is (clause 6.3.6.3.3 steps 5 and 6, clause 6.3.6.3.4
//   steps 5 and 6, clause 6.3.6.3.6 steps 7 and 8): in 'G: Floor Taken', Floor Taken naming the permitted participant
//   to the non-controlling functions and those that only received the overriding participant's media, and to the
//   overriding participant itself (clause 6.3.5.5.3 step 2 c: 'U: not permitted and Floor Taken'); in 'G: Floor
//   Idle', Floor Idle to all.
void McpttServer::end_dual_floor(const std::shared_ptr<Session> &session, DualEnd how) {
  if (!session->dual) return;
  const auto dual = std::move(*session->dual);
  session->dual.reset();
  session->arbitrator->set_successor(std::nullopt);
  static constexpr const char *names[] = {"t11", "t12", "release", "left"};
  event("dual_floor_ended", {{"user_id", dual.participant}, {"session_uri", session->uri},
                             {"reason", names[static_cast<int>(how)]}});
  const auto legs = session_legs(*session);
  // The listening of each leg as it was during the dual floor (the policy of the instance just released).
  const auto listening = [&](const Leg &leg) {
    if (leg.function_link) return DualListening::both;
    if (dual.overriding_only.contains(leg.user)) return DualListening::overriding_only;
    if (dual.overridden_only.contains(leg.user)) return DualListening::overridden_only;
    return DualListening::both;
  };
  std::shared_ptr<Leg> overriding;
  for (const auto &leg : legs)
    if (leg->user == dual.participant && leg->dual_overriding) overriding = leg;
  if (overriding) {
    overriding->dual_overriding = false;
    overriding->floor_granted = false;
  }
  if (how == DualEnd::t12 && overriding) {
    overriding->dual_revoked = true;
    FloorNotice revoke{FloorNoticeKind::Revoke, dual.participant, dual.participant, 2, dual.priority};
    revoke.dual = true;
    if (dual.track) overriding->link_notice_track = dual.track;
    send_notice(*overriding, revoke);
    overriding->link_notice_track.reset();
  } else {
    for (const auto &leg : legs) {
      if (leg == overriding || !eligible(*leg, true) || listening(*leg) == DualListening::overridden_only) continue;
      send_notice(*leg, {FloorNoticeKind::Idle, leg->user, "", 0, 0, 254, 0, true});
    }
  }
  if (how == DualEnd::left) return;
  const auto owner = session->arbitrator->owner();
  for (const auto &leg : legs) {
    if (!eligible(*leg, true)) continue;
    if (owner) {
      if (leg->user == *owner) continue;
      const bool told = leg->function_link || listening(*leg) == DualListening::overriding_only ||
                        (leg == overriding && how != DualEnd::t12);
      if (told) send_notice(*leg, {FloorNoticeKind::Taken, leg->user, *owner, 0});
    } else if (leg != overriding || how != DualEnd::t12) {
      send_notice(*leg, {FloorNoticeKind::Idle, leg->user, "", 0});
    }
  }
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5.5.3 step 2: a Floor Release of the overriding participant goes to the 'dual floor control
// operation' (clause 6.3.6.3.6; its Floor Ack, step 5, was sent as the message arrived: floor_packet), the indication
// removed and 'U: not permitted and Floor Taken' entered. TS 24.380 clause 6.3.5.6.5 step 2: after the Floor Revoke of
// clause 6.3.6.3.4, Floor Taken naming the permitted participant in 'G: Floor Taken' (step 2 a, with its audio SSRC),
// Floor Idle in 'G: Floor Idle' (step 2 b).
bool McpttServer::dual_floor_release(Leg &leg, const std::shared_ptr<Session> &session) {
  if (leg.dual_overriding && session->dual && session->dual->participant == leg.user) {
    end_dual_floor(session, DualEnd::release);
    return true;
  }
  if (!std::exchange(leg.dual_revoked, false)) return false;
  const auto owner = session->arbitrator->owner();
  if (owner && *owner != leg.user)
    send_notice(leg, {FloorNoticeKind::Taken, leg.user, *owner, 0});
  else if (!owner)
    send_notice(leg, {FloorNoticeKind::Idle, leg.user, "", 0});
  event("dual_floor_revoke_released", {{"user_id", leg.user}, {"session_uri", session->uri}});
  return true;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.3.2 (entering 'G: Floor Idle' while the state machine of clause 6.3.6 exists): the general
// floor ended (release, T1, the revoke of the overridden participant): its stored Track Info is removed (step 1;
// FloorArbitrator), Floor Idle goes to those configured to listen to the overridden participant (step 2), Floor Taken
// naming the overriding participant, with the audio SSRC generated for it, to those listening only to the overridden
// one (step 3), the general state is 'G: Floor Taken' (step 4, FloorArbitrator::finish_owner) and the termination
// instruction goes to the 'dual floor control operation' (step 5): clause 6.3.6.3.9, T1 and T2 take the values of T11
// and T12 (steps 1 and 2, FloorArbitrator), the instance is released and 'Start-stop' entered (steps 3 and 4); the
// overriding participant keeps the floor until its talk burst ends (NOTE), as the permitted participant ('U:
// permitted' without indication). The participant whose general floor ended learns who has it (Floor Taken), as a
// Floor Release in 'U: permitted' brings (clause 6.3.5.5.3).
void McpttServer::floor_takeover(const Session &session, const FloorNotice &notice) {
  if (!session.dual || session.dual->participant != notice.participant) return;
  const auto dual = *session.dual;
  const auto legs = session_legs(session);
  for (const auto &leg : legs) {
    if (leg->user == dual.participant) {
      leg->dual_overriding = false;
      continue;
    }
    if (!eligible(*leg, true)) continue;
    const auto listening = dual_listening(session, *leg);
    if (leg->user == dual.overridden) {
      leg->dual_overridden = false;
      send_notice(*leg, {FloorNoticeKind::Taken, leg->user, dual.participant, 0, dual.priority});
    } else if (leg->function_link) {
      // A non-controlling function learns the new permitted participant (its participants listened to both).
      send_notice(*leg, {FloorNoticeKind::Taken, leg->user, dual.participant, 0, dual.priority});
    } else if (listening == DualListening::both) {
      // Step 2 to a participant listening to both: 'U: not permitted and Floor Taken' is kept and the indication of
      // two sources removed (clause 6.3.5.4.3 step 3).
      send_notice(*leg, {FloorNoticeKind::Idle, leg->user, "", 0});
    } else if (listening == DualListening::overridden_only) {
      send_notice(*leg, {FloorNoticeKind::Idle, leg->user, "", 0});
      send_notice(*leg, {FloorNoticeKind::Taken, leg->user, dual.participant, 0, dual.priority});
    }
  }
  // Clause 6.3.6.3.9 steps 3 and 4.
  const_cast<Session &>(session).dual.reset();
  event("dual_floor_terminated", {{"user_id", dual.participant}, {"overridden", dual.overridden},
                                  {"session_uri", session.uri}});
}

} // namespace mcx
