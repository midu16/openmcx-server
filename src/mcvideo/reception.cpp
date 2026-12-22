//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The reception control of the MCVideo transmission control server on the server's calls and legs (members of
// McvideoServer): the machines of TS 24.581 clauses 6.3.6 and 6.3.7 (ReceptionControl, reception_control.cpp) kept per
// call, their timer T5 (Reception Inactivity), and the media they let through. The messages that drive them are sent
// and received in transmission_control.cpp.
//
// Specifications: TS 24.581 V19.2.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19).

#include "mcvideo_server.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.581 clause 6.3.6.1: one 'general reception control operation' state machine per MCVideo call, created with the
// call's first participant machine (clause 6.3.6.2.2). Its state changes are logged (event "reception_state").
ReceptionControl &McvideoServer::reception(const std::shared_ptr<Session> &session) {
  auto found = reception_.find(session.get());
  if (found != reception_.end() && found->second.session.lock() == session) return found->second.machine;
  if (found != reception_.end()) reception_.erase(found); // another call at the address of a released one
  auto &call = reception_[session.get()];
  call.session = session;
  call.machine = ReceptionControl(reception_inactivity_ms(*session));
  const auto uri = session->uri;
  auto *machine = &call.machine;
  auto *users = &call.users;
  call.machine.on_state = [this, uri, machine, users](const std::string &participant, const char *state) {
    Json fields{{"session_uri", uri}, {"state", state}};
    if (participant.empty()) {
      fields["machine"] = "general";
      fields["t5"] = machine->t5_running();
    } else {
      fields["machine"] = "participant";
      const auto user = users->find(participant);
      fields["user_id"] = user != users->end() ? user->second : std::string{};
      fields["c9"] = machine->c9(participant);
      fields["active_ssrcs"] = machine->active_ssrcs(participant);
    }
    event("reception_state", fields);
  };
  return call.machine;
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.3.7.1 items 1 to 3 and clause 6.3.7.2.2: the machine towards the participant is created once its
// SIP session is established (the leg active: the 200 (OK) sent to an originating client or received from a
// terminating one), with C9's upper limit from its profile.
ReceptionControl &McvideoServer::reception_join(Leg &leg) {
  auto &machine = reception(leg.session); // creates the call's entry when it has none
  auto &call = reception_.at(leg.session.get());
  if (!machine.joined(leg.dialog)) {
    call.users[leg.dialog] = leg.user;
    machine.join(leg.dialog, max_video_streams(leg.user), monotonic_ms());
  }
  return machine;
}

//------------------------------------------------------------------------------
// TS 24.581 table 11.2.3-1: the upper limit of C9 (Reception Active) is the <MaxSimultaneousVideoStreams> of the
// user's profile (TS 24.484 clause 9.3.2.1, "max_video_streams"), 4 without it.
unsigned McvideoServer::max_video_streams(const std::string &user) {
  try {
    return std::max(user_profile(user).value("max_video_streams", 4u), 1u);
  } catch (const std::exception &) {
    return 4;
  }
}

//------------------------------------------------------------------------------
// TS 24.581 table 11.1.3-1, T5 (Reception Inactivity): for a private call the <reception-hang-time> of the MCVideo
// service configuration document (TS 24.484 clause 9.4.2.7), for a group call the group's
// <on-network-reception-hang-timer> (TS 24.481 clause 7.2.8); else the server's "reception_inactivity_ms", 30 s by
// default.
std::uint64_t McvideoServer::reception_inactivity_ms(const Session &session) const {
  const std::uint64_t fallback = cfg_.at(svc_.name).value("reception_inactivity_ms", 30000u);
  if (session.private_call)
    return call_settings().value("transmission_timers", Json::object()).value("t5", fallback);
  if (!session.policy.is_object()) return fallback;
  return session.policy.value("reception_inactivity_timeout_ms", fallback);
}

//------------------------------------------------------------------------------
std::optional<ReceptionStream> McvideoServer::current_stream(const std::shared_ptr<Session> &session) {
  if (session->server_video == "stream") {
    if (session->playback.empty()) return std::nullopt;
    return ReceptionStream{session_service_, 0, session->playback.front().second.ssrc};
  }
  const auto *transmitter = transmitter_leg(session);
  if (!transmitter) return std::nullopt;
  return ReceptionStream{transmitter->user, transmitter->audio_ssrc, transmitter->video_ssrc};
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.3.7.4.3: the media goes to a participant in 'U: permitted to receive' whose Active SSRC List has
// the SSRC, and is discarded for the others; a call without transmission control (TS 24.281 clause 10.2.3) goes to
// every participant.
bool McvideoServer::forwards_video(const Leg &leg, std::uint32_t ssrc) {
  if (!leg.session || leg.session->no_media_control) return true;
  const auto found = reception_.find(leg.session.get());
  return found != reception_.end() && found->second.session.lock() == leg.session &&
         found->second.machine.forwards(leg.dialog, ssrc);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6.5.2 and 6.3.6.6.1 (MCVideo call release - 1 and - 2): once a call is gone (no longer the
// group's current call, or without legs), its machines enter 'Releasing' and are released: 'Start-stop' (clauses
// 6.3.6.2.1 and 6.3.7.2.1 for the participants'). Run in each tick (service_tick).
void McvideoServer::reception_release(std::uint64_t /*now*/) {
  for (auto it = reception_.begin(); it != reception_.end();) {
    const auto call = it->second.session.lock();
    if (call && current_session(call) && !call->dialogs.empty()) {
      ++it;
      continue;
    }
    it->second.machine.release_begin();
    it->second.machine.release_end();
    it = reception_.erase(it);
  }
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.3.6.3.5: on expiry of T5 (Reception Inactivity) the application and signalling plane is told
// (event "reception_inactivity_expired", step 1) and, by the service provider policy "reception_inactivity_release"
// (default true, as table 11.1.3-1 says: "The MCVideo call is released"), releases the call: 'Releasing' (step 2,
// clause 6.3.6.5.2: no more media); otherwise T5 starts again in 'Gr: Reception Idle' (step 3).
// Clause 6.3.7.2.1: the machines of the legs that left the call return to 'Start-stop'.
void McvideoServer::reception_tick(const std::shared_ptr<Session> &session, std::uint64_t now) {
  const auto found = reception_.find(session.get());
  if (found == reception_.end() || found->second.session.lock() != session) return;
  auto &machine = found->second.machine;
  // The participants whose leg has left the call.
  std::vector<std::string> gone;
  for (const auto &name : machine.participants())
    if (!session->dialogs.contains(name) || !legs_.contains(name)) gone.push_back(name);
  for (const auto &name : gone) machine.leave(name, now);
  if (!machine.t5_expired(now)) return;
  const bool release = cfg_.at(svc_.name).value("reception_inactivity_release", true);
  event("reception_inactivity_expired", {{"session_uri", session->uri}, {"released", release}});
  if (!release) {
    machine.restart_t5(now);
    return;
  }
  machine.release_begin();
  for (const auto &leg : session_legs(*session)) bye(leg->dialog);
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.5.5.4.8 (McServer::split_keeps_permission): the other participants of the split call were told
// the kept transmission with automatic reception (clause 6.3.7.3.3): each stays permitted to receive its streams.
void McvideoServer::split_transmission_kept(Session &session, const Leg &talker) {
  for (const auto &other : session_legs(session)) {
    if (other->function_link || !other->active || other->user == talker.user) continue;
    reception_join(*other).notification(other->dialog, {talker.user, talker.audio_ssrc, talker.video_ssrc}, true,
                                        monotonic_ms());
  }
}

} // namespace mcx
