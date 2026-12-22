//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCVideo server: its construction and the MCVideo-only rules of the shared core's service hooks: the SDP of
// an MCVideo call, the start of a newly active leg, and the MCVideo parts of the user profile and group documents
// (members of McvideoServer).
//
// Specifications: TS 24.281 V19.6.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19),
// TS 24.481 V19.3.0 (Rel-19).

#include "mcvideo_server.hpp"

#include "../server/implicit_floor.hpp"

#include <utility>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.281: construct the MCVideo server on the shared core with the MCVideo service profile. It reads user
// profiles from the CMS (MCVideo-2 is not used), so it runs without "diameter_config".
McvideoServer::McvideoServer(Json cfg, bool disable_tls) : McServer(mcvideo_service, std::move(cfg), disable_tls) {}

//------------------------------------------------------------------------------
// TS 24.281 clauses 6.2.1 and 6.3.2: an MCVideo call has transmission control and H.264 video, and a private call
// may have no transmission control (TS 24.281 clause 10.2.3). TS 24.281 clause 6.4: an MCVideo call's originator
// may request transmission implicitly.
void McvideoServer::check_service_media(const MediaDescription &media, bool /*uncontrolled_allowed*/) const {
  if (!media.video.has_value() || media.control == MediaControl::floor)
    throw std::runtime_error("media of another MC service");
}

//------------------------------------------------------------------------------
// TS 24.281 clause 13.2.3.2.3: the pushing client of a one-to-server video push learns the URL of its recording.
// TS 24.281 clause 6.4: the originator's implicit Transmission Request, or the pulled callee's in its answer
// (TS 24.281 clause 12.2.2.2), is arbitrated once its leg is active, when nobody transmits. Returns true when the
// leg has been told its state.
bool McvideoServer::initial_service_state(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session) {
  if (session->server_video == "record" && leg->origin) send_push_url(session, *leg);
  if (session->no_media_control) return false; // nothing to arbitrate (TS 24.281 clause 10.2.3)
  // TS 24.581 clause 6.3.7.2.2: the SIP session is established: the participant's reception control machine (and the
  // call's) is created, 'U: not permitted to receive' (reception.cpp).
  auto &reception = reception_join(*leg);
  // TS 24.281 clause 12.2.3.2.5 step 2 with TS 24.581 clause 6.3.6.3.3 step 1: in a one-from-server video pull the
  // server transmits; the participant is told so with a Media Transmission Notification, and receives at once
  // (automatic reception) or once it asks (manual, Receive Media Request). The recording is streamed only to a
  // participant permitted to receive (stream_tick): TS 24.581 clause 6.2.5.1 has it discard any other video.
  if (session->server_video == "stream") {
    const auto fields = transmitter_fields(session);
    if (fields.empty() || !leg->remote) return false;
    const bool automatic = mcx::transmission::automatic_reception(reception_control(), false, false, false);
    const auto ssrc = session->playback.front().second.ssrc;
    leg->floor_granted = false;
    notified_[leg->dialog] = {session_service_, 0, ssrc};
    send_transmission(
        mcx::transmission::server_stream_notification(leg->remote->floor_ssrc, session_service_, ssrc, automatic),
        *leg);
    reception.notification(leg->dialog, {session_service_, 0, ssrc}, automatic, monotonic_ms());
    return true;
  }
  const auto owner = session->arbitrator->owner();
  // The implicit request the answer accepted (accept_implicit_floor_request), processed once: the flag is cleared.
  const bool requested = std::exchange(leg->implicit_floor, false);
  // The leg was sent the Transmission Granted of its own transmission already: the implicit request of a temporary
  // group session's initiator, granted when the session was initialised (initiator_floor_request) before this task
  // ran, or a grant before the SIP 200 (OK) (lab-only tc-early, early_grant). A Media Transmission Notification of its
  // own transmission would take the permission from the client.
  if (owner && *owner == leg->user && leg->floor_granted) return true;
  // The implicit request of the client initiating the call (TS 24.281 clause 6.4; a group or private call's
  // originator, or a client initiating a group call that exists, TS 24.581 clause 6.3.5.2.2 item 3), or the pulled
  // callee's in its answer (TS 24.281 clause 12.2.2.2): the one whose video the call carries.
  const bool implicit =
      requested ||
      (!leg->origin && session->video_mode == "one-to-one video pull" && leg->remote && leg->remote->implicit_request);
  if (!implicit || !leg->remote) return false;
  const bool queueing = leg->local.queueing && leg->remote->queueing;
  // TS 24.581 clause 6.3.5.2.2 item 3: the implicit request into a call where another participant transmits (Cx at
  // its upper limit: one transmitter, docs/LIMITATIONS.md) is queued when the participant negotiated queueing (item 3c:
  // at the negotiated maximum priority, never pre-emptive, NOTE 6; behind the queued requests of the same priority;
  // Queue Position Info), else the participant is told the transmission (item 3d: 'U: not permitted and Transmit
  // Taken', the core's Media Transmission Notification); with nobody transmitting it is processed as a Transmission
  // Request (items 1 and 3a).
  const auto outcome = implicit_floor_outcome(owner && *owner != leg->user, queueing);
  if (outcome == ImplicitFloorOutcome::taken) return false;
  const std::uint8_t priority =
      outcome == ImplicitFloorOutcome::queue ? leg->local.floor_priority.value_or(0) : std::uint8_t{0};
  if (receive_only(*leg, *session)) {
    // Clauses 6.3.4.3.3 step 1b and 6.3.5.4.4: a receive-only participant's request is rejected with cause #5; it is
    // told the transmission state next (the core: Transmission Idle or Media Transmission Notification).
    send_notice(*leg, {FloorNoticeKind::Denied, leg->user, "", 5});
    event("transmission_rejected", {{"user_id", leg->user}, {"cause", 5}, {"implicit", true}});
    return false;
  }
  notices(*session, session->arbitrator->request(leg->user, monotonic_ms(), priority, queueing, 0));
  event("transmission_requested",
        {{"user_id", leg->user}, {"implicit", true}, {"queued", outcome == ImplicitFloorOutcome::queue}});
  return true;
}

//------------------------------------------------------------------------------
// TS 24.581 clause 14.3.4 (local policy, mcvideo.implicit_grant_in_answer; implicit_grant_in_answer): the 200 (OK) to
// the initial INVITE whose offer has "mc_granted" grants the accepted implicit Transmission Request when nobody
// transmits ("may use the SIP 200 (OK) response to indicate that the implicit Transmission request is granted"; never
// in a temporary group session, item 2). The request is processed now: clause 6.3.4.2.2 step 3b, with "mc_granted"
// negotiated the general state machine enters 'G: Transmit Taken' (clause 6.3.4.4.2: the other participants get the
// Media Transmission Notification), with no Transmission Granted message (send_transmission_notice); the answer's
// "mc_audio_ssrc" and "mc_video_ssrc" are the SSRCs the grant assigns (clauses 14.3.7 and 14.3.8). A request that is
// not granted at once (a receive-only participant) is left to be processed once the leg is active, and the answer
// has no "mc_granted" (clause 14.3.4: "shall not include").
void McvideoServer::grant_implicit_in_answer(const std::shared_ptr<Leg> &leg, const std::shared_ptr<Session> &session,
                                             SipResponse &response) {
  if (!response.local_media || !leg->remote || session->no_media_control || !session->arbitrator) return;
  auto &arbitrator = *session->arbitrator;
  const bool free = !arbitrator.owner() && arbitrator.state() != FloorState::Initialising;
  if (!implicit_grant_in_answer(cfg_.at(svc_.name).value("implicit_grant_in_answer", false), leg->implicit_floor,
                                leg->remote->granted, session->temporary_group || session->floor_initialising,
                                !session->ambient.empty(), !leg->pre_session.empty(), free) ||
      receive_only(*leg, *session))
    return;
  leg->implicit_floor = false;
  leg->granted_by_answer = true;
  notices(*session, arbitrator.request(leg->user, monotonic_ms(), 0, leg->local.queueing && leg->remote->queueing, 0));
  if (arbitrator.owner() != leg->user) {
    leg->granted_by_answer = false;
    leg->implicit_floor = true;
    return;
  }
  response.local_media->granted = true;
  response.local_media->granted_audio_ssrc = leg->audio_ssrc;
  response.local_media->granted_video_ssrc = leg->video_ssrc;
  event("transmission_granted_in_answer", {{"user_id", leg->user},
                                           {"session_uri", session->uri},
                                           {"audio_ssrc", leg->audio_ssrc},
                                           {"video_ssrc", leg->video_ssrc}});
}

//------------------------------------------------------------------------------
// TS 24.484: the MCVideo user profile: the rulesets under "mcvideo", keyed like the MCPTT ones and naming MCVideo
// IDs. Absent rulesets authorise nothing.
Json McvideoServer::service_user_profile(Json profile, const std::string &id) const {
  auto view = profile.value("mcvideo", Json::object());
  view[svc_.id_claim] = id;
  return view;
}

//------------------------------------------------------------------------------
// TS 24.481 with TS 24.281 clause 8.2.2: an MCVideo group's settings name MCVideo IDs:
// the GMS serves them under "mcvideo" (members, priority_policy, call_policy, ...),
// and they replace the MCPTT ones the rest of the core reads. A group without
// MCVideo members has none.
Json McvideoServer::service_members(Json group) const {
  const auto video = group.value("mcvideo", Json::object());
  group["members"] = video.value("members", Json::array());
  for (const auto &[key, value] : video.items())
    if (key != "members") group[key] = value;
  for (const auto *key : {"priority_policy", "call_policy", "floor_priority_caps", "user_priorities", "allow_emergency_call",
                          "allow_imminent_peril", "allow_emergency_alert", "no_maximum_duration"})
    if (!video.contains(key)) group.erase(key); // MCPTT settings name MCPTT IDs
  return group;
}

} // namespace mcx
