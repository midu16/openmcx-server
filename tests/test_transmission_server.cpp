//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCVideo transmission control server of TS 24.581 clause 6.3 and the transmission control server interface of
// the non-controlling MCVideo function of TS 24.581 clause 6.5, as the MCVideo server runs them:
//
//  - the 'general transmission control operation' of a call is the arbitrator behind MediaPlaneController
//    (FloorArbitrator, src/media/floor.cpp) built with the MCVideo server's transmission control options
//    (floor_arbitrator_options("mcvideo", ...): T2, C2, T3, T4 and C4 of the MCVideo service configuration), one per
//    call session (McServer::make_media_control);
//  - the server keeps no state variable of its own for the 'basic transmission control operation towards the
//    transmission participant': a participant is in 'U: permitted' while the arbitrator names it as the owner (only
//    that participant's video is forwarded, src/mcvideo/video_media.cpp), in 'U: pending Transmit Revoke' while it is
//    the owner in 'G: pending Transmission Revoke', and otherwise in 'U: not permitted and Transmit Idle' or 'U: not
//    permitted and Transmit Taken' as the general state has an owner or not. user_state() below is that derivation;
//  - the implicit transmission request of an upgrade to an emergency or imminent peril call is decided by
//    upgrade_floor_outcome (src/server/implicit_floor.hpp, McvideoServer::upgrade_floor_request);
//  - the non-controlling MCVideo function is NonControllingTransmission (src/media/transmission.cpp).
//
// A citation names the list item the check below it shows. Counter Cx (Simultaneous transmission video) is not
// there: the server has one transmitter at a time (docs/LIMITATIONS.md, MCVideo), so Cx would only ever be 0 or 1:
// the items that depend on it reaching its lower limit are checked as the release of the one transmitter.
//
// Specifications: TS 24.581 V19.2.0 (Rel-19).

#ifdef NDEBUG
#undef NDEBUG
#endif
#include "implicit_floor.hpp"
#include "mcx/floor.hpp"
#include "mcx/non_controlling.hpp"
#include "mcx/transmission.hpp"
#include "parts/service_config_client.hpp"

#include <algorithm>
#include <cassert>
#include <iostream>
#include <string>
#include <vector>

using namespace mcx;

namespace {

//------------------------------------------------------------------------------
// The MCVideo server's arbitration options: the transmission request queue on, and T2 (Transmit Idle) 1 s with C2 3,
// T3 (Transmission Revoke) 500 ms, T4 (Transmission Grant) 1 s with C4 3 from the service configuration document;
// the end of RTP media after 10 s, the grace after a revoke 3 s, a transmission time of 30 s.
FloorArbitratorOptions video_options(std::uint64_t max_talk_ms = 30000) {
  const Json settings{{"floor_queue", true},
                      {"max_talk_ms", max_talk_ms},
                      {"floor_media_idle_ms", 10000},
                      {"floor_revoke_grace_ms", 3000}};
  const Json config{
      {"call_settings", {{"transmission_timers", {{"t2", 1000}, {"c2", 3}, {"t3", 500}, {"t4", 1000}, {"c4", 3}}}}}};
  return floor_arbitrator_options("mcvideo", settings, config);
}

enum class U { Permitted, PendingRevoke, NotPermittedIdle, NotPermittedTaken };

//------------------------------------------------------------------------------
// The state of the 'basic transmission control operation towards the transmission participant' the server derives
// from the general state (see the file header).
U user_state(const FloorArbitrator &call, const std::string &user) {
  if (call.owner() == user) return call.state() == FloorState::PendingRevoke ? U::PendingRevoke : U::Permitted;
  return call.owner() ? U::NotPermittedTaken : U::NotPermittedIdle;
}

//------------------------------------------------------------------------------
// Helper: whether the notices hold one of this kind to this recipient.
bool has(const std::vector<FloorNotice> &notices, FloorNoticeKind kind, const std::string &recipient) {
  return std::any_of(notices.begin(), notices.end(),
                     [&](const FloorNotice &n) { return n.kind == kind && n.recipient == recipient; });
}

//------------------------------------------------------------------------------
// Helper: whether the notices hold one of this kind at all.
bool any(const std::vector<FloorNotice> &notices, FloorNoticeKind kind) {
  return std::any_of(notices.begin(), notices.end(), [&](const FloorNotice &n) { return n.kind == kind; });
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.4.1 to 6.3.4.3: the general state machine of a call, 'G: Transmit Idle', and T2 (Transmit
// Idle) with C2.
void idle_and_t2() {
  const auto options = video_options();
  assert(options.idle_retry_ms == 1000 && options.max_idle_transmissions == 3 && options.revoke_retry_ms == 500 &&
         options.grant_retry_ms == 1000 && options.max_grant_transmissions == 3 && options.queue_enabled);

  // TS 24.581 6.3.4.1 p14: one 'general transmission control operation' per MCVideo call: each call session has its
  // own arbitrator, which arbitrates every participant of that call and no other.
  FloorArbitrator call({"a", "b", "c"}, options), other({"a", "d"}, options);
  // TS 24.581 6.3.4.2.2 p2 3.a.ii.: a call not granting an implicit request at its establishment is in 'G: Transmit
  // Idle'.
  assert(call.state() == FloorState::Idle && !call.owner());
  // TS 24.581 6.3.5.2.2 p1 2.b.i.: a participant of a call initiated without an implicit request is in 'U: not
  // permitted and Transmit Idle'.
  // TS 24.581 6.3.5.3.2 p1 1.: the state set for the associated participant.
  assert(user_state(call, "a") == U::NotPermittedIdle && user_state(call, "c") == U::NotPermittedIdle);
  (void)other.request("a", 0);
  assert(other.owner() == "a" && call.state() == FloorState::Idle && !call.owner());

  // TS 24.581 6.3.4.1 p15 3.: a message without a procedure in the state (a release from a participant that has
  // nothing to release, media from a participant without permission) leaves the general state as it is.
  assert(call.release("b", 10).empty() && call.state() == FloorState::Idle);
  call.media_received("b", 10);
  assert(call.state() == FloorState::Idle && !call.owner());
  // TS 24.581 6.3.5.1 p21 3.: and the participant's state as well.
  assert(user_state(call, "b") == U::NotPermittedIdle);
  // TS 24.581 6.3.5.3.7 p1 3.: a Transmission End Request in 'U: not permitted and Transmit Idle' checks for a queued
  // request of the participant (there is none: the queue is empty in 'G: Transmit Idle').
  // TS 24.581 6.3.5.3.7 p1 5.: and the participant stays in 'U: not permitted and Transmit Idle'.
  assert(call.release("c", 20).empty() && call.queued_requests().empty() && user_state(call, "c") == U::NotPermittedIdle);

  // A transmission that ends brings 'G: Transmit Idle' again (TS 24.581 clause 6.3.4.4.6) with Transmission Idle to
  // every participant.
  (void)call.request("a", 1000);
  call.media_received("a", 1000);
  const auto idle = call.release("a", 2000);
  assert(has(idle, FloorNoticeKind::Idle, "a") && has(idle, FloorNoticeKind::Idle, "b") &&
         has(idle, FloorNoticeKind::Idle, "c"));
  // TS 24.581 6.3.4.3.2 p1 1.d.: the general state is 'G: Transmit Idle'.
  assert(call.state() == FloorState::Idle && !call.owner());
  // TS 24.581 6.3.4.3.2 p1 1.b.: T2 (Transmit Idle) started and C2 set to 1: Transmission Idle again once T2 expires.
  assert(call.tick(2999).empty());
  auto again = call.tick(3000);
  assert(again.size() == 3 && std::all_of(again.begin(), again.end(), [](const FloorNotice &n) {
           return n.kind == FloorNoticeKind::Idle;
         }));
  // TS 24.581 6.3.4.3.4 p1 1.: on T2 expiry, T2 restarted and C2 incremented while C2 has not reached its upper limit
  // (3): one more Transmission Idle T2 later, then none.
  assert(call.tick(3999).empty() && call.tick(4000).size() == 3);
  assert(call.tick(5000).empty() && call.tick(9000).empty());
  // TS 24.581 6.3.4.3.4 p1 3.: the general state stays 'G: Transmit Idle'.
  assert(call.state() == FloorState::Idle);
  // TS 24.581 6.3.5.3.10 p1 3.: a participant sent Transmission Idle stays in 'U: not permitted and Transmit Idle'.
  assert(user_state(call, "b") == U::NotPermittedIdle);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.4.3.3, 6.3.4.4.2 and 6.3.5.2.2: a Transmission Request (or an implicit one) granted in 'G:
// Transmit Idle', and a participant joining a call.
void grant_from_idle() {
  // TS 24.581 6.3.5.2.2 p1 1.b.: the initiator of a call with an implicit Transmission request: the request is
  // processed as a Transmission Request in the new call (McvideoServer::initial_service_state), and the initiator is
  // in 'U: permitted'.
  {
    FloorArbitrator call({"a", "b"}, video_options());
    const auto granted = call.request("a", 0, 0, true);
    assert(has(granted, FloorNoticeKind::Granted, "a"));
    assert(user_state(call, "a") == U::Permitted);
  }

  FloorArbitrator call({"a", "b", "c"}, video_options());
  call.start_idle(0);
  // TS 24.581 6.3.4.3.3 p1 2.b.: a rejected Transmission Request (here of a participant the call does not
  // authorise, cause #255) leaves 'G: Transmit Idle'.
  const auto refused = call.request("z", 100, 0, true);
  assert(refused.size() == 1 && refused[0].kind == FloorNoticeKind::Denied && call.state() == FloorState::Idle);
  // TS 24.581 6.3.5.3.6 p1 3.: the participant sent the Transmission Reject stays in 'U: not permitted and Transmit
  // Idle'.
  // TS 24.581 6.3.5.3.4 p1 3.: so after its Transmission Media Request.
  assert(user_state(call, "z") == U::NotPermittedIdle);

  // TS 24.581 6.3.5.2.2 p1 3.a.ii.: an implicit request into an existing call that nobody transmits in is processed as
  // a Transmission Request: the participant is in 'U: permitted'.
  const auto granted = call.request("a", 200, 2, true);
  assert(has(granted, FloorNoticeKind::Granted, "a") && has(granted, FloorNoticeKind::Taken, "b") &&
         has(granted, FloorNoticeKind::Taken, "c"));
  assert(user_state(call, "a") == U::Permitted);
  // TS 24.581 6.3.4.3.3 p1 3.c.: the User Id of the granted transmitting user is stored.
  assert(call.owner() == "a" && call.admitted_priority("a") == 2);
  // TS 24.581 6.3.4.3.3 p1 3.e.: 'G: Transmit Taken'.
  // TS 24.581 6.3.4.4.2 p1 4.: the state entered.
  assert(call.state() == FloorState::Taken);
  // TS 24.581 6.3.5.3.5 p1 3.: the participant forwarded the Transmission Grant is in 'U: permitted'.
  // TS 24.581 6.3.5.5.2 p1 1.: the state set for the associated participant.
  assert(user_state(call, "a") == U::Permitted);
  // TS 24.581 6.3.5.4.2 p1 1.: every other participant is in 'U: not permitted and Transmit Taken'.
  assert(user_state(call, "b") == U::NotPermittedTaken && user_state(call, "c") == U::NotPermittedTaken);
  // TS 24.581 6.3.4.4.2 p1 2.: T4 (Transmission Grant) only for a request that was queued: this grant is not sent
  // again.
  // TS 24.581 6.3.4.3.3 p1 3.b.: T2 (Transmission Idle, started at 0) stopped: no Transmission Idle while the
  // transmission goes on.
  const auto later = call.tick(1200);
  assert(!any(later, FloorNoticeKind::Granted) && !any(later, FloorNoticeKind::Idle));
  call.media_received("a", 1900);
  assert(!any(call.tick(2000), FloorNoticeKind::Idle) && call.state() == FloorState::Taken);
  // TS 24.581 6.3.4.4.5 p1 3.: RTP media of the permitted participant: 'G: Transmit Taken' stays.
  call.media_received("a", 2500);
  assert(call.state() == FloorState::Taken && call.owner() == "a");

  // TS 24.581 6.3.4.4.8 p1 2.: a Transmission Request of the permitted participant changes nothing in the
  // arbitration (the server sends the Transmission Granted again, McvideoServer::transmission_packet): 'G: Transmit
  // Taken' stays.
  assert(call.request("a", 2600, 2, true).empty() && call.state() == FloorState::Taken && call.owner() == "a");
  // TS 24.581 6.3.5.5.7 p1 2.: the participant stays in 'U: permitted'.
  assert(user_state(call, "a") == U::Permitted);

  // A participant that joins the call is told the state (McServer::complete_setup, FloorArbitrator::add).
  // TS 24.581 6.3.5.2.2 p1 2.c.i.: other participants have the permission to send media: 'U: not permitted and
  // Transmit Taken'.
  // TS 24.581 6.3.5.2.2 p1 4.a.i.: so for a participant invited to the call.
  // TS 24.581 6.3.5.2.2 p1 3.d.i.: so for an implicit request without queueing into a call with a transmitter (the
  // server does not grant an implicit request while another participant transmits).
  // TS 24.581 6.3.5.2.2 p1 3.c.v.: so with queueing (the server does not queue that request, see the evidence).
  const auto taken = call.add("d");
  assert(taken.size() == 1 && taken[0].kind == FloorNoticeKind::Taken && taken[0].participant == "a");
  assert(user_state(call, "d") == U::NotPermittedTaken);
  // TS 24.581 6.3.5.2.2 p1 2.a.ii.: a participant rejoining a call that nobody transmits in: 'U: not permitted and
  // Transmit Idle'.
  // TS 24.581 6.3.5.2.2 p1 4.b.ii.: so for a participant invited to such a call.
  FloorArbitrator quiet({"a"}, video_options());
  const auto idle = quiet.add("e");
  assert(idle.size() == 1 && idle[0].kind == FloorNoticeKind::Idle && user_state(quiet, "e") == U::NotPermittedIdle);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.4.4.6, 6.3.4.4.11, 6.3.5.4.4 to 6.3.5.4.9 and 6.3.4.3.2 step 2: requests in 'G: Transmit
// Taken', the transmission request queue, and T4 (Transmission Grant).
void taken_and_queue() {
  FloorArbitrator call({"a", "b", "c", "d"}, video_options());
  (void)call.request("a", 0, 1, true);
  call.media_received("a", 0);

  // Without queueing, a request in 'G: Transmit Taken' is rejected with cause #1.
  const auto rejected = call.request("c", 100, 1, false);
  assert(rejected.size() == 1 && rejected[0].kind == FloorNoticeKind::Denied && rejected[0].reject_cause == 1);
  // TS 24.581 6.3.4.4.7A p1 2.b.: the general state stays 'G: Transmit Taken'.
  assert(call.state() == FloorState::Taken && call.owner() == "a");
  // TS 24.581 6.3.5.4.4 p1 3.: the requester stays in 'U: not permitted and Transmit Taken'.
  // TS 24.581 6.3.5.4.4 p5 3.: so without queueing and without pre-emptive priority.
  assert(user_state(call, "c") == U::NotPermittedTaken);

  // With queueing, the request is queued (Queue Position Info).
  const auto queued = call.request("b", 200, 1, true);
  assert(queued.size() == 1 && queued[0].kind == FloorNoticeKind::QueuePosition && queued[0].queue_position == 1);
  // TS 24.581 6.3.5.4.4 p6 1.c.: the queued requester stays in 'U: not permitted and Transmit Taken'.
  assert(user_state(call, "b") == U::NotPermittedTaken);
  // TS 24.581 6.3.5.4.4 p3 3.: a further request of the participant is checked against its queued one: the queued
  // request is updated, not queued twice.
  const auto requeued = call.request("b", 300, 1, true);
  assert(requeued.size() == 1 && requeued[0].queue_position == 1 && call.queued_requests().size() == 1);
  // TS 24.581 6.3.5.4.4 p3 4.b.: with a queued request of the same priority the participant stays in 'U: not
  // permitted and Transmit Taken'.
  assert(user_state(call, "b") == U::NotPermittedTaken && call.state() == FloorState::Taken);
  // TS 24.581 6.3.5.4.7 p1 3.: a Transmission Queue Position Request is answered with the Queue Info and the
  // participant stays in 'U: not permitted and Transmit Taken'.
  const auto position = call.queue_position("b");
  assert(position.queue_position == 1 && position.priority == 1 && user_state(call, "b") == U::NotPermittedTaken);

  // TS 24.581 6.3.5.4.5 p1 3.: a Transmission End Request of a participant that has no queued request leaves it in
  // 'U: not permitted and Transmit Taken'.
  assert(call.release("c", 400).empty() && user_state(call, "c") == U::NotPermittedTaken);
  (void)call.request("d", 450, 1, true);
  assert(call.queued_requests().size() == 2);
  // TS 24.581 6.3.5.4.5 p2 2.: a Transmission End Request of a queued participant is checked against the queue (its
  // request leaves it).
  assert(call.release("d", 500).empty() && call.queued_requests().size() == 1 && call.queue_position("d").queue_position == 254);
  // TS 24.581 6.3.5.4.5 p2 6.: and the participant stays in 'U: not permitted and Transmit Taken'.
  assert(user_state(call, "d") == U::NotPermittedTaken && call.owner() == "a");

  // The transmitter ends its transmission (Transmission End Request, McvideoServer::transmission_packet releases it).
  const auto next = call.release("a", 1000);
  // TS 24.581 6.3.4.3.2 p1 2.b.: the request at the top of the queue is removed from it.
  assert(call.queued_requests().empty());
  // TS 24.581 6.3.4.3.2 p1 2.c.: the User Id of the user it grants is stored.
  assert(call.owner() == "b" && has(next, FloorNoticeKind::Granted, "b"));
  // TS 24.581 6.3.4.3.2 p1 2.e.: 'G: Transmit Taken' with respect to that participant.
  assert(call.state() == FloorState::Taken && has(next, FloorNoticeKind::Taken, "a"));
  // TS 24.581 6.3.5.4.9 p1 3.: the participant forwarded the Transmission Grant is in 'U: permitted'.
  assert(user_state(call, "b") == U::Permitted);
  // The participant that ended its transmission is, the queued request granted, in 'U: not permitted and Transmit
  // Taken' at once.
  assert(user_state(call, "a") == U::NotPermittedTaken);

  // TS 24.581 6.3.4.4.2 p1 2.: the request was queued: T4 (Transmission Grant) started with C4 at 1, the
  // Transmission Granted is sent again at its expiry.
  assert(call.tick(1999).empty());
  auto resent = call.tick(2000);
  assert(resent.size() == 1 && resent[0].kind == FloorNoticeKind::Granted && resent[0].recipient == "b");
  // TS 24.581 6.3.4.4.9 p1 2.: T4 started again and C4 incremented while below its upper limit (3).
  assert(call.tick(2999).empty() && call.tick(3000).size() == 1);
  // TS 24.581 6.3.4.4.10 p1 1.: T4 expired N times: no more Transmission Granted, 'G: Transmit Taken' stays.
  assert(call.tick(3500).empty() && call.tick(4000).empty() && call.tick(6000).empty());
  assert(call.state() == FloorState::Taken);
  // TS 24.581 6.3.4.4.9 p1 3.: the state stayed 'G: Transmit Taken' all along.
  assert(call.owner() == "b");

  // TS 24.581 6.3.4.4.5 p1 1.: RTP media of the permitted participant stops T4.
  {
    FloorArbitrator media({"a", "b"}, video_options());
    (void)media.request("a", 0);
    (void)media.request("b", 1, 0, true);
    (void)media.release("a", 10);
    media.media_received("b", 500);
    assert(media.tick(1010).empty() && media.tick(2010).empty() && media.owner() == "b");
  }
  // TS 24.581 6.3.4.4.6 p1 3.: a Transmission End Request stops T4.
  // TS 24.581 6.3.4.4.6 p1 5.: the one transmission ended (Cx at its lower limit), 'G: Transmit Idle' is entered.
  {
    FloorArbitrator ended({"a", "b"}, video_options());
    (void)ended.request("a", 0);
    (void)ended.request("b", 1, 0, true);
    (void)ended.release("a", 10);
    const auto idle = ended.release("b", 500);
    assert(has(idle, FloorNoticeKind::Idle, "a") && has(idle, FloorNoticeKind::Idle, "b"));
    assert(ended.state() == FloorState::Idle && !any(ended.tick(1010), FloorNoticeKind::Granted));
    // TS 24.581 6.3.5.5.3a p1 2.: the participant sent the Transmission End Response is in 'U: not permitted and
    // Transmit Idle'.
    assert(user_state(ended, "b") == U::NotPermittedIdle);
    // TS 24.581 6.3.5.4.3 p1 3.: a participant in 'U: not permitted and Transmit Taken' sent Transmission Idle is in
    // 'U: not permitted and Transmit Idle'.
    assert(user_state(ended, "a") == U::NotPermittedIdle);
  }
  // TS 24.581 6.3.5.5.4 p1 1.: the permission ends without a request of the participant (no RTP media for the end
  // of RTP media timer): Transmission Idle, and the participant is in 'U: not permitted and Transmit Idle'.
  {
    FloorArbitrator silent({"a", "b"}, video_options());
    (void)silent.request("a", 0);
    assert(silent.tick(9999).empty());
    const auto idle = silent.tick(10000);
    assert(has(idle, FloorNoticeKind::Idle, "a") && user_state(silent, "a") == U::NotPermittedIdle);
  }
  // TS 24.581 6.3.4.4.11 p1 1.: the permitted client starts to disconnect (its leg leaves the call,
  // McServer::release_departed_leg): with the one transmission ended, 'G: Transmit Idle'.
  // TS 24.581 6.3.5.8.2 p1 5.: the indication to the arbitration logic that the client has started to disconnect.
  {
    FloorArbitrator gone({"a", "b"}, video_options());
    (void)gone.request("a", 0);
    const auto idle = gone.remove("a", 100);
    assert(has(idle, FloorNoticeKind::Idle, "b") && gone.state() == FloorState::Idle && !gone.is_authorized("a"));
  }
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.4.4.7, 6.3.4.4.12, 6.3.4.3.6 and 6.3.4.5: pre-emption (an explicit request with pre-emptive
// priority, or the implicit request of an upgrade to an emergency or imminent peril call), 'G: pending Transmission
// Revoke' and T3 (Transmission Revoke).
void preemption_and_revoke() {
  FloorArbitrator call({"a", "b", "c"}, video_options());
  (void)call.request("a", 0);
  (void)call.request("b", 1, 0, true);
  (void)call.release("a", 10); // b granted from the queue: T4 runs (no media from b yet)

  // A pre-emptive request of c (the effective priority of an emergency user, McvideoServer::transmission_packet).
  const auto preempt = call.request("c", 100, 0, true, 3);
  assert(has(preempt, FloorNoticeKind::Revoke, "b") && preempt[0].reject_cause == 4);
  assert(has(preempt, FloorNoticeKind::QueuePosition, "c"));
  // TS 24.581 6.3.4.4.7A p2 2.d.: 'G: pending Transmission Revoke'.
  // TS 24.581 6.3.4.5.2 p1 2.: the general state set.
  assert(call.state() == FloorState::PendingRevoke && call.owner() == "b");
  // TS 24.581 6.3.5.4.4 p3 5.b.: the pre-emptive requester stays in 'U: not permitted and Transmit Taken'.
  assert(user_state(call, "c") == U::NotPermittedTaken);
  // TS 24.581 6.3.5.5.5 p1 2.: the participant forwarded the Transmission Revoke is in 'U pending Transmit Revoke'.
  // TS 24.581 6.3.5.6.2 p1 2.: the state entered.
  assert(user_state(call, "b") == U::PendingRevoke);
  // TS 24.581 6.3.4.4.7A p2 2.b.: T4 (Transmission Grant) stopped: the grant of b is not sent again.
  // TS 24.581 6.3.5.6.2 p1 1.: T3 (Transmission Revoke) started: the Transmission Revoke is sent again at its expiry.
  assert(call.tick(599).empty());
  auto revoke = call.tick(600);
  assert(revoke.size() == 1 && revoke[0].kind == FloorNoticeKind::Revoke && revoke[0].reject_cause == 4);
  assert(!any(call.tick(1010), FloorNoticeKind::Granted));
  // TS 24.581 6.3.5.6.3 p1 2.: T3 started again on its expiry.
  assert(call.tick(1099).empty() && call.tick(1100).size() == 1);
  // TS 24.581 6.3.5.6.3 p1 3.: the participant stays in 'U: pending Transmit Revoke'.
  assert(user_state(call, "b") == U::PendingRevoke);
  // TS 24.581 6.3.4.5.3 p1 2.: RTP media of the revoked participant: 'G: pending Transmission Revoke' stays.
  call.media_received("b", 1200);
  assert(call.state() == FloorState::PendingRevoke);
  // TS 24.581 6.3.5.6.4 p1 2.: and the participant stays in 'U: pending Transmit Revoke'.
  assert(user_state(call, "b") == U::PendingRevoke);
  // The grace after the revoke ends: the pre-emptive request is granted.
  const auto granted = call.tick(3100);
  assert(has(granted, FloorNoticeKind::Granted, "c") && call.owner() == "c" && call.state() == FloorState::Taken);
  // TS 24.581 6.3.5.6.7 p1 3.: the revoked participant sent the Media Transmission Notification (Taken) of the new
  // transmission is in 'U: not permitted and Transmit Taken'.
  assert(has(granted, FloorNoticeKind::Taken, "b") && user_state(call, "b") == U::NotPermittedTaken);

  // The implicit request of an upgrade to an emergency call while another participant transmits.
  {
    FloorArbitrator upgrade({"a", "b"}, video_options());
    (void)upgrade.request("a", 0);
    (void)upgrade.request("b", 1, 0, true);
    (void)upgrade.release("a", 10); // b granted from the queue, T4 running
    assert(upgrade_floor_outcome(2, true) == UpgradeFloorOutcome::request);
    const auto out = upgrade.request("a", 100, 0, true, 3);
    assert(has(out, FloorNoticeKind::Revoke, "b") && out[0].reject_cause == 4);
    // TS 24.581 6.3.4.4.12 p1 2.d.: 'G: pending Transmission Revoke'.
    assert(upgrade.state() == FloorState::PendingRevoke);
    // TS 24.581 6.3.4.4.12 p1 2.b.: T4 stopped.
    assert(!any(upgrade.tick(1010), FloorNoticeKind::Granted));
    // TS 24.581 6.3.5.4.8 p1 2.: the upgraded participant stays in 'U: not permitted and Transmit Taken'.
    assert(user_state(upgrade, "a") == U::NotPermittedTaken);
  }
  // The implicit request of an upgrade in 'G: Transmit Idle'.
  {
    FloorArbitrator alone({"a"}, video_options());
    alone.start_idle(0);
    // Only one participant: rejected with cause #3, the arbitration untouched (McvideoServer::upgrade_floor_request).
    assert(upgrade_floor_outcome(1, false) == UpgradeFloorOutcome::deny_only_participant);
    // TS 24.581 6.3.4.3.6 p1 2.b.: 'G: Transmit Idle' stays.
    assert(alone.state() == FloorState::Idle);
    // TS 24.581 6.3.5.3.9 p1 2.: the participant stays in 'U: not permitted and Transmit Idle'.
    assert(user_state(alone, "a") == U::NotPermittedIdle);

    FloorArbitrator two({"a", "b"}, video_options());
    two.start_idle(0);
    assert(upgrade_floor_outcome(2, false) == UpgradeFloorOutcome::request);
    const auto out = two.request("a", 100, 0, true, 3);
    assert(has(out, FloorNoticeKind::Granted, "a"));
    // TS 24.581 6.3.4.3.6 p1 3.c.: the User Id of the granted user stored.
    assert(two.owner() == "a");
    // TS 24.581 6.3.4.3.6 p1 3.e.: 'G: Transmit Taken'.
    assert(two.state() == FloorState::Taken);
    // TS 24.581 6.3.4.3.6 p1 3.b.: T2 (Transmit Idle) stopped.
    two.media_received("a", 900);
    assert(!any(two.tick(1000), FloorNoticeKind::Idle) && !any(two.tick(1500), FloorNoticeKind::Idle));
  }

  // TS 24.581 6.3.5.4.4 p4 (MV.tc.18): b transmits (not pre-emptive); c (queueing) upgrades first: its pre-emptive
  // request revokes b and is queued (p3 5.); a (no queueing) upgrades next while c's pre-emptive request is queued.
  {
    FloorArbitrator call({"a", "b", "c", "d"}, video_options());
    (void)call.request("b", 0);
    const auto first = call.request("c", 100, 0, true, 3);
    assert(has(first, FloorNoticeKind::Revoke, "b") && has(first, FloorNoticeKind::QueuePosition, "c"));
    const auto second = call.request("a", 150, 0, false, 3);
    // TS 24.581 6.3.5.4.4 p4 1.a., 1.a.i.: Transmission Reject with cause #1 (Another MCVideo client has permission).
    assert(second.size() == 1 && second[0].kind == FloorNoticeKind::Denied && second[0].recipient == "a" &&
           second[0].reject_cause == 1);
    // TS 24.581 6.3.5.4.4 p4 3.: 'U: not permitted and Transmit Taken' stays; a is not queued, b not revoked again.
    assert(user_state(call, "a") == U::NotPermittedTaken && call.queued_requests().size() == 1);
    assert(call.state() == FloorState::PendingRevoke && call.owner() == "b");
    // A queue-capable pre-emptive requester (no clause covers it) stays queued behind c, as before.
    const auto third = call.request("d", 160, 0, true, 3);
    assert(has(third, FloorNoticeKind::QueuePosition, "d") && !any(third, FloorNoticeKind::Revoke) &&
           call.queued_requests().size() == 2 && call.queued_requests()[0].participant == "c");
    // b ends: c is granted, a was never queued.
    const auto next = call.release("b", 200);
    assert(has(next, FloorNoticeKind::Granted, "c"));
    // The transmitter c is pre-emptive now: a's further pre-emptive request is rejected with cause #1 (p4, second
    // condition), as before.
    const auto again = call.request("a", 210, 0, false, 3);
    assert(again.size() == 1 && again[0].kind == FloorNoticeKind::Denied && again[0].reject_cause == 1);
  }

  // The transmission time ends (T2 Stop transmitting, max_talk_ms): Transmission Revoke with cause #2 and no queue.
  {
    FloorArbitrator timed({"a", "b"}, video_options(2000));
    (void)timed.request("a", 0);
    for (std::uint64_t t = 0; t <= 2000; t += 500) timed.media_received("a", t);
    const auto revoked = timed.tick(2000);
    assert(has(revoked, FloorNoticeKind::Revoke, "a") && user_state(timed, "a") == U::PendingRevoke);
    // The participant answers with a Transmission End Response (or a Transmission End Request): released
    // (McvideoServer::transmission_packet).
    // TS 24.581 6.3.5.6.5 p1 2.b.: the participant's Transmission End Request is forwarded to the arbitration with the
    // participant still in 'U: pending Transmit Revoke': the interface keeps no state of its own and nothing on the
    // way changes it (McvideoServer::transmission_packet sends the Transmission End Response of the arbitration, then
    // calls release with the owner still the participant and the general state 'G: pending Transmission Revoke').
    // Only the arbitration's answer, its Transmission End Response, moves it on (6.3.5.6.5a p1 2., below).
    assert(user_state(timed, "a") == U::PendingRevoke && timed.state() == FloorState::PendingRevoke &&
           timed.owner() == "a");
    const auto idle = timed.release("a", 2200);
    assert(has(idle, FloorNoticeKind::Idle, "b"));
    // TS 24.581 6.3.5.6.8 p1 4.: 'U: not permitted and Transmit Idle'.
    assert(user_state(timed, "a") == U::NotPermittedIdle);
    // TS 24.581 6.3.5.6.8 p1 2.: T3 (Transmission Revoke) stopped: no Transmission Revoke again.
    assert(!any(timed.tick(2500), FloorNoticeKind::Revoke) && !any(timed.tick(3000), FloorNoticeKind::Revoke));
    // TS 24.581 6.3.5.6.5a p1 2.: the participant sent the Transmission End Response is in 'U: not permitted and
    // Transmit Idle'.
    assert(user_state(timed, "a") == U::NotPermittedIdle && timed.state() == FloorState::Idle);
  }
  // TS 24.581 6.3.5.6.6 p1 3.: the revoke's grace ends with no request queued: Transmission Idle, and the revoked
  // participant is in 'U: not permitted and Transmit Idle'.
  {
    FloorArbitrator timed({"a", "b"}, video_options(2000));
    (void)timed.request("a", 0);
    for (std::uint64_t t = 0; t <= 2000; t += 500) timed.media_received("a", t);
    (void)timed.tick(2000);
    for (std::uint64_t t = 2500; t <= 4500; t += 500) timed.media_received("a", t);
    const auto idle = timed.tick(5000);
    assert(has(idle, FloorNoticeKind::Idle, "a") && user_state(timed, "a") == U::NotPermittedIdle);
  }
}

//------------------------------------------------------------------------------
// Helper: deterministic temporary identifiers: 7, 7 again (a used one is drawn again), then the largest one.
std::uint32_t next_reference() {
  static const std::uint32_t values[] = {7, 7, 4294967295u, 9, 10, 11, 12, 13};
  static unsigned index = 0;
  return values[index++ % 8];
}

//------------------------------------------------------------------------------
// Helper: the field of the given ID, or nullptr.
const FloorField *field(const transmission::Packet &packet, transmission::Field id) {
  return transmission::find(packet, id);
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.5: the transmission control server interface and the transmission participant interfaces of the
// non-controlling MCVideo function.
void non_controlling() {
  using namespace mcx::transmission;
  using State = NonControllingRelay::State;
  const std::string carol = "sip:carol@mcx.test", dave = "sip:dave@mcx.test", erin = "sip:erin@mcx.test";
  NonControllingTransmission relay(next_reference);

  // Two clients of the group accepted the invitation to the group session.
  relay.add(carol, true);
  relay.add(dave, false, "unknown", true);
  // TS 24.581 6.5.2.2 p1 2.a.: a temporary identifier for each, from the generator (the server's random 32-bit
  // values, McvideoServer::make_non_controlling); one in use is drawn again.
  // TS 24.581 6.5.2.2 p1 2.b.: the association between the identifier and the participant interface.
  assert(relay.reference(carol) == 7u && relay.reference(dave) == 4294967295u);
  assert(relay.track(dave).references == std::vector<std::uint32_t>{4294967295u});
  // TS 24.581 6.5.2.2 p2: the participant interface of a client that accepted acts as clause 6.5.5 says.
  // TS 24.581 6.5.5.2.2 p1 1.: 'P: has no permission'.
  assert(relay.state(carol) == State::NoPermission && relay.state(dave) == State::NoPermission);

  // TS 24.581 6.5.2.2 p1 3.: the interface acts as clause 6.5.4 says: a Transmission Request goes to the controlling
  // function with the Track Info naming the client.
  auto out = relay.from_client(carol, {Type::Request, false, 9, {priority_field(2)}});
  assert(out.upstream.size() == 1 && read_track_info(*field(out.upstream[0], Field::TrackInfo)).references ==
                                         std::vector<std::uint32_t>{7});
  // TS 24.581 6.5.4.2 p1 2.: the client negotiated queueing (<Queueing Capability> '1'): its request is in the
  // passive transmission request queue.
  assert(relay.passive_queue() == std::vector<std::string>{carol});
  // TS 24.581 6.5.5.3.4 p1 2.: the client stays in 'P: has no permission'.
  assert(relay.state(carol) == State::NoPermission);
  // TS 24.581 6.5.2.2 p1 2.d.: the client that asked for privacy has no User ID in its request.
  out = relay.from_client(dave, {Type::Request, false, 9, {}});
  assert(out.upstream.size() == 1 && !field(out.upstream[0], Field::UserId) &&
         read_track_info(*field(out.upstream[0], Field::TrackInfo)).queueing == 0);
  // A client without queueing ('0') is not in the passive queue.
  assert(relay.passive_queue().size() == 1);
  // TS 24.581 6.5.5.3.8 p1 2.: a Queue Position Request goes up and the client stays in 'P: has no permission'.
  out = relay.from_client(carol, {Type::QueuePositionRequest, false, 9, {}});
  assert(out.upstream.size() == 1 && out.upstream[0].type == Type::QueuePositionRequest &&
         relay.state(carol) == State::NoPermission);

  // TS 24.581 6.5.4.11 p1 1.: the Queue Position Info goes to the client the last <Participant Reference> names.
  out = relay.from_controlling({Type::QueuePositionInfo, true, 3, {queue_info_field(1, 2), track_info_field({1, "unknown", {7}})}});
  assert(out.downstream.size() == 1 && out.downstream[0].first == carol);
  // TS 24.581 6.5.5.3.7 p1 2.: the acknowledgement it asks for is recorded as expected: the client's Transmission
  // control Ack goes up once.
  assert(relay.from_client(carol, transmission_ack(Type::QueuePositionInfo, 0)).upstream.size() == 1);
  assert(relay.from_client(carol, transmission_ack(Type::QueuePositionInfo, 0)).upstream.empty());
  // TS 24.581 6.5.5.3.7 p1 3.: 'P: has no permission' stays.
  assert(relay.state(carol) == State::NoPermission);

  // TS 24.581 6.5.4.7 p1 1.: the Transmission Rejected goes to the client the last reference names.
  out = relay.from_controlling({Type::Rejected, true, 3, {reject_cause_field(1), track_info_field({0, "unknown", {4294967295u}})}});
  assert(out.downstream.size() == 1 && out.downstream[0].first == dave);
  // TS 24.581 6.5.5.3.6 p1 2.: the acknowledgement it asks for is expected.
  assert(relay.from_client(dave, transmission_ack(Type::Rejected, 0)).upstream.size() == 1);
  // TS 24.581 6.5.5.3.6 p1 3.: 'P: has no permission' stays.
  assert(relay.state(dave) == State::NoPermission);

  // TS 24.581 6.5.4.9 p1 1.a.: a Media Transmission Notification with a Track Info field goes to the client its last
  // reference names.
  out = relay.from_controlling(
      {Type::MediaTransmissionNotification, true, 3,
       {transmitting_user_field("sip:alice@mcx.test"), track_info_field({0, "unknown", {4294967295u}})}});
  assert(out.downstream.size() == 1 && out.downstream[0].first == dave && out.downstream[0].second.ack_required);
  // TS 24.581 6.5.4.9 p1 1.b.A.: one <Participant Reference>: the Track Info field is removed.
  // TS 24.581 6.5.4.9 p1 1.b.B.: the local Message Sequence Number increased by 1 (dave's first: 1).
  // TS 24.581 6.5.4.9 p1 1.d.: sent to that participant interface.
  assert(!field(out.downstream[0].second, Field::TrackInfo) &&
         read_message_sequence(*field(out.downstream[0].second, Field::MessageSequence)) == 1);
  // TS 24.581 6.5.5.3.3 p1 2.: the acknowledgement it asks for is expected.
  assert(relay.from_client(dave, transmission_ack(Type::MediaTransmissionNotification, 0)).upstream.size() == 1);
  // TS 24.581 6.5.5.3.3 p1 3.: 'P: has no permission' stays.
  assert(relay.state(dave) == State::NoPermission);

  // TS 24.581 6.5.4.8 p1 1.a.: a Transmission Idle with a Track Info field goes to the client its last reference
  // names.
  out = relay.from_controlling({Type::Idle, true, 3, {track_info_field({0, "unknown", {4294967295u}})}});
  assert(out.downstream.size() == 1 && out.downstream[0].first == dave);
  // TS 24.581 6.5.2.2 p1 1.: the message sequence number the interface keeps: the Transmission Idle carries it
  // increased by 1 (the client had a notification with 1 before).
  assert(read_message_sequence(*field(out.downstream[0].second, Field::MessageSequence)) == 2);
  // TS 24.581 6.5.4.8 p1 1.b.i.A.: one <Participant Reference>: the Track Info field is removed.
  // TS 24.581 6.5.4.8 p1 1.b.i.B.: TS 24.581 6.5.4.8 p1 1.b.i.C.: the stored number increased, sent increased by 1.
  // TS 24.581 6.5.4.8 p1 1.c.: sent to that participant interface.
  // TS 24.581 6.5.5.3.2 p1 1.: sent to the transmission participant.
  assert(!field(out.downstream[0].second, Field::TrackInfo) && out.downstream[0].second.type == Type::Idle);
  // TS 24.581 6.5.5.3.2 p1 2.: the acknowledgement it asks for is expected.
  assert(relay.from_client(dave, transmission_ack(Type::Idle, 0)).upstream.size() == 1);
  // TS 24.581 6.5.5.3.2 p1 3.: 'P: has no permission' stays.
  assert(relay.state(dave) == State::NoPermission);
  // TS 24.581 6.5.4.8 p1 1.b.ii.: more than one <Participant Reference> (a client behind a further non-controlling
  // function): only the last is removed; the Message Sequence Number goes on (3).
  out = relay.from_controlling({Type::Idle, false, 3, {track_info_field({0, "unknown", {42u, 4294967295u}})}});
  assert(out.downstream.size() == 1 && out.downstream[0].first == dave &&
         read_track_info(*field(out.downstream[0].second, Field::TrackInfo)).references ==
             std::vector<std::uint32_t>{42u} &&
         read_message_sequence(*field(out.downstream[0].second, Field::MessageSequence)) == 3);
  // TS 24.581 6.5.4.9 p1 1.c.: the same for a Media Transmission Notification (4).
  out = relay.from_controlling({Type::MediaTransmissionNotification, false, 3,
                                {transmitting_user_field("sip:alice@mcx.test"),
                                 track_info_field({0, "unknown", {42u, 4294967295u}})}});
  assert(out.downstream.size() == 1 && out.downstream[0].first == dave &&
         read_track_info(*field(out.downstream[0].second, Field::TrackInfo)).references ==
             std::vector<std::uint32_t>{42u} &&
         read_message_sequence(*field(out.downstream[0].second, Field::MessageSequence)) == 4);

  // TS 24.581 6.5.5.5.2 p1 1.b.: the indication is removed once the Ack went up: a second Ack is not forwarded.
  assert(relay.from_client(dave, transmission_ack(Type::Idle, 0)).upstream.empty());
  // TS 24.581 6.5.5.5.2 p1 2.: the client stays in its state.
  assert(relay.state(dave) == State::NoPermission);
  // TS 24.581 6.5.5.5.2 p2 1.: TS 24.581 6.5.5.5.2 p2 2.: a Transmission control Ack from the controlling function
  // goes to the client, whose state stays.
  out = relay.from_controlling({Type::Ack, false, 3, {source_field(2), track_info_field({0, "unknown", {4294967295u}})}});
  assert(out.downstream.size() == 1 && out.downstream[0].first == dave && relay.state(dave) == State::NoPermission);

  // TS 24.581 6.5.5.1 p14 3.: a message without a procedure (reception control) is discarded, the state stays.
  assert(relay.from_client(dave, {Type::ReceiveMediaRequest, false, 9, {}}).upstream.empty() &&
         relay.state(dave) == State::NoPermission);

  // Transmission Granted to carol.
  out = relay.from_controlling({Type::Granted,
                                true,
                                3,
                                {audio_ssrc_field(0xa1), video_ssrc_field(0xb2), track_info_field({1, "unknown", {7}})}});
  assert(out.downstream.size() == 2 && out.downstream[0].first == carol && out.downstream[0].second.type == Type::Granted);
  // TS 24.581 6.5.4.6 p1 3.: its request leaves the passive queue.
  assert(relay.passive_queue().empty());
  // TS 24.581 6.5.5.3.5 p1 3.: 'P: has permission'.
  assert(relay.state(carol) == State::HasPermission && relay.permitted(carol));
  // TS 24.581 6.5.5.3.5 p1 2.: the acknowledgement it asks for is expected.
  assert(relay.from_client(carol, transmission_ack(Type::Granted, 0)).upstream.size() == 1);
  // TS 24.581 6.5.2.2 p1 2.d.: the notification to the others names the granted user that did not ask for privacy.
  assert(read_transmitting_user(*field(out.downstream[1].second, Field::TransmittingUserId)) == carol);

  // TS 24.581 6.5.5.4.2 p1 2.: RTP media of the permitted client goes on (no revoke), 'P: has permission' stays.
  assert(!relay.unpermitted_media(carol) && relay.permitted(carol) && relay.state(carol) == State::HasPermission);
  // TS 24.581 6.5.5.4.4 p1 1.: TS 24.581 6.5.5.4.4 p1 2.: a Transmission control Ack from the controlling function goes to it, the state stays.
  out = relay.from_controlling({Type::Ack, false, 3, {source_field(2), track_info_field({1, "unknown", {7}})}});
  assert(out.downstream.size() == 1 && out.downstream[0].first == carol && relay.state(carol) == State::HasPermission);
  // TS 24.581 6.5.4.10 p1 1.: the Transmission Revoked goes to the client the last reference names.
  out = relay.from_controlling({Type::Revoked, true, 3, {reject_cause_field(2), track_info_field({1, "unknown", {7}})}});
  assert(out.downstream.size() == 1 && out.downstream[0].first == carol);
  // TS 24.581 6.5.5.4.7 p1 2.: the acknowledgement it asks for is expected.
  assert(relay.from_client(carol, transmission_ack(Type::Revoked, 0)).upstream.size() == 1);
  // TS 24.581 6.5.5.4.7 p1 3.: 'P: has permission' stays.
  assert(relay.state(carol) == State::HasPermission);
  // TS 24.581 6.5.5.4.3 p1 2.: a Transmission Release goes up and 'P: has permission' stays.
  relay.add(erin, true);
  (void)relay.from_client(erin, {Type::Request, false, 9, {}});
  assert(relay.passive_queue() == std::vector<std::string>{erin});
  out = relay.from_client(carol, {Type::Release, false, 9, {}});
  assert(out.upstream.size() == 1 && out.upstream[0].type == Type::Release && relay.state(carol) == State::HasPermission);
  // TS 24.581 6.5.4.3 p1 2.: a Transmission Release of a client with a request in the passive queue removes it.
  out = relay.from_client(erin, {Type::Release, false, 9, {}});
  assert(out.upstream.size() == 1 && relay.passive_queue().empty());
  // TS 24.581 6.5.4.7 p1 4.: a Transmission Rejected removes the client's request from the passive queue.
  (void)relay.from_client(erin, {Type::Request, false, 9, {}});
  (void)relay.from_controlling({Type::Rejected, false, 3, {reject_cause_field(1), track_info_field({1, "unknown", {*relay.reference(erin)}})}});
  assert(relay.passive_queue().empty());

  // TS 24.581 6.5.5.4.5 p1 3.: a Transmission Idle to the permitted client: 'P: has no permission'.
  out = relay.from_controlling({Type::Idle, true, 3, {track_info_field({1, "unknown", {7}})}});
  assert(out.downstream.size() == 1 && relay.state(carol) == State::NoPermission);
  // TS 24.581 6.5.5.4.5 p1 2.: the acknowledgement it asks for is expected.
  assert(relay.from_client(carol, transmission_ack(Type::Idle, 0)).upstream.size() == 1);
  // TS 24.581 6.5.5.4.6 p1 3.: a Media Transmission Notification to a permitted client: 'P: has no permission'.
  (void)relay.from_controlling({Type::Granted, false, 3, {track_info_field({1, "unknown", {7}})}});
  assert(relay.state(carol) == State::HasPermission);
  out = relay.from_controlling({Type::MediaTransmissionNotification, true, 3,
                                {transmitting_user_field(dave), track_info_field({1, "unknown", {7}})}});
  assert(out.downstream.size() == 1 && relay.state(carol) == State::NoPermission);
  // TS 24.581 6.5.5.4.6 p1 1.: the notification is sent to the permitted client.
  assert(out.downstream[0].first == carol && out.downstream[0].second.type == Type::MediaTransmissionNotification);
  // TS 24.581 6.5.5.4.6 p1 2.: the acknowledgement it asks for is expected.
  assert(relay.from_client(carol, transmission_ack(Type::MediaTransmissionNotification, 0)).upstream.size() == 1);

  // RTP media of a client in 'P: has no permission'.
  const auto revoked = relay.unpermitted_media(dave);
  assert(revoked && revoked->type == Type::Revoked);
  // TS 24.581 6.5.5.3.9 p2 2.: a Transmission Release is expected from it: no second Transmission Revoked until then.
  assert(!relay.unpermitted_media(dave));
  // TS 24.581 6.5.5.3.9 p2 3.: 'P: has no permission' stays.
  assert(relay.state(dave) == State::NoPermission);
  // TS 24.581 6.5.5.3.10 p1 3.: its Transmission Release (the expected one) leaves it in 'P: has no permission'.
  out = relay.from_client(dave, {Type::Release, false, 9, {}});
  assert(out.upstream.empty() && relay.state(dave) == State::NoPermission);

  // The function switches from the controlling mode: the transmitter keeps its permission.
  NonControllingTransmission merged(next_reference);
  merged.add(carol, true, "unknown", false, true, 4);
  merged.add(dave, false, "dispatcher", true);
  // TS 24.581 6.5.2.3.2 p1 3.c.: for each client the capabilities negotiated in "mc_queueing" and "mc_priority" are
  // stored (McServer::non_controlling_invite adds each leg with its queueing and its negotiated priority).
  {
    NonControllingTransmission prepared(next_reference);
    prepared.add(carol, true, "unknown", false, true, 4, std::uint8_t{6});
    prepared.add(dave, false, "dispatcher", true);
    assert(prepared.track(carol).queueing == 1 && prepared.track(dave).queueing == 0);
    assert(prepared.negotiated_priority(carol) == 6 && !prepared.negotiated_priority(dave));
  }
  // TS 24.581 6.5.2.3.2 p1 3.a.: a temporary identifier for each client.
  // TS 24.581 6.5.2.3.2 p1 3.b.: its association with the participant interface.
  assert(merged.reference(carol) && merged.reference(dave) && *merged.reference(carol) != *merged.reference(dave));
  assert(merged.track(carol).references == std::vector<std::uint32_t>{*merged.reference(carol)});
  // TS 24.581 6.5.2.3.2 p1 3.d.: the privacy the client asked for: no User ID in its request.
  out = merged.from_client(dave, {Type::Request, false, 9, {}});
  assert(!field(out.upstream[0], Field::UserId) &&
         read_track_info(*field(out.upstream[0], Field::TrackInfo)).participant_type == "dispatcher");
  // TS 24.581 6.5.2.3.3 p1 4.: the interface acts as clause 6.5.4 says (the request went up with its Track Info).
  assert(out.upstream.size() == 1 && field(out.upstream[0], Field::TrackInfo));
  assert(merged.talker() == carol);
  // TS 24.581 6.5.2.3.3 p2: a client that joins the session afterwards has a participant interface in 'P: has no
  // permission' (clause 6.5.5), told the last state given to every client.
  (void)merged.from_controlling({Type::Idle, false, 3, {}});
  merged.add(erin, false);
  assert(merged.state(erin) == State::NoPermission && merged.state_to(erin).downstream.size() == 1);

  // TS 24.581 6.5.5.6.2 p1 2.: the client left: its participant interface is gone ('Start-stop'), nothing reaches it.
  merged.remove(erin);
  // TS 24.581 6.5.5.5.3 p1 3.: its transmission control messages are ignored.
  // TS 24.581 6.5.5.5.3 p1 4.: its RTP media no longer goes to the media distributor.
  assert(!merged.state(erin) && merged.from_client(erin, {Type::Request, false, 9, {}}).upstream.empty());
  assert(!merged.permitted(erin));
  out = merged.from_controlling({Type::Idle, false, 3, {}});
  assert(std::none_of(out.downstream.begin(), out.downstream.end(), [&](const auto &d) { return d.first == erin; }));
}

} // namespace

//------------------------------------------------------------------------------
// The controlling function's message fields and the server-side items of gap groups 2 to 5 (TS 24.581 clauses 6.3.4,
// 6.3.5 and 6.5.4): transmission::transmission_indicator, carries_indicator and complete_server_message (what
// McvideoServer::send_transmission adds to every message), the T4 stop of a Transmission Request of the permitted
// participant (MediaPlaneController::stop_grant_timer), the server's Transmission End Request (lab tc-end: the
// arbitrator's revoke), the passive queue on a Transmission Idle with a Track Info field and the stored "mc_priority".
void server_message_fields() {
  using namespace mcx::transmission;
  // TS 24.581 6.3.4.3.2 p1 1.a.ii., 6.3.4.4.2 p1 1.c., 6.3.4.4.2 p1 3.f. (clause 9.2.3.11): the Transmission Indicator
  // of a broadcast (B), emergency (D), imminent peril (E) call, B with D or E in a broadcast one; A in a temporary group
  // session that is none of these; none in a normal call.
  assert(!transmission_indicator(false, false, false, false));
  assert(transmission_indicator(true, false, false, false) == 0x4000);
  assert(transmission_indicator(false, true, false, false) == 0x1000);
  assert(transmission_indicator(false, false, true, false) == 0x0800);
  assert(transmission_indicator(false, true, true, false) == 0x1000); // emergency before imminent peril
  assert(transmission_indicator(true, true, false, false) == (0x4000 | 0x1000));
  assert(transmission_indicator(false, false, false, true) == 0x8000);
  // The messages with the field (tables of clause 9.2; clause 6.3.4.5.2 p1 1.b. for the server's End Request).
  for (const auto type : {Type::Granted, Type::Rejected, Type::Revoked, Type::QueuePositionInfo, Type::Idle,
                          Type::MediaTransmissionNotification, Type::ReceiveMediaResponse, Type::ReceptionEndRequest,
                          Type::EndRequest, Type::ArbitrationTaken, Type::ArbitrationRelease})
    assert(carries_indicator(type));
  for (const auto type : {Type::EndResponse, Type::Ack, Type::EndNotify, Type::ReceptionEndResponse,
                          Type::RemoteResponse, Type::CancelRequestNotify})
    assert(!carries_indicator(type));

  std::uint16_t sequence = 4;
  // TS 24.581 6.3.4.4.2 p1 1.c.: a Transmission Granted of an emergency call has the indicator; TS 24.581
  // 6.3.5.4.4 p3 2.a.iv.: so has a Transmission Rejected; TS 24.581 6.3.4.5.2 p1 1.b.: a Transmission Revoked.
  for (const auto type : {Type::Granted, Type::Rejected, Type::Revoked, Type::QueuePositionInfo}) {
    Packet packet{type, false, 1, {}};
    complete_server_message(packet, 0x1000, sequence);
    assert(read_floor_indicator(*find(packet, Field::Indicator)) == 0x1000 && !find(packet, Field::MessageSequence));
  }
  assert(sequence == 4);
  // TS 24.581 6.3.4.3.2 p1 1.a.i. and 1.a.ii.: a Transmission Idle: the Message Sequence Number increased with 1 and
  // the indicator of a broadcast call.
  Packet idle{Type::Idle, false, 1, {}};
  complete_server_message(idle, 0x4000, sequence);
  assert(read_message_sequence(*find(idle, Field::MessageSequence)) == 5 && sequence == 5);
  assert(read_floor_indicator(*find(idle, Field::Indicator)) == 0x4000);
  // TS 24.581 6.3.4.4.2 p1 3.c.: the Media Transmission Notification has the next one; its own indicator is kept.
  auto notification = media_transmission_notification(1, "sip:a@x", 2, 3, true, 0x0800, true);
  complete_server_message(notification, 0x0800, sequence);
  assert(read_message_sequence(*find(notification, Field::MessageSequence)) == 6);
  assert(std::count_if(notification.fields.begin(), notification.fields.end(), [](const FloorField &f) {
           return f.id == static_cast<std::uint8_t>(Field::Indicator);
         }) == 1);
  // A field the sender set is kept; a normal call's messages get no indicator; an End Response has none.
  Packet numbered{Type::Idle, false, 1, {message_sequence_field(40)}};
  complete_server_message(numbered, std::nullopt, sequence);
  assert(read_message_sequence(*find(numbered, Field::MessageSequence)) == 40 && !find(numbered, Field::Indicator));
  Packet end{Type::EndResponse, false, 1, {}};
  complete_server_message(end, 0x4000, sequence);
  assert(end.fields.empty() && sequence == 6);
  // The completed messages encode and decode (the indicator's reserved bits clear).
  assert(decode(encode(idle)) == idle && decode(encode(notification)) == notification);

  // TS 24.581 6.3.5.5.7 p1 1.b. (clause 6.3.4.4.5 step 1): b, granted from the queue (T4 runs: the grant repeated
  // until its media), asks again: T4 is stopped, the grant not repeated.
  {
    FloorArbitrator call({"a", "b"}, video_options());
    (void)call.request("a", 0);
    (void)call.request("b", 1, 0, true);
    (void)call.release("a", 10);
    assert(call.owner() == "b" && call.awaiting_grant_media());
    assert(any(call.tick(1010), FloorNoticeKind::Granted)); // T4 expiry: the grant again
    call.stop_grant_timer();
    assert(!any(call.tick(2100), FloorNoticeKind::Granted) && !any(call.tick(3200), FloorNoticeKind::Granted));
    assert(call.owner() == "b" && call.state() == FloorState::Taken);
  }
  // TS 24.581 6.3.4.4.13 p1 1. and 3. with 6.3.5.5.10 p1 2. (the server's Transmission End Request, lab tc-end: the
  // arbitrator's revoke with cause #8): T4 stopped, 'G: pending Transmission Revoke', the participant in 'U pending
  // Transmit Revoke' with T3 (the message sent again at its expiry, as a Transmission End Request: the server sends
  // the revoke notice as one, McvideoServer::send_transmission_notice).
  {
    FloorArbitrator call({"a", "b"}, video_options());
    (void)call.request("a", 0);
    (void)call.request("b", 1, 0, true);
    (void)call.release("a", 10);
    const auto ending = call.revoke("b", 20, 8);
    assert(ending.size() == 1 && ending[0].kind == FloorNoticeKind::Revoke && ending[0].reject_cause == 8);
    assert(call.state() == FloorState::PendingRevoke && user_state(call, "b") == U::PendingRevoke);
    assert(call.tick(519).empty());                               // T4 stopped: no grant again
    assert(any(call.tick(520), FloorNoticeKind::Revoke));         // T3 expiry
    assert(any(call.release("b", 600), FloorNoticeKind::Idle));   // its Transmission End Response
  }

  // TS 24.581 6.5.4.8 p1 3.: a Transmission Idle with a Track Info field (to one client) empties the passive
  // transmission request queue too.
  NonControllingTransmission relay(next_reference);
  relay.add("sip:p@x", true, "unknown", false, false, 0, std::uint8_t{3});
  relay.add("sip:q@x", true);
  (void)relay.from_client("sip:p@x", {Type::Request, false, 9, {}});
  (void)relay.from_client("sip:q@x", {Type::Request, false, 9, {}});
  assert(relay.passive_queue().size() == 2);
  const auto out = relay.from_controlling(
      {Type::Idle, false, 3, {track_info_field({1, "unknown", {*relay.reference("sip:p@x")}})}});
  assert(out.downstream.size() == 1 && out.downstream[0].first == "sip:p@x" && relay.passive_queue().empty());
  // TS 24.581 6.5.2.2 p1 2.c.: the negotiated "mc_priority" is stored with the queueing.
  assert(relay.negotiated_priority("sip:p@x") == 3 && !relay.negotiated_priority("sip:q@x"));
}

//------------------------------------------------------------------------------
// TS 24.581 6.3.4.3.3 p1 1.a., 2.a.i.A. and 2.b.: a Transmission Request in 'G: Transmit Idle' of the only MCVideo
// client in the call is rejected with cause #3, the state kept; with another participant, or in 'G: Transmit Taken'
// (6.3.4.4.7A has no such item), it goes to the arbitration. 6.3.5.4.4 p6 1.b.ii. and third paragraph 2.a.iii.: the
// Transmission Queue Position Info and Transmission Reject return the request's Track Info field, no other answer.
void only_participant_and_track() {
  assert(only_participant_rejected(1, false));
  assert(!only_participant_rejected(2, false));
  assert(!only_participant_rejected(1, true));
  FloorArbitrator call({"a"}, video_options());
  assert(call.state() == FloorState::Idle && !call.owner()); // 2.b.: the rejection leaves 'G: Transmit Idle'
  assert(transmission::returns_request_track(transmission::Type::QueuePositionInfo));
  assert(transmission::returns_request_track(transmission::Type::Rejected));
  for (const auto type : {transmission::Type::Granted, transmission::Type::Idle, transmission::Type::Revoked,
                          transmission::Type::MediaTransmissionNotification,
                          transmission::Type::ReceiveMediaResponse, transmission::Type::EndResponse})
    assert(!transmission::returns_request_track(type));
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.3.5.4.4, fourth paragraph (p4): a Transmission Media Request with pre-emptive effective priority
// of a participant that did not negotiate queueing, while the participant with the permission to send media has the
// pre-emptive priority (an emergency user's transmission, McvideoServer::transmission_packet: preemptive 3), in 'G:
// Transmit Taken' with Cx at its upper limit (one transmitter, docs/LIMITATIONS.md).
void preemptive_without_queueing() {
  FloorArbitrator call({"a", "b", "c"}, video_options());
  const auto granted = call.request("a", 0, 0, true, 3);
  assert(has(granted, FloorNoticeKind::Granted, "a") && call.state() == FloorState::Taken);
  call.media_received("a", 50);
  assert(user_state(call, "c") == U::NotPermittedTaken);
  const auto rejected = call.request("c", 100, 0, false, 3);
  assert(rejected.size() == 1 && rejected[0].kind == FloorNoticeKind::Denied && rejected[0].recipient == "c" &&
         rejected[0].reject_cause == 1);
  // TS 24.581 6.3.5.4.4 p4 3.: the requester stays in 'U: not permitted and Transmit Taken': the permission stays
  // with the transmitter (no revoke), nothing is queued for the requester, and the next Transmission Media Request
  // is taken in that state again (rejected as before).
  assert(user_state(call, "c") == U::NotPermittedTaken && call.owner() == "a" && call.state() == FloorState::Taken &&
         call.queued_requests().empty() && call.queue_position("c").queue_position == 254);
  assert(!any(call.tick(700), FloorNoticeKind::Revoke) && user_state(call, "c") == U::NotPermittedTaken);
  const auto again = call.request("c", 800, 0, false, 3);
  assert(again.size() == 1 && again[0].kind == FloorNoticeKind::Denied && user_state(call, "c") == U::NotPermittedTaken);
}

int main() {
  idle_and_t2();
  only_participant_and_track();
  grant_from_idle();
  taken_and_queue();
  preemption_and_revoke();
  preemptive_without_queueing();
  non_controlling();
  server_message_fields();
  std::cout << "transmission server tests passed\n";
}
