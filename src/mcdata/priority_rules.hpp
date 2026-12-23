//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

#pragma once
// Decisions of the MCData controlling function on emergency and imminent peril indications, header only so that they
// are unit tested without the server: the valid combinations, a one-to-one communication's upgrade and cancellation,
// and the cancellation of a group's emergency state by an emergency alert cancellation.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19).
#include <optional>
#include <string>
#include <string_view>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.7.1.9: the valid combinations of <emergency-ind>, <imminentperil-ind> and <alert-ind>:
// <emergency-ind> "true" only with <alert-ind> and without <imminentperil-ind>; <emergency-ind> "false" without
// <imminentperil-ind>, with or without <alert-ind>; <imminentperil-ind> only without both others.
inline bool valid_priority_indications(std::optional<bool> emergency, std::optional<bool> imminent_peril,
                                       std::optional<bool> alert) {
  if (imminent_peril.has_value()) return !emergency.has_value() && !alert.has_value();
  if (emergency == true) return alert.has_value();
  return true;
}

//------------------------------------------------------------------------------
// The rights of the user that a one-to-one priority re-INVITE needs: TS 24.282 clauses 6.3.7.2.6 (initiate), 6.3.7.2.3
// (cancel), 6.3.7.2.1 (alert) and 6.3.7.2.2 (alert cancellation).
struct PrivatePriorityRights {
  bool initiate = false, cancel = false, alert = false, alert_cancel = false;
};

//------------------------------------------------------------------------------
// The controlling function's reaction to a one-to-one priority re-INVITE.
struct PrivatePriorityDecision {
  bool refused = false; // 403 (Forbidden)
  // The indications of the MCData-Info body of the 403 (none: no body).
  std::optional<bool> refused_emergency, refused_alert;
  // Warning 149 in the 200 (OK), and the indications of the SIP INFO that follows (clause 6.3.7.1.10 step 3 a), b)).
  bool info_pending = false;
  std::optional<bool> info_emergency, info_alert;
  // <alert-ind> of the re-INVITE to the other user (clauses 6.3.7.1.21 step 3 b), c) and 6.3.7.1.22 step 3 b)).
  std::optional<bool> relay_alert;
};

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.7.1.19 (emergency "true"): step 3), unauthorised: 403 with <emergency-ind> and <alert-ind>
// "false" (clause 6.3.7.2.7); an alert is passed on when authorised, otherwise warning 149 and an INFO with
// <emergency-ind> "true" and <alert-ind> "false". Clause 6.3.7.1.20 (emergency "false"): step 2), unauthorised: 403
// with <emergency-ind> "true", and <alert-ind> "true" when the alert cancellation asked for is unauthorised too; step
// 4), the emergency Resource-Priority on a cancellation: 403; an alert cancellation is passed on when authorised,
// otherwise warning 149 and an INFO with <alert-ind> "true".
inline PrivatePriorityDecision private_priority_decision(bool emergency, std::optional<bool> alert,
                                                         const PrivatePriorityRights &rights,
                                                         bool emergency_resource_priority) {
  PrivatePriorityDecision decision;
  if (emergency) {
    if (!rights.initiate) {
      decision.refused = true;
      decision.refused_emergency = decision.refused_alert = false;
      return decision;
    }
    decision.relay_alert = alert == true && rights.alert;
    if (alert == true && !rights.alert) {
      decision.info_pending = true;
      decision.info_emergency = true;
      decision.info_alert = false;
    }
    return decision;
  }
  if (!rights.cancel) {
    decision.refused = true;
    decision.refused_emergency = true;
    if (alert == false && !rights.alert_cancel) decision.refused_alert = true;
    return decision;
  }
  if (emergency_resource_priority) {
    decision.refused = true;
    return decision;
  }
  if (alert == false && rights.alert_cancel) decision.relay_alert = false;
  if (alert == false && !rights.alert_cancel) {
    decision.info_pending = true;
    decision.info_alert = true;
  }
  return decision;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 16.2.3.2: the reaction to a SIP MESSAGE that cancels an emergency alert (<alert-ind> "false") and
// may cancel the group's in-progress emergency state too (<emergency-ind> "false").
struct AlertCancelDecision {
  bool refused = false;          // step 1) a): 403, <alert-ind> "true"
  bool cancels_alert = false;    // step 2) a), b)
  bool cancels_emergency = false; // steps 1) b) and 2) d)
  // <emergency-ind> of the 403 (step 1) a) ii)) or of the receipt (steps 1) b) viii) C) and 2) j)).
  std::optional<bool> emergency;
};

//------------------------------------------------------------------------------
// TS 24.282 clause 16.2.3.2 steps 1) and 2). A request whose emergency cancellation is authorised but whose alert
// cancellation is not, on a group without an in-progress emergency state, meets neither step 1) a) nor 1) b): there is
// nothing it may cancel, so it is refused as step 1) a) refuses.
inline AlertCancelDecision alert_cancel_decision(std::optional<bool> emergency, bool alert_cancel_authorised,
                                                 bool emergency_cancel_authorised, bool in_progress_emergency) {
  AlertCancelDecision decision;
  const bool asked = emergency == false;
  decision.cancels_alert = alert_cancel_authorised;
  decision.cancels_emergency = asked && emergency_cancel_authorised && in_progress_emergency;
  decision.refused = !decision.cancels_alert && !decision.cancels_emergency;
  if (asked && in_progress_emergency && !emergency_cancel_authorised)
    decision.emergency = true;
  else if (asked && emergency_cancel_authorised && !decision.refused)
    decision.emergency = false;
  return decision;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.4.4.2 step 1) f) (clause 10.2.5.4.2 the same) with RFC 4145 section 4.1: this function's SDP
// answer to a client's re-INVITE keeps its MSRP end of the session: what it offered to an invited client
// ("a=setup:actpass") is no answer; it says "passive", or "active" where this function connected to the client. An offer
// of one direction (offered) is answered with the other (RFC 3264 section 6.1).
inline std::string answer_setup(std::string sdp, bool connected, std::string_view offered_direction = "sendrecv") {
  constexpr std::string_view offered = "a=setup:actpass";
  if (const auto at = sdp.find(offered); at != std::string::npos)
    sdp.replace(at, offered.size(), connected ? "a=setup:active" : "a=setup:passive");
  const std::string_view mirrored = offered_direction == "sendonly"   ? "a=recvonly"
                                    : offered_direction == "recvonly" ? "a=sendonly"
                                    : offered_direction == "inactive" ? "a=inactive"
                                                                      : "";
  if (!mirrored.empty())
    for (const std::string_view own : {"a=sendrecv\r\n", "a=sendonly\r\n", "a=recvonly\r\n"})
      if (const auto at = sdp.find(own); at != std::string::npos) {
        sdp.replace(at, own.size() - 2, mirrored);
        break;
      }
  return sdp;
}

} // namespace mcx
