//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Incoming SIP requests: dispatch of every request to the MCPTT and MCVideo procedures (member functions of McServer).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19),
// TS 24.481 V19.3.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).

#include "server.hpp"

#include "mcx/multi_talker.hpp"
#include "mcx/remote_floor.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379 and TS 24.281, the server side of their procedures: dispatch an incoming SIP request (from the SIP
// core or from a peer MCPTT/MCVideo server) to the procedure it starts or continues, and answer it. XML
// protection errors are answered first (TS 24.379 clause 6.6.1.4); each branch below names the clause it
// implements. A request that fails with an exception is refused with 403, one from a user without a binding with
// 404 (UnknownUser).
//
// The procedures below answer in `response` (this function's answer, also when they throw), so that an implicit
// affiliation guard they hold sees the final status (TS 24.379 clause 9.2.2.3.11).
SipResponse McServer::incoming(const SipMessage &message) {
  SipResponse response;
  response.status_code = 200;
  // TS 24.379 clauses 6.6.1.4 and 6.6.2.4.2: content that cannot be decrypted is refused.
  if (!message.protection_error.empty()) {
    refuse_unprotectable(message, response);
    return response;
  }
  try {
    const auto peer = message.source_address == core_address_ ? std::string{} : peer_at(message.source_address);
    // Only the SIP core and the configured peer servers are trusted sources.
    if (message.source_address != core_address_ && peer.empty()) {
      response.status_code = 403;
      return response;
    }
    if (message.method == "OPTIONS") return response;
    auto event_name = std::string(get_header(message.headers, "Event"));
    // TS 24.484 clause 6.3.13.2.3: a NOTIFY of this server's subscription to its service configuration document.
    if (message.method == "NOTIFY" && event_name == "xcap-diff")
      if (auto notified = service_config_client_.notified(message)) return *notified;
    // TS 24.481 clause 6.3.13.2.2: a NOTIFY of this server's subscription to group documents.
    if (message.method == "NOTIFY" && event_name == "xcap-diff")
      if (auto notified = group_subscriber_.notified(message)) return *notified;
    // A request in the dialog of a call relayed by this participating function goes on to the other side.
    if (const auto relay = relays_.find(message.dialog_id); relay != relays_.end())
      return relay_request(message, relay->second, !peer.empty());
    if (const auto relay = conference_relays_.find(message.dialog_id); relay != conference_relays_.end())
      return relay_conference(message, relay->second, !peer.empty());
    // TS 24.281 clause 8.2.2.2.16 (TS 24.379 clause 9.2.2.2.16): a request in the dialog of a subscription to group
    // dynamic data relayed here.
    if (const auto relay = gdd_relays_.find(message.dialog_id); relay != gdd_relays_.end())
      return relay_gdd_in_dialog(message, relay->second);
    if (message.method == "BYE") ambient_bye_from_participant(message);
    // TS 24.379 clause 10.1.1.4.1.2: a floor request from the non-controlling function of a constituent group.
    if (message.method == "INFO" && !peer.empty())
      if (const auto link = legs_.find(message.dialog_id);
          link != legs_.end() && link->second->function_link && !link->second->session->non_controlling)
        return link_info(message, link->second);
    overload_check(message);
    // Requests from a peer MCPTT/MCVideo server (another function of this system).
    if (!peer.empty() && peer_request(message, peer, event_name, response)) return response;
    if (message.method == "PUBLISH" && event_name == "poc-settings") {
      if (get_header(message.headers, "Expires") == "0")
        service_log_off(message, response); // clause 7.3.5
      else if (poc_settings_publish_kind(parts_of(message), svc_) == PocSettingsPublish::settings_only)
        service_settings_publish(message, response); // clause 7.3.4
      else
        service_authorization(message, response); // clause 7.3.3
      return response;
    }
    // TS 24.379 clause 7.3.2: the SIP core's third-party REGISTER (a REGISTER reaches a server only from the core).
    if (message.method == "REGISTER" && peer.empty()) {
      third_party_register(message, response);
      return response;
    }
    // TS 24.379 clause 8.4.2.1: the client releases its pre-established session (no call uses it yet: step 1 c);
    // the dialog's end releases its resources (pre_session_state).
    if (message.method == "BYE")
      if (const auto found = pre_sessions_.find(message.dialog_id); found != pre_sessions_.end()) {
        const auto *owner = by_id(found->second->user);
        if (!owner || owner->sip != message.from_uri) response.status_code = 481;
        return response;
      }
    // TS 24.379 6.3.3.2.4 p1 2): the client's BYE of its leg is answered 200 (OK).
    // BYE outside a relayed call: only the leg's own user may end it. TS 24.379 10.1.1.3.3.1 p1 (participating
    // function, clause 6.3.2.1.6) and TS 24.379 10.1.1.4.3 p1 (controlling function, clause 6.3.3.2.4): a client's BYE
    // in a group call, answered here; the leg leaves the call (release_departed_leg).
    // A chat group call: TS 24.379 10.1.2.3.3.1 p1 and
    // TS 24.379 10.1.2.4.2 p1 (clauses 6.3.2.1.6 and 6.3.3.2.4: answered 200 (OK), the leg leaves the session).
    // TS 24.379 11.1.3.2.1.1 p1, 11.1.3.3.1 p1 and
    // 11.1.6.3.1.2 p1 1): a participant's BYE of a private (or ambient listening) call is answered 200 (OK) (clauses
    // 6.3.2.1.6 and 6.3.3.2.4); its leg leaving ends the call for the other participant (release_departed_leg).
    if (message.method == "BYE") {
      const auto found = legs_.find(message.dialog_id);
      // TS 24.379 clauses 10.1.1.4.4 and 10.1.1.5.2.4: the other function of a temporary group session ends the leg.
      if (found != legs_.end() && found->second->function_link) return response;
      const auto *owner = found == legs_.end() ? nullptr : by_id(found->second->user);
      if (!owner || owner->sip != message.from_uri) response.status_code = 481;
      // TS 24.379 clause 6.3.3.2.4 3A): the Reason "User requested release" (client clause 17.2.3.1.1) of an ad hoc
      // group call's participant, judged when its leg leaves the call (release_departed_leg).
      else if (adhoc_release_requested(get_header(message.headers, "Reason")))
        found->second->release_requested = true;
      else if (leave_due_to_migration(get_header(message.headers, "Reason")))
        found->second->leaving_migration = true; // TS 24.281 clause 22.4.3.2 step 2 (leg_disconnected)
      // TS 24.379 clause 6.3.3.2.4 step 4) a): the MCPTT-Info of the BYE, for the BYEs that release the call.
      if (response.status_code != 481)
        for (const auto &part : parts_of(message))
          if (part.content_type == svc_.info_mime) found->second->bye_info = {part};
      // TS 24.379 clause 11.1.1.4.2 (its last paragraph) 1): the originator's BYE of an emergency first-to-answer (or
      // private) call with <release-reason> "authentication of the MIKEY-SAKE I_MESSAGE failed" deletes the
      // in-progress emergency private call state with the targeted users (annex G.9).
      if (response.status_code != 481 && svc_.service == Service::mcptt && found->second->origin &&
          found->second->session && found->second->session->private_call &&
          found->second->session->priority.emergency &&
          message_info(message, svc_).release_reason == "authentication of the MIKEY-SAKE I_MESSAGE failed") {
        const auto &session = *found->second->session;
        for (const auto &invitee : session.invitees)
          emergency_private_pairs_.erase(user_pair(found->second->user, invitee));
        cancel_emergency_private_state(session);
        event("private_emergency_state_deleted", {{"user_id", found->second->user}, {"session_uri", session.uri}});
      }
      // TS 24.379 clause 11.1.6.4.4 and TS 24.281 clause 15.4.4 p2 2): the BYE of an ambient call's participant is
      // answered once the other participant has answered the BYE sent to it (release_departed_leg).
      if (response.status_code == 200 && !message.transaction_id.empty() && found->second->session &&
          !found->second->session->ambient.empty()) {
        found->second->bye_transaction = message.transaction_id;
        pending_bye_answers_[message.transaction_id] = monotonic_ms() + relay_bye_wait_ms;
        response.deferred = true;
      }
      return response;
    }
    // TS 24.379 clause 13.2.4.1: a location information report from a local client.
    if (message.method == "MESSAGE" && peer.empty())
      if (auto handled = location_.from_client(message)) return *handled;
    // TS 24.545 clause 6.2.6.2.1: an MC service server of this system subscribing to location information over SIP,
    // at this server as the SIP front of the SEAL location management server.
    if (seal_front_request(message, response)) return response;
    // TS 24.481 clause 6.3.13.2.2: an MCS server of this system (its PSI asserted by the SIP core)
    // subscribing to group documents, or changing the list of its subscription; TS 24.484 clause 6.3.13.3.2.4: to its
    // service configuration document.
    if (message.method == "SUBSCRIBE" && event_name == "xcap-diff")
      if (const auto identity = asserted_identity(message); is_mcs_server(identity)) {
        server_document_subscribe(message, identity, response);
        return response;
      }
    // TS 24.484 clause 6.3.13.3.2.2: a configuration management subscription from a user not (yet) authorised for the
    // service, authenticated by its access token; its refreshes and its end in the dialog likewise.
    if (message.method == "SUBSCRIBE" && event_name == "xcap-diff" && peer.empty() &&
        (config_subscription_in_dialog(message, response) || token_config_subscribe(message, response)))
      return response;
    auto &user = authenticated(message);
    user_request(message, user, event_name, response);
    return response;
  } catch (const CapacityReached &error) {
    // TS 24.379 clause 11.1.1.3.1.1 step 1 (clause 10.1.1.3.1.1 for group calls): lack of resources. TS 24.379
    // 11.1.6.3.1.4 p2 1): the same for the REFER of an ambient listening call over a pre-established session.
    event("sip_request_rejected", {{"method", message.method}, {"reason", error.what()}});
    event("call_rejected_capacity", {{"method", message.method}, {"retry_after", capacity_retry_after()}});
    response.status_code = 500;
    response.reason = "Server Internal Error";
    response.headers.push_back({"Retry-After", std::to_string(capacity_retry_after())});
    return response;
  } catch (const UnknownUser &error) {
    // TS 24.379 clause 10.1.1.3.1.1 step 2a (and the same step of every originating procedure), TS 24.281 clause
    // 10.1.1.3.1.1: no binding between the public user identity and an MC service ID, or an expired one. The REFER of
    // a chat group call over a pre-established session likewise: TS 24.379 10.1.2.3.2.1 p2 3).
    // 10.1.1.3.1.1: no binding between the public user identity and an MC service ID, or an expired one. TS 24.379
    // 11.1.6.3.1.4 p2 2) and p2 3): the calling user of an ambient listening REFER from its P-Asserted-Identity, else
    // 404 with warning 141.
    // 10.1.1.3.1.1: no binding between the public user identity and an MC service ID, or an expired one. The same
    // for an ad hoc group emergency alert and its criteria modification by SIP MESSAGE: TS 24.379 12.1A.2.1 p1 2), 3)
    // and TS 24.379 12.1A.2.7 p1 2), 3) (the MCPTT ID from the P-Asserted-Identity, authenticated()).
    event("sip_request_rejected", {{"method", message.method}, {"reason", error.what()}});
    response.status_code = 404;
    // TS 24.379 clause 8.2.2 step 2 (the INVITE establishing a pre-established session) and clause 6.3.2.1.7 step 2
    // (a REFER with the "method" "BYE" in its Refer-To): 403 (Forbidden), the warning 141 kept.
    auto refer_to = std::string(get_header(message.headers, "Refer-To"));
    std::transform(refer_to.begin(), refer_to.end(), refer_to.begin(), [](unsigned char c) { return std::tolower(c); });
    if ((message.method == "INVITE" && message.request_uri == pre_established_uri() &&
         !legs_.contains(message.dialog_id) && !pre_sessions_.contains(message.dialog_id)) ||
        (message.method == "REFER" && refer_to.find("method=bye") != std::string::npos))
      response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::unknown_user))}};
    return response;
  } catch (const std::exception &error) {
    event("sip_request_rejected", {{"method", message.method}, {"reason", error.what()}});
    response.status_code = 403;
    return response;
  }
}

//------------------------------------------------------------------------------
// TS 24.379 step 1 of the procedures of a new request (mcx::overloaded): an INVITE outside a dialog, a REFER starting
// a call over a pre-established session (not its REFER "BYE"), a MESSAGE outside a dialog; refused for lack of
// resources or a risk of congestion under <service>.overload (no limit by default) with 500 and Retry-After
// (CapacityReached). A refused request does not count against the per-second limit.
void McServer::overload_check(const SipMessage &message) {
  const auto config = cfg_.at(svc_.name).value("overload", Json::object());
  if (!config.is_object() || config.empty()) return;
  OverloadLimits limits;
  limits.max_sessions = config.value("max_sessions", 0u);
  limits.max_requests_per_s = config.value("max_requests_per_s", 0u);
  bool starts_session = false;
  if (message.method == "INVITE") {
    if (legs_.contains(message.dialog_id) || pre_sessions_.contains(message.dialog_id)) return;
    starts_session = true;
  } else if (message.method == "REFER") {
    auto refer_to = std::string(get_header(message.headers, "Refer-To"));
    std::transform(refer_to.begin(), refer_to.end(), refer_to.begin(), [](unsigned char c) { return std::tolower(c); });
    if (refer_to.find("method=bye") != std::string::npos) return;
    starts_session = true;
  } else if (message.method == "MESSAGE") {
    if (legs_.contains(message.dialog_id)) return;
  } else {
    return;
  }
  const auto now = monotonic_ms();
  while (!overload_requests_.empty() && now - overload_requests_.front() >= 1000) overload_requests_.pop_front();
  const auto calls = sessions_.size() + relays_.size() / 2; // a relay is listed by both its dialogs
  if (overloaded(limits, calls, overload_requests_.size(), starts_session)) {
    event("request_overloaded", {{"method", message.method}, {"calls", calls},
                                 {"recent_requests", overload_requests_.size()}});
    throw CapacityReached();
  }
  overload_requests_.push_back(now);
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.6.1.4 and 6.6.2.4.2: a request whose content cannot be verified or decrypted is refused with
// 403 and Warning 139 (failed integrity check, clause 6.6.3.4.2) or 140 (decryption, clause 6.6.2.4.2).
void McServer::refuse_unprotectable(const SipMessage &message, SipResponse &response) {
  ++xml_refused_;
  event("xml_refused", {{"method", message.method}, {"reason", message.protection_error}});
  response.status_code = 403;
  // TS 24.379 clause 6.6.3.4.2: 139 for a failed integrity check; TS 24.379 clause 6.6.2.4.2: 140 for
  // decryption.
  response.headers = {{"Warning", message.protection_error.starts_with("139")
                                      ? warning_value(warn(Warning::integrity_check_failed))
                                      : warning_value(warn(Warning::decrypt_failed))}};
}

//------------------------------------------------------------------------------
// A request from a peer MCPTT/MCVideo server (another function of this system): location (TS 24.379 clauses
// 13.2.3.3 and 13.2.4.2) signalling, affiliation and functional alias changes, regroup requests (TS 24.379
// clause 16), and the terminating participating function for the users served here. Returns true when `response` is
// the answer; false when the request goes on to the procedures for local requests.
bool McServer::peer_request(const SipMessage &message, const std::string &peer, const std::string &event_name,
                            SipResponse &response) {
  // TS 24.379 clauses 13.2.3.3 and 13.2.4.2: location signalling from another MCPTT server.
  if (message.method == "MESSAGE")
    if (auto handled = location_.from_peer(message, peer)) {
      response = std::move(*handled);
      return true;
    }
  if (message.method == "PUBLISH" && event_name == "presence" && peer_presence_publish(message, peer, response))
    return true;
  // TS 24.379 clause 10.1.3.5.3 (TS 24.281 clause 9.2.3.5.3): the subscription of a constituent group's
  // non-controlling function to the conference event package of a temporary group session controlled here, and the
  // NOTIFYs of that package to this server as such a function.
  if (function_conference_subscribe(message, peer, response) || nc_conference_notify(message, response)) return true;
  // TS 24.281 clauses 9.2.3.4.3 and 9.2.3.5.1 (TS 24.379 clauses 10.1.3.4.3 and 10.1.3.5.1): the controlling
  // function's subscription to the conference event package of this server as a non-controlling function, and the
  // NOTIFYs of that package to this server as the controlling function.
  if (controlling_conference_subscribe(message, peer, response) || ctl_conference_notify(message, response))
    return true;
  // TS 24.379 clauses 9A.2.2.2.10 and 9A.2.2.3.4: a subscription to the users of a functional alias passed on by the
  // serving server, told from the other presence subscriptions below by its <req-type>.
  if (peer_alias_users_subscribe(message, peer, event_name, response)) return true;
  // TS 24.281 clause 20.2.2.2.4 (TS 24.379 clause 9A.2.2.2.4): a subscription to a served user's functional alias
  // status passed on by another server (clause 20.2.2.2.9), told by its <req-type>.
  if (peer_alias_status_subscribe(message, peer, event_name, response)) return true;

  // TS 24.281 clause 8.2.2.3.9 (TS 24.379 clause 9.2.2.3.9): a participating function's subscription to group dynamic
  // data (its per-group dynamic data filter tells it from the functional alias status subscription below), or a
  // request in its dialog.
  if (peer_group_dynamic_data_subscribe(message, peer, event_name, response)) return true;
  // TS 24.379 clauses 9.2.2.2.4 and 9.2.2.2.10: a subscription to the affiliation status of a user, passed on by the
  // originating participating function, or a request in its dialog.
  if (peer_affiliation_subscribe(message, peer, event_name, response)) return true;
  // TS 24.379 clauses 9A.2.2.3.4 and 9A.2.2.2.7: a serving server's subscription to a user's status for an alias,
  // and the owning server's NOTIFY to this serving server.
  if (message.method == "SUBSCRIBE" && event_name == "presence" &&
      (peer_alias_subscriptions_.contains(message.dialog_id) ||
       std::any_of(message.parts.begin(), message.parts.end(),
                   [](const BodyPart &part) { return part.content_type == simple_filter_mime; }))) {
    response = owned_alias_subscribe(message, peer);
    return true;
  }
  if (message.method == "NOTIFY" && alias_upstream_.contains(message.dialog_id)) {
    response = owner_alias_notify(message);
    return true;
  }
  // TS 24.379 clause 16: a regroup request from another MCPTT function, or one a participating function passes on for
  // a served user (clause 16.2.2.2 step 5: both assert the sending function's PSI): from a participating-only peer it
  // is a user's, from a controlling peer a function's unless it names in <mcptt-calling-user-id> a user that peer
  // serves. A notice addressed to a user served here is passed on to that user below.
  if (message.method == "MESSAGE")
    if (const auto *regroup = regroup_part(message); regroup && !served_target(message.request_uri)) {
      std::string calling;
      try {
        calling = message_info(message, svc_).calling_user;
      } catch (const std::exception &) {}
      const auto *user = calling.empty() ? nullptr : by_id(calling);
      if (peers_.at(peer).controlling && (!user || user->peer != peer)) {
        response = regroup_from_function(peer, *regroup, regroup_carry(message));
        return true;
      }
    }
  // TS 24.379 clause 9.2.2.2.8: an affiliation status change request in negotiated mode passed on by the originating
  // participating function; the originating MC service ID is in <mcptt-calling-user-id> (step 2).
  if (message.method == "MESSAGE" && is_affiliation_command(message)) {
    const auto info = message_info(message, svc_);
    response = negotiated_affiliation(message, info.calling_user, info, peer);
    return true;
  }
  // TS 24.379 clauses 10.1.1.5.2.2 and 10.1.1.5.2.3: the controlling function of a temporary group invites this
  // function as the non-controlling function of a constituent group.
  if (non_controlling_request(message, peer, response)) return true;
  // TS 24.379 clauses 10.1.1.5.5 and 10.1.1.4.2 step 14 f): the non-controlling function of a constituent group
  // passes on a call that one of the group's clients placed on a temporary group controlled here.
  if (constituent_request(message, peer, response)) return true;
  if (terminating_request(message, peer, response)) return true;
  if (message.method == "PUBLISH" || (message.method == "SUBSCRIBE" && event_name != "conference")) {
    response.status_code = 403;
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.3.3: a group affiliation status change from a participating function, or a served user's
// functional alias activation passed on by its participating server to this owning server (TS 24.379 clause
// 9A.2.2.3). Returns true when `response` is the answer.
bool McServer::peer_presence_publish(const SipMessage &message, const std::string &peer, SipResponse &response) {
  // A served user's functional alias activation, passed on by its
  // participating server to this owning server (TS 24.379 clause 9A.2.2.3).
  const bool alias = std::any_of(message.parts.begin(), message.parts.end(), [](const BodyPart &part) {
    return part.content_type == "application/pidf+xml" && is_functional_alias_pidf(part.body);
  });
  // TS 24.379 clause 9.2.2.3.3: a group affiliation status change from a participating function (clause 9.2.2.2.6:
  // the PIDF indicating per-group affiliation information, of the user in <mcptt-calling-user-id>); otherwise clause
  // 9.2.2.2.3 at the terminating participating function (steps 1 and 3: the originating MC service ID in
  // <mcptt-calling-user-id>), or passed on again: another user's PUBLISH of mandatory mode sent by the originating
  // participating function (clause 9.2.2.2.9 step 3c), with the PIDF indicating per-user affiliation information.
  if (!alias) {
    const auto info = message_info(message, svc_);
    if (!info.calling_user.empty() && !per_group_affiliation(message, info.calling_user)) {
      response = other_affiliation_publish(message, info.calling_user, info, peer);
      return true;
    }
    response = peer_registration_.receive(message, peer);
    return true;
  }
  // TS 24.281 clause 20.2.2.2.3 steps 1 and 3 (TS 24.379 clause 9A.2.2.2.3): the PIDF of a user served here,
  // addressed to this terminating participating function.
  if (peer_served_alias_publish(message, peer, response)) return true;
  // TS 24.379 clause 9A.2.2.3.3: a serving server's status change of one user for one alias.
  if (role_ == "participating") {
    response.status_code = 403;
    return true;
  }
  response = owned_alias_publish(message, peer);
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.3.1.2: whether the PIDF of a PUBLISH indicates per-group affiliation information (clause
// 9.2.2.2.6) rather than per-user (clause 9.2.2.2.3): its <affiliation> elements name clients, not groups, or, with no
// <affiliation> (a de-affiliation), its <tuple> is the user's rather than a client's.
bool McServer::per_group_affiliation(const SipMessage &message, const std::string &user) {
  for (const auto &part : message.parts)
    if (part.content_type == "application/pidf+xml") try {
        const auto document = parse_group_affiliation(part.body);
        return !document.clients.empty() || document.user_id == user;
      } catch (const std::exception &) {
        return false;
      }
  return false;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.1.2 and the terminating participating function: an INVITE or MESSAGE from a peer server
// for a user served here goes on to that user. Returns true when `response` is the answer.
bool McServer::terminating_request(const SipMessage &message, const std::string &peer, SipResponse &response) {
  // An ad hoc group call's invitation to a user served here that the inviting
  // system addressed to this system's PSI (TS 24.379 clause 17.3.2.1.2).
  if (message.method == "INVITE" && !legs_.contains(message.dialog_id) && message.request_uri == own_service_uri())
    if (const auto info = message_info(message, svc_); info.session_type == "adhoc" && !info.calling_group.empty())
      if (const auto *invited = by_id(info.request_uri);
          (invited && invited->peer.empty()) || (!invited && has_user_profile(info.request_uri))) {
        // Step 2: only a controlling function is a focus: without the isfocus media feature tag in the Contact, 403
        // with warning 104.
        if (get_header(message.headers, "Contact").find("isfocus") == std::string_view::npos) {
          response.status_code = 403;
          response.headers = {{"Warning", warning_value(warn(Warning::isfocus_not_assigned))}};
          event("call_refused", {{"user_id", info.request_uri}, {"server", peer}, {"reason", "isfocus not assigned"}});
          return true;
        }
        // Step 5: no binding between the MCPTT ID and a public user identity (the user, one of the CMS's, has not
        // registered or its registration expired here): 404 (Not Found).
        if (!invited || invited->expires <= std::time(nullptr)) {
          response.status_code = 404;
          event("call_refused", {{"user_id", info.request_uri}, {"server", peer}, {"reason", "no binding"}});
          return true;
        }
        response = relay_incoming(message, peer, *invited);
        return true;
      }
  // A request for a user served here: this server's terminating participating function. A controlling function
  // addresses this function's PSI and names the user in <mcptt-request-uri> (psi_target); the user's own identity as
  // Request-URI is still taken.
  if ((message.method == "INVITE" || message.method == "MESSAGE") && !legs_.contains(message.dialog_id)) {
    auto *local = psi_target(message, peer);
    // TS 24.281 clauses 9.2.1.3.2 p2 2), 9.2.2.3.1.3 p2 2) and 10.2.2.3.2 step 2 (TS 24.379 clauses 10.1.1.3.2,
    // 10.1.2.3.1.3 and 11.1.1.3.2 likewise; TS 24.379 10.1.2.3.1.3 p2 2)): a controlling function's INVITE without the
    // isfocus media feature tag in its Contact is refused 403 with warning 104.
    if (local && message.method == "INVITE" &&
        get_header(message.headers, "Contact").find("isfocus") == std::string_view::npos) {
      response.status_code = 403;
      response.headers = {{"Warning", warning_value(warn(Warning::isfocus_not_assigned))}};
      event("call_refused", {{"user_id", local->id}, {"server", peer}, {"reason", "isfocus not assigned"}});
      return true;
    }
    if (!local) local = served_target(message.request_uri);
    // TS 24.379 clauses 12.1.2.2 p2 3), 12.1.2.3 p1 3), 12.1A.2.2 p2 3), 12.1A.2.3 p1 3), 12.1A.2.8 p1 3) and
    // 10.1.1.3.2 p3 5): a peer controlling function's request naming in <mcptt-request-uri> an MCPTT ID that has no
    // binding here (no user, group or functional alias of this server) is answered 404 (Not Found).
    if (!local && peers_.contains(peer) && peers_.at(peer).controlling) {
      // An INVITE from the peer's controlling function (focus Contact) only: one of its participating function is
      // not this procedure. An ad hoc group call's INVITE names the initiating system's group identity.
      std::string named;
      try {
        const auto info = message_info(message, svc_);
        const bool focus = get_header(message.headers, "Contact").find("isfocus") != std::string_view::npos;
        if (message.method == "MESSAGE" || (focus && info.session_type != "adhoc")) named = info.request_uri;
      } catch (const std::exception &) {
      }
      if (!named.empty() && !by_id(named) && !group_exists(named) && !regroups_.contains(named) &&
          !is_functional_alias(named)) {
        response.status_code = 404;
        event("request_refused", {{"server", peer}, {"method", message.method}, {"reason", "unknown MCPTT ID"}});
        return true;
      }
    }
    if (local) {
      if (message.method == "INVITE") {
        response = relay_incoming(message, peer, *local);
        return true;
      }
      // TS 24.379 12.1.2.2 p2 2), 4), 5), 12.1.2.3 p1 2), 4), 4)a), 4)b), 4)c), 4)d), 5), 12.1A.2.2 p2 2), 4), 5), 6)
      // and 12.1A.2.3 p1 2), 4), 4)a), 4)b), 4)c), 4)d), 5): an alert notice or receipt from a peer's controlling
      // function goes to the user named in <mcptt-request-uri> with its MCPTT-Info copied (relay_message).
      if (const auto *regroup = regroup_part(message))
        regroup_relayed(peer, *regroup);
      else
        remember_service_mapping(local->id, message_info(message, svc_));
      // TS 24.379 10.1.6.3.2.1 p1 2), 4), 5), 6), p2 1), 2), p3: the controlling function's MESSAGE (e.g. the
      // notification of an imminent peril cancel) goes to the client of the user in <mcptt-request-uri> as of clause
      // 6.3.2.2.11, and the client's response goes back to the controlling function.
      response = relay_message(message, local->sip, {});
      return true;
    }
  }
  return false;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.3 (TS 24.281 clause 7.3.3) with TS 24.379 clause 6.6.2: service authorisation, a PUBLISH of
// poc-settings carrying the access token and client ID; the token is checked against IdMS's keys (TS 33.180
// clause 5.1.2, annex B.11.2) before the user is bound.
void McServer::service_authorization(const SipMessage &message, SipResponse &response) {
  // TS 24.379 clause 7.3.3 (TS 24.281 clause 7.3.3) with TS 24.379 clause 6.6.2: service authorisation.
  // The access token and client ID may be encrypted
  // with the CSK this request uploads, which is accepted first.
  std::optional<keying::KeyMessage> uploaded;
  std::string uploader;
  SipMessage opened = message;
  if (!open_with_uploaded_csk(message, opened, uploaded, uploader, response)) return;
  const auto &request = opened;
  auto info = message_info(request, svc_);
  auto asserted = asserted_identity(request);
  if (asserted.empty() || asserted != request.from_uri || info.access_token.empty() || info.client_id.empty()) {
    response.status_code = 403;
    return;
  }
  const auto checked = service_claims(tokens_, info.access_token, svc_, asserted, info.client_id);
  if (!checked) {
    // TS 24.379 clause 7.3.3 step 6, TS 24.281 clause 7.3.3 step 6.
    response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::service_authorisation_failed))}};
    return;
  }
  const auto &claims = *checked;

  // An OpenMCS token's subject is the MCPTT ID; an MCVideo server binds the token's MCVideo ID instead
  // (token_subject_valid). TS 33.180 table B.2.2.2-1 has no subject: another IdMS's token is not checked for it.
  if (openmcx_token(claims) && !token_subject_valid(claims)) throw std::runtime_error("access token subject mismatch");
  const auto id = claims.at(svc_.id_claim).get<std::string>();
  const auto now = std::time(nullptr);
  // A binding whose service authorisation has ended (clause 7.3.3 step 8) binds nothing any more: it goes, and the
  // user is authorised as if it had never been there.
  std::vector<std::string> ended;
  for (const auto &[sip, user] : users_)
    if (user.peer.empty() && user.expires <= now && (sip == asserted || user.id == id)) ended.push_back(sip);
  for (const auto &sip : ended) remove_binding(users_.find(sip), "service authorisation ended");
  auto old = users_.find(asserted);
  // The public user identity is bound to another MC service ID (another user still authorised with it), or is a user
  // served by a peer server.
  if (old != users_.end() &&
      (old->second.id != id || (!old->second.peer.empty() && old->second.client != info.client_id)))
    throw std::runtime_error("live authorization identity remapping refused");
  // Clause 7.3.3 steps 3a and 3b: the user is already authorised on another MCPTT client (another client ID, or
  // another public user identity). The present edition keeps one binding per MC service ID: the CMS's service
  // configuration document sets <max-simultaneous-authorizations> to 1 and refuses a user profile with a higher
  // <user-max-simultaneous-authorizations>, so another live authorisation means that the maximum is reached
  // (clause 7.3.3 step 5b, a second binding, is not in the present edition).
  for (const auto &[sip, user] : users_)
    if (user.peer.empty() && user.id == id && (sip != asserted || user.client != info.client_id)) {
      event("service_authorization_refused",
            {{"user_id", id}, {"client_id", info.client_id}, {"reason", "maximum number of service authorizations"}});
      response.status_code = 486;
      response.headers = {{"Warning", warning_value(warn(Warning::max_authorizations))}};
      return;
    }
  auto match = get_header(request.headers, "SIP-If-Match");

  // TS 24.379 clause 7.3.3 steps 5 and 7: the user is bound before the PUBLISH is processed by RFC 3903, so a
  // SIP-If-Match that names no publication of this server (RFC 3903 section 6 step 3) is answered 412 after the
  // binding.
  const bool unknown_etag = !match.empty() && (old == users_.end() || match != old->second.auth_etag);
  std::string profile; // MCPTT-2 only
  if (diameter_) {
    profile = diameter_->pull(claims.at(svc_.id_claim).get<std::string>());
    if (profile.empty()) throw std::runtime_error("empty Diameter user profile");
  }
  bind_authorized_user(claims, info, asserted, old, match, unknown_etag, uploaded, uploader, profile, response);
  // Steps 8 and 10 to 12: the service settings of the PUBLISH (a REGISTER, clause 7.3.2, carries none).
  if (response.status_code == 200)
    if (const auto found = users_.find(asserted); found != users_.end()) {
      cache_service_settings(found->second, request, max_expires_s);
      // Step 13: implicit affiliation to the user profile's <ImplicitAffiliations> (clause 9.2.2.2.15), once the
      // binding is made (after the 200).
      schedule([this, asserted] { configured_affiliation(asserted); });
    }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.4 (TS 24.281 clause 7.3.4): a SIP PUBLISH for the service settings only, whose service
// information names the MC service ID (<mcptt-request-uri>) and client ID (<mcptt-client-id>) and no access token
// (TS 24.379 clause 7.2.3: sent by an authorised client to set or update its service settings, e.g. after a service
// authorisation by REGISTER or when its answer mode changes):
//   step 1: the IMS public user identity is the asserted one;
//   steps 2 and 3 (clause 7.3.1A): the signatures were verified and the content decrypted with the user's CSK when the
//     request was received (protect_incoming), content that could not be is refused with 403 and warning 139 or 140
//     before it reaches here (refuse_unprotectable); content still protected here had no key: 403 with warning 140;
//   steps 4 to 6: the binding of that identity, the MC service ID of the request and its client ID must exist and be
//     valid, else 404 with warning 141 (TS 24.281 step 6 has no warning text). The step names "the IMS public user
//     identity in the Request-URI", which in this request is the server's PSI (clause 7.2.3); the identity is the one
//     of step 1. The user profile is the one of the authorisation (step 5, step 11);
//   step 7: RFC 3903 (settings_publication); a publication takes the entity tag of the user's service authorisation,
//     which the client modifies (clause 7.2.3), and gets a new one (RFC 3903 section 6 step 8), which a later log-off
//     (clause 7.3.5) or re-registration names;
//   steps 8 and 9: the settings are cached until the publication expires, and the answer is 200;
//   step 10: <am-settings> is the client's current Answer-Mode Indication (its private calls, clauses 6.3.2.2.5.2 and
//     6.3.2.2.6.2 step 5); step 10a: <multiplex-support> is kept with the binding; steps 11 and 12: the
//     <selected-user-profile-index> is kept and names the active user profile at the CMS (active_profile_query);
//   step 13: implicit affiliation to the groups of the user profile's <ImplicitAffiliations> (clause 9.2.2.2.15,
//     configured_affiliation), as the service authorisation does (clause 7.3.3 step 13).
void McServer::service_settings_publish(const SipMessage &message, SipResponse &response) {
  const auto asserted = asserted_identity(message); // step 1
  if (asserted.empty() || asserted != message.from_uri) {
    response.status_code = 403;
    return;
  }
  const auto parts = parts_of(message);
  // Steps 2 and 3: protected content left (no key held for it) cannot be read.
  for (const auto &part : parts)
    if (mcptt_xml_part(part.content_type) && xmlsec::is_protected(part.body)) {
      ++xml_refused_;
      event("xml_refused", {{"method", message.method}, {"reason", "settings publication not decrypted"}});
      response.status_code = 403;
      response.headers = {{"Warning", warning_value(warn(Warning::decrypt_failed))}};
      return;
    }
  const auto info = message_info(message, svc_);
  // Steps 4 and 6.
  auto *user = settings_binding(users_, asserted, info.request_uri, info.client_id, std::time(nullptr));
  if (!user) {
    event("service_settings_refused", {{"user", asserted}, {"user_id", info.request_uri}, {"reason", "no binding"}});
    response.status_code = 404;
    if (svc_.service == Service::mcptt)
      response.headers = {{"Warning", warning_value(warn(Warning::unknown_user))}};
    return;
  }
  // Step 7.
  const auto checked =
      settings_publication(get_header(message.headers, "SIP-If-Match"), get_header(message.headers, "Expires"),
                           user->auth_etag, !parts.empty());
  if (checked.status) {
    event("service_settings_refused", {{"user_id", user->id}, {"status", checked.status}});
    response.status_code = checked.status;
    return;
  }
  // Steps 8, 10, 10a and 11: a PUBLISH without the client's settings is not one of this clause.
  if (!cache_service_settings(*user, message, checked.expires)) {
    response.status_code = 400;
    return;
  }
  user->auth_etag = random_id();
  // Step 9.
  response.headers = {{"SIP-ETag", user->auth_etag}, {"Expires", std::to_string(checked.expires)}};
  // Step 13 (after the 200), with the user profile the settings name (step 11).
  schedule([this, sip = user->sip] { configured_affiliation(sip); });
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.2.2.5.2 and 6.3.2.2.6.2 step 5 (TS 24.281 likewise) with clause 7.3.4 step 10: "if no
// Answer-Mode header field was received in the incoming SIP INVITE request and the Answer-Mode Indication received in
// the application/poc-settings+xml MIME body received from the invited MCPTT client as defined in clause 7.3.3 or
// clause 7.3.4 is set to" automatic or manual answer, the INVITE to the client has Answer-Mode "Auto" or "Manual".
// A Priv-Answer-Mode (steps 6) is passed on as it is. Without cached settings the headers are left as they are (the
// client then decides by its own setting; clause 11.1.1.3.2 step 7a, refusing the call with 480 and warning 146, is
// not done, so that a client authorised by REGISTER that never published its settings stays reachable).
std::vector<SipHeader> McServer::with_cached_answer_mode(std::vector<SipHeader> headers, const User &user) const {
  if (std::any_of(headers.begin(), headers.end(), [](const SipHeader &header) {
        auto name = header.name;
        for (auto &character : name) character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
        return name == "answer-mode" || name == "priv-answer-mode";
      }))
    return headers;
  if (const auto mode = cached_answer_mode(user, std::time(nullptr)); !mode.empty())
    headers.push_back({"Answer-Mode", mode});
  return headers;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.3 and 7.3.4 steps 8, 10, 10a and 11 (TS 24.281 likewise): the client's service settings from
// the application/poc-settings+xml of the request, cached for `expires` seconds. Returns false (nothing cached) when
// the request has no readable settings of the client.
bool McServer::cache_service_settings(User &user, const SipMessage &message, std::uint64_t expires) {
  const auto parts = parts_of(message);
  const auto body = std::find_if(parts.begin(), parts.end(),
                                 [](const BodyPart &part) { return part.content_type == "application/poc-settings+xml"; });
  if (body == parts.end()) return false;
  try {
    user.settings = read_service_settings(body->body, user.client,
                                          std::time(nullptr) + static_cast<std::int64_t>(expires));
  } catch (const std::exception &error) {
    event("service_settings_unread", {{"user_id", user.id}, {"reason", error.what()}});
    return false;
  }
  // TS 24.379 clause 7.3.6.2: the subscribers to the settings learn of the change.
  schedule([this] { settings_changed(); });
  event("service_settings", {{"user_id", user.id},
                             {"client_id", user.client},
                             {"answer_mode", user.settings->answer_mode},
                             {"profile_index", user.settings->profile_index ? Json(*user.settings->profile_index)
                                                                            : Json(nullptr)},
                             {"multiplex_support", user.settings->multiplex_support}});
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.2 (TS 24.281 clause 7.3.2): service authorisation from the REGISTER the client sent, which
// the SIP core includes as a message/sip body in a third-party REGISTER (TS 24.229 clause 5.4.1.7). The REGISTER's
// application/vnd.3gpp.mcptt-info+xml (access token, client ID; the CSK upload of TS 33.180 clause 9.2.1.3 with
// it) is authorised as a service authorisation PUBLISH is (steps 3, 4 and 4a; clause 7.3.3). A third-party REGISTER
// with Expires 0 is a deregistration: the user's binding ends, unless the deregistration names the registrations it
// ends and the binding was made from another one (deregistration_ends_binding): a UE deregistered by the network with
// "deactivated" registers again at once (TS 24.229 clause 5.4.1.5), and the deregistration of its old registration
// can reach this server after the third-party REGISTER of the new one.
void McServer::third_party_register(const SipMessage &message, SipResponse &response) {
  // Step 1: the IMS public user identity is the To of the third-party REGISTER.
  const auto identity = message.to_uri;
  if (identity.empty()) {
    response.status_code = 400;
    return;
  }
  const auto expires = std::string(get_header(message.headers, "Expires"));
  if (expires == "0") {
    response.headers = {{"Expires", "0"}};
    std::vector<std::string> ended;
    for (const auto &part : parts_of(message))
      if (part.content_type == "message/sip") ended = deregistered_call_ids(part.body);
    const auto registration = core_registrations_.find(identity);
    const auto bound = registration == core_registrations_.end() ? std::string{} : registration->second.call_id;
    if (!deregistration_ends_binding(ended, bound)) {
      event("deregistration_of_older_registration", {{"user", identity}, {"ended", ended}, {"registration", bound}});
      return;
    }
    // TS 24.379 clause 8.1A: the SIP core's resource sharing and the UE's registration token end with it.
    core_registrations_.erase(identity);
    remove_binding(users_.find(identity), "deregistration");
    return;
  }
  // TS 24.379 clause 8.1A: the SIP core's resource sharing and the UE's registration token.
  record_core_registration(message, identity);
  // TS 24.379 clause 8.4.2.2: a registration with another Call-ID is a new registration of the UE (RFC 3261 section
  // 10.2.4: a refresh keeps the Call-ID): the sessions established under the old one are released.
  if (const auto found = users_.find(identity); found != users_.end())
    pre_sessions_end(found->second.id, "new registration", core_registrations_[identity].call_id);
  // The client's REGISTER (RFC 3420): its body parts, without which there is nothing to authorise.
  std::vector<BodyPart> parts;
  for (const auto &part : parts_of(message))
    if (part.content_type == "message/sip") parts = parse_sip_fragment_parts(part.body);
  const bool has_info =
      std::any_of(parts.begin(), parts.end(), [&](const auto &part) { return part.content_type == svc_.info_mime; });
  if (!has_info) {
    response.headers = {{"Expires", expires.empty() ? "3600" : expires}};
    return;
  }
  // TS 24.379 clause 7.2.1 (TS 24.281 clause 7.2.1) with clause 6.6.1.4: under confidentiality or integrity
  // protection the REGISTER's access token and client ID are encrypted and its mcptt-info signed with the CSK. A
  // REGISTER that uploads the CSK is opened with it (service_authorization); one that uploads none, a renewal of the
  // authorisation, is opened with the CSK this server holds for the public user identity. The bodies of the
  // client's REGISTER reach the server inside the message/sip body, past the SIP body filters.
  if (std::none_of(parts.begin(), parts.end(),
                   [](const auto &part) { return part.content_type == "application/mikey"; }))
    if (!open_register_parts(identity, parts, response)) return;
  SipMessage inner = message;
  inner.method = "PUBLISH";
  inner.from_uri = identity;
  inner.content_type = "multipart/mixed";
  inner.body.clear();
  inner.parts = std::move(parts);
  inner.headers = {{"P-Asserted-Identity", "<" + identity + ">"}};
  // A re-registration of the same client refreshes the binding without ending its calls (step 4a), as a
  // publication refresh does.
  std::string publication;
  if (const auto found = users_.find(identity); found != users_.end() && !found->second.auth_etag.empty()) {
    publication = found->second.auth_etag;
    inner.headers.push_back({"SIP-If-Match", publication});
  }
  service_authorization(inner, response);
  if (response.status_code != 200) return;
  // The client's publication (its settings, clause 7.3.4) is not changed by a REGISTER: its entity tag, which the
  // client names in a modification or its log-off (clause 7.3.5), stays.
  if (const auto found = users_.find(identity); found != users_.end() && !publication.empty())
    found->second.auth_etag = publication;
  // A REGISTER has no entity tag (RFC 3903 is for PUBLISH); the expiry is the registration's.
  response.headers = {{"Expires", expires.empty() ? "3600" : expires}};
  event("service_authorized_by_register", {{"user", identity}});
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.1.4 for the bodies of a client's REGISTER without a CSK upload: the signatures verified
// (clause 6.6.3.4.2) and the protected content decrypted (clause 6.6.2.4.2) with the CSK held for the public user
// identity. Returns false when the REGISTER is refused in `response` (403 with Warning 139 or 140).
bool McServer::open_register_parts(const std::string &identity, std::vector<BodyPart> &parts, SipResponse &response) {
  const auto key = user_xml_key(identity);
  try {
    parts = verify_parts(std::move(parts), key);
  } catch (const std::exception &) {
    response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::integrity_check_failed))}};
    return false;
  }
  for (auto &part : parts) {
    if (!mcptt_xml_part(part.content_type) || !xmlsec::is_protected(part.body)) continue;
    try {
      const auto id = xmlsec::key_id(part.body);
      if (!key || !id || *id != key->id) throw std::runtime_error("no XPK for the protected content");
      part.body = xmlsec::decrypt(part.body, *key);
      ++xml_decrypted_;
    } catch (const std::exception &) {
      ++xml_refused_;
      response.status_code = 403;
      response.headers = {{"Warning", warning_value(warn(Warning::decrypt_failed))}};
      return false;
    }
  }
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.2 (TS 33.180 clause 9.3): a service authorisation request may upload the client's CSK and
// protect its access token and client ID with it. Accept the CSK, verify the integrity of the parts and decrypt
// them into `opened`. Returns false when the request is refused in `response` (Warning 139 or 140).
bool McServer::open_with_uploaded_csk(const SipMessage &message, SipMessage &opened,
                                      std::optional<keying::KeyMessage> &uploaded, std::string &uploader,
                                      SipResponse &response) {
  if (keys_)
    for (const auto &part : parts_of(message))
      if (part.content_type == "application/mikey") {
        if (uploaded) throw std::runtime_error("duplicate CSK");
        uploader = KeyClient::initiator(part.body);
        uploaded = keys_->accept_csk(uploader, part.body);
      }
  if (uploaded) {
    const xmlsec::Key key{uploaded->key, uploaded->csb_id, uploader};
    opened.parts = parts_of(message);
    try {
      opened.parts = verify_parts(std::move(opened.parts), key);
    } catch (const std::exception &) {
      response.status_code = 403;
      response.headers = {{"Warning", warning_value(warn(Warning::integrity_check_failed))}};
      return false;
    }
    try {
      for (auto &part : opened.parts)
        if (mcptt_xml_part(part.content_type) && xmlsec::is_protected(part.body)) {
          part.body = xmlsec::decrypt(part.body, key);
          ++xml_decrypted_;
        }
    } catch (const std::exception &) {
      ++xml_refused_;
      response.status_code = 403;
      response.headers = {{"Warning", warning_value(warn(Warning::decrypt_failed))}};
      return false;
    }
    if (opened.parts.size() == 1) opened.body = opened.parts.front().body;
  }
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.5 (TS 24.281 clause 7.3.5): a SIP PUBLISH for poc-settings with Expires 0 logs the MCPTT client
// off (clause 7.2.1A NOTE 3). The public user identity is the asserted one (step 1). RFC 3903 (step 2): a removal
// names the publication in SIP-If-Match (section 4.5); one that names no publication of the user is answered 412
// (section 6 step 3), a request with neither entity tag nor body 400 (section 6 step 5), and a single entity tag only
// (400). Then the service settings and the binding go (steps 3 and 4, remove_binding) and the answer is 200 (step 5)
// with Expires 0 and the publication's entity tag (RFC 3903 section 6 step 6).
void McServer::service_log_off(const SipMessage &message, SipResponse &response) {
  const auto asserted = asserted_identity(message);
  if (asserted.empty() || asserted != message.from_uri) {
    response.status_code = 403;
    return;
  }
  const auto match = std::string(get_header(message.headers, "SIP-If-Match"));
  auto found = users_.find(asserted);
  if (found != users_.end() && !found->second.peer.empty()) found = users_.end();
  if (match.find(',') != std::string::npos || (match.empty() && message.body.empty() && message.parts.empty())) {
    response.status_code = 400;
    return;
  }
  if (!match.empty() && (found == users_.end() || match != found->second.auth_etag)) {
    response.status_code = 412;
    return;
  }
  if (found != users_.end()) {
    event("service_logged_off", {{"user_id", found->second.id}, {"client_id", found->second.client}});
    remove_binding(found, "log-off");
  }
  response.headers = {{"Expires", "0"}, {"SIP-ETag", match.empty() ? random_id() : match}};
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.5 steps 3 and 4 (TS 24.281 clause 7.3.5), and clause 7.3.3 step 8 when the service
// authorisation ends: the served user's service settings end, with all its affiliations (TS 23.280 clause 10.8: the
// affiliation status subscription is terminated, RFC 6665 section 4.2.2), its functional aliases, calls and relays,
// and its controllers learn that it is no longer served here; then the binding of its MC service ID, client ID and
// public user identity is removed.
void McServer::remove_binding(std::map<std::string, User>::iterator found, const char *reason) {
  if (found == users_.end()) return;
  auto &user = found->second;
  const auto id = user.id;
  user.expires = 0;
  user.groups.clear();
  user.entries.clear();
  end_affiliation_subscriptions(user);
  end_settings_subscriptions(id, reason); // TS 24.379 clause 7.3.6 with RFC 6665 section 4.2.2
  deactivate_functional_aliases(id);
  disconnect_user(id);
  pre_sessions_end(id, reason); // TS 24.379 clause 8.4.2.2: the sessions go with the binding
  end_user_relays(id);
  register_with_controllers(user, true);
  event("service_binding_removed", {{"user_id", id}, {"client_id", user.client}, {"reason", reason}});
  users_.erase(found);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.3 (TS 24.281 clause 7.3.3): bind the service authorised user (its MCPTT ID from the
// checked token, its client ID and its SIP identity) with its uploaded CSK (step 5), then process the PUBLISH
// by RFC 3903 (step 7): a SIP-If-Match naming no publication is answered 412 and leaves no publication, and the
// client's new publication (RFC 3903 section 5) then keeps the binding.
void McServer::bind_authorized_user(const Json &claims, const McpttInfo &info, const std::string &asserted,
                                    std::map<std::string, User>::iterator old, std::string_view match,
                                    bool unknown_etag, const std::optional<keying::KeyMessage> &uploaded,
                                    const std::string &uploader, const std::string &profile, SipResponse &response) {
  User user;
  if (old != users_.end() && (!match.empty() || old->second.auth_etag.empty()))
    user = old->second;
  else if (old != users_.end()) {
    auto id = old->second.id;
    // TS 24.379 clause 8.4.2.2: a new service authorisation (an initial publication, RFC 3903 section 4.2, a client
    // started again) replaces the binding the user's pre-established sessions were established under.
    pre_sessions_end(id, "service authorisation replaced");
    schedule([this, id] {
      disconnect_user(id);
      end_user_relays(id);
    });
  }
  user.id = claims.at(svc_.id_claim);
  user.client = info.client_id;
  user.sip = asserted;
  user.expires = claims.at("exp");
  // TS 24.281 clauses 7.3.2 p2 2c) and 7.3.3 p3 3c) (TS 24.379 clauses 7.3.2 step 2c) and 7.3.3 step 3c) with
  // <gw-mcptt-usage>): "if the <gw-mcvideo-usage> element is present and set to true, the MCVideo server shall
  // determine that the MCVideo client is using an MCVideo gateway UE to access the MCVideo services". Each
  // authorisation (a REGISTER's or a PUBLISH's, a renewal too) determines it anew.
  user.gateway_ue = info.gateway_usage.value_or(false);
  if (uploaded) {
    // The CSK was signed by the MCPTT ID the access token names.
    if (uploader != user.id) throw std::runtime_error("CSK uploaded by another identity");
    // The floor or transmission control keys of a call service (configured_service refuses MCData).
    if (!user.protection) user.protection = std::make_shared<ProtectedCall>(svc_.service == Service::mcvideo);
    user.protection->set_floor(*uploaded, floor_ssrcs_in_use(user.protection.get()));
    user.csk = uploaded;
  }
  const bool fresh = old == users_.end();
  if (!unknown_etag) user.auth_etag = random_id();
  users_[asserted] = user;
  if (fresh || !unknown_etag)
    schedule([this, sip = asserted] {
      if (const auto found = users_.find(sip); found != users_.end()) register_with_controllers(found->second);
    });
  if (unknown_etag) {
    response.status_code = 412;
    event("service_publication_unknown", {{"user_id", user.id}});
    return;
  }
  response.headers = {{"SIP-ETag", user.auth_etag}, {"Expires", "4294967295"}};
  event("service_authorized",
        {{"user_id", user.id}, {"profile_bytes", profile.size()}, {"gateway_ue", user.gateway_ue}});
  // TS 24.379 clause 14.2.2.1: when and to whom the bearers are announced is local policy: to a served user on
  // the list after each service authorisation (src/server/mbms.cpp).
  schedule([this, sip = asserted] {
    if (const auto found = users_.find(sip); found != users_.end()) mbms_announce(found->second);
  });

  // TS 24.379 clause 13.2.2: location reporting is configured upon successful service authorisation.
  schedule([this, id = user.id] { location_.configure(id); });
}

//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13.2.2: an MCS server of this system (its PSI asserted by the SIP core) subscribes to group
// documents, or changes the list of its subscription in the dialog.
void McServer::server_document_subscribe(const SipMessage &message, const std::string &identity,
                                         SipResponse &response) {
  if (refresh_document_subscription(message, response)) return;
  if (request_uri_auid(message.request_uri)) {
    response = server_config_subscribe(message, identity);
    return;
  }
  std::vector<std::string> groups;
  for (const auto &part : message.parts)
    if (part.content_type == resource_lists_mime) groups = subscribed_groups(part.body);
  if (groups.empty()) {
    response.status_code = 400;
    return;
  }
  response = doc_subscribe(message, identity, groups, true);
}

//------------------------------------------------------------------------------
// A request from an authenticated served user: document and key subscriptions (TS 24.481 clauses 6.3.13.3.2.2 and
// 7.7, TS 24.484 clause 6.3.13.3.2.2), conference subscription (TS 24.379 clause 10.1.3.4.1), functional alias and
// affiliation status (TS 24.379 clauses 9A.2.2 and 9.2), SIP MESSAGE services and INVITE; anything else 405.
void McServer::user_request(const SipMessage &message, User &user, const std::string &event_name,
                            SipResponse &response) {
  // TS 24.481 clause 6.3.13.3.2.2 and TS 24.484 clause 6.3.13.3.2.2: a client's subscription to group documents
  // or to configuration documents (xcap-diff), new or in its dialog.
  // TS 24.481 clause 7.7: a group member's subscription to the group's GKTP document (its group key).
  if (message.method == "SUBSCRIBE" && event_name == "xcap-diff") {
    if (!client_document_subscribe(message, user, response)) key_subscribe(message, user, response);
    return;
  }
  // TS 24.379 clause 10.1.3.4.1: a participant's subscription to the conference event package of its call.
  if (message.method == "SUBSCRIBE" && event_name == "conference") return conference_subscribe(message, user, response);
  // TS 24.379 clause 7.3.6.1 (TS 24.281 clause 7.3.6.1): subscription to the user's service settings, new or in its
  // dialog.
  if (message.method == "SUBSCRIBE" && event_name == poc_settings_event)
    return settings_subscribe(message, user, response);
  // TS 24.281 clause 8.2.1.6 (TS 24.379 clause 9.2.1.6): subscription to group dynamic data (clauses 8.2.2.2.16 and
  // 8.2.2.3.9; 9.2.2.2.16 and 9.2.2.3.9), new or in its dialog; told from the affiliation status and functional alias
  // status subscriptions by its per-group dynamic data filter (clause 8.3.2.2; 9.3.2.2).
  if (group_dynamic_data_subscribe(message, user, event_name, response)) return;
  if (message.method == "SUBSCRIBE" && event_name == "presence" && alias_status_subscribe(message, user, response))
    return;
  // TS 24.379 clause 9.2.1.3: subscription to the user's affiliation status (Expires 0 ends it).
  if (message.method == "SUBSCRIBE") return affiliation_subscribe(message, user, event_name, response);
  // TS 24.379 clause 9.2.2.2.3: affiliation status change from a client (or a functional alias activation).
  if (message.method == "PUBLISH" && event_name == "presence") return affiliation_publish(message, user, response);
  // SIP MESSAGE from a served user: regroup, private call services, functional alias binding, ad hoc alerts and
  // group emergency alerts.
  if (message.method == "MESSAGE") return user_message(message, user, response);
  // INVITE from a served user or a peer function: call setup and re-INVITE.
  if (message.method == "INVITE") return invite_request(message, user, response);
  // TS 24.379 clauses 10.1.1.3.1.2, 10.1.2.3.2, 11.1.1.3.1.2 and 11.1.3.2.1.2: a REFER to a pre-established session.
  if (message.method == "REFER") return pre_session_refer(message, user, response);
  // TS 24.379 clause 8.3.2.1: an UPDATE modifying a pre-established session outside a call (RFC 3311).
  if (message.method == "UPDATE")
    if (const auto found = pre_sessions_.find(message.dialog_id);
        found != pre_sessions_.end() && found->second->user == user.id) {
      if (!message.remote_media) {
        response.status_code = 488;
        return;
      }
      return pre_session_offer(message, user, response);
    }
  response.status_code = 405;
}

//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13.3.2.2 and TS 24.484 clause 6.3.13.3.2.2: a client's subscription to group documents or
// to configuration documents (xcap-diff), new or in its dialog. Returns false when the request is neither (a GKTP
// subscription).
bool McServer::client_document_subscribe(const SipMessage &message, const User &user, SipResponse &response) {
  if (refresh_document_subscription(message, response)) return true;
  for (const auto &part : message.parts) {
    if (part.content_type != resource_lists_mime) continue;
    const auto groups = subscribed_groups(part.body);
    const auto configuration = groups.empty() ? subscribed_configuration(part.body) : std::vector<ConfigDocument>{};
    if (groups.empty() && configuration.empty()) continue;
    // TS 24.481 clause 6.3.13.3.2.2 step c and TS 24.484 clause 6.3.13.3.2.2 step c: the identity is that of the
    // access token.
    const auto claims = tokens_.verify(message_info(message, svc_).access_token, svc_);
    if (!claims || claims->value(svc_.id_claim, "") != user.id) {
      response.status_code = 403;
      return true;
    }
    response =
        groups.empty() ? config_subscribe(message, user.id, configuration) : doc_subscribe(message, user.id, groups);
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.3.2.2 step c: the CMS "shall identify the originating MCPTT ID from <mcptt-access-token>
// element [...] and shall use the originating MCPTT ID as an authenticated identity"; no service authorisation is
// required first (TS 37.579-2 table 5.1.3.2-1 runs it in parallel with the PUBLISH). An initial SUBSCRIBE to
// configuration documents from a user without a service authorisation here; false for anything else (an
// authorised user, a dialog already known, group documents, a GKTP subscription), which goes on as before.
bool McServer::token_config_subscribe(const SipMessage &message, SipResponse &response) {
  if (doc_subscriptions_.contains(message.dialog_id) || config_subscriptions_.contains(message.dialog_id)) return false;
  const auto asserted = asserted_identity(message);
  if (asserted.empty() || asserted != message.from_uri) return false;
  if (const auto found = users_.find(asserted); found != users_.end() && found->second.expires > std::time(nullptr))
    return false;
  for (const auto &part : message.parts) {
    if (part.content_type != resource_lists_mime) continue;
    if (!subscribed_groups(part.body).empty()) return false;
    const auto configuration = subscribed_configuration(part.body);
    if (configuration.empty()) return false;
    // A body this server cannot read here goes on as before (one protected for identity hiding was opened with the CSK
    // of its application/mikey body before, open_hidden_subscription).
    std::string token;
    try {
      token = message_info(message, svc_).access_token;
    } catch (const std::exception &) {
      return false;
    }
    const auto claims = tokens_.verify(token, svc_);
    const auto identity = claims ? claims->value(svc_.id_claim, std::string{}) : std::string{};
    if (identity.empty()) {
      response.status_code = 403;
      return true;
    }
    response = config_subscribe(message, identity, configuration);
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
// RFC 6665 sections 4.1.2.2 and 4.1.2.3: a configuration management subscription is refreshed or ended in its dialog
// by its subscriber. It stands apart from the service authorisation (TS 24.484 clause 6.3.13.3.2.2 step c: the access
// token of the initial SUBSCRIBE authenticated it), so a subscriber that is not or no longer authorised for the
// service refreshes and ends it as well; the request comes from the identity the SIP core asserted for the initial
// SUBSCRIBE, else 403. False when the dialog is no configuration subscription.
bool McServer::config_subscription_in_dialog(const SipMessage &message, SipResponse &response) {
  const auto found = config_subscriptions_.find(message.dialog_id);
  if (found == config_subscriptions_.end()) return false;
  const auto asserted = asserted_identity(message);
  if (asserted.empty() || asserted != found->second.sip) {
    response.status_code = 403;
    return true;
  }
  return refresh_document_subscription(message, response);
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.1.2 (TS 24.481 clause 6.3.13.3.2.2, TS 24.484 clause 6.3.13.3.2.2): a re-SUBSCRIBE in the
// dialog of a group or configuration document subscription refreshes it, or ends it with Expires 0 (the final
// NOTIFY follows). Returns false when the dialog is neither subscription's; a malformed Expires is answered 400.
// TS 24.481 clauses 6.3.13.2.1 and 6.3.13.2.2: a resource list in a group document re-SUBSCRIBE is the modified list,
// one entry for each document to be subscribed to: it replaces the subscribed groups (one left out is no longer
// followed), checked as at the initial SUBSCRIBE. RFC 5875 section 4.7: the notifier "MUST re-send the current full XML
// diff content" on a re-subscription (no conditional subscription is offered), so every re-SUBSCRIBE that does not end
// the subscription is notified again with the full state, like the initial one.
bool McServer::refresh_document_subscription(const SipMessage &message, SipResponse &response) {
  const auto documents = doc_subscriptions_.find(message.dialog_id);
  const auto configuration = config_subscriptions_.find(message.dialog_id);
  if (documents == doc_subscriptions_.end() && configuration == config_subscriptions_.end()) return false;
  const auto expires = refreshed_expires(message);
  if (!expires) {
    response.status_code = 400;
    return true;
  }
  const auto until = std::time(nullptr) + static_cast<std::time_t>(*expires);
  if (documents != doc_subscriptions_.end()) {
    auto &sub = documents->second;
    bool listed = false;
    std::vector<std::string> groups;
    for (const auto &part : message.parts)
      if (part.content_type == resource_lists_mime) {
        listed = true;
        groups = subscribed_groups(part.body);
      }
    if (listed && *expires != 0) {
      if (groups.empty()) {
        response.status_code = 400;
        return true;
      }
      // TS 24.481 clause 6.3.13.3.2.2 step d, as at the initial SUBSCRIBE: 403 only when no listed document may be
      // followed (the subscription is then left as it was); one that may not is left out.
      std::map<std::string, std::string> etags;
      std::vector<std::string> followed;
      for (const auto &group : groups) {
        if (!(sub.server ? group_exists(group) : subscription_allowed(group, sub.subscriber))) {
          docsub_count("refused");
          event("group_document_subscription_refused", {{"subscriber", sub.subscriber}, {"group", group}});
          continue;
        }
        const auto kept = sub.etags.find(group);
        etags[group] = kept == sub.etags.end() ? std::string{} : kept->second;
        followed.push_back(group);
      }
      if (etags.empty()) {
        response.status_code = 403;
        return true;
      }
      sub.etags = std::move(etags);
      event("group_document_subscription_changed", {{"subscriber", sub.subscriber}, {"groups", followed}});
    }
    sub.expires = until;
    if (*expires != 0) sub.initial = true;
    schedule([this, id = message.dialog_id] { notify_documents(id); });
  } else {
    // TS 24.484 clause 6.3.13.3.2.2 (re-SUBSCRIBE): a resource list is the modified list of documents, checked as at
    // the initial SUBSCRIBE (followed_configuration); 403 when none of them may be followed.
    auto &sub = configuration->second;
    for (const auto &part : message.parts)
      if (part.content_type == resource_lists_mime && *expires != 0) {
        const auto documents = subscribed_configuration(part.body);
        auto etags =
            documents.empty() ? decltype(sub.etags){} : followed_configuration(sub.subscriber, documents, &sub);
        if (documents.empty() || etags.empty()) {
          response.status_code = documents.empty() ? 400 : 403;
          return true;
        }
        sub.etags = std::move(etags);
      }
    sub.expires = until;
    if (*expires != 0) sub.initial = true;
    schedule([this, id = message.dialog_id] { notify_configuration(id); });
  }
  // RFC 6665 section 4.2.1.1: the 200 (OK) carries the duration granted.
  response.headers = {{"Expires", std::to_string(*expires)}};
  return true;
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.1.2 with RFC 3261 section 20.19: the duration a re-SUBSCRIBE asks for, the default of this
// server without Expires, or std::nullopt when its Expires is malformed.
std::optional<std::uint64_t> McServer::refreshed_expires(const SipMessage &message) {
  const auto text = get_header(message.headers, "Expires");
  if (text.empty()) return default_subscription_s;
  return parse_expires(text);
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.7: a group member's subscription to the group's GKTP document (its group key), checked against
// the access token and the group membership. TS 24.481 clauses 6.3.13.2.1 step b and 6.3.13.3.1: it is addressed to
// the PSI this server performs the GMS subscription proxy function under: <service>.gms_subscription_psi, its own
// service PSI when not configured.
void McServer::key_subscribe(const SipMessage &message, const User &user, SipResponse &response) {
  if (refresh_key_subscription(message, user, response)) return;
  const auto info = message_info(message, svc_);
  const auto &service = cfg_.at(svc_.name);
  const auto proxy_psi = service.value("gms_subscription_psi", service.at("service_uri").get<std::string>());
  if (!keys_ || info.client_id != user.client || info.access_token.empty() || message.request_uri != proxy_psi) {
    response.status_code = 403;
    return;
  }
  const auto claims = tokens_.verify(info.access_token, svc_);
  if (!claims || claims->value(svc_.id_claim, "") != user.id ||
      (openmcx_token(*claims) && claims->value("mc_client_id", "") != user.client) ||
      !key_member(group_profile(info.request_uri), user.id) || !hiding_csk_owned(message, user.id)) {
    response.status_code = 403;
    return;
  }
  const BodyPart *resources = nullptr;
  for (const auto &part : message.parts)
    if (part.content_type == "application/resource-lists+xml") {
      if (resources) throw std::runtime_error("duplicate resources");
      resources = &part;
    }
  if (!resources) throw std::runtime_error("missing key resource selector");
  keying::validate_gktp_resource_list(resources->body, info.request_uri);

  // RFC 3261 section 20.19: a missing or malformed Expires is a bad request (400), as is one above the
  // subscription limit of this server.
  const auto expiry = parse_expires(get_header(message.headers, "Expires"));
  if (!expiry || *expiry > max_subscription_s || key_subscriptions_.size() >= max_subscriptions) {
    response.status_code = 400;
    return;
  }
  probe_key_subscriptions(message.dialog_id, user.id, info.request_uri);
  key_subscriptions_[message.dialog_id] = {user.id, info.request_uri, message.dialog_id,
                                           std::time(nullptr) + static_cast<std::int64_t>(*expiry)};
  key_subscriptions_[message.dialog_id].identity_hiding = csk_in_subscribe(message);
  response.headers = {{"Expires", std::to_string(*expiry)}};
  schedule([this, id = message.dialog_id] { notify_key(id); });
}

//------------------------------------------------------------------------------
// Each initial SUBSCRIBE creates its own subscription (RFC 6665 section 4.1.2: "Each of these new subscriptions
// exists in its own independent state machine"; TS 24.481 clause 6.3.13.3.2.2: "a subscription created as result of
// the received initial SIP SUBSCRIBE request"); neither says that a new subscription of the same user to the same
// group's GKTP replaces an earlier one, which may be another MC client's of the user or the same client's. So none is
// ended here: ending one with "timeout" would misstate it (RFC 6665 section 4.1.3: "not refreshed before it
// expired") and invite an immediate re-subscribe, and "noresource" would make the client delete its GMK (TS 33.180
// clause 5.7.3). A restarted client leaves its earlier subscriptions behind, and while the group key does not change
// no NOTIFY is sent to them; their state is notified again now in full, as at a refresh (RFC 5875 section 4.7). A live
// subscriber answers 200 and keeps its subscription; the dialog of a gone client instance answers 481, or the NOTIFY
// times out, and RFC 6665 section 4.2.2 removes the subscription ("MUST remove", "SHOULD remove": notify_key's answer).
// [dialog]: the new subscription's.
void McServer::probe_key_subscriptions(const std::string &dialog, const std::string &user, const std::string &group) {
  for (auto &[other_dialog, sub] : key_subscriptions_)
    if (other_dialog != dialog && sub.user == user && sub.group == group) {
      sub.key_id = 0;
      sub.next_poll = 0;
      schedule([this, other = other_dialog] { notify_key(other); });
    }
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.1.2 (TS 24.481 clause 6.3.13.2.1, the GMC's "SIP re-SUBSCRIBE request"): a re-SUBSCRIBE in
// the dialog of a key subscription refreshes it, or ends it with Expires 0 (the final NOTIFY follows); only its
// subscriber may. A resource list in it is the modified list, checked as at the initial SUBSCRIBE for the
// subscription's group. RFC 5875 section 4.7: the notifier "MUST re-send the current full XML diff content" on a
// re-subscription, so the current GKTP is notified again. Returns false when the dialog is no key subscription's.
bool McServer::refresh_key_subscription(const SipMessage &message, const User &user, SipResponse &response) {
  const auto found = key_subscriptions_.find(message.dialog_id);
  if (found == key_subscriptions_.end()) return false;
  auto &sub = found->second;
  const auto expires = refreshed_expires(message);
  if (sub.user != user.id) {
    response.status_code = 403;
    return true;
  }
  // RFC 3261 section 20.19: a malformed Expires, or one above the subscription limit of this server, is a bad request.
  if (!expires || *expires > max_subscription_s) {
    response.status_code = 400;
    return true;
  }
  if (*expires != 0)
    for (const auto &part : message.parts)
      if (part.content_type == "application/resource-lists+xml")
        keying::validate_gktp_resource_list(part.body, sub.group);
  sub.expires = std::time(nullptr) + static_cast<std::int64_t>(*expires);
  sub.key_id = 0;
  // RFC 6665 section 4.2.1.1: the 200 (OK) carries the duration granted.
  response.headers = {{"Expires", std::to_string(*expires)}};
  schedule([this, id = message.dialog_id] { notify_key(id); });
  return true;
}

//------------------------------------------------------------------------------
// The group session a participant's conference SUBSCRIBE is for: the one whose session identity is the Request-URI
// (TS 24.281 clause 9.2.3.2 step 2, TS 24.379 clause 10.1.3.2 step 2) and whose group is the one in
// <mcvideo-request-uri> (<mcptt-request-uri>), step 8 of those clauses: "the MCVideo group ID of the group session".
// At a non-controlling function (TS 24.281 clause 9.2.3.5.1 step 1 a), TS 24.379 clause 10.1.3.5.1 step 1 a)) that
// is the constituent group, but its clients were invited with the temporary group as <mcvideo-calling-group-id>
// (TS 24.281 clause 6.3.4.1.2 step 6 a), TS 24.379 clause 6.3.4.1.2 step 6 a)), which is the group of the session
// they know; either is taken while the session is part of that temporary group session. Null when none matches.
std::shared_ptr<McServer::Session> McServer::conference_session(const std::string &session_uri,
                                                                const std::string &group) const {
  if (const auto found = sessions_.find(group); found != sessions_.end() && found->second->uri == session_uri)
    return found->second;
  for (const auto &[key, session] : sessions_)
    if (session->uri == session_uri && session->non_controlling && !session->nc_temporary.empty() &&
        session->nc_temporary == group)
      return session;
  return nullptr;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.3.4.1: a participant's subscription to the conference event package of its call (relayed
// when the call is controlled elsewhere).
void McServer::conference_subscribe(const SipMessage &message, const User &user, SipResponse &response) {
  // RFC 6665 sections 4.1.2.2, 4.1.2.3 and 4.2.1.2 (TS 24.379 clause 10.1.3.2: the client terminates the subscription
  // "according to IETF RFC 6665"): a SUBSCRIBE in the dialog of a conference subscription refreshes it, or ends it
  // with Expires 0, and a NOTIFY to that subscriber follows (the last one "terminated"). It is known by its dialog: it
  // need not repeat the mcptt-info body, and its Request-URI is the dialog's remote target, not the session identity.
  // Only the subscriber may.
  for (const auto &entry : sessions_)
    if (const auto sub = entry.second->subscriptions.find(message.dialog_id);
        sub != entry.second->subscriptions.end()) {
      if (sub->second.user != user.id) {
        response.status_code = 403;
        return;
      }
      const auto expiry = refreshed_expires(message);
      if (!expiry) {
        response.status_code = 400;
        return;
      }
      sub->second.expires = std::time(nullptr) + static_cast<std::int64_t>(*expiry);
      response.status_code = 200;
      response.headers = {{"Expires", std::to_string(*expiry)}};
      // TS 24.379 10.1.3.5.4 p1 1) (also at the non-controlling function): the unsubscription answered 200 (OK).
      event(*expiry == 0 ? "conference_unsubscribed" : "conference_subscription_refreshed", {{"user_id", user.id}});
      schedule([this, session = entry.second, dialog = message.dialog_id] { notify_conference(session, false, dialog); });
      return;
    }
  if (const auto alias = session_aliases_.find(message.request_uri);
      alias != session_aliases_.end() && user.peer.empty()) {
    if (!accepts_mcptt(message)) {
      response.status_code = 403;
      return;
    }
    response = relay_subscription(message, user, alias->first, alias->second);
    return;
  }
  const auto info = message_info(message, svc_);
  const auto session = conference_session(message.request_uri, info.request_uri);
  if (!session) {
    // TS 24.281 clause 9.2.3.3 p2 2), TS 24.379 clause 10.1.3.3: no ongoing group session with this session identity.
    response.status_code = 404;
    response.headers = {{"Warning", warning_value(warn(Warning::group_call_not_found))}};
    return;
  }
  if (!has_leg(*session, user.id) || (!info.calling_user.empty() && info.calling_user != user.id) ||
      !accepts_mcptt(message)) {
    response.status_code = 403;
    return;
  }
  if (get_header(message.headers, "Accept").find("application/conference-info+xml") == std::string_view::npos) {
    response.status_code = 406;
    return;
  }
  if (session->broadcast) {
    response.status_code = 480;
    response.headers = {{"Warning", warning_value(warn(Warning::broadcast_subscription))}};
    return;
  }
  if (!policy_allows(session->policy, "conference_members", user.id)) {
    response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::conference_subscription_not_allowed))}};
    return;
  }
  // RFC 6665 section 4.1.2.1: without Expires the subscription lasts the default; a malformed one is a bad request.
  const auto expiry = refreshed_expires(message);
  if (!expiry) {
    response.status_code = 400;
    return;
  }
  auto &subscription = session->subscriptions[message.dialog_id];
  subscription.user = user.id;
  subscription.dialog = message.dialog_id;
  subscription.expires = std::time(nullptr) + static_cast<std::int64_t>(*expiry);
  response.headers = {{"Expires", std::to_string(*expiry)}};
  // TS 24.379 clause 10.1.3.3 item 2 (TS 24.281 clause 9.2.3.3 for MCVideo): the Contact of the 200 is the session
  // identity, not this server's address.
  response.contact_uri = session->uri;
  schedule([this, session] { notify_conference(session); });
  // TS 24.379 clause 10.1.3.5.3 (TS 24.281 clause 9.2.3.5.3): at the non-controlling function, the first client's
  // subscription brings this function's own to the controlling function.
  if (session->non_controlling) schedule([this, session] { nc_conference_subscribe(session); });
  // TS 24.281 clause 9.2.3.4.1 step 5 and clause 9.2.3.4.3 trigger 2) (TS 24.379 clause 10.1.3.4.1): at the
  // controlling function of a temporary group session, the subscriptions to its non-controlling functions.
  else
    schedule([this, session] { ctl_conference_subscribe(session); });
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9A.2.2: functional alias status determination, new or in its dialog. Returns false for the
// affiliation status subscription (TS 24.379 clause 9.2.1.3), which has no info body.
bool McServer::alias_status_subscribe(const SipMessage &message, const User &user, SipResponse &response) {
  // TS 24.379 clause 9A.2.2: functional alias status determination, new or in its dialog, apart from the
  // affiliation status subscription below.
  // The affiliation status subscription (TS 24.379 clause 9.2.1.3) has no info body.
  McpttInfo info;
  try {
    info = message_info(message, svc_);
  } catch (const std::exception &) {
    // No (or no valid) info body: the affiliation status subscription, decided below by its event package.
  }
  const auto req_type = alias_request_type(info).first;
  if (alias_subscriptions_.contains(message.dialog_id) || req_type == "functional-alias-status-determination" ||
      req_type == "fa-user-status-determination") {
    response = alias_subscribe(message, user.id, info, req_type);
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.3: affiliation status change from a client (or a functional alias activation, decided
// by the server owning the functional aliases, TS 24.379 clause 9A.2.2.2.3).
void McServer::affiliation_publish(const SipMessage &message, User &user, SipResponse &response) {
  auto info = message_info(message, svc_);
  for (const auto &part : message.parts)
    if (part.content_type == "application/pidf+xml" && is_functional_alias_pidf(part.body)) {
      // TS 24.379 clause 9A.2.2.2.3: on split servers this server answers and passes each change on to the server
      // owning the aliases (clause 9A.2.2.2.6).
      if (aliases_owned_elsewhere() && user.peer.empty()) {
        response = served_alias_publish(message, user, info, part.body);
        return;
      }
      response = functional_alias_publish(message, user, info, part.body);
      return;
    }
  // TS 24.379 clause 9.2.2.2.3 steps 1 to 4: the mcptt-info names the served user (<mcptt-request-uri>); the client
  // is the one of the PIDF's tuple (step 10), the mcptt-info needs no <mcptt-client-id> (clause 9.2.1.2 step 2).
  // Another user's MC service ID: the mandatory mode, decided here (step 4) or passed on (clause 9.2.2.2.9).
  if (info.request_uri != user.id) {
    response = other_affiliation_publish(message, user.id, info, {});
    return;
  }
  change_affiliation(message, user, user.id, response);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.3 steps 5 to 19 (TS 24.281 clause 8.2.2.2.3) for the served user, the PUBLISH from
// `originator` (the served user itself, or a user authorised by step 4: the mandatory mode).
void McServer::change_affiliation(const SipMessage &message, User &user, const std::string &originator,
                                  SipResponse &response) {
  const bool own = originator == user.id;
  // TS 24.379 clause 9.2.2.2.3 step 5: an affiliation lasts until changed, so Expires is 4294967295 (or 0 to end it).
  const auto expires = std::string(get_header(message.headers, "Expires"));
  if (expires != "0" && expires != "4294967295") {
    response.status_code = 423;
    response.headers = {{"Min-Expires", "4294967295"}};
    return;
  }
  // RFC 3903 section 6 step 3: a PUBLISH without SIP-If-Match is an initial publication, which replaces the state
  // (a restarted client has no entity tag); one naming an entity tag other than the current one is refused with 412.
  const auto match = get_header(message.headers, "SIP-If-Match");
  if (!match.empty() && match != user.affiliation_etag) {
    response.status_code = 412;
    return;
  }
  std::optional<Affiliation> affiliation;
  for (auto &part : message.parts)
    if (part.content_type == "application/pidf+xml") {
      if (affiliation) throw std::runtime_error("duplicate PIDF");
      affiliation = parse_affiliation(part.body);
    }
  const bool removing = expires == "0";
  // The PUBLISH does not depend on a subscription to the affiliation status: without one, the outcome is not notified
  // (clause 9.2.2.2.5). Clause 9.2.1.2 NOTE 2: a client no longer interested in any group needs no PIDF, Expires 0
  // is enough (clause 9.2.2.2.3 precondition 5 asks for the PIDF all the same, a defect of the clause).
  if (affiliation ? !own_affiliation(*affiliation) : !removing) {
    response.status_code = 403;
    return;
  }
  // TS 24.379 clause 9.2.2.2.3 steps 8 and 9 (TS 24.281 clause 8.2.2.2.3 likewise): the PUBLISH is answered 200 (OK)
  // with the candidate expiration time before the "entity" attribute of the PIDF's <presence> is looked at; one other
  // than the served MC service ID goes no further (nothing applied, nobody notified).
  if (affiliation && affiliation->user_id != user.id) {
    response.status_code = 200;
    response.headers = {{"Expires", removing ? "0" : "4294967295"}};
    if (!removing && !user.affiliation_etag.empty()) response.headers.push_back({"SIP-ETag", user.affiliation_etag});
    event("affiliation_entity_ignored", {{"user_id", user.id}, {"entity", affiliation->user_id}});
    return;
  }
  if (affiliation && affiliation->client_id != user.client) {
    response.status_code = 403;
    return;
  }
  std::set<std::string> groups;
  const auto limit = removing ? 0u : affiliation_limit(user.id);
  if (!removing)
    for (auto &group : affiliation->groups) {
      // Clause 9.2.2.2.3 step 8: the PUBLISH is answered 200 (OK) whatever the outcome per group. The controlling
      // function refuses a user who is not a member (clause 9.2.2.3.3 step 5), and the participating function then
      // removes the group (clause 9.2.2.2.6), so the notified status (clause 9.2.2.2.5) does not list it.
      bool admitted = false;
      try {
        admitted = member(group_profile(group), user.id);
      } catch (const std::exception &) { // an unknown group
      }
      if (!admitted) {
        event("affiliation_refused", {{"user_id", user.id}, {"group_id", group}, {"reason", "not a member"}});
        continue;
      }
      // TS 24.379 clause 9.2.2.2.3 step 7c: beyond N2, keep the groups in the order requested.
      if (limit && groups.size() >= limit) {
        event("affiliation_limited", {{"user_id", user.id}, {"group_id", group}, {"max_affiliations", limit}});
        continue;
      }
      groups.insert(group);
    }
  // TS 24.379 clause 9.2.2.3.3 step 10 a0: the controlling function refuses some de-affiliations, and the user stays
  // affiliated to those groups (the PUBLISH is still answered 200, step 8 of clause 9.2.2.2.3).
  std::set<std::string> leaving;
  for (const auto &group : user.groups)
    if (!groups.contains(group)) leaving.insert(group);
  groups.merge(deaffiliation_forbidden(user, leaving));
  user.affiliation_etag = affiliation_entity_tag(own, removing, user.affiliation_etag, random_id());
  user.handled_pid = affiliation ? affiliation->publication_id : std::string{};
  // Step 19 (apply_affiliation): the served user's subscribers, its own clients among them, are notified.
  apply_affiliation(user, std::move(groups));
  response.headers = {{"Expires", removing ? "0" : "4294967295"}};
  if (!removing) response.headers.push_back({"SIP-ETag", user.affiliation_etag});
  Json details{{"user_id", user.id}, {"groups", user.groups}};
  if (!own) details["by"] = originator; // mandatory mode: the originating user
  event(removing ? "deaffiliated" : "affiliated", details);
}

//------------------------------------------------------------------------------
// SIP MESSAGE from a served user: an MBMS listening status (TS 24.379 clause 14.2.3), regroup (TS 24.379 clause
// 16), private call services (TS 24.379 clauses 11.1.5 to 11.1.9), functional alias binding (TS 24.379 clause
// 9A.4), ad hoc alerts (TS 24.379 clause 12.1A), group emergency alerts (TS 24.379 clause 12.1.3), the cancel of a
// group's in-progress imminent peril state (TS 24.379 clause 10.1.6) and the emergency remote floor request trigger
// (TS 24.379 clause 18); a request for a function controlled elsewhere is passed on.
void McServer::user_message(const SipMessage &message, User &user, SipResponse &response) {
  // TS 24.379 clause 14.2.3: a listening status report for the IP multicast profile (src/server/multicast.cpp).
  if (const auto usage = mbms_usage_part(message)) {
    response = mbms_usage_message(message, user, usage->first, usage->second);
    return;
  }
  // TS 24.379 clause 16: a regroup request carries its own MIME body and is not a
  // call service request, so it is handled before the rest.
  if (const auto *regroup = regroup_part(message)) {
    response = regroup_message(message, user, *regroup);
    return;
  }
  auto info = message_info(message, svc_);
  // TS 24.379 clause 9.2.1.4: an affiliation status change request in negotiated mode for another user.
  if (user.peer.empty() && is_affiliation_command(message)) {
    response = negotiated_affiliation(message, user.id, info, {});
    return;
  }
  // TS 24.379 clause 18.1.2.1 step 4: the requester's authorisation is checked before the trigger goes to a
  // controlling function elsewhere (remote_floor_trigger checks it for a trigger controlled here).
  const bool remote_floor = svc_.service == Service::mcptt && is_remote_floor_trigger(info);
  if (remote_floor && user.peer.empty() && !user_profile(user.id).value("trigger_remote_floor_request", false)) {
    response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::remote_floor_not_authorised))}};
    return;
  }
  if (user.peer.empty() && message_to_controller(message, user, info, response)) return;
  // TS 24.379 clause 18: an emergency remote floor request trigger (private_services.cpp).
  if (remote_floor) {
    response = remote_floor_trigger(message, user, info);
    return;
  }
  if (info.adhoc_alert) {
    response = adhoc_alert_message(message, user, info);
    return;
  }
  if (info.service.contains("request-type") && info.service.at("request-type") == "fa-group-binding-req") {
    response = alias_binding_message(message, user, info);
    return;
  }
  if (info.service.contains("request-type") || info.service.contains("response-type")) {
    response = private_service_message(message, user, info);
    return;
  }
  // TS 24.379 6.3.1.3 p2, p3: what is not one of the MESSAGEs above goes to group_alert_message, whose
  // validate_priority refuses anything but an alert or a priority state change with 403.
  group_alert_message(message, user, info, response);
}

//------------------------------------------------------------------------------
// The originating participating function for a group or call controlled elsewhere: a SIP MESSAGE goes on to the
// controlling function (asserting this function's PSI, the user in <mcptt-calling-user-id>), after the checks of TS 24.379 clause 9A.4.2.2.2 (functional alias binding) and of the
// requester's authorisation (TS 24.379 clause 6.3.3.1). Returns true when `response` is the answer.
bool McServer::message_to_controller(const SipMessage &message, User &user, const McpttInfo &info,
                                     SipResponse &response) {
  // Originating participating function for a group or call controlled elsewhere.
  const bool call_service =
      info.adhoc_alert || info.service.contains("request-type") || info.service.contains("response-type");
  auto controller = call_service ? call_controller() : group_controller(info.request_uri);

  // A transfer or forwarding request concerns the user's current call
  // and goes to the function controlling it (TS 24.379 clauses 11.1.8.3 and 11.1.9.3).
  const auto type = info.service.contains("request-type") ? info.service.at("request-type") : std::string{};
  // TS 24.379 clause 9A.4.2.2.2 (TS 24.281 clause 20.4.2.2.2): the participating function checks a binding
  // request before passing it to the controlling function.
  if (type == "fa-group-binding-req" && !controller.empty())
    if (const auto warning = alias_binding_refusal(user, message, info); !warning.empty()) {
      response.status_code = 403;
      response.headers = {{"Warning", warning_value(warning)}};
      return true;
    }
  if (type == "transfer-private-call-request" || type == "forward-private-call-request")
    for (const auto &[dialog, relay] : relays_)
      if (relay->user == user.id && !relay->ended) {
        controller = relay->peer;
        break;
      }
  if (!controller.empty() && call_service)
    if (const auto warning = service_request_refusal(user, info); !warning.empty()) {
      response.status_code = 403;
      response.headers = {{"Warning", warning_value(warning)}};
      return true;
    }
  // TS 24.379 12.1A.2.1 p1 4), 5), 6), 7), 8), 10), 11), 12) and TS 24.379 12.1A.2.7 p1 4), 6), 8), 10), 11), 12),
  // 13), 14), p3: an ad hoc group emergency alert or its criteria modification goes on to the controlling function
  // (call_controller), the user in <mcptt-calling-user-id> (relayed_for), its final response back to the client.
  if (!controller.empty()) {
    // TS 24.281 clause 11.2.2.1 steps 3) and 4) (TS 24.379 clause 12.1.2.1 the same): an alert of a user not affiliated
    // to the group affiliates it implicitly, which fails at N2 (<MaxAffiliationsN2>): 486 (Busy Here) with warning 102.
    if (!call_service && alert_n2_reached(user, info)) {
      too_many_affiliations(response, user);
      return true;
    }
    const auto implicit = call_service ? std::string{} : begin_implicit_affiliation(user, info, true);
    // TS 24.281 clauses 9.2.4.3.1 step 13, 9.2.5.3.1.1 step 13 and 20.4.2.2.2 step 14 (TS 24.379 likewise): the
    // service's ICSI in the P-Asserted-Service, where the client's request (P-Preferred-Service) has none.
    auto headers = relayed_to(controller);
    if (get_header(message.headers, "P-Asserted-Service").empty()) headers.push_back({"P-Asserted-Service", svc_.icsi});
    response = relay_message(
        relayed_for(message, user.id), peers_.at(controller).service_uri, std::move(headers),
        [this, id = user.id, implicit](int status) { end_implicit_affiliation(id, implicit, status < 300); });
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 12.1.3.1 to 12.1.3.3: an emergency alert, its cancellation or a change of the in-progress
// emergency (or imminent peril) state of a group, with implicit affiliation for an alert (TS 24.379 clause
// 9.2.2.3.6); the guard of that affiliation lives until the answer is final. TS 24.379 clauses 10.1.6.3.1.1 and
// 10.1.6.4.1.1: the cancel of a group's in-progress imminent peril state outside a call (steps 2 to 4 of each: the
// MCPTT ICSI, the affiliation, the authorisation of clause 6.3.3.1.13.6 in validate_priority).
void McServer::group_alert_message(const SipMessage &message, User &user, McpttInfo &info, SipResponse &response) {
  // TS 24.379 clauses 12.1.3.1 to 12.1.3.3: an emergency alert, its cancellation or a change of the
  // in-progress emergency (or imminent peril) state of a group, with implicit affiliation for an alert.
  auto profile = group_profile(info.request_uri);
  // TS 24.281 clause 11.2.3.1 step 2A) (TS 24.379 clause 12.1.3.1 the same): an alert or its cancellation on a group of
  // <preconfigured-group-use-only>: 403 (Forbidden) with warning 168 (after the ICSI check of step 2)).
  if (info.alert.has_value() && accepts_mcptt(message) && profile.value("preconfigured_use_only", false)) {
    response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::alert_preconfigured_use_only))}};
    return;
  }
  ImplicitAffiliation implicit;
  // A member told of a regroup is affiliated with it (TS 24.379 clauses 16.2.2.4 and 16.3.2.4 step 3 h)).
  const bool regrouped_member = regroup_affiliated(user, info.request_uri);
  // TS 24.281 clause 11.2.2.1 steps 3) and 4) (TS 24.379 clause 12.1.2.1 the same): the implicit affiliation of an
  // alert fails at N2: 486 (Busy Here) with warning 102.
  if (!regrouped_member && info.client_id == user.client && alert_n2_reached(user, info)) {
    too_many_affiliations(response, user);
    return;
  }
  if (!user.groups.contains(info.request_uri) && !regrouped_member && info.alert == true &&
      info.client_id == user.client)
    (void)implicitly_affiliate(user, info.request_uri, profile, response, implicit);
  if (info.client_id != user.client || (!user.groups.contains(info.request_uri) && !regrouped_member) ||
      !member(profile, user.id) || message.request_uri != cfg_.at(svc_.name).at("service_uri").get<std::string>() ||
      !accepts_mcptt(message)) {
    response.status_code = 403;
    // TS 24.281 clause 11.2.3.1 p1 4)b)i)II) (TS 24.379 clause 12.1.3.1 likewise): an alert by a user not affiliated
    // and not eligible to implicit affiliation is refused with warning 120.
    if (info.alert == true && info.client_id == user.client && !user.groups.contains(info.request_uri) &&
        !regrouped_member && response.headers.empty())
      response.headers = {{"Warning", warning_value(warn(Warning::not_affiliated))}};
    return;
  }
  // The request as received: TS 24.281 clause 11.2.3.2 1) b) accepts an unauthorised MCVideo alert cancellation with
  // an authorised emergency state cancellation; validate_priority then drops its <alert-ind> (a correction to "true").
  const auto request = info;
  std::optional<McpttInfo> correction;
  bool emergency_kept = false;
  if (!validate_priority(message, user, profile, info, response, correction, true, &emergency_kept)) return;
  const bool alert_cancel_authorised = !(correction && correction->alert == true);
  // TS 24.379 clause 12.1.3.1 steps 3) and 3a): whether a call is ongoing on the group decides between clauses
  // 12.1.3.2 and 12.1.3.3, and so the receipt (priority_receipt_info).
  const auto session = sessions_.find(info.request_uri);
  const bool call_ongoing = session != sessions_.end() && session->second && !session_legs(*session->second).empty();
  const bool was_imminent = priorities_.contains(info.request_uri) && priorities_.at(info.request_uri).imminent;
  apply_priority(info.request_uri, user.id, info, profile, message_location(message));
  // Whether the sender, an affiliated member, is told too (priority_fanout_tells_sender): joined is having a leg in
  // the call on the group.
  const bool tell_sender =
      priority_fanout_tells_sender(info, call_ongoing && has_leg(*session->second, user.id));
  schedule([this, info, request, id = user.id, call_ongoing, tell_sender, alert_cancel_authorised, was_imminent,
            emergency_kept] {
    // An imminent peril state cancel (TS 24.379 clause 10.1.6.4.1.1 steps 4 to 6) is a state change, like an
    // emergency one: each affiliated member is told, a participant of a call on the group in its dialog.
    priority_fanout(info.request_uri, id, info, !info.emergency && !info.imminent_peril, EmergencyChange::none,
                    tell_sender, was_imminent);
    // TS 24.379 clauses 12.1.3.1 4) b) v), 12.1.3.2 2) g) to j), 12.1.3.3 2) g) to j) (clause 6.3.3.1.20), and the
    // originator's own notification of clause 10.1.6.4.1.1 6); TS 24.281 clauses 11.2.3.1 4) b) v), vi) and 11.2.3.2
    // 1) b) vii) to ix), 2) g) to k) (mcvideo_priority_receipt_info); TS 24.379 clause 12.1.3.2 1) b) vii) to ix)
    // (kept_alert_receipt_info).
    if (auto *target = by_id(id)) {
      const bool receipt = request.alert || info.alert || info.emergency;
      priority_message(*target,
                       svc_.service == Service::mcvideo
                           ? mcvideo_priority_receipt_info(request, info.request_uri, id, alert_cancel_authorised,
                                                           emergency_kept)
                       : !alert_cancel_authorised && call_ongoing
                           ? kept_alert_receipt_info(request, info.request_uri, id) // TS 24.379 12.1.3.2 1) b) vii)
                           : [&] {
                               auto receipt = priority_receipt_info(info, info.request_uri, id, call_ongoing);
                               // TS 24.379 clause 12.1.3.2 2) j) ii): an authorised alert cancellation with an
                               // unauthorised emergency call cancellation; the group stays in the emergency state.
                               if (emergency_kept) receipt.emergency = true;
                               // TS 24.379 clause 12.1.3.3 step 2) j) i) B): without a call on the group, an
                               // unauthorised alert cancellation with the emergency state cancellation: <alert-ind>
                               // "true" in the receipt (the alert stays).
                               if (!call_ongoing && !alert_cancel_authorised && request.alert == false &&
                                   request.emergency == false) {
                                 receipt.alert = true;
                                 receipt.originated_by.clear();
                               }
                               return receipt;
                             }(),
                       receipt);
    }
  });
}

//------------------------------------------------------------------------------
// INVITE from a served user or a peer function: call setup and re-INVITE. Pre-established sessions (TS 24.379
// clause 8.2.2, and re-INVITEs in their dialogs, clause 8.3.2.1) go to pre_session.cpp; a call controlled elsewhere is
// relayed; ambient listening (clause 11.1.6), private
// (clause 11.1.1), ad hoc (clause 17.4.2) and server video (TS 24.281 clauses 12.2.3.2.5 and 13.2.3.2.3) calls go
// to their procedures, group calls to group_invite().
void McServer::invite_request(const SipMessage &message, User &user, SipResponse &response) {
  // TS 24.379 clause 6.3.1.1: an INVITE to the PSI identifying pre-established session set-up (clause 8.2.2); a
  // re-INVITE of a pre-established session: the call's when it carries MC service information during a call over the
  // session (clauses 10.1.1.3.1.3, 11.1.1.3.1.3: pre_session_call_reinvite), else a modification (clause 8.3.2.1).
  if (const auto found = pre_sessions_.find(message.dialog_id); found != pre_sessions_.end()) {
    if (found->second->user != user.id) {
      response.status_code = 481;
      return;
    }
    if (!message.remote_media) {
      response.status_code = 488; // clause 8.3.2.1 step 1
      return;
    }
    if (pre_session_call_reinvite(message, user, found->second, response)) return;
    pre_session_offer(message, user, response);
    return;
  }
  if (message.request_uri == pre_established_uri() && !legs_.contains(message.dialog_id)) {
    pre_session_invite(message, user, response);
    return;
  }
  if (auto answer = plain_reinvite(message, user)) {
    response = std::move(*answer);
    return;
  }
  auto info = message_info(message, svc_);
  // TS 24.281 clauses 9.2.1.3.1.1 p2 3) and 9.2.2.3.1.1 p2 3) (TS 24.379 clauses 10.1.1.3.1.1 and 10.1.2.3.1.1 step
  // 3): a served user that local policy does not authorise to make prearranged (chat) group calls is refused 403
  // with warning 109 (108). The policy: the user IDs of the service's "local_policy"."no_prearranged_group_calls"
  // ("no_chat_group_calls").
  if (!legs_.contains(message.dialog_id) && user.peer.empty() &&
      (info.session_type == "prearranged" || info.session_type == "chat")) {
    const bool chat = info.session_type == "chat";
    const auto denied = cfg_.at(svc_.name)
                            .value("local_policy", Json::object())
                            .value(chat ? "no_chat_group_calls" : "no_prearranged_group_calls", Json::array());
    if (denied.is_array() && std::find(denied.begin(), denied.end(), Json(user.id)) != denied.end()) {
      response.status_code = 403;
      response.headers = {{"Warning", warning_value(warn(chat ? Warning::chat_calls_not_authorised
                                                              : Warning::prearranged_calls_not_authorised))}};
      return;
    }
  }
  if (!legs_.contains(message.dialog_id) && user.peer.empty() && info.session_type == "chat" &&
      !user.groups.contains(info.request_uri) && !regroup_affiliated(user, info.request_uri) &&
      group_controller(info.request_uri) != "" && affiliation_limit_reached(user, info)) {
    too_many_affiliations(response, user);
    return;
  }
  if (!legs_.contains(message.dialog_id) && group_calls_exceeded(user, info)) {
    response.status_code = 486;
    response.headers = {{"Warning", warning_value(warn(Warning::max_group_calls))}};
    return;
  }
  // TS 24.281 clause 6.3.2.1.8 p3 1) (TS 24.379 clause 6.3.2.1.8 step 1): no non-controlling function for the
  // <associated-group-id>: 404 (Not Found) with warning 142.
  if (!legs_.contains(message.dialog_id) && user.peer.empty() && associated_function_unknown(info)) {
    response.status_code = 404;
    response.headers = {{"Warning", warning_value(warn(Warning::controller_unknown))}};
    return;
  }
  // TS 24.379 clause 10.1.1.5.5: a call on a temporary group placed from a constituent group this server controls.
  if (!legs_.contains(message.dialog_id) && temporary_origin_request(message, user, info, response)) return;
  if (!legs_.contains(message.dialog_id) && user.peer.empty() && invite_to_controller(message, user, info, response))
    return;
  if (!legs_.contains(message.dialog_id)) release_listened_to(user.id, ambient_reason("initiated-by"));

  // TS 24.379 clause 11.1.6: ambient listening call.
  if (info.session_type == svc_.ambient) {
    response = ambient_invite(message, user, info);
    return;
  }
  // TS 24.379 clause 11.1.1: private and first-to-answer call (TS 24.281 clauses 12.2.3 and 13.2.3: one-to-one
  // video pull and push).
  if (info.session_type == "private" || info.session_type == "first-to-answer" || video_one_to_one(info.session_type)) {
    response = private_invite(message, user, info);
    return;
  }
  // TS 24.379 clause 17.4.2: ad hoc group call setup.
  if (info.session_type == "adhoc") {
    response = adhoc_invite(message, user, info);
    return;
  }
  // TS 24.281 clauses 12.2.3.2.5 and 13.2.3.2.3: video pull from and push to this server (service_invite).
  if (auto answer = service_invite(message, user, info)) {
    response = std::move(*answer);
    return;
  }
  group_invite(message, user, info, response);
}

//------------------------------------------------------------------------------
// A re-INVITE in the dialog of a call leg that carries no MC service information changes nothing the MC procedures
// handle: a session refresh (RFC 4028 section 7.4), or a hold or resume of a private call (RFC 5359 section 2.1). The
// same media, or no offer, is answered 200 (OK) with the current session description (RFC 3264 section 8); a hold or
// resume goes to private_hold_resume; any other change of the media, the floor control SSRC among them (TS 24.380
// clause 4.3.3.1, peer_floor_ssrc_refused), is refused with 488 (Not Acceptable Here) before anything is accepted, so
// the session goes on unchanged (RFC 3261 section 14.2: a UAS that rejects the offer of a re-INVITE keeps the
// session as it was). Returns nothing for a request that is not such a re-INVITE.
std::optional<SipResponse> McServer::plain_reinvite(const SipMessage &message, const User &user) {
  const auto found = legs_.find(message.dialog_id);
  if (found == legs_.end()) return std::nullopt;
  const auto parts = parts_of(message);
  if (std::any_of(parts.begin(), parts.end(), [&](const auto &part) { return part.content_type == svc_.info_mime; }))
    return std::nullopt;

  const auto leg = found->second;
  SipResponse response;
  if (leg->user != user.id || !leg->active || !leg->session) {
    response.status_code = 481;
    return response;
  }
  if (leg->session->private_call)
    if (auto answer = private_hold_resume(message, user, McpttInfo{}, leg, *leg->session)) return answer;
  const auto &old = leg->remote;
  const auto &offer = message.remote_media;
  const bool same = old && offer && old->address == offer->address && old->audio_port == offer->audio_port &&
                    old->control == offer->control && old->floor_address == offer->floor_address &&
                    old->floor_port == offer->floor_port && old->floor_ssrc == offer->floor_ssrc &&
                    old->payload_type == offer->payload_type &&
                    old->octet_aligned == offer->octet_aligned && old->direction == offer->direction &&
                    old->protected_media == offer->protected_media &&
                    (!old->video || (offer->video && old->video->port == offer->video->port));
  if (offer && !same) {
    response.status_code = 488;
    event("reinvite_refused", {{"user_id", user.id}, {"reason", "media change without MC service information"}});
    return response;
  }
  response.status_code = 200;
  response.local_media = answer_media(*leg);
  event("session_refreshed", {{"user_id", user.id}, {"offer", offer.has_value()}});
  return response;
}

//------------------------------------------------------------------------------
// Helper: the number of group calls the user takes part in, ad hoc group calls included (TS 24.379 clause 17.3.2.1.1
// step 6, TS 24.281 clause 22.3.2.1.1 step 6: an ad hoc group call counts against the same N6), other than one on the
// given group: here, and those relayed to another controlling function.
std::size_t McServer::group_calls(const std::string &id, const std::string &except) const {
  std::set<std::string> groups;
  for (const auto &[dialog, leg] : legs_)
    if (leg->user == id && leg->session && !leg->session->private_call && !ended_here_.contains(dialog))
      groups.insert(leg->session->group);
  for (const auto &[dialog, relay] : relays_)
    if (relay->user == id && !relay->ended && !relay->group.empty()) groups.insert(relay->group);
  groups.erase(except);
  return groups.size();
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.3.1.1 step 5 (TS 24.281 clause 9.2.1.3.1.1): whether a served user's new group call goes over
// <MaxSimultaneousCallsN6> of its profile ("group_call"."max_calls"; no limit without it); TS 24.379 clause
// 17.3.2.1.1 step 6 (TS 24.281 clause 22.3.2.1.1 step 6) for a new ad hoc group call. NOTE 3 (local policy; clause
// 17.3.2.1.1 NOTE 1 for an ad hoc one): an emergency or imminent peril call is an exception to the limit.
bool McServer::group_calls_exceeded(const User &user, const McpttInfo &info) {
  if (!user.peer.empty() ||
      (info.session_type != "prearranged" && info.session_type != "chat" && info.session_type != "adhoc") ||
      info.emergency == true || info.adhoc_emergency == true || info.imminent_peril == true)
    return false;
  const auto calls = group_calls(user.id, info.request_uri);
  if (!calls) return false;
  try {
    const auto limit = user_profile(user.id).value("group_call", Json::object()).value("max_calls", 0u);
    if (!limit || calls < limit) return false;
    event("group_call_limit_reached", {{"user_id", user.id}, {"group_id", info.request_uri}, {"limit", limit}});
    return true;
  } catch (const std::exception &) {
    return false; // no user profile: the procedures that need one refuse the request
  }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.2 (the originating participating function): a call controlled elsewhere (by the peer of a
// session alias, the group's controller or the call controller) is relayed there. Returns true when `response` is
// the answer.
bool McServer::invite_to_controller(const SipMessage &message, User &user, const McpttInfo &info,
                                    SipResponse &response) {
  // Originating participating function for a call controlled elsewhere.
  std::string controller, target;
  // TS 24.379 10.1.1.3.5.1 p2: the re-join of a call controlled elsewhere, to the session alias of its MCPTT session
  // identity, goes to that controlling function as an on-demand prearranged group call does (clause 10.1.1.3.1.1).
  // An INVITE to a session identity mapped to a peer's (TS 24.379 17.3.4.1.1 p1, the rejoin of an ad hoc group call)
  // goes to that session identity.
  if (const auto alias = session_aliases_.find(message.request_uri); alias != session_aliases_.end()) {
    controller = alias->second.peer;
    target = alias->second.remote;
  } else if (info.session_type == "prearranged" || info.session_type == "chat") {
    controller = group_controller(info.request_uri);
    // TS 24.379 clause 10.1.1.3.1.1 ("If incoming SIP INVITE request contains an <associated-group-id> element"): the
    // request goes to the non-controlling function of the constituent group (clause 10.1.1.5.5).
    if (const auto function = constituent_function(info); !function.empty()) controller = function;
  } else
    controller = call_controller();
  if (!controller.empty()) {
    if (info.session_type == "private")
      if (const auto warning = check_service_mapping(user.id, message, info); !warning.empty()) {
        response.status_code = 403;
        response.headers = {{"Warning", warning_value(warning)}};
        return true;
      }
    if (target.empty()) {
      if (message.request_uri != cfg_.at(svc_.name).at("service_uri").get<std::string>()) {
        response.status_code = 404;
        return true;
      }
      target = peers_.at(controller).service_uri;
    }
    response = relay_outgoing(message, user, controller, target);
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.2 (prearranged) and clause 10.1.2.4.1 (chat): the controlling function receives a group
// call request (or a re-INVITE of a joined participant, clause 10.1.1.4.7). The implicit affiliation guard lives
// until the answer is final (TS 24.379 clause 9.2.2.3.11).
void McServer::group_invite(const SipMessage &message, User &user, McpttInfo &info, SipResponse &response) {
  const auto service = cfg_.at(svc_.name).at("service_uri").get<std::string>();
  // TS 24.379 10.1.1.3.5.1 p2 (the combined participating function) and TS 24.379 10.1.1.4.5.1 p1 5), 7), 9), 11),
  // 12), 13), 14), 15), 16): an INVITE to the MCPTT session identity of an ongoing prearranged group call
  // (session_addressed) is its re-join, taken by the steps below as a join: the caller's MCPTT ID (authenticated),
  // the priority checks of clause 6.3.3.2.2 (validate_priority), the Resource-Priority, the 200 (OK) with the SDP
  // answer and the media plane (answer_group_invite), the conference NOTIFY to the subscribers (notify_conference).
  const bool session_addressed = message.request_uri.starts_with(session_service_ + ";mcptt-session=");
  std::shared_ptr<Session> session;
  // TS 24.281 clause 9.2.1.5.3.1 (TS 24.379 clause 10.1.1.5.3.1): an INVITE to the session identity of a call this
  // server runs as the non-controlling function of a temporary group session: the non-controlling function "act[s]
  // as a controlling MCVideo function towards the MCVideo client" (clause 9.2.1.4.5.1). The client's invitation named
  // the temporary group (6.3.4.1.2 step 6a), which its re-join may name too: the call is its constituent group's here.
  if (session_addressed && !legs_.contains(message.dialog_id))
    for (const auto &[group, candidate] : sessions_)
      if (candidate->uri == message.request_uri && candidate->non_controlling && !candidate->nc_temporary.empty() &&
          info.request_uri == candidate->nc_temporary) {
        info.request_uri = candidate->group;
        break;
      }
  if (!find_group_session(message, info, session_addressed, session, response)) return;
  const bool nc_rejoin = session_addressed && session && session->non_controlling && !session->nc_temporary.empty() &&
                         !legs_.contains(message.dialog_id);
  if (info.client_id != user.client || (info.session_type != "prearranged" && info.session_type != "chat")) {
    response.status_code = 403;
    return;
  }
  const bool chat_request = info.session_type == "chat";
  // TS 24.281 clause 9.2.2.4.1.1 p2 2)c) (TS 24.379 clause 10.1.2.4.1.1 step 2 c)): a chat INVITE whose Contact has
  // the isfocus media feature tag is refused 403 (Forbidden); only a controlling function is a focus.
  if (chat_request && !legs_.contains(message.dialog_id) && !session_addressed &&
      get_header(message.headers, "Contact").find(";isfocus") != std::string_view::npos) {
    response.status_code = 403;
    return;
  }

  // TS 24.379 clause 10.1.1.4.2 (prearranged) and clause 10.1.2.4.1 (chat): the controlling function
  // receives a group call request.
  std::string calling_constituent;
  // TS 24.379 clause 10.1.1.4.7: a re-INVITE in the dialog of a participant of a call on a group regroup or temporary
  // group (an emergency or imminent peril upgrade or cancel) has no constituent group step; the constituent group and
  // the affiliation were checked with its initial INVITE (a client sends <associated-group-id> only there).
  const bool regroup_reinvite = legs_.contains(message.dialog_id) && regroups_.contains(info.request_uri);
  if (!regroup_reinvite && !regroup_constituent_allowed(user, info, calling_constituent, response)) return;
  ImplicitAffiliation implicit;
  // TS 24.379 clause 10.1.1.3.1.1 step 6 and clause 10.1.1.3.1.2 steps 11 b) and 12) (the originating participating
  // function here): a call placed on a remotely initiated group call request affiliates implicitly as a chat join does.
  if (!user.groups.contains(info.request_uri) && !regroup_affiliated(user, info.request_uri) && user.peer.empty() &&
      (chat_request || (info.remotely_initiated_call_request == true && !legs_.contains(message.dialog_id))) &&
      affiliation_limit_reached(user, info)) {
    too_many_affiliations(response, user);
    return;
  }
  // TS 24.281 clause 6.3.5.2 p3 2) and 3) (TS 24.379 clause 6.3.5.2 likewise), from clause 9.2.1.4.2 p2 5)a) and
  // clause 9.2.2.4.1.1 (TS 24.379 clauses 10.1.1.4.2 and 10.1.2.4.1.1): the group document is retrieved before the
  // other checks. The GMS has none: 404 (Not Found) with warning 113; as no regroup is stored under the identity
  // either (clause 9.2.1.4.2 p2 6)b), NOTE 1A: the server cannot tell which kind of identity it is), warning 163 as
  // well. The GMS cannot be asked or answers otherwise: warning 114 (480 (Temporarily Unavailable)).
  if (!regroup_reinvite && !session_addressed && calling_constituent.empty() && !regroups_.contains(info.request_uri))
    if (const auto retrieved = group_document_status(info.request_uri); retrieved != 200) {
      response.status_code = retrieved == 404 ? 404 : 480;
      response.headers = {{"Warning", warning_value(warn(retrieved == 404 ? Warning::group_document_missing
                                                                          : Warning::group_document_unavailable))}};
      if (retrieved == 404) response.headers.push_back({"Warning", warning_value(warn(Warning::group_unknown))});
      return;
    }
  // TS 24.379 6.3.7.1 p1: a request to a public service identity that is not allocated: 404 (Not Found).
  if (!session_addressed && message.request_uri != service) {
    response.status_code = 404;
    return;
  }
  if (!message.remote_media) {
    response.status_code = 488;
    return;
  }
  // TS 24.281 clause 6.3.5.2 p3 5) and clause 9.2.1.4.2 p2 5)b) and c) (TS 24.379 clauses 6.3.5.2 and 10.1.1.4.2
  // likewise): the group document's checks (115, 116, 117/118, 167, 148) come before the affiliation check of clause
  // 6.3.6, which a later step of clause 9.2.1.4.2 makes.
  auto profile = group_profile(info.request_uri);
  if (!group_call_type_allowed(user, info, profile, chat_request, response, nc_rejoin)) return;
  if (!regroup_reinvite && !group_call_affiliated(user, info, chat_request, calling_constituent, implicit, response))
    return;
  const auto group_type = profile.value("type", std::string("prearranged"));
  const bool hierarchy = group_type == "group-broadcast" || group_type == "user-broadcast";
  if (hierarchy && !info.broadcast.value_or(false)) {
    response.status_code = 403;
    response.headers = {
        {"Warning", warning_value(warn(Warning::function_not_allowed, "broadcast group requires broadcast-ind"))}};
    return;
  }
  if (!group_media_acceptable(message, user, profile, response)) return;
  auto admission_policy = group_call_policy(profile);
  admission_policy["protect_floor"] = profile.value("protect_floor", false);
  if (!group_call_admitted(message, user, info, session, profile, admission_policy, response)) return;
  std::optional<McpttInfo> correction;

  // TS 24.379 clause 10.1.1.4.7: a re-INVITE of a joined participant changing the call's priority.
  const auto updating = legs_.find(message.dialog_id);
  if (updating != legs_.end())
    return priority_reinvite(message, user, info, session, profile, updating->second, correction, response);
  // The offer's floor control SSRC, before preemption or a broadcast's release of other calls (group_join_allowed,
  // create_group_session); RFC 3261 section 13.3.1.3: 488 (Not Acceptable Here).
  if (message.remote_media->control != MediaControl::none &&
      offered_floor_ssrc_refused(user, admission_policy.value("protect_floor", false),
                                 message.remote_media->floor_ssrc)) {
    response.status_code = 488;
    return;
  }

  // Clause 6.3.3.1.13.4, local policy: a receiver of a broadcast group call does not cancel its emergency state.
  if (session && session->broadcast && user.id != session->initiator && info.emergency == false) {
    broadcast_priority_refused(response);
    return;
  }
  if (!validate_priority(message, user, profile, info, response, correction)) return;
  const bool broadcast_request = info.broadcast.value_or(false);
  if (!group_join_allowed(user, info, session, profile, admission_policy, chat_request, broadcast_request, response))
    return;
  const bool creating = !session;
  if (creating)
    session = create_group_session(user, info, profile, admission_policy, group_type, hierarchy, broadcast_request,
                                   chat_request);
  // TS 24.380 clauses 14.3.5 and 6.3.5.2.2: the request initiates the call (a new one, or one that exists when
  // the group identity is called), unless it joins a chat group call that exists or rejoins by session identity.
  const bool initiates = !session_addressed && (creating || !chat_request);
  const auto leg = group_call_leg(message, user, info, session, profile, creating, initiates, correction, response);
  if (!leg) return;
  if (info.remotely_initiated_call_request == true && !implicit.group.empty())
    leg->remote_implicit_group = implicit.group;
  answer_group_invite(message, user, info, session, profile, leg, creating, session_addressed, response);
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.4.2 and 10.1.2.4.1: the group call a request joins, by its session URI (404 when it
// does not exist or is another group's) or by its group. Returns false when the request is refused in `response`.
bool McServer::find_group_session(const SipMessage &message, const McpttInfo &info, bool session_addressed,
                                  std::shared_ptr<Session> &session, SipResponse &response) {
  if (session_addressed) {
    for (const auto &[group, candidate] : sessions_)
      if (candidate->uri == message.request_uri) {
        session = candidate;
        break;
      }
    // TS 24.379 10.1.1.4.5.1 p1 2): a re-join of a call that is not ongoing (or another group's) is refused 404.
    if (!session || session->group != info.request_uri) {
      response.status_code = 404;
      return false;
    }
  } else if (auto existing = sessions_.find(info.request_uri); existing != sessions_.end()) {
    // TS 24.379 clause 10.1.1.4.2 step 9: a call being released (every remaining dialog ended by this server) is not
    // ongoing; the request creates a new session (step 14) instead of joining one that ends with its release.
    if (!group_session_releasing(existing->second->dialogs, ended_here_))
      session = existing->second;
    else
      event("group_call_being_released", {{"group_id", info.request_uri}, {"session_uri", existing->second->uri}});
  }
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.2.4.1 steps 5, 5a and 6b (clause 10.1.1.4.2 steps 6 and 6a likewise): a call to a group
// regroup carries the constituent group it is placed from (`calling_constituent`). Returns false when the request
// is refused in `response`.
bool McServer::regroup_constituent_allowed(const User &user, const McpttInfo &info, std::string &calling_constituent,
                                           SipResponse &response) {
  // TS 24.379 clause 10.1.2.4.1 steps 5, 5a and 6b (clause 10.1.1.4.2 steps 6 and 6a likewise): a call whose group
  // identity is a group regroup carries the constituent group it is placed
  // from. NOTE 4: the function serving that constituent has already assured
  // the caller's affiliation to it, so affiliation to the regroup itself is
  // not required. A user regroup has no constituent groups and needs none.
  if (const auto held = regroups_.find(info.request_uri); held != regroups_.end() && !held->second.groups.empty()) {
    const auto &groups = held->second.groups;
    // TS 24.379 clause 10.1.1.2.1.1 step 14 d) (TS 24.281 clause 9.2.1.2.1.1 step 14 d) i)): a client names the
    // constituent group in <associated-group-id>; the function of that group passes it on in <mcptt-calling-group-id>
    // (TS 24.281 clause 6.3.4.1.4 step 4 c)), as a request from another function carries it. This server is both
    // functions for its own users; <mcptt-calling-group-id> from a user is still read (earlier clients).
    const auto constituent =
        user.peer.empty() && !info.associated_group.empty() ? info.associated_group : info.calling_group;
    if (constituent.empty()) {
      event("regroup_call_refused",
            {{"user_id", user.id}, {"regroup", info.request_uri}, {"reason", "no calling group identity"}});
      response.status_code = 403;
      return false;
    }
    if (std::find(groups.begin(), groups.end(), constituent) == groups.end()) {
      event("regroup_call_refused", {{"user_id", user.id},
                                     {"regroup", info.request_uri},
                                     {"calling_group", constituent},
                                     {"reason", "not a constituent group"}});
      response.status_code = 403;
      response.headers = {{"Warning", warning_value(warn(Warning::not_affiliated))}};
      return false;
    }
    calling_constituent = constituent;
  }
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.2.4.1 step 6: the caller is affiliated to the group (or to the constituent group of a
// regroup), or affiliated implicitly for a chat join or an emergency or imminent peril call (TS 24.379 clause
// 9.2.2.3.6, `implicit` guarding it). Returns false when the request is refused in `response`.
bool McServer::group_call_affiliated(User &user, const McpttInfo &info, bool chat_request,
                                     const std::string &calling_constituent, ImplicitAffiliation &implicit,
                                     SipResponse &response) {
  if (!calling_constituent.empty() && user.groups.contains(calling_constituent)) {
    // Affiliated to the constituent group: that is the affiliation step 6 asks for.
  } else if (regroup_affiliated(user, info.request_uri)) {
    // Affiliated with the regroup by its notice (TS 24.379 clauses 16.2.2.4 and 16.3.2.4 step 3 h)).
  } else if (!user.groups.contains(info.request_uri)) {
    // TS 24.379 10.1.1.4.5.1 p1 8): a re-join by a user not affiliated to the group is refused the same way.
    bool affiliated_now = false;
    // TS 24.379 clause 10.1.1.4.2 steps 14) c) and 15) e): an emergency or imminent peril call, or one with
    // <remotely-initiated-call-request-ind> "true" (clause 10.1.5), from a member not affiliated (clause 9.2.2.3.7).
    if (chat_request || info.emergency == true || info.imminent_peril == true ||
        info.remotely_initiated_call_request == true) {
      try {
        affiliated_now =
            implicitly_affiliate(user, info.request_uri, group_profile(info.request_uri), response, implicit);
      } catch (const std::exception &) {
        // The group document is not available: no implicit affiliation, refused below as not affiliated.
      }
    }
    if (!affiliated_now) {
      response.status_code = 403;
      response.headers = {{"Warning", warning_value(warn(Warning::not_affiliated))}};
      return false;
    }
  }
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.2.4.1 steps 4b and 4c (clause 10.1.1.4.2 steps 5a1 and 5b) and clause 4.4.2 (warnings 117
// and 118): the caller is a member, the call type matches the group type, and the group document does not restrict
// the group (preconfigured use only, regrouped). Returns false when the request is refused in `response`.
bool McServer::group_call_type_allowed(const User &user, const McpttInfo &info, const Json &profile, bool chat_request,
                                       SipResponse &response, bool nc_rejoin) {
  // TS 24.281 clause 9.2.2.4.1.1 p2 2A): a chat request for a group of preconfigured use only is refused 403 with
  // warning 167 before the group document's other checks (TS 24.379 clause 10.1.2.4.1.1 has no step 2A: for MCPTT the
  // 167 stays after them).
  if (chat_request && svc_.service == Service::mcvideo && profile.value("preconfigured_use_only", false)) {
    response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::preconfigured_use_only))}};
    return false;
  }
  // TS 24.379 and TS 24.281 clause 6.3.5.2 step 5a: a disabled group (<on-network-disabled>).
  if (profile.value("disabled", false)) {
    response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::group_disabled))}};
    return false;
  }
  // Step 5b: the caller is not in the group's <list>.
  if (!member(profile, user.id)) {
    response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::not_group_member))}};
    return false;
  }
  // Steps 5c and 5d: the requested call type must match the group type (<on-network-invite-members>), else 404
  // (Not Found) with warning 117 or 118 (clause 4.4.2).
  const bool chat_group = profile.value("type", std::string("prearranged")) == "chat";
  if (chat_request != chat_group) {
    response.status_code = 404;
    response.headers = {{"Warning", chat_group ? warning_value(warn(Warning::chat_group_mismatch))
                                               : warning_value(warn(Warning::prearranged_group_mismatch))}};
    return false;
  }
  // TS 24.379 clause 10.1.2.4.1 steps 4b and 4c (clause 10.1.1.4.2 steps 5a1 and 5b): group document
  // restrictions.
  if (profile.value("preconfigured_use_only", false)) {
    response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::preconfigured_use_only))}};
    return false;
  }
  // TS 24.281 clause 9.2.1.5.3.1 (TS 24.379 clause 10.1.1.5.3.1): a client re-joining the call of its group that this
  // server runs as the non-controlling function of a temporary group session (nc_rejoin) joins that call: its group
  // is regrouped into the temporary group by that very session.
  if (!nc_rejoin && (profile.value("regrouped", false) || is_regrouped(info.request_uri))) {
    response.status_code = 403;
    response.headers = {{"Warning", warning_value(warn(Warning::regrouped))}};
    // TS 24.379 clause 10.1.2.4.1 step 4c-ii (clause 10.1.1.4.2 step 5b-iii): when the group was regrouped
    // using a preconfigured group, a copy of the notification of clause 16.2.4.1 goes to the caller as well.
    if (is_regrouped(info.request_uri))
      schedule([this, id = user.id, group = info.request_uri] { regroup_member_added(id, group); });
    return false;
  }
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.2 (SDP offer): the offered media are valid, the request accepts the MCPTT service, and
// protected media (TS 33.180 clause 7) are not requested across servers without floor keys. Returns false when the
// request is refused in `response`.
// TS 24.379 10.1.1.4.5.1 p1 3), 4)a), 4)b): the same checks for the re-join of an ongoing call.
bool McServer::group_media_acceptable(const SipMessage &message, const User &user, const Json &profile,
                                      SipResponse &response) {
  try {
    validate_remote(user.id, *message.remote_media);
  } catch (const std::exception &error) {
    event("sdp_rejected", {{"reason", error.what()}});
    response.status_code = 488;
    return false;
  }
  if (!accepts_mcptt(message)) {
    response.status_code = 403;
    return false;
  }
  if (!user.peer.empty() && !floor_keys(user) &&
      (profile.value("protect_media", false) || profile.value("protect_floor", false))) {
    response.status_code = 488;
    response.headers = {{"Warning", warning_value(warn(Warning::function_not_allowed,
                                                       std::string("protected media not supported across ") +
                                                           svc_.label + " servers"))}};
    return false;
  }
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.4.2 and 10.1.2.4.1: the media protection matches the group document, the call policy authorises the caller to initiate or join, and a new call has its required affiliated
// members (TS 24.379 clause 6.3.8.2). Returns false when the request is refused in `response`.
bool McServer::group_call_admitted(const SipMessage &message, const User &user, const McpttInfo &info,
                                   const std::shared_ptr<Session> &session, const Json &profile,
                                   const Json &admission_policy, SipResponse &response) {
  if (message.remote_media->protected_media != profile.value("protect_media", false) ||
      (profile.value("protect_floor", false) && (!floor_keys(user) || !floor_keys(user)->floor_ready())) ||
      (profile.value("protect_media", false) &&
       (message.remote_media->payload_type != 96 || message.remote_media->octet_aligned))) {
    response.status_code = 488;
    return false;
  }
  // TS 24.379 10.1.1.4.5.1 p1 6): a user not authorised to join (re-join) the call: 403 with warning 121.
  if (!policy_allows(admission_policy, session ? "join_members" : "initiate_members", user.id)) {
    response.status_code = 403;
    response.headers = {{"Warning", session ? warning_value(warn(Warning::group_call_join_not_authorised))
                                            : warning_value(warn(Warning::group_call_initiation_not_authorised))}};
    return false;
  }
  if (!session && !sufficient_affiliation(info.request_uri, profile.at("members").get<std::vector<std::string>>(),
                                          admission_policy, true)) {
    response.status_code = 480;
    response.headers = {{"Warning", warning_value(warn(Warning::required_members_abandoned))}};
    return false;
  }
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.7: a re-INVITE of a joined participant changing the call's priority (emergency or
// imminent peril); the media identities and the floor ownership are kept, and an upgrade's implicit floor request
// (clause 6.4) is accepted and processed (priority_answer_media). `leg` is a copy of the leg's pointer.
// TS 24.379 10.1.1.4.8 p3 4), 5), 6), 7), 8): the 200 (OK) to an imminent peril re-INVITE (SDP answer, Supported
// norefersub and tdialog, the media plane).
void McServer::priority_reinvite(const SipMessage &message, const User &user, McpttInfo &info,
                                 const std::shared_ptr<Session> &session, const Json &profile, std::shared_ptr<Leg> leg,
                                 std::optional<McpttInfo> &correction, SipResponse &response) {
  if (!session || leg->session != session || leg->user != user.id || !leg->active ||
      (!info.emergency && !info.imminent_peril)) {
    response.status_code = 403;
    return;
  }
  // Clause 6.3.3.1.13.4, local policy: a receiver of a broadcast group call does not cancel its emergency state.
  if (session->broadcast && user.id != session->initiator && info.emergency == false) {
    broadcast_priority_refused(response);
    return;
  }
  // TS 24.379 clause 6.4: an upgrade ("true", not a cancellation) may be an implicit floor request.
  const bool upgrade = info.emergency == true || info.imminent_peril == true;
  const auto requested = info;
  if (!validate_priority(message, user, profile, info, response, correction)) return;

  // Priority updates preserve established media identities and floor ownership.
  if (!leg->remote || !message.remote_media) {
    response.status_code = 488;
    return;
  }
  const auto &old = *leg->remote;
  if (old.address != message.remote_media->address || old.audio_port != message.remote_media->audio_port ||
      old.floor_port != message.remote_media->floor_port || old.floor_ssrc != message.remote_media->floor_ssrc ||
      old.payload_type != message.remote_media->payload_type ||
      old.octet_aligned != message.remote_media->octet_aligned || old.queueing != message.remote_media->queueing) {
    response.status_code = 488;
    return;
  }
  negotiate_priority(*leg, profile, message.remote_media->floor_priority);
  leg->pending_priority_info = correction;
  const bool was_priority = in_priority(session->group);
  const bool was_emergency = priorities_.contains(session->group) && priorities_.at(session->group).emergency;
  const bool was_imminent = priorities_.contains(session->group) && priorities_.at(session->group).imminent;
  apply_priority(session->group, user.id, info, profile, message_location(message));
  if (session->chat && !was_priority && in_priority(session->group))
    schedule([this, session] { invite_chat_members(session); });
  response.local_media = priority_answer_media(leg, *message.remote_media, upgrade);
  auto current = info;
  current.request_uri = user.id;
  current.calling_group = session->group;
  if (session->broadcast) current.broadcast = true; // the answer keeps describing the call type
  populate_priority(current, priorities_.at(session->group));

  // A downgrade must be explicitly signalled, not represented by absent flags.
  if (info.emergency == false) current.emergency = false;
  if (info.imminent_peril == false) current.imminent_peril = false;
  response.parts = priority_parts(current);
  for (const auto &header :
       priority_headers(profile.value("priority_policy", Json::object()), priorities_.at(session->group)))
    response.headers.push_back(header);
  if (info.emergency || info.imminent_peril) {
    const auto &now = priorities_.at(session->group);
    const auto change = emergency_change(info, was_emergency, now.emergency, was_imminent, now.imminent);
    schedule([this, group = session->group, id = user.id, info, change, was_imminent] {
      priority_fanout(group, id, info, false, change, false, was_imminent);
    });
  }
  // TS 24.281 clause 9.2.2.4.1.2 steps 4) a) and 6) a) and clause 9.2.2.4.1.3 steps 2) a) and 4) a) (TS 24.379
  // clauses 10.1.2.4.1.2 and 10.1.2.4.1.3 the same): a chat re-INVITE raising or cancelling the state without the
  // right Resource-Priority: the reliable SIP 183 (Session Progress), PRACK and UPDATE of clause 6.3.3.1.7 come before
  // the 200 (OK), which then carries no SDP (the 183 answered the offer). RFC 3262 section 3: only to a client that
  // supports "100rel"; not over a pre-established session (its dialog is the session's).
  if (session->chat && leg->pre_session.empty())
    if (const auto value =
            resource_priority_correction_value(message, requested, priorities_.at(session->group), false);
        !value.empty()) {
      if (!supports_reliable_provisional(message)) {
        event("resource_priority_correction_skipped", {{"user_id", user.id}, {"reason", "no 100rel support"}});
        return;
      }
      auto progress = start_resource_priority_correction(leg, response, value, message.transaction_id);
      schedule([this, transaction = message.transaction_id, progress] { sip_.respond(transaction, progress); });
      response = SipResponse{};
      response.deferred = true;
    }
}

//------------------------------------------------------------------------------
// TS 24.379 clause 4.12 and clause 10.1.1.4.2: a new participant may join: a broadcast group call is neither a chat
// call nor a replacement of an ongoing call and needs call_policy.broadcast_members; the caller is not already in
// the call, and the call has room (or a lower priority participant is preempted). Returns false when the request is
// refused in `response`.
bool McServer::group_join_allowed(const User &user, const McpttInfo &info, const std::shared_ptr<Session> &session,
                                  const Json &profile, const Json &admission_policy, bool chat_request,
                                  bool broadcast_request, SipResponse &response) {
  if (chat_request && broadcast_request) {
    response.status_code = 403;
    response.headers = {
        {"Warning", warning_value(warn(Warning::function_not_allowed, "broadcast chat group call not implemented"))}};
    return false;
  }
  if (broadcast_request && session && !session->broadcast) {
    // A broadcast on the same group cannot replace its ongoing call.
    response.status_code = 486;
    response.headers = {{"Warning", warning_value(warn(Warning::function_not_allowed, "group call in progress"))}};
    return false;
  }
  // TS 24.379 clause 4.12: any member may broadcast unless call_policy.broadcast_members restricts it.
  if (broadcast_request && !session && !policy_allows(admission_policy, "broadcast_members", user.id)) {
    response.status_code = 403;
    response.headers = {
        {"Warning", warning_value(warn(Warning::function_not_allowed, "broadcast group call not authorised"))}};
    return false;
  }
  if (session && has_leg(*session, user.id)) {
    response.status_code = 486;
    return false;
  }
  // TS 24.379 10.1.1.4.5.1 p1 10)b): no room left for a re-join either: 486 with warning 122.
  if (session && session->dialogs.size() >= session->policy.value("max_participants", session->members.size()) &&
      !preempt_lower_priority_participant(session, profile, user.id, info)) {
    response.status_code = 486;
    response.headers = {{"Warning", warning_value(warn(Warning::too_many_participants))}};
    return false;
  }
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.4.2 and 10.1.2.4.1: a new group call session (not yet published in sessions_), with its
// session URI, policy, members (or broadcast hierarchy) and floor (or transmission) control.
std::shared_ptr<McServer::Session> McServer::create_group_session(const User &user, const McpttInfo &info,
                                                                  const Json &profile, const Json &admission_policy,
                                                                  const std::string &group_type, bool hierarchy,
                                                                  bool broadcast_request, bool chat_request) {
  auto session = std::make_shared<Session>();
  session->group = info.request_uri;
  session->uri = session_service_ + ";mcptt-session=" + random_id();
  session->initiator = user.id;
  session->policy = admission_policy;
  session->broadcast = broadcast_request;
  session->chat = chat_request;
  session->created = session->last_media = session->normal_since = monotonic_ms();
  session->members = profile.at("members").get<std::vector<std::string>>();
  if (hierarchy) prepare_broadcast_hierarchy(*session, profile, group_type, user.id);
  auto options = floor_options();
  // TS 24.380 clauses 6.3.2.2 and 6.3.4.5.1: a group configured for audio cut-in floor control (TS 24.481
  // <mcptt-on-network-audio-cut-in>): no queueing, T3 zero, each request cuts in (FloorArbitratorOptions).
  if (svc_.service == Service::mcptt && profile.value("audio_cut_in", false)) {
    options.audio_cut_in = true;
    options.queue_enabled = false;
    options.revoke_grace_ms = 0;
  }
  session->arbitrator = make_media_control(session->members, options);
  // TS 24.380 clause 6.3.4 'multi-talker floor control' for a group with <multi-talker-control> (TS 24.481 clause
  // 7.2.2): up to <max-number-simultaneous-talkers> (2 without it) talk at once, the members with
  // <multi-talker-allowed> among them (MultiTalkerArbitrator).
  // TS 24.481: audio cut-in and multi-talker control exclude each other; a group with both is run as audio cut-in.
  if (svc_.service == Service::mcptt && profile.contains("multi_talker") && options.audio_cut_in)
    event("floor_multi_talker_ignored", {{"group_id", session->group}, {"reason", "audio cut-in group"}});
  if (svc_.service == Service::mcptt && profile.contains("multi_talker") && !options.audio_cut_in) {
    const auto &multi = profile.at("multi_talker");
    MultiTalkerOptions talkers;
    talkers.max_talkers = multi.value("max_talkers", 2u);
    talkers.allowed = multi.value("allowed", std::vector<std::string>{});
    session->arbitrator = std::make_unique<MultiTalkerArbitrator>(session->members, options, std::move(talkers));
    event("floor_multi_talker", {{"session_uri", session->uri}, {"group_id", session->group},
                                 {"max_talkers", multi.value("max_talkers", 2u)}});
  }
  // TS 24.380 clause 6.3.4.2.2 step 4: a call on a temporary group formed by the GMS (<on-network-temporary>, TS
  // 24.481) is a temporary group session; its general floor control enters 'G: Initialising' (clause 6.3.4.8.2) and
  // leaves it when the constituent groups have answered (floor_initialising_check). TS 24.581 clause 6.3.4.2.2 step 3
  // starts the general transmission control of a call that "is not a temporary group session" and has no step for
  // one that is: the MCVideo server applies the 'G: Initialising' of TS 24.380 to it, so that the transmission
  // request of a constituent group (TS 24.281 clause 6.3.4.1.3) is arbitrated with the initiator's implicit one.
  if (const auto held = regroups_.find(session->group);
      held != regroups_.end() && held->second.temporary && held->second.controlling) {
    session->floor_initialising = session->temporary_group = true;
    session->arbitrator->initialise();
    event("floor_initialising", {{"session_uri", session->uri}, {"group_id", session->group}});
  }
  return session;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.2 (TS 24.281 clause 9.2): the caller's leg of the group call from its SDP offer, with
// its functional alias (clause 10.1.1.3.1.1 step 6a), floor priority and, when it initiates the call (initiates),
// its implicit floor request (TS 24.380 clause 14.3.5). Returns nullptr when the offer is refused (488 in
// `response`).
std::shared_ptr<McServer::Leg> McServer::group_call_leg(const SipMessage &message, const User &user,
                                                        const McpttInfo &info, const std::shared_ptr<Session> &session,
                                                        const Json &profile, bool creating, bool initiates,
                                                        const std::optional<McpttInfo> &correction,
                                                        SipResponse &response) {
  // TS 24.281 clause 9.2: an MCVideo group call is always under transmission control.
  if (message.remote_media->control == MediaControl::none) {
    response.status_code = 488;
    return nullptr;
  }
  auto leg = make_leg(user.id, session, message.remote_media->floor_ssrc);
  if (peer_floor_ssrc_refused(*leg, message.remote_media->floor_ssrc) || !modes_shared(*leg, *message.remote_media)) {
    response.status_code = 488;
    return nullptr;
  }
  // TS 24.379 clause 10.1.1.3.1.1 step 6a: present only an activated functional alias.
  if (!info.functional_alias.empty() && functional_alias_active(info.functional_alias, user.id)) {
    session->participant_aliases[user.id] = info.functional_alias;
    if (creating) session->initiator_alias = info.functional_alias;
  }
  leg->dialog = message.dialog_id;
  leg->origin = creating;
  leg->incoming_offer = true;
  leg->pending_priority_info = correction;
  set_leg_remote(*leg, *message.remote_media);
  leg->local.payload_type = message.remote_media->payload_type;
  leg->local.octet_aligned = message.remote_media->octet_aligned;
  leg->local.queueing = leg->local.queueing && message.remote_media->queueing;

  // The service's part of the answer: MCVideo implicit Transmission Request and video payload type; the MCPTT
  // implicit floor request (TS 24.380 clause 14.3.5).
  answer_service_media(*leg, *message.remote_media, creating);
  accept_implicit_floor_request(*leg, *message.remote_media, initiates);
  negotiate_priority(*leg, profile, message.remote_media->floor_priority);
  return leg;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.4.2 (and clause 10.1.2.4.1 steps 11 and 16 for a chat call): answer the caller (for a
// new prearranged call, which fans out, 100 (Trying) until the 200 (OK) that the invited members' answers bring: the
// controlling function sends no other provisional response; 200 otherwise), apply the requested priority, publish
// the session and its leg.
void McServer::answer_group_invite(const SipMessage &message, const User &user, McpttInfo &info,
                                   const std::shared_ptr<Session> &session, const Json &profile,
                                   const std::shared_ptr<Leg> &leg, bool creating, bool session_addressed,
                                   SipResponse &response) {
  response.local_media = initial_answer_media(*leg);
  response.contact_uri = session->uri;
  response.focus = true;
  const auto requested_priority = info;
  const bool was_priority = in_priority(session->group);
  const bool was_emergency = priorities_.contains(session->group) && priorities_.at(session->group).emergency;
  const bool was_imminent = priorities_.contains(session->group) && priorities_.at(session->group).imminent;
  apply_priority(session->group, user.id, info, profile, message_location(message));
  const auto &now = priorities_.at(session->group);
  const auto change =
      emergency_change(requested_priority, was_emergency, now.emergency, was_imminent, now.imminent);
  // TS 24.281 clause 9.2.1.4.1.1 step 6) c) (TS 24.379 clause 10.1.1.4.1.1 step 6 c)): a new emergency call on a group
  // in imminent peril: the members' INVITEs (fanout) carry <imminentperil-ind> "false".
  if (creating) session->imminent_ended_by_emergency = was_imminent && priorities_.at(session->group).emergency;

  // TS 24.379 clause 10.1.2.4.1 steps 14c-iv and 15c-iii: entering emergency or imminent peril
  // invites the affiliated members that have not joined the chat session.
  if (session->chat && !was_priority && in_priority(session->group))
    schedule([this, session] { invite_chat_members(session); });
  info.calling_user = session->initiator;
  info.calling_group = session->group;
  if (session->broadcast) info.broadcast = true; // a late joiner learns the call type
  populate_priority(info, priorities_.at(session->group));
  response.parts = priority_parts(info);
  for (const auto &header :
       priority_headers(profile.value("priority_policy", Json::object()), priorities_.at(session->group)))
    response.headers.push_back(header);
  if (creating && session->chat) {
    // TS 24.379 clause 10.1.2.4.1 steps 11 and 16: create the chat session and answer at once.
  } else if (creating) {
    leg->answer = response;
    leg->awaiting_answer = true;
    response.status_code = 100;
    response.reason = "Trying";
  } else if (!session_addressed && !session->chat) {
    // TS 24.379 clause 10.1.1.4.2 step j) (TS 24.281 the same): joining an ongoing group call, warning 123.
    response.headers.push_back({"Warning", warning_value(warn(Warning::session_exists))});
  }
  // Do not publish a phantom session if media allocation or response creation fails.
  if (creating) {
    replace_released_session(session, user.id);
    sessions_[session->group] = session;
  }
  add_leg(leg);
  // A 200 (OK) sent at once (a chat call created, a call that exists initiated again): TS 24.380 clause 14.3.4.
  if (response.status_code == 200) grant_implicit_in_answer(leg, session, response);
  // TS 24.281 clause 9.2.2.4.1.1 steps 13) a) and 14) a) (TS 24.379 clause 10.1.2.4.1.1 the same): a chat join with
  // a priority indication, or into a group in that state, without the right Resource-Priority: the correction of
  // clause 6.3.3.1.7 (TS 24.379 clause 6.3.3.1.8) answers it first with a reliable SIP 183 (Session Progress); the
  // 200 (OK) waits for its UPDATE. RFC 3262 section 3: only to a client that supports "100rel".
  if (session->chat && response.status_code == 200)
    if (const auto value =
            resource_priority_correction_value(message, requested_priority, priorities_.at(session->group), true);
        !value.empty()) {
      if (supports_reliable_provisional(message))
        response = start_resource_priority_correction(leg, response, value);
      else
        event("resource_priority_correction_skipped", {{"user_id", user.id}, {"reason", "no 100rel support"}});
    }
  if (creating && !session->chat && session->awaiting_users.empty()) {
    auto start = [this, session, id = user.id] {
      session->invitation_deferred = false;
      fanout(session, id);
    };
    // TS 24.379 clause 11.1.6.4.3: a member's ambient listening call being released (the caller may be its
    // listened-to user) ends first, with the BYE to its listening user, so that this user is free to be invited;
    // until then the setup is not judged (complete_setup).
    if (const auto ambient = releasing_ambient(session->members)) {
      session->invitation_deferred = true;
      ambient->after_release.push_back(std::move(start));
    } else
      schedule(std::move(start));
  }
  if (!creating && (requested_priority.emergency || requested_priority.imminent_peril))
    schedule([this, session, id = user.id, requested_priority, change, was_imminent] {
      priority_fanout(session->group, id, requested_priority, false, change, false, was_imminent);
    });
  event(creating ? "call_created" : "call_joined",
        {{"group_id", session->group}, {"user_id", user.id}, {"session_uri", session->uri}});
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.3.3.1.18: send the pending priority correction to the inviting client in a SIP INFO
// request in the dialog of its call.
void McServer::send_priority_correction(std::string_view dialog) {
  const auto found = legs_.find(std::string(dialog));
  if (found == legs_.end() || !found->second->pending_priority_info) return;
  auto &leg = *found->second;
  auto info = *leg.pending_priority_info;
  info.request_uri = leg.user;
  if (!leg.session->private_call) info.calling_group = leg.session->group;
  info.calling_user = leg.user;
  leg.pending_priority_info.reset();
  // TS 24.379 6.3.2.1.8.6 p3, p4 1), 2)a), 3), 4)a): the same for an emergency private call (warning 149, the INFO).
  // TS 24.379 clause 6.3.2.1.8.5 (its last paragraphs) and clause 10.1.2.3.2: for a call over a pre-established
  // session the participating function answers this INFO with 200 (OK) and gives the client a re-INVITE in the
  // session (the session's SDP, the Resource-Priority of its REFER, the MCPTT-Info of the INFO). TS 24.379
  // 10.1.2.3.2.1 p6 1), 2), 3) on the combined server (the INFO is internal there).
  if (!leg.pre_session.empty()) {
    if (const auto pre = pre_sessions_.find(leg.pre_session); pre != pre_sessions_.end()) {
      const auto session = pre->second;
      std::vector<SipHeader> headers;
      if (!session->refer_priority.empty()) headers.push_back({"Resource-Priority", session->refer_priority});
      headers.push_back({"Supported", "tdialog"}); // TS 24.379 clause 6.3.2.2.10 step 1
      session->refer_priority.clear();
      sip_.reinvite(session->dialog, session->local, {{svc_.info_mime, service_info_xml_(info)}},
                    [this, user = session->user](const SipResponse &answer) {
                      if (answer.status_code < 200) return; // the final answer only
                      event("pre_session_priority_reinvite", {{"user_id", user}, {"status", answer.status_code}});
                    },
                    headers);
    }
    return;
  }
  sip_.request_in_dialog(
      leg.dialog, "INFO", svc_.info_mime, service_info_xml_(info),
      {{"Info-Package", std::string(svc_.feature_tag) + "-info"}, {"Content-Disposition", "Info-Package"}});
}

} // namespace mcx
