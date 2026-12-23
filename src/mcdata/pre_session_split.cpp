//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Pre-established sessions with separate participating and controlling MCData functions (TS 23.282 clause 6.4.3.1.2):
// the participating function keeps its client's session (pre_established.cpp) and passes the communications the client
// starts over it to the controlling function (TS 24.282 clause 18.3 with clause 9.2.5): on the client's REFER of a
// one-to-one or group standalone SDS or SDS session (clauses 9.2.5.2.2.1 and 9.2.5.3.2.1), the INVITE of clause 9.2.5.1.1
// to the controlling function's PSI (steps 11 to 14), its outcome reported to the client by the re-INVITE of clause
// 9.2.5.1.2 ("establish-success", "establish-fail"); a 2xx with warning 149 waits for the controlling function's SIP
// INFO, whose corrected indications the "establish-success" carries (2xx step 3); the client leaving by a REFER "BYE"
// (clause 9.2.5.4.2.1 steps 6 and 7: the BYE to the controlling function) and the controlling function releasing the
// communication (clause 9.2.5.4.2.2: its BYE, then the re-INVITE "terminate-request"); the priority re-INVITEs of either
// side within the communication passed on (clauses 9.2.5.2.2.3 and 9.2.5.2.2.4, 6.3.7.1.17 and 6.3.7.1.18).
//
// The media plane (TS 24.582 clause 12): the client connects to the session's MSRP media at this function, as it does
// on a combined server; this function connects to the controlling function's MSRP media of the communication (its offer
// "a=setup:active", built on the session's and the entry's SDP, clause 9.2.5.1.1 step 8) and passes the SEND requests
// on between the two connections, each answered with the other side's response (media_relay.hpp).
//
// An ad hoc group communication the client starts over the session (clause 24.3.2.2.1): the same INVITE (steps 11 to 15)
// with the ad hoc group list, criteria or identity, or to the MCData session identity for a rejoin (clause 24.3.4.2.1);
// the REFER itself is answered with the controlling function's final response (step 10), so no re-INVITE follows. Its
// release or leave (clause 24.3.3.2.1) sends the BYE with the REFER's Reason. adhoc_session.cpp has the REFERs.
//
// A communication offered to a client over its session from the controlling function (clauses
// 9.2.5.2.2.2 and 9.2.5.3.2.2) is not done with separate functions: it is offered on demand (split.cpp,
// relay_invite_to_client).
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), TS 23.282 V19.10.0 (Rel-19), RFC 3261,
// RFC 3264, RFC 4975, RFC 6135.

#include "data_server.hpp"

namespace mcx {

namespace {
//------------------------------------------------------------------------------
// Helper: the URI of a Contact header field value, and whether it names a focus.
std::pair<std::string, bool> contact_of(std::string_view value) {
  const auto start = value.find('<'), end = value.find('>');
  if (start == std::string_view::npos || end == std::string_view::npos || end < start) return {{}, false};
  return {std::string(value.substr(start + 1, end - start - 1)), value.find("isfocus") != std::string_view::npos};
}

//------------------------------------------------------------------------------
// Helper: the SDP among the parts of a response, or empty.
std::string sdp_of_response(const SipResponse &response) {
  for (const auto &part : response.parts)
    if (part.content_type.starts_with("application/sdp")) return part.body;
  return response.content_type.starts_with("application/sdp") ? response.body : std::string{};
}
} // namespace

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.5.1.2: "establish-success", "establish-fail", "terminated" and "terminate-request" go without
// an SDP offer (the clause names none; TS 37.579-1 table 5.3C.12.4-1 sends none): the client offers in its 2xx (RFC
// 3261 section 13.3.1) and this function answers in the ACK with the session's SDP. The "establish-success" of a
// priority communication is given its offer by the caller (clause 6.3.7.1.16 step 3).
bool DataServer::pre_state_without_offer(const std::string &state) {
  return state == "establish-success" || state == "establish-fail" || state == "terminated" ||
         state == "terminate-request";
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.5.1.1 with clause 9.2.5.2.2.1 steps 11 to 14 (9.2.5.3.2.1 likewise): the INVITE built from the
// REFER's entry (pre_session_originate) to the controlling function: the Request-URI its PSI (13), this function's PSI
// asserted (4, towards_peer), the SDS ICSI (6), the option tag "tdialog" (7), the MCData-Info of the entry with the
// user's MCData ID in <mcdata-calling-user-id> and its functional alias only while activated (9, 9A; as clause 9.2.2.3.1
// step 12 has every request passed on name the user), the resource list (10); the SDP offer (8) the entry's, its MSRP
// media this function's own end, which connects ("a=setup:active").
void DataServer::pre_session_relay(const std::shared_ptr<PreSession> &pre, SipMessage invite,
                                   const std::string &request_type) {
  const auto fail = [&](const std::string &reason, int status) {
    SipResponse failed;
    failed.status_code = status;
    pre_relay_failed(pre, reason, failed);
  };
  if (!peers_.contains(controller_)) return fail("no controlling function (warning 142)", 404);
  std::string offered;
  std::vector<BodyPart> parts;
  try {
    for (auto &body : invite.parts) {
      if (body.content_type.starts_with("application/sdp")) {
        offered = body.body;
        continue;
      }
      if (body.content_type == mcdata::info_mime) {
        auto info = mcdata::parse_info(body.body);
        info.calling_user = pre->owner;
        if (!info.functional_alias.empty() && !alias_active(info.functional_alias, pre->owner))
          info.functional_alias.clear();
        body.body = mcdata::info_xml(info);
      }
      parts.push_back(std::move(body));
    }
  } catch (const std::exception &error) {
    return fail(error.what(), 400);
  }
  MsrpMedia offer;
  try {
    offer = offered.empty() ? pre->local : parse_msrp_sdp(offered);
    pre->relay_endpoint = std::make_shared<msrp::Endpoint>();
    const auto address = media_address();
    const auto local = pre->relay_endpoint->listen(address, {});
    offer.secure = local.secure;
    offer.address = address;
    offer.port = local.port;
    offer.ice.reset(); // the session's, between the client and this function only
    offer.path = local.text() + " " + pre->client.path; // clause 9.2.4.3.1: before the client's
    offer.fingerprint.clear();
  } catch (const std::exception &error) {
    return fail(error.what(), 500);
  }
  offer.setup = "active";
  if (offer.accept_types.empty()) offer.accept_types = {mcdata::signalling_mime, mcdata::payload_mime};
  const std::string subservice = features::pre_adhoc_subservice(request_type);
  std::vector<SipHeader> headers{{"P-Asserted-Service", subservice == "fd" ? mcdata::fd_icsi : mcdata::sds_icsi},
                                 {"Supported", "tdialog"},
                                 {"Contact", subservice_tags(subservice.c_str())}}; // step 5: this function's
  for (const auto &header : invite.headers)
    if (header.name != "P-Asserted-Identity" && header.name != "P-Asserted-Service" && header.name != "Contact")
      headers.push_back(header);
  pre->relay_headers.clear();
  if (const auto priority = get_header(invite.headers, "Resource-Priority"); !priority.empty())
    pre->relay_headers.push_back({"Resource-Priority", std::string(priority)});
  try {
    // Clause 24.3.4.2.1: the Request-URI of a rejoin is the MCData session identity of the Refer-To.
    pre->relay_dialog = sip_.invite_sdp(
        session_key_of(invite.request_uri).empty() ? peers_.at(controller_).service_uri : invite.request_uri,
        msrp_sdp(offer, 1), parts,
        [this, dialog = pre->dialog](const SipResponse &response) {
          if (response.status_code < 200) return;
          pending_.push_back([this, dialog, response] { pre_relay_answered(dialog, response); });
        },
        towards_peer(controller_, std::move(headers)));
  } catch (const std::exception &error) {
    return fail(error.what(), 500);
  }
  pre_relays_[pre->relay_dialog] = pre->dialog;
  pre->relay_request = request_type;
  pre->relay_correction.reset();
  pre->relay_reason.clear();
  pre->identity.clear();
  count("pre_session_relays");
  event("mcdata_pre_relayed_to_controller", {{"user_id", pre->owner},
                                             {"server", controller_},
                                             {"request_type", request_type},
                                             {"dialog", pre->dialog},
                                             {"relay_dialog", pre->relay_dialog}});
}

//------------------------------------------------------------------------------
// The communication is not set up: the re-INVITE "establish-fail" (clause 9.2.5.2.2.1), or, for an ad hoc group
// communication, the response to the REFER that waits (clause 24.3.2.2.1, a 4xx, 5xx or 6xx response).
void DataServer::pre_relay_failed(const std::shared_ptr<PreSession> &pre, const std::string &reason,
                                  const SipResponse &response) {
  event("mcdata_pre_communication_failed",
        {{"user_id", pre->owner}, {"reason", reason}, {"status", response.status_code}});
  pre_relay_release(*pre);
  if (auto answered = std::exchange(pre->answered, {})) return answered(response);
  pre->communication.clear();
  pre_session_reinvite(pre, "establish-fail", {}, "<" + pre->uri + ">" + subservice_tags("sds"));
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.5.2.2.1, the responses to the INVITE (9.2.5.3.2.1 likewise): an error response gives the
// re-INVITE "establish-fail"; a 2xx: 1) the media plane (this function connects to the controlling function's MSRP URI
// of the SDP answer); 2) without warning 149 the re-INVITE "establish-success" (pre_relay_established); 3) with it, the
// SIP INFO of the controlling function awaited (pre_relay_in_dialog).
void DataServer::pre_relay_answered(const std::string &dialog, const SipResponse &response) {
  const auto found = pre_sessions_.find(dialog);
  if (found == pre_sessions_.end()) return;
  const auto pre = found->second;
  if (pre->communication.empty() || (pre->relay_dialog.empty() && !pre->answered)) return; // the client left meanwhile
  const auto fail = [&](const std::string &reason, int status) {
    SipResponse failed;
    failed.status_code = status;
    pre_relay_failed(pre, reason, failed);
  };
  if (response.status_code >= 300)
    return pre_relay_failed(pre, std::string(get_header(response.headers, "Warning")), response);
  if (pre->relay_dialog.empty()) return; // ended meanwhile (pre_relay_ended answers the REFER)
  try {
    const auto answer = parse_msrp_sdp(sdp_of_response(response));
    // TS 24.582 clauses 6.2.1.4.3 and 6.2.1.5.3 (6.2.2.4.3 and 6.2.2.5.3) with clause 12: the SENDs of each side go on
    // to the other, the session's MSRP media facing the client (split_media.cpp).
    if (pre->active) pre_session_connect(*pre, {}); // the relay's callbacks below
    pre->relay_media = media_relay(pre->owner, controller_, pre->relay_request, pre->endpoint, pre->relay_endpoint, true);
    auto local = pre->relay_endpoint->local();
    local.beyond = {msrp::parse_uri(pre->client.path)};
    pre->relay_endpoint->connect(msrp::parse_uri(answer.path), local, pre->relay_media->callbacks(false));
    pre->endpoint->set_callbacks(pre->relay_media->callbacks(true));
  } catch (const std::exception &error) {
    sip_.bye(pre->relay_dialog);
    return fail(error.what(), 488);
  }
  pre->relay_info = {};
  for (const auto &part : response.parts)
    if (part.content_type == mcdata::info_mime) try {
        pre->relay_info = mcdata::parse_info(part.body);
      } catch (const std::exception &) {
        // An unreadable MCData-Info: the re-INVITE carries none of its indications.
      }
  // Clause 6.3.7.1.16 first step 4) and second step 3): the Resource-Priority of the INVITE sent (pre_session_relay); that
  // of the 2xx only where the INVITE had none.
  if (const auto priority = get_header(response.headers, "Resource-Priority");
      pre->relay_headers.empty() && !priority.empty())
    pre->relay_headers.push_back({"Resource-Priority", std::string(priority)});
  const auto [identity, focus] = contact_of(get_header(response.headers, "Contact"));
  pre->identity = focus ? identity : session_identity({});
  event("mcdata_pre_relay_answered", {{"user_id", pre->owner}, {"status", response.status_code}, {"identity", pre->identity}});
  if (get_header(response.headers, "Warning").find("149") != std::string_view::npos) {
    pre->relay_info_pending = true;
    if (!pre->relay_correction) return;
    pre_relay_corrected(pre, *pre->relay_correction);
    return;
  }
  pre_relay_established(pre);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.5.1.2 with clause 9.2.5.2.2.1 2xx step 2 (step 3 a) after the SIP INFO): the re-INVITE
// "establish-success" to the client, the controlling function's MCData session identity in Contact, its MCData-Info
// and Resource-Priority.
// TS 24.282 6.3.7.1.16 p3 1) to 4), 6) and p6 1) to 3).
void DataServer::pre_relay_established(const std::shared_ptr<PreSession> &pre, bool corrected) {
  pre->relay_info_pending = false;
  // Clause 24.3.2.2.1, 2xx steps 2 and 3: an ad hoc group communication: the 200 (OK) to the REFER, no re-INVITE.
  if (auto answered = std::exchange(pre->answered, {})) {
    SipResponse response;
    response.status_code = 200;
    try {
      response.parts = seal_for(pre->sip, {{mcdata::info_mime, mcdata::info_xml(pre->relay_info)}});
    } catch (const CskExpired &error) {
      csk_expired_not_sent(pre->owner, "pre-established relay", error);
      pre_relay_release(*pre);
      response.status_code = 500;
    }
    return answered(response);
  }
  count("pre_session_communications");
  event("mcdata_pre_communication", {{"user_id", pre->owner},
                                     {"direction", "originating"},
                                     {"identity", pre->identity},
                                     {"dialog", pre->dialog},
                                     {"server", controller_}});
  // Clause 6.3.7.1.16 step 3 (a priority communication) and clause 9.2.5.2.2.1 2xx step 3 a) ii) (after the SIP INFO,
  // also a priority communication): the session's SDP offer.
  const auto offer = pre->relay_headers.empty() && !corrected ? std::string{} : pre->sdp;
  pre_session_reinvite(pre, "establish-success", pre->relay_info, focus_contact(pre->identity, "sds"),
                       pre->relay_headers, offer, [this, dialog = pre->dialog](const SipResponse &response) {
                         if (response.status_code / 100 == 2) return;
                         // The client refusing the re-INVITE ends the communication; the session stays.
                         pending_.push_back([this, dialog] {
                           if (const auto found = pre_sessions_.find(dialog); found != pre_sessions_.end()) {
                             pre_relay_release(*found->second);
                             pre_session_idle(*found->second);
                           }
                         });
                       });
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.5.2.2.1 2xx step 3 a): the controlling function's SIP INFO after a 2xx with warning 149: its
// corrected indications (clause 6.2.8.1.16 2) b), iv) <alert-ind>) in the "establish-success" that now goes.
// TS 24.282 6.3.7.1.16 p5 and p6 4) a).
void DataServer::pre_relay_corrected(const std::shared_ptr<PreSession> &pre, const mcdata::Info &info) {
  if (info.emergency) pre->relay_info.emergency = info.emergency;
  if (info.imminent_peril) pre->relay_info.imminent_peril = info.imminent_peril;
  if (info.alert) pre->relay_info.alert = info.alert;
  pre->relay_correction.reset();
  event("mcdata_pre_relay_info", {{"user_id", pre->owner}});
  pre_relay_established(pre, true);
}

//------------------------------------------------------------------------------
// A request of the controlling function within the dialog of a communication passed on from a session: the SIP INFO
// a 2xx with warning 149 announced (clause 9.2.5.2.2.1, 2xx step 3 a): its indications corrected in "establish-success";
// a re-INVITE upgrading or cancelling the communication's priority (clauses 9.2.5.2.2.4 and 6.3.7.1.17): relayed to
// the client within the session (reinvite_leg's way), the 200 (OK) answered at once with this function's MSRP media;
// a BYE: answered (the release follows, pre_relay_ended). Empty for other dialogs.
std::optional<SipResponse> DataServer::pre_relay_in_dialog(const SipMessage &request) {
  const auto relay = pre_relays_.find(request.dialog_id);
  if (relay == pre_relays_.end()) return std::nullopt;
  const auto found = pre_sessions_.find(relay->second);
  SipResponse response;
  response.status_code = 200;
  if (found == pre_sessions_.end()) return response;
  const auto pre = found->second;
  if (request.method == "BYE") {
    if (const auto reason = get_header(request.headers, "Reason"); !reason.empty())
      bye_reasons_[request.dialog_id] = std::string(reason);
    return response;
  }
  mcdata::Info info;
  bool has_info = false;
  for (const auto &part : request.parts)
    if (part.content_type == mcdata::info_mime) try {
        info = mcdata::parse_info(part.body);
        has_info = true;
      } catch (const std::exception &) {
        return reject(400, "", pre->owner, "pre-established relay");
      }
  if (!has_info && request.content_type == mcdata::info_mime && !request.body.empty()) {
    info = mcdata::parse_info(request.body);
    has_info = true;
  }
  if (request.method == "INFO" && has_info && pre->relay_info_pending) {
    pre_relay_corrected(pre, info);
    return response;
  }
  if (request.method == "INFO" && has_info && pre->identity.empty()) {
    pre->relay_correction = info; // before the 2xx was handled (pre_relay_answered applies it)
    return response;
  }
  if (request.method == "INVITE" && has_info) {
    std::vector<SipHeader> headers;
    for (const auto &header : request.headers)
      if (header.name == "Resource-Priority") headers.push_back(header);
    try {
      reinvite_leg(pre->dialog, pre->sdp, seal_for(pre->sip, {{mcdata::info_mime, mcdata::info_xml(info)}}), headers);
    } catch (const CskExpired &error) {
      csk_expired_not_sent(pre->owner, "pre-established relay", error);
    }
    MsrpMedia local;
    local.address = media_address();
    local.port = pre->relay_endpoint ? pre->relay_endpoint->local().port : 9;
    local.ice.reset();
    local.path = pre->relay_endpoint ? pre->relay_endpoint->local().text() + " " + pre->client.path : std::string{};
    local.setup = "active";
    local.direction = "sendrecv";
    local.accept_types = {mcdata::signalling_mime, mcdata::payload_mime};
    response.local_sdp = msrp_sdp(local, 1);
    return response;
  }
  if (request.method == "INVITE") {
    response.status_code = 488;
    return response;
  }
  return response; // an INFO or UPDATE otherwise: accepted
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.5.2.2.3 and 6.3.7.1.18 (the client's re-INVITE in the session's dialog upgrading or cancelling
// the communication's priority): passed on to the controlling function within the communication's dialog, its MCData
// ID in <mcdata-calling-user-id>; its final response to the client with the session's SDP.
std::optional<SipResponse> DataServer::pre_relay_client_reinvite(const SipMessage &request,
                                                                const std::shared_ptr<PreSession> &pre) {
  if (pre->relay_dialog.empty() || !pre->relay_endpoint) return std::nullopt;
  std::vector<BodyPart> parts;
  for (const auto &body : request.parts) {
    if (body.content_type != mcdata::info_mime) continue;
    try {
      auto info = mcdata::parse_info(body.body);
      info.calling_user = pre->owner;
      parts.push_back({body.content_type, mcdata::info_xml(info)});
    } catch (const std::exception &) {
      return reject(400, "", pre->owner, "pre-established relay");
    }
  }
  std::vector<SipHeader> headers{{"P-Asserted-Identity", "<" + service_uri_ + ">"}};
  for (const auto &header : request.headers)
    if (header.name == "Resource-Priority") headers.push_back(header);
  MsrpMedia local;
  local.address = media_address();
  local.port = pre->relay_endpoint->local().port;
  local.ice.reset();
  local.path = pre->relay_endpoint->local().text() + " " + pre->client.path;
  local.setup = "active";
  local.direction = "sendrecv";
  local.accept_types = {mcdata::signalling_mime, mcdata::payload_mime};
  const auto transaction = request.transaction_id;
  try {
    sip_.reinvite_sdp(
        pre->relay_dialog, msrp_sdp(local, 1), parts,
        [this, transaction, dialog = pre->dialog](const SipResponse &answer) {
          if (answer.status_code < 200) return;
          pending_.push_back([this, transaction, dialog, answer] {
            SipResponse passed;
            passed.status_code = answer.status_code;
            passed.reason = answer.reason;
            for (const auto &header : answer.headers)
              if (header.name == "Warning" || header.name == "Resource-Priority") passed.headers.push_back(header);
            const auto found = pre_sessions_.find(dialog);
            if (found != pre_sessions_.end() && answer.status_code / 100 == 2) {
              passed.local_sdp = found->second->sdp;
              passed.headers.push_back({"P-Asserted-Identity", "<" + service_uri_ + ">"});
              std::vector<BodyPart> bodies;
              for (const auto &body : answer.parts)
                if (body.content_type == mcdata::info_mime) bodies.push_back(body);
              try {
                if (!bodies.empty()) passed.parts = seal_for(found->second->sip, std::move(bodies));
              } catch (const CskExpired &error) {
                csk_expired_not_sent(found->second->owner, "pre-established relay", error);
              }
            }
            sip_.respond(transaction, passed);
            event("mcdata_pre_relay_reinvite_answered", {{"dialog", dialog}, {"status", answer.status_code}});
          });
        },
        towards_peer(controller_, std::move(headers)));
  } catch (const std::exception &error) {
    event("mcdata_pre_relay_reinvite_failed", {{"user_id", pre->owner}, {"reason", error.what()}});
    SipResponse failed;
    failed.status_code = 500;
    return failed;
  }
  event("mcdata_pre_relay_reinvite", {{"user_id", pre->owner}, {"dialog", pre->dialog}});
  SipResponse response;
  response.status_code = 100;
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.5.4.2.2: the controlling function released the communication (its BYE), or its dialog ended
// otherwise: the re-INVITE "terminate-request" to the client, the session's URI in its Contact again; the session's
// MSRP media stay, this function's connection to the controlling function goes (TS 24.582 clause 12).
void DataServer::pre_relay_ended(const std::string &relay_dialog) {
  const auto relay = pre_relays_.find(relay_dialog);
  if (relay == pre_relays_.end()) return;
  const auto dialog = relay->second;
  pre_relays_.erase(relay);
  bye_reasons_.erase(relay_dialog);
  const auto found = pre_sessions_.find(dialog);
  if (found == pre_sessions_.end()) return;
  const auto pre = found->second;
  if (pre->relay_dialog != relay_dialog) return;
  // An ad hoc group communication refused: its final response, handled after this (pending_), answers the REFER.
  if (pre->answered)
    pending_.push_back([this, dialog] {
      pending_.push_back([this, dialog] {
        if (const auto held = pre_sessions_.find(dialog); held != pre_sessions_.end()) pre_adhoc_unanswered(*held->second);
      });
    });
  const bool waiting = static_cast<bool>(pre->answered);
  pre->relay_dialog.clear();
  if (pre->relay_endpoint) pre->relay_endpoint->close();
  pre->relay_endpoint.reset();
  if (pre->relay_media) pre->relay_media->close();
  pre->relay_media.reset();
  pre->relay_leaving = false;
  if (pre->communication.empty() || waiting) return; // the client left: "terminated" went already; the REFER waits
  const bool established = !pre->relay_info_pending && !pre->identity.empty();
  pre_session_idle(*pre);
  event("mcdata_pre_communication_released", {{"user_id", pre->owner}, {"dialog", dialog}, {"by", "controller"}});
  pre_session_reinvite(pre, established ? "terminate-request" : "establish-fail", {},
                       "<" + pre->uri + ">" + subservice_tags("sds"));
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.5.4.2.1 steps 6 and 7 (the client left) or the session ended: the BYE to the controlling
// function, once the SENDs passed on to it are answered (at most mcdata.media.relay_drain_ms, 5 s by default, later);
// this function's MSRP connection to it closed.
void DataServer::pre_relay_release(PreSession &pre) {
  if (pre.relay_dialog.empty()) return;
  const bool drained = pre.relay_client_gone || !pre.relay_media || pre.relay_media->drained();
  if (!drained && !pre.relay_leaving) {
    pre.relay_leaving = true;
    pre.relay_leave_deadline =
        monotonic_ms() + cfg_.at("mcdata").value("media", Json::object()).value("relay_drain_ms", 5000U);
    return;
  }
  if (!drained && monotonic_ms() < pre.relay_leave_deadline) return;
  const auto relay_dialog = pre.relay_dialog;
  pre_relays_.erase(relay_dialog);
  pre.relay_dialog.clear();
  pre.relay_leaving = false;
  try {
    std::vector<SipHeader> headers{{"P-Asserted-Identity", "<" + service_uri_ + ">"}};
    if (!pre.relay_reason.empty()) headers.push_back({"Reason", pre.relay_reason});
    sip_.bye(relay_dialog, {}, headers);
  } catch (const std::exception &error) {
    event("mcdata_pre_relay_bye_failed", {{"user_id", pre.owner}, {"reason", error.what()}});
  }
  if (pre.relay_endpoint) pre.relay_endpoint->close();
  pre.relay_endpoint.reset();
  if (pre.relay_media) pre.relay_media->close();
  pre.relay_media.reset();
  event("mcdata_pre_relay_released", {{"user_id", pre.owner}, {"dialog", pre.dialog}});
}

//------------------------------------------------------------------------------
// The communications passed on from the sessions: their media (MediaRelay::tick; the session's own MSRP media are polled
// by pre_session_tick); a leave whose SENDs are answered (or past its deadline) completed.
void DataServer::pre_relay_tick() {
  std::vector<std::shared_ptr<PreSession>> relaying;
  for (const auto &[dialog, pre] : pre_sessions_)
    if (pre->relay_media) relaying.push_back(pre);
  for (const auto &pre : relaying) {
    pre->relay_media->tick(monotonic_ms());
    if (pre->relay_leaving) pre_relay_release(*pre);
  }
}

} // namespace mcx
