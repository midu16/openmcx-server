//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// MCData media plane sessions over MSRP: SDS and FD INVITEs and priority re-INVITEs.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), TS 23.282 V19.10.0 (Rel-19).

#include "data_server.hpp"

#include <filesystem>

namespace mcx {

//------------------------------------------------------------------------------
// Helper: the media plane leg of a dialog, or null. TS 24.282 clauses 9.2.3.3 and 9.2.3.4: standalone SDS over
// the media plane. The participating and controlling functions are collocated, so this server terminates the
// originating MSRP leg, then offers a second leg to the recipient and forwards the bodies.
std::shared_ptr<DataServer::MediaSession> DataServer::media_session(const std::string &dialog) {
  const auto found = media_.find(dialog);
  return found == media_.end() ? nullptr : found->second;
}

//------------------------------------------------------------------------------
// Helper: the MSRP callbacks of a leg: a received message, a failure, and the answer to the last SEND.
msrp::Endpoint::Callbacks DataServer::media_callbacks(const std::shared_ptr<MediaSession> &session) {
  const auto weak = std::weak_ptr<MediaSession>(session);
  return {[this, weak](const msrp::Message &received) {
            if (const auto held = weak.lock()) media_received(held, received);
          },
          [this, weak](std::string_view reason) {
            event("mcdata_media_failed",
                  {{"reason", std::string(reason)}, {"dialog", weak.lock() ? weak.lock()->dialog : std::string{}}});
          },
          [weak] {
            if (const auto held = weak.lock()) {
              held->file_unanswered = false;
              held->file_delivered = true;
            }
            // A standalone delivery is complete: release the leg rather than
            // hold it, so the recipient is free for the next transfer. A
            // session leg stays open until the session ends (TS 24.282 clause 9.2.4).
            if (const auto held = weak.lock(); held && !held->session) held->deadline = monotonic_ms();
          },
          [this, weak](const msrp::Message &received) -> std::pair<unsigned, std::string> {
            if (const auto held = weak.lock()) return media_accept(*held, received);
            return {msrp_ok, "OK"};
          }};
}

//------------------------------------------------------------------------------
// Helper: the address this server offers on the media plane: mcdata.media.advertise
// when it differs from the SIP one.
std::string DataServer::media_address() const {
  const auto media = cfg_.at("mcdata").value("media", Json::object());
  return resolve_ipv4(media.value("advertise", cfg_.at("sip").at("advertise").get<std::string>()));
}

//------------------------------------------------------------------------------
// Helper: this server's own MSRP end of a leg, listening (setup "passive"), from which the SDP offer or answer of
// the leg is built.
// The answer to the originator: TS 24.282 9.2.3.4.2 p1 1)a)-g); TS 24.282 9.2.4.4.2 p1 1)a), 1)b), 1)d), 1)e), 1)f);
// TS 24.282 10.2.5.4.2 p1 1)a)-e), 1)g). Its connection, for which this end listens ("passive"): TS 24.582 6.2.1.2 p1
// 1.a., 2.; TS 24.582 6.2.2.2 p1 1.a., 2.; TS 24.582 7.2.2 p1 1.a., 2.; TS 24.582 6.3.1.2.1 p1 3., 4., 5.;
// TS 24.582 6.3.2.2.1 p1 3., 4., 5.; TS 24.582 7.3.2.1 p1 3., 4., 5.
MsrpMedia DataServer::media_offer(const std::shared_ptr<MediaSession> &session, const MsrpMedia *client) {
  session->endpoint = std::make_unique<msrp::Endpoint>();
  const auto address = media_address();
  // RFC 4975 section 14: an msrps offer is answered msrps, this server the TLS server of the client's connection.
  const auto tls = client && client->secure ? msrp_tls(*client) : std::nullopt;
  if (client && client->secure && !tls) throw std::runtime_error("an msrps offer and no TLS certificate");
  const auto local = session->endpoint->listen(address, media_callbacks(session), tls ? &*tls : nullptr);
  MsrpMedia media;
  media.secure = local.secure;
  // RFC 8122 section 5 (RFC 4975 section 14.4): this server's certificate, for the client to check.
  if (tls) media.fingerprint = msrp::certificate_fingerprint(tls->cert_file);
  media.address = address;
  media.port = local.port;
  media.path = local.text();
  media.setup = "passive"; // this server listens on both legs
  media.direction = "recvonly";
  media.accept_types = {mcdata::signalling_mime, mcdata::payload_mime};
  return media;
}

//------------------------------------------------------------------------------
// RFC 4975 sections 5.4, 14.2 and 14.4: this server's TLS toward an msrps client, from the TLS files of its SIP and
// HTTP flows (tls.ca_file, tls.cert_file, tls.key_file): the client's certificate must chain to the CA, and either have
// the fingerprint of the client's SDP or name the host of its MSRP URI.
std::optional<msrp::TlsConfig> DataServer::msrp_tls(const MsrpMedia &client) const {
  const auto tls = cfg_.value("tls", Json::object());
  const auto file = [&](const char *field) {
    const auto path = tls.value(field, std::string());
    return !path.empty() && std::filesystem::is_regular_file(path) ? path : std::string();
  };
  msrp::TlsConfig config{file("ca_file"), file("cert_file"), file("key_file"), {}, client.fingerprint};
  if (config.ca_file.empty() || config.cert_file.empty() || config.key_file.empty()) return std::nullopt;
  try {
    config.expected_name = client.path.empty() ? client.address : msrp::parse_uri(client.path).host;
  } catch (const std::exception &) {
    config.expected_name = client.address;
  }
  return config;
}

//------------------------------------------------------------------------------
// RFC 4145 section 4.1 with TS 24.582 clause 6.1.1.2.1: a recipient that answers this server's "a=setup:actpass" offer
// (media_deliver) with "a=setup:passive" listens, and this server connects to its MSRP URI from the endpoint it already
// holds; an "active" answer (the OpenMCS clients') connects to that endpoint's listener instead.
// TS 24.582 6.2.1.3 p1 1.a., 1.b., 2.; TS 24.582 6.2.2.3 p1 1.a., 1.b., 2.; TS 24.582 6.3.1.2.2 p1 1., 3.a., 3.b.,
// 4., 5.; TS 24.582 6.3.2.2.2 p1 1., 3.a., 3.b., 4., 5.; TS 24.582 7.3.2.2 p1 1., 3.a., 3.b., 4., 5. (the empty SEND
// is msrp::Endpoint::connect's).
void DataServer::media_connect_if_passive(const std::shared_ptr<MediaSession> &leg, const SipResponse &answer) {
  std::string sdp = answer.content_type.starts_with("application/sdp") ? answer.body : std::string();
  for (const auto &part : answer.parts)
    if (part.content_type.starts_with("application/sdp")) sdp = part.body;
  if (sdp.empty() || !leg->endpoint) return;
  try {
    const auto media = parse_msrp_sdp(sdp);
    leg->remote_address = media.address;
    leg->remote_port = media.setup == "passive" ? media.port : 0;
    if (media.setup != "passive") return;
    // RFC 4975 section 14: an msrps recipient is connected to over TLS, its certificate checked (msrp_tls).
    const auto tls = media.secure ? msrp_tls(media) : std::nullopt;
    leg->endpoint->connect(msrp::parse_uri(media.path), leg->endpoint->local(), media_callbacks(leg),
                           tls ? &*tls : nullptr);
    leg->connects = true;
    event("mcdata_media_connected", {{"target", leg->target}, {"setup", "active"}, {"tls", media.secure}});
  } catch (const std::exception &error) {
    event("mcdata_media_connect_failed", {{"target", leg->target}, {"reason", error.what()}});
  }
}

//------------------------------------------------------------------------------
// Helper: the direction of the SDP offer in a client's re-INVITE; without an offer or a direction in it, "sendrecv"
// (RFC 3264 section 5.1).
static std::string offered_direction(const BodyPart *offer) {
  if (offer)
    for (const std::string direction : {"sendonly", "recvonly", "inactive"})
      if (offer->body.find("a=" + direction) != std::string::npos) return direction;
  return "sendrecv";
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.4.4.5 and 9.2.4.4.6: a re-INVITE upgrades an ongoing session to an emergency
// communication or cancels that condition, and the other legs are told.
// TS 24.282 10.2.5.4.6 p1 (FD); one-to-one: TS 24.282 9.2.4.4.7 p1, TS 24.282 9.2.4.4.8 p1, TS 24.282 10.2.5.4.7 p1,
// TS 24.282 10.2.5.4.8 p1; within a pre-established session: TS 24.282 9.2.5.2.3.4 p1, TS 24.282 9.2.5.2.3.5 p1,
// TS 24.282 9.2.5.2.3.6 p1.
SipResponse DataServer::media_reinvite(const SipMessage &request, const std::shared_ptr<MediaSession> &leg) {
  SipResponse response;
  const auto *info_part = part(request, mcdata::info_mime);
  // RFC 4028 sections 9 and 10 (media_rules.hpp reinvite_kind): a session refresh keeps the session as it is.
  if (reinvite_kind(info_part != nullptr) == ReinviteKind::refresh) {
    response.status_code = 200;
    response.local_sdp = answer_setup(leg->sdp, leg->connects, offered_direction(part(request, "application/sdp")));
    leg->deadline = monotonic_ms() + cfg_.at("mcdata").value("media", Json::object()).value("session_ms", 60000u);
    event("mcdata_media_session_refreshed", {{"user_id", leg->owner}, {"dialog", request.dialog_id}});
    return response;
  }
  const auto info = mcdata::parse_info(info_part->body);
  // TS 24.282 clauses 6.3.7.1.18 step 3) and 24.3.5.1.1 step 3): no (valid) binding of the user: 404 with warning 141.
  if (const auto *user = by_id(leg->owner); !user || (user->peer.empty() && user->expires <= std::time(nullptr)))
    return reject(404, "141 user unknown to the participating function", leg->owner, "media-reinvite");

  if (leg->adhoc) {
    // Lab only (lab_hooks.hpp refuse-adhoc): the refusal of a modification of the ad hoc group's participants or
    // criteria (TS 24.282 clause 24.4.5.1.1 step 3: 403 with warning 243), taken by this request and so not left
    // armed for the next ad hoc group request.
    if (auto refused = lab_adhoc_refusal(leg->owner)) return *refused;
    // The emergency and imminent peril communications of an ad hoc group session are not implemented.
    if (info.emergency.has_value() || info.imminent_peril.has_value() || info.alert.has_value())
      return reject(403, "", leg->owner, "media-adhoc-priority");
    // TS 24.282 clause 24.4.5.1.1: the modification of its participants or of their criteria.
    return media_adhoc_modify(request, leg, info);
  }
  // TS 24.282 clauses 6.3.7.1.19 steps 1) and 2) and 6.3.7.1.20 step 1) (a group's the same).
  if (auto refused = reinvite_refused(request, leg->owner)) return *refused;
  if (!valid_priority_combination(info))
    return reject(403, "150 invalid combinations of data received in MIME body", leg->owner, "media-priority");
  if (!leg->group.empty()) return media_group_reinvite(request, leg, info);
  // The indications of a one-to-one communication are an emergency's only.
  if (!info.emergency) return reject(403, "", leg->owner, "media-sds-emergency");
  const bool emergency = *info.emergency;
  // Lab only (lab_hooks.hpp refuse-priority): the upgrade or cancellation is refused.
  if (auto refused = lab_priority_refusal(leg->owner, true, info.request_type)) return *refused;
  const auto policy = profile(leg->owner).value("mcdata", Json::object());
  // TS 24.282 clause 6.3.7.2.6: the upgrade is authorised for the other user of the session.
  const auto &peer = leg->owner == leg->originator ? leg->target : leg->originator;
  const auto priority = [&](const char *level) {
    const auto headers = media_priority_headers(level);
    return headers.empty() ? std::string{} : headers.front().value;
  };
  const auto received = get_header(request.headers, "Resource-Priority");
  const auto emergency_value = priority("emergency");
  const auto decision = private_priority_decision(
      emergency, info.alert,
      {authorize_mcdata_emergency_private(policy, peer), policy.value("emergency_private_cancel", false),
       private_alert_authorised(leg->owner, peer), policy.value("alert_cancel", false)},
      !emergency_value.empty() && received == emergency_value && emergency_value != priority("normal"));
  if (decision.refused) {
    // TS 24.282 6.3.7.1.19 p2 3) a), b) with 6.3.7.2.7 (upgrade), 6.3.7.1.20 p2 2) a) to d), 4) (cancellation): refused.
    if (emergency) return reject_priority(leg->owner, true, info.request_type);
    auto refusal = reject(403, "", leg->owner, "media-sds-emergency");
    if (decision.refused_emergency) {
      mcdata::Info state;
      state.request_type = info.request_type;
      state.emergency = decision.refused_emergency;
      state.alert = decision.refused_alert;
      refusal.content_type = std::string(mcdata::info_mime);
      refusal.body = mcdata::info_xml(state);
    }
    return refusal;
  }
  // TS 24.282 6.3.7.1.19 p2 4) a), b), 5) a), 6), p3 1), 3) and 6.3.7.1.20 p2 5) a), 6), p3 1), 3): the state of both
  // legs, the 200 (OK) to the inviting client and the re-INVITE to the other.
  leg->emergency = emergency;
  mcdata::Info answered;
  answered.request_type = info.request_type;
  answered.calling_user = leg->owner;
  answered.emergency = emergency;
  response.status_code = 200;
  response.local_sdp = answer_setup(leg->sdp, leg->connects, offered_direction(part(request, "application/sdp")));
  response.parts = {{mcdata::info_mime, mcdata::info_xml(answered)}};
  response.headers = {{"P-Asserted-Service", std::string(leg_icsi(*leg))}};
  if (emergency)
    for (const auto &header : media_priority_headers()) response.headers.push_back(header);

  // TS 24.282 clauses 6.3.7.1.21 / 6.3.7.1.22 (9.2.4.4.7 / 9.2.4.4.8): the re-INVITE to the other user: 2) the received
  // MCData-Info copied; 3)a) <emergency-ind>; upgrade 3)b) an authorised emergency alert (6.3.7.2.1) passed on with
  // its location (6.3.7.1.3), 3)c) else <alert-ind> "false"; cancel 3)b) an authorised alert cancellation (6.3.7.2.2):
  // i) <alert-ind> "false", ii) the <originated-by> copied, 3)c) else no alert cancellation passed on.
  // TS 24.282 6.3.7.1.22 p2 1), 2), 3) a), 3) b) i), 5): the re-INVITE of a cancellation.
  const auto relay_alert = decision.relay_alert;
  std::string relay_originated_by, relay_location, relay_organization;
  if (emergency && relay_alert == true) {
    private_alert(request, leg->owner, peer, relay_location); // 6.3.7.1.19 p2 5) b)
    relay_organization = policy.value("organization", std::string{});
  } else if (!emergency && relay_alert == false) {
    relay_originated_by = info.originated_by;
    // 6.3.7.1.20 p2 5) b) i), ii): the alert of the user named, or of the sender, is no longer outstanding.
    const bool other = !info.originated_by.empty() && info.originated_by != leg->owner;
    if (const auto alerts = private_alerts_.find(other ? info.originated_by : leg->owner);
        alerts != private_alerts_.end()) {
      alerts->second.erase(other ? leg->owner : peer);
      if (alerts->second.empty()) private_alerts_.erase(alerts);
    }
  }
  if (decision.info_pending) {
    // 6.3.7.1.19 p3 2), p4 and 6.3.7.1.20 p3 2), p4: the refused alert, or alert cancellation, told by a SIP INFO.
    response.headers.push_back({"Warning", warning_value("149 SIP INFO request pending")});
    send_priority_info(*leg, std::nullopt, decision.info_emergency, decision.info_alert);
  }
  // TS 24.282 clause 6.3.7.1.18 step 6): the functional alias goes on only while the user has it activated.
  const bool alias = !info.functional_alias.empty() && alias_active(info.functional_alias, leg->owner);
  // Tell the other legs of this session, so their clients follow the condition.
  for (auto &[dialog, other] : media_) {
    if (!priority_peer_leg(*leg, *other)) continue;
    other->emergency = emergency;
    mcdata::Info notice = info; // 2)
    notice.request_type = info.request_type;
    notice.request_uri = other->owner;
    notice.calling_user = leg->owner;
    notice.emergency = emergency;
    notice.alert = relay_alert;
    notice.originated_by = relay_originated_by;
    notice.organization = relay_organization;
    if (!alias) notice.functional_alias.clear();
    notice.client_id.clear();
    notice.access_token.clear();
    // TS 24.282 clause 6.3.7.1.22 step 4): the normal Resource-Priority of a cancellation.
    const auto headers = leg_reinvite_headers(*other, emergency ? "emergency" : "normal");
    pending_.push_back([this, dialog, notice, headers, relay_location, sdp = other->sdp] {
      try {
        std::vector<BodyPart> parts{{mcdata::info_mime, mcdata::info_xml(notice)}};
        if (!relay_location.empty()) parts.push_back({mcdata::location_mime, relay_location});
        reinvite_leg(dialog, sdp, seal_for_id(notice.request_uri, std::move(parts)), headers);
      } catch (const std::exception &error) {
        event("mcdata_media_failed", {{"reason", error.what()}, {"dialog", dialog}});
      }
    });
  }
  count(emergency ? "media_emergency" : "media_emergency_cancelled");

  event("mcdata_session_emergency", {{"user_id", leg->owner}, {"key", leg->key}, {"emergency", emergency}});
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.7.1.19 step 1): the SDP offer of a priority re-INVITE must be acceptable, else 488 (Not
// Acceptable Here). The connection of the session stays (RFC 4975 section 5.4), so its "a=setup" is not judged.
std::optional<SipResponse> DataServer::reinvite_refused(const SipMessage &request, const std::string &owner) {
  const auto sdp = sdp_text(request.parts, request.content_type, request.body);
  if (sdp.empty()) return std::nullopt; // no offer: this server's answer is one (RFC 3261 section 14.2)
  std::string reason;
  try {
    const auto media = parse_msrp_sdp(sdp);
    if (media.path.empty() || media.port == 0) reason = "no MSRP media";
  } catch (const std::exception &error) {
    reason = error.what();
  }
  if (reason.empty()) return std::nullopt;
  event("mcdata_media_sdp_rejected", {{"user_id", owner}, {"reason", reason}});
  SipResponse refused;
  refused.status_code = 488;
  return refused;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.4.4.4 with clauses 6.3.7.1.1, 6.3.7.1.8, 6.3.7.1.10 and 6.3.7.1.14: a re-INVITE on a
// group session raises or cancels the in-progress emergency or imminent peril
// state of the group, and the other legs are told.
SipResponse DataServer::media_group_reinvite(const SipMessage &request, const std::shared_ptr<MediaSession> &leg,
                                             const mcdata::Info &info) {
  if (!info.emergency && !info.imminent_peril) return reject(403, "", leg->owner, "media-group-priority");
  const bool emergency = info.emergency.has_value();
  const bool enable = emergency ? *info.emergency : *info.imminent_peril;
  const auto request_type = leg_request_type(*leg);
  if (!priority_authorised(leg->owner, leg->group, emergency, enable))
    return enable ? reject_priority(leg->owner, emergency, request_type) : reject(403, "", leg->owner, "media-group-priority");
  // Lab only (lab_hooks.hpp refuse-priority): the upgrade or cancellation is refused.
  if (auto refused = lab_priority_refusal(leg->owner, emergency, request_type)) return *refused;
  auto &state = group_priority_[leg->group];
  const bool imminent_was = state.imminent;
  // TS 24.282 clause 6.3.7.1.1 step 3 c): an emergency alert sent with the upgrade, recorded like the alert of an
  // initial request (clause 6.2.8.1.1 step 3 with clause 6.3.7.2.1); its location goes to the other participants.
  std::string alert_location;
  bool alert_passed = false;
  if (emergency && enable && info.alert == true)
    if (auto *owner = by_id(leg->owner)) alert_passed = group_alert(request, *owner, leg->group, alert_location);
  bool corrected = false;
  // TS 24.282 clause 6.3.7.1.10 step 3) a), b): an unauthorised alert, or alert cancellation, with the request.
  const bool alert_cancel = profile(leg->owner).value("mcdata", Json::object()).value("alert_cancel", false);
  const bool alert_refused = emergency && enable && info.alert == true && !alert_passed;
  const bool alert_cancel_refused = emergency && !enable && info.alert == false && !alert_cancel;
  if (emergency) {
    state.emergency = enable;
    if (enable) {
      state.imminent = false; // TS 24.282 clause 6.3.7.1.1 NOTE: an imminent peril state is upgraded
      state.originator = leg->owner;
    }
  } else if (enable && state.emergency) {
    corrected = true; // TS 24.282 clause 6.3.7.1.10: the emergency state of the group wins
  } else {
    state.imminent = enable;
    if (enable) state.originator = leg->owner;
  }
  const bool in_emergency = state.emergency, in_imminent = state.imminent;
  if (!in_emergency && !in_imminent) group_priority_.erase(leg->group);
  leg->emergency = in_emergency;
  leg->imminent = in_imminent;
  SipResponse response;
  response.status_code = 200;
  response.local_sdp = answer_setup(leg->sdp, leg->connects, offered_direction(part(request, "application/sdp")));
  mcdata::Info answered;
  answered.request_type = request_type;
  answered.calling_user = leg->owner;
  answered.calling_group = leg->group;
  answered.emergency = in_emergency;
  if (!in_emergency)
    answered.imminent_peril = in_imminent;
  else if (corrected)
    answered.imminent_peril = false;
  response.parts = {{mcdata::info_mime, mcdata::info_xml(answered)}};
  response.headers = {{"P-Asserted-Service", leg->file ? mcdata::fd_icsi : mcdata::sds_icsi}};
  for (const auto &header : media_priority_headers(group_level(leg->group))) response.headers.push_back(header);
  if (corrected || alert_refused || alert_cancel_refused) {
    response.headers.push_back({"Warning", warning_value("149 SIP INFO request pending")});
    if (alert_cancel_refused)
      send_priority_info(*leg, std::nullopt, std::nullopt, true);
    else
      send_priority_info(*leg, corrected ? std::optional<bool>(false) : std::nullopt, true,
                         alert_refused ? std::optional<bool>(false) : std::nullopt);
  }
  if (!corrected) {
    // TS 24.282 clauses 6.3.7.1.1 (steps 3 c), 3 d) and 4 b)) and 6.3.7.1.8: the indications passed on.
    GroupEmergencyRelay relay;
    if (emergency) {
      relay = group_emergency_relay(in_emergency, imminent_was, info.alert, alert_passed, true, alert_cancel);
      if (relay.originated_by && info.alert == false)
        if (const auto alerts = emergency_alerts_.find(leg->group); alerts != emergency_alerts_.end())
          alerts->second.erase(info.originated_by.empty() ? leg->owner : info.originated_by);
    }
    media_group_notify(
        leg, in_emergency, in_imminent, relay,
        relay.alert_details ? profile(leg->owner).value("mcdata", Json::object()).value("organization", std::string{})
                            : std::string{},
        relay.originated_by ? info.originated_by : std::string{}, relay.alert_details ? alert_location : std::string{});
    // TS 24.282 clause 6.3.7.1.2: and the affiliated members that are not participating.
    std::vector<std::string> participants;
    for (const auto &[dialog, other] : media_)
      if (other->key == leg->key) participants.push_back(other->owner);
    notify_in_progress_state(leg->group, leg->owner, participants, in_emergency, in_imminent, alert_location,
                             alert_passed ? std::optional<bool>(true) : std::nullopt);
    count(emergency ? (enable ? "media_group_emergency" : "media_group_emergency_cancelled")
                    : (enable ? "media_imminent_peril" : "media_imminent_peril_cancelled"));
  }
  event("mcdata_group_priority", {{"user_id", leg->owner},
                                  {"group_id", leg->group},
                                  {"emergency", in_emergency},
                                  {"imminent", in_imminent},
                                  {"corrected", corrected}});
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3.3, 9.2.3.4.3, 9.2.4.3.3, 9.2.4.4.3, 10.2.5.3.3 and 10.2.5.4.3 (with clause 24.4.2.2
// for an ad hoc group): an initial SIP INVITE request for SDS or FD over the media plane, one-to-one or to a group:
// the originating participating and controlling checks, the SDP answer and the invitation of each recipient.
SipResponse DataServer::media_invite(const SipMessage &request) {
  SipResponse response;
  // A re-INVITE inside a session: the emergency condition, not a new session.
  if (const auto existing = media_session(request.dialog_id)) return media_reinvite(request, existing);
  if (const auto tunnel = ipcons_.find(request.dialog_id); tunnel != ipcons_.end()) {
    // A re-INVITE on a tunnel leg (a session refresh) keeps the tunnel as it is.
    response.status_code = 200;
    response.local_sdp =
        request.dialog_id == tunnel->second->origin_dialog ? tunnel->second->origin_sdp : tunnel->second->target_sdp;
    return response;
  }
  const auto asserted = asserted_identity(request);
  auto found = users_.find(asserted);

  // A client asserts itself through the SIP core.
  if (asserted.empty() || asserted != request.from_uri || found == users_.end() ||
      found->second.expires <= std::time(nullptr))
    return reject(404, "141 user unknown to the participating function", asserted, "media-sds");
  return media_invite_from(request, found->second);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3.3, 9.2.3.4.3, 10.2.5.3.3, 10.2.5.4.3 and 20.3.1: the initial INVITE of a user served here
// (media_invite) or passed on by a participating peer (split.cpp, peer_originating). A participating function passes
// it on to its controlling function (relay_invite); a pre-established session stays with it (clause 18.3.2.2).
SipResponse DataServer::media_invite_from(const SipMessage &request, User &user) {
  SipResponse response;
  const BodyPart *sdp = nullptr, *info_part = nullptr, *resources = nullptr;
  for (const auto &part : request.parts) {
    if (part.content_type.starts_with("application/sdp"))
      sdp = &part;
    else if (part.content_type == mcdata::info_mime)
      info_part = &part;
    else if (part.content_type == resource_lists_mime)
      resources = &part;
  }
  if (!sdp || !info_part) return reject(403, "199 expected MIME bodies not in the request", user.id, "media-sds");
  auto info = mcdata::parse_info(info_part->body);
  const bool file = info.request_type == "one-to-one-fd" || info.request_type == "group-fd" ||
                    info.request_type == "adhoc-group-fd-session";
  // TS 24.282 clause 24.4.4.1.1: an INVITE to the MCData session identity of an ad hoc group communication.
  const bool rejoin = info.request_type.starts_with("adhoc-group-") && !session_key_of(request.request_uri).empty();
  // TS 24.282 clause 18.3.2.2 step 1): a public service identity this server does not have; clauses 9.2.3.3.3, 9.2.4.3.3,
  // 10.2.5.3.3 and 20.3.1 step 5): the controlling function cannot be identified by it.
  if (request.request_uri != service_uri_ && !rejoin)
    return reject(404, info.pre_established_session == true ? "" : "142 unable to determine the controlling function",
                  user.id, file ? "media-fd" : "media-sds");
  // TS 24.282 clause 18.3.2.2: a "SIP INVITE request for establishing a pre-established session" (clause 18.3.2.1
  // step 9: <pre-established-session-ind> "true").
  if (info.pre_established_session == true) return pre_session_invite(request, user, *sdp);
  if (participating_only()) return relay_invite(request, user, info);
  if (info.request_type != "one-to-one-ipconn" && !accepts_subservice(request, file))
    return reject(403, "", user.id, file ? "media-fd" : "media-sds");
  if (rejoin) return media_adhoc_rejoin(request, user, info, *sdp);
  if (info.request_type == "one-to-one-ipconn") return ipcon_invite(request, user, info, *sdp, resources);
  MediaInvite invite;
  if (auto refused = media_invite_kind(user, info, *sdp, invite)) return *refused;
  invite.requested_priority = info.user_requested_priority;

  // TS 24.282 clause 9.2.4.4.4 step 3A with clause 6.3.7.1.9: the combination of priority indications.
  if (!valid_priority_combination(info))
    return reject(403, "150 invalid combinations of data received in MIME body", user.id, "media-sds-priority");
  const auto policy = profile(user.id).value("mcdata", Json::object());
  // TS 24.282 clause 9.2.4.3.3 step 7) a): an SDS session has a warning of its own.
  if (!policy.value("transmit_data", false))
    return reject(403,
                  info.request_type == "one-to-one-sds-session"
                      ? "221 user not authorised to initiate one-to-one SDS session"
                      : "200 user not authorised to transmit data",
                  user.id, invite.what);
  // Lab only (lab_hooks.hpp invite-hold): the request stays being established (a 180 (Ringing), no final answer), so
  // that the client's CANCEL of a session still being established (TS 24.282 clause 24.2.3.1.1 1)) can be seen; the SIP
  // engine answers that CANCEL 200 and the INVITE 487 (RFC 3261 section 9.2).
  if (lab_.take("invite-hold", user.id)) {
    event("mcdata_lab_reaction", {{"reaction", "invite-hold"}, {"user_id", user.id}, {"dialog", request.dialog_id}});
    SipResponse ringing;
    ringing.status_code = 180;
    ringing.reason = "Ringing";
    ringing.deferred = true;
    return ringing;
  }
  if (invite.adhoc) {
    // Lab only (lab_hooks.hpp refuse-adhoc): the request is refused.
    if (auto refused = lab_adhoc_refusal(user.id)) return *refused;
    if (auto refused = media_invite_adhoc_targets(request, user, info, policy, invite)) return *refused;
  } else if (invite.group_request) {
    if (auto refused = media_invite_group_targets(user, info, invite)) return *refused;
  } else if (auto refused = media_invite_private_target(user, info, policy, resources, invite)) {
    return *refused;
  }
  // TS 24.282 clauses 9.2.4.4.4 and 10.2.5.4.4 step 3D): a priority nothing in the request or the group justifies.
  if (invite.group_request && !invite.adhoc && !pre_sessions_.contains(request.dialog_id)) {
    const auto value = [this](const char *level) {
      const auto headers = media_priority_headers(level);
      return headers.empty() ? std::string{} : headers.front().value;
    };
    const auto state = group_priority_.find(invite.group);
    const bool known = state != group_priority_.end();
    if (priority_without_state(get_header(request.headers, "Resource-Priority"), value("emergency"),
                               value("imminent_peril"), info.emergency == true, info.imminent_peril == true,
                               known && state->second.emergency, known && state->second.imminent))
      return reject(403, "", user.id, "media-sds-priority");
  }
  MsrpMedia offer;
  if (auto refused = media_invite_sdp_offer(user, *sdp, invite, offer)) return *refused;
  if (invite.file_request)
    if (auto refused = media_invite_file(request, user, policy, offer, invite)) return *refused;
  if (auto refused = media_invite_priority(request, user, info, policy, invite)) return *refused;

  // TS 24.282 clause 6.3.7.1.11: a group communication is carried at the level of its group.
  const std::string level = invite.group_request && (invite.session || invite.file_request) ? group_level(invite.group)
                            : info.emergency == true                                        ? "emergency"
                                                                                            : "normal";
  MsrpMedia answer;
  const auto leg = media_invite_leg(request, user, invite, level, offer, answer);
  // TS 24.282 clause 21.3.1: what the copies of the communication in the message store are made from.
  leg->request_type = info.request_type;
  leg->file_selector = invite.file_offer.selector;
  leg->file_signalling = invite.file_offer.signalling;
  // Lab only (lab_hooks.hpp msrp-active): the answer says "a=setup:active" and this server connects to the client's
  // MSRP URI (RFC 4145, RFC 6135: its empty SEND binds the connection), the client being the passive endpoint (TS 24.582
  // clauses 6.1.1.2.1 2)b), 6.1.2.2.1 2)b), 7.1.2.1 2)b)); to an msrps offer over TLS, this server the TLS client and
  // the client's certificate checked (msrp_tls, RFC 4975 sections 5.4 and 14.4). Taken only by an offer that listens
  // (msrp_answer_plan): an offerer that only connects is listened for, the hook left armed.
  const bool connectable = msrp_answer_plan(offer.setup, offer.port, offer.secure, true, true).setup == "active";
  if (connectable && lab_.take("msrp-active", user.id)) {
    answer.setup = "active";
    leg->sdp = msrp_sdp(answer, 1);
    const auto peer = msrp::parse_uri(offer.path);
    const auto local = leg->endpoint->local();
    const auto dialog = request.dialog_id;
    const auto tls = offer.secure ? msrp_tls(offer) : std::nullopt;
    pending_.push_back([this, dialog, peer, local, tls] {
      const auto active = media_session(dialog);
      if (!active || !active->endpoint) return;
      try {
        active->endpoint->connect(peer, local, media_callbacks(active), tls ? &*tls : nullptr);
      } catch (const std::exception &error) {
        event("mcdata_lab_msrp_active_failed", {{"dialog", dialog}, {"reason", error.what()}});
      }
    });
    event("mcdata_lab_reaction",
          {{"reaction", "msrp-active"}, {"user_id", user.id}, {"dialog", dialog}, {"tls", offer.secure}});
  }

  // TS 24.282 clause 10.2.5.4.4: the inviting client of a one-to-one file over the media plane is answered upon
  // the invited client's 200 (OK) response (or given its refusal); until then it gets 100 (Trying).
  const bool await_recipient =
      invite.file_request && !invite.group_request && !invite.adhoc && invite.recipients.size() == 1;
  // TS 24.282 clause 24.4.2.2, the paragraphs on a SIP 200 (OK): the initiator of an ad hoc group communication is
  // answered upon the first invited user's 200 (OK) (over a pre-established session: the REFER is, answer_origin).
  const bool await_first = invite.adhoc && (invite.session || invite.file_request) && !invite.recipients.empty();
  if (!await_recipient && !await_first && (invite.session || invite.file_request))
    media_invite_recipients(user, invite, *leg, level);
  // TS 24.282 clause 6.3.7.1.12: the Resource-Priority of a group communication's INVITE that does not fit the group's
  // in-progress state (an indication sent, or a group in one) is corrected before the final answer; within a
  // pre-established session the INVITE is this server's own (pre_established.cpp).
  std::string correction;
  if (invite.group_request && !invite.adhoc && (invite.session || invite.file_request) &&
      !pre_sessions_.contains(request.dialog_id)) {
    const auto expected = media_priority_headers(level.c_str());
    correction = resource_priority_correction(
        get_header(request.headers, "Resource-Priority"), expected.empty() ? std::string{} : expected.front().value,
        info.emergency.has_value() || info.imminent_peril.has_value(), true, level != "normal");
    if (!correction.empty() && !supports_reliable_provisional(request.headers)) {
      event("mcdata_priority_correction_skipped", {{"user_id", user.id}, {"reason", "no 100rel support"}});
      correction.clear();
    }
  }
  leg->correcting = !correction.empty();
  leg->awaiting_answer = await_recipient || await_first; // until an invited client's final response
  media_invite_answer(request, user, info, invite, *leg, level, response);

  // TS 24.282 clause 6.3.7.1.23 steps 5 and 6: the session identity, as focus, with the subservice's tags (a
  // standalone SDS has no session id of its own and gets a fresh identity).
  session_contact(response, session_identity(leg->key), invite.file_request ? "fd" : "sds");
  if (invite.file_request) media_invite_transfer(user, invite);
  if (await_recipient || await_first) {
    // The final answer is sent later, past the protection of the answers in sip_dispatch.cpp: its XML is protected
    // here like any other sent to this client (TS 24.282 clause 6.5.2.4.1).
    // TS 33.180 annex E.6.10: with the client's CSK past its Expiry time the answer cannot be protected: CskExpired
    // refuses the request (500 by the SIP engine), with no XML sent.
    require_csk_in_use(user.sip, response.parts);
    response.parts = encrypt_xml(xml_key(user.sip), std::move(response.parts));
    if (await_recipient) {
      media_invite_file_recipient(user, invite, *leg, level, request.dialog_id, response);
    } else {
      leg->unanswered = invite.recipients.size();
      leg->answer_deadline = monotonic_ms() + cfg_.at("mcdata")
                                                  .value("adhoc", Json::object())
                                                  .value("setup_timeout_ms", std::uint64_t{30000});
      media_invite_recipients(user, invite, *leg, level,
                              [this, origin = request.dialog_id, prepared = std::make_shared<SipResponse>(response)](
                                  const SipResponse &answer) { adhoc_member_answered(origin, *prepared, answer); });
    }
    // The provisional answer carries the SDP answer and the Contact, so that the SIP engine keeps the dialog, with
    // its session identity, for the final one.
    const auto sdp = response.local_sdp;
    const auto prepared = response;
    response = SipResponse{};
    response.status_code = 100;
    response.reason = "Trying";
    response.local_sdp = sdp;
    response.contact_uri = prepared.contact_uri;
    response.contact_tags = prepared.contact_tags;
    response.focus = prepared.focus;
  }
  if (leg->correcting) response = start_priority_correction(user, leg, std::move(response), correction);
  count(invite.file_request ? "media_files" : "media_sds");
  if (invite.adhoc) count("media_adhoc");
  event("mcdata_media_session", {{"user_id", user.id},
                                 {"target", invite.target},
                                 {"group_id", invite.group},
                                 {"file", invite.file_request},
                                 {"adhoc", invite.adhoc},
                                 {"session", invite.session},
                                 {"recipients", invite.recipients},
                                 {"dialog", request.dialog_id},
                                 {"msrp_port", answer.port}});
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 24.3.2.1.1 and 24.4.2.2, 9.2.3 and 10.2.5: the kind of media-plane communication an initial
// INVITE requests (SDS or FD, standalone or session, one-to-one, group or ad hoc group), or its refusal.
std::optional<SipResponse> DataServer::media_invite_kind(const User &user, const mcdata::Info &info,
                                                         const BodyPart &sdp, MediaInvite &invite) {
  // TS 24.282 clauses 24.3.2.1.1 and 24.4.2.2: an ad hoc group communication. "adhoc-group-sds-session"
  // covers both a standalone SDS and an SDS session, which the SDP offer tells
  // apart: "a=sendonly" for the first (clause 9.2.3.2.1), "a=sendrecv" for the second
  // (clause 9.2.4.2.1). A malformed offer is refused with 488 further down.
  invite.adhoc = info.request_type == "adhoc-group-sds-session" || info.request_type == "adhoc-group-fd-session";
  invite.adhoc_session = false;
  if (info.request_type == "adhoc-group-sds-session") {
    try {
      invite.adhoc_session = parse_msrp_sdp(sdp.body).direction == "sendrecv";
    } catch (const std::exception &) {
      invite.adhoc_session = false;
    }
  }
  invite.session =
      info.request_type == "one-to-one-sds-session" || info.request_type == "group-sds-session" || invite.adhoc_session;

  // TS 24.282 clause 10.2.5: file distribution over the media plane, one-to-one or to a group.
  invite.file_request = info.request_type == "one-to-one-fd" || info.request_type == "group-fd" ||
                        info.request_type == "adhoc-group-fd-session";
  invite.group_request = info.request_type == "group-sds" || info.request_type == "group-sds-session" ||
                         info.request_type == "group-fd" || invite.adhoc;
  if (info.request_type != "one-to-one-sds" && info.request_type != "group-sds" && !invite.session &&
      !invite.file_request && !invite.adhoc)
    return reject(403, "", user.id, "media-sds");
  invite.what = invite.file_request ? "media-fd" : "media-sds";

  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.3.2.1.1 step 7 and clause 24.4.2.2 steps 6 to 17: the participants of an ad hoc group
// communication over the media plane, or the refusal.
std::optional<SipResponse> DataServer::media_invite_adhoc_targets(const SipMessage &request, const User &user,
                                                                  mcdata::Info &info, const Json &policy,
                                                                  MediaInvite &invite) {
  if (info.client_id != user.client) return reject(403, "", user.id, invite.what);
  // The ad hoc group emergency and imminent peril communications of TS 24.282 clause 24
  // are not implemented, so a request that asks for one is refused.
  if (info.emergency == true || info.imminent_peril == true) return reject(403, "", user.id, "media-adhoc-priority");
  // TS 24.282 clause 24.3.2.1.1 step 7 and clause 24.4.2.2 steps 6 to 17: the same authorisation and
  // participant determination as an ad hoc group SDS over the signalling plane.
  std::vector<const User *> targets;
  if (auto rejected = adhoc_recipients(request, user, info, policy, targets, invite.called_aliases)) return *rejected;
  invite.group = info.calling_group;
  // TS 24.282 clause 24.4.2.2 step 14: the preconfigured group of the end-to-end security the initiator asked for
  // with <end-to-end-security> "true" (or that the ad hoc group already has), from adhoc_recipients.
  invite.security_group = info.preconfigured_group;
  for (const auto *recipient : targets) invite.recipients.push_back(recipient->id);
  invite.group_limit =
      limit(cfg_.at("mcdata").value("adhoc", Json::object()), invite.file_request ? "max_fd_bytes" : "max_sds_bytes");
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.3.4.4 with the group checks of clause 9.2.2.4.2 step 6 (clause 10.2.5.4.3 for FD): the
// recipients of a group communication over the media plane, or the refusal.
std::optional<SipResponse> DataServer::media_invite_group_targets(const User &user, const mcdata::Info &info,
                                                                  MediaInvite &invite) {
  // TS 24.282 clause 9.2.3.4.4 with the group checks of clause 9.2.2.4.2 step 6. The size limits are
  // applied when the payload arrives, since the INVITE does not carry it.
  invite.group = info.request_uri;
  const auto &group = invite.group;
  const bool file_request = invite.file_request;
  const char *what = invite.what;

  // The refusals before the service checks count under the request's own kind (media-sds or media-fd).
  if (info.client_id != user.client) return reject(403, "", user.id, what);
  const auto document = group_document(group);
  if (!document) return reject(404, unknown_group(group), user.id, what);
  if (document->value("disabled", false)) return reject(403, "115 group is disabled", user.id, what);
  if (document->value("preconfigured_use_only", false))
    return reject(403, "167 call is not allowed on the preconfigured group", user.id, what);
  const auto settings = document->value("mcdata", Json());
  if (!settings.is_object() || !listed(settings.value("members", Json::array()), user.id))
    return reject(403, "116 user is not part of the MCData group", user.id, what);
  if (!file_request && !settings.value("allow_sds", false))
    return reject(403, "206 short data service not allowed for this group", user.id, "media-sds");
  if (!file_request && !settings.value("sds_supported", false))
    return reject(488, "207 SDS services not supported for this group", user.id, "media-sds");

  // TS 24.282 clause 10.2.5.4.3 with clause 10.2.4.4.2 step 12: the FD enabler of the group.
  if (file_request && !settings.value("allow_fd", false))
    return reject(403, "213 file distribution not allowed for this group", user.id, "media-fd");
  if (file_request && !settings.value("fd_supported", false))
    return reject(488, "214 FD services not supported for this group", user.id, "media-fd");

  // TS 24.282 clause 9.2.4.4.4 steps 3B and 3C (clause 10.2.5.4.4 steps 3B and 3C for FD): a priority group
  // communication is authorised by the user profile and the group document (clauses 6.3.7.2.4 and 6.3.7.2.6) before
  // the remaining group checks, and only an SDS session or FD using the media plane carries one (clause 6.2.8.1.8).
  if (info.emergency == true || info.imminent_peril == true) {
    const bool emergency_request = info.emergency == true;
    if (!invite.session && !file_request) return reject(403, "", user.id, "media-sds-priority");
    if (!priority_authorised(user.id, group, emergency_request, true))
      return reject_priority(user.id, emergency_request, info.request_type);
  }
  if (document->value("regrouped", false)) return reject(403, "148 group is regrouped", user.id, what);
  if (!transmit_allowed(settings, user.id))
    return reject(403,
                  invite.session ? "222 user not authorised to initiate group SDS session on this group identity"
                                 : "201 user not authorised to transmit data on this group identity",
                  user.id, what);
  if (!affiliated(user.id, group)) return reject(403, "120 user is not affiliated to this group", user.id, what);
  for (const auto &member : settings.value("members", Json::array()))
    if (member.is_string() && member.get<std::string>() != user.id && affiliated(member, group))
      invite.recipients.push_back(member.get<std::string>());
  if (invite.recipients.empty()) return reject(403, "198 no users are affiliated to this group", user.id, what);
  // TS 24.582 clause 6.3.1.3 steps 2a and 2b: a group SDS is held to both group limits.
  // A file has its size in the offer: clause 10.2.5.4.4 steps 9 f) ii) and iii) (media_invite_file).
  invite.request_limit = file_request ? limit(settings, "max_request_bytes") : 0;
  invite.automatic_limit = settings.value("max_auto_recv_bytes", std::uint64_t{0});
  invite.group_limit = file_request
                           ? limit(settings, "max_fd_bytes")
                           : tightest_limit(limit(settings, "max_request_bytes"), limit(settings, "max_sds_bytes"));

  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3 and 10.2.5.3: the recipient of a one-to-one communication over the media plane
// (the resource-lists body) and its authorisation, or the refusal. A functional alias target is resolved first, as for
// IP connectivity: the originator is redirected with 300 (Multiple Choices) to a user that activated it (clauses
// 9.2.3.4.4 step 6a1, 9.2.4.4.4 and 10.2.5.4.4 step 8a1), whose one-to-one authorisation is then checked when the
// originator invites that user.
std::optional<SipResponse> DataServer::media_invite_private_target(const User &user, const mcdata::Info &info,
                                                                   const Json &policy, const BodyPart *resources,
                                                                   MediaInvite &invite) {
  auto &target = invite.target;
  try {
    if (resources) target = parse_private_call_target(resources->body);
  } catch (const std::exception &) {
    target.clear();
  }
  if (target.empty())
    return reject(403,
                  invite.file_request ? "205 unable to determine targeted user for one-to-one FD"
                                      : "204 unable to determine targeted user for one-to-one SDS",
                  user.id, invite.what);
  if (auto redirect = alias_redirect(user, info, target, invite.what)) return *redirect;
  if (const auto list = policy.value("targets", Json::array()); !list.empty() && !listed(list, target))
    return reject(403, "229 one-to-one MCData communication not authorised to the targeted user", user.id, "media-sds");
  const auto *recipient = by_id(target);
  if (!recipient) return reject(404, "", user.id, "media-sds");
  // TS 24.282 clause 9.2.3.3: the recipient's incoming communication list.
  const auto incoming_policy = profile(target).value("mcdata", Json::object());
  // The list applies with one or more entries (TS 24.282 clause 9.2.3.3 step 4A).
  const auto incoming_list = incoming_policy.value("incoming_from", Json::array());
  if (!incoming_policy.value("incoming_any", false) && !incoming_list.empty() && !listed(incoming_list, user.id))
    return reject(403, "230 one-to-one MCData communication not authorised from this originating user", user.id,
                  "media-sds");
  // TS 24.282 clause 11.1 step 9): an SDS session needs the right to transmit on both sides.
  if (invite.session && !incoming_policy.value("transmit_data", false))
    return reject(403, "221 user not authorised to initiate one-to-one SDS session", user.id, "media-sds");
  invite.recipients.push_back(target);
  // The alias the originator called before the 300 (Multiple Choices), passed on to the recipient.
  invite.called_aliases = one_to_one_called_alias(target, info.called_functional_alias);
  // TS 24.582 clause 6.3.1.3 step 1: a standalone one-to-one SDS is held to <max-data-size-sds-bytes> when its SEND
  // arrives (media_accept), since the INVITE does not carry the payload.
  invite.group_limit =
      one_to_one_sds_limit(invite.file_request, invite.session, limit(cfg_.at("mcdata"), "max_data_size_sds_bytes"),
                           limit(policy, "max_data_1to1"));
  invite.automatic_limit = file_distribution().value("max_data_size_auto_recv_bytes", std::uint64_t{0});
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3, 9.2.4.3 and 10.2.5.3: the SDP offer of the originating client (an MSRP endpoint that
// connects) and the PCK it carries for a one-to-one communication, or a 488 refusal.
std::optional<SipResponse> DataServer::media_invite_sdp_offer(const User &user, const BodyPart &sdp,
                                                              const MediaInvite &invite, MsrpMedia &offer) {
  SipResponse response;
  try {
    offer = parse_msrp_sdp(sdp.body);
  } catch (const std::exception &error) {
    event("mcdata_media_sdp_rejected", {{"user_id", user.id}, {"reason", error.what()}});
    response.status_code = 488;
    return response;
  }
  // RFC 4145 section 4.1 and RFC 4975 section 14 (msrp_answer_plan): an offer that listens (both sides would), or an
  // msrps offer this server has no certificate for.
  if (const auto plan =
          msrp_answer_plan(offer.setup, offer.port, offer.secure, !offer.secure || msrp_tls(offer), false);
      plan.refused) {
    event("mcdata_media_sdp_rejected", {{"user_id", user.id}, {"reason", plan.reason}});
    response.status_code = 488;
    return response;
  }
  // TS 24.282 clauses 9.2.3.3, 9.2.4.3 and 10.2.5.3: the PCK of a one-to-one communication reaches the
  // recipient unchanged in this function's own offer; a group has no PCK.
  if (!offer.key_mgmt.empty()) {
    if (!invite.group.empty() || invite.adhoc || invite.recipients.size() != 1) {
      response.status_code = 488;
      return response;
    }
    // TS 24.282 5.3.0 p9: the keying material between the clients is copied from the offer, unopened.
    if (media_key_mgmt_.size() >= 256) media_key_mgmt_.erase(media_key_mgmt_.begin());
    media_key_mgmt_[{user.id, invite.recipients.front()}] = offer.key_mgmt;
  }
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 10.2.5.4.3: the FD SIGNALLING PAYLOAD of the request and the file attributes of the SDP offer
// (RFC 5547), checked against the size limits of the service, the user and the group, or the refusal.
std::optional<SipResponse> DataServer::media_invite_file(const SipMessage &request, const User &user,
                                                         const Json &policy, const MsrpMedia &offer,
                                                         MediaInvite &invite) {
  // TS 24.282 clause 10.2.5.4.3: the FD SIGNALLING PAYLOAD of the request and the file attributes
  // of the SDP offer, which carry the metadata of the file (RFC 5547).
  auto &file_bytes = invite.file_bytes;
  const auto *signalling = part(request, mcdata::signalling_mime);
  if (!signalling) return reject(403, "199 expected MIME bodies not in the request", user.id, "media-fd");
  try {
    invite.file_signalling = mcdata::decode_fd_signalling(signalling->body);
  } catch (const std::exception &error) {
    event("mcdata_media_fd_rejected", {{"user_id", user.id}, {"reason", error.what()}});
    SipResponse response;
    response.status_code = 488;
    return response;
  }
  if (offer.file_selector.empty())
    return reject(403, "199 expected MIME bodies not in the request", user.id, "media-fd");
  file_bytes = mcdata::metadata_size("file-selector:" + offer.file_selector).value_or(0);
  const auto service_limit = limit(cfg_.at("mcdata"), "max_data_size_fd_bytes");
  if (service_limit && file_bytes > service_limit)
    return reject(403,
                  "220 user not authorised for FD communications due to file size",
                  user.id, "media-fd");
  if (!invite.group_request) {
    if (const auto max = limit(policy, "max_data_1to1"); max && file_bytes > max)
      return reject(403,
                    "202 user not authorised for one-to-one MCData communications due to exceeding the maximum "
                    "amount of data that can be sent in a single request",
                    user.id, "media-fd");
  } else if (invite.group_limit && file_bytes > invite.group_limit && !invite.adhoc &&
             !(invite.request_limit && file_bytes > invite.request_limit)) {
    return reject(403, "219 user not authorised for FD communications on this group identity due to file size", user.id,
                  "media-fd");
  } else if (const auto max = tightest_limit(invite.request_limit, invite.group_limit); max && file_bytes > max) {
    return reject(403,
                  "208 user not authorised for MCData communications on this group identity due to exceeding the "
                  "maximum amount of data that can be sent in a single request",
                  user.id, "media-fd");
  }
  // TS 24.282 clause 10.2.5.4.3 step 9A) with clause 11.2: a small file is a mandatory download.
  auto payload = signalling->body;
  if (!invite.adhoc && !invite.file_signalling.mandatory_download &&
      automatic_download(file_bytes, invite.automatic_limit)) {
    invite.file_signalling.mandatory_download = true;
    payload = mcdata::encode(invite.file_signalling);
  }
  invite.file_offer = {offer.file_selector, offer.file_date, offer.file_description, payload};

  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.2.8.3.1.1, 6.2.8.1.8 and 6.3.7.2.6: an emergency one-to-one or a priority group
// communication requested by the INVITE: its authorisation, the group's priority state (clause 6.3.7.1.10) and an
// emergency alert sent with it (clause 6.2.8.1.1 step 3), or the refusal.
std::optional<SipResponse> DataServer::media_invite_priority(const SipMessage &request, User &user,
                                                             const mcdata::Info &info, const Json &policy,
                                                             MediaInvite &invite) {
  // Lab only (lab_hooks.hpp refuse-priority): the priority request is refused before any state changes.
  if (info.emergency == true || info.imminent_peril == true)
    if (auto refused = lab_priority_refusal(user.id, info.emergency == true, info.request_type)) return *refused;
  if (info.imminent_peril == true && !invite.group_request)
    return reject(403, "", user.id, "media-sds-priority"); // clause 6.2.8.1.8: of a group communication only
  if (info.emergency == true && !invite.group_request) {
    // TS 24.282 clauses 6.2.8.3.1.1 and 6.3.7.2.6: only an authorised user may make a one-to-one
    // communication an emergency one, and only on an SDS session or FD using the media plane (clause 10.2.5.4.3
    // step 1A).
    if (!invite.session && !invite.file_request) return reject(403, "", user.id, "media-sds-emergency");
    // TS 24.282 clause 10.2.5.3.3 step 7A: an unauthorised emergency one-to-one communication is refused with warning
    // 233, and clauses 9.2.4.4.4 and 10.2.5.4.4 step 3B with clause 6.3.7.2.7: the 403 carries <emergency-ind> and
    // <alert-ind> "false".
    if (!authorize_mcdata_emergency_private(policy, invite.target))
      return reject_priority(user.id, true, info.request_type);
    // Clauses 9.2.4.4.3 and 10.2.5.4.3 step 1A c): an authorised emergency alert (clause 6.3.7.2.1) is passed on;
    // clauses 9.2.4.4.4 p3 2) and 10.2.5.4.4 step 2A): otherwise warning 149 and a SIP INFO.
    if (info.alert == true) {
      if (!lab_.take("refuse-alert") && private_alert_authorised(user.id, invite.target)) {
        private_alert(request, user.id, invite.target, invite.alert_location);
        invite.alert = true;
      } else {
        invite.alert_refused = true;
      }
    }
  } else if (info.emergency == true || info.imminent_peril == true) {
    // TS 24.282 clause 6.2.8.1.8: a priority group communication, and only on a session.
    const bool emergency_request = info.emergency == true;
    // TS 24.282 clause 6.2.8.1.8: on a group SDS session or on FD using the media plane.
    if (!invite.group_request || !(invite.session || invite.file_request))
      return reject(403, "", user.id, "media-sds-priority");
    if (!priority_authorised(user.id, invite.group, emergency_request, true))
      return reject_priority(user.id, emergency_request, info.request_type);
    auto &state = group_priority_[invite.group];
    if (emergency_request) {
      invite.imminent_was = state.imminent; // clause 6.3.7.1.11 step 6 d)
      state.emergency = true;
      state.imminent = false;
      state.originator = user.id;
    } else if (state.emergency) {
      invite.corrected = true; // TS 24.282 clause 6.3.7.1.10
    } else {
      state.imminent = true;
      state.originator = user.id;
    }
    // TS 24.282 clause 6.2.8.1.1 step 3 with clause 6.3.7.2.1: an emergency alert sent with the request.
    if (emergency_request && info.alert == true) {
      if (!lab_.take("refuse-alert") && group_alert(request, user, invite.group, invite.alert_location))
        invite.alert = true;
      else
        invite.alert_refused = true; // TS 24.282 clause 6.3.7.1.10 step 3a
    }
    count(emergency_request ? "media_group_emergency" : "media_imminent_peril");
  }

  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3.3, 9.2.4.3.3 and 10.2.5.3.3: the originating leg of an accepted media-plane
// communication, with this server's own MSRP end (the SDP answer, returned in answer), kept in media_.
// TS 24.282 10.2.5.4.2 p1 1)f), 1)h), 1)i), 1)i)ii), 1)i)iii), 1)i)iv): the accept-types and file-selector of a file.
std::shared_ptr<DataServer::MediaSession> DataServer::media_invite_leg(const SipMessage &request, const User &user,
                                                                       const MediaInvite &invite,
                                                                       const std::string &level, const MsrpMedia &offer,
                                                                       MsrpMedia &answer) {
  const bool session = invite.session, file_request = invite.file_request;
  auto leg = std::make_shared<MediaSession>();
  leg->dialog = request.dialog_id;
  leg->session = session;
  leg->file = file_request;
  leg->declared_bytes = invite.file_bytes;
  leg->emergency = level == "emergency";
  leg->imminent = level == "imminent_peril";
  leg->key = session || file_request ? random_id() : std::string{};
  leg->originator = user.id;
  leg->owner = user.id;
  leg->target = invite.target;
  leg->group = invite.group;
  leg->recipients = invite.recipients;
  leg->requested_priority = invite.requested_priority;
  leg->max_bytes = invite.group_limit;
  leg->originating = true;
  leg->adhoc = invite.adhoc;
  leg->aliases = invite.called_aliases;
  leg->started = monotonic_ms();
  if (!invite.group_request && !invite.adhoc)
    leg->max_time_ms = limit(profile(user.id).value("mcdata", Json::object()), "max_time_1to1_ms");
  leg->deadline = monotonic_ms() +
                  cfg_.at("mcdata").value("media", Json::object()).value(session ? "idle_ms" : "session_ms", 60000u);
  leg->remote_address = offer.address;
  leg->remote_port = 0; // the client connects, unless this server does (below)
  answer = media_offer(leg, &offer);
  if (leg->connects) leg->remote_port = offer.port;
  if (file_request) {
    // TS 24.282 clause 10.2.5.3.2: the answer names the signalling type and repeats the selector.
    answer.accept_types = {std::string(mcdata::signalling_mime)};
    answer.file_selector = invite.file_offer.selector;
  }
  if (session) answer.direction = "sendrecv"; // TS 24.282 clause 9.2.4.4.2 step 1) c)
  leg->sdp = msrp_sdp(answer, 1);
  media_[request.dialog_id] = leg;

  return leg;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.4.4.3 and clause 10.2.5.4.3 step 14: the invitation of every recipient of a session or a
// file transfer over the media plane, each queued on pending_.
void DataServer::media_invite_recipients(const User &user, const MediaInvite &invite, const MediaSession &leg,
                                         const std::string &level, const SipResponseHandler &answered) {
  // TS 24.282 clause 9.2.4.4.3 and clause 10.2.5.4.3 step 14: every recipient is invited at once. A
  // session stays open; the legs of a file transfer end when it is relayed.
  const auto originator = user.id, key = leg.key, session_group = invite.group;
  const auto offered = invite.file_request ? std::make_shared<FileOffer>(invite.file_offer) : nullptr;
  const auto &alert_location = invite.alert_location;
  const bool alert = invite.alert;
  const auto priority = invite.requested_priority;
  const bool imminent_was = invite.imminent_was;
  for (const auto &recipient : invite.recipients) {
    const auto alias = invite.called_aliases.contains(recipient) ? invite.called_aliases.at(recipient) : std::string{};
    pending_.push_back(
        [this, originator, recipient, session_group, key, level, offered, alert_location, alert, alias, priority,
         imminent_was, answered] {
          SipResponseHandler handler;
          if (answered)
            handler = [this, answered](const SipResponse &response) {
              pending_.push_back([answered, response] { answered(response); });
            };
          const auto dialog = media_deliver(originator, recipient, session_group, {}, {}, key, level, offered.get(),
                                            alert_location, alert, alias, false, handler, priority, imminent_was);
          if (!dialog.empty() || !answered) return;
          SipResponse unreachable;
          unreachable.status_code = 480;
          answered(unreachable);
        });
  }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.4.2.2, the paragraphs on a SIP 200 (OK), and clause 24.4.2.1.1, 200 (OK) step 2): the final
// response of an invited user of an ad hoc group communication: each 200 (OK) is counted, the first one answers the
// initiator with the prepared 200 (OK). The clause names no answer for the case that nobody accepts: 480 once every
// invited user has refused (the refusal itself, with its warning, when one user was invited), as an ad hoc group call
// of the MCPTT server.
void DataServer::adhoc_member_answered(const std::string &origin, const SipResponse &prepared,
                                       const SipResponse &response) {
  const auto leg = media_session(origin);
  if (!leg || response.status_code < 200) return; // the initiator gave up, or was refused at the time limit
  if (leg->unanswered) --leg->unanswered;
  if (response.status_code < 300) ++leg->accepted;
  event("mcdata_adhoc_member_answered", {{"group_id", leg->group},
                                         {"status", response.status_code},
                                         {"accepted", leg->accepted},
                                         {"unanswered", leg->unanswered}});
  if (!leg->awaiting_answer) return;
  if (response.status_code < 300) return media_file_answered(origin, prepared, response);
  if (leg->unanswered) return;
  SipResponse refusal;
  refusal.status_code = 480;
  adhoc_setup_failed(origin, leg->recipients.size() == 1 ? response : refusal);
}

//------------------------------------------------------------------------------
// Nobody took part in an ad hoc group communication (adhoc_member_answered), or nobody answered in time
// (adhoc_answer_tick): the initiator's INVITE is refused, and the invitations still open end.
void DataServer::adhoc_setup_failed(const std::string &origin, const SipResponse &response) {
  const auto leg = media_session(origin);
  if (!leg) return;
  const auto key = leg->key;
  event("mcdata_adhoc_setup_failed", {{"group_id", leg->group}, {"status", response.status_code}});
  media_file_answered(origin, {}, response);
  std::vector<std::string> open;
  for (const auto &[dialog, other] : media_)
    if (other->key == key) open.push_back(dialog);
  for (const auto &dialog : open) {
    media_.erase(dialog);
    end_media_leg(dialog);
  }
}

//------------------------------------------------------------------------------
// The setup time of an ad hoc group communication (mcdata.adhoc.setup_timeout_ms) is over with no user having
// accepted: 408 to the initiator.
void DataServer::adhoc_answer_tick(std::uint64_t now) {
  std::vector<std::string> late;
  for (const auto &[dialog, leg] : media_)
    if (leg->awaiting_answer && leg->answer_deadline && leg->answer_deadline <= now) late.push_back(dialog);
  SipResponse timeout;
  timeout.status_code = 408;
  for (const auto &dialog : late) adhoc_setup_failed(dialog, timeout);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 10.2.5.4.4: the recipient of a one-to-one file over the media plane is invited, and the
// inviting client gets the prepared 200 (OK) response (final) upon the recipient's 200 (OK), or the recipient's
// refusal, with its warning.
void DataServer::media_invite_file_recipient(const User &user, const MediaInvite &invite, const MediaSession &leg,
                                             const std::string &level, const std::string &origin,
                                             const SipResponse &final_answer) {
  const auto originator = user.id, key = leg.key, recipient = invite.recipients.front();
  const auto offered = std::make_shared<FileOffer>(invite.file_offer);
  const auto alert_location = invite.alert_location;
  const bool alert = invite.alert;
  const auto alias = invite.called_aliases.contains(recipient) ? invite.called_aliases.at(recipient) : std::string{};
  const auto prepared = std::make_shared<SipResponse>(final_answer);
  pending_.push_back(
      [this, originator, recipient, key, level, offered, alert_location, alert, alias, origin, prepared] {
        const auto dialog = media_deliver(originator, recipient, {}, {}, {}, key, level, offered.get(), alert_location,
                                          alert, alias, false, [this, origin, prepared](const SipResponse &response) {
                                            pending_.push_back([this, origin, prepared, response] {
                                              media_file_answered(origin, *prepared, response);
                                            });
                                          });
        if (dialog.empty()) {
          SipResponse unreachable;
          unreachable.status_code = 480;
          media_file_answered(origin, *prepared, unreachable);
        }
      });
}

//------------------------------------------------------------------------------
// TS 24.282 clause 10.2.5.4.4: the invited client's final response completes the inviting client's INVITE.
void DataServer::media_file_answered(const std::string &origin, const SipResponse &prepared,
                                     const SipResponse &response) {
  const auto leg = media_session(origin);
  if (!leg) return; // the inviting client gave up
  leg->awaiting_answer = false;
  if (response.status_code >= 200 && response.status_code < 300) {
    // TS 24.282 clause 6.3.7.1.23 step 8): the Warning header fields of the invited client's response.
    auto final_answer = prepared;
    for (const auto &header : response.headers)
      if (header.name == "Warning") final_answer.headers.push_back(header);
    answer_origin(origin, final_answer);
    if (auto after = std::exchange(leg->after_answer, {})) after();
    return;
  }
  SipResponse refusal;
  refusal.status_code = response.status_code;
  refusal.reason = response.reason;
  if (const auto warning = get_header(response.headers, "Warning"); !warning.empty())
    refusal.headers.push_back({"Warning", std::string(warning)});
  media_.erase(origin);
  answer_origin(origin, refusal);
}

//------------------------------------------------------------------------------
// Helper: the final response to the inviting client: to its INVITE, or, over a pre-established session, to its REFER
// (TS 24.282 clause 24.3.2.2.1, 2xx step 3 and the 4xx, 5xx and 6xx responses).
void DataServer::answer_origin(const std::string &origin, const SipResponse &response) {
  const auto pre = pre_sessions_.find(origin);
  if (pre == pre_sessions_.end()) return sip_.answer(origin, response);
  if (auto answered = std::exchange(pre->second->answered, {})) answered(response);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3.3, 9.2.4.3.3 and 10.2.5.3.3: the 200 (OK) response to the originating client, with
// the priority it is carried at (clauses 6.2.8.3.3 and 6.3.7.1.4), a correction by SIP INFO (clause 9.2.4.4.4
// step 3) and the in-progress state for the affiliated members that are not participating (clause 6.3.7.1.2).
void DataServer::media_invite_answer(const SipMessage &request, const User &user, const mcdata::Info &info,
                                     const MediaInvite &invite, MediaSession &leg, const std::string &level,
                                     SipResponse &response) {
  const bool corrected = invite.corrected, alert_refused = invite.alert_refused;
  const auto &group = invite.group;
  response.status_code = 200;
  response.local_sdp = leg.sdp;
  mcdata::Info answered;
  answered.request_type = info.request_type;
  answered.calling_user = user.id;
  if (invite.adhoc) answered.calling_group = group; // TS 24.282 clause 24.4.2.2: the ad hoc group identity
  // TS 24.282 clause 24.4.2.2, on the 200 (OK), 1) a) ii): "if end-to-end security requested for the data
  // communication, the <anyExt> element with the <preconfigured-group-id> element".
  if (invite.adhoc) answered.preconfigured_group = invite.security_group;
  if (leg.emergency) answered.emergency = true;
  if (leg.imminent) answered.imminent_peril = true;
  if (corrected) answered.imminent_peril = false; // TS 24.282 clause 6.3.7.1.10
  if (invite.alert)
    answered.alert = true; // TS 24.282 clause 6.3.7.1.3
  else if (alert_refused)
    answered.alert = false;
  response.parts = {{mcdata::info_mime, mcdata::info_xml(answered)}};
  response.headers = {{"P-Asserted-Service", invite.file_request ? mcdata::fd_icsi : mcdata::sds_icsi}};

  // TS 24.282 clauses 6.2.8.3.3 and 6.3.7.1.4: the priority the communication is carried at. An
  // ordinary communication carries no Resource-Priority header field at all.
  if (level != "normal")
    for (const auto &header : media_priority_headers(level.c_str())) response.headers.push_back(header);
  // Within a pre-established session the corrected indications go in the re-INVITE "establish-success" itself (TS 24.282
  // clause 6.2.8.1.16 2) b): <imminentperil-ind> "false" with <emergency-ind> "true"; <alert-ind> "false" for a refused
  // alert): the participating function of clause 9.2.5.2.2.1 (2xx step 3) relays the correction to the client in a
  // re-INVITE of the session, which the collocated functions send at once, without the SIP INFO between them.
  if ((corrected || alert_refused) && !pre_sessions_.contains(request.dialog_id)) {
    // TS 24.282 clause 9.2.4.4.4 step 3 and clause 10.2.5.4.3: the correction follows in a SIP INFO request.
    response.headers.push_back({"Warning", warning_value("149 SIP INFO request pending")});
    const auto imminent = corrected ? std::optional<bool>(false) : std::nullopt;
    const auto alert = alert_refused ? std::optional<bool>(false) : std::nullopt;
    if (leg.correcting || leg.awaiting_answer) // the SIP INFO follows the 200 (OK)
      leg.after_answer = [this, dialog = leg.dialog, imminent, alert] {
        if (const auto held = media_session(dialog)) send_priority_info(*held, imminent, true, alert);
      };
    else
      send_priority_info(leg, imminent, true, alert);
  }

  // TS 24.282 clause 6.3.7.1.2: the affiliated members that are not participating are told.
  if (invite.group_request && (leg.emergency || leg.imminent))
    notify_in_progress_state(group, user.id, invite.recipients, leg.emergency, leg.imminent, invite.alert_location,
                             invite.alert ? std::optional<bool>(true) : std::nullopt);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 12.2: the record of a file transfer over the media plane, to which its disposition
// notifications are correlated; it is kept only long enough for them to arrive.
void DataServer::media_invite_transfer(const User &user, const MediaInvite &invite) {
  // TS 24.282 clause 12.2: the disposition notifications of this transfer are correlated with it,
  // and it is kept only long enough for them to arrive.
  FileTransfer transfer;
  transfer.originator = user.id;
  transfer.group = invite.group;
  transfer.conversation = mcdata::uuid_text(invite.file_signalling.conversation);
  transfer.application_id = invite.file_signalling.application_id;
  transfer.extended_application_id = invite.file_signalling.extended_application_id;
  for (const auto &recipient : invite.recipients) transfer.recipients.insert(recipient);
  transfer.expires = monotonic_ms() + cfg_.at("mcdata").value("media", Json::object()).value("session_ms", 60000u) * 4;
  transfer.media_plane = true;
  transfer.signalling = mcdata::encode(invite.file_signalling);
  transfers_[mcdata::uuid_text(invite.file_signalling.message)] = transfer;
}

} // namespace mcx
