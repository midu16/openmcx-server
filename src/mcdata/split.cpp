//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Separate participating and controlling MCData functions (TS 23.282 clause 6.4.3.1.2): the affiliations of the
// served users published to the server owning the groups (TS 24.282 clauses 8.3.2.6 and 8.3.3.3, the shared peer
// registration part), the requests of the served users passed on to the controlling function with this server's PSI
// asserted and the user in <mcdata-calling-user-id> (clauses 9.2.2.3.1, 9.2.3.3.3, 10.2.4.3.1, 10.2.5.3.3, 12.2.2.1,
// 16.2.2.1, 20.3.1), and those of the controlling function delivered to the served users (clauses 9.2.2.3.2,
// 9.2.3.3.4, 10.2.4.3.2, 10.2.5.3.4, 20.3.2). The controlling function sends to the PSI of the terminating
// participating function serving the user (clause 9.2.2.4.1.1 step 6), which it learns from the user's affiliations
// and requests (how is out of the scope of TS 24.282, NOTE 4 there). The message store copies are kept by each user's
// participating function (clause 21.3.1); those of the communications over the media plane, whose MSRP media go to the
// controlling function, are handed over by it (message_store.cpp). Member functions of DataServer, declared in
// data_server.hpp.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 23.282 V19.10.0 (Rel-19), TS 24.229 V19.7.0 (Rel-19), RFC 3261,
// RFC 3903.

#include "data_server.hpp"

namespace mcx {

namespace {
//------------------------------------------------------------------------------
// Helper: the header fields of a request a participating function passes on: the contact preferences (TS 24.282
// clause 6.3.2.1 step 1, RFC 3841), the priority and the release reason; the SIP engine adds its own Contact, route
// and session timer header fields. The Contact of an MCData session identity (isfocus) is kept.
std::vector<SipHeader> passed_on_headers(const std::vector<SipHeader> &headers) {
  static const std::set<std::string> names{"accept-contact",    "a",      "reject-contact", "j",
                                           "resource-priority", "reason", "referred-by",    "answer-mode",
                                           "priv-answer-mode"};
  std::vector<SipHeader> result;
  for (const auto &header : headers) {
    auto name = header.name;
    for (auto &character : name) character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    if (names.contains(name) || (name == "contact" && header.value.find("isfocus") != std::string::npos))
      result.push_back(header);
  }
  return result;
}

//------------------------------------------------------------------------------
// Helper: the ICSI a request's Accept-Contact asks for (TS 24.282 clauses 9.2.2.3.1 step 13, 10.2.4.3.1 and annex
// C.2): the FD or SDS subservice, IP connectivity, else MCData itself (an emergency alert, clause 16.2.2.1).
std::string requested_icsi(const std::vector<SipHeader> &headers) {
  for (const auto *icsi : {mcdata::fd_icsi, mcdata::sds_icsi, mcdata::ipconn_icsi})
    for (const auto &header : headers)
      if (header.value.find(url_encode(icsi)) != std::string::npos) return icsi;
  return mcdata::icsi;
}

} // namespace

//------------------------------------------------------------------------------
// Helper: the configured peer a request came from (directly, not through the SIP core), or empty.
std::string DataServer::peer_of(const SipMessage &request) const {
  if (peers_.empty() || request.source_address == core_address_) return {};
  return peer_at(peers_, request.source_address);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 6.3.2.2 steps 1 and 3, 8.3.2.6 step 6 and 9.2.2.4.1.1 step 7: a request to a peer asserts this
// server's PSI and goes to the peer directly (a loose Route, RFC 3261 section 8.1.2).
std::vector<SipHeader> DataServer::towards_peer(const std::string &peer, std::vector<SipHeader> headers) const {
  std::erase_if(headers, [](const SipHeader &header) { return header.name == "P-Asserted-Identity"; });
  headers.push_back({"P-Asserted-Identity", "<" + service_uri_ + ">"});
  return peer_route(peers_, peer, std::move(headers));
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.2.4.1.1 step 6 (clauses 9.2.3.4.3, 10.2.4.4.1, 10.2.5.4.4, 20.4.1 likewise): the Request-URI of
// a request to a user: its public user identity, or for a user served by a peer the PSI of that terminating
// participating function, the user named in <mcdata-request-uri>.
std::string DataServer::request_target(const User &user) const {
  return user.peer.empty() ? user.sip : peers_.at(user.peer).service_uri;
}

//------------------------------------------------------------------------------
// Helper: the header fields of a request to a user (request_target): towards a peer, its route and this server's PSI.
std::vector<SipHeader> DataServer::request_headers(const User &user, std::vector<SipHeader> headers) const {
  return user.peer.empty() ? headers : towards_peer(user.peer, std::move(headers));
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 8.3.3.3 step 11 and 9.2.2.4.2 (the MCData ID from <mcdata-calling-user-id>): the entry of a user
// served by a peer, keyed by its MCData ID (also its "public user identity" here: the requests to it go to the peer,
// request_target), with no end of its own. A user moving from another peer loses its media plane communications.
DataServer::User &DataServer::peer_served(const std::string &id, const std::string &peer, const std::string &client) {
  auto *user = by_id(id);
  if (!user) {
    user = &users_[id];
    user->id = user->sip = id;
  }
  if (!user->peer.empty() && user->peer != peer) {
    std::vector<std::string> legs;
    for (const auto &[dialog, leg] : media_)
      if (leg->owner == id) legs.push_back(dialog);
    for (const auto &dialog : legs) pending_.push_back([this, dialog] { end_media_leg(dialog); });
  }
  user->peer = peer;
  if (!client.empty()) user->client = client;
  user->expires = std::time(nullptr) + static_cast<std::time_t>(max_expires_s);
  return *user;
}

//------------------------------------------------------------------------------
// Helper: a user as peer registration sees it.
PeerUser DataServer::peer_user(const User &user) const {
  return PeerUser{user.id, user.client, user.peer, user.expires, user.groups};
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.6: the affiliation changes of every served user since the last publication, one PUBLISH per
// user and group to the server owning the group (PeerRegistration keeps what was published).
void DataServer::publish_affiliations() {
  if (peers_.empty()) return;
  for (const auto &[sip, user] : users_)
    if (user.peer.empty()) peer_registration_.publish(peer_user(user));
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.6 (a de-affiliation request): a served user whose binding ends leaves every group it was
// published as affiliated to.
void DataServer::withdraw_affiliations(const User &user) {
  if (!peers_.empty() && user.peer.empty()) peer_registration_.publish(peer_user(user), true);
}

//------------------------------------------------------------------------------
// A request from a peer MCData server: a peer registration (TS 24.282 clause 8.3.3.3), a functional alias status
// change or subscription of a serving server (clauses 22.2.2.3.3 and 22.2.2.3.4), a request about the affiliation
// of another user forwarded by its server (clauses 8.3.2.3, 8.3.2.4, 8.3.2.8 to 8.3.2.10), a copy for the message store
// of a user served here (clause 21.3.1, peer_store_copy), an initial MESSAGE or INVITE
// for a user served here (the terminating participating function) or of a user the peer serves (the controlling
// function), or a request within a dialog (dispatch).
SipResponse DataServer::peer_request(const SipMessage &request, const std::string &peer) {
  const bool presence = get_header(request.headers, "Event") == "presence";
  const auto *peer_info = request.method == "MESSAGE" || presence ? part(request, mcdata::info_mime) : nullptr;
  const auto named = peer_info ? mcdata::parse_info(peer_info->body) : mcdata::Info{};
  // TS 24.282 clauses 17.2.2B, 17.2.3.3 and 17.2.4.2: a location configuration, a location request or a report from
  // another participating function (not the location of an alert).
  if (request.method == "MESSAGE" && !named.alert && !named.adhoc_alert)
    if (auto handled = location_.from_peer(request, peer)) return *handled;
  // TS 24.282 clauses 23.2.2.4, 23.2.2.5, 23.3.2.4 and 23.3.2.5: the controlling function's notice of a regroup.
  if (request.method == "MESSAGE" && participating_only())
    if (const auto *regroup = part(request, features::regroup_mime)) return peer_regroup_notice(request, peer, *regroup);
  // TS 24.282 clauses 8.3.3.9 and 25.4.1: a subscription to group dynamic data or to a group session's conference events
  // that a participating function passed on.
  if (request.method == "SUBSCRIBE")
    if (auto handled = peer_group_subscribe(request, peer)) return *handled;
  // TS 24.282 clause 22.2.2.2.3 step 3): the per-user functional alias status change of a user served here, forwarded by
  // another server: that user is <mcdata-calling-user-id>.
  if (auto *served = named.calling_user.empty() ? nullptr : by_id(named.calling_user); served && served->peer.empty()) {
    if (request.method == "PUBLISH" && presence)
      for (const auto &body : request.parts)
        if (body.content_type == "application/pidf+xml" && is_functional_alias_pidf(body.body))
          return functional_alias_publish(request, *served, body);
  }
  // TS 24.282 clause 22.2.2.2.4 step 3): a subscription to the functional alias status of a user served here, that another
  // server passed on for the user in <mcdata-calling-user-id> (clause 22.2.2.2.9); or a SUBSCRIBE in its dialog.
  if (request.method == "SUBSCRIBE" && presence) {
    if (const auto held = alias_subscriptions_.find(request.dialog_id); held != alias_subscriptions_.end())
      return alias_status_subscribe(request, std::string(held->second.subscriber), peer);
    if (named.request_type == alias_status_request && !named.calling_user.empty())
      return alias_status_subscribe(request, named.calling_user, peer);
  }
  if (request.method == "PUBLISH" && presence) {
    // TS 24.282 clause 22.2.2.3.3: a serving server's functional alias status change of one user for one alias.
    if (std::any_of(request.parts.begin(), request.parts.end(), [](const BodyPart &body) {
          return body.content_type == "application/pidf+xml" && is_functional_alias_pidf(body.body);
        }))
      return owned_alias_publish(request, peer);
    // TS 24.282 clause 8.3.3.3: a group affiliation status change from a participating function (clause 8.3.2.6: the
    // PIDF indicating per-group affiliation information of the user in <mcdata-calling-user-id>); otherwise another
    // user's PUBLISH of mandatory mode that the originating participating function forwarded (clause 8.3.2.9 step
    // 3c), with per-user affiliation information: clause 8.3.2.3 at the terminating participating function, or
    // forwarded again.
    std::string calling;
    if (const auto *info_part = part(request, mcdata::info_mime))
      calling = mcdata::parse_info(info_part->body).calling_user;
    if (!calling.empty() && !per_group_affiliation(request, calling)) return peer_affiliation_publish(request, peer);
    return peer_registration_.receive(request, peer);
  }
  // TS 24.282 clause 22.2.2.3.4: a serving server's subscription to a user's status for an alias (told by its
  // per-user filter), or a SUBSCRIBE in its dialog.
  if (request.method == "SUBSCRIBE" && presence &&
      (peer_alias_subscriptions_.contains(request.dialog_id) ||
       std::any_of(request.parts.begin(), request.parts.end(),
                   [](const BodyPart &body) { return body.content_type == simple_filter_mime; })))
    return owned_alias_subscribe(request, peer);
  // TS 24.282 clauses 8.3.2.4 and 8.3.2.10: a subscription to the affiliation status of a user, forwarded by the
  // originating participating function, or a SUBSCRIBE in its dialog.
  if (request.method == "SUBSCRIBE" && presence) return peer_affiliation_subscribe(request, peer);
  const bool initial = request.method == "MESSAGE" ||
                       (request.method == "INVITE" && !media_session(request.dialog_id) &&
                        !ipcons_.contains(request.dialog_id) && !dialog_relays_.contains(request.dialog_id) &&
                        !pre_relays_.contains(request.dialog_id)); // clause 9.2.5.2.2.4: over a pre-established session
  if (!initial) return dispatch(request);
  // TS 24.282 clause 24.4.4.1.1: a rejoin names an MCData session identity of this function.
  const bool rejoin = request.method == "INVITE" && request.request_uri.starts_with(session_service_) &&
                      !session_key_of(request.request_uri).empty();
  if (request.request_uri != service_uri_ && !rejoin) return reject(404, "", {}, "from a peer");
  // TS 24.282 clause 8.3.2.8: an affiliation status change request in negotiated mode that another MCData server
  // forwarded, the originating MCData ID in <mcdata-calling-user-id> (step 2).
  if (request.method == "MESSAGE" && is_affiliation_command(request)) return negotiated_affiliation(request, peer);
  // TS 24.282 clause 21.3.1: the copy of a communication over the media plane the controlling function hands over for
  // a user served here (message_store.cpp).
  if (request.method == "MESSAGE")
    if (const auto *copy = part(request, store_copy_mime)) return peer_store_copy(request, peer, *copy);
  // A participating function only terminates; a controlling one only originates; a combined one with peers terminates
  // what names a user it serves in <mcdata-request-uri>.
  bool terminating = participating_only();
  if (role_ == "both")
    if (const auto *info_part = part(request, mcdata::info_mime)) {
      const auto *user = by_id(mcdata::parse_info(info_part->body).request_uri);
      terminating = user && user->peer.empty();
    }
  return terminating ? peer_terminating(request, peer) : peer_originating(request, peer);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.2.4.2, 9.2.3.4.3, 10.2.4.4.2, 10.2.5.4.3, 12.2.3 and 20.4.1 at the controlling function: a
// request a participating function passed on for a user it serves, named in <mcdata-calling-user-id> (clause 9.2.2.3.1
// step 12): handled as one of a served user, with that user's entry (peer_served).
SipResponse DataServer::peer_originating(const SipMessage &request, const std::string &peer) {
  if (participating_only()) return reject(403, "", {}, "from a peer");
  const auto *info_part = part(request, mcdata::info_mime);
  if (!info_part) return reject(403, "199 expected MIME bodies not in the request", {}, "from a peer");
  const auto info = mcdata::parse_info(info_part->body);
  if (info.calling_user.empty()) return reject(403, "", {}, "from a peer");
  if (const auto *user = by_id(info.calling_user); user && user->peer.empty())
    return reject(403, "", info.calling_user, "from a peer"); // a user served here does not come from a peer
  auto &user = peer_served(info.calling_user, peer, info.client_id);
  event("mcdata_peer_request", {{"user_id", user.id}, {"server", peer}, {"method", request.method}});
  return request.method == "INVITE" ? media_invite_from(request, user) : message_from(request, user);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.2.3.2, 9.2.3.3.4, 10.2.4.3.2, 10.2.5.3.4, 16.2.2.2 and 20.3.2 at the terminating participating
// function: a request of the controlling function for the served user in <mcdata-request-uri> (step 2: its binding;
// step 3: 404 without one), sent on to the user's client (clause 6.3.2.1) with its protection, and the client's final
// response passed back with its Warning header fields. An SDS or FD request is kept for the user's message store
// (clause 21.3.1), an SDS for re-delivery (clause 12.2.2.1 step 5, deliver).
// TS 24.282 12.2.2.2 p1 -22) to -26), +25), +26), p2: the disposition notification to the served user.
SipResponse DataServer::peer_terminating(const SipMessage &request, const std::string &peer) {
  const auto *info_part = part(request, mcdata::info_mime);
  if (!info_part) return reject(403, "199 expected MIME bodies not in the request", {}, "from a peer");
  auto info = mcdata::parse_info(info_part->body);
  auto *target = by_id(info.request_uri);
  // TS 24.282 16.2.2.3 p1 2), 3); TS 24.282 16.2A.2.2 p2 2), 3); TS 24.282 16.2A.2.3 p1 2), 3); TS 24.282 16.2A.2.6
  // p1 2), 3); TS 24.282 24.3.2.1.2 p1 3), 4): the binding of the user named in <mcdata-request-uri>, else 404.
  if (!target || !target->peer.empty()) return reject(404, "", info.request_uri, "from a peer");
  if (request.method == "INVITE") return relay_invite_to_client(request, peer, *target);
  std::vector<BodyPart> binary, location;
  for (const auto &body : request.parts)
    if (body.content_type == mcdata::location_mime)
      location.push_back(body);
    else if (body.content_type != mcdata::info_mime && body.content_type != signed_mime)
      binary.push_back(body);
  const auto icsi = requested_icsi(request.headers);
  if (icsi == mcdata::icsi) {
    // TS 24.282 clause 16.2.2.2: an emergency alert or its receipt (clause 6.3.7.1.2 or 6.3.7.1.5).
    // TS 24.282 16.2.2.3 p1 4)c); TS 24.282 16.2A.2.2 p2 4); TS 24.282 16.2A.2.3 p1 4)c); TS 24.282 16.2A.2.6 p1 4),
    // 5), 6), p2: the receipts, the ad hoc group emergency alert and its modification response, the mcdata-info
    // unchanged.
    // The controlling function counts the 2xx of the clients (clause 16.2A.3.3): the client's answer is passed back.
    alert_message(*target, info, location.empty() ? std::string{} : location.front().body,
                  [this, id = request.transaction_id](const SipResponse &answer) {
                    SipResponse passed;
                    passed.status_code = answer.status_code;
                    passed.reason = answer.reason;
                    for (const auto &header : answer.headers)
                      if (header.name == "Warning") passed.headers.push_back(header);
                    pending_.push_back([this, id, passed] { sip_.respond(id, passed); });
                  });
    SipResponse deferred;
    deferred.status_code = 100;
    deferred.deferred = true;
    return deferred;
  }
  const auto signalling = std::find_if(binary.begin(), binary.end(), [](const BodyPart &body) {
    return body.content_type == mcdata::signalling_mime && !body.body.empty();
  });
  const auto type = signalling == binary.end() ? mcdata::MessageType{} : mcdata::message_type(signalling->body);
  const bool file = icsi == mcdata::fd_icsi;
  const char *what = type == mcdata::MessageType::SdsSignalling  ? "sds"
                     : type == mcdata::MessageType::FdSignalling ? "fd"
                     : file                                      ? "fd-relayed"
                                                                 : "relayed";
  // Clause 9.2.2.4.1.1 step 5c was applied by the controlling function: the <used-priority> stays (deliver sets it
  // from the requested one).
  if (!info.user_requested_priority) info.user_requested_priority = info.used_priority;
  const auto reason = reason_text(std::string(get_header(request.headers, "Reason")));
  deliver(*target, info, binary, what, reason, [this, id = request.transaction_id](const SipResponse &answer) {
    SipResponse passed;
    passed.status_code = answer.status_code;
    passed.reason = answer.reason;
    for (const auto &header : answer.headers)
      if (header.name == "Warning") passed.headers.push_back(header);
    pending_.push_back([this, id, passed] { sip_.respond(id, passed); });
  });
  if (type == mcdata::MessageType::SdsSignalling || type == mcdata::MessageType::FdSignalling) {
    std::string message_id, conversation_id, file_url;
    if (type == mcdata::MessageType::SdsSignalling) {
      const auto sds = mcdata::decode_sds_signalling(signalling->body);
      message_id = mcdata::uuid_text(sds.message);
      conversation_id = mcdata::uuid_text(sds.conversation);
    } else {
      const auto fd = mcdata::decode_fd_signalling(signalling->body);
      message_id = mcdata::uuid_text(fd.message);
      conversation_id = mcdata::uuid_text(fd.conversation);
      file_url = fd.file_url;
    }
    store_communication(info.calling_user, {target->id}, info, binary, message_id, conversation_id, file_url,
                        Copies::incoming);
  }
  event("mcdata_relayed_to_client", {{"user_id", target->id}, {"server", peer}, {"request", what}});
  SipResponse response;
  response.status_code = 100;
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 9.2.2.3.1 steps 11, 12 and 12A (clauses 9.2.3.3.3, 10.2.4.3.1, 10.2.5.3.3, 12.2.2.1 and 20.3.1
// likewise): the bodies of a served user's request as passed on: all of them, the mcdata-info with the user's MCData ID
// in <mcdata-calling-user-id> and its functional alias only while the user has it activated. A signature of the
// client no longer covers the changed body and is left out (TS 24.282 clause 6.5.3: the bodies to the peer are signed
// as the protection between the servers asks); the SDP goes separately.
std::vector<BodyPart> DataServer::relayed_parts(const SipMessage &request, const User &user) {
  std::vector<BodyPart> parts;
  bool named = false;
  // TS 24.282 clause 17.2.5: no location configuration or request is passed on, only a report.
  for (const auto &body : location_.without_requests(request.parts)) {
    if (body.content_type == signed_mime || body.content_type.starts_with("application/sdp")) continue;
    if (body.content_type != mcdata::info_mime) {
      parts.push_back(body);
      continue;
    }
    auto info = mcdata::parse_info(body.body);
    info.calling_user = user.id;
    if (!info.functional_alias.empty() && !alias_active(info.functional_alias, user.id)) info.functional_alias.clear();
    parts.push_back({body.content_type, mcdata::info_xml(info)});
    named = true;
  }
  // A request without an MCData-Info (clause 11.3.2.1) names its user all the same.
  if (!named) {
    mcdata::Info info;
    info.calling_user = user.id;
    parts.insert(parts.begin(), {std::string(mcdata::info_mime), mcdata::info_xml(info)});
  }
  return parts;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.2.3.1 (the responses), 10.2.4.3.1 and 12.2.2.1: the controlling function's final response
// to the served user's client: its status, its Warning header fields and its mcdata-info (the ad hoc group of a 202,
// a redirection's target), protected as any XML to the client.
SipResponse DataServer::relayed_answer(const SipResponse &response) {
  SipResponse answer;
  answer.status_code = response.status_code;
  answer.reason = response.reason;
  for (const auto &header : response.headers)
    if (header.name == "Warning" || (response.status_code / 100 == 3 && header.name == "Contact"))
      answer.headers.push_back(header);
  if (response.content_type == mcdata::info_mime && !response.body.empty()) {
    answer.content_type = response.content_type;
    answer.body = response.body;
  }
  return answer;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.2.3.1 steps 9 to 15 (one-to-one, group and ad hoc group SDS), 10.2.4.3.1 (FD over HTTP),
// 12.2.2.1 steps 7 to 12 (disposition notifications) and 16.2.2.1 (emergency alerts) at the originating participating
// function: the request of the served user, once its own checks are done, to the controlling function: the
// Request-URI its PSI, the bodies with the user's MCData ID (relayed_parts), the subservice's ICSI in
// P-Asserted-Service (step 13) and this server's PSI asserted (step 14). The final response goes back to the client;
// an SDS or FD the controlling function accepted is kept for the user's message store (clause 21.3.1).
// TS 24.282 6.3.2.2 p2 2): the FD ICSI in P-Asserted-Service.
std::optional<SipResponse> DataServer::relay_message(const SipMessage &request, const User &user,
                                                     const mcdata::Info &info, mcdata::MessageType type,
                                                     const std::set<std::string> &tried) {
  if (!participating_only()) return std::nullopt;
  // TS 24.282 clause 10.2.4.3.1 step 4): <mcdata-controller-psi> of an FD request names the controlling function.
  auto controller = type == mcdata::MessageType::FdSignalling ? controller_of(info.controller_psi)
                                                              : controller_for(info.request_uri);
  if (controller.empty())
    return reject(404, "142 unable to determine the controlling function", user.id, "relay");
  if (tried.contains(controller)) // the next controlling server for a regroup
    for (const auto &[name, peer] : peers_)
      if (peer.controlling && !tried.contains(name)) controller = name;
  std::vector<BodyPart> parts;
  try {
    parts = relayed_parts(request, user);
  } catch (const std::exception &) {
    return reject(403, "199 expected MIME bodies not in the request", user.id, "relay");
  }
  auto headers = passed_on_headers(request.headers);
  const auto icsi = requested_icsi(headers);
  headers.push_back({"P-Asserted-Service", icsi});
  const auto [content_type, body] = message_body(parts, "mcdata-" + random_id());
  const auto copy = request;
  sip_.request(
      "MESSAGE", peers_.at(controller).service_uri, content_type, body, towards_peer(controller, std::move(headers)),
      [this, controller, tried, id = user.id, sip = user.sip, transaction = request.transaction_id, copy, info,
       type](const SipResponse &response) {
        if (response.status_code < 200) return;
        pending_.push_back([this, controller, tried, id, sip, transaction, copy, info, type, response] {
          const auto found = users_.find(sip);
          // TS 24.282 clauses 23.2.2.2 and 23.3.2.2, last steps: a regroup the controlling function cannot manage (480)
          // goes to another one.
          const auto *regroup_part = part(copy, features::regroup_mime);
          const auto regroup = regroup_part ? parse_regroup(regroup_part->body, mcdata_service) : Regroup{};
          if (response.status_code == 480 && regroup.action == "create" && found != users_.end()) {
            auto again = tried;
            again.insert(controller);
            for (const auto &[name, other] : peers_)
              if (other.controlling && !again.contains(name)) {
                (void)relay_message(copy, found->second, info, type, again);
                return;
              }
          }
          if (response.status_code / 100 == 2 && regroup.action == "create")
            regroup_controllers_[regroup.regroup_uri] = controller;
          if (response.status_code / 100 == 2 && regroup.action == "remove")
            regroup_controllers_.erase(regroup.regroup_uri);
          auto answer = found != users_.end() ? relayed_answer(response) : SipResponse{};
          if (found == users_.end()) answer.status_code = response.status_code;
          if (found != users_.end() && !answer.body.empty()) {
            try {
              require_csk_in_use(sip, {{answer.content_type, answer.body}});
              answer.body = encrypt_xml(xml_key(sip), {{answer.content_type, answer.body}}).front().body;
            } catch (const std::exception &error) {
              csk_expired_not_sent(id, "answer", error);
              answer.body.clear();
              answer.content_type.clear();
            }
          }
          sip_.respond(transaction, answer);
          event("mcdata_relay_answered", {{"user_id", id}, {"server", controller}, {"status", response.status_code}});
          // TS 24.282 clauses 8.3.2.13 and 8.3.2.14.
          if (info.alert == true && !info.adhoc_alert) end_alert_affiliation(id, info.request_uri, response.status_code / 100 == 2);
          if (response.status_code / 100 == 2 && found != users_.end() &&
              (type == mcdata::MessageType::SdsSignalling || type == mcdata::MessageType::FdSignalling))
            store_relayed(copy, found->second, info);
        });
      });
  event("mcdata_relayed_to_controller",
        {{"user_id", user.id}, {"server", controller}, {"request", info.request_type}, {"icsi", icsi}});
  SipResponse response;
  response.status_code = 100;
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// Helper: the controlling server of a group: the one managing the regroup, else the configured one.
std::string DataServer::controller_for(const std::string &group) const {
  const auto regroup = regroup_controllers_.find(group);
  return regroup != regroup_controllers_.end() && peers_.contains(regroup->second) ? regroup->second : controller_;
}

//------------------------------------------------------------------------------
// Helper: the controlling server with the public service identity, the configured one without a PSI, empty for one that is
// no controlling server of this system.
std::string DataServer::controller_of(const std::string &psi) const {
  if (psi.empty()) return controller_;
  for (const auto &[name, peer] : peers_)
    if (peer.controlling && peer.service_uri == psi) return name;
  return {};
}

//------------------------------------------------------------------------------
// TS 24.282 clause 21.3.1 at the originating participating function: the user's own copy of an SDS or FD request the
// controlling function accepted (the one-to-one partner from its resource list).
void DataServer::store_relayed(const SipMessage &request, const User &user, const mcdata::Info &info) {
  std::vector<BodyPart> binary;
  std::string message_id, conversation_id, file_url;
  for (const auto &body : request.parts) {
    if (body.content_type == mcdata::payload_mime) binary.push_back(body);
    if (body.content_type != mcdata::signalling_mime || body.body.empty()) continue;
    binary.push_back(body);
    try {
      if (mcdata::message_type(body.body) == mcdata::MessageType::SdsSignalling) {
        const auto sds = mcdata::decode_sds_signalling(body.body);
        message_id = mcdata::uuid_text(sds.message);
        conversation_id = mcdata::uuid_text(sds.conversation);
      } else {
        const auto fd = mcdata::decode_fd_signalling(body.body);
        message_id = mcdata::uuid_text(fd.message);
        conversation_id = mcdata::uuid_text(fd.conversation);
        file_url = fd.file_url;
      }
    } catch (const std::exception &) {
      return;
    }
  }
  std::vector<std::string> to;
  if (const auto *resources = part(request, resource_lists_mime)) try {
      to.push_back(parse_private_call_target(resources->body));
    } catch (const std::exception &) {
      // A list of several (ad hoc group) names no one partner.
    }
  auto stored = info;
  if (stored.calling_group.empty() && info.request_type == "group-sds") stored.calling_group = info.request_uri;
  if (stored.calling_group.empty() && info.request_type == "group-fd") stored.calling_group = info.request_uri;
  store_communication(user.id, to, stored, binary, message_id, conversation_id, file_url, Copies::outgoing);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3.3, 9.2.4.3.3, 10.2.5.3.3 and 20.3.1 at the originating participating function: the
// served user's INVITE to the controlling function, its SDP offer with this function's MSRP media in the path (clause
// 9.2.3.3.1; relay_media_offer; the tunnel of IP connectivity goes to the controlling function), the bodies as
// relayed_parts gives them, this server's PSI asserted. The answer is passed back (relay_answer); within the two
// dialogs every request goes on to the other (relay_in_dialog, relay_ended).
// TS 24.282 9.2.4.3.1 p1 1), 2): the SDP offer passed on as received, its "a=key-mgmt" with it.
SipResponse DataServer::relay_invite(const SipMessage &request, const User &user, const mcdata::Info &info) {
  auto sdp = sdp_text(request.parts, request.content_type, request.body);
  if (sdp.empty()) return reject(403, "199 expected MIME bodies not in the request", user.id, "relay");
  std::vector<BodyPart> parts;
  try {
    parts = relayed_parts(request, user);
  } catch (const std::exception &) {
    return reject(403, "199 expected MIME bodies not in the request", user.id, "relay");
  }
  auto headers = passed_on_headers(request.headers);
  std::erase_if(headers, [](const SipHeader &header) { return header.name == "Contact"; });
  headers.push_back({"P-Asserted-Service", requested_icsi(headers)});
  // TS 24.282 clause 6.3.7.1.12 (RFC 3262 section 3): the client's support of reliable provisional responses goes on,
  // for the controlling function's Resource-Priority correction (relay_early_answer).
  if (supports_reliable_provisional(request.headers)) headers.push_back({"Supported", "100rel"});
  auto relay = std::make_shared<DialogRelay>();
  const auto controller = controller_for(info.request_uri);
  relay->client_dialog = request.dialog_id;
  relay->peer = controller;
  relay->user = user.id;
  relay->request_type = info.request_type;
  relay_level(*relay, info);
  try {
    sdp = relay_media_offer(relay, sdp, true);
  } catch (const std::exception &error) {
    event("mcdata_media_sdp_rejected", {{"user_id", user.id}, {"reason", error.what()}});
    return reject(488, "", user.id, "relay");
  }
  // TS 24.282 clause 24.3.4.1.1 (24.3.2.1.1 step 9): the Request-URI of a rejoin is the MCData session identity received.
  const auto request_uri = session_key_of(request.request_uri).empty() ? peers_.at(controller).service_uri
                                                                       : request.request_uri;
  relay->peer_dialog = sip_.invite_sdp(
      request_uri, sdp, parts,
      [this, weak = std::weak_ptr<DialogRelay>(relay)](const SipResponse &answer) {
        pending_.push_back([this, weak, answer] {
          if (const auto held = weak.lock()) relay_answer(held, answer, false);
        });
      },
      towards_peer(controller, std::move(headers)));
  relay->sent_dialog = relay->peer_dialog;
  // Clause 13.2.2.2.3: the BYE of either side is answered once the other side has answered it (relay_bye).
  sip_.answer_bye_later(relay->peer_dialog);
  pending_.push_back([this, dialog = relay->client_dialog] { sip_.answer_bye_later(dialog); });
  dialog_relays_[relay->client_dialog] = relay;
  dialog_relays_[relay->peer_dialog] = relay;
  event("mcdata_media_relayed",
        {{"user_id", user.id}, {"server", controller}, {"direction", "originating"}, {"request", info.request_type}});
  SipResponse response;
  response.status_code = 100;
  response.reason = "Trying";
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3.4, 9.2.4.3.4, 10.2.5.3.4 and 20.3.2 at the terminating participating function: the
// controlling function's INVITE to the served user's client (its public user identity), the SDP offer with this
// function's MSRP media in the path (relay_media_offer), the MCData session identity in Contact unchanged, the bodies
// protected for the client. The dialog with the peer is
// routed to it directly (peer_route).
SipResponse DataServer::relay_invite_to_client(const SipMessage &request, const std::string &peer, const User &target) {
  // Step 2): only a controlling function is a focus.
  if (get_header(request.headers, "Contact").find("isfocus") == std::string_view::npos)
    return reject(403, "104 isfocus not assigned", target.id, "relay");
  mcdata::Info info;
  if (const auto *body = part(request, mcdata::info_mime)) info = mcdata::parse_info(body->body);
  // Clause 24.3.2.1.2 step 5): ad hoc group data communications only with <allow-adhoc-group-data-comn-participation>.
  if (info.request_type.starts_with("adhoc-group-")) {
    std::vector<const User *> allowed;
    std::vector<std::string> excluded;
    adhoc_participation_filter({target.id}, allowed, excluded);
    if (!excluded.empty())
      return reject(403, "188 user is not allowed to participate in adhoc group data communication", target.id, "relay");
  }
  auto sdp = sdp_text(request.parts, request.content_type, request.body);
  if (sdp.empty()) return reject(488, "", target.id, "relay");
  std::vector<BodyPart> parts;
  for (const auto &body : request.parts)
    if (body.content_type != signed_mime && !body.content_type.starts_with("application/sdp")) parts.push_back(body);
  try {
    parts = seal_for(target.sip, std::move(parts));
  } catch (const CskExpired &error) {
    csk_expired_not_sent(target.id, "invite", error);
    return reject(480, "", target.id, "relay");
  }
  auto headers = passed_on_headers(request.headers);
  if (const auto service = get_header(request.headers, "P-Asserted-Service"); !service.empty())
    headers.push_back({"P-Asserted-Service", std::string(service)});
  auto relay = std::make_shared<DialogRelay>();
  relay->peer_dialog = request.dialog_id;
  relay->peer = peer;
  relay->user = target.id;
  relay->info = info;
  relay->request_type = info.request_type;
  relay_level(*relay, info);
  try {
    sdp = relay_media_offer(relay, sdp, false);
  } catch (const std::exception &error) {
    event("mcdata_media_sdp_rejected", {{"user_id", target.id}, {"reason", error.what()}});
    return reject(488, "", target.id, "relay");
  }
  if (info.request_type.find("-fd") != std::string::npos)
    if (const auto *signalling = part(request, mcdata::signalling_mime)) relay->signalling = signalling->body;
  // TS 24.282 24.3.2.1.2 p1 8), 9), 10), 11)a), 11)b), 11)c), 11)d), 11)e), 11)f), 11)g), p1+2 10), 11), 13), 14): the
  // INVITE to the client's public user identity: the bodies, the SDP offer and the Contact received (session identity,
  // tags, isfocus: passed_on_headers), the session timer header fields of the SIP engine.
  relay->client_dialog = sip_.invite_sdp(
      target.sip, sdp, parts,
      [this, weak = std::weak_ptr<DialogRelay>(relay), user = relay->user, originator = info.calling_user,
       group = info.calling_group, signalling = relay->signalling](const SipResponse &answer) {
        pending_.push_back([this, weak, answer, user, originator, group, signalling] {
          if (const auto held = weak.lock(); held && !held->ended)
            relay_answer(held, answer, true);
          else if (answer.status_code >= 200 && !signalling.empty())
            // Cancelled by the controlling function before the client answered: its final response (487) is notified as
            // any other (clause 10.2.5.3.4, "4xx" step 4)).
            participant_fd_notification(user, originator, group, signalling, file_answer_type(answer));
        });
      },
      headers);
  relay->sent_dialog = relay->client_dialog;
  sip_.answer_bye_later(relay->client_dialog); // as in relay_invite
  pending_.push_back([this, dialog = relay->peer_dialog] { sip_.answer_bye_later(dialog); });
  dialog_relays_[relay->client_dialog] = relay;
  dialog_relays_[relay->peer_dialog] = relay;
  event("mcdata_media_relayed", {{"user_id", target.id}, {"server", peer}, {"direction", "terminating"}});
  SipResponse response;
  response.status_code = 100;
  response.reason = "Trying";
  response.deferred = true;
  // Clause 9.2.3.3.4 2xx steps 4) and 5) (9.2.4.3.4, 10.2.5.3.4, 20.3.2 and 24.3.2.1.2 likewise): the 200 (OK) to the
  // controlling function: the refresher "uas" when its INVITE names none, and in Contact the MCData session identity
  // mapped to the one received (the same, as the client has it) with the subservice's tags; "isfocus" where the clause
  // asks for it (ad hoc groups: clause 24.3.2.1.2 step 5) e)).
  response.uas_refresher = true;
  const auto contact = std::string(get_header(request.headers, "Contact"));
  if (const auto start = contact.find('<'), end = contact.find('>'); start != contact.npos && end != contact.npos &&
                                                                     end > start) {
    response.contact_uri = contact.substr(start + 1, end - start - 1);
    response.contact_tags = subservice_tags(info.request_type.find("-ipconn") != std::string::npos ? "ipconn"
                                            : info.request_type.find("-fd") != std::string::npos   ? "fd"
                                                                                                   : "sds");
    response.focus = info.request_type.starts_with("adhoc-group-");
  }
  response.peer_route = "<" + peers_.at(peer).route + ";lr>";
  return response;
}

namespace {

// The Contact of the controlling function's answer (the MCData session identity, its feature tags and isfocus) in the
// answer passed on to the client.
void pass_focus_contact(const SipResponse &received, SipResponse &answer) {
  const auto value = std::string(get_header(received.headers, "Contact"));
  const auto start = value.find('<'), end = value.find('>');
  if (value.find("isfocus") == std::string::npos || start == std::string::npos || end == std::string::npos ||
      end <= start)
    return;
  answer.contact_uri = value.substr(start + 1, end - start - 1);
  auto tags = value.substr(end + 1);
  if (const auto focus = tags.find(";isfocus"); focus != std::string::npos) tags.erase(focus, 8);
  answer.contact_tags = tags;
  answer.focus = true;
}

} // namespace

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3.3 and 9.2.3.3.4 (the responses; clause 9.2.3.3.2: the SDP answer unchanged): a final
// response to the INVITE sent on one side, passed to the INVITE received on the other: its status and warnings, with
// a 2xx its SDP (relay_media_answer), its MCData session identity as Contact and its other bodies (protected for a client).
// TS 24.282 20.3.0b p1 2): the 'fmtp' attribute of the answer as received.
void DataServer::relay_answer(const std::shared_ptr<DialogRelay> &relay, const SipResponse &response,
                              bool toward_peer) {
  if (relay->ended || relay->answered) return;
  if (response.status_code < 200) return relay_early_answer(relay, response, toward_peer);
  // TS 24.282 24.3.2.1.2 p2 1), 2), 3), 4), 6), 7), 8), 10), p4 1), 2), 3):
  // the client's final response to the controlling function (Require "timer", Session-Expires and P-Asserted-Identity:
  // the SIP engine and its invite_success_headers).
  relay->answered = true;
  // Clauses 10.2.5.3.4 and 24.3.2.1.2: an FD NOTIFICATION of the acceptance or the rejection to the originator.
  if (toward_peer && !relay->signalling.empty())
    participant_fd_notification(relay->user, relay->info.calling_user, relay->info.calling_group, relay->signalling,
                                file_answer_type(response));
  const auto downstream = toward_peer ? relay->peer_dialog : relay->client_dialog;
  SipResponse answer;
  answer.status_code = response.status_code;
  answer.reason = response.reason;
  // RFC 3261 section 21.3: a redirection (300 for a functional alias) keeps its Contact.
  for (const auto &header : response.headers)
    if (header.name == "Warning" || (response.status_code / 100 == 3 && header.name == "Contact"))
      answer.headers.push_back(header);
  if (response.status_code < 300) {
    auto sdp = sdp_text(response.parts, response.content_type, response.body);
    // RFC 3262 section 5: after the SDP answer in the reliable 183 the 2xx has none.
    if (sdp.empty()) sdp = relay->early_sdp;
    try {
      sdp = relay_media_answer(relay, sdp, toward_peer);
    } catch (const std::exception &error) {
      // The answer cannot be used: the side that gave it is released, the other refused.
      event("mcdata_media_sdp_rejected", {{"user_id", relay->user}, {"reason", error.what()}});
      sdp.clear();
      pending_.push_back([this, dialog = toward_peer ? relay->client_dialog : relay->peer_dialog] {
        try {
          sip_.bye(dialog);
        } catch (const std::exception &failure) {
          event("mcdata_relay_release_failed", {{"reason", failure.what()}});
        }
      });
    }
    if (sdp.empty()) {
      answer = {};
      answer.status_code = 500;
    } else {
      answer.local_sdp = sdp;
      for (const auto &body : response.parts)
        if (body.content_type != signed_mime && !body.content_type.starts_with("application/sdp"))
          answer.parts.push_back(body);
      if (!toward_peer) {
        const auto *user = by_id(relay->user);
        if (user && !answer.parts.empty()) answer.parts = encrypt_xml(xml_key(user->sip), std::move(answer.parts));
      }
      // TS 24.282 clause 6.3.7.1.23 steps 5 and 6: the MCData session identity, as focus, with its feature tags.
      pass_focus_contact(response, answer);
    }
  } else if (response.content_type == mcdata::info_mime) {
    answer.content_type = response.content_type;
    answer.body = response.body;
  }
  try {
    sip_.answer(downstream, answer);
  } catch (const std::exception &error) {
    event("mcdata_relay_answer_failed", {{"user_id", relay->user}, {"reason", error.what()}});
  }
  event("mcdata_media_relay_answered",
        {{"user_id", relay->user}, {"server", relay->peer}, {"status", answer.status_code}});
  if (answer.status_code >= 300) {
    // Both INVITEs failed: no dialog is left to end.
    relay->ended = true;
    dialog_relays_.erase(relay->client_dialog);
    dialog_relays_.erase(relay->peer_dialog);
  }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.7.1.12 through the participating function: the controlling function's reliable 183 (Session
// Progress) with its SDP answer goes on to the client, reliably; once the client has acknowledged it, the UPDATE with
// the corrected Resource-Priority goes on too (relay_update).
void DataServer::relay_early_answer(const std::shared_ptr<DialogRelay> &relay, const SipResponse &response,
                                    bool toward_peer) {
  if (toward_peer || !relay->early_sdp.empty() ||
      !lists_option_tag(get_header(response.headers, "Require"), "100rel"))
    return;
  const auto sdp = sdp_text(response.parts, response.content_type, response.body);
  if (sdp.empty()) return;
  relay->early_sdp = sdp;
  std::string passed;
  try {
    passed = relay_media_answer(relay, sdp, false);
  } catch (const std::exception &) {
    return; // the final answer has the same SDP and is refused (relay_answer)
  }
  SipResponse progress;
  progress.status_code = response.status_code;
  progress.reason = response.reason;
  progress.reliable = true;
  progress.local_sdp = passed;
  pass_focus_contact(response, progress); // clause 5.3.1A steps 3) and 4), as in the 200 (OK)
  progress.on_prack = [weak = std::weak_ptr<DialogRelay>(relay)](bool acknowledged) {
    const auto held = weak.lock();
    if (!held || !acknowledged) return;
    held->client_pracked = true;
    if (auto pending = std::exchange(held->pending_update, {})) pending();
  };
  try {
    sip_.answer(relay->client_dialog, progress);
    event("mcdata_media_relay_progress", {{"user_id", relay->user}, {"server", relay->peer}});
  } catch (const std::exception &error) {
    relay->early_sdp.clear();
    event("mcdata_relay_answer_failed", {{"user_id", relay->user}, {"reason", error.what()}});
  }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.7.1.12 through the participating function: the controlling function's UPDATE with its SDP offer
// goes on to the client (RFC 3311 section 5.1), after the client's PRACK of the 183; the client's answer comes back.
SipResponse DataServer::relay_update(const std::shared_ptr<DialogRelay> &relay, const std::string &transaction,
                                     const std::string &sdp, const std::vector<SipHeader> &headers) {
  auto send = [this, weak = std::weak_ptr<DialogRelay>(relay), transaction, sdp, headers] {
    const auto held = weak.lock();
    if (!held || held->ended) return;
    try {
      sip_.update_sdp(held->client_dialog, relay_media_again(*held, sdp, false),
                      [this, transaction, weak](const SipResponse &answer) {
                        if (answer.status_code < 200) return;
                        SipResponse passed;
                        passed.status_code = answer.status_code;
                        passed.reason = answer.reason;
                        const auto media = sdp_text(answer.parts, answer.content_type, answer.body);
                        if (const auto relayed = weak.lock(); relayed && !media.empty() && answer.status_code < 300)
                          passed.local_sdp = relay_media_again(*relayed, media, true);
                        pending_.push_back([this, transaction, passed] { sip_.respond(transaction, passed); });
                      },
                      headers);
    } catch (const std::exception &error) {
      event("mcdata_relay_update_failed", {{"user_id", held->user}, {"reason", error.what()}});
      SipResponse failed;
      failed.status_code = 491;
      sip_.respond(transaction, failed);
    }
  };
  if (!relay->early_sdp.empty() && !relay->client_pracked)
    relay->pending_update = std::move(send);
  else
    pending_.push_back(std::move(send));
  SipResponse response;
  response.status_code = 100;
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.4.3.5, 9.2.4.3.6 and 13.2.3 at the participating function: a request within one dialog of a
// relayed communication (a re-INVITE for an emergency upgrade or cancellation, an UPDATE, an INFO of the
// communication release) goes on within the other, its final response passed back (a BYE: relay_bye).
// TS 24.282 6.3.7.1.15 p2 2), 4) to 6), p3 1), 3), 4), p4: the re-INVITE to the served client and its response.
// TS 24.282 13.2.4.3.1 p1 1) to 4), p2 1), 2) and 13.2.6.2.3.2 p1: the SIP INFO of the controlling function.
// TS 24.282 13.2.4.3.2 p1 1) to 4), p2 1), 2): the SIP INFO of the client.
// TS 24.282 13.2.5.2.3.1 p2 1), 2) and 13.2.6.2.3.1 p2 1), 2): the 403 (Forbidden) of the controlling function.
// TS 24.282 10.2.5.3.5 p1; TS 24.282 10.2.5.3.6 p1: the same for file distribution using the media plane.
std::optional<SipResponse> DataServer::relay_in_dialog(const SipMessage &request) {
  const auto found = dialog_relays_.find(request.dialog_id);
  if (found == dialog_relays_.end() || request.method == "ACK") return std::nullopt;
  const auto relay = found->second;
  const bool from_peer = request.dialog_id == relay->peer_dialog;
  const auto other = from_peer ? relay->client_dialog : relay->peer_dialog;
  // TS 24.282 clauses 6.3.7.1.15 step 3), 6.3.7.1.18 step 3) and 24.3.5.1.1 step 3): a re-INVITE with a priority or
  // participant change of (or for) a user without a valid binding: 404, from the client with warning 141.
  if (request.method == "INVITE" && part(request, mcdata::info_mime))
    if (const auto *user = by_id(relay->user); !user || user->expires <= std::time(nullptr))
      return reject(404, from_peer ? "" : "141 user unknown to the participating function", relay->user, "relay");
  auto parts = from_peer ? request.parts : location_.without_requests(request.parts); // clause 17.2.5
  std::erase_if(parts, [](const BodyPart &body) { return body.content_type == signed_mime; });
  auto sdp = sdp_text(parts, request.content_type, request.body);
  std::erase_if(parts, [](const BodyPart &body) { return body.content_type.starts_with("application/sdp"); });
  if (parts.empty() && sdp.empty() && !request.body.empty()) parts.push_back({request.content_type, request.body});
  if (request.method == "BYE") return relay_bye(request, relay, std::move(parts));
  if (request.method == "INVITE")
    if (const auto *body = part(request, mcdata::info_mime)) try {
        relay_level(*relay, mcdata::parse_info(body->body));
      } catch (const std::exception &) {
        // Passed on as received.
      }
  if (const auto *user = by_id(relay->user); user && from_peer) {
    try {
      parts = seal_for(user->sip, std::move(parts));
    } catch (const CskExpired &error) {
      csk_expired_not_sent(user->id, "relay", error);
      return reject(480, "", user->id, "relay");
    }
  } else if (user && !from_peer) {
    // TS 24.282 clause 9.2.2.3.1 step 12: the user named in what goes to the controlling function.
    for (auto &body : parts)
      if (body.content_type == mcdata::info_mime) try {
          auto info = mcdata::parse_info(body.body);
          info.calling_user = user->id;
          // Clause 6.3.7.1.18 step 6): the functional alias only while the user has it activated.
          if (!info.functional_alias.empty() && !alias_active(info.functional_alias, user->id))
            info.functional_alias.clear();
          body.body = mcdata::info_xml(info);
        } catch (const std::exception &) {
          // Passed on as received.
        }
  }
  auto headers = passed_on_headers(request.headers);
  std::erase_if(headers, [](const SipHeader &header) { return header.name == "Contact"; });
  if (const auto package = get_header(request.headers, "Info-Package"); !package.empty())
    headers.push_back({"Info-Package", std::string(package)});
  if (!from_peer) headers.push_back({"P-Asserted-Identity", "<" + service_uri_ + ">"});
  if (request.method == "UPDATE" && from_peer && !sdp.empty())
    return relay_update(relay, request.transaction_id, sdp, headers);
  if (relay->answered) sdp = relay_media_again(*relay, sdp, !from_peer);
  const auto handler = [this, id = request.transaction_id, from_peer,
                        weak = std::weak_ptr<DialogRelay>(relay)](const SipResponse &response) {
    if (response.status_code < 200) return;
    pending_.push_back([this, id, response, from_peer, weak] {
      const auto held = weak.lock();
      SipResponse passed;
      passed.status_code = response.status_code;
      passed.reason = response.reason;
      for (const auto &header : response.headers)
        if (header.name == "Warning") passed.headers.push_back(header);
      if (const auto sdp = sdp_text(response.parts, response.content_type, response.body);
          !sdp.empty() && response.status_code < 300)
        passed.local_sdp = held ? relay_media_again(*held, sdp, from_peer) : sdp;
      for (const auto &body : response.parts)
        if (body.content_type != signed_mime && !body.content_type.starts_with("application/sdp"))
          passed.parts.push_back(body);
      if (const auto *user = held ? by_id(held->user) : nullptr; user && !from_peer && !passed.parts.empty())
        passed.parts = encrypt_xml(xml_key(user->sip), std::move(passed.parts));
      sip_.respond(id, passed);
    });
  };
  const auto pass_on = [this, other, method = request.method, sdp, parts, headers, handler] {
    if (method == "INVITE" && !sdp.empty()) {
      sip_.reinvite_sdp(other, sdp, parts, handler, headers);
      return;
    }
    const auto [content_type, body] =
        parts.empty() ? std::pair<std::string, std::string>{} : message_body(parts, "mcdata-" + random_id());
    sip_.request_in_dialog(other, method, content_type, body, headers, handler);
  };
  if (from_peer && !relay->answered) {
    // The SIP INFO right after the 200 (OK) (clause 6.3.7.1.10): relay_answer, queued before it, goes to the client
    // first, whose dialog is confirmed only with it.
    pending_.push_back([this, pass_on, id = request.transaction_id] {
      try {
        pass_on();
      } catch (const std::exception &error) {
        event("mcdata_relay_failed", {{"reason", error.what()}});
        SipResponse failed;
        failed.status_code = 481;
        sip_.respond(id, failed);
      }
    });
  } else {
    pass_on();
  }
  event("mcdata_relayed_in_dialog", {{"user_id", relay->user}, {"method", request.method}, {"from_peer", from_peer}});
  SipResponse response;
  response.status_code = 100;
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 13.2.2.2.3.1 and 13.2.2.2.3.2 (24.3.3.1.1 and 24.3.3.1.2 for an ad hoc group) at the participating
// function: the BYE of one side goes on to the other with its Reason and its MCData-Info (24.3.3.1.1 step 1),
// 24.3.3.1.2 step 2)); the 200 (OK) follows the other side's (p2 1)), at the latest after 5 s (answer_overdue_byes).
SipResponse DataServer::relay_bye(const SipMessage &request, const std::shared_ptr<DialogRelay> &relay,
                                  std::vector<BodyPart> parts) {
  SipResponse response;
  response.status_code = 200;
  if (relay->ended) return response;
  relay->ended = true;
  const bool from_peer = request.dialog_id == relay->peer_dialog;
  const auto other = from_peer ? relay->client_dialog : relay->peer_dialog;
  dialog_relays_.erase(relay->client_dialog);
  dialog_relays_.erase(relay->peer_dialog);
  event("mcdata_media_relay_ended", {{"user_id", relay->user}, {"server", relay->peer}});
  if (!sip_.dialog_active(other)) return response;
  std::vector<SipHeader> headers;
  if (const auto reason = get_header(request.headers, "Reason"); !reason.empty())
    headers.push_back({"Reason", std::string(reason)});
  std::erase_if(parts, [](const BodyPart &body) { return body.content_type != mcdata::info_mime; });
  if (parts.size() > 1) parts.resize(1);
  try {
    if (const auto *user = by_id(relay->user); user && from_peer && !parts.empty())
      parts = seal_for(user->sip, std::move(parts));
  } catch (const CskExpired &error) {
    csk_expired_not_sent(relay->user, "relay", error);
    parts.clear();
  }
  if (parts.size() > 1) parts.resize(1); // a signature cannot go along: a BYE carries one body
  // TS 24.582 clauses 6.2.1.5.3 and 7.2.5.3: the controlling function's SENDs are answered before they are at the
  // client, so its BYE, sent once they are, waits until the client has them (at most mcdata.media.relay_drain_ms).
  const auto drain = cfg_.at("mcdata").value("media", Json::object()).value("relay_drain_ms", 5000U);
  const auto now = monotonic_ms();
  const bool waits = relay->media && !relay->media->drained();
  waiting_byes_[request.transaction_id] = now + 5000 + (waits ? drain : 0);
  const auto release = [this, other, transaction = request.transaction_id, headers, parts, relay] {
    if (relay->media) relay->media->close();
    try {
      sip_.bye(
          other,
          [this, transaction](const SipResponse &answer) {
            if (answer.status_code >= 200)
              pending_.push_back([this, transaction] { answer_waiting_bye(transaction); });
          },
          headers, parts);
    } catch (const std::exception &error) {
      event("mcdata_relay_release_failed", {{"reason", error.what()}});
      answer_waiting_bye(transaction);
    }
  };
  if (waits)
    draining_relays_.push_back({relay, now + drain, release});
  else
    pending_.push_back(release);
  response.deferred = true;
  return response;
}

//------------------------------------------------------------------------------
// Helper: the 200 (OK) to a BYE passed on (relay_bye).
void DataServer::answer_waiting_bye(const std::string &transaction) {
  if (waiting_byes_.erase(transaction) == 0) return;
  SipResponse response;
  response.status_code = 200;
  sip_.respond(transaction, response);
}

//------------------------------------------------------------------------------
// Helper: the BYEs whose other side has not answered in time.
void DataServer::answer_overdue_byes(std::uint64_t now) {
  std::vector<std::string> overdue;
  for (const auto &[transaction, deadline] : waiting_byes_)
    if (now >= deadline) overdue.push_back(transaction);
  for (const auto &transaction : overdue) answer_waiting_bye(transaction);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3, 13.2.3.2 and 13.2.3.3 at the participating function: one dialog of a relayed communication
// ended (a BYE, a CANCEL or a refusal): the other ends too, with the Reason received.
// TS 24.282 13.2.2.2.3.1 p1 1), 2), 4), p2 1), 2): the BYE of the client.
// TS 24.282 13.2.2.2.3.2 p1 1), 3), p2 1), 2), 13.2.3.2.3 p1 1): the BYE of the controlling function, its Reason.
void DataServer::relay_ended(const std::string &dialog) {
  const auto found = dialog_relays_.find(dialog);
  if (found == dialog_relays_.end()) return;
  const auto relay = found->second;
  // The INVITE sent has not had its final response: relay_answer passes that on (a failure ends its dialog first).
  if (!relay->answered && dialog == relay->sent_dialog) return;
  dialog_relays_.erase(relay->client_dialog);
  dialog_relays_.erase(relay->peer_dialog);
  if (relay->ended) return;
  relay->ended = true;
  std::vector<SipHeader> headers;
  if (const auto reason = bye_reasons_.find(dialog); reason != bye_reasons_.end()) {
    // TS 24.282 24.3.3.1.2 p1 1): the Reason of the controlling function's BYE.
    headers.push_back({"Reason", reason->second});
    bye_reasons_.erase(reason);
  }
  const auto other = dialog == relay->client_dialog ? relay->peer_dialog : relay->client_dialog;
  if (!other.empty())
    pending_.push_back([this, other, headers] {
      try {
        sip_.bye(other, {}, headers);
      } catch (const std::exception &error) {
        event("mcdata_relay_release_failed", {{"reason", error.what()}});
      }
    });
  event("mcdata_media_relay_ended", {{"user_id", relay->user}, {"server", relay->peer}});
}

//------------------------------------------------------------------------------
// The peers' bodies are protected in the SIP engine's body filter (sign_outgoing), as every body sent to them.
std::vector<BodyPart> DataServer::PartsGlue::seal_for_peer(const std::string &, std::vector<BodyPart> parts) {
  return parts;
}

//------------------------------------------------------------------------------
// Helper: whether a peer is configured.
bool DataServer::PartsGlue::peer_known(const std::string &peer) const { return server_.peers_.contains(peer); }

//------------------------------------------------------------------------------
// Helper: the PSI of a peer.
std::string DataServer::PartsGlue::peer_uri(const std::string &peer) const {
  return server_.peers_.at(peer).service_uri;
}

//------------------------------------------------------------------------------
// Helper: the header fields of a request to a peer (towards_peer).
std::vector<SipHeader> DataServer::PartsGlue::route_to(const std::string &peer, std::vector<SipHeader> headers) const {
  return peer_route(server_.peers_, peer, std::move(headers));
}

//------------------------------------------------------------------------------
// Helper: the configured peers.
const PeerMap &DataServer::PartsGlue::peer_table() const { return server_.peers_; }

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.6 step 1: the controlling function associated with a group: every group of a participating
// function's users is controlled by its controller (mcdata.controller); a combined or controlling server controls its
// own.
std::string DataServer::PartsGlue::registration_group_controller(const std::string &) {
  return server_.participating_only() ? server_.controller_ : std::string{};
}

//------------------------------------------------------------------------------
// Helper: mcdata.registration_refresh_ms, every minute by default (TS 24.282 clause 8.3.2.6: "due to near expiration
// of the previously published information"), so that a restarted controlling function learns them again.
std::uint64_t DataServer::PartsGlue::registration_refresh_ms() const {
  return server_.cfg_.at("mcdata").value("registration_refresh_ms", 60000U);
}

//------------------------------------------------------------------------------
// Helper: every user known here.
void DataServer::PartsGlue::each_registration_user(const std::function<void(const PeerUser &)> &visit) {
  for (const auto &[sip, user] : server_.users_) visit(server_.peer_user(user));
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.6, last paragraph: the server owning the group refused a served user's affiliation (the
// group entry is removed, the user's subscribers told, clause 8.3.2.5) or de-affiliation (the user stays affiliated).
void DataServer::PartsGlue::registration_refused(const std::string &id, const std::string &group, bool deaffiliation) {
  auto *user = server_.by_id(id);
  if (!user || !user->peer.empty() || user->groups.contains(group) == deaffiliation) return;
  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  if (deaffiliation) {
    user->groups.insert(group);
    user->entries[group] = {AffiliationState::affiliated, now + static_cast<std::int64_t>(max_expires_s), {}, 0};
  } else {
    user->groups.erase(group);
    affiliation_outcome(*user, group, false, now, true); // the entry is removed
  }
  event(deaffiliation ? "mcdata_deaffiliation_refused" : "mcdata_affiliation_refused",
        {{"user_id", id}, {"group_id", group}, {"reason", "refused by the controlling server"}});
  server_.notify_affiliation(*user);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.2.7: the server owning the group accepted the served user's (de-)affiliation: an entry
// "affiliating" becomes "affiliated" (step 1), one "deaffiliating" goes (step 2); the subscribers learn it (clause
// 8.3.2.5).
void DataServer::PartsGlue::registration_confirmed(const std::string &id, const std::string &group, bool affiliate) {
  auto *user = server_.by_id(id);
  if (!user || !user->peer.empty()) return;
  if (!affiliation_outcome(*user, group, affiliate, std::time(nullptr))) return;
  event(affiliate ? "mcdata_affiliation_confirmed" : "mcdata_deaffiliation_confirmed",
        {{"user_id", id}, {"group_id", group}});
  server_.notify_affiliation(*user);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.3.3: a participating-only server takes no affiliation from its peers.
bool DataServer::PartsGlue::registration_accepted() const { return !server_.participating_only(); }

//------------------------------------------------------------------------------
// Helper: the user with the MCData ID.
std::optional<PeerUser> DataServer::PartsGlue::registration_user_by_id(const std::string &id) {
  const auto *user = server_.by_id(id);
  return user ? std::optional(server_.peer_user(*user)) : std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.3.3 steps 4 and 5: an MCData group of the GMS, the user one of its MCData members.
bool DataServer::PartsGlue::registration_group_allowed(const std::string &group, const std::string &id,
                                                       const std::string &) {
  const auto document = server_.group_document(group);
  return document && document->contains("mcdata") && listed(document->at("mcdata").value("members", Json::array()), id);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.3.3 has no step 10 a0 (TS 24.379 only): a de-affiliation is never refused.
bool DataServer::PartsGlue::deaffiliation_refused(const std::string &, const std::string &) { return false; }

//------------------------------------------------------------------------------
// TS 24.282 clause 8.3.3.3 steps 10 and 11: the user's entry at this controlling function, served by the peer at the
// client, with its group affiliations; step 14: an outstanding emergency alert of a group it joins (clause 16.2.3.3)
// and the group's in-progress state (clause 6.3.7.1.2).
void DataServer::PartsGlue::peer_affiliation(const std::string &id, const std::string &client, const std::string &peer,
                                             const std::string &group, bool affiliated) {
  auto &user = server_.peer_served(id, peer, client);
  const bool joined = affiliated && !user.groups.contains(group);
  if (affiliated)
    user.groups.insert(group);
  else
    user.groups.erase(group);
  if (joined)
    server_.pending_.push_back([this, id, group] { server_.group_joined(id, group); });
}

} // namespace mcx
