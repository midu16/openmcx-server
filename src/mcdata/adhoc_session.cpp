//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Ad hoc group data communication sessions, beyond
// their setup (media_session.cpp) and determination (sds.cpp):
//   - the participants or criteria modification of an ad hoc group session (TS 24.282 clause 24.4.5.1.1, with the
//     participating function's clause 24.3.5.1.1, which forwards the re-INVITE to the collocated controlling
//     function unchanged): the users to invite are invited as in clause 24.4.2.1.1 (media_deliver), the users to
//     remove get the BYE of clause 24.4.3.1.2.1 with a Reason, and the originator gets a 200 (OK) with the current
//     media;
//   - an ad hoc group data communication within a pre-established session (clause 24.3.2.2.1 setup, clause 24.3.4.2.1
//     rejoin, clause 24.3.3.2.1 release and leave by a REFER "BYE"): the REFER's bodies make the INVITE of clause
//     9.2.5.1.1 handled by the controlling role (media_invite) or passed on to the controlling function
//     (pre_session_split.cpp), whose 200 (OK), sent when the first invited user accepts (clause 24.4.2.2), answers the
//     REFER with its MCData-Info (clause 24.3.2.2.1 step 10); the communication uses the session's MSRP media (TS 24.582
//     clause 12).
//
// Where TS 24.282 leaves a point open (SPEC_DEFECTS_24282 D-128 to D-133 of the conformance suite):
//   - clause 24.2.2.2.1 gives the client no MCData session identity of the communication, which its release, leave
//     and rejoin (clauses 24.2.3.2.1 6), 24.2.4.2.1 6), 24.2.5.2.1 1)) name: the 200 (OK) to the REFER carries it in
//     its Contact, with "isfocus", as the 200 (OK) of an on-demand setup does (clause 6.3.7.1.23 steps 5 and 6);
//   - clause 24.3.3.2.2 (the communication released by the controlling function) is left for the future: the
//     re-INVITE "terminate-request" of clause 9.2.5.4.2.2 is sent, as for every communication over the session;
//   - FD within the session (clause 24.3.2.2.1 step 11 Editor's Note: "The parameters related to FD will be added in
//     the future"): the INVITE built from an "adhoc-group-fd-session" REFER carries what an on-demand ad hoc FD INVITE
//     has (clause 24.2.2.1.1 6)): the FD ICSI asserted, the FD SIGNALLING PAYLOAD of the REFER (clause 24.2.2.2.1
//     step 13) and its SDP offer with the file attributes (step 12, clause 10.2.5.2.1); the file then comes over the
//     session's MSRP connection, and the client's REFER "BYE" ends the communication as a leave;
//   - the request of clause 24.2.2.2.1 step 10 (following an ad hoc group emergency alert) is handled as step 11 a)
//     asks (the ad hoc group from the single entry into <mcdata-request-uri>, no resource list); the controlling
//     function takes the alert's participants (clause 24.4.2.2 steps 9A, 9B a), adhoc_recipients).
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), RFC 3261, RFC 3515, RFC 4488, RFC 4538,
// RFC 3326, RFC 5366.

#include "data_server.hpp"

namespace mcx {

namespace {

//------------------------------------------------------------------------------
// TS 24.282 clause 24.4.5.1.1 step 2 (clause 24.3.5.1.1 step 4): an SDP offer with acceptable media parameters and
// an MSRP URI.
bool modify_offer_acceptable(const BodyPart *sdp) {
  if (!sdp) return false;
  try {
    const auto media = parse_msrp_sdp(sdp->body);
    return !media.path.empty() && media.port != 0;
  } catch (const std::exception &) {
    return false;
  }
}

} // namespace

//------------------------------------------------------------------------------
// TS 24.282 clause 24.4.5.1.1 (and 24.3.5.1.1 before it): 2) the offer, else 488; 3) the originating user's
// <allow-to-modify-adhoc-group-data-comn-participants-info> (features::may_modify_adhoc), else 403 with warning 243;
// 4) a) the resource list's users to invite (method "INVITE") and remove (method "BYE"): i) the participants within
// <max-no-participants> (mcdata.adhoc.max_participants), else 403 with warning 242; ii)-iv) invited as in clause
// 24.4.2.1.1, removed as in clause 24.4.3.1.2.1 (BYE with Reason "user removed from the adhoc group session"); v) the
// ad hoc group's membership follows; b) the new <comn-participants-criteria>: the users meeting them (clause 24.4.6.1,
// adhoc_criteria_members) invited, the participants no longer meeting them removed (Reason "user no longer meeting the
// criteria", the example of clause 24.4.3.1.2.1 1)); 5)-11) the 200 (OK) with the current media (6)), Supported
// "norefersub" (7)) and "tdialog" (8)), this server's P-Asserted-Identity (9)) and the focus Contact with the
// subservice's feature tags and "isfocus" (10)).
SipResponse DataServer::media_adhoc_modify(const SipMessage &request, const std::shared_ptr<MediaSession> &leg,
                                           const mcdata::Info &info) {
  const auto &owner = leg->owner;
  if (!modify_offer_acceptable(part(request, "application/sdp"))) {
    SipResponse refused;
    refused.status_code = 488; // step 2
    event("mcdata_adhoc_modify_refused", {{"user_id", owner}, {"reason", "no acceptable MSRP offer"}});
    return refused;
  }
  Json record;
  try {
    record = profile(owner);
  } catch (const std::exception &) {
  }
  if (!features::may_modify_adhoc(record))
    return reject(403, "243 user is not authorised to initiate modify adhoc group data communication participants",
                  owner, "media-adhoc-modify");
  std::set<std::string> participants;
  for (const auto &[dialog, other] : media_)
    if (other->key == leg->key) participants.insert(other->owner);
  std::vector<std::string> entries;
  std::optional<std::vector<std::string>> meeting;
  if (const auto *list = part(request, resource_lists_mime)) {
    try {
      entries = parse_resource_list_targets(list->body);
    } catch (const std::exception &) {
      return reject(403, "240 Can't determine the adhoc group participants", owner, "media-adhoc-modify");
    }
  } else if (!info.participant_criteria.empty()) {
    const auto *found = by_id(owner);
    if (!found) return reject(403, "", owner, "media-adhoc-modify");
    std::vector<std::string> requested;
    if (auto rejected = adhoc_criteria_members(*found, info, requested)) return *rejected;
    meeting = requested;
  } else {
    return reject(403, "240 Can't determine the adhoc group participants", owner, "media-adhoc-modify");
  }
  auto plan = features::adhoc_modification(participants, owner, entries, meeting);
  // Step 4 a) ii) (and clause 24.4.6.1 for criteria): by local policy, a user to invite without
  // <allow-adhoc-group-data-comn-participation> is left out (as at the setup, clause 24.3.2.1.2 step 5); step 4 a) i)
  // then counts the users newly invited.
  std::vector<const User *> invitable;
  std::vector<std::string> excluded;
  adhoc_participation_filter(plan.invite, invitable, excluded);
  const auto service = cfg_.at("mcdata").value("adhoc", Json::object());
  if (features::adhoc_over_limit(participants.size(), invitable.size(), limit(service, "max_participants")))
    return reject(403, "242 maximum number of allowed adhoc group participants exceeded", owner, "media-adhoc-modify");
  const auto group = leg->group;
  auto &adhoc = adhoc_groups_[group];
  const auto originator = leg->originator, key = leg->key;
  for (const auto *user : invitable) {
    adhoc.members.insert(user->id); // step 4 a) v): implicitly affiliated to the ad hoc group
    pending_.push_back([this, originator, recipient = user->id, group, key] {
      media_deliver(originator, recipient, group, {}, {}, key, "normal");
    });
  }
  const std::string reason =
      meeting ? "user no longer meeting the criteria" : "user removed from the adhoc group session";
  for (const auto &id : plan.remove) {
    adhoc.members.erase(id); // step 4 a) v)
    std::vector<std::string> legs;
    for (const auto &[dialog, other] : media_)
      if (other->key == key && other->owner == id && dialog != leg->dialog) legs.push_back(dialog);
    for (const auto &dialog : legs) {
      if (const auto removed = media_.at(dialog); removed->originating) hand_over_origin(*removed);
      media_.erase(dialog);
      pending_.push_back([this, dialog, reason] {
        end_media_leg(dialog, {{"Reason", "SIP;cause=200;text=\"" + reason + "\""},
                               {"P-Asserted-Identity", "<" + service_uri_ + ">"}});
      });
    }
  }
  // Step 4 a) vi): an ongoing emergency alert of the ad hoc group follows its participants (clause 16.2A.3.3).
  std::vector<std::string> invited;
  for (const auto *user : invitable) invited.push_back(user->id);
  adhoc_alert_participants_changed(group, invited, plan.remove);
  count("media_adhoc_modified");
  event("mcdata_adhoc_modified", {{"user_id", owner},
                                  {"group_id", group},
                                  {"invited", plan.invite},
                                  {"excluded", excluded},
                                  {"removed", plan.remove},
                                  {"criteria", info.participant_criteria}});
  SipResponse response;
  response.status_code = 200;
  response.local_sdp = leg->sdp;                                         // step 6
  response.headers = {{"Supported", "norefersub"},                       // step 7
                      {"Supported", "tdialog"},                          // step 8
                      {"P-Asserted-Identity", "<" + service_uri_ + ">"}, // step 9
                      {"P-Asserted-Service", leg->file ? mcdata::fd_icsi : mcdata::sds_icsi}};
  session_contact(response, session_identity(key), leg->file ? "fd" : "sds"); // step 10
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.4.4.1.1: an INVITE to the MCData session identity of an ad hoc group communication: 2) 404 when
// that communication is not going on; 3) 488 without an acceptable offer; 7) 403 with warning 188 for a user who no
// longer meets the criteria the participants were determined by (or, with a participant list, is not one of them: it
// was removed, or never was); 8) and 9) the 200 (OK) naming the communication joined: nobody is invited; 10) and 11)
// the conference state subscribers are told (conference_tick, the participants changed).
SipResponse DataServer::media_adhoc_rejoin(const SipMessage &request, const User &user, const mcdata::Info &info,
                                           const BodyPart &sdp) {
  const auto key = session_key_of(request.request_uri);
  std::shared_ptr<MediaSession> ongoing;
  for (const auto &[dialog, leg] : media_)
    if (leg->key == key && leg->adhoc) {
      ongoing = leg;
      if (leg->originating) break;
    }
  if (!ongoing) return reject(404, "", user.id, "media-adhoc-rejoin");
  if (info.client_id != user.client) return reject(403, "", user.id, "media-adhoc-rejoin");
  MediaInvite invite;
  invite.adhoc = invite.group_request = true;
  invite.group = ongoing->group;
  invite.session = invite.adhoc_session = ongoing->session;
  invite.file_request = ongoing->file;
  MsrpMedia offer;
  if (auto refused = media_invite_sdp_offer(user, sdp, invite, offer)) return *refused;
  const auto adhoc = adhoc_groups_.find(ongoing->group);
  bool allowed = adhoc != adhoc_groups_.end() && adhoc->second.members.contains(user.id);
  if (allowed && !adhoc->second.criteria.empty() && user.id != adhoc->second.initiator) {
    auto criteria = info;
    criteria.participant_criteria = adhoc->second.criteria;
    std::vector<std::string> meeting;
    allowed = !adhoc_criteria_members(user, criteria, meeting) &&
              std::find(meeting.begin(), meeting.end(), user.id) != meeting.end();
  }
  if (!allowed)
    return reject(403, "188 user is not allowed to participate in adhoc group data communication", user.id,
                  "media-adhoc-rejoin");
  // The user's earlier leg, if its end was not seen, is replaced.
  std::vector<std::string> stale;
  std::shared_ptr<MediaSession> origin; // whose part the new leg takes over: the leg replaced, or the initiator's
  for (const auto &[dialog, leg] : media_)
    if (leg->key == key && leg->owner == user.id && dialog != request.dialog_id) {
      stale.push_back(dialog);
      if (leg->originating) origin = leg;
    }
  if (!origin && user.id == ongoing->originator) origin = originating_leg(key);
  for (const auto &dialog : stale) {
    media_.erase(dialog);
    pending_.push_back([this, dialog] { end_media_leg(dialog); });
  }
  MsrpMedia answer;
  const auto leg = media_invite_leg(request, user, invite, "normal", offer, answer);
  leg->key = key;
  leg->originating = false; // a participant again: the communication stays its initiator's (below)
  leg->originator = ongoing->originator;
  leg->target = user.id;
  leg->recipients.clear();
  leg->request_type = info.request_type;
  // The initiator back in its own session (it left, media_released): its leg is the originating one again.
  if (origin) hand_over_origin(*origin, leg);
  adhoc->second.deadline =
      monotonic_ms() +
      cfg_.at("mcdata").value("adhoc", Json::object()).value("lifetime_ms", std::uint64_t{1800000});
  invite.security_group = adhoc->second.security_group;
  SipResponse response;
  media_invite_answer(request, user, info, invite, *leg, "normal", response);
  session_contact(response, session_identity(key), ongoing->file ? "fd" : "sds");
  count("media_adhoc");
  event("mcdata_adhoc_rejoined",
        {{"user_id", user.id}, {"group_id", leg->group}, {"key", key}, {"dialog", request.dialog_id}});
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.3.2.2.1 (24.3.4.2.1 for a rejoin), after the REFER's checks of pre_session_refer (steps 2, 3,
// 8; the session's): step 7, the <allow-adhoc-group-call> right, is the setup's (adhoc_recipients: 403 with warning
// 238); step 11 the INVITE of clause 9.2.5.1.1 from the REFER's bodies: the SDP offer (the session's MSRP media,
// clause 24.2.2.2.1 step 12), the MCData-Info with 14) <mcdata-calling-user-id>, the called users of the resource list
// without the headers portion of their "uri" (clause 24.2.2.2.1 step 8 b)) or the criteria of the MCData-Info (step 9
// e)); 11) a) a request following an ad hoc group emergency alert names the ad hoc group in <mcdata-request-uri>, no
// list; 12) the Request-URI the controlling function's PSI (this server's), or, for a rejoin (clause 24.3.4.2.1), the
// MCData session identity of the Refer-To; 13) the Resource-Priority of the REFER. On the 200 (OK) (2xx steps 1-3):
// the communication takes the session's MSRP media (TS 24.582 clause 12), the REFER's 200 (OK) `ok` carries the
// MCData-Info of the 200 (OK) and the focus Contact (the MCData session identity, see the file header). On a 4xx, 5xx
// or 6xx: that response, with its Warning header field, answers the REFER.
SipResponse DataServer::pre_session_adhoc(const SipMessage &request, const User &user,
                                          const std::shared_ptr<PreSession> &pre,
                                          const PreEstablishedReferRequest &refer, mcdata::Info info, SipResponse ok) {
  const std::string subservice = features::pre_adhoc_subservice(info.request_type);
  const bool fd = subservice == "fd";
  const auto *sdp = part(request, "application/sdp");
  const auto *signalling = fd ? part(request, mcdata::signalling_mime) : nullptr;
  if (!sdp || (fd && !signalling))
    return reject(403, "199 expected MIME bodies not in the request", user.id, "pre-established-adhoc");
  SipMessage invite;
  invite.method = "INVITE";
  invite.request_uri = refer.rejoin ? refer.session_identity : service_uri_; // step 12, clause 24.3.4.2.1
  invite.from_uri = pre->sip;
  invite.to_uri = invite.request_uri;
  invite.call_id = invite.dialog_id = pre->dialog;
  invite.source_address = core_address_;
  invite.transaction_id = "pre-established";
  invite.headers = {{"P-Asserted-Identity", "<" + pre->sip + ">"},
                    {"P-Asserted-Service", fd ? mcdata::fd_icsi : mcdata::sds_icsi},
                    {"Accept-Contact", "*;+g.3gpp.mcdata." + subservice + ";require;explicit"},
                    {"Accept-Contact", "*;+g.3gpp.icsi-ref=\"" + url_encode(fd ? mcdata::fd_icsi : mcdata::sds_icsi) +
                                           "\";require;explicit"}};
  if (const auto priority = get_header(request.headers, "Resource-Priority"); !priority.empty())
    invite.headers.push_back({"Resource-Priority", std::string(priority)}); // step 13
  info.calling_user = user.id;                                               // step 14
  const auto targets = features::pre_refer_targets(refer.entry_uris);
  if (info.adhoc_alert_group == true && !targets.empty()) {
    info.request_uri = targets.front(); // step 11 a)
  }
  invite.parts.push_back({"application/sdp", sdp->body});
  invite.parts.push_back({mcdata::info_mime, mcdata::info_xml(info)});
  if (fd) invite.parts.push_back({mcdata::signalling_mime, signalling->body}); // clause 24.2.2.2.1 step 13
  if (!refer.criteria && !refer.rejoin && info.adhoc_alert_group != true && !targets.empty())
    invite.parts.push_back({resource_lists_mime, resource_list_xml(targets)});
  if (!participating_only() && refer.rejoin && info.participant_criteria.empty()) {
    // Clause 24.3.4.2.1: the communication the MCData session identity names; its ad hoc group's other members are
    // the called users (as this server takes an on-demand rejoin, clause 24.4.4.1.1: a communication anew on the same
    // ad hoc group, so no resource list: adhoc_recipients makes a new group of one).
    constexpr std::string_view tag = ";mcdata-session=";
    const auto at = refer.session_identity.find(tag);
    std::string key = at == std::string::npos ? std::string() : refer.session_identity.substr(at + tag.size());
    key = key.substr(0, key.find_first_of(";?>"));
    bool members = false;
    if (const auto group = adhoc_session_groups_.find(key); group != adhoc_session_groups_.end()) {
      info.request_uri = group->second;
      if (const auto found = adhoc_groups_.find(group->second); found != adhoc_groups_.end())
        members = std::ranges::any_of(found->second.members, [&](const auto &member) { return member != user.id; });
    }
    if (!members) {
      event("mcdata_pre_refer_refused", {{"user_id", user.id}, {"reason", "no ad hoc group communication to rejoin"}});
      return reject(404, "", user.id, "pre-established-adhoc");
    }
    invite.parts[1].body = mcdata::info_xml(info);
  }
  pre->communication = "adhoc";
  // Step 10: the REFER waits for the final response to the INVITE: of the controlling function (pre_session_split.cpp),
  // or, collocated, upon the first invited user's (clause 24.4.2.2; answer_origin).
  const auto request_type = info.request_type;
  const Json details{{"rejoin", refer.rejoin}, {"criteria", refer.criteria}, {"alert_group", info.adhoc_alert_group == true}};
  pre->answered = [this, dialog = pre->dialog, transaction = request.transaction_id, ok, request_type,
                   details](const SipResponse &answer) {
    sip_.respond(transaction, pre_adhoc_answered(dialog, answer, ok, request_type, details));
  };
  SipResponse waiting;
  waiting.status_code = 100;
  waiting.deferred = true;
  if (participating_only()) {
    pre_session_relay(pre, std::move(invite), request_type);
    return waiting;
  }
  SipResponse answer;
  try {
    answer = media_invite(invite);
  } catch (const std::exception &error) {
    event("mcdata_pre_communication_failed", {{"user_id", user.id}, {"reason", error.what()}, {"status", 500}});
    media_.erase(pre->dialog);
    answer = SipResponse{};
    answer.status_code = 500;
  }
  if (const auto leg = media_session(pre->dialog); leg && leg->awaiting_answer) {
    // What the first participants send before the REFER is answered waits at the session's MSRP media.
    pre_session_attach(*pre, leg);
    leg->sdp = pre->sdp;
    return waiting;
  }
  pre->answered = {};
  return pre_adhoc_answered(pre->dialog, answer, std::move(ok), request_type, details);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.3.2.2.1, the responses to the INVITE of an ad hoc group communication within the session: the final
// response to the REFER. Upon a 200 (OK): 1) the communication takes the session's MSRP media (TS 24.582 clause 12; with
// a separate controlling function pre_relay_answered has connected them), 2) and 3) `ok` with the MCData-Info received.
// Upon a 4xx, 5xx or 6xx: that response, with its Warning header fields.
SipResponse DataServer::pre_adhoc_answered(const std::string &dialog, const SipResponse &answer, SipResponse ok,
                                           const std::string &request_type, Json details) {
  const auto found = pre_sessions_.find(dialog);
  const auto leg = media_session(dialog);
  if (found == pre_sessions_.end() || answer.status_code / 100 != 2 || (!leg && found->second->relay_dialog.empty())) {
    media_.erase(dialog);
    if (found != pre_sessions_.end()) pre_session_idle(*found->second);
    event("mcdata_pre_communication_failed", {{"dialog", dialog},
                                              {"adhoc", true},
                                              {"status", answer.status_code},
                                              {"warning", std::string(get_header(answer.headers, "Warning"))}});
    SipResponse refused;
    refused.status_code = answer.status_code / 100 == 2 ? 500 : answer.status_code;
    refused.reason = answer.reason;
    for (const auto &header : answer.headers)
      if (header.name == "Warning") refused.headers.push_back(header);
    return refused;
  }
  const auto pre = found->second;
  if (leg) {
    // The listener media_invite opened goes.
    if (leg->endpoint != pre->endpoint) pre_session_attach(*pre, leg);
    leg->sdp = pre->sdp;
    pre->identity = answer.contact_uri.empty() ? session_identity(leg->key) : answer.contact_uri;
    adhoc_session_groups_[leg->key] = leg->group;
  }
  const std::string subservice = features::pre_adhoc_subservice(request_type);
  for (const auto &body : answer.parts)
    if (body.content_type == mcdata::info_mime || body.content_type == signed_mime) ok.parts.push_back(body); // step 2)
  for (const auto &header : answer.headers)
    if (header.name == "Warning") ok.headers.push_back(header);
  // The MCData session identity in the Contact (see the file header); a response to a request outside an INVITE dialog
  // takes its header fields as given (the engine's focus Contact is an INVITE answer's).
  ok.headers.push_back({"Contact", focus_contact(pre->identity, subservice.c_str())});
  count("pre_session_adhoc");
  details.update({{"user_id", pre->owner},
                  {"direction", "originating"},
                  {"request_type", request_type},
                  {"adhoc", true},
                  {"fd", subservice == "fd"},
                  {"identity", pre->identity},
                  {"dialog", dialog}});
  event("mcdata_pre_communication", details);
  return ok;
}

//------------------------------------------------------------------------------
// The session or the communication ends while the REFER still waits: 487 (RFC 3261 section 15.1.2, as the INVITE it stands
// for would get).
void DataServer::pre_adhoc_unanswered(PreSession &pre) {
  if (auto answered = std::exchange(pre.answered, {})) {
    SipResponse ended;
    ended.status_code = 487;
    answered(ended);
  }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 24.3.3.2.1 (after the 200 (OK) to the REFER "BYE", steps 4 and 5): 6)-7) the BYE to the
// controlling function, collocated: the leg ends as if its dialog had (media_released), with the REFER's Reason (the
// release for all of clause 24.2.3.2.1 8A), "User requested release", which clause 13.2.2.2.4.3 step 3A grants to an
// authorised user); the media plane resources of that leg released, the session's MSRP media kept (TS 24.582 clause
// 12). No re-INVITE follows (the clause has none, unlike clause 9.2.5.4.2.1).
void DataServer::pre_session_adhoc_leave(const std::string &dialog, const std::string &reason) {
  const auto found = pre_sessions_.find(dialog);
  if (found == pre_sessions_.end()) return;
  const auto pre = found->second;
  // Separate controlling function: the BYE to it, asserting this function's PSI (pre_session_split.cpp).
  pre->relay_reason = reason;
  pre_relay_release(*pre);
  if (!reason.empty()) bye_reasons_[dialog] = reason;
  media_released(dialog);
  bye_reasons_.erase(dialog);
  pre_adhoc_unanswered(*pre);
  pre_session_idle(*pre);
  event("mcdata_pre_communication_left", {{"user_id", pre->owner}, {"dialog", dialog}, {"adhoc", true},
                                          {"reason", reason}});
}

} // namespace mcx
