//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCPTT server (McpttServer, src/mcptt/mcptt_server.hpp, on the shared core McServer of src/server/server.hpp)
// driven member function by member function (harness tests/support/mcptt_server_harness.hpp): what its controlling and
// participating MCPTT functions keep for themselves and no SIP message shows: the service authorisation binding and
// the cached service settings, the protection of the client's XML bodies, the affiliations, the group's in-progress
// emergency and imminent peril states with timer TNG2, timer TNG1, the group documents, the Contact feature tags, the
// floor SSRCs and the refusals of an originating participating function. The MCPTT twins of the checks of
// tests/test_mcvideo_server.cpp, on the MCPTT server and with the MCPTT bodies.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19),
// TS 24.481 V19.3.0 (Rel-19), TS 24.484 V19.4.0 (Rel-19).

#include "support/mcptt_server_harness.hpp"

// The SIP engine's own configuration (SipEngine::Impl::config), for the identity the server asserts.
#include "../src/sip/resip_impl.hpp"

using namespace mcx;
using namespace mcptt_test;

namespace {
//------------------------------------------------------------------------------
// An emergency alert location (TS 24.379 annex F.3).
EmergencyLocation somewhere() {
  EmergencyLocation location;
  location.latitude = 100;
  location.longitude = 200;
  return location;
}

//------------------------------------------------------------------------------
// The application/vnd.3gpp.mcptt-info+xml of a service settings PUBLISH (TS 24.379 clause 7.2.3).
std::string settings_info(const std::string &id, const std::string &client) {
  return "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params>"
         "<mcptt-request-uri type=\"Normal\"><mcpttURI>" + id + "</mcpttURI></mcptt-request-uri>"
         "<mcptt-client-id type=\"Normal\"><mcpttString>" + client + "</mcpttString></mcptt-client-id>"
         "</mcptt-Params></mcpttinfo>";
}

//------------------------------------------------------------------------------
// The application/poc-settings+xml of a client (RFC 4354 with TS 24.379 clause 7.4.1.2.2): the answer mode, the
// selected user profile index and <multiplex-support> (none: the element left out).
std::string poc_settings(const std::string &client, const std::string &answer_mode, std::optional<unsigned> index,
                         std::optional<bool> multiplex = std::nullopt) {
  return "<?xml version=\"1.0\"?><poc-settings xmlns=\"urn:oma:params:xml:ns:poc:poc-settings\" "
         "xmlns:mc=\"urn:3gpp:mcsSettings:1.0\"><entity id=\"" + client +
         "\"><am-settings><answer-mode>" + answer_mode + "</answer-mode></am-settings>" +
         (index ? "<mc:selected-user-profile-index><mc:user-profile-index>" + std::to_string(*index) +
                      "</mc:user-profile-index></mc:selected-user-profile-index>"
                : std::string{}) +
         (multiplex ? std::string("<mc:multiplex-support>") + (*multiplex ? "true" : "false") + "</mc:multiplex-support>"
                    : std::string{}) +
         "</entity></poc-settings>";
}

//------------------------------------------------------------------------------
// A SIP PUBLISH for the client's service settings (TS 24.379 clause 7.3.4).
SipMessage settings_publish(const McServer::User &user, const std::string &info, const std::string &settings) {
  auto message = request_from(user.sip, "PUBLISH");
  message.headers.push_back({"Event", "poc-settings"});
  message.headers.push_back({"Expires", "600"});
  message.headers.push_back({"SIP-If-Match", user.auth_etag});
  message.parts = {{mcptt_service.info_mime, info}, {"application/poc-settings+xml", settings}};
  return message;
}

//------------------------------------------------------------------------------
// Helper: whether the call throws.
template <typename F> bool throws(F &&call) {
  try {
    call();
  } catch (const std::exception &) {
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
// The harness itself: an MCPTT server is constructed with its MCPTT-2 client (TS 29.283) and binds a served user.
void ServerConstructed() {
  auto server = make_server();
  check(server->diameter_ != nullptr, "MCPTT-2 client");
  check(server->svc_.service == Service::mcptt, "the MCPTT service profile");
  serve_user(*server, alice, alice_sip);
  check(server->by_id(alice) != nullptr, "served user");
}

//------------------------------------------------------------------------------
// The calling user of a request reaching the participating (or combined) MCPTT function: the MCPTT ID bound to the
// public user identity the SIP core asserts, while its service authorisation lasts; any other request is refused
// (McServer::authenticated).
// TS 24.379 10.1.1.4.5.1 p1 5): at the controlling function of the combined server, for an INVITE to an ongoing
// group session: "shall determine the MCPTT ID of the calling user".
// TS 24.379 7.3.3 p3 5)a): the binding of the MCPTT ID and client ID to the public user identity is what the calling
// user is found by.
void CallingUserFromAssertedIdentity() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  auto &expired = serve_user(*server, bob, bob_sip);
  expired.expires = std::time(nullptr) - 1;
  // TS 24.379 10.1.1.4.5.1 p1 5)
  check(server->authenticated(request_from(alice_sip)).id == alice, "calling user from P-Asserted-Identity");
  for (const auto *method : {"MESSAGE", "INVITE"}) {
    // An identity this server binds to no MCPTT ID, or whose authorisation has ended: not authorised.
    check(throws([&] { (void)server->authenticated(request_from(carol_sip, method)); }),
          "an unbound identity accepted");
    check(throws([&] { (void)server->authenticated(request_from(bob_sip, method)); }), "an expired binding accepted");
  }
  // The identity must be the one asserted, and the request must come from the SIP core.
  auto spoofed = request_from(alice_sip);
  spoofed.headers = {{"P-Asserted-Identity", "<" + carol_sip + ">"}};
  check(throws([&] { (void)server->authenticated(spoofed); }), "From and P-Asserted-Identity differ");
  auto outside = request_from(alice_sip);
  outside.source_address = "192.0.2.7";
  check(throws([&] { (void)server->authenticated(outside); }), "a request not from the SIP core");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.3 (McServer::bind_authorized_user and cache_service_settings): the binding of a successful
// service authorisation and the settings of its PUBLISH.
void ServiceAuthorisationBinding() {
  auto server = make_server();
  no_diameter(*server); // the user profiles from the CMS (Services)
  McpttInfo info;
  info.client_id = "client-alice";
  SipResponse response;
  response.status_code = 200;
  server->bind_authorized_user({{"mcptt_id", alice}, {"exp", std::time(nullptr) + 600}}, info, alice_sip,
                               server->users_.end(), "", false, std::nullopt, "", "", response);
  const auto found = server->users_.find(alice_sip);
  // TS 24.379 7.3.3 p3 5)a): "shall bind the MCPTT ID and MCPTT client ID to the IMS public user identity"; the same
  // binding for the service authorisation of a third-party REGISTER, TS 24.379 7.3.2 p2 4).
  check(found != server->users_.end() && found->second.id == alice && found->second.client == "client-alice" &&
            found->second.sip == alice_sip && found->second.expires > std::time(nullptr),
        "binding of MCPTT ID, client ID and public user identity");
  check(server->by_id(alice) == &found->second, "the binding found by MCPTT ID");
  auto &user = found->second;
  // TS 24.379 7.3.3 p3 8): "shall cache the received MCPTT service settings until the MCPTT service settings
  // expiration timer expires".
  auto publish = request_from(alice_sip, "PUBLISH");
  publish.parts = {{"application/poc-settings+xml", poc_settings("client-alice", "automatic", 2)}};
  check(server->cache_service_settings(user, publish, 60), "settings cached");
  check(user.settings && user.settings->answer_mode == "Auto" && user.settings->profile_index == 2u,
        "the cached settings");
  check(cached_answer_mode(user, std::time(nullptr)) == "Auto", "the cached Answer-Mode Indication applies");
  check(cached_answer_mode(user, user.settings->expires + 1).empty(), "the settings expire");
  // TS 24.379 7.3.3 p3 11): the user profile is downloaded with the <selected-user-profile-index> of the settings.
  services->user_profile(alice, {{"private_call", {{"allow", true}}}}, "&profile_index=2");
  check(server->user_profile(alice).at("private_call").at("allow") == true, "user profile of the selected index");
  // TS 24.379 7.3.3 p3 12): without a selected index the CMS's pre-selected profile is asked for (no index in the
  // query).
  publish.parts = {{"application/poc-settings+xml", poc_settings("client-alice", "manual", std::nullopt)}};
  check(server->cache_service_settings(user, publish, 60) && !user.settings->profile_index, "settings without index");
  services->user_profile(alice, {{"private_call", {{"allow", false}}}});
  check(server->user_profile(alice).at("private_call").at("allow") == false, "pre-selected user profile");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.4 (McServer::service_settings_publish): a SIP PUBLISH for the service settings only.
void ServiceSettingsPublish() {
  auto server = make_server();
  no_diameter(*server);
  auto &user = serve_user(*server, alice, alice_sip);
  user.auth_etag = "etag-1";
  SipResponse response;
  response.status_code = 200;
  server->service_settings_publish(
      settings_publish(user, settings_info(alice, user.client), poc_settings(user.client, "automatic", 3)), response);
  // TS 24.379 7.3.4 p2 8): "shall cache the received MCPTT service settings until the MCPTT service settings
  // expiration timer expires"; TS 24.379 7.3.1A p6 4)a), TS 24.379 7.3.1A p6 4)b): content not protected: the MCPTT
  // ID of <mcptt-request-uri> and the client ID of <mcptt-client-id> as received name the binding.
  check(response.status_code == 200 && user.settings && user.settings->answer_mode == "Auto" &&
            user.settings->profile_index == 3u && user.settings->expires > std::time(nullptr) &&
            user.settings->expires <= std::time(nullptr) + 600,
        "settings cached for the publication's lifetime");
  // TS 24.379 7.3.4 p2 11): the <selected-user-profile-index> names the user profile asked of the CMS.
  check(active_profile_query(&user, std::time(nullptr)) == "&profile_index=3", "the selected profile asked for");
  check(user.auth_etag != "etag-1", "a new entity tag");
  // TS 24.379 7.3.4 p2 4): "shall verify that a binding between the IMS public user identity [...] and the MCPTT ID in
  // the <mcptt-request-uri> element [...] exists": another MCPTT ID, another client ID: no binding, 404.
  for (const auto &[id, client] : std::vector<std::pair<std::string, std::string>>{{bob, user.client}, {alice, "x"}}) {
    SipResponse refused;
    refused.status_code = 200;
    server->service_settings_publish(settings_publish(user, settings_info(id, client), poc_settings(client, "manual", 1)),
                                     refused);
    check(refused.status_code == 404, "a PUBLISH naming no binding of the asserted identity");
  }
  // TS 24.379 7.3.4 p2 5): only a binding whose validity has not expired is used.
  user.expires = std::time(nullptr) - 1;
  SipResponse ended;
  ended.status_code = 200;
  server->service_settings_publish(
      settings_publish(user, settings_info(alice, user.client), poc_settings(user.client, "manual", 1)), ended);
  check(ended.status_code == 404 && user.settings->answer_mode == "Auto", "a binding whose validity has expired");
  user.expires = std::time(nullptr) + 600;
  // TS 24.379 7.3.4 p2 1): "shall identify the IMS public user identity from the P-Asserted-Identity header field":
  // another asserted identity than the From is refused.
  auto spoofed = settings_publish(user, settings_info(alice, user.client), poc_settings(user.client, "manual", 1));
  spoofed.headers[0] = {"P-Asserted-Identity", "<" + bob_sip + ">"};
  SipResponse forbidden;
  forbidden.status_code = 200;
  server->service_settings_publish(spoofed, forbidden);
  check(forbidden.status_code == 403, "the identity is the asserted one");
  // TS 24.379 7.3.4 p2 2): the procedures of clause 7.3.1A: content still protected (no key held for it): 403 with
  // a Warning (clause 6.6.2.4.2).
  xmlsec::Key key{{}, 77, alice};
  key.xpk.fill(9);
  const auto sealed = xmlsec::encrypt(settings_info(alice, user.client), key, xmlsec::signalling_profile("mcptt"));
  SipResponse unopened;
  unopened.status_code = 200;
  server->service_settings_publish(settings_publish(user, sealed, poc_settings(user.client, "manual", 1)), unopened);
  check(unopened.status_code == 403 && unopened.headers.size() == 1 && unopened.headers[0].name == "Warning",
        "protected content without a key");
  // TS 24.379 7.3.4 p2 12): without a selected index, the pre-selected profile.
  SipResponse plain;
  plain.status_code = 200;
  server->service_settings_publish(
      settings_publish(user, settings_info(alice, user.client), poc_settings(user.client, "manual", std::nullopt)),
      plain);
  check(plain.status_code == 200 && active_profile_query(&user, std::time(nullptr)).empty(),
        "no index: the CMS's pre-selected profile");
}

//------------------------------------------------------------------------------
// The <multiplex-support> element of the client's poc-settings (McServer::cache_service_settings with
// read_service_settings, src/server/parts/served_users.cpp), in the PUBLISH of a service authorisation (clause 7.3.3)
// and of a service settings update (clause 7.3.4).
void MultiplexSupportSetting() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip);
  const auto settings_of = [&](std::optional<bool> multiplex) {
    auto publish = request_from(alice_sip, "PUBLISH");
    publish.parts = {{"application/poc-settings+xml", poc_settings(user.client, "manual", 1, multiplex)}};
    check(server->cache_service_settings(user, publish, 60), "settings cached");
    return user.settings->multiplex_support;
  };
  // TS 24.379 7.3.3 p3 10a), TS 24.379 7.3.4 p2 10a): "If the <multiplex-support> element is present and set to
  // true the MCPTT server shall use this as an indication that the MCPTT client supports multiplexing".
  check(settings_of(true), "<multiplex-support> true: the client supports multiplexing");
  // req 24.379:7.3.3/p3/10a)#2 and req 24.379:7.3.4/p2/10a)#2: "Absence of the <multiplex-support>
  // element or if the <multiplex-support element is set to false shall be used as an indication that the MCPTT client
  // does not support multiplexing".
  check(!settings_of(false) && !settings_of(std::nullopt), "absent or false: no multiplexing");
  // The same reading through the PUBLISH of a service settings update (clause 7.3.4).
  user.auth_etag = "etag-m";
  auto publish = settings_publish(user, settings_info(alice, user.client), poc_settings(user.client, "manual", 1, true));
  SipResponse response;
  response.status_code = 200;
  no_diameter(*server);
  server->service_settings_publish(publish, response);
  check(response.status_code == 200 && user.settings->multiplex_support, "the update's <multiplex-support> true");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.1A for the XML bodies of a client's request, with the client's CSK as XPK (clause 6.6.2.2;
// McServer::protect_incoming and verify_parts).
void ClientBodyProtection() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip);
  keying::KeyMessage csk;
  csk.key.fill(0x42);
  csk.csb_id = 0x01020304;
  user.csk = csk;
  const xmlsec::Key key{csk.key, csk.csb_id, alice};
  SipTransmission from_core;
  from_core.address = "127.0.0.1";
  from_core.method = "PUBLISH";
  const auto clear = settings_info(alice, user.client);
  const auto sealed = xmlsec::encrypt(clear, key, xmlsec::signalling_profile("mcptt"));
  check(xmlsec::is_protected(sealed) && sealed.find(alice) == std::string::npos &&
            sealed.find(user.client) == std::string::npos,
        "both elements encrypted");
  // TS 24.379 7.3.1A p6 1): whether confidentiality protection has been applied to <mcptt-request-uri> and
  // <mcptt-client-id>; TS 24.379 7.3.1A p6 2)a)i), TS 24.379 7.3.1A p6 2)a)ii): both decrypted with the CSK.
  const auto opened = server->protect_incoming(from_core, {{mcptt_service.info_mime, sealed}});
  check(opened.size() == 1 && !xmlsec::is_protected(opened[0].body), "decrypted with the CSK");
  SipMessage message;
  message.parts = opened;
  const auto info = message_info(message, mcptt_service);
  // TS 24.379 7.3.1A p6 2)b): the MCPTT ID and client ID identified from the decrypted values.
  check(info.request_uri == alice && info.client_id == user.client, "MCPTT ID and client ID from the decrypted values");
  // The access token and the client ID of a service authorisation (clause 7.3.1A's second case), both encrypted.
  McpttInfo authorisation;
  authorisation.access_token = "header.claims.signature";
  authorisation.client_id = user.client;
  const auto token_sealed =
      xmlsec::encrypt(service_info_xml(authorisation, mcptt_service), key, xmlsec::signalling_profile("mcptt"));
  // TS 24.379 7.3.1A p5 1): whether <mcptt-access-token> and <mcptt-client-id> are confidentiality protected.
  check(token_sealed.find("header.claims.signature") == std::string::npos &&
            token_sealed.find(user.client) == std::string::npos && xmlsec::is_protected(token_sealed),
        "access token and client ID encrypted");
  SipMessage token_message;
  token_message.parts = server->protect_incoming(from_core, {{mcptt_service.info_mime, token_sealed}});
  const auto token_info = message_info(token_message, mcptt_service);
  // TS 24.379 7.3.1A p5 2)a)i), TS 24.379 7.3.1A p5 2)a)ii): the access token and the client ID decrypted;
  // TS 24.379 7.3.1A p5 2)b): the MCPTT client ID identified from the decrypted value.
  check(token_info.access_token == "header.claims.signature" && token_info.client_id == user.client,
        "access token and client ID from the decrypted values");
  // TS 24.379 7.3.1A p5 4)b): not protected: the client ID of <mcptt-client-id> as received.
  SipMessage plain_message;
  plain_message.parts =
      server->protect_incoming(from_core, {{mcptt_service.info_mime, service_info_xml(authorisation, mcptt_service)}});
  check(message_info(plain_message, mcptt_service).client_id == user.client, "client ID as received");
  // TS 24.379 7.3.1A p6 2)c), TS 24.379 7.3.1A p5 2)c): under an XPK-ID of no CSK the decryption fails: not
  // successful.
  const xmlsec::Key other{csk.key, 99, alice};
  check(throws([&] {
          (void)server->protect_incoming(
              from_core, {{mcptt_service.info_mime, xmlsec::encrypt(clear, other, xmlsec::signalling_profile("mcptt"))}});
        }),
        "content under an unknown XPK-ID opened");
  check(throws([&] {
          (void)server->protect_incoming(
              from_core,
              {{mcptt_service.info_mime, xmlsec::encrypt(service_info_xml(authorisation, mcptt_service), other,
                                                         xmlsec::signalling_profile("mcptt"))}});
        }),
        "an access token under an unknown XPK-ID opened");
  // TS 24.379 7.3.1A p3 1), TS 24.379 7.3.1A p3 2): signed bodies are found integrity protected and verified with the
  // CSK, the signatures body goes; TS 24.379 7.3.1A p3 3): only when every check succeeds does the request go on:
  // a body changed after signing fails.
  const auto signed_parts = server->sign_parts({{mcptt_service.info_mime, clear}}, key);
  check(signed_parts.size() == 2, "a signatures body added");
  const auto verified = server->verify_parts(signed_parts, key);
  check(verified.size() == 1 && verified[0].body == clear, "integrity verified");
  auto tampered = signed_parts;
  tampered[0].body.replace(tampered[0].body.find("alice"), 5, "carol");
  check(throws([&] { (void)server->verify_parts(tampered, key); }), "a body changed after signing verified");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.5 (McServer::service_log_off): a SIP PUBLISH for poc-settings with Expires 0.
void ServiceLogOff() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip, {group});
  user.auth_etag = "etag-1";
  user.settings = ServiceSettings{"Auto", 1u, false, std::time(nullptr) + 600};
  serve_user(*server, bob, bob_sip);
  auto publish = request_from(alice_sip, "PUBLISH");
  publish.headers.push_back({"Expires", "0"});
  publish.headers.push_back({"SIP-If-Match", "etag-1"});
  // TS 24.379 7.3.5 p2 1): the IMS public user identity is the asserted one: another one removes nothing.
  auto spoofed = publish;
  spoofed.headers[0] = {"P-Asserted-Identity", "<" + carol_sip + ">"};
  SipResponse refused;
  refused.status_code = 200;
  (void)throws([&] { server->service_log_off(spoofed, refused); });
  check(server->users_.contains(alice_sip), "a log-off under another asserted identity removes nothing");
  SipResponse response;
  response.status_code = 200;
  server->service_log_off(publish, response);
  check(response.status_code == 200, "log-off answered");
  // TS 24.379 7.3.5 p2 3): "shall remove the MCPTT service settings"; TS 24.379 7.3.5 p2 4): "shall remove the binding
  // between the MCPTT ID and public user identity".
  check(!server->users_.contains(alice_sip) && server->by_id(alice) == nullptr,
        "the binding and its settings are removed");
  check(server->users_.contains(bob_sip), "another user's binding stays");
}

//------------------------------------------------------------------------------
// The affiliation status of a user at a group as the MCPTT server determines it (McServer::affiliated): the user's
// entry (its MCPTT ID), the client entry (the client of the binding) and the group entry, while the binding lasts.
void AffiliationDetermination() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip, {group});
  serve_user(*server, bob, bob_sip);
  // TS 24.379 6.3.6 p1 1., TS 24.379 6.3.6 p1 2., TS 24.379 6.3.6 p1 5.: the group information entry of the group, the
  // user information entry of the user in it, and the determination that the user is affiliated.
  check(server->affiliated(alice, group), "affiliated: the group entry of the user's client");
  check(!server->affiliated(alice, other_group), "no group entry: not affiliated");
  check(!server->affiliated(bob, group), "another user's entries");
  check(!server->affiliated(carol, group), "no user entry: not affiliated");
  check(server->by_id(alice)->client == user.client, "the client entry of the user entry");
  const auto status = affiliation_status(mcptt_service, user, "pid-1");
  check(status.user_id == alice && status.client_id == user.client && status.groups == std::vector<std::string>{group},
        "the user's client entry and its group entries");
  user.expires = std::time(nullptr) - 1;
  check(!server->affiliated(alice, group), "entries past their expiration time");
}

//------------------------------------------------------------------------------
// The group's in-progress emergency state and its caches at the controlling MCPTT function (McServer::apply_priority)
// for an authorised request, as each procedure applies them: the initial INVITE of a prearranged group call (clause
// 10.1.1.4.2, call not ongoing: step 14), ongoing: step 15)), its re-INVITE (10.1.1.4.7), the chat group call's INVITE
// (10.1.2.4.1.1) and re-INVITE (10.1.2.4.1.2).
void GroupEmergencyState() {
  auto server = make_server();
  const Json profile = {{"priority_policy", {{"emergency_timeout_ms", 90000}}}};
  McpttInfo emergency;
  emergency.emergency = true;
  emergency.alert = true;
  // A group in the in-progress imminent peril state first.
  McpttInfo imminent;
  imminent.imminent_peril = true;
  server->apply_priority(group, bob, imminent, profile);
  check(server->priorities_.at(group).imminent, "imminent peril state");
  const auto before = monotonic_ms();
  server->apply_priority(group, alice, emergency, profile, somewhere());
  auto &state = server->priorities_.at(group);
  // TS 24.379 10.1.1.4.2 p2 14)g)iii)C)I), TS 24.379 10.1.1.4.2 p2 15)f)iii)A), TS 24.379 10.1.1.4.7 p2 6)d)i),
  // TS 24.379 10.1.2.4.1.1 p2 14)c)i), TS 24.379 10.1.2.4.1.2 p2 4)c)i): "shall set the value of the in-progress
  // emergency state of the group to "true"".
  check(state.emergency, "the in-progress emergency state of the group is set to true");
  // TS 24.379 10.1.1.4.2 p2 14)g)iii)A), TS 24.379 10.1.1.4.2 p2 15)f)i), TS 24.379 10.1.1.4.7 p2 6)a),
  // TS 24.379 10.1.2.4.1.1 p2 14)b)ii), TS 24.379 10.1.2.4.1.1 p2 14)c)v), TS 24.379 10.1.2.4.1.2 p2 4)b)i),
  // TS 24.379 10.1.2.4.1.2 p2 4)c)ii): the user that initiated the emergency call is cached.
  check(state.emergency_users.contains(alice), "the user that initiated the emergency call is cached");
  // TS 24.379 10.1.1.4.2 p2 14)g)iii)B), TS 24.379 10.1.1.4.2 p2 15)f)ii), TS 24.379 10.1.1.4.7 p2 6)b),
  // TS 24.379 10.1.2.4.1.1 p2 14)b)iii), TS 24.379 10.1.2.4.1.1 p2 14)c)vi), TS 24.379 10.1.2.4.1.2 p2 4)b)ii),
  // TS 24.379 10.1.2.4.1.2 p2 4)c)iii): with an authorised alert indication the emergency alert is cached too.
  check(state.alerts.contains(alice) && state.alert_locations.contains(alice), "the emergency alert is cached");
  // TS 24.379 10.1.1.4.2 p2 14)g)iii)C)II), TS 24.379 10.1.1.4.2 p2 15)f)iii)B), TS 24.379 10.1.1.4.7 p2 6)d)ii),
  // TS 24.379 10.1.2.4.1.1 p2 14)c)ii), TS 24.379 10.1.2.4.1.2 p2 4)c)iv): "shall start timer TNG2 (in-progress
  // emergency group call timer)".
  check(state.emergency_deadline >= before + 90000 && state.emergency_deadline <= monotonic_ms() + 90000,
        "TNG2 started with the group's value");
  // TS 24.379 10.1.1.4.7 p2 6)c)iii), TS 24.379 10.1.2.4.1.1 p2 14)c)vii), TS 24.379 10.1.2.4.1.2 p2 4)c)vii): "if the
  // in-progress imminent peril state of the group is set to a value of "true", shall set it to a value of "false"".
  check(!state.imminent && state.imminent_users.empty() && !state.imminent_deadline,
        "the in-progress imminent peril state is set to false");
  // A second emergency request while the state is true: that user is cached too, TNG2 is not restarted.
  const auto deadline = state.emergency_deadline;
  McpttInfo second;
  second.emergency = true;
  server->apply_priority(group, bob, second, profile);
  check(state.emergency_users == std::set<std::string>{alice, bob} && state.emergency_deadline == deadline &&
            !state.alerts.contains(bob),
        "an additional emergency user, without alert");
  // Cancellation by a user for another's alert (<originated-by>), then by the sender for its own.
  McpttInfo cancel;
  cancel.emergency = false;
  cancel.alert = false;
  cancel.originated_by = alice;
  server->apply_priority(group, carol, cancel, profile);
  // TS 24.379 10.1.1.4.7 p2 8)a), TS 24.379 10.1.2.4.1.2 p2 6)b): the in-progress emergency state of the group set to
  // "false"; TS 24.379 10.1.1.4.7 p2 8)b): the cache of the users with an outstanding emergency group call cleared;
  // TS 24.379 10.1.1.4.7 p2 8)e): TNG2 stopped.
  check(!state.emergency && state.emergency_users.empty() && state.emergency_deadline == 0,
        "the emergency state is false, the users' cache cleared and TNG2 stopped");
  // TS 24.379 10.1.1.4.7 p2 8)c)i), TS 24.379 10.1.2.4.1.2 p2 6)c), TS 24.379 10.1.2.4.1.2 p2 6)d)i): the alert of the
  // user named by <originated-by> cleared.
  check(!state.alerts.contains(alice), "the alert of the <originated-by> user cleared");
  server->apply_priority(group, bob, emergency, profile, somewhere());
  McpttInfo own;
  own.emergency = false;
  own.alert = false;
  server->apply_priority(group, bob, own, profile);
  // TS 24.379 10.1.1.4.7 p2 8)c)ii), TS 24.379 10.1.2.4.1.2 p2 6)d)ii): without <originated-by>, the sender's own
  // alert cleared.
  check(!state.emergency && state.alerts.empty(), "the sender's own alert cleared");
}

//------------------------------------------------------------------------------
// The in-progress imminent peril state of the group and its cache (McServer::apply_priority): the initial INVITE of a
// prearranged group call (10.1.1.4.2), its re-INVITE (10.1.1.4.8), the chat group call's INVITE (10.1.2.4.1.1) and
// re-INVITE (10.1.2.4.1.3).
void GroupImminentPerilState() {
  auto server = make_server();
  const Json profile = {{"priority_policy", Json::object()}};
  McpttInfo imminent;
  imminent.imminent_peril = true;
  // TS 24.379 10.1.1.4.2 p2 14)g)iv): the emergency state of the group is false and the INVITE indicates imminent
  // peril.
  check(!server->priorities_.contains(group) || !server->priorities_.at(group).emergency, "no emergency state");
  server->apply_priority(group, alice, imminent, profile);
  auto &state = server->priorities_.at(group);
  // TS 24.379 10.1.1.4.2 p2 14)g)iv)B), TS 24.379 10.1.1.4.2 p2 15)g)ii)A), TS 24.379 10.1.1.4.8 p3 1)b),
  // TS 24.379 10.1.1.4.8 p3 1)b)i), TS 24.379 10.1.2.4.1.1 p2 15)c)i), TS 24.379 10.1.2.4.1.3 p2 2)c)i): the state
  // false: set to "true"; TS 24.379 10.1.1.4.2 p2 14)g)iv)A), TS 24.379 10.1.1.4.2 p2 15)g)i),
  // TS 24.379 10.1.1.4.8 p3 1)c), TS 24.379 10.1.2.4.1.1 p2 15)b)ii), TS 24.379 10.1.2.4.1.1 p2 15)c)iv),
  // TS 24.379 10.1.2.4.1.3 p2 2)b)ii), TS 24.379 10.1.2.4.1.3 p2 2)c)iv): the user cached as having initiated an
  // imminent peril call.
  check(state.imminent && state.imminent_users == std::set<std::string>{alice},
        "imminent peril state true and the user cached");
  // TS 24.379 10.1.1.4.8 p3 1)a): the state already true and a new imminent peril indication: the further user
  // cached, the state stays true.
  server->apply_priority(group, bob, imminent, profile);
  check(state.imminent && state.imminent_users == std::set<std::string>{alice, bob}, "a further imminent peril user");
  McpttInfo cancel;
  cancel.imminent_peril = false;
  server->apply_priority(group, alice, cancel, profile);
  // TS 24.379 10.1.1.4.8 p3 3)a), TS 24.379 10.1.2.4.1.3 p2 4)b): the cancellation sets the state to "false";
  // TS 24.379 10.1.1.4.8 p3 3)b), TS 24.379 10.1.2.4.1.3 p2 4)c): no user with an outstanding imminent peril call.
  check(!state.imminent && state.imminent_users.empty(),
        "imminent peril state false, no user with an outstanding imminent peril call");
  // Not while the group is in the in-progress emergency state.
  McpttInfo emergency;
  emergency.emergency = true;
  server->apply_priority(other_group, alice, emergency, profile);
  server->apply_priority(other_group, bob, imminent, profile);
  check(!server->priorities_.at(other_group).imminent, "no imminent peril state during an emergency");
}

//------------------------------------------------------------------------------
// Timer TNG1 (acknowledged call setup timer, TS 24.379 clause 6.3.3.3) at the controlling MCPTT function: started for
// a group call with affiliated <on-network-required> members (McServer::start_acknowledged_setup), stopped by
// acknowledged_decision.
void AcknowledgedCallTimer() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip, {group});
  serve_user(*server, bob, bob_sip, {group});
  serve_user(*server, carol, carol_sip); // not affiliated
  const auto session_with = [&](std::vector<std::string> required) {
    auto session = std::make_shared<McServer::Session>();
    session->group = group;
    session->uri = "sip:mcptt@mcx.test;session=1";
    session->members = {alice, bob, carol};
    session->policy = {{"required_members", required}, {"acknowledgement_timeout_ms", 5000}};
    auto leg = std::make_shared<McServer::Leg>();
    leg->dialog = "dialog-" + std::to_string(server->legs_.size());
    leg->user = alice;
    leg->awaiting_answer = true;
    leg->session = session;
    server->legs_[leg->dialog] = leg;
    session->dialogs.insert(leg->dialog);
    return session;
  };
  auto session = session_with({bob, carol});
  server->start_acknowledged_setup(session, alice);
  // TS 24.379 10.1.1.4.2 p2 14)g)ii): "if necessary, shall start timer TNG1 [...] according to the conditions stated
  // in clause 6.3.3.3".
  check(session->tng1_deadline > monotonic_ms() && session->tng1_deadline <= monotonic_ms() + 5000 &&
            session->required == std::set<std::string>{bob},
        "TNG1 started for the affiliated required members");
  auto none = session_with({carol});
  server->start_acknowledged_setup(none, alice);
  check(none->tng1_deadline == 0, "no affiliated required member: TNG1 not started");
  // TNG1 is stopped (a decision other than wait) when every required member answered.
  AcknowledgedSetup setup;
  setup.required_outstanding = 1;
  setup.minimum = 1;
  check(acknowledged_decision(setup) == AcknowledgedDecision::wait, "TNG1 runs on");
  setup.required_outstanding = 0;
  setup.answered = 1;
  // TS 24.379 10.1.1.4.2 p6 1): "shall stop timer TNG1 (acknowledged call setup timer)" once the required members
  // have answered.
  check(acknowledged_decision(setup) == AcknowledgedDecision::answer, "all required answered: TNG1 stopped");
}

//------------------------------------------------------------------------------
// TS 24.379 10.1.1.4.2 p2 9): "shall determine if an MCPTT group call for the group identity is already ongoing by
// determining if an MCPTT session identity has already been allocated for the group call and the MCPTT session is
// active" (the session of sessions_ by group identity; group_session_releasing: a session all of whose dialogs this
// server is ending is no longer active).
void GroupCallOngoing() {
  auto server = make_server();
  check(!server->sessions_.contains(group), "no session identity allocated: no call ongoing");
  auto session = std::make_shared<McServer::Session>();
  session->group = group;
  session->uri = "sip:mcptt@mcx.test;session=ongoing";
  session->dialogs = {"a", "b"};
  server->sessions_[group] = session;
  check(server->sessions_.contains(group) && !group_session_releasing(session->dialogs, {"a"}),
        "a session identity allocated and the session active: ongoing");
  check(group_session_releasing(session->dialogs, {"a", "b"}), "a session being released is not active");
  check(!group_session_releasing({}, {}), "a session without dialogs");
}

//------------------------------------------------------------------------------
// TS 24.379 6.3.5.2 p3 4)b)i), TS 24.379 6.3.5.2 p3 4)b)ii), TS 24.379 6.3.5.2 p3 4)b)iii): whether a group document is
// for a TGI (<on-network-temporary>), for a group not regrouped, or for a group regrouped (<on-network-regrouped>
// without <on-network-temporary>), as the server reads the document (parse_group_document).
void GroupDocumentKind() {
  const std::string head = "<?xml version=\"1.0\"?><group xmlns=\"urn:oma:xml:poc:list-service\"><list-service uri=\"" +
                           group + "\"><list></list>";
  const std::string gi = " xmlns=\"urn:3gpp:ns:mcpttGroupInfo:1.0\"";
  const std::string constituents = "<constituent-MCPTT-group-IDs" + gi + "><constituent-MCPTT-group-ID" + gi +
                                   ">sip:a@mcx.test" + "</constituent-MCPTT-group-ID></constituent-MCPTT-group-IDs>";
  const auto temporary = parse_group_document(head + "<on-network-temporary" + gi + ">" + constituents +
                                              "</on-network-temporary></list-service></group>");
  // TS 24.379 6.3.5.2 p3 4)b)i)
  check(temporary.contains("temporary_constituents") && !temporary.contains("regrouped_by"), "a TGI");
  const auto plain = parse_group_document(head + "</list-service></group>");
  // TS 24.379 6.3.5.2 p3 4)b)ii)
  check(!plain.contains("temporary_constituents") && !plain.contains("regrouped_by"), "a group not regrouped");
  const auto regrouped = parse_group_document(head + "<on-network-regrouped" + gi +
                                              " temporary-MCPTT-group-ID=\"sip:tgi@mcx.test\" "
                                              "temporary-MCPTT-group-requestor=\"" +
                                              alice + "\">" + constituents + "</on-network-regrouped></list-service></group>");
  // TS 24.379 6.3.5.2 p3 4)b)iii)
  check(!regrouped.contains("temporary_constituents") && regrouped.contains("regrouped_by") &&
            regrouped["regrouped_by"]["temporary_group_id"] == "sip:tgi@mcx.test",
        "a group regrouped");
}

//------------------------------------------------------------------------------
// The group document of a group call request at the controlling MCPTT function (McServer::group_profile).
void GroupDocumentRetrieved() {
  auto server = make_server();
  services->group_document(group, {alice, bob});
  const auto document = server->group_profile(group);
  // TS 24.379 10.1.1.4.2 p2 5)a), TS 24.379 10.1.2.4.1.1 p2 4)a): "shall retrieve the necessary group document(s) from
  // the group management server for the group identity contained in the SIP INVITE request".
  check(document.at("members") == Json::array({alice, bob}), "the group document from the GMS");
  check(throws([&] { (void)server->group_profile(other_group); }), "no document at the GMS: none used");
}

//------------------------------------------------------------------------------
// TS 24.379 6.3.3.5.1 p3: TNG3 (group call timer) not started without <on-network-maximum-duration> in the group
// document (McServer::group_call_policy, parse_group_document).
void GroupCallTimerFromDocument() {
  auto server = make_server();
  const auto duration = [&](const Json &profile) {
    return server->group_call_policy(profile).value("maximum_duration_ms", 3600000u);
  };
  const auto read = [](const std::string &elements) {
    return parse_group_document(
        "<?xml version=\"1.0\"?><ls:group xmlns:ls=\"urn:oma:xml:poc:list-service\" xmlns:oxe=\"urn:oma:xml:xdm:"
        "extensions\" xmlns:gi=\"urn:3gpp:ns:mcpttGroupInfo:1.0\"><ls:list-service uri=\"" +
        group + "\"><ls:list><ls:entry uri=\"" + alice + "\"><gi:mcptt-mcptt-id uri=\"" + alice +
        "\"/></ls:entry></ls:list><oxe:supported-services><oxe:service "
        "enabler=\"urn:urn-7:3gpp-service.ims.icsi.mcptt\"/></oxe:supported-services>" +
        elements + "</ls:list-service></ls:group>");
  };
  const auto none = read("");
  // TS 24.379 6.3.3.5.1 p3: "If the <on-network-maximum-duration> element is not present in the group document [...]
  // the controlling MCPTT function shall not start timer TNG3".
  check(none.value("no_maximum_duration", false) && duration(none) == 0,
        "a prearranged group document without <on-network-maximum-duration>: no TNG3");
  const auto with = read("<gi:on-network-maximum-duration>PT60S</gi:on-network-maximum-duration>");
  check(!with.contains("no_maximum_duration") && duration(with) == 60000,
        "with <on-network-maximum-duration>: TNG3 of its value");
  check(duration({{"type", "chat"}}) == 0, "chat group without a maximum duration: no TNG3");
}

//------------------------------------------------------------------------------
// TS 24.379 7.3.2 p2 5), TS 24.379 7.3.3 p3 5)c): a Resource-Share "supported" in the message/sip body of the
// third-party REGISTER: the registration of the public user identity the binding is keyed by is recorded with the UE's
// +g.3gpp.registration-token and that resource sharing is supported (McServer::record_core_registration).
void ResourceShareRegistration() {
  auto server = make_server();
  const auto register_with = [&](const std::string &resource_share) {
    SipMessage message;
    message.method = "REGISTER";
    message.headers = {{"Contact", "<sip:ue@192.0.2.1:5060>;+g.3gpp.registration-token=\"7f3a\""}};
    message.parts = {{"message/sip", "REGISTER sip:mcx.test SIP/2.0\r\nCall-ID: reg-1\r\n" + resource_share +
                                         "Content-Length: 0\r\n\r\n"}};
    server->record_core_registration(message, alice_sip);
    return server->core_registrations_.at(alice_sip);
  };
  const auto shared = register_with("Resource-Share: supported\r\n");
  check(shared.resource_sharing && shared.registration_token == "7f3a" && shared.call_id == "reg-1",
        "registration with resource sharing and the UE's registration token");
  check(!register_with("").resource_sharing, "without Resource-Share");
}

//------------------------------------------------------------------------------
// TS 24.379 7.3.2 p2 2c) (service authorisation by the third-party REGISTER) and TS 24.379 7.3.3 p3 3c) (by the
// PUBLISH), both binding in McServer::bind_authorized_user: "if the <gw-mcptt-usage> element is present and set to
// true, the MCPTT server shall determine that the MCPTT client is using an MCPTT gateway UE".
void GatewayUeDetermined() {
  auto server = make_server();
  const auto authorise = [&](const std::string &info_xml, const std::string &etag) {
    const auto info = parse_service_info(info_xml, mcptt_service);
    SipResponse response;
    response.status_code = 200;
    const auto old = server->users_.find(alice_sip);
    server->bind_authorized_user({{"mcptt_id", alice}, {"exp", std::time(nullptr) + 600}}, info, alice_sip, old, etag,
                                 false, std::nullopt, "", "", response);
    return server->users_.at(alice_sip);
  };
  const std::string head = "<?xml version=\"1.0\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\"><mcptt-Params>"
                           "<mcptt-client-id type=\"Normal\"><mcpttString>client-alice</mcpttString>"
                           "</mcptt-client-id>";
  const std::string tail = "</mcptt-Params></mcpttinfo>";
  const auto gateway = authorise(head + "<gw-mcptt-usage>true</gw-mcptt-usage>" + tail, "");
  // TS 24.379 7.3.2 p2 2c), TS 24.379 7.3.3 p3 3c): <gw-mcptt-usage> true: the client uses a gateway UE.
  check(gateway.gateway_ue, "<gw-mcptt-usage> true: gateway UE determined");
  check(!authorise(head + "<gw-mcptt-usage>false</gw-mcptt-usage>" + tail, gateway.auth_etag).gateway_ue,
        "<gw-mcptt-usage> false: no gateway UE");
  check(!authorise(head + tail, server->users_.at(alice_sip).auth_etag).gateway_ue,
        "no <gw-mcptt-usage>: no gateway UE");
}

//------------------------------------------------------------------------------
// The controlling function's cache of the SIP feature tags of the Contact it receives (McServer::contact_of_invite,
// McServer::contact_of_answer, McServer::supported_contact_tags; Leg::contact_tags), with the MCPTT feature tags.
void ContactFeatureTagsCached() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  const auto tags = McServer::supported_contact_tags(
      "<sip:alice@192.0.2.1:5060;transport=tcp>;+g.3gpp.mcptt;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims."
      "icsi.mcptt\";audio;+sip.instance=\"<urn:uuid:1>\";expires=600;+g.3gpp.unknown-tag");
  check(tags == std::map<std::string, std::string>{{"g.3gpp.mcptt", ""},
                                                   {"g.3gpp.icsi-ref", "urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt"},
                                                   {"audio", ""}},
        "the supported feature tags of a Contact");
  auto session = std::make_shared<McServer::Session>();
  session->group = group;
  session->uri = "sip:mcptt@mcx.test;mcptt-session=tags";
  const auto leg_of = [&](const std::string &dialog, const std::string &user) {
    auto leg = std::make_shared<McServer::Leg>();
    leg->dialog = dialog;
    leg->user = user;
    leg->session = session;
    server->add_leg(leg);
    return leg;
  };
  const auto origin = leg_of("call-origin", alice);
  auto invite = request_from(alice_sip);
  invite.dialog_id = "call-origin";
  invite.headers.push_back({"To", "<sip:mcptt@mcx.test>"});
  invite.headers.push_back({"Contact", "<sip:alice@192.0.2.1:5060>;+g.3gpp.mcptt;audio;expires=60"});
  server->contact_of_invite(invite);
  // TS 24.379 6.3.3.2.2 p1: "On receipt of an initial SIP INVITE request the controlling MCPTT function shall cache SIP
  // feature tags, if received in the Contact header field and if the specific feature tags are supported."
  check(origin->contact_tags &&
            *origin->contact_tags == std::map<std::string, std::string>{{"g.3gpp.mcptt", ""}, {"audio", ""}},
        "the initial INVITE's supported Contact feature tags cached");
  auto reinvite = invite;
  reinvite.headers = {{"To", "<sip:mcptt@mcx.test>;tag=abc"}, {"Contact", "<sip:alice@192.0.2.1:5060>;video"}};
  server->contact_of_invite(reinvite);
  check(origin->contact_tags->contains("g.3gpp.mcptt") && !origin->contact_tags->contains("video"),
        "a re-INVITE's Contact does not replace the cache");
  const auto invited = leg_of("call-invited", bob);
  SipResponse ringing;
  ringing.status_code = 180;
  ringing.dialog_id = "call-invited";
  ringing.headers = {{"CSeq", "1 INVITE"}, {"Contact", "<sip:bob@192.0.2.3:5060>;+g.3gpp.mcptt"}};
  server->contact_of_answer(ringing);
  check(!invited->contact_tags, "a provisional response caches nothing");
  SipResponse ok = ringing;
  ok.status_code = 200;
  ok.headers = {{"CSeq", "1 INVITE"},
                {"Contact", "<sip:bob@192.0.2.3:5060>;+g.3gpp.mcptt;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims."
                            "icsi.mcptt\";+g.3gpp.other"}};
  server->contact_of_answer(ok);
  // TS 24.379 6.3.3.1.3.1 p1 2): on the 200 (OK) to the initial outgoing INVITE the controlling function "shall cache
  // SIP feature tags, if received in the Contact header field, and if the specific feature tags are supported".
  check(invited->contact_tags &&
            *invited->contact_tags ==
                std::map<std::string, std::string>{{"g.3gpp.mcptt", ""},
                                                   {"g.3gpp.icsi-ref", "urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt"}},
        "the 200 (OK)'s supported Contact feature tags cached");
  SipResponse later = ok;
  later.headers = {{"CSeq", "3 INVITE"}, {"Contact", "<sip:bob@192.0.2.3:5060>;audio"}};
  server->contact_of_answer(later);
  check(!invited->contact_tags->contains("audio"), "the cache is that of the initial INVITE's 200 (OK)");
}

//------------------------------------------------------------------------------
// The Resource-Priority of a request at the controlling MCPTT function (McServer::validate_priority): the header is
// checked against the values of the service configuration and the call's state, a value the state does not authorise
// refused with 403. TS 24.379 10.1.1.4.2 p2 14)d), TS 24.379 10.1.1.4.2 p2 15)c) (initial INVITE),
// TS 24.379 10.1.1.4.5.1 p1 9) (INVITE to an ongoing session): "shall check if a Resource-Priority header field is
// included in the incoming SIP INVITE request and may apply any preferential treatment". In the combined server the
// participating function's check of the same request is this one: TS 24.379 10.1.1.3.6 p2 1) (prearranged group
// call), TS 24.379 10.1.2.3.1.4 p2 1) (the chat group call's re-INVITE).
void GroupResourcePriority() {
  auto server = make_server();
  no_diameter(*server);
  serve_user(*server, alice, alice_sip, {group});
  serve_user(*server, bob, bob_sip, {group});
  services->user_profile(alice, {{"group_call", {{"emergency", true}, {"imminent", true}, {"emergency_cancel", true}}}});
  services->user_profile(bob, {{"group_call", Json::object()}});
  const Json profile = {{"allow_emergency_call", true}, {"allow_imminent_peril", true}, {"priority_policy", Json::object()}};
  const auto attempt = [&](const std::string &sip, std::optional<bool> emergency, const std::string &priority,
                           const std::string &type = "prearranged") {
    auto message = request_from(sip);
    message.parts = {{"application/sdp", "v=0\r\n"}};
    if (!priority.empty()) message.headers.push_back({"Resource-Priority", priority});
    McpttInfo info;
    info.request_uri = group;
    info.session_type = type;
    info.emergency = emergency;
    if (emergency == true) info.alert = false;
    SipResponse response;
    response.status_code = 200;
    std::optional<McpttInfo> correction;
    const bool admitted = server->validate_priority(message, server->users_.at(sip), profile, info, response, correction);
    return std::pair{admitted, response.status_code};
  };
  check(attempt(alice_sip, true, "mcpttp.15").first, "an emergency call with the emergency value");
  check(attempt(alice_sip, std::nullopt, "mcpttp.5").first, "a call with the normal value");
  const auto refused = attempt(alice_sip, std::nullopt, "mcpttp.15");
  check(!refused.first && refused.second == 403, "the emergency value without an emergency: 403");
  const auto unknown = attempt(alice_sip, std::nullopt, "mcpttp.9");
  check(!unknown.first && unknown.second == 403, "a value not configured: 403");
  const auto unauthorised = attempt(bob_sip, true, "mcpttp.15");
  check(!unauthorised.first && unauthorised.second == 403, "an emergency call the user may not make: 403");
  check(attempt(alice_sip, true, "mcpttp.15", "chat").first, "a chat group call's emergency value");
  const auto chat_refused = attempt(alice_sip, std::nullopt, "mcpttp.15", "chat");
  check(!chat_refused.first && chat_refused.second == 403, "a chat group call's value its state does not authorise");
}

//------------------------------------------------------------------------------
// TS 24.379 10.1.1.3.1.1 p2 3) (McServer::invite_request): "if through local policy in the participating MCPTT function,
// the user identified by the MCPTT ID is not authorised to initiate prearranged group calls, shall reject the "SIP
// INVITE request for originating participating MCPTT function" with a SIP 403 (Forbidden) response" with warning 109.
void PrearrangedCallsNotAuthorised() {
  auto server = make_server(server_config({{"local_policy", {{"no_prearranged_group_calls", {alice}}}}}));
  auto &user = serve_user(*server, alice, alice_sip, {group});
  McpttInfo info;
  info.request_uri = group;
  info.session_type = "prearranged";
  auto message = request_from(alice_sip);
  message.dialog_id = "prearranged-1";
  message.parts = {{mcptt_service.info_mime, service_info_xml(info, mcptt_service)}};
  SipResponse response;
  response.status_code = 200;
  server->invite_request(message, user, response);
  check(response.status_code == 403 && response.headers.size() == 1 && response.headers[0].name == "Warning" &&
            response.headers[0].value.find("\"109 user not authorised to make prearranged group calls\"") !=
                std::string::npos,
        "a user local policy does not authorise: 403 with warning 109");
}

//------------------------------------------------------------------------------
// TS 24.379 6.2.10 p3: "The floor control server shall generate globally unique SSRC to avoid collision of SSRC": the
// floor control SSRC of every leg this server makes (McServer::make_leg: local_media's random SSRC, never the one the
// user offered) differs from those of the other legs and sessions and from the clients'.
void FloorSsrcsUnique() {
  auto server = make_server();
  std::set<std::uint32_t> seen;
  std::vector<std::shared_ptr<McServer::Leg>> legs;
  for (int call = 0; call < 8; ++call) {
    auto session = std::make_shared<McServer::Session>();
    session->group = group + std::to_string(call);
    session->uri = "sip:mcptt@mcx.test;session=" + std::to_string(call);
    services->group_document(session->group, {alice, bob, carol});
    for (const auto &user : {alice, bob, carol}) {
      const std::uint32_t offered = 0x1000u + static_cast<std::uint32_t>(call);
      auto leg = server->make_leg(user, session, offered);
      leg->dialog = session->uri + user;
      server->add_leg(leg);
      check(leg->local.floor_ssrc != 0 && leg->local.floor_ssrc != offered, "the floor SSRC is not the client's");
      check(seen.insert(leg->local.floor_ssrc).second, "the floor SSRC of every leg and session is its own");
      legs.push_back(std::move(leg));
    }
  }
}
//------------------------------------------------------------------------------
// TS 24.379 6.3.2.1.6 p1 4): the participating MCPTT function "shall include a P-Asserted-Identity header field in
// the outgoing SIP BYE request set to the public service identity of the participating MCPTT function": the SIP
// engine of the MCPTT server asserts its PSI (the "service_uri", McServer's SipConfig::asserted_identity) on each BYE
// it sends that names no P-Asserted-Identity of its own (asserts_identity; the wire of test_sip's
// test_asserted_identity).
void ByeAssertsServiceIdentity() {
  auto server = make_server();
  const auto &config = server->sip_.impl_->config;
  check(config.asserted_identity == "<sip:mcptt@mcx.test>", "the asserted identity is the server's PSI");
  check(asserts_identity(config, "BYE", {}) && asserts_identity(config, "BYE", {{"Reason", "SIP;cause=200"}}),
        "a BYE of the server asserts its PSI");
}
//------------------------------------------------------------------------------
// The temporary group call's 'G: Initialising' state of the floor control server (TS 24.380 clause 6.3.4.8) as the
// controlling MCPTT function ends it (McServer::floor_initialising_check, run as each invited constituent group's
// final SIP response comes in). TS 24.379 10.1.1.4.2 p14: "then the controlling MCPTT function shall indicate to the
// media plane that all final responses are received": while a constituent group's invitation is unanswered the
// media plane stays initialising; once every final response is in, it is told (MediaPlaneController::initialised,
// event floor_initialised) and leaves the state.
void AllFinalResponsesToMediaPlane() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip, {group});
  auto session = std::make_shared<McServer::Session>();
  session->group = group;
  session->uri = "sip:mcptt@mcx.test;session=tgi";
  session->members = {alice, bob};
  session->arbitrator = server->make_media_control(session->members, server->floor_options());
  session->floor_initialising = session->temporary_group = true;
  server->sessions_[group] = session;
  const auto leg_of = [&](const std::string &dialog, const std::string &user, const std::string &constituent) {
    auto leg = std::make_shared<McServer::Leg>();
    leg->dialog = dialog;
    leg->user = user;
    leg->session = session;
    leg->constituent = constituent;
    server->add_leg(leg);
    return leg;
  };
  auto origin = leg_of("tgi-origin", alice, "");
  origin->origin = true;
  origin->active = true;
  auto constituent = leg_of("tgi-constituent", bob, other_group);
  Events events;
  server->floor_initialising_check(session);
  check(session->floor_initialising && events.of("floor_initialised").empty(),
        "a constituent group's final response outstanding: the media plane stays initialising");
  constituent->active = true; // its 200 (OK)
  server->floor_initialising_check(session);
  check(!session->floor_initialising && events.of("floor_initialised").size() == 1,
        "all final responses received: the media plane is told and leaves 'G: Initialising'");
}
} // namespace

int main() {
  return run_tests("mcptt server tests", {
                                             {"harness", ServerConstructed},
                                             {"calling user", CallingUserFromAssertedIdentity},
                                             {"service authorisation", ServiceAuthorisationBinding},
                                             {"service settings", ServiceSettingsPublish},
                                             {"multiplex support", MultiplexSupportSetting},
                                             {"body protection", ClientBodyProtection},
                                             {"log-off", ServiceLogOff},
                                             {"affiliation", AffiliationDetermination},
                                             {"emergency state", GroupEmergencyState},
                                             {"imminent peril state", GroupImminentPerilState},
                                             {"TNG1", AcknowledgedCallTimer},
                                             {"group call ongoing", GroupCallOngoing},
                                             {"group document kind", GroupDocumentKind},
                                             {"group document", GroupDocumentRetrieved},
                                             {"TNG3 from the document", GroupCallTimerFromDocument},
                                             {"Resource-Share", ResourceShareRegistration},
                                             {"gateway UE", GatewayUeDetermined},
                                             {"Contact feature tags", ContactFeatureTagsCached},
                                             {"Resource-Priority", GroupResourcePriority},
                                             {"prearranged calls not authorised", PrearrangedCallsNotAuthorised},
                                             {"floor SSRCs unique", FloorSsrcsUnique},
                                             {"BYE asserts the PSI", ByeAssertsServiceIdentity},
                                             {"all final responses to the media plane", AllFinalResponsesToMediaPlane},
                                         });
}
