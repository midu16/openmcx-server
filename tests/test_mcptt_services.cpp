//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCPTT server (McpttServer on the shared core McServer) driven member function by member function (harness
// tests/support/mcptt_server_harness.hpp): what its controlling and participating MCPTT functions keep for themselves
// in the call services and the management of TS 24.379: the calling and called users' bindings, the affiliation
// entries, the functional alias entries and bindings, the regroups, the private call's emergency state, the transfer
// and forwarding mappings, the ambient listening call's cache, the ad hoc group call and the group's emergency alert.
// The MCPTT counterparts of the shared-code checks of tests/test_mcvideo_server.cpp.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19), TS 24.484 V19.4.0 (Rel-19).

#include "support/mcptt_server_harness.hpp"

using namespace mcx;
using namespace mcptt_test;

namespace {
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
// Helper: an emergency alert location (TS 24.379 annex F.3).
EmergencyLocation somewhere() {
  EmergencyLocation location;
  location.latitude = 100;
  location.longitude = 200;
  return location;
}

//------------------------------------------------------------------------------
// Helper: a request of a served user carrying an application/vnd.3gpp.mcptt-info+xml body (and a location-info body
// when located).
SipMessage request_with_info(const std::string &sip, const std::string &method, const McpttInfo &info,
                             bool located = false) {
  auto message = request_from(sip, method);
  message.parts = {{mcptt_service.info_mime, mcptt_info_xml(info)}};
  if (located) message.parts.push_back({mcptt_location_mime, emergency_location_xml(somewhere())});
  return message;
}

//------------------------------------------------------------------------------
// The calling user of a request reaching the participating (or combined) MCPTT function: the MCPTT ID bound to the
// public user identity the SIP core asserts, while its service authorisation lasts; any other request is refused
// (McServer::authenticated).
void CallingUserFromAssertedIdentity() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  auto &expired = serve_user(*server, bob, bob_sip);
  expired.expires = std::time(nullptr) - 1;
  for (const auto *method : {"MESSAGE", "INVITE"}) {
    // TS 24.379 12.1.2.1 p1 2), TS 24.379 12.1A.2.1 p1 2), TS 24.379 12.1A.2.7 p1 2) (SIP MESSAGE);
    // TS 24.379 17.3.2.1.1 p2 2), TS 24.379 17.3.5.1.1 p1 2) (SIP INVITE and re-INVITE); at the controlling function
    // of the combined server: TS 24.379 17.4.4.1.1 p1 5): "shall determine the MCPTT ID of the calling user from the
    // public user identity in the P-Asserted-Identity header field".
    check(server->authenticated(request_from(alice_sip, method)).id == alice,
          "the calling user's MCPTT ID from P-Asserted-Identity");
    check(throws([&] { (void)server->authenticated(request_from(carol_sip, method)); }),
          "an identity bound to no MCPTT ID accepted");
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
// The terminating participating function finds the called user's binding by the MCPTT ID of <mcptt-request-uri> of
// the request's MCPTT-Info (message_info, McServer::by_id: the binding of clause 7.3.3 step 5) a)).
void BindingOfTheCalledUser() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  for (const auto *method : {"MESSAGE", "INVITE"}) {
    McpttInfo info;
    info.request_uri = bob;
    const auto read = message_info(request_with_info(alice_sip, method, info), mcptt_service);
    const auto *found = server->by_id(read.request_uri);
    // TS 24.379 12.1.2.2 p2 2), TS 24.379 12.1.2.3 p1 2), TS 24.379 12.1A.2.2 p2 2), TS 24.379 12.1A.2.3 p1 2),
    // TS 24.379 12.1A.2.8 p1 2) (SIP MESSAGE), TS 24.379 17.3.2.1.2 p2 4) (SIP INVITE): "shall use the MCPTT ID present
    // in the <mcptt-request-uri> element [...] to retrieve the binding between the MCPTT ID and public user identity".
    check(found && found->sip == bob_sip && found->id == bob, "binding of the called MCPTT ID");
  }
  check(server->by_id(carol) == nullptr, "an MCPTT ID without binding");
}

//------------------------------------------------------------------------------
// The affiliation entries of the MCPTT server (McServer::users_ with the ServedUser entries, affiliated(),
// affiliation_status()).
void AffiliationDetermination() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip, {group});
  serve_user(*server, bob, bob_sip);
  // TS 24.379 9.2.2.2.11 p2 1), TS 24.379 9.2.2.2.11 p2 2), TS 24.379 9.2.2.2.11 p2 3), TS 24.379 9.2.2.2.11 p2 3)a):
  // the user entry of the originator, its client entry, the group entry of the targeted group: affiliated.
  check(server->affiliated(alice, group), "affiliated: the group entry of the user's client");
  // TS 24.379 9.2.2.2.11 p2 3)c): no group entry for the targeted group: not affiliated.
  check(!server->affiliated(alice, other_group), "no group entry: not affiliated");
  check(!server->affiliated(bob, group), "another user's entries");
  // TS 24.379 9.2.2.2.11 p2 1)a), TS 24.379 9.2.2.2.11 p2 2)a): no user entry (or client entry): not affiliated.
  check(!server->affiliated(carol, group), "no user entry: not affiliated");
  // TS 24.379 9.2.2.2.2 p1, TS 24.379 9.2.2.2.2 p2 1), TS 24.379 9.2.2.2.2 p2 2), TS 24.379 9.2.2.2.2 p3 1),
  // TS 24.379 9.2.2.2.2 p3 2), TS 24.379 9.2.2.2.2 p4 1): the list of user information entries, one per MCPTT ID, each
  // with its client entry (the MCPTT client ID) holding its group entries by MCPTT group ID.
  check(server->by_id(alice) == &user && server->by_id(alice)->client == user.client &&
            server->by_id(alice)->groups.contains(group) && server->by_id(bob) != server->by_id(alice),
        "one user entry per MCPTT ID with its client entry and its group entries");
  // TS 24.379 9.2.2.2.5 p1 1)a), TS 24.379 9.2.2.2.5 p1 1)b), TS 24.379 9.2.2.2.5 p1 2): the affiliation status
  // notified for a served user is that of the user entry of its MCPTT ID, with the list of its client entries.
  const auto status = affiliation_status(mcptt_service, user, "pid-1");
  check(status.user_id == alice && status.client_id == user.client && status.groups == std::vector<std::string>{group},
        "the served user's entry, its client entry and its group entries");
  // TS 24.379 9.2.2.2.2 p4 3): the entries end with their expiration time (that of the binding).
  user.expires = std::time(nullptr) - 1;
  check(!server->affiliated(alice, group), "entries past their expiration time");
}

//------------------------------------------------------------------------------
// The implicit affiliation of a group call or emergency alert's originator and its cancellation
// (McServer::begin_implicit_affiliation, end_implicit_affiliation).
void ImplicitAffiliationCancelled() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip, {other_group});
  serve_user(*server, bob, bob_sip, {group});
  services->group_document(group, {alice, bob});
  McpttInfo info;
  info.request_uri = group;
  info.session_type = "prearranged";
  info.emergency = true;
  const auto implicit = server->begin_implicit_affiliation(*server->by_id(alice), info, false);
  check(implicit == group && server->affiliated(alice, group), "implicit affiliation of the originator");
  // TS 24.379 9.2.2.2.12 p2 7)b)ii): the new group information entry is "affiliating" until the controlling
  // function's answer (clause 9.2.2.2.13).
  check(server->by_id(alice)->entries.at(group).status == AffiliationState::affiliating,
        "the new group information entry is affiliating");
  server->end_implicit_affiliation(alice, group, false);
  // TS 24.379 9.2.2.2.14 p2 1)a), TS 24.379 9.2.2.2.14 p2 1)b), TS 24.379 9.2.2.2.14 p2 1)c) (participating), and
  // TS 24.379 9.2.2.3.11 p2 1)a), TS 24.379 9.2.2.3.11 p2 1)b), TS 24.379 9.2.2.3.11 p2 1)c) (the server owning the
  // group): the entry removed is that of the targeted group, of the client and of the user of the request, no other.
  check(!server->affiliated(alice, group) && server->affiliated(alice, other_group) && server->affiliated(bob, group),
        "only the entry of that user, client and group is removed");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.15 (McServer::configured_affiliation): after its service authorisation the user is
// affiliated to the groups of its profile's <ImplicitAffiliations> of which it is a member.
void ConfiguredAffiliation() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  services->group_document(group, {alice, bob});
  services->user_profile(alice, {{"implicit_affiliations", {group}}});
  server->configured_affiliation(alice_sip);
  auto *user = server->by_id(alice);
  check(server->affiliated(alice, group) && user->entries.at(group).status == AffiliationState::affiliated,
        "implicit affiliation to the configured group");
  // Every configured group already has a live entry: step 8 b adds no new entry.
  const auto held = user->entries.at(group);
  user->entries.at(group).expires = held.expires - 1000; // a mark: steps 10 and 11 (apply_affiliation) would reset it
  server->configured_affiliation(alice_sip);
  // TS 24.379 9.2.2.2.15 p2 8)c), TS 24.379 9.2.2.2.15 p2 8)c)i): no new entry in the candidate list: it is discarded,
  // the user's groups and entries are those of before.
  check(user->groups == std::set<std::string>{group} && user->entries.size() == 1 &&
            user->entries.at(group).status == AffiliationState::affiliated &&
            user->entries.at(group).next_publish == held.next_publish,
        "no new entry: the candidate list discarded, the entries kept");
  // TS 24.379 9.2.2.2.15 p2 8)c)ii): the remaining steps are skipped: no new expiration time (steps 10 and 11).
  check(user->entries.at(group).expires == held.expires - 1000, "no new entry: the remaining steps skipped");
}

//------------------------------------------------------------------------------
// The group's status with the user that last changed it (McServer::apply_priority, group_dynamic_data).
void GroupStatusChanger() {
  auto server = make_server();
  McpttInfo emergency;
  emergency.emergency = true;
  emergency.alert = true;
  server->apply_priority(group, alice, emergency, Json::object(), somewhere());
  McpttInfo second;
  second.emergency = true;
  server->apply_priority(group, bob, second, Json::object());
  const auto &state = server->priorities_.at(group);
  // TS 24.379 9.2.2.3.2 p2 2): "the status of the MCPTT group [...] along with the MCPTT ID of the user that last
  // changed the status".
  check(state.emergency && state.status_by == bob && server->group_dynamic_data(group).status_changer == bob,
        "the group status kept with the user that last changed it");
}

//------------------------------------------------------------------------------
// Functional alias activations at the MCPTT server (the combined server serves the users and owns the aliases:
// McServer::functional_aliases_, AliasRegistry).
void FunctionalAliasEntries() {
  auto server = make_server();
  const Json definition = {{alias_user_list(Service::mcptt), {alice, bob}}, {"max_simultaneous_activations", 2}};
  const AliasAdmissionRules rules{Service::mcptt, false, true, false, [] { return false; }};
  auto change = server->functional_aliases_.change();
  // TS 24.379 9A.2.2.2.3 p2 11): a copy of the list of the user's functional alias entries is the served list.
  check(change.next == server->functional_aliases_.activations(), "a copy of the served list");
  check(AliasRegistry::admit(change, "sip:fa-1@mcx.test", alice, definition, rules) == AliasAdmission::Admitted &&
            AliasRegistry::admit(change, "sip:fa-2@mcx.test", alice, definition, rules) == AliasAdmission::Admitted,
        "activations admitted");
  // TS 24.379 9A.2.2.2.3 p2 11): the copy is changed, not the served list, until committed.
  check(!server->functional_alias_active("sip:fa-1@mcx.test", alice), "the copy is not the served list");
  server->functional_aliases_.commit(std::move(change));
  auto more = server->functional_aliases_.change();
  check(AliasRegistry::admit(more, "sip:fa-1@mcx.test", bob, definition, rules) == AliasAdmission::Admitted &&
            AliasRegistry::admit(more, "sip:fa-1@mcx.test", carol, definition, rules) == AliasAdmission::NotListed,
        "one user admitted, one refused");
  server->functional_aliases_.commit(std::move(more));
  // TS 24.379 9A.2.2.3.2 p1, TS 24.379 9A.2.2.3.2 p2 1), TS 24.379 9A.2.2.3.2 p2 2), TS 24.379 9A.2.2.3.2 p3 1): a
  // list of functional alias entries, one per functional alias ID, each with its list of user entries by MCPTT ID.
  check(server->functional_alias_users("sip:fa-1@mcx.test") == std::vector<std::string>{alice, bob} &&
            server->functional_alias_users("sip:fa-2@mcx.test") == std::vector<std::string>{alice},
        "the user entries of each alias entry");
  // TS 24.379 9A.2.2.3.5 p1 1)a), TS 24.379 9A.2.2.3.5 p1 1)b), TS 24.379 9A.2.2.3.5 p1 2)a),
  // TS 24.379 9A.2.2.3.5 p1 2)b): the entry of the served alias, and in it the entry of the handled MCPTT ID.
  check(server->functional_alias_active("sip:fa-1@mcx.test", bob) &&
            !server->functional_alias_active("sip:fa-2@mcx.test", bob),
        "the entry of the handled user in the served alias's entry");
  // TS 24.379 9A.2.2.2.2 p1, TS 24.379 9A.2.2.2.2 p2 1), TS 24.379 9A.2.2.2.2 p2 2), TS 24.379 9A.2.2.2.2 p3 1),
  // TS 24.379 9A.2.2.2.3 p2 10)a), TS 24.379 9A.2.2.2.3 p2 10)b): per served MCPTT ID its functional alias entries by
  // functional alias ID: the served user's entry.
  std::set<std::string> of_alice;
  for (const auto &[alias, ids] : server->functional_aliases_.activations())
    if (std::find(ids.begin(), ids.end(), alice) != ids.end()) of_alice.insert(alias);
  check(of_alice == std::set<std::string>{"sip:fa-1@mcx.test", "sip:fa-2@mcx.test"},
        "the functional alias entries of the user's entry");
  check(server->functional_alias_users("sip:fa-3@mcx.test").empty(), "an alias nobody activated");
}

//------------------------------------------------------------------------------
// A private call to a functional alias at the controlling MCPTT function (McServer::private_call_target,
// first_to_answer_invitees): the users that have activated the called functional alias of the resource list.
void PrivateCallToFunctionalAlias() {
  auto server = make_server();
  auto &caller = serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  serve_user(*server, carol, carol_sip);
  services->user_profile(alice, {{"private_call", {{"allow", true}, {"first_to_answer", true}, {"any_target", true}}}});
  const std::string alias = "sip:fa-call@mcx.test";
  const Json definition = {{alias_user_list(Service::mcptt), {alice, bob, carol}}, {"max_simultaneous_activations", 3}};
  const AliasAdmissionRules rules{Service::mcptt, false, true, false, [] { return false; }};
  auto change = server->functional_aliases_.change();
  for (const auto &id : {alice, bob, carol})
    check(AliasRegistry::admit(change, alias, id, definition, rules) == AliasAdmission::Admitted, "activation");
  server->functional_aliases_.commit(std::move(change));
  McpttInfo info;
  info.session_type = "private";
  info.call_to_functional_alias = true;
  const BodyPart resources{"application/resource-lists+xml", resource_list_xml({alias})};
  {
    SipResponse response;
    PrivateCallRequest request;
    std::vector<std::string> invitees;
    bool exempt = false;
    const auto redirected = server->private_call_target(request_from(alice_sip), caller, info, resources, response,
                                                        request, invitees, exempt);
    // TS 24.379 11.1.1.4.2 p3 8a)a): a private call to a functional alias: the users that activated the called
    // functional alias of the resource list are identified (clause 9A.2.2.2.8): the call is redirected to one of them.
    SipMessage answer;
    answer.content_type = mcptt_service.info_mime;
    answer.body = redirected ? redirected->body : std::string{};
    check(redirected && redirected->status_code == 300 && message_info(answer, mcptt_service).request_uri == bob,
          "redirected to a user that activated the called functional alias");
  }
  {
    SipResponse response;
    std::vector<std::string> invitees;
    bool exempt = false;
    // TS 24.379 11.1.1.4.2 p3 12)a): a first-to-answer call to a functional alias invites every user that activated
    // it (the caller apart).
    check(!server->first_to_answer_invitees(caller, info, resources, response, invitees, exempt) &&
              invitees == std::vector<std::string>{bob, carol},
          "the users that activated the called functional alias invited");
  }
}

//------------------------------------------------------------------------------
// TS 24.379 9A.4.2.3.2 p2 6)a), TS 24.379 9A.4.2.3.2 p2 6)b): the binding of a functional alias to groups stored for
// the user (<binding-ind> "true"), and removed (<binding-ind> "false") (McServer::alias_binding_message).
void FunctionalAliasBinding() {
  auto server = make_server();
  const auto &user = serve_user(*server, alice, alice_sip);
  services->user_profile(alice, {{"functional_alias_binding", true}});
  const auto request = [&](bool binding) {
    auto message = request_from(alice_sip, "MESSAGE");
    message.parts = {{"application/resource-lists+xml", resource_list_xml({group, other_group})}};
    message.headers.push_back(
        {"Accept-Contact", "*;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt\";require;explicit"});
    McpttInfo info;
    info.service["binding-ind"] = binding ? "true" : "false";
    info.service[binding ? "binding-fa-uri" : "unbinding-fa-uri"] = "sip:fa-1@mcx.test";
    return server->alias_binding_message(message, user, info);
  };
  check(request(true).status_code == 200, "binding accepted");
  // TS 24.379 9A.4.2.3.2 p2 6)a): <binding-ind> "true": the binding of the <binding-fa-uri> alias stored for each
  // group of the resource list.
  check(server->alias_bindings_.contains(alice) &&
            server->alias_bindings_.at(alice).at(group) == "sip:fa-1@mcx.test" &&
            server->alias_bindings_.at(alice).at(other_group) == "sip:fa-1@mcx.test",
        "the binding stored for each group");
  // TS 24.379 9A.4.2.3.2 p2 6)b): <binding-ind> "false": the binding of the <unbinding-fa-uri> alias removed.
  check(request(false).status_code == 200 && !server->alias_bindings_.contains(alice), "the binding removed");
}

//------------------------------------------------------------------------------
// Regroups (TS 24.379 clause 16) as the MCPTT server keeps them (McServer::regroup_store, regroup_from_function,
// regroup_affiliated, affiliated).
void RegroupStored() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip, {group});
  serve_user(*server, bob, bob_sip);
  Regroup regroup;
  regroup.action = "create";
  regroup.regroup_uri = "sip:regroup-1@mcx.test";
  regroup.preconfigured_group = "sip:preconfigured@mcx.test";
  regroup.groups = {group};
  regroup.users = {alice};
  auto &stored = server->regroup_store(regroup, alice, true, {}, {});
  // TS 24.379 16.2.3.1 p1 6)b), TS 24.379 16.2.3.1 p1 6)c), TS 24.379 16.2.3.1 p1 6)d): the controlling function of a
  // group regroup stores the constituent groups, the regroup identity and the preconfigured group.
  check(stored.groups == std::vector<std::string>{group} && stored.preconfigured == "sip:preconfigured@mcx.test" &&
            server->regroups_.contains("sip:regroup-1@mcx.test") && server->is_regrouped(group),
        "group regroup stored at the controlling function");
  // A group regroup notice from the controlling function of another server: this server the terminating
  // participating function of alice (McServer::regroup_participating_notice; the SIP engine is not started, so the
  // copy to the user, which comes after the storing, cannot go out).
  server->peers_["controller"] = {};
  Regroup notice;
  notice.action = "create";
  notice.regroup_uri = "sip:regroup-3@mcx.test";
  notice.preconfigured_group = "sip:preconfigured@mcx.test";
  notice.groups = {other_group};
  notice.users = {alice};
  (void)throws([&] {
    (void)server->regroup_participating_notice("controller", regroup_xml(notice, mcptt_service), notice, {});
  });
  check(server->regroups_.contains("sip:regroup-3@mcx.test"), "the notice's regroup stored");
  const auto &relayed = server->regroups_.at("sip:regroup-3@mcx.test");
  // TS 24.379 16.2.2.4 p1 4)a), TS 24.379 16.2.2.4 p1 4)b): the value of <mcptt-regroup-uri> stored as the regroup's
  // identity, that of <preconfigured-group> as the preconfigured group's.
  check(relayed.preconfigured == "sip:preconfigured@mcx.test" && relayed.groups == std::vector<std::string>{other_group},
        "the regroup identity and the preconfigured group stored");
  // TS 24.379 16.2.2.4 p1 3)h): the user of <users-for-regroup> served here is considered affiliated with the regroup.
  check(relayed.affiliated.contains(alice) && server->regroup_affiliated(*server->by_id(alice), "sip:regroup-3@mcx.test"),
        "the user affiliated with the regroup");
  notice.action = "remove";
  notice.users.clear(); // TS 24.379 clause 16.2.2.5 step 3 e): a removal notice has no <users-for-regroup>
  const auto removed = server->regroup_from_function("controller", regroup_xml(notice, mcptt_service), {});
  // TS 24.379 16.2.2.5 p1 3)h): once the regroup is removed, the user is considered de-affiliated from it.
  check(removed.status_code == 200 && !server->regroups_.contains("sip:regroup-3@mcx.test") &&
            !server->affiliated(alice, "sip:regroup-3@mcx.test") &&
            !server->regroup_affiliated(*server->by_id(alice), "sip:regroup-3@mcx.test"),
        "de-affiliated from the removed group regroup");
  // User regroup from the controlling function of another server (this server the terminating participating function).
  Regroup users;
  users.action = "create";
  users.regroup_uri = "sip:regroup-2@mcx.test";
  users.preconfigured_group = "sip:preconfigured@mcx.test";
  users.users = {alice, bob};
  auto response = server->regroup_from_function("controller", regroup_xml(users, mcptt_service), {});
  check(response.status_code == 200, "user regroup accepted");
  const auto &user_regroup = server->regroups_.at("sip:regroup-2@mcx.test");
  // TS 24.379 16.3.2.4 p1 4)a), TS 24.379 16.3.2.4 p1 4)b), TS 24.379 16.3.2.4 p1 4)c): the regroup identity, the
  // preconfigured group and the users of the user regroup stored.
  check(user_regroup.preconfigured == "sip:preconfigured@mcx.test" &&
            user_regroup.users == std::vector<std::string>{alice, bob},
        "regroup identity, preconfigured group and users stored");
  // TS 24.379 16.3.2.4 p1 3)h): each user is affiliated with the regroup.
  check(server->affiliated(alice, "sip:regroup-2@mcx.test") && server->affiliated(bob, "sip:regroup-2@mcx.test"),
        "each user affiliated with the regroup");
  users.action = "remove";
  users.users.clear();
  response = server->regroup_from_function("controller", regroup_xml(users, mcptt_service), {});
  check(response.status_code == 200 && !server->regroups_.contains("sip:regroup-2@mcx.test") &&
            !server->affiliated(alice, "sip:regroup-2@mcx.test"),
        "de-affiliated from the removed user regroup");
}

//------------------------------------------------------------------------------
// The emergency private call at the controlling MCPTT function (McServer::private_call_emergency for the INVITE,
// private_priority_request for a re-INVITE), with the caller's user profile from the CMS.
void PrivateCallEmergency() {
  auto server = make_server();
  auto &caller = serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  services->user_profile(alice, {{"private_call",
                                  {{"emergency", true}, {"emergency_any", true}, {"alert", true}, {"alert_any", true},
                                   {"emergency_cancel", true}, {"alert_cancel", true}}}});
  services->user_profile(bob, {{"private_call", {{"emergency_cancel", true}, {"alert_cancel", true}}}});
  const PrivateCallRequest request{alice, bob, "", ""};
  McpttInfo info;
  info.emergency = true;
  std::vector<std::string> invitees{bob};
  SipResponse response;
  McServer::PriorityState state;
  std::optional<McpttInfo> correction;
  check(!server->private_call_emergency(request_from(alice_sip), caller, info, false, request, invitees, response, state,
                                        correction),
        "emergency private call admitted");
  // TS 24.379 11.1.1.4.2 p3 9)+2a), TS 24.379 11.1.1.4.2 p3 9)+2b): the initiator of the emergency private call
  // cached, in the in-progress emergency private call state with the targeted user.
  check(state.emergency && state.emergency_users == std::set<std::string>{alice},
        "initiator cached, in-progress emergency private call state");
  // re-INVITE of a call not in that state, with an emergency alert: the state and the alert.
  McServer::Session session;
  session.initiator = alice;
  session.private_request = request;
  McpttInfo upgrade;
  upgrade.emergency = true;
  upgrade.alert = true;
  SipResponse upgraded;
  McServer::PriorityState next;
  check(!server->private_priority_request(request_with_info(alice_sip, "INVITE", upgrade, true), caller, upgrade,
                                          session, upgraded, next, correction),
        "re-INVITE upgrade admitted");
  // TS 24.379 11.1.1.4.3 p2 5)a): the in-progress emergency private call state with the target cached;
  check(next.emergency && next.emergency_users.contains(alice), "the in-progress emergency private call state cached");
  // TS 24.379 11.1.1.4.3 p2 5)b): an authorised emergency alert: that the user sent it to the target cached.
  check(next.alerts.contains(alice) && next.alert_locations.contains(alice), "the emergency alert cached");
  next.alerts.insert(bob);
  next.alert_locations[bob] = somewhere();
  session.priority = next;
  // Cancellation by bob for alice's alert (<originated-by>), then by bob for his own.
  McpttInfo cancel;
  cancel.emergency = false;
  cancel.alert = false;
  cancel.originated_by = alice;
  McServer::PriorityState after = session.priority;
  SipResponse cancelled;
  check(!server->private_priority_request(request_from(bob_sip), *server->by_id(bob), cancel, session, cancelled, after,
                                          correction),
        "cancellation admitted");
  // TS 24.379 11.1.1.4.4 p2 4)a): the originator is no longer cached as in the in-progress emergency private call
  // state; TS 24.379 11.1.1.4.4 p2 4)b)i): with <originated-by>, that user's emergency alert cleared.
  check(!after.emergency && after.emergency_users.empty() && !after.alerts.contains(alice) && after.alerts.contains(bob),
        "originator cleared, the <originated-by> user's alert cleared");
  McpttInfo own;
  own.emergency = false;
  own.alert = false;
  McServer::PriorityState last = after;
  // TS 24.379 11.1.1.4.4 p2 4)b)ii): without <originated-by>, the sender's emergency alert cleared.
  check(!server->private_priority_request(request_from(bob_sip), *server->by_id(bob), own, session, cancelled, last,
                                          correction) &&
            last.alerts.empty(),
        "without <originated-by>, the sender's alert cleared");
}

//------------------------------------------------------------------------------
// The private call transfer and forwarding requests at the terminating participating MCPTT function: the SIP MESSAGE
// from a controlling function for a served user (McServer::remember_service_mapping, called by the peer request
// dispatch with the user of <mcptt-request-uri>) and the mapping its later private call is checked against.
void TransferAndForwardingMappings() {
  auto server = make_server();
  serve_user(*server, bob, bob_sip);
  // Transfer: <request-type> "transfer-private-call-request" with the target in <mcptt-called-party-id>.
  McpttInfo transfer;
  transfer.request_uri = bob;
  transfer.called_party = carol;
  transfer.service["request-type"] = "transfer-private-call-request";
  const auto read = message_info(request_with_info(alice_sip, "MESSAGE", transfer), mcptt_service);
  // TS 24.379 11.1.8.3.2 p2 5)a): the target MCPTT ID is extracted from <mcptt-called-party-id>.
  check(read.called_party == carol && read.service.at("request-type") == "transfer-private-call-request",
        "the target of the transfer read from <mcptt-called-party-id>");
  const auto *local = server->by_id(read.request_uri);
  check(local != nullptr, "the user of <mcptt-request-uri>");
  server->remember_service_mapping(local->id, read);
  // TS 24.379 11.1.8.3.2 p2 5)b): the mapping of the MCPTT ID of step 2) (<mcptt-request-uri>) and the target cached.
  check(server->transfer_mappings_.contains(bob) && server->transfer_mappings_.at(bob).target == carol,
        "the transfer mapping cached");
  // Forwarding: <request-type> "forward-private-call-request".
  McpttInfo forwarding;
  forwarding.request_uri = bob;
  forwarding.called_party = dave;
  forwarding.service["request-type"] = "forward-private-call-request";
  forwarding.service["forwarding-target-id"] = dave;
  const auto forward = message_info(request_with_info(alice_sip, "MESSAGE", forwarding), mcptt_service);
  server->remember_service_mapping(server->by_id(forward.request_uri)->id, forward);
  // TS 24.379 11.1.9.3.2 p2 5)b): the mapping of the MCPTT ID of step 2) and the target MCPTT ID cached.
  check(server->forwarding_mappings_.contains(bob) && server->forwarding_mappings_.at(bob).target == dave,
        "the forwarding mapping cached");
}

//------------------------------------------------------------------------------
// Helper: a leg of a call kept off the SIP engine: bound to a pre-established session the server does not have, so
// that its BYE (bye, pre_session_end_call) only reports the dialog disconnected (state).
std::shared_ptr<McServer::Leg> unbound_leg(McpttServer &server, const std::shared_ptr<McServer::Session> &session,
                                           const std::string &user) {
  static unsigned next = 0;
  auto made = std::make_shared<McServer::Leg>();
  made->user = user;
  made->dialog = "leg-" + std::to_string(++next) + "-" + user.substr(4, user.find('.') - 4);
  made->pre_session = "unbound";
  made->session = session;
  server.add_leg(made);
  return made;
}

//------------------------------------------------------------------------------
// The ambient listening call at the controlling MCPTT function (McServer::make_ambient_session): what it caches, and
// that the cache goes with the call (release_ambient, release_departed_leg).
void AmbientListeningCache() {
  auto server = make_server();
  auto &caller = serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  SipMessage message = request_from(alice_sip);
  MediaDescription media;
  media.control = MediaControl::floor;
  message.remote_media = media;
  const PrivateCallRequest request{alice, bob, "", ""};
  const auto remote = server->make_ambient_session(message, caller, "remote-init", request, Json::object());
  // TS 24.379 11.1.6.4.2 p2 7)a), TS 24.379 11.1.6.4.2 p2 7)b), TS 24.379 11.1.6.4.2 p3 6)a),
  // TS 24.379 11.1.6.4.2 p3 6)b): "remote-init": the caller (<mcptt-calling-user-id>) the listening user, the user of
  // the resource list the listened-to user, the type "remote-init" cached (with the session, before its 200 (OK)).
  check(remote->ambient == "remote-init" && remote->listening == alice && remote->listened_to == bob,
        "remote-init: listening user, listened-to user and type cached");
  const auto local = server->make_ambient_session(message, caller, "local-init", request, Json::object());
  // TS 24.379 11.1.6.4.2 p2 8)a), TS 24.379 11.1.6.4.2 p2 8)b), TS 24.379 11.1.6.4.2 p3 7)a),
  // TS 24.379 11.1.6.4.2 p3 7)b): "local-init": the caller the listened-to user, the invited user the listening user,
  // the type "local-init".
  check(local->ambient == "local-init" && local->listening == bob && local->listened_to == alice,
        "local-init: listening user, listened-to user and type cached");
  check(!remote->uri.empty() && remote->uri != local->uri, "a session identity of its own");

  const auto in_ambient_call = [&](const std::string &id) {
    for (const auto &[key, session] : server->sessions_)
      if (session && !session->ambient.empty() && (session->listening == id || session->listened_to == id)) return true;
    return false;
  };
  // Server initiated release (clause 11.1.6.4.3): the listened-to user's BYE first, then the listening user's; the
  // dialogs end with their 200 (OK).
  {
    server->sessions_[remote->group] = remote;
    auto listening = unbound_leg(*server, remote, alice), listened_to = unbound_leg(*server, remote, bob);
    check(in_ambient_call(alice) && in_ambient_call(bob), "the call's cache held");
    server->release_ambient(remote, "administrator-action");
    run_tasks(*server);
    server->state(listened_to->dialog, SipCallState::disconnected, 200);
    run_tasks(*server);
    server->state(listening->dialog, SipCallState::disconnected, 200);
    run_tasks(*server);
    // TS 24.379 11.1.6.4.3 p5 1)a), TS 24.379 11.1.6.4.3 p5 1)b), TS 24.379 11.1.6.4.3 p5 1)c),
    // TS 24.379 11.1.6.4.3 p6 2)a), TS 24.379 11.1.6.4.3 p6 2)b), TS 24.379 11.1.6.4.3 p6 2)c): on the 200 (OK) to the
    // BYEs the cached listened-to user, listening user and ambient listening type are deleted with the call.
    check(!server->sessions_.contains(remote->group) && !in_ambient_call(alice) && !in_ambient_call(bob),
          "the cache deleted after the server initiated release");
  }
  // A participant's BYE (clause 11.1.6.4.4): the other participant's BYE, then the cache deleted.
  {
    server->sessions_[local->group] = local;
    auto listened_to = unbound_leg(*server, local, alice), listening = unbound_leg(*server, local, bob);
    check(in_ambient_call(alice), "the second call's cache held");
    server->state(listening->dialog, SipCallState::disconnected, 200);
    run_tasks(*server);
    server->state(listened_to->dialog, SipCallState::disconnected, 200);
    run_tasks(*server);
    // TS 24.379 11.1.6.4.4 p2 3)a), TS 24.379 11.1.6.4.4 p2 3)b), TS 24.379 11.1.6.4.4 p2 3)c): on the 200 (OK) to the
    // BYE sent to the other participant, the cached listened-to user, listening user and type are deleted.
    check(!server->sessions_.contains(local->group) && !in_ambient_call(alice) && !in_ambient_call(bob),
          "the cache deleted after a participant's BYE");
  }
}

//------------------------------------------------------------------------------
// The new ad hoc group call at the controlling MCPTT function (McServer::adhoc_priority, adhoc_resolve_invitees,
// make_adhoc_session).
void AdhocGroupCall() {
  auto server = make_server();
  auto &caller = serve_user(*server, alice, alice_sip);
  const Json adhoc_policy = {{"emergency", true}, {"imminent", true}};
  {
    SipResponse response;
    std::vector<std::string> invitees{bob, carol, dave, "sip:erin.mcptt@mcx.test"};
    std::map<std::string, std::string> via;
    const auto refused = server->adhoc_resolve_invitees(caller, {}, false, server->adhoc_call_policy(), response,
                                                        invitees, via);
    // TS 24.379 17.4.2.2 p2 6): the number of invited participants is checked against <max-no-participants> (here 3):
    // more are refused (403 with warning 189).
    check(refused && refused->status_code == 403 && refused->headers.size() == 1 &&
              refused->headers[0].value.find("\"189 ") != std::string::npos,
          "too many participants refused with warning 189");
    invitees = {bob, carol, dave};
    check(!server->adhoc_resolve_invitees(caller, {}, false, server->adhoc_call_policy(), response, invitees, via),
          "within the maximum");
  }
  // Emergency.
  McpttInfo info;
  info.adhoc_emergency = true;
  auto message = request_from(alice_sip);
  message.headers.push_back({"Resource-Priority", "mcpttp.15"});
  SipResponse response;
  McServer::PriorityState priority;
  check(!server->adhoc_priority(message, caller, info, adhoc_policy, response, priority), "emergency admitted");
  // TS 24.379 17.4.2.2 p2 14A)a), TS 24.379 17.4.2.2 p2 14A)b)i): the initiator of the emergency ad hoc group call
  // cached, the in-progress emergency ad hoc group state true.
  check(priority.emergency && priority.emergency_users == std::set<std::string>{alice},
        "the initiator of the emergency ad hoc group call cached, the state true");
  const auto before = monotonic_ms();
  const auto session = server->make_adhoc_session(caller, info, false, false, priority, {bob}, {});
  // TS 24.379 17.4.2.2 p2 14A)b)ii): TNG2 started with <group-time-limit> of the service configuration (120 s here).
  check(session->priority.emergency_deadline >= before + 120000 &&
            session->priority.emergency_deadline <= monotonic_ms() + 120000,
        "TNG2 with the service configuration's group time limit");
  // TS 24.379 17.4.2.2 p2 10): the ad hoc group is created with an ad hoc group identity of its own.
  check(session->adhoc && session->group.starts_with("sip:adhoc-") && session->group.ends_with("@mcx.test") &&
            session->members == std::vector<std::string>{alice, bob},
        "the ad hoc group and its identity");
  const auto another = server->make_adhoc_session(caller, {}, false, false, {}, {bob}, {});
  check(another->group != session->group, "each ad hoc group its own identity");
  // Imminent peril.
  McpttInfo peril;
  peril.imminent_peril = true;
  McServer::PriorityState imminent;
  check(!server->adhoc_priority(request_from(alice_sip), caller, peril, adhoc_policy, response, imminent),
        "imminent peril admitted");
  // TS 24.379 17.4.2.2 p2 14B), TS 24.379 17.4.2.2 p2 14B)a), TS 24.379 17.4.2.2 p2 14B)b): not in the emergency
  // state, <imminentperil-ind> "true": the initiator cached, the in-progress imminent peril state true.
  check(imminent.imminent && imminent.imminent_users == std::set<std::string>{alice} && !imminent.emergency,
        "the initiator cached, the imminent peril state true");
  // TS 24.379 17.4.2.2 p2 9A): the Resource-Priority of the INVITE is checked: one the call's state does not authorise
  // is refused.
  McServer::PriorityState normal;
  SipResponse refused;
  const auto rejected = server->adhoc_priority(message, caller, McpttInfo{}, adhoc_policy, refused, normal);
  check(rejected && rejected->status_code == 403, "Resource-Priority not authorised by the call state");
}

//------------------------------------------------------------------------------
// The legs of an ad hoc group call of alice with bob and carol at the controlling function, kept off the SIP engine.
struct AdhocLegs {
  std::shared_ptr<McServer::Session> session;
  std::shared_ptr<McServer::Leg> origin, bob, carol;
};
AdhocLegs adhoc_call(McpttServer &server, McServer::User &caller) {
  AdhocLegs call;
  call.session = server.make_adhoc_session(caller, {}, false, false, {}, {bob, carol}, {});
  server.sessions_[call.session->group] = call.session;
  call.origin = unbound_leg(server, call.session, alice);
  call.origin->origin = true;
  call.origin->awaiting_answer = true;
  call.origin->answer.status_code = 200;
  call.bob = unbound_leg(server, call.session, bob);
  call.carol = unbound_leg(server, call.session, carol);
  call.session->invited = {bob, carol};
  return call;
}

//------------------------------------------------------------------------------
// The controlling MCPTT function of an ad hoc group call: its counter of the SIP 200 (OK) responses of the invited
// members (complete_setup counts the invited members' legs made active by their 200 (OK), leg_confirmed, with the
// originator: "accepted" of call_admitted), and timer TNG3 (supervise_call_timers, maximum_duration_ms).
void AdhocCounterAndGroupCallTimer() {
  auto server = make_server();
  auto &caller = serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  serve_user(*server, carol, carol_sip);
  {
    // The counter counts each member's 200 (OK) (a minimum of the originator and two members, set for the test only,
    // so that the count shows before the call is admitted).
    auto call = adhoc_call(*server, caller);
    call.session->policy["minimum_participants"] = 3;
    Events events;
    // TS 24.379 17.4.2.2 p2 9): the local counter of the SIP 200 (OK) responses of the invited members starts at zero.
    server->complete_setup(call.session);
    check(call.origin->awaiting_answer && events.of("call_admitted").empty(), "no 200 (OK) counted at the start");
    // TS 24.379 17.4.2.1.1 p4 2): each 200 (OK) of an invited member increments the counter by 1.
    server->leg_confirmed(call.bob, call.session);
    server->pending_ = {};
    server->complete_setup(call.session);
    check(call.origin->awaiting_answer && events.of("call_admitted").empty(), "one 200 (OK) of the two needed");
    server->leg_confirmed(call.carol, call.session);
    server->pending_ = {};
    server->complete_setup(call.session);
    const auto admitted = events.of("call_admitted");
    check(!call.origin->awaiting_answer && admitted.size() == 1 && admitted[0].value("accepted", 0) == 3,
          "two 200 (OK) counted");
  }
  {
    // req 24.379:17.4.2.2/p2/13)#3 (its second half): "on expiry of timer TNG3, shall release the MCPTT session".
    auto call = adhoc_call(*server, caller);
    call.session->policy["maximum_duration_ms"] = 1000;
    for (const auto &leg : {call.origin, call.bob, call.carol}) server->leg_confirmed(leg, call.session);
    server->pending_ = {};
    call.origin->awaiting_answer = false;
    const auto now = monotonic_ms();
    call.session->normal_since = call.session->last_media = now;
    server->supervise_call_timers(call.session->group, call.session, now + 999);
    check(server->ended_here_.empty(), "TNG3 running: nothing released before its expiry");
    server->supervise_call_timers(call.session->group, call.session, now + 1000);
    check(server->ended_here_ == std::set<std::string>{call.origin->dialog, call.bob->dialog, call.carol->dialog},
          "TNG3 expired: every participant released");
    run_tasks(*server);
    check(!server->sessions_.contains(call.session->group) && call.session->dialogs.empty(), "the call released");
  }
  {
    // req 24.379:17.4.2.2/p2/13)#3 (its first half): "When the last MCPTT client leaves the MCPTT session, shall stop
    // timer TNG3": the participants leave one after the other (an MCPTT ad hoc group call goes on with one: the second
    // release case of clause 6.3.8.1 does not list it); once the last has left the call is no longer supervised.
    auto call = adhoc_call(*server, caller);
    call.session->policy["maximum_duration_ms"] = 60000;
    for (const auto &leg : {call.origin, call.bob, call.carol}) server->leg_confirmed(leg, call.session);
    server->pending_ = {};
    call.origin->awaiting_answer = false;
    server->state(call.carol->dialog, SipCallState::disconnected, 200);
    run_tasks(*server);
    server->state(call.bob->dialog, SipCallState::disconnected, 200);
    run_tasks(*server);
    check(server->sessions_.contains(call.session->group), "one participant left: the MCPTT ad hoc call goes on");
    server->state(call.origin->dialog, SipCallState::disconnected, 200);
    run_tasks(*server);
    check(!server->sessions_.contains(call.session->group) && call.session->dialogs.empty(),
          "the last participant gone: the call is no longer supervised, TNG3 stopped");
    check(server->ended_here_.empty(), "no BYE from TNG3");
  }
}

//------------------------------------------------------------------------------
// The emergency alert of a group (TS 24.379 clause 12.1.3) at the MCPTT server: implicit affiliation of the sender
// and the alert cache (McServer::begin_implicit_affiliation with an alert, validate_priority, apply_priority).
void GroupEmergencyAlert() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  serve_user(*server, carol, carol_sip);
  services->group_document(group, {alice, bob});
  McpttInfo info;
  info.request_uri = group;
  info.alert = true;
  // TS 24.379 12.1.3.1 p1 4)b)i)I), TS 24.379 12.1.3.1 p1 4)b)i)III): a member is eligible to be implicitly affiliated
  // with the group and is affiliated; a user who is no member is not eligible, not affiliated.
  check(server->begin_implicit_affiliation(*server->by_id(alice), info, true) == group &&
            server->affiliated(alice, group),
        "an eligible sender implicitly affiliated");
  check(server->begin_implicit_affiliation(*server->by_id(carol), info, true).empty() &&
            !server->affiliated(carol, group),
        "a user not eligible is not affiliated");
  McpttInfo alert;
  alert.emergency = true;
  alert.alert = true;
  server->apply_priority(group, alice, alert, Json::object(), somewhere());
  // TS 24.379 12.1.3.1 p1 4)b)iii)A): that the user initiated an emergency alert cached.
  check(server->priorities_.at(group).alerts.contains(alice), "the emergency alert of the user cached");
  McpttInfo cancel;
  cancel.alert = false;
  cancel.originated_by = alice;
  server->apply_priority(group, bob, cancel, Json::object());
  // TS 24.379 12.1.3.2 p1 2)a): a cancellation with <originated-by> clears the cache of that user's alert.
  check(!server->priorities_.at(group).alerts.contains(alice), "the <originated-by> user's alert cleared");
}

//------------------------------------------------------------------------------
// TS 24.379 clause 12.1.3.3 1) b): a SIP MESSAGE cancelling the in-progress emergency group state and the sender's
// emergency alert, no call on the group, by a user allowed to cancel its alert but not the group's emergency state
// (McServer::validate_priority, apply_priority, as group_alert_message runs them).
void EmergencyStateCancellationAlertOnly() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip, {group});
  services->user_profile(alice, {{"group_call", {{"emergency", true}, {"alert", true}, {"alert_cancel", true}}}});
  const Json profile = {{"allow_emergency_call", true}, {"allow_emergency_alert", true},
                        {"priority_policy", Json::object()}};
  McpttInfo alert;
  alert.emergency = true;
  alert.alert = true;
  server->apply_priority(group, alice, alert, profile, somewhere());
  check(server->priorities_.at(group).emergency && server->priorities_.at(group).alerts.contains(alice),
        "the group in the emergency state with alice's alert");
  McpttInfo cancel;
  cancel.request_uri = group;
  cancel.emergency = false;
  cancel.alert = false;
  SipResponse response;
  response.status_code = 200;
  std::optional<McpttInfo> correction;
  bool emergency_kept = false;
  check(server->validate_priority(request_with_info(alice_sip, "MESSAGE", cancel), user, profile, cancel, response,
                                  correction, true, &emergency_kept),
        "the alert cancellation accepted alone");
  server->apply_priority(group, alice, cancel, profile);
  const auto &state = server->priorities_.at(group);
  // TS 24.379 12.1.3.3 p1 1)b)i): the cache of the user's outstanding emergency alert is cleared; the unauthorised
  // emergency state cancellation leaves the group in the emergency state.
  check(!state.alerts.contains(alice) && state.emergency && emergency_kept,
        "the sender's alert cleared, the emergency state kept");
}
} // namespace

//------------------------------------------------------------------------------
// TS 24.379 10.1.1.3.1.1 p2 4), TS 24.379 10.1.1.4.2 p2 2), TS 24.379 10.1.1.4.5.1 p1 3), TS 24.379 10.1.2.3.1.1 p2 4),
// TS 24.379 10.1.2.4.1.1 p2 10), TS 24.379 17.3.2.1.1 p2 5), TS 24.379 17.4.2.2 p2 2), TS 24.379 17.4.4.1.1 p1 3): an
// SDP offer without the MCPTT speech codec (another codec, no rtpmap of AMR-WB, or a static payload type) is refused
// as not acceptable (SdpNotAcceptable, answered 488 (Not Acceptable Here) by the SIP engine), not as a parse error.
void OfferWithoutSpeechCodecNotAcceptable() {
  MediaDescription ptt;
  ptt.address = ptt.floor_address = "192.0.2.1";
  ptt.audio_port = 4000;
  ptt.rtcp_port = 4001;
  ptt.floor_port = 5000;
  ptt.floor_ssrc = 12345;
  ptt.audio_ssrc = 777;
  const auto offer = make_sdp(ptt, 1);
  check(parse_sdp(offer).control == MediaControl::floor, "the AMR-WB offer is accepted");
  const auto not_acceptable = [](const std::string &text) {
    try {
      (void)parse_sdp(text);
    } catch (const SdpNotAcceptable &) {
      return true;
    } catch (const std::exception &) {
    }
    return false;
  };
  const std::string rtpmap = "a=rtpmap:96 AMR-WB/16000/1\r\n";
  const std::string fmtp = "a=fmtp:96 octet-align=0;mode-change-capability=2;max-red=0\r\n";
  check(offer.find(rtpmap) != std::string::npos && offer.find(fmtp) != std::string::npos, "the offer's AMR-WB lines");
  auto pcmu = offer;
  pcmu.replace(pcmu.find(rtpmap), rtpmap.size(), "a=rtpmap:96 PCMU/8000\r\n");
  pcmu.replace(pcmu.find(fmtp), fmtp.size(), "");
  check(not_acceptable(pcmu), "another speech codec: 488");
  auto no_rtpmap = offer;
  no_rtpmap.replace(no_rtpmap.find(rtpmap), rtpmap.size(), "");
  no_rtpmap.replace(no_rtpmap.find(fmtp), fmtp.size(), "");
  check(not_acceptable(no_rtpmap), "no rtpmap of the MCPTT speech codec: 488");
  auto static_type = no_rtpmap;
  const auto media = static_type.find("m=audio 4000 RTP/AVP 96");
  check(media != std::string::npos, "the offer's audio media line");
  static_type.replace(media, 23, "m=audio 4000 RTP/AVP 0");
  check(not_acceptable(static_type), "a static payload type: 488");
}

//------------------------------------------------------------------------------
// RFC 3264 sections 5.1 and 6.1 with TS 26.179 clause 4.1.3 and RFC 4867 section 8.1: an offer of several formats is
// answered with the first AMR-WB one this server can use; those with frame CRCs, robust sorting, interleaving or two
// channels, and the other codecs, are passed over. Protected speech takes the bandwidth-efficient payload type 96.
void SpeechFormatChosenFromSeveral() {
  MediaDescription ptt;
  ptt.address = ptt.floor_address = "192.0.2.1";
  ptt.audio_port = 4000;
  ptt.rtcp_port = 4001;
  ptt.floor_port = 5000;
  ptt.floor_ssrc = 12345;
  const auto base = make_sdp(ptt, 1);
  const auto with = [&](const std::string &profile, const std::string &types, const std::string &lines) {
    auto text = base;
    const auto line = text.find("m=audio 4000 RTP/AVP 96");
    text.replace(line, 23, "m=audio 4000 " + profile + " " + types);
    const auto begin = text.find("a=rtpmap:96"), end = text.find("a=ptime:20");
    check(begin != std::string::npos && end != std::string::npos, "the offer's AMR-WB lines");
    return text.replace(begin, end - begin, lines);
  };
  const auto refused = [](const std::string &text) {
    try {
      (void)parse_sdp(text);
    } catch (const SdpNotAcceptable &) {
      return 488;
    } catch (const std::exception &) {
      return 400;
    }
    return 200;
  };
  auto media = parse_sdp(with("RTP/AVP", "0 101 98 97 99",
                              "a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/16000\r\na=fmtp:101 0-15\r\n"
                              "a=rtpmap:98 amr-wb/16000\r\na=fmtp:98 octet-align=1; crc=1\r\n"
                              "a=rtpmap:97 amr-wb/16000\r\na=fmtp:97 octet-align=1; mode-set=2,0\r\n"
                              "a=rtpmap:99 AMR-WB/16000/1\r\n"));
  check(media.payload_type == 97 && media.octet_aligned && media.mode_set == std::vector<std::uint8_t>({0, 2}),
        "the first usable AMR-WB format of several");
  media = parse_sdp(with("RTP/AVP", "100 99", "a=rtpmap:100 AMR-WB/16000/2\r\na=rtpmap:99 AMR-WB/16000/1\r\n"));
  check(media.payload_type == 99 && !media.octet_aligned && media.mode_set.empty(), "a two-channel format passed over");
  const std::string both = "a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 octet-align=1\r\na=rtpmap:96 AMR-WB/16000\r\n";
  check(parse_sdp(with("RTP/AVP", "104 96", both)).payload_type == 104, "clear speech: the offerer's preference");
  check(parse_sdp(with("RTP/SAVP", "104 96", both)).payload_type == 96, "protected speech: payload type 96");
  check(refused(with("RTP/AVP", "98", "a=rtpmap:98 AMR-WB/16000\r\na=fmtp:98 octet-align=1;robust-sorting=1\r\n")) == 488,
        "only an unusable AMR-WB format: 488");
  check(refused(with("RTP/AVP", "98 98", "a=rtpmap:98 AMR-WB/16000\r\n")) == 400, "a payload type twice: 400");
  check(refused(with("RTP/AVP", "98", "a=rtpmap:97 AMR-WB/16000\r\n")) == 400, "an rtpmap of no listed type: 400");

  // RFC 4867 section 8.1: the mode-set written and the modes two of them share.
  ptt.mode_set = {0, 1, 2};
  const auto limited = make_sdp(ptt, 1);
  check(limited.find("octet-align=0;mode-set=0,1,2;") != std::string::npos && parse_sdp(limited).mode_set == ptt.mode_set,
        "mode-set written and read");
  // RFC 4566 section 6: the packet time asked for, in whole frames and within maxptime.
  const auto ptime = [&](const std::string &value, const std::string &most) {
    auto text = base;
    text.replace(text.find("a=ptime:20"), 10, "a=ptime:" + value);
    return parse_sdp(text.replace(text.find("a=maxptime:240"), 14, "a=maxptime:" + most)).ptime;
  };
  check(ptime("20", "240") == 20 && ptime("60", "240") == 60 && ptime("70", "240") == 60 && ptime("400", "400") == 240 &&
            ptime("100", "40") == 40 && ptime("10", "240") == 20,
        "ptime and maxptime read");
  using Modes = std::vector<std::uint8_t>;
  check(amr_wb_common_modes({}, {}) == Modes{} && amr_wb_common_modes({}, {1}) == Modes{1} &&
            amr_wb_common_modes({0, 2, 8}, {1, 2, 8}) == Modes({2, 8}) && !amr_wb_common_modes({0}, {8}),
        "modes shared by two mode-sets");
}

//------------------------------------------------------------------------------
// TS 24.379 16.2.2.4 p1 4)c): the terminating participating function of a group regroup notice stores the MCPTT IDs of
// <users-for-regroup> as the users of the group regroup.
void GroupRegroupNoticeUsersStored() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  server->peers_["controller"] = {};
  Regroup notice;
  notice.action = "create";
  notice.regroup_uri = "sip:regroup-3@mcx.test";
  notice.preconfigured_group = "sip:preconfigured@mcx.test";
  notice.groups = {other_group};
  notice.users = {alice, bob};
  try {
    (void)server->regroup_participating_notice("controller", regroup_xml(notice, mcptt_service), notice, {});
  } catch (const std::exception &) {
    // The copy to the user cannot go out (the SIP engine is not started); it comes after the storing.
  }
  check(server->regroups_.contains("sip:regroup-3@mcx.test"), "the notice's regroup stored");
  check(server->regroups_.at("sip:regroup-3@mcx.test").users == std::vector<std::string>{alice, bob},
        "the users of <users-for-regroup> stored as the group regroup's users");
}

int main() {
  return run_tests("mcptt services tests", {
                                               {"offer without the speech codec", OfferWithoutSpeechCodecNotAcceptable},
                                               {"speech format chosen from several", SpeechFormatChosenFromSeveral},
                                               {"group regroup notice users", GroupRegroupNoticeUsersStored},
                                               {"calling user", CallingUserFromAssertedIdentity},
                                               {"called user binding", BindingOfTheCalledUser},
                                               {"affiliation", AffiliationDetermination},
                                               {"implicit affiliation", ImplicitAffiliationCancelled},
                                               {"configured implicit affiliation", ConfiguredAffiliation},
                                               {"group status changer", GroupStatusChanger},
                                               {"functional alias", FunctionalAliasEntries},
                                               {"private call to a functional alias", PrivateCallToFunctionalAlias},
                                               {"functional alias binding", FunctionalAliasBinding},
                                               {"regroup", RegroupStored},
                                               {"private call emergency", PrivateCallEmergency},
                                               {"transfer and forwarding mappings", TransferAndForwardingMappings},
                                               {"ambient listening", AmbientListeningCache},
                                               {"ad hoc group call", AdhocGroupCall},
                                               {"ad hoc counter and TNG3", AdhocCounterAndGroupCallTimer},
                                               {"group emergency alert", GroupEmergencyAlert},
                                               {"emergency state cancellation, alert only",
                                                EmergencyStateCancellationAlertOnly},
                                           });
}
