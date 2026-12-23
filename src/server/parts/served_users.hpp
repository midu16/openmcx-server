//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The users an MC server serves, shared by the MCPTT and MCVideo servers (McServer, whose user adds the call keys and
// the affiliation subscription's expiry) and the MCData server (DataServer): the binding of MC service ID, client ID
// and public user identity made by service authorisation (TS 24.379 clause 7.3.3 step 5a, TS 24.282 clause 7.3.3
// step 5a), the user's affiliations (TS 24.379 clause 9.2.2, TS 24.282 clause 8.3) and the affiliation document of
// its status (TS 24.379 clause 9.3.1, TS 24.282 clause 8.4.1).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), TS 33.180
// V19.4.0 (Rel-19).
#pragma once

#include "mcx/key_client.hpp"
#include "mcx/keying.hpp"
#include "mcx/protocol.hpp"
#include "mcx/runtime.hpp"
#include "mcx/service.hpp"

#include <cstdint>
#include <functional>
#include <ctime>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace mcx {
//------------------------------------------------------------------------------
// TS 24.379 clauses 7.3.3 and 7.3.4 steps 8 to 12 (TS 24.281 clause 7.3.4, TS 24.282 clause 7.3.4 steps 8 to 11): the
// service settings of a client from its application/poc-settings+xml (RFC 4354 with TS 24.379 clause 7.4.1.2.2):
// answer_mode, the current Answer-Mode Indication (step 10) as an RFC 5373 value, "Auto" or "Manual" ("" when the
// document has none or one this server does not know); profile_index, the <selected-user-profile-index> (step 11);
// multiplex_support, <multiplex-support> (step 10a: absent is false); expires, the end of the publication (step 8).
struct ServiceSettings {
  std::string answer_mode;
  std::optional<unsigned> profile_index;
  bool multiplex_support = false;
  std::int64_t expires = 0;
};

//------------------------------------------------------------------------------
// RFC 3261 section 17.1.2.2: timer F, 64*T1 (T1 500 ms), the lifetime of a non-INVITE client transaction. A group
// information entry being de-affiliated lasts twice as long (TS 24.379 clause 9.2.2.2.3 steps 14 a ii B and 15 a iii,
// TS 24.281 clause 8.2.2.2.3 likewise), and so does a functional alias information entry being deactivated (TS 24.379
// clause 9A.2.2.2.3 steps 12 b ii and 13 a iii, TS 24.281 clause 20.2.2.2.3 likewise).
inline constexpr std::int64_t timer_f_s = 32;

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.2 (TS 24.281 clause 8.2.2.2.2): the affiliation status of an MC group information entry.
// A served user's entries are those of its one client (a binding names one client ID, clause 7.3.3 step 5a).
enum class AffiliationState { affiliating, affiliated, deaffiliating, deaffiliated };

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.2 items 2 to 5 (TS 24.281 clause 8.2.2.2.2): an MC group information entry: the affiliation
// status, the expiration time and the next publishing time (Unix seconds), and the affiliating p-id (the <p-id> of the
// client's PUBLISH that set the entry to "affiliating"; empty for an implicit affiliation).
struct GroupEntry {
  AffiliationState status = AffiliationState::affiliating;
  std::int64_t expires = 0;
  std::string affiliating_pid;
  std::int64_t next_publish = 0;
};

//------------------------------------------------------------------------------
// A service authorised user (TS 24.379 clause 7.3.3 step 5a). peer: the server of a user served elsewhere (MCPTT-3),
// learned from its registration; empty for a user served here. subscription: the dialog of its affiliation status
// subscription (TS 24.379 clause 9.2.2.2.5, TS 24.282 clause 8.3.2.4); the entity tags of its service
// authorisation and affiliation publications (RFC 3903); groups: its affiliated groups; csk: the CSK its client
// uploaded at service authorisation (TS 33.180 clause 5.1.5, TS 24.379 clause 6.6.2.2); expires: the end of its
// service authorisation.
// TS 24.379 clause 9.2.2.3.2 (TS 24.281 clause 8.2.2.3.2), at the server owning a group: its list of MCPTT group
// information entries (TS 24.379 9.2.2.3.2 p1) is kept as these records, served here or by a peer (peer_served,
// PartsGlue::peer_affiliation): the group's entry is the group ID in `groups` (TS 24.379 9.2.2.3.2 p2 1)), its list of
// MCPTT user information entries the users holding it (TS 24.379 9.2.2.3.2 p2 3)), each with its MCPTT ID `id`
// (TS 24.379 9.2.2.3.2 p3 1)), its expiration time `expires` (TS 24.379 9.2.2.3.2 p3 3); a peer's user has no end of
// its own) and its one MCPTT client information entry, the client ID `client` (TS 24.379 9.2.2.3.2 p4 1)).
// TS 24.282 8.3.2.2 p1, p2 1), p2 2), p3 1), p3 2), p4 1): the MCData user information entry of a served user is this
// record, `id` its MCData ID, `client` its one MCData client information entry, `groups` that entry's MCData groups.
// TS 24.282 8.3.3.2 p1, p2 1), p2 2), p3 1), p3 2), p3 3), p4 1): at the server owning an MCData group, likewise.
struct ServedUser {
  std::string id, client, sip, subscription, auth_etag, affiliation_etag, peer;
  std::set<std::string> groups;
  // TS 24.379 clause 9.2.2.2.2 (TS 24.281 clause 8.2.2.2.2): the MC group information entries of the user's client, by
  // group ID (set_affiliation_entries, affiliation_outcome). `groups` above stays the set of the groups the user is
  // taken as affiliated to (the entries "affiliating" or "affiliated"); an entry "deaffiliating" lives on, out of
  // `groups`, until the owning server's outcome or its expiration. TS 24.282 clause 8.3.2.2 p4: the MCData group
  // information entries likewise (DataServer::set_groups).
  std::map<std::string, GroupEntry> entries;
  std::optional<keying::KeyMessage> csk;
  // The CSK that the upload of a renewed service authorisation replaced, and until when (Unix seconds) it still opens
  // what is received from the client (replace_csk, receiving_csk); set by the MCData server.
  std::optional<keying::KeyMessage> csk_replaced;
  std::int64_t csk_replaced_until = 0;
  // TS 33.180 clause 9.2.1.4: the CSK-ID a renewal key download was sent for (0: none), and when another may be
  // sent for it if it has not been replaced by then (monotonic ms): CskRenewals.
  std::uint32_t csk_renewing = 0;
  std::uint64_t csk_renewal_retry_ms = 0;
  std::int64_t expires = 0;
  // TS 24.379 clauses 7.3.3 and 7.3.4 step 8 (TS 24.281, TS 24.282 likewise): the service settings the client
  // published, cached until they expire; none before the client published any (an authorisation by REGISTER).
  std::optional<ServiceSettings> settings;
  // TS 24.379 and TS 24.281 clauses 7.3.2 step 2c) and 7.3.3 step 3c), TS 24.282 clauses 7.3.2 and 7.3.3: the
  // <gw-mcptt-usage>, <gw-mcvideo-usage> or <gw-mcdata-usage> element of the service authorisation was present and set
  // to true: the server has determined that the client uses an MC gateway UE to access the service (clause 5.6.3;
  // the NOTE: "resources can be allocated over Rx, N5 or N33").
  bool gateway_ue = false;
};

//------------------------------------------------------------------------------
// TS 33.180 clause 9.2.1.4 ("The MCX Server may decide to update an existing CSK at any time. This may be due to CSK
// revocation or expiry") and annex E.6.10: whether a served user's CSK is due for renewal at unix_now: it has an
// Expiry time (0: "the key shall not expire") and is within lead_s of it, the lead being at most half the key period
// (key_period_s), so that the renewed CSK, valid to the end of the following key period (KeyClient::make_csk), is not
// due again at once; past its Expiry time as well.
bool csk_renewal_due(const std::optional<keying::KeyMessage> &csk, std::uint64_t unix_now, std::uint64_t lead_s,
                     std::uint64_t key_period_s);

//------------------------------------------------------------------------------
// TS 33.180 clause 9.2.1.2 ("If during the active SIP session an update of the CSK is required, the server generates
// a CSK and provides it to the client using the mechanism defined in clause 5.8") and clause 9.2.1.4 (an update "due
// to CSK revocation or expiry"), with annex E.6.10 (past its Expiry time the key "shall no longer be used"): the
// served users whose CSK is to be renewed by a key download now (TS 24.379, TS 24.281 and TS 24.282 clause 7.3.7),
// security.csk_renewal_lead_s before its Expiry time (OpenMCS's choice, no specification gives a value), once per CSK;
// a renewal that is not answered 200 (OK) is due again after retry_interval_ms while that CSK is held. A CSK the client
// replaces in the meantime (its own upload in a service authorisation, clause 7.2.2 step 3) is renewed in its turn.
// OpenMCS: the served users' CSKs are checked every check_ms.
struct CskRenewal {
  std::string sip, id; // the public user identity and MC service ID
  std::uint32_t csk_id = 0;
};
class CskRenewals {
public:
  static constexpr std::uint64_t default_lead_s = 600, retry_interval_ms = 30000, check_ms = 1000;

  template <typename User>
  std::vector<CskRenewal> due(std::map<std::string, User> &users, KeyClient &keys, const Json &config,
                              std::uint64_t now) {
    std::vector<CskRenewal> found;
    if (now < checked_ms_ + check_ms) return found;
    checked_ms_ = now;
    std::uint64_t lead = default_lead_s, period = 0;
    if (config.contains("security")) lead = config.at("security").value("csk_renewal_lead_s", lead);
    try {
      period = keys.key_period_seconds();
    } catch (const std::exception &) {
      return found; // no identity keys yet: no key download can be made
    }
    const auto unix_now = static_cast<std::uint64_t>(std::time(nullptr));
    for (auto &[sip, user] : users) {
      if (!user.peer.empty() || !csk_renewal_due(user.csk, unix_now, lead, period)) continue;
      if (user.csk_renewing == user.csk->csb_id && now < user.csk_renewal_retry_ms) continue;
      user.csk_renewing = user.csk->csb_id;
      user.csk_renewal_retry_ms = now + retry_interval_ms;
      event("csk_renewal_due", {{"user_id", user.id},
                                {"csk_id", user.csk->csb_id},
                                {"expiry", user.csk->properties->expiry_unix_seconds}});
      found.push_back({sip, user.id, user.csk->csb_id});
    }
    return found;
  }

private:
  std::uint64_t checked_ms_ = 0;
};

//------------------------------------------------------------------------------
// TS 24.282 clause 7.3.3 with clause 7.2.2 step 3 and TS 33.180 clause 9.2.1.2: the CSK a service authorisation
// uploads replaces the one held and protects everything sent to the client from then on. When the authorisation
// renews one in place (renewal), the CSK replaced is kept for csk_replaced_grace_s, receive-only: what the client
// protected under it before it made the new CSK can still arrive, on the media plane (MSRP) for example, which is not
// ordered with the SIP request. OpenMCS's choice: no specification gives a grace period (TS 33.180 clause 9.2.1.4
// says to discard the previous CSKs, of a key download). A new binding (not a renewal) keeps no earlier CSK.
inline constexpr std::int64_t csk_replaced_grace_s = 30;
void replace_csk(ServedUser &user, const keying::KeyMessage &csk, bool renewal, std::int64_t unix_now);

//------------------------------------------------------------------------------
// The CSK of the user that received content names by its CSK-ID at unix_now: the CSK held, or the one replaced
// within its grace period (replace_csk); nullptr for another ID. The caller checks the Expiry time (annex E.6.10).
const keying::KeyMessage *receiving_csk(const ServedUser &user, std::uint32_t id, std::int64_t unix_now);

//------------------------------------------------------------------------------
// Helper: the served user with the MC service ID, or nullptr; with `live_only`, only while its service authorisation
// lasts (MCData).
template <typename User> User *served_by_id(std::map<std::string, User> &users, const std::string &id, bool live_only) {
  for (auto &[sip, user] : users)
    if (user.id == id && (!live_only || user.expires > std::time(nullptr))) return &user;
  return nullptr;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 7.3.3 and 7.3.4 (TS 24.281 and TS 24.282 clauses 7.3.3 and 7.3.4): the procedure a SIP PUBLISH
// for poc-settings (Expires other than 0, clause 7.3.5) starts. Its service information names, in <prefix>-Params,
// the access token and client ID for a service authorisation (clause 7.3.3, condition 3), the request URI and client
// ID without access token for the service settings only (clause 7.3.4, condition 3). Whether an element is there does
// not depend on its content being encrypted (clause 7.3.1A: a service authorisation's CSK, which may key the access
// token, is only known once the request is handled). Anything else is handled as a service authorisation, which
// refuses it.
enum class PocSettingsPublish { service_authorisation, settings_only };
PocSettingsPublish poc_settings_publish_kind(const std::vector<BodyPart> &parts, const ServiceProfile &service);

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.4 step 7 (TS 24.281 and TS 24.282 likewise): RFC 3903 section 6 for a PUBLISH of the service
// settings, against the entity tag of the user's publication (`etag`, the one its service authorisation or last
// settings publication was given; empty for none): status 0 to go on, else the answer: 400 for an Expires that is not
// delta-seconds (RFC 3261 section 20.19), more than one entity tag in SIP-If-Match, or neither entity tag nor body
// (section 6 step 5); 412 for an entity tag naming no publication of the user (section 6 step 3). expires is the
// publication's lifetime: the requested one, else (no Expires) the longest (as a service authorisation's).
struct SettingsPublication {
  int status = 0;
  std::uint64_t expires = 0;
};

SettingsPublication settings_publication(std::string_view if_match, std::string_view expires, std::string_view etag,
                                         bool has_body);

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.4 steps 8, 10, 10a and 11 (TS 24.281 likewise; TS 24.282 steps 8 and 10): the service settings
// of the client in an application/poc-settings+xml document: those of the <entity> whose "id" is its client ID
// (RFC 4354 section 5.1). Throws when the document cannot be read or has no entity for the client.
ServiceSettings read_service_settings(std::string_view xml, std::string_view client_id, std::int64_t expires);

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.3.2.2.5.2 and 6.3.2.2.6.2 step 5 (TS 24.281 likewise): the current Answer-Mode Indication of the
// client from its cached service settings ("Auto" or "Manual"), "" when none is cached or they have expired.
std::string cached_answer_mode(const ServedUser &user, std::int64_t now);

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.3 step 11 and clause 7.3.4 step 11 (TS 24.281 likewise, TS 24.282 clause 7.3.3 step 10): the
// parameter "&profile_index=<index>" with which a server asks the CMS for a user it serves: the
// <selected-user-profile-index> of the user's cached service settings identifies the active user profile. "" without
// one (step 12: the CMS then takes the pre-selected profile).
// user: the served user, nullptr for one this server does not serve.
std::string active_profile_query(const ServedUser *user, std::int64_t now);

//------------------------------------------------------------------------------
// TS 24.379 clauses 10.1.1.3.2 steps 7 and 8 (prearranged group call) and 17.3.2.1.2 steps 7 and 8 (ad hoc group
// call; TS 24.281 likewise): the Answer-Mode of a group call INVITE to a member, its cached Answer-Mode Indication;
// "" (no Answer-Mode) for a member served by a peer server, whose terminating function decides by its own cache
// (clause 6.3.3.1.2 step 10: the controlling function adds none); else, without cached settings, `fallback` (the
// call policy's answer_mode).
std::string group_answer_mode(const ServedUser &user, std::int64_t now, const std::string &fallback);

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.1.2 step 7 (MCPTT ad hoc group call): automatic commencement "i) if [...] the Answer-Mode
// Indication [...] is set to "auto-answer"; or ii) based on local policy". With the local policy (local_auto:
// mcptt.adhoc_call.auto_commencement) the call commences automatically ("Auto") whatever the member's Answer-Mode
// Indication; otherwise, and for a member served by a peer server (""), group_answer_mode.
std::string adhoc_answer_mode(const ServedUser &user, std::int64_t now, const std::string &fallback, bool local_auto);

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.4 steps 4 and 6 (TS 24.281 and TS 24.282 likewise): the binding between the IMS public user
// identity and the MC service ID named in the request, with the client ID of the request (the binding of clause 7.3.3
// step 5a is of the three), served here and whose validity has not expired; nullptr for none.
template <typename User>
User *settings_binding(std::map<std::string, User> &users, const std::string &identity, const std::string &id,
                       const std::string &client, std::int64_t now) {
  const auto found = users.find(identity);
  if (found == users.end() || id.empty() || found->second.id != id || found->second.client != client ||
      !found->second.peer.empty() || found->second.expires <= now)
    return nullptr;
  return &found->second;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.3.1, TS 24.281 clause 8.3.1, TS 24.282 clause 8.4.1: an affiliation document of the user's client
// in the service's presence namespace, with the publication's p-id.
Affiliation service_affiliation(const ServiceProfile &service, const std::string &user, const std::string &client,
                                std::string publication_id);

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.5 step 3 (TS 24.281 clause 8.2.2.2.5 step 3), TS 24.282 clause 8.3.2.5: the affiliation
// status of a user: each group of `groups` with the status of its entry ("affiliated" without one), and each entry
// "deaffiliating" not yet expired (step 3 a; "deaffiliated" entries are left out, step 3 b).
Affiliation affiliation_status(const ServiceProfile &service, const ServedUser &user, std::string publication_id);

//------------------------------------------------------------------------------
// TS 24.379 clause 9.3.1.2 (TS 24.281 clause 8.3.1.2): the "status" attribute value of an affiliation state.
std::string_view affiliation_state_name(AffiliationState state);

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.3 steps 13 to 16 (TS 24.281 clause 8.2.2.2.3), clause 9.2.2.2.12 step 7 and clause
// 9.2.2.2.15 step 8 (TS 24.281 clauses 8.2.2.2.12 and 8.2.2.2.15): the candidate list of the user's group information
// entries for the new set of groups the user is affiliated to, at `now`; it replaces the entries, and `groups` becomes
// `wanted`. An entry of a group in `wanted` that has not expired is kept and its expiration time renewed (step 14 a i
// A and C); one "deaffiliating" or "deaffiliated" becomes "affiliating" with `pid` (step 14 a i B). An entry of a group
// not in `wanted` that has not expired is kept, and one "affiliated" or "affiliating" becomes "deaffiliating" with an
// expiration time twice timer F ahead (step 14 a ii B, step 15). A group in `wanted` without an entry, or whose entry
// has expired, gets a new entry "affiliating" with `pid` (step 14 a iii). The expiration interval of an affiliation is
// 4294967295 s (step 5). Expired entries are dropped. Returns the groups whose entry became "affiliating" (step 17:
// those the owning server is told of).
std::set<std::string> set_affiliation_entries(ServedUser &user, const std::set<std::string> &wanted, std::int64_t now,
                                              const std::string &pid = {});

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.15 steps 8 and 9 (TS 24.281 clause 8.2.2.2.15): of the groups of <ImplicitAffiliations>
// (`configured`, in their order), those the candidate list adds at `now`: a group the user is not affiliated to whose
// entry is missing, expired or being de-affiliated (step 8 b); none of them means nothing to do (step 8 c). Step 9:
// no more groups than N2 (`limit`, 0 for none) with those the user has (one client per binding); OpenMCS's policy
// (NOTE 1) keeps the groups the user has, then the configured ones in their order. A group `admitted` refuses (the
// user is no member: the owning server would refuse it, TS 24.379 clause 9.2.2.3.3 step 5) is left out.
std::vector<std::string> configured_affiliations(const ServedUser &user, const std::vector<std::string> &configured,
                                                 std::int64_t now, unsigned limit,
                                                 const std::function<bool(const std::string &)> &admitted);

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.7 (TS 24.281 clause 8.2.2.2.7) and the last paragraph of clause 9.2.2.2.6: the outcome of
// the server owning the group for the user's entry of the group, at `now`. affiliated true (the user is listed): an
// entry "affiliating" becomes "affiliated" and its next publishing time is half way to its expiration (step 1 a).
// affiliated false: an entry "affiliated" or "deaffiliating" becomes "deaffiliated" and expires now (step 2), and
// is dropped. refused (a final response above 299 or timer F, clause 9.2.2.2.6): the entry is removed. Returns
// whether the entry changed. `groups` is left to the caller (apply_affiliation, registration_refused).
bool affiliation_outcome(ServedUser &user, const std::string &group, bool affiliated, std::int64_t now,
                         bool refused = false);

//------------------------------------------------------------------------------
// Helper: whether a JSON list (of a group or policy document) names the ID; anything but a list names nobody.
bool listed(const Json &list, const std::string &id);

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2 and TS 24.282 clause 11.1 step 2: whether an MCData group's document lets a member
// transmit data in the group (<mcdata-allow-transmit-data-in-this-group>): for every member ("transmit_all"), or for
// those listed ("transmit_members"); with neither, no member may.
bool transmit_allowed(const Json &settings, const std::string &id);

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.6.2.3.2 and 6.6.3.3.2 with TS 33.180 clause 9.3 and RFC 6665 section 4.2.2: what becomes of a
// side NOTIFY (one no request of the recipient asked for: the affiliation status or the service settings) whose body
// could not be sent, for the protection its recipient needs has no key (no CSK of the client's binding) or its dialog
// is gone. Its body is never sent unprotected. A NOTIFY that ends the subscription ("terminated", whatever reason) is
// sent without a body: it still ends the subscription and its dialog, and carries no state that would need protection;
// any other is not sent (the next change, or the subscription's end, notifies again).
bool notify_without_body(std::string_view subscription_state);
} // namespace mcx
