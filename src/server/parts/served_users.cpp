//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The users an MC server serves (served_users.hpp).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), TS 33.180
// V19.4.0 (Rel-19).

#include "parts/served_users.hpp"

#include "request_values.hpp"

#include <algorithm>
#include <cctype>
#include <ctime>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379 clause 9.3.1, TS 24.281 clause 8.3.1, TS 24.282 clause 8.4.1: the namespace is MCPTT's unless the
// MCVideo or MCData flag is set.
Affiliation service_affiliation(const ServiceProfile &service, const std::string &user, const std::string &client,
                                std::string publication_id) {
  Affiliation affiliation{user, client, std::move(publication_id), {}, {}};
  affiliation.mcvideo = service.service == Service::mcvideo;
  affiliation.mcdata = service.service == Service::mcdata;
  return affiliation;
}

//------------------------------------------------------------------------------
std::string_view affiliation_state_name(AffiliationState state) {
  switch (state) {
  case AffiliationState::affiliating: return "affiliating";
  case AffiliationState::affiliated: return "affiliated";
  case AffiliationState::deaffiliating: return "deaffiliating";
  case AffiliationState::deaffiliated: return "deaffiliated";
  }
  return "affiliated";
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.5 step 3, TS 24.282 clause 8.3.2.5: the groups of `groups` with their entry's status, then
// the entries being de-affiliated.
Affiliation affiliation_status(const ServiceProfile &service, const ServedUser &user, std::string publication_id) {
  auto affiliation = service_affiliation(service, user.id, user.client, std::move(publication_id));
  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  for (const auto &group : user.groups) {
    const auto entry = user.entries.find(group);
    const bool affiliating = entry != user.entries.end() && entry->second.status == AffiliationState::affiliating;
    affiliation.groups.push_back(group);
    affiliation.statuses.emplace_back(affiliating ? "affiliating" : "affiliated");
  }
  for (const auto &[group, entry] : user.entries)
    if (entry.status == AffiliationState::deaffiliating && entry.expires > now && !user.groups.contains(group)) {
      affiliation.groups.push_back(group);
      affiliation.statuses.emplace_back("deaffiliating");
    }
  return affiliation;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.3 steps 13 to 16 (and the candidate lists of clauses 9.2.2.2.12 and 9.2.2.2.15).
std::set<std::string> set_affiliation_entries(ServedUser &user, const std::set<std::string> &wanted, std::int64_t now,
                                              const std::string &pid) {
  // Step 5: an affiliation lasts 4294967295 s; step 14 a ii B and step 15: a de-affiliation twice timer F.
  const auto affiliation_end = now + static_cast<std::int64_t>(max_expires_s);
  const auto deaffiliation_end = now + 2 * timer_f_s;
  std::map<std::string, GroupEntry> candidate;
  std::set<std::string> affiliating;
  for (const auto &[group, entry] : user.entries) {
    if (entry.expires <= now) continue; // expired: dropped, or new below (step 14 a iii B)
    auto next = entry;
    if (wanted.contains(group)) {
      // Step 14 a i.
      if (next.status == AffiliationState::deaffiliating || next.status == AffiliationState::deaffiliated) {
        next.status = AffiliationState::affiliating;
        next.affiliating_pid = pid;
        affiliating.insert(group);
      }
      next.expires = affiliation_end;
    } else if (next.status == AffiliationState::affiliated || next.status == AffiliationState::affiliating) {
      // Step 14 a ii (and step 15).
      next.status = AffiliationState::deaffiliating;
      next.expires = deaffiliation_end;
    }
    candidate[group] = next;
  }
  // Step 14 a iii.
  for (const auto &group : wanted)
    if (!candidate.contains(group)) {
      candidate[group] = GroupEntry{AffiliationState::affiliating, affiliation_end, pid, 0};
      affiliating.insert(group);
    }
  user.entries = std::move(candidate); // step 16
  user.groups = wanted;
  return affiliating;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.15 steps 8 b, 8 c and 9.
std::vector<std::string> configured_affiliations(const ServedUser &user, const std::vector<std::string> &configured,
                                                 std::int64_t now, unsigned limit,
                                                 const std::function<bool(const std::string &)> &admitted) {
  std::vector<std::string> added;
  auto count = user.groups.size();
  for (const auto &group : configured) {
    if (user.groups.contains(group) || std::find(added.begin(), added.end(), group) != added.end()) continue;
    const auto held = user.entries.find(group);
    if (held != user.entries.end() && held->second.expires > now &&
        held->second.status != AffiliationState::deaffiliating && held->second.status != AffiliationState::deaffiliated)
      continue;
    if (limit && count >= limit) break; // step 9 c
    if (!admitted(group)) continue;
    added.push_back(group);
    ++count;
  }
  return added;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.7 steps 1 a and 2, clause 9.2.2.2.6 (last paragraph).
bool affiliation_outcome(ServedUser &user, const std::string &group, bool affiliated, std::int64_t now, bool refused) {
  const auto found = user.entries.find(group);
  if (found == user.entries.end()) return false;
  auto &entry = found->second;
  if (refused) {
    user.entries.erase(found);
    return true;
  }
  if (entry.expires <= now) return false;
  if (affiliated) {
    if (entry.status != AffiliationState::affiliating) return false;
    entry.status = AffiliationState::affiliated;
    entry.next_publish = now + (entry.expires - now) / 2;
    return true;
  }
  if (entry.status != AffiliationState::affiliated && entry.status != AffiliationState::deaffiliating) return false;
  // Step 2: "deaffiliated", expiring now: the entry is gone.
  user.entries.erase(found);
  return true;
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 7.3.3 and 7.3.4 condition 3: the request URI and client ID without an access token make a PUBLISH
// for the service settings only; one service information body, readable, is needed for it.
PocSettingsPublish poc_settings_publish_kind(const std::vector<BodyPart> &parts, const ServiceProfile &service) {
  const BodyPart *info = nullptr;
  for (const auto &part : parts)
    if (part.content_type == service.info_mime) {
      if (info) return PocSettingsPublish::service_authorisation;
      info = &part;
    }
  if (!info) return PocSettingsPublish::service_authorisation;
  std::set<std::string> params;
  try {
    params = service_info_params(info->body, service);
  } catch (const std::exception &) {
    return PocSettingsPublish::service_authorisation;
  }
  const std::string prefix = std::string(service.info_prefix) + "-";
  if (params.contains(prefix + "access-token")) return PocSettingsPublish::service_authorisation;
  if (params.contains(prefix + "request-uri") && params.contains(prefix + "client-id"))
    return PocSettingsPublish::settings_only;
  return PocSettingsPublish::service_authorisation;
}

//------------------------------------------------------------------------------
// RFC 3903 section 6 steps 2 to 5 for the settings publication: Expires, then the entity tag (a single one, of the
// user's publication), then a body for an initial publication.
SettingsPublication settings_publication(std::string_view if_match, std::string_view expires, std::string_view etag,
                                         bool has_body) {
  SettingsPublication out;
  out.expires = max_expires_s;
  if (!expires.empty()) {
    const auto value = parse_expires(expires);
    if (!value) {
      out.status = 400;
      return out;
    }
    out.expires = *value;
  }
  if (if_match.find(',') != std::string_view::npos || (if_match.empty() && !has_body))
    out.status = 400;
  else if (!if_match.empty() && (etag.empty() || if_match != etag))
    out.status = 412;
  return out;
}

//------------------------------------------------------------------------------
// RFC 4354 <answer-mode> ("automatic", "manual"; TS 24.379 writes "auto-answer" and "manual-answer" in its text) as an
// RFC 5373 value; <multiplex-support> absent is false (TS 24.379 clause 7.3.4 step 10a).
ServiceSettings read_service_settings(std::string_view xml, std::string_view client_id, std::int64_t expires) {
  const auto entities = parse_poc_settings(xml);
  const auto entity = std::find_if(entities.begin(), entities.end(),
                                   [&](const PocSettingsEntity &candidate) { return candidate.id == client_id; });
  if (entity == entities.end()) throw std::runtime_error("poc-settings without the client's entity");
  ServiceSettings settings;
  if (entity->answer_mode == "automatic" || entity->answer_mode == "auto-answer")
    settings.answer_mode = "Auto";
  else if (entity->answer_mode == "manual" || entity->answer_mode == "manual-answer")
    settings.answer_mode = "Manual";
  settings.profile_index = entity->profile_index;
  settings.multiplex_support = entity->multiplex_support.value_or(false);
  settings.expires = expires;
  return settings;
}

//------------------------------------------------------------------------------
// Helper: the cached Answer-Mode Indication while the settings last.
std::string cached_answer_mode(const ServedUser &user, std::int64_t now) {
  return user.settings && user.settings->expires > now ? user.settings->answer_mode : std::string{};
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.3 steps 11 and 12: the index holds while the settings last.
std::string active_profile_query(const ServedUser *user, std::int64_t now) {
  if (!user || !user->settings || user->settings->expires <= now || !user->settings->profile_index) return {};
  return "&profile_index=" + std::to_string(*user->settings->profile_index);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 10.1.1.3.2 (clause 17.3.2.1.2 for an ad hoc group call): the terminating participating function
// performs automatic (step 7) or manual (step 8) commencement when the INVITE "does not contain an Answer-Mode header
// field and the Answer-Mode Indication received in the application/poc-settings+xml MIME body received from the
// invited MCPTT client as per clause 7.3.3 or clause 7.3.4 is set to" auto-answer or manual-answer. The controlling
// function adds no Answer-Mode (clause 10.1.1.4.1.1 with clause 6.3.3.1.2 step 10; a group call's originating INVITE
// has none), so the member's own setting decides (clauses 6.3.2.2.5.2 step 8 and 6.3.2.2.6.2 step 5).
std::string group_answer_mode(const ServedUser &user, std::int64_t now, const std::string &fallback) {
  if (auto mode = cached_answer_mode(user, now); !mode.empty()) return mode;
  if (!user.peer.empty()) return {};
  return fallback;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 17.3.2.1.2 step 7 ii: automatic commencement of an ad hoc group call "based on local policy". A
// member of a peer server is left to that server's terminating function (no Answer-Mode, as in group_answer_mode).
std::string adhoc_answer_mode(const ServedUser &user, std::int64_t now, const std::string &fallback, bool local_auto) {
  auto mode = group_answer_mode(user, now, fallback);
  if (local_auto && !mode.empty()) return "Auto";
  return mode;
}

//------------------------------------------------------------------------------
// Helper: whether a JSON list names the ID.
bool listed(const Json &list, const std::string &id) {
  if (!list.is_array()) return false;
  for (const auto &entry : list)
    if (entry.is_string() && entry.get<std::string>() == id) return true;
  return false;
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: the group's <mcdata-allow-transmit-data-in-this-group> for a member.
bool transmit_allowed(const Json &settings, const std::string &id) {
  if (settings.value("transmit_all", false)) return true;
  return settings.contains("transmit_members") && listed(settings.at("transmit_members"), id);
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.2.2: a NOTIFY whose Subscription-State is "terminated" (case-insensitive, any parameters).
bool notify_without_body(std::string_view subscription_state) {
  while (!subscription_state.empty() && (subscription_state.front() == ' ' || subscription_state.front() == '\t'))
    subscription_state.remove_prefix(1);
  const auto value = subscription_state.substr(0, subscription_state.find_first_of("; \t"));
  constexpr std::string_view terminated = "terminated";
  return value.size() == terminated.size() &&
         std::equal(value.begin(), value.end(), terminated.begin(), [](char a, char b) {
           return std::tolower(static_cast<unsigned char>(a)) == b;
         });
}

//------------------------------------------------------------------------------
// TS 33.180 clause 9.2.1.4 and annex E.6.10: whether a served user's CSK is due for renewal (served_users.hpp).
bool csk_renewal_due(const std::optional<keying::KeyMessage> &csk, std::uint64_t unix_now, std::uint64_t lead_s,
                     std::uint64_t key_period_s) {
  if (!csk || !csk->properties || !csk->properties->expiry_unix_seconds) return false;
  return unix_now + std::min(lead_s, key_period_s / 2) >= csk->properties->expiry_unix_seconds;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 7.3.3 with TS 33.180 clause 9.2.1.2: the uploaded CSK replaces the one held (served_users.hpp).
void replace_csk(ServedUser &user, const keying::KeyMessage &csk, bool renewal, std::int64_t unix_now) {
  if (renewal && user.csk && user.csk->csb_id != csk.csb_id) {
    user.csk_replaced = user.csk;
    user.csk_replaced_until = unix_now + csk_replaced_grace_s;
  } else if (!renewal) {
    user.csk_replaced.reset();
    user.csk_replaced_until = 0;
  }
  user.csk = csk;
}

//------------------------------------------------------------------------------
// The CSK received content names: the one held, or the one replaced within its grace period (served_users.hpp).
const keying::KeyMessage *receiving_csk(const ServedUser &user, std::uint32_t id, std::int64_t unix_now) {
  if (user.csk && user.csk->csb_id == id) return &*user.csk;
  if (user.csk_replaced && user.csk_replaced->csb_id == id && unix_now <= user.csk_replaced_until)
    return &*user.csk_replaced;
  return nullptr;
}

} // namespace mcx
