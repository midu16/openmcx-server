//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Identity hiding in a client's configuration management, group document or GKTP subscription
// (subscription_protection.hpp).
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19),
// TS 33.180 V19.4.0 (Rel-19).

#include "parts/subscription_protection.hpp"

#include "mcx/http.hpp"
#include "mcx/key_client.hpp"

#include <algorithm>
#include <stdexcept>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.3.2.2 p3 with TS 24.379 clause 6.6.2.3.4: the signalling profile and the xcap-diff selectors.
const xmlsec::Profile &subscription_profile(std::string_view info_prefix) {
  const auto with_selectors = [](std::string_view prefix) {
    auto out = xmlsec::signalling_profile(prefix);
    out.uri_attributes.insert({{"document", "sel"}, {"element", "sel"}});
    return out;
  };
  static const auto mcptt = with_selectors("mcptt");
  static const auto mcvideo = with_selectors("mcvideo");
  if (info_prefix == "mcptt") return mcptt;
  if (info_prefix == "mcvideo") return mcvideo;
  throw std::invalid_argument("no subscription protection profile for this service");
}

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.3.2.2 steps a) and b): "the CSK is received in an application/mikey MIME body of the initial
// SIP SUBSCRIBE request" (TS 24.379 clause 7.2.2 step 3 for its coding: the MIKEY-SAKKE I_MESSAGE of TS 33.180 clause
// 5.4). A CSK-ID already held for the dialog (KeyClient::key_id, read before the I_MESSAGE is opened) is the same
// request again: its I_MESSAGE was accepted once (RFC 3830 section 5.4), and the CSK held serves.
xmlsec::Key SubscriptionCsks::accept(const std::string &dialog, std::string_view mikey, const Accept &open,
                                     std::uint64_t now_ms) {
  if (const auto found = held_.find(dialog);
      found != held_.end() && found->second.csk.csb_id == KeyClient::key_id(mikey))
    return xmlsec::Key{found->second.csk.key, found->second.csk.csb_id, found->second.owner};
  if (!held_.contains(dialog) && held_.size() >= max_held) throw std::runtime_error("too many subscription CSKs held");
  auto [csk, owner] = open(mikey);
  xmlsec::Key key{csk.key, csk.csb_id, owner};
  held_[dialog] = Held{std::move(csk), std::move(owner), now_ms};
  return key;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.2.2 and TS 33.180 clause 9.3.3: the XPK is the CSK, the XPK-ID its CSK-ID; annex E.6.10: past
// its Expiry time the CSK "shall no longer be used".
std::optional<xmlsec::Key> SubscriptionCsks::key(const std::string &dialog, std::uint64_t unix_now) const {
  const auto found = held_.find(dialog);
  if (found == held_.end()) return std::nullopt;
  try {
    keying::require_in_use(found->second.csk, unix_now);
  } catch (const std::exception &) {
    return std::nullopt;
  }
  return xmlsec::Key{found->second.csk.key, found->second.csk.csb_id, found->second.owner};
}

//------------------------------------------------------------------------------
std::optional<std::string> SubscriptionCsks::owner(const std::string &dialog) const {
  const auto found = held_.find(dialog);
  if (found == held_.end()) return std::nullopt;
  return found->second.owner;
}

//------------------------------------------------------------------------------
void SubscriptionCsks::purge(const std::function<bool(const std::string &)> &subscription, std::uint64_t now_ms,
                             std::uint64_t grace_ms) {
  std::erase_if(held_, [&](const auto &entry) {
    return now_ms >= entry.second.since_ms + grace_ms && !subscription(entry.first);
  });
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.1.4 step 1 (clause 6.6.3.4.2), then step 2 (clause 6.6.2.4.2), under the subscription's CSK:
// a signature or encrypted content under another XPK-ID cannot be verified or decrypted (steps 4 and 3).
std::vector<BodyPart> open_subscription_parts(std::vector<BodyPart> parts, const xmlsec::Key &key,
                                              const SubscriptionProtectionRules &rules,
                                              SubscriptionProtectionCounts &counts) {
  const auto signatures = std::find_if(
      parts.begin(), parts.end(), [&rules](const BodyPart &part) { return part.content_type == rules.signed_mime; });
  if (signatures != parts.end()) {
    std::optional<std::uint32_t> id;
    try {
      id = xmlsec::signature_key_id(signatures->body);
    } catch (const std::exception &error) {
      throw std::runtime_error(std::string("139 ") + error.what());
    }
    if (id != key.id) throw std::runtime_error("139 signatures under another key than the subscription's CSK");
    std::vector<xmlsec::SignedBody> bodies;
    for (const auto &part : parts)
      if (part.content_type != rules.signed_mime && !part.content_id.empty())
        bodies.push_back({part.content_id, part.body});
    try {
      (void)xmlsec::verify(signatures->body, bodies, key);
    } catch (const std::exception &error) {
      throw std::runtime_error(std::string("139 ") + error.what());
    }
    ++counts.verified;
    parts.erase(signatures);
  }
  for (auto &part : parts) {
    if (!rules.protected_xml(part.content_type) || !xmlsec::is_protected(part.body)) continue;
    if (xmlsec::key_id(part.body) != key.id)
      throw std::runtime_error("140 XML encrypted under another key than the subscription's CSK");
    try {
      part.body = xmlsec::decrypt(part.body, key);
    } catch (const std::exception &error) {
      throw std::runtime_error(std::string("140 ") + error.what());
    }
    ++counts.decrypted;
  }
  return parts;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.2.3.2 with clause 6.6.2.3.3 (the content of clause 4.8 encrypted), then clause 6.6.3.3.2 with
// clause 6.6.3.3.3 (each XML MIME body signed, in an application/vnd.3gpp.mcptt-signed+xml body of its own).
std::vector<BodyPart> protect_subscription_parts(std::vector<BodyPart> parts, const xmlsec::Key &key,
                                                 const SubscriptionProtectionRules &rules,
                                                 SubscriptionProtectionCounts &counts) {
  for (auto &part : parts)
    if (rules.protected_xml(part.content_type) && !xmlsec::is_protected(part.body)) {
      part.body = xmlsec::encrypt(part.body, key, *rules.profile);
      ++counts.encrypted;
    }
  if (std::any_of(parts.begin(), parts.end(),
                  [&rules](const BodyPart &part) { return part.content_type == rules.signed_mime; }))
    return parts;
  std::vector<xmlsec::SignedBody> bodies;
  for (auto &part : parts)
    if (part.content_type != rules.signed_mime && xmlsec::is_xml_mime(part.content_type)) {
      if (part.content_id.empty()) part.content_id = random_id().substr(0, 16) + "@mcx";
      bodies.push_back({part.content_id, part.body});
    }
  if (bodies.empty()) return parts;
  parts.push_back({rules.signed_mime, xmlsec::sign(bodies, key, rules.signed_namespace)});
  ++counts.signed_bodies;
  return parts;
}

} // namespace mcx
