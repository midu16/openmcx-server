//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// XML integrity and confidentiality protection of the SIP bodies (member functions of McServer).
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).

#include "server.hpp"

#include <tuple>

namespace mcx {

namespace {
//------------------------------------------------------------------------------
// TS 33.180 annex E.6.10 ("the time in UTC at which the associated key shall no longer be used") and annex E.6.9:
// whether a user's CSK may still be used as the XPK now (keying::require_in_use).
bool csk_in_use(const keying::KeyMessage &csk) {
  try {
    keying::require_in_use(csk, static_cast<std::uint64_t>(std::time(nullptr)));
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

// TS 33.180 clause 9.2.1.4 ("The MCX Server may decide to update an existing CSK at any time. This may be due to CSK
// revocation or expiry"): how long before its Expiry time a served user's CSK is renewed by a key download, by
// default (security.csk_renewal_lead_s; OpenMCS's choice, no specification gives a value), at most half the key
// period (csk_renewal_due); and how long a renewal that got no 200 (OK) waits before it is sent again.
constexpr std::uint64_t default_csk_renewal_lead_s = 600;
constexpr std::uint64_t csk_renewal_retry_interval_ms = 30000;
// OpenMCS: how often the served users' CSKs are checked for renewal.
constexpr std::uint64_t csk_renewal_check_ms = 1000;
} // namespace

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.3.3.2 (TS 24.281 likewise): "If the <integrity-protection> element in the Service
// Configuration document [...] is set to "true" or no <integrity-protection> element is present in the Service
// Configuration document, then sending integrity protected content from the MCPTT server to the MCPTT client is
// enabled". Whether it is enabled does not depend on the keys held: a body it needs that has no usable key is not sent
// (protect_outgoing). False until the document has been read.
bool McServer::integrity_protection() const { return signalling_protection_ && signalling_protection_->integrity; }

//------------------------------------------------------------------------------
// TS 33.180 clause 9.3.5 and TS 24.379 clause 6.6.3.1 (TS 24.281 clause 6.6.3.1): "When integrity protection is
// enabled, all XML MIME bodies transported in SIP requests and responses are integrity protected", and "If
// configuration for integrity protection is turned on, then all XML MIME bodies in SIP requests and responses are
// integrity protected" (maintainer decision M11): every XML MIME body is signed, not only the bodies the clause lists
// as examples ("can be integrity protected"), except the signatures body itself.
bool McServer::signable_part(const std::string &type) const {
  return type != signed_mime && xmlsec::is_xml_mime(type);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.3.3.3 and TS 33.180 clause 9.3.5: sign the signable XML bodies with the XPK and add the
// signature as a body of its own (unless one is there already).
std::vector<BodyPart> McServer::sign_parts(std::vector<BodyPart> parts, const xmlsec::Key &key) {
  if (std::any_of(parts.begin(), parts.end(), [](const BodyPart &part) { return part.content_type == signed_mime; }))
    return parts;
  std::vector<xmlsec::SignedBody> bodies;
  for (auto &part : parts)
    if (signable_part(part.content_type)) {
      if (part.content_id.empty()) part.content_id = random_id().substr(0, 16) + "@mcx";
      bodies.push_back({part.content_id, part.body});
    }
  if (bodies.empty()) return parts;
  parts.push_back({signed_mime, xmlsec::sign(bodies, key, signed_ns)});
  ++xml_signed_;
  return parts;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.3.4.2: verify and remove the signatures; an error names warning 139.
std::vector<BodyPart> McServer::verify_parts(std::vector<BodyPart> parts, const std::optional<xmlsec::Key> &key) {
  const auto signatures =
      std::find_if(parts.begin(), parts.end(), [](const BodyPart &part) { return part.content_type == signed_mime; });
  if (signatures == parts.end()) return parts;
  if (!key) throw std::runtime_error(warn(Warning::no_signing_key));
  std::vector<xmlsec::SignedBody> bodies;
  for (const auto &part : parts)
    if (part.content_type != signed_mime && !part.content_id.empty()) bodies.push_back({part.content_id, part.body});
  try {
    (void)xmlsec::verify(signatures->body, bodies, *key);
  } catch (const std::exception &error) {
    throw std::runtime_error(std::string("139 ") + error.what());
  }
  ++xml_verified_;
  parts.erase(signatures);
  return parts;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.2.3.2 (TS 24.281 likewise): "If the <confidentiality-protection> element in the Service
// Configuration document [...] is set to "true" or no <confidentiality-protection> element is present [...], then
// sending confidentiality protected content from the MCPTT server to the MCPTT client is enabled", independently of
// the keys held. False until the document has been read.
bool McServer::xml_protection() const {
  return signalling_protection_ && signalling_protection_->confidentiality;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.2.4.1 and TS 33.180 clause 9.3.2: whether an XML body of the given content type carries
// confidentiality protected content.
bool McServer::mcptt_xml_part(const std::string &type) const {
  return type == svc_.info_mime || type == resource_lists_mime || type == "application/pidf+xml" ||
         type == svc_.location_mime || type == "application/conference-info+xml";
}

//------------------------------------------------------------------------------
// Helper: the URI without its angle brackets and parameters.
std::string McServer::bare_uri(std::string uri) {
  if (const auto open = uri.find('<'); open != std::string::npos)
    uri = uri.substr(open + 1, uri.find('>', open) - open - 1);
  if (const auto params = uri.find(';'); params != std::string::npos) uri.resize(params);
  return uri;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.2.2 and TS 33.180 clause 9.3.3: between a local client and the server the XPK is the
// user's CSK and the XPK-ID its CSK-ID; past its Expiry time (TS 33.180 annex E.6.10) the CSK is no XPK any more.
std::optional<xmlsec::Key> McServer::user_xml_key(const std::string &sip) const {
  const auto found = users_.find(bare_uri(sip));
  if (found == users_.end() || !found->second.csk || !found->second.peer.empty() || !csk_in_use(*found->second.csk))
    return std::nullopt;
  return xmlsec::Key{found->second.csk->key, found->second.csk->csb_id, found->second.id};
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.7 (TS 24.281 clause 7.3.7): "If confidentiality protection is enabled as specified in clause
// 6.6.2.3.1, and if the participating MCPTT function received a Client Server Key (CSK) within a SIP REGISTER request
// for service authorisation or SIP PUBLISH request for service authorisation, the participating MCPTT function may
// decide to update the CSK": a SIP MESSAGE to the public user identity (step 2) with the Accept-Contact (step 3), the
// P-Asserted-Service (step 4) and the new CSK in a MIKEY-SAKKE I_MESSAGE (step 5) from this function's identity to
// the user's MC service ID (TS 33.180 clause 5.8.1). TS 33.180 clause 5.8.2 step 2: the server uses the new CSK once
// the client answers 200 (OK); until then, and after any other answer, the CSK held stays.
void McServer::send_csk_download(const std::string &id, bool renewal) {
  const auto found = std::find_if(users_.begin(), users_.end(), [&id](const auto &entry) {
    return entry.second.id == id && entry.second.peer.empty();
  });
  if (!keys_ || !xml_protection() || found == users_.end() || !found->second.csk) {
    event("csk_download_refused", {{"user_id", id}});
    return;
  }
  keying::KeyMessage csk;
  std::string mikey;
  try {
    // A renewal outlives the CSK it replaces (KeyClient::make_csk).
    const auto &held = found->second.csk->properties;
    std::tie(csk, mikey) = keys_->make_csk(id, renewal && held ? held->expiry_unix_seconds : 0);
  } catch (const std::exception &error) {
    event("csk_download_refused", {{"user_id", id}, {"reason", error.what()}});
    return;
  }
  const auto sip = found->first;
  sip_.request("MESSAGE", sip, "application/mikey", mikey,
               {{"Accept-Contact", icsi_accept()}, {"P-Asserted-Service", svc_.icsi}},
               [this, sip, id, csk](const SipResponse &response) {
                 if (response.status_code < 200) return;
                 const auto user = users_.find(sip);
                 if (response.status_code != 200 || user == users_.end() || user->second.id != id) {
                   event("csk_download_failed", {{"user_id", id}, {"status", response.status_code}});
                   return;
                 }
                 if (!user->second.protection)
                   user->second.protection = std::make_shared<ProtectedCall>(svc_.service == Service::mcvideo);
                 user->second.protection->set_floor(csk, floor_ssrcs_in_use(user->second.protection.get()));
                 user->second.csk = csk;
                 event("csk_downloaded", {{"user_id", id}, {"csk_id", csk.csb_id}});
               });
  event("csk_download_sent", {{"user_id", id},
                              {"csk_id", csk.csb_id},
                              {"expiry", csk.properties ? csk.properties->expiry_unix_seconds : 0},
                              {"renewal", renewal}});
}

//------------------------------------------------------------------------------
// TS 33.180 clause 9.2.1.2 ("If during the active SIP session an update of the CSK is required, the server generates
// a CSK and provides it to the client using the mechanism defined in clause 5.8") and clause 9.2.1.4 (an update "due
// to CSK revocation or expiry"), with annex E.6.10 (past its Expiry time the key "shall no longer be used"): a served
// user's CSK with an Expiry time is renewed by a key download (TS 24.379 clause 7.3.7, TS 24.281 clause 7.3.7, under
// their condition: confidentiality protection enabled) security.csk_renewal_lead_s before that time, once per CSK; a
// renewal that is not answered 200 (OK) is sent again after csk_renewal_retry_interval_ms while that CSK is held. A
// CSK the client replaces in the meantime (its own upload in a service authorisation, TS 24.379 clause 7.2.2 step 3)
// is renewed in its turn.
void McServer::csk_renewal_tick(std::uint64_t now) {
  // The CSKs of subscriptions with identity hiding go with their subscriptions (subscription_csks_).
  subscription_csks_.purge([this](const std::string &dialog) { return subscription_protection(dialog).has_value(); },
                           now);
  if (!keys_ || !xml_protection() || now < csk_renewal_checked_ms_ + csk_renewal_check_ms) return;
  csk_renewal_checked_ms_ = now;
  std::uint64_t lead = default_csk_renewal_lead_s;
  if (cfg_.contains("security")) lead = cfg_.at("security").value("csk_renewal_lead_s", lead);
  std::uint64_t period = 0;
  try {
    period = keys_->key_period_seconds();
  } catch (const std::exception &) {
    return; // no identity keys yet: no key download can be made
  }
  const auto unix_now = static_cast<std::uint64_t>(std::time(nullptr));
  std::vector<std::pair<std::string, std::string>> due; // SIP URI, MC service ID
  for (auto &[sip, user] : users_) {
    if (!user.peer.empty() || !csk_renewal_due(user.csk, unix_now, lead, period)) continue;
    if (user.csk_renewing == user.csk->csb_id && now < user.csk_renewal_retry_ms) continue;
    user.csk_renewing = user.csk->csb_id;
    user.csk_renewal_retry_ms = now + csk_renewal_retry_interval_ms;
    event("csk_renewal_due",
          {{"user_id", user.id}, {"csk_id", user.csk->csb_id}, {"expiry", user.csk->properties->expiry_unix_seconds}});
    due.emplace_back(sip, user.id);
  }
  // A CSK the client replaced in the meantime (its own renewal, which can cross this one) is not renewed again.
  for (const auto &[sip, id] : due)
    schedule([this, sip, id, csk_id = users_.at(sip).csk->csb_id] {
      const auto user = users_.find(sip);
      if (user == users_.end() || !user->second.csk || user->second.csk->csb_id != csk_id) return;
      send_csk_download(id, true);
    });
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.2.2 and TS 33.180 clause 9.3.3: between servers the XPK is the SPK; the key derives from
// the SPK and the sending server's PSI.
std::optional<xmlsec::Key> McServer::peer_xml_key(const std::string &peer, bool sending) const {
  const auto found = peers_.find(peer);
  if (found == peers_.end() || !found->second.spk_key) return std::nullopt;
  return xmlsec::Key{found->second.spk_key->key, found->second.spk_key->csb_id,
                     sending ? own_service_uri() : found->second.service_uri};
}

//------------------------------------------------------------------------------
// TS 24.379 clauses 6.6.2.3.2 and 6.6.3.3.2 (TS 24.281 likewise): encrypt the protected XML content and sign the XML
// bodies of an outgoing SIP request or response with the XPK of its recipient: towards a client as the
// <signalling-protection> elements enable it, with the client's CSK; towards a peer server as
// <protection-between-mcptt-servers>/<allow-signalling-protection> ("or no <allow-signalling-protection> element is
// present") enables it, with the SPK. A body that needs protection without a usable key (no CSK, a CSK past its
// Expiry time, TS 33.180 annex E.6.10, no SPK), or before the service configuration is known (whether it needs
// protection is not known then), is not sent: never in the clear instead. The SIP engine's local error path applies
// (the request is not sent, a response is not given).
std::vector<BodyPart> McServer::protect_outgoing(const SipTransmission &transmission, std::vector<BodyPart> parts) {
  if (own_group_subscription(transmission)) return parts;
  // The requests and responses of a client's configuration management, group document or GKTP subscription follow
  // that subscription's security context, not the service configuration document (subscription_protection).
  if (const auto hiding = subscription_protection(transmission.call_id)) {
    if (!*hiding) return parts;
    // TS 24.484 clause 6.3.13.3.2.2 (TS 24.481 likewise): under the CSK of the initial SUBSCRIBE; without it (past its
    // Expiry time, TS 33.180 annex E.6.10) nothing is sent, never in the clear.
    const auto key = subscription_csks_.key(transmission.call_id, static_cast<std::uint64_t>(std::time(nullptr)));
    if (!key) throw std::runtime_error("no usable CSK of the subscription with identity hiding");
    return protect_subscription_parts(std::move(parts), *key, subscription_rules(), subscription_protection_counts_);
  }
  const bool to_client = transmission.address == core_address_;
  const auto peer = to_client ? std::string() : peer_at(transmission.address);
  if (!to_client && peer.empty()) return parts;
  const auto any = [&parts](auto condition) { return std::any_of(parts.begin(), parts.end(), condition); };
  const bool encryptable = any([this](const BodyPart &part) {
    return mcptt_xml_part(part.content_type) && !xmlsec::is_protected(part.body);
  });
  const bool signable = !any([](const BodyPart &part) { return part.content_type == signed_mime; }) &&
                        any([this](const BodyPart &part) { return signable_part(part.content_type); });
  if (!encryptable && !signable) return parts;
  if (!signalling_protection_)
    throw std::runtime_error("the service configuration document has not been read: signalling protection unknown");
  const auto &policy = *signalling_protection_;
  const bool encrypts = encryptable && (to_client ? policy.confidentiality : policy.between_servers);
  const bool signs = signable && (to_client ? policy.integrity : policy.between_servers);
  if (!encrypts && !signs) return parts;
  const auto key = to_client ? user_xml_key(transmission.response ? transmission.from_uri : transmission.to_uri)
                             : peer_xml_key(peer, true);
  if (!key)
    throw std::runtime_error(to_client ? "no usable CSK (XPK) of the recipient for the protection enabled"
                                       : "no SPK of the peer server for the protection enabled");
  if (encrypts)
    for (auto &part : parts)
      if (mcptt_xml_part(part.content_type) && !xmlsec::is_protected(part.body)) {
        part.body = xmlsec::encrypt(part.body, *key, mcptt_xml_profile());
        ++xml_encrypted_;
      }
  if (signs) parts = sign_parts(std::move(parts), *key);
  return parts;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.1.1 (TS 24.281 likewise) protects the XML bodies between the MC server and its clients and
// between MC servers. This server's own subscription to group documents is the MCS server procedure of TS 24.481
// clause 6.3.13.2.2, sent to the PSI of the GMS subscription proxy function (step b), not to a client: no client's
// CSK applies to it. Its initial SUBSCRIBE goes to that PSI, its re-SUBSCRIBEs in its dialog.
bool McServer::own_group_subscription(const SipTransmission &transmission) const {
  if (transmission.response || transmission.method != "SUBSCRIBE" || !group_subscriber_.enabled()) return false;
  return transmission.request_uri == group_subscriber_.psi() ||
         (!group_subscriber_.dialog().empty() && transmission.call_id == group_subscriber_.dialog());
}

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.3.2.2 and TS 24.481 clause 6.3.13.3.2.2: whether the initial SUBSCRIBE of a configuration
// management, group document or GKTP subscription carried "the CSK [...] in an application/mikey MIME body"
// (identity hiding, TS 24.484 clause 6.3.13.2.2 step d, TS 24.481 clause 6.3.13.2.1 step d).
bool McServer::csk_in_subscribe(const SipMessage &message) {
  return std::any_of(message.parts.begin(), message.parts.end(),
                     [](const BodyPart &part) { return part.content_type == "application/mikey"; });
}

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.3.2.2 (TS 24.481 clause 6.3.13.3.2.2 for the GMS, whose procedure the GKTP subscription of
// TS 24.481 clause 7.7 also follows): "Upon sending a SIP NOTIFY request associated with a subscription created as
// result of the received initial SIP SUBSCRIBE request, if the CSK is received in an application/mikey MIME body of
// the initial SIP SUBSCRIBE request, the CMS shall perform the confidentiality protection procedures and integrity
// protection procedures defined in 3GPP TS 24.379 [9] for MCPTT server". For the dialog of a client's subscription
// of these procedures: whether that protection applies (identity hiding). An MCS server's group document subscription
// (TS 24.481 clause 6.3.13.3.2.3) has no protection step: "the GMS shall act as a notifier according to IETF RFC 5875",
// so its NOTIFYs are sent without a client's key (false). Nothing for any other dialog, whose protection is decided
// as before. With identity hiding the protection is applied under the CSK of the initial SUBSCRIBE
// (subscription_csks_, protect_outgoing), whatever the service configuration document enables: the clause makes it
// depend on the CSK received only. The GMK in a GKTP document stays protected by its own MIKEY-SAKKE I_MESSAGE
// (TS 33.180 clause 5.7) either way.
std::optional<bool> McServer::subscription_protection(const std::string &dialog) const {
  if (dialog.empty()) return std::nullopt;
  if (const auto found = config_subscriptions_.find(dialog); found != config_subscriptions_.end())
    return found->second.identity_hiding;
  if (const auto found = doc_subscriptions_.find(dialog); found != doc_subscriptions_.end())
    return found->second.server ? false : found->second.identity_hiding;
  if (const auto found = key_subscriptions_.find(dialog); found != key_subscriptions_.end())
    return found->second.identity_hiding;
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 4.8 and clause 6.6.3.1: what the MCPTT server protects, for the subscriptions with identity hiding;
// with TS 24.484 clause 6.3.13.3.2.2 p3 (TS 24.481 likewise) the selectors of the NOTIFY's xcap-diff document too
// (subscription_profile).
SubscriptionProtectionRules McServer::subscription_rules() const {
  return {[this](const std::string &type) { return mcptt_xml_part(type) || type == xcap_diff_mime; },
          &subscription_profile(svc_.info_prefix), signed_mime, signed_ns};
}

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.3.2.2 (TS 24.481 clause 6.3.13.3.2.2 likewise for the GMS): "a) if an <EncryptedData> XML tag
// is included in the application/vnd.3gpp.mcptt-info+xml MIME body and the CSK is received in an application/mikey
// MIME body of the initial SIP SUBSCRIBE request, shall decrypt the application/vnd.3gpp.mcptt-info+xml MIME body;
// b) [the same for] the application/resource-lists+xml MIME body", and for a re-SUBSCRIBE "a) if an <EncryptedData> XML
// tag is included in the application/resource-lists+xml MIME body of the received SIP re-SUBSCRIBE request and the CSK
// was received in an application/mikey MIME body of the initial SIP SUBSCRIBE request, shall decrypt" it. The client
// protects them with "the confidentiality protection procedures and integrity protection procedures defined in 3GPP TS
// 24.379" (clause 6.3.13.2.2 steps d) 1) and c)), so the signatures are verified first (TS 24.379 clause 6.6.1.4). The
// CSK of an initial SUBSCRIBE (one whose dialog is no subscription yet) is accepted as a CSK upload (TS 33.180 clause
// 5.4, KeyClient::accept_csk) and held for the dialog; a failure is the request's protection error (403 with warning
// 139 or 140, refuse_unprotectable). Step c) then checks the CSK is the authenticated identity's (hiding_csk_owned).
std::optional<std::vector<BodyPart>> McServer::open_hidden_subscription(const SipTransmission &transmission,
                                                                        const std::vector<BodyPart> &parts) {
  if (transmission.response || transmission.method != "SUBSCRIBE" || transmission.address != core_address_ ||
      get_header(transmission.headers, "Event") != "xcap-diff")
    return std::nullopt;
  const auto unix_now = static_cast<std::uint64_t>(std::time(nullptr));
  // In the dialog of a subscription: only one whose initial SUBSCRIBE carried the CSK.
  if (subscription_protection(transmission.call_id)) {
    if (!subscription_csks_.holds(transmission.call_id)) return std::nullopt;
    const auto key = subscription_csks_.key(transmission.call_id, unix_now);
    if (!key) throw std::runtime_error("140 the CSK of the subscription is past its Expiry time");
    return open_subscription_parts(parts, *key, subscription_rules(), subscription_protection_counts_);
  }
  const auto mikey = std::find_if(parts.begin(), parts.end(),
                                  [](const BodyPart &part) { return part.content_type == "application/mikey"; });
  if (mikey == parts.end()) return std::nullopt;
  if (!keys_) throw std::runtime_error("140 no key management to accept the CSK of the SUBSCRIBE");
  xmlsec::Key key;
  try {
    key = subscription_csks_.accept(
        transmission.call_id, mikey->body,
        [this](std::string_view encoded) {
          auto initiator = KeyClient::initiator(encoded);
          auto csk = keys_->accept_csk(initiator, encoded);
          return std::make_pair(std::move(csk), std::move(initiator));
        },
        monotonic_ms());
  } catch (const std::exception &error) {
    throw std::runtime_error(std::string("140 the CSK of the SUBSCRIBE: ") + error.what());
  }
  event("subscription_csk_accepted", {{"dialog", transmission.call_id}, {"csk_id", key.id}, {"user_id", key.user}});
  return open_subscription_parts(parts, key, subscription_rules(), subscription_protection_counts_);
}

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.3.2.2 step c) ("shall use the originating MCPTT ID as an authenticated identity") with steps
// a) and b): the CSK that protected the request is the one the authenticated identity signed (its I_MESSAGE's
// initiator, TS 33.180 clause 5.4), as a CSK uploaded in a service authorisation must be (bind_authorized_user).
bool McServer::hiding_csk_owned(const SipMessage &message, const std::string &identity) const {
  if (!csk_in_subscribe(message)) return true;
  return subscription_csks_.owner(message.dialog_id) == identity;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.3.4.2 step 4: the XPK for the XPK-ID of a received signature: the SPK of the peer
// server, or the CSK of a local user while it may be used (TS 33.180 annex E.6.10).
std::optional<xmlsec::Key> McServer::key_by_id(const SipTransmission &transmission, std::uint32_t id) const {
  if (transmission.address != core_address_) {
    const auto peer = peer_at(transmission.address);
    return peer.empty() ? std::nullopt : peer_xml_key(peer, false);
  }
  for (const auto &[sip, user] : users_)
    if (user.csk && user.csk->csb_id == id && user.peer.empty())
      return csk_in_use(*user.csk) ? std::optional(xmlsec::Key{user.csk->key, user.csk->csb_id, user.id})
                                   : std::nullopt;
  return std::nullopt;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.3.1A (TS 24.281 clause 7.3.1A) items 3) a) of its second and third lists: an info body whose
// <*-access-token> and <*-client-id>, or <*-request-uri> and <*-client-id>, are both present and only one of the two
// encrypted. A body that cannot be read is left to the decryption.
bool McServer::partly_protected_pair(std::string_view info_xml, std::string_view prefix) {
  const std::string token = std::string(prefix) + "-access-token", client = std::string(prefix) + "-client-id",
                    target = std::string(prefix) + "-request-uri";
  std::map<std::string, bool> found;
  try {
    found = xmlsec::element_protection(info_xml, {token, client, target});
  } catch (const std::exception &) {
    return false;
  }
  const auto partial = [&found](const std::string &first, const std::string &second) {
    return found.contains(first) && found.contains(second) && found.at(first) != found.at(second);
  };
  return partial(token, client) || partial(target, client);
}

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.1.4: verify the integrity of the XML bodies of a received SIP request or response, then
// decrypt their confidentiality protected content, before any other procedure.
std::vector<BodyPart> McServer::protect_incoming(const SipTransmission &transmission, std::vector<BodyPart> parts) {
  if (auto opened = open_hidden_subscription(transmission, parts)) return std::move(*opened);
  // TS 24.379 clause 7.3.1A (TS 24.281 clause 7.3.1A), the service authorisation and service settings PUBLISH: "if
  // confidentiality protection has been applied to only one of" the access token and the client ID, or of the
  // request URI and the client ID, "shall determine that confidentiality protection has not been successful" (403
  // with warning 140, refuse_unprotectable).
  if (transmission.method == "PUBLISH")
    for (const auto &part : parts)
      if (part.content_type == svc_.info_mime && xmlsec::is_protected(part.body) &&
          partly_protected_pair(part.body, svc_.info_prefix))
        throw std::runtime_error("140 only one element of the protected pair is encrypted");
  const bool uploads = std::any_of(parts.begin(), parts.end(),
                                   [](const BodyPart &part) { return part.content_type == "application/mikey"; });
  // TS 24.379 clause 6.6.1.4 step 1: integrity first. The service authorisation's own CSK is checked
  // when the request is handled.
  if (const auto signatures = std::find_if(parts.begin(), parts.end(),
                                           [](const BodyPart &part) { return part.content_type == signed_mime; });
      signatures != parts.end()) {
    const auto id = xmlsec::signature_key_id(signatures->body);
    const auto key = id ? key_by_id(transmission, *id) : std::nullopt;
    if (key || !uploads) parts = verify_parts(std::move(parts), key);
  }
  for (auto &part : parts) {
    if (!mcptt_xml_part(part.content_type) || !xmlsec::is_protected(part.body)) continue;
    std::optional<xmlsec::Key> key;
    if (transmission.address == core_address_) {
      const auto id = xmlsec::key_id(part.body);
      // TS 33.180 annex E.6.10: a CSK past its Expiry time opens nothing (the content is refused below).
      for (const auto &[sip, user] : users_)
        if (id && user.csk && user.csk->csb_id == *id && user.peer.empty() && csk_in_use(*user.csk))
          key = xmlsec::Key{user.csk->key, user.csk->csb_id, user.id};
    } else if (const auto peer = peer_at(transmission.address); !peer.empty())
      key = peer_xml_key(peer, false);
    // The service authorisation's CSK is not known until the request is handled.
    if (!key && uploads) continue;
    if (!key) throw std::runtime_error("no XPK for the protected content");
    part.body = xmlsec::decrypt(part.body, *key);
    ++xml_decrypted_;
  }
  return parts;
}

} // namespace mcx
