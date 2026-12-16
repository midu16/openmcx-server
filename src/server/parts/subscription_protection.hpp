//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Identity hiding in a client's configuration management, group document or GKTP subscription (TS 24.484 clause
// 6.3.13.3.2.2, TS 24.481 clause 6.3.13.3.2.2, whose procedure the GKTP subscription of TS 24.481 clause 7.7 also
// follows): the CSK the initial SUBSCRIBE carries in an application/mikey body, held for the subscription's dialog,
// the opening of the subscriber's protected bodies with it (steps a) and b) of the initial SUBSCRIBE, step a) of the
// re-SUBSCRIBE) and the protection of the NOTIFYs under it ("the confidentiality protection procedures and integrity
// protection procedures defined in 3GPP TS 24.379 for MCPTT server"). Used by McServer::protect_incoming and
// protect_outgoing (src/server/xml_protection.cpp).
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19),
// TS 33.180 V19.4.0 (Rel-19).
#pragma once

#include "mcx/keying.hpp"
#include "mcx/sip.hpp"
#include "mcx/xml_security.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mcx {

//------------------------------------------------------------------------------
// What the service protects (TS 24.379 clause 4.8 and clause 6.6.3.1): the XML bodies that carry confidentiality
// protected content and their elements and attributes, and the signatures body with its root namespace.
struct SubscriptionProtectionRules {
  std::function<bool(const std::string &)> protected_xml;
  const xmlsec::Profile *profile = nullptr;
  std::string signed_mime, signed_namespace;
};

//------------------------------------------------------------------------------
// RFC 5875 section 4: the body of the NOTIFYs of these subscriptions (RFC 5874).
inline constexpr const char *xcap_diff_mime = "application/xcap-diff+xml";

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.3.2.2 p3 (TS 24.481 clause 6.3.13.3.2.2 likewise) with TS 24.379 clauses 6.6.2.3.2 and
// 6.6.2.3.4: what a subscription with identity hiding protects, the service's signalling profile (TS 24.379 clause 4.8)
// and the selectors of the NOTIFY's xcap-diff document (RFC 5874 section 4: the "sel" attribute of <document> and
// <element>), which name the subscriber's MCPTT ID or the group ID in their XCAP path, encrypted as the <entry> URIs of
// the subscriber's resource list are (TS 33.180 clause 9.3.4.3: an encrypted URI). TS 24.379 clause 4.8 does not name
// the xcap-diff document (a spec text gap, not reported to 3GPP): without it the identities the subscriber hid in its resource
// list would be sent back in the clear. info_prefix as xmlsec::signalling_profile's.
const xmlsec::Profile &subscription_profile(std::string_view info_prefix);

//------------------------------------------------------------------------------
// The protection applied and removed, as the status reports it.
struct SubscriptionProtectionCounts {
  unsigned encrypted = 0, decrypted = 0, signed_bodies = 0, verified = 0;
};

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.3.2.2 (TS 24.481 likewise): the CSKs "received in an application/mikey MIME body of the
// initial SIP SUBSCRIBE request", one per subscription dialog, with the MC service ID that signed the I_MESSAGE (its
// initiator, TS 33.180 clause 5.4), whom the XPK serves (TS 33.180 annex F.1.4 P0).
class SubscriptionCsks {
public:
  // Opens a CSK upload I_MESSAGE (base64): the CSK and its initiator (KeyClient::accept_csk, which refuses a replay).
  using Accept = std::function<std::pair<keying::KeyMessage, std::string>(std::string_view)>;
  // OpenMCS's bound on the CSKs held (TS 24.484 gives none): those of three subscription kinds of max_subscriptions
  // (McServer) each, and as many initial SUBSCRIBEs not yet answered.
  static constexpr std::size_t max_held = 1024;

  // TS 24.484 clause 6.3.13.3.2.2 steps a) and b) of the initial SUBSCRIBE: the CSK of the application/mikey body
  // accepted for the dialog and held; the same CSK again in that dialog (a retransmission) is the one held, not
  // accepted twice. now_ms: monotonic, for purge(). Throws when the I_MESSAGE is refused or too many are held.
  xmlsec::Key accept(const std::string &dialog, std::string_view mikey, const Accept &open, std::uint64_t now_ms);
  // The XPK of the dialog's CSK while it may be used (TS 33.180 annex E.6.10, unix_now), nothing otherwise.
  std::optional<xmlsec::Key> key(const std::string &dialog, std::uint64_t unix_now) const;
  // The MC service ID that sent the dialog's CSK; nothing without one.
  std::optional<std::string> owner(const std::string &dialog) const;

  // Whether a CSK is held for the dialog (also one past its Expiry time).
  bool holds(const std::string &dialog) const { return held_.contains(dialog); }

  // The CSKs of dialogs that are no subscription (any more) go, once older than grace_ms (an initial SUBSCRIBE is
  // answered within the transaction's lifetime, RFC 3261 Timer F).
  void purge(const std::function<bool(const std::string &)> &subscription, std::uint64_t now_ms,
             std::uint64_t grace_ms = 64000);

  std::size_t size() const { return held_.size(); }

private:
  struct Held {
    keying::KeyMessage csk;
    std::string owner;
    std::uint64_t since_ms = 0;
  };

  std::map<std::string, Held> held_;
};

//------------------------------------------------------------------------------
// TS 24.379 clause 6.6.1.4 for a subscription with identity hiding (TS 24.484 clause 6.3.13.3.2.2 steps a) and b),
// re-SUBSCRIBE step a)): the signatures verified (clause 6.6.3.4.2; a failure throws "139 ...") and removed, then the
// encrypted content decrypted (clause 6.6.2.4.2; a failure throws "140 ...") under the subscription's CSK. Content in
// the clear passes as it is.
std::vector<BodyPart> open_subscription_parts(std::vector<BodyPart> parts, const xmlsec::Key &key,
                                              const SubscriptionProtectionRules &rules,
                                              SubscriptionProtectionCounts &counts);

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.3.2.2 (TS 24.481 likewise), the NOTIFY of a subscription with identity hiding: the
// confidentiality protection (TS 24.379 clause 6.6.2.3.2: the protected XML content encrypted) and integrity
// protection (clause 6.6.3.3.2: every XML MIME body signed, TS 33.180 clause 9.3.5) under the subscription's CSK.
std::vector<BodyPart> protect_subscription_parts(std::vector<BodyPart> parts, const xmlsec::Key &key,
                                                 const SubscriptionProtectionRules &rules,
                                                 SubscriptionProtectionCounts &counts);

} // namespace mcx
