//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Identity hiding in a client's configuration management subscription, the CMS side
// (src/server/parts/subscription_protection.hpp):
// - TS 24.484 clause 6.3.13.3.2.2 p2 a) and b): the mcptt-info and resource-lists bodies of an initial SUBSCRIBE,
//   protected by the client under the CSK of its application/mikey body (clause 6.3.13.2.2 p1 d)), are verified and
//   decrypted with that CSK; a tampered body, signatures or content under another key are refused with 139 or 140
//   (TS 24.379 clauses 6.6.3.4.2 and 6.6.2.4.2);
// - p5 a): a re-SUBSCRIBE's resource list is opened with the CSK held for the dialog;
// - p3: the NOTIFY's XML bodies are protected under that CSK (encrypted content of TS 24.379 clause 4.8 and the
//   xcap-diff selectors naming the MCPTT ID or group ID, every XML MIME body signed), and the client's opening of them
//   gives them back;
// - the CSK held per dialog: accepted once (the same CSK again is the one held), unusable past its Expiry time
//   (TS 33.180 annex E.6.10), dropped once its dialog is no subscription.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19).
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "mcx/ims_aka.hpp"
#include "parts/subscription_protection.hpp"

#include <cassert>
#include <ctime>
#include <iostream>
#include <stdexcept>
#include <string>
using namespace mcx;

namespace {
//------------------------------------------------------------------------------
// Helper: the text of the error the call throws, or empty when it throws none.
template <typename Call> std::string error_of(Call call) {
  try {
    call();
  } catch (const std::exception &error) {
    return error.what();
  }
  return {};
}

const std::string alice = "sip:alice.mcptt@mcx.example";
const std::string info_mime = "application/vnd.3gpp.mcptt-info+xml", list_mime = "application/resource-lists+xml";
const std::string signed_mime = "application/vnd.3gpp.mcptt-signed+xml";

const SubscriptionProtectionRules rules{
    [](const std::string &type) { return type == info_mime || type == list_mime || type == xcap_diff_mime; },
    &subscription_profile("mcptt"), signed_mime, "urn:3gpp:ns:mcpttSignedDoc:1.0"};

//------------------------------------------------------------------------------
// Helper: a CSK (purpose tag 2) with the given seed and Expiry time.
keying::KeyMessage csk(std::uint8_t seed, std::uint32_t id, std::uint64_t expiry) {
  keying::KeyMessage key;
  key.key.fill(seed);
  key.csb_id = id;
  key.ntp_seconds = static_cast<std::uint64_t>(std::time(nullptr)) + 2208988800ULL;
  key.properties = keying::KeyProperties{2, 1, 0, expiry, {}, {}};
  return key;
}

// The bodies of the CMC's initial SUBSCRIBE (TS 24.484 clause 6.3.13.2.2 p1 b) 1) and c)).
const std::string info = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><mcpttinfo xmlns=\"urn:3gpp:ns:mcpttInfo:1.0\">"
                         "<mcptt-Params><mcptt-access-token type=\"Normal\"><mcpttString>eyJ.token.sig</mcpttString>"
                         "</mcptt-access-token><mcptt-client-id type=\"Normal\"><mcpttString>urn:uuid:1</mcpttString>"
                         "</mcptt-client-id></mcptt-Params></mcpttinfo>";

// Helper: the same document, but for the line breaks the XML library writes after the declaration and at the end.
bool same_xml(std::string a, std::string b) {
  std::erase(a, '\n');
  std::erase(b, '\n');
  return a == b;
}

const std::string list =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><resource-lists "
    "xmlns=\"urn:ietf:params:xml:ns:resource-lists\"><list><entry "
    "uri=\"org.3gpp.mcptt.user-profile/users/sip:alice.mcptt@mcx.example/mcptt-user-profile-1.xml\"/>"
    "</list></resource-lists>";
} // namespace

int main() {
  const auto unix_now = static_cast<std::uint64_t>(std::time(nullptr));
  const auto held = csk(0x21, 0x20000011U, unix_now + 3600);
  const xmlsec::Key key{held.key, held.csb_id, alice};
  SubscriptionProtectionCounts counts;

  // The client's protection (the same procedures as the NOTIFY's, TS 24.379 clause 6.6) and the CMS's opening.
  const std::vector<BodyPart> clear{{info_mime, info}, {list_mime, list}, {"application/mikey", "AQID"}};
  const auto sent = protect_subscription_parts(clear, key, rules, counts);
  assert(sent.size() == 4 && sent.back().content_type == signed_mime);
  assert(sent[0].body.find("eyJ.token.sig") == std::string::npos &&
         sent[0].body.find("EncryptedData") != std::string::npos);
  assert(sent[1].body.find("alice.mcptt") == std::string::npos && xmlsec::is_protected(sent[1].body));
  assert(sent[2].body == "AQID" &&
         sent[2].content_id.empty()); // the MIKEY body is no XML: neither encrypted nor signed
  const auto opened = open_subscription_parts(sent, key, rules, counts);
  assert(opened.size() == 3 && same_xml(opened[0].body, info) && same_xml(opened[1].body, list));
  assert(counts.encrypted == 2 && counts.decrypted == 2 && counts.signed_bodies == 1 && counts.verified == 1);

  // Refusals: a tampered body (139), signatures or encrypted content under another key (139, 140).
  auto tampered = sent;
  tampered[1].body.insert(tampered[1].body.find("<list>") + 6, "<!-- -->");
  assert(error_of([&] { open_subscription_parts(tampered, key, rules, counts); }).starts_with("139"));
  const xmlsec::Key other{csk(0x22, 0x20000012U, 0).key, 0x20000012U, alice};
  const auto foreign = protect_subscription_parts(clear, other, rules, counts);
  assert(error_of([&] { open_subscription_parts(foreign, key, rules, counts); }).starts_with("139"));
  auto unsigned_foreign = foreign;
  unsigned_foreign.pop_back();
  assert(error_of([&] { open_subscription_parts(unsigned_foreign, key, rules, counts); }).starts_with("140"));
  // Content in the clear passes as it is (a re-SUBSCRIBE without bodies, p5 a)).
  assert(open_subscription_parts({}, key, rules, counts).empty());

  // p3: the NOTIFY (an xcap-diff document): its selectors, which name the subscriber's MCPTT ID (a <document>) or a
  // group ID (the <element> of a GKTP document), encrypted as URIs (TS 24.379 clause 6.6.2.3.4) under the CSK, the
  // XCAP root and the entity tags in the clear; signed under the CSK; the client's opening gives them back.
  const std::string diff =
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?><xcap-diff xmlns=\"urn:ietf:params:xml:ns:xcap-diff\" "
      "xcap-root=\"https://cms/xcap-root/\"><document "
      "sel=\"org.3gpp.mcptt.user-profile/users/sip:alice.mcptt@mcx.example/mcptt-user-profile-1.xml\" "
      "new-etag=\"e1\"/><element sel=\"org.3gpp.MCPTT-GKTP/global/sip:group1@mcx.example/~~/GKTPs\" "
      "exists=\"true\"/></xcap-diff>";
  const std::vector<BodyPart> notify{{xcap_diff_mime, diff}};
  const auto protected_notify = protect_subscription_parts(notify, key, rules, counts);
  assert(protected_notify.size() == 2 && protected_notify[1].content_type == signed_mime &&
         xmlsec::signature_key_id(protected_notify[1].body) == key.id);
  const auto &hidden = protected_notify[0].body;
  assert(hidden.find("alice") == std::string::npos && hidden.find("group1") == std::string::npos);
  assert(hidden.find("xcap-root=\"https://cms/xcap-root/\"") != std::string::npos &&
         hidden.find("new-etag=\"e1\"") != std::string::npos && xmlsec::key_id(hidden) == key.id);
  assert(same_xml(open_subscription_parts(protected_notify, key, rules, counts).front().body, diff));
  // An xcap-diff document without selectors (no document changed): signed, nothing to encrypt.
  const std::vector<BodyPart> empty{{xcap_diff_mime, "<xcap-diff xmlns=\"urn:ietf:params:xml:ns:xcap-diff\" "
                                                     "xcap-root=\"https://cms/\"/>"}};
  const auto protected_empty = protect_subscription_parts(empty, key, rules, counts);
  assert(protected_empty.size() == 2 && !xmlsec::is_protected(protected_empty[0].body));
  const auto opened_empty = open_subscription_parts(protected_empty, key, rules, counts).front().body;
  assert(!xmlsec::is_protected(opened_empty) && opened_empty.find("xcap-root=\"https://cms/\"") != std::string::npos);

  // The CSKs held per dialog. The I_MESSAGE is a real one (KeyClient::key_id reads its CSB-ID), signed by alice.
  const keying::Period period{"https://kms.mcx.example", 2592000, 0};
  const auto authority = keying::create_authority(period);
  const auto ntp = unix_now + 2208988800ULL;
  const auto sender = keying::issue(authority, alice, ntp);
  auto upload = held;
  upload.ntp_seconds = ntp;
  const keying::KeyParameterWireProfile wire{10, 1, 121, 120};
  const auto message =
      aka::base64(keying::create_mikey(authority.public_parameters, sender, "sip:mcptt@mcx.example", upload, &wire));
  SubscriptionCsks csks;
  int opens = 0;
  const auto open = [&](std::string_view) {
    ++opens;
    return std::make_pair(held, alice);
  };
  const auto first = csks.accept("d1", message, open, 1000);
  assert(opens == 1 && first.id == held.csb_id && first.user == alice && csks.owner("d1") == alice);
  // The same request again (its CSK-ID held for the dialog): the CSK held, the I_MESSAGE not opened twice.
  (void)csks.accept("d1", message, open, 2000);
  assert(opens == 1 && csks.size() == 1);
  // A refused I_MESSAGE holds nothing.
  assert(!error_of([&] {
            csks.accept(
                "d2", message,
                [](std::string_view) -> std::pair<keying::KeyMessage, std::string> {
                  throw std::runtime_error("duplicate or replayed CSK");
                },
                1000);
          }).empty());
  assert(!csks.holds("d2") && !csks.owner("d2"));
  // Past its Expiry time the CSK is no XPK (TS 33.180 annex E.6.10).
  assert(csks.key("d1", unix_now) && !csks.key("d1", unix_now + 3600));
  // Purge: a dialog that is a subscription keeps its CSK; one that is not loses it after the grace time only.
  (void)csks.accept(
      "d3", message, [&](std::string_view) { return std::make_pair(csk(0x23, 0x20000013U, 0), alice); }, 1000);
  csks.purge([](const std::string &dialog) { return dialog == "d1"; }, 2000);
  assert(csks.holds("d1") && csks.holds("d3"));
  csks.purge([](const std::string &dialog) { return dialog == "d1"; }, 1000 + 64000);
  assert(csks.holds("d1") && !csks.holds("d3"));

  std::cout << "subscription protection: ok\n";
  return 0;
}
