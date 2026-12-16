//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCS server's subscription to group documents (src/server/parts/group_document_subscriber.hpp): the initial
// SUBSCRIBE, the re-SUBSCRIBE in its dialog with the modified list when a group is added or removed, the in-dialog
// refresh, the end of the subscription, and the NOTIFYs of the changes (RFC 5875), driven through fake SIP callbacks.
//
// Specifications: TS 24.481 V19.3.0 (Rel-19) clause 6.3.13.2.2, RFC 5875, RFC 6665.
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "mcx/protocol.hpp"
#include "mcx/service.hpp"
#include "parts/group_document_subscriber.hpp"

#include <cassert>
#include <deque>
#include <iostream>
#include <stdexcept>
using namespace mcx;

namespace {
constexpr const char *psi = "sip:mcptt-gms@mcx.test";
constexpr const char *prefix = "org.openmobilealliance.groups/global/byGroupID/";

// One SUBSCRIBE sent through the fake callbacks.
struct Sent {
  bool in_dialog = false;
  std::string uri, dialog, type, body;
  unsigned expires = 0;
  std::vector<SipHeader> headers;
  SipResponseHandler handler;
};

//------------------------------------------------------------------------------
// Helper: a subscriber whose SUBSCRIBEs are recorded, whose deferred tasks run at once, and whose changes are listed.
struct Harness {
  std::deque<Sent> sent;
  std::vector<std::pair<std::string, bool>> changed;
  bool dialog_gone = false;
  GroupDocumentSubscriber subscriber;

  explicit Harness(std::string uri = psi)
      : subscriber(std::move(uri),
                   GroupDocumentSubscriber::Callbacks{
                       [this](const std::string &to, unsigned expires, const std::vector<SipHeader> &headers,
                              const std::string &type, const std::string &body, SipResponseHandler handler) {
                         sent.push_back({false, to, "dialog-" + std::to_string(sent.size() + 1), type, body, expires,
                                         headers, std::move(handler)});
                         return sent.back().dialog;
                       },
                       [this](const std::string &dialog, const std::vector<SipHeader> &headers, const std::string &type,
                              const std::string &body, SipResponseHandler handler) {
                         if (dialog_gone) throw std::runtime_error("no such dialog");
                         sent.push_back({true, {}, dialog, type, body, 0, headers, std::move(handler)});
                       },
                       [] { return std::string("sip:mcvideo@10.0.0.5:5060"); },
                       [](std::function<void()> task) { task(); }, [](const std::string &, const Json &) {},
                       [this](const std::string &group, bool removed) { changed.emplace_back(group, removed); }}) {}

  // Answers the last SUBSCRIBE.
  void answer(int status, const std::string &expires = "3600") {
    SipResponse response;
    response.status_code = status;
    response.headers = {{"Expires", expires}};
    sent.back().handler(response);
  }

  // A NOTIFY in the dialog with an xcap-diff body and a Subscription-State.
  std::optional<SipResponse> notify(const std::string &dialog, const std::string &documents,
                                    const std::string &state = "active;expires=3600") {
    SipMessage message;
    message.method = "NOTIFY";
    message.dialog_id = dialog;
    message.headers = {{"Event", "xcap-diff"}, {"Subscription-State", state}};
    message.body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><xcap-diff xmlns=\"urn:ietf:params:xml:ns:xcap-diff\" "
                   "xcap-root=\"https://gms.mcx.test/xcap-root/\">" +
                   documents + "</xcap-diff>";
    return subscriber.notified(message);
  }
};

//------------------------------------------------------------------------------
// Helper: the groups a resource list names, decoded (TS 24.481 clause 7.2.10.2).
std::vector<std::string> listed(const std::string &body) {
  std::vector<std::string> groups;
  for (const auto &entry : parse_xcap_resource_list(body)) {
    assert(entry.starts_with(prefix)); // step a) 1) A): relative to the XCAP root
    groups.push_back(entry.substr(std::string(prefix).size()));
  }
  return groups;
}

//------------------------------------------------------------------------------
// Helper: a <document> of an xcap-diff body.
std::string document(const std::string &segment, const std::string &previous, const std::string &next) {
  std::string out = "<document sel=\"" + std::string(prefix) + segment + "\"";
  if (!previous.empty()) out += " previous-etag=\"" + previous + "\"";
  if (!next.empty()) out += " new-etag=\"" + next + "\"";
  return out + "/>";
}

//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13.2.2 p1: the initial SUBSCRIBE for the first group: step a) the resource list naming its
// document by group ID, step b) the Request-URI the PSI of the subscription proxy function, step e) the MCPTT ICSI
// in P-Asserted-Service, step f) the g.3gpp.icsi-ref media feature tag in the Contact. Nothing before a group is
// followed, nothing without a PSI.
void InitialSubscribe() {
  Harness none("");
  none.subscriber.follow("sip:g1@mcx.test");
  none.subscriber.tick(1000);
  assert(none.sent.empty() && !none.subscriber.enabled());

  Harness h;
  h.subscriber.tick(1000);
  assert(h.sent.empty());
  h.subscriber.follow("sip:g1@mcx.test");
  h.subscriber.tick(1000);
  assert(h.sent.size() == 1);
  const auto &first = h.sent.front();
  assert(!first.in_dialog && first.uri == psi && first.expires == 3600);
  assert(first.type == resource_lists_mime);
  assert(listed(first.body) == std::vector<std::string>{"sip:g1@mcx.test"});
  assert(get_header(first.headers, "P-Asserted-Service") == mcptt_service.icsi);
  const auto contact = std::string(get_header(first.headers, "Contact"));
  assert(contact.find("+g.3gpp.icsi-ref=\"" + std::string(mcptt_service.icsi_encoded) + "\"") != std::string::npos);
  assert(!h.subscriber.following("sip:g1@mcx.test"));
  // Nothing more while the answer is awaited.
  h.subscriber.tick(2000);
  assert(h.sent.size() == 1);
  h.answer(200);
  assert(!h.subscriber.following("sip:g1@mcx.test") && h.subscriber.dialog() == "dialog-1");
  // Covered once the full state names the document.
  h.notify("dialog-1", document("sip:g1@mcx.test", "", "e1"));
  assert(h.subscriber.following("sip:g1@mcx.test"));
  h.subscriber.tick(3000);
  assert(h.sent.size() == 1);
}

//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13.2.2 p5: a group added is a re-SUBSCRIBE in the dialog, not a new initial SUBSCRIBE: step a)
// the modified list, one <entry> per document (a) 1) A) relative to the XCAP root, B) by group ID), step b) the
// g.3gpp.icsi-ref media feature tag in the Contact. Several groups added while an answer is awaited go in one
// re-SUBSCRIBE after it; a group removed is a re-SUBSCRIBE with the list without it.
void ResubscribeWithModifiedList() {
  Harness h;
  h.subscriber.follow("sip:g1@mcx.test");
  h.subscriber.tick(1000);
  h.subscriber.follow("sip:g2@mcx.test");
  h.subscriber.follow("sip:g3 x@mcx.test"); // percent-encoded in its path segment
  h.subscriber.tick(1100);
  assert(h.sent.size() == 1);
  h.answer(200);
  h.subscriber.tick(1200);
  assert(h.sent.size() == 2);
  const auto &modified = h.sent.back();
  assert(modified.in_dialog && modified.dialog == "dialog-1");
  assert(modified.type == resource_lists_mime);
  assert(modified.body.find("g3%20x") != std::string::npos);
  assert(listed(modified.body) ==
         (std::vector<std::string>{"sip:g1@mcx.test", "sip:g2@mcx.test", "sip:g3%20x@mcx.test"}));
  const auto contact = std::string(get_header(modified.headers, "Contact"));
  assert(contact.find("+g.3gpp.icsi-ref=\"" + std::string(mcptt_service.icsi_encoded) + "\"") != std::string::npos);
  assert(get_header(modified.headers, "Event") == "xcap-diff" && get_header(modified.headers, "Expires") == "3600");
  assert(!h.subscriber.following("sip:g2@mcx.test"));
  h.answer(200);
  assert(!h.subscriber.following("sip:g2@mcx.test") && !h.subscriber.following("sip:g1@mcx.test"));
  h.notify("dialog-1", document("sip:g1@mcx.test", "", "e1") + document("sip:g2@mcx.test", "", "f1"));
  assert(h.subscriber.following("sip:g2@mcx.test") && h.subscriber.following("sip:g1@mcx.test"));
  // A group already followed changes nothing.
  h.subscriber.follow("sip:g2@mcx.test");
  h.subscriber.tick(1300);
  assert(h.sent.size() == 2);
  // A group removed: the list without it.
  h.subscriber.forget("sip:g1@mcx.test");
  h.subscriber.tick(1400);
  assert(h.sent.size() == 3 && h.sent.back().in_dialog);
  assert(listed(h.sent.back().body) == (std::vector<std::string>{"sip:g2@mcx.test", "sip:g3%20x@mcx.test"}));
  h.answer(200);
  assert(!h.subscriber.following("sip:g1@mcx.test"));
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.1.2.2: the refresh is a re-SUBSCRIBE in the dialog at four fifths of the duration granted (with
// the list, unchanged); the last group removed ends the subscription (Expires 0, no list), and a later group starts
// a new one.
void RefreshAndEnd() {
  Harness h;
  h.subscriber.follow("sip:g1@mcx.test");
  h.subscriber.tick(0);
  h.answer(200, "100");
  h.subscriber.tick(79000);
  assert(h.sent.size() == 1);
  h.subscriber.tick(80000);
  assert(h.sent.size() == 2 && h.sent.back().in_dialog && h.sent.back().dialog == "dialog-1");
  assert(listed(h.sent.back().body) == std::vector<std::string>{"sip:g1@mcx.test"});
  h.answer(200);
  h.subscriber.forget("sip:g1@mcx.test");
  h.subscriber.tick(81000);
  assert(h.sent.size() == 3 && h.sent.back().in_dialog);
  assert(get_header(h.sent.back().headers, "Expires") == "0" && h.sent.back().body.empty());
  h.answer(200, "0");
  assert(h.subscriber.dialog().empty() && !h.subscriber.status().at("subscribed").get<bool>());
  // Its final NOTIFY is answered still.
  assert(h.notify("dialog-1", "", "terminated;reason=timeout")->status_code == 200);
  h.subscriber.follow("sip:g4@mcx.test");
  h.subscriber.tick(82000);
  assert(h.sent.size() == 4 && !h.sent.back().in_dialog && h.sent.back().uri == psi);
}

//------------------------------------------------------------------------------
// RFC 6665 section 4.1.2.2: a re-SUBSCRIBE refused other than with 481 leaves the subscription as it was, retried
// later in the dialog; 481, a dialog that is gone, or a refused initial SUBSCRIBE leave none, and a new initial
// SUBSCRIBE follows.
void Failures() {
  Harness h;
  h.subscriber.follow("sip:g1@mcx.test");
  h.subscriber.tick(0);
  h.answer(403);
  assert(h.subscriber.dialog().empty());
  h.subscriber.tick(1000);
  assert(h.sent.size() == 1); // the retry waits
  h.subscriber.tick(30000);
  assert(h.sent.size() == 2 && !h.sent.back().in_dialog);
  h.answer(200);
  h.subscriber.follow("sip:g2@mcx.test");
  h.subscriber.tick(31000);
  assert(h.sent.size() == 3 && h.sent.back().in_dialog);
  h.notify("dialog-2", document("sip:g1@mcx.test", "", "e1"));
  h.answer(403);
  assert(h.subscriber.following("sip:g1@mcx.test") && !h.subscriber.following("sip:g2@mcx.test"));
  h.subscriber.tick(32000);
  assert(h.sent.size() == 3);
  h.subscriber.tick(61000);
  assert(h.sent.size() == 4 && h.sent.back().in_dialog && h.sent.back().dialog == "dialog-2");
  h.answer(481);
  assert(h.subscriber.dialog().empty());
  h.subscriber.tick(91000);
  assert(h.sent.size() == 5 && !h.sent.back().in_dialog);
  assert(listed(h.sent.back().body) == (std::vector<std::string>{"sip:g1@mcx.test", "sip:g2@mcx.test"}));
  h.answer(200);
  // The dialog gone at the engine: a new initial SUBSCRIBE at once.
  h.dialog_gone = true;
  h.subscriber.follow("sip:g3@mcx.test");
  h.subscriber.tick(92000);
  assert(h.sent.size() == 6 && !h.sent.back().in_dialog);
  // A late answer to an older SUBSCRIBE is ignored: the NOTIFY "terminated" replaced it.
  assert(h.notify(h.subscriber.dialog(), "", "terminated;reason=noresource")->status_code == 200);
  h.answer(200);
  assert(h.subscriber.dialog().empty() && !h.subscriber.following("sip:g3@mcx.test"));
  h.subscriber.tick(94000);
  assert(h.sent.size() == 7 && !h.sent.back().in_dialog);
}

//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13.2.2 p2 with RFC 5875: the NOTIFYs of the subscription. The full state after a SUBSCRIBE
// names each document (changed when its entity tag is new to the subscriber, not when it is the one known); a new
// entity tag is a change; no new-etag is a removal, after which the group is no longer followed (re-SUBSCRIBE with
// the list without it). Another dialog's NOTIFY is not this subscription's.
void Notifications() {
  Harness h;
  h.subscriber.follow("sip:g1@mcx.test");
  h.subscriber.follow("sip:g2@mcx.test");
  h.subscriber.tick(0);
  h.answer(200);
  assert(!h.notify("other", document("sip:g1@mcx.test", "", "e1")));
  assert(h.notify("dialog-1", document("sip:g1@mcx.test", "", "e1") + document("sip:g2@mcx.test", "", "f1"))
             ->status_code == 200);
  assert(h.changed.size() == 2);
  // A re-SUBSCRIBE's full state with the same entity tags: no change.
  h.changed.clear();
  h.notify("dialog-1", document("sip:g1@mcx.test", "", "e1") + document("sip:g2@mcx.test", "", "f1"));
  assert(h.changed.empty());
  h.notify("dialog-1", document("sip:g1@mcx.test/~~/list-service/list", "e1", "e2"));
  assert(h.changed == (std::vector<std::pair<std::string, bool>>{{"sip:g1@mcx.test", false}}));
  h.changed.clear();
  h.notify("dialog-1", document("sip:g2@mcx.test", "f1", ""));
  assert(h.changed == (std::vector<std::pair<std::string, bool>>{{"sip:g2@mcx.test", true}}));
  h.subscriber.tick(1000);
  assert(h.sent.size() == 2 && h.sent.back().in_dialog);
  assert(listed(h.sent.back().body) == std::vector<std::string>{"sip:g1@mcx.test"});
  // A group not followed, or a malformed selector, is not reported.
  h.changed.clear();
  h.notify("dialog-1", document("sip:g9@mcx.test", "", "x") + document("%zz", "", "x"));
  assert(h.changed.empty());
}

//------------------------------------------------------------------------------
// RFC 5874 section 4: the documents of an xcap-diff body, and at most 64 groups followed (the entries the GMS reads).
void Parsing() {
  const auto changes = group_document_changes(
      "<xcap-diff xmlns=\"urn:ietf:params:xml:ns:xcap-diff\" xcap-root=\"https://gms/xcap-root/\">"
      "<document sel=\"/org.openmobilealliance.groups/global/byGroupID/sip:a%40b@mcx.test\" previous-etag=\"1\" "
      "new-etag=\"2\"/><document sel=\"org.3gpp.MCPTT-GKTP/global/x\" new-etag=\"3\"/>"
      "<document sel=\"org.openmobilealliance.groups/global/byGroupID/sip:c@mcx.test\" previous-etag=\"4\"/>"
      "</xcap-diff>");
  assert(changes.size() == 2);
  assert(changes[0].group == "sip:a@b@mcx.test" && changes[0].previous_etag == "1" && changes[0].new_etag == "2");
  assert(!changes[0].removed && changes[1].group == "sip:c@mcx.test" && changes[1].removed);

  Harness h;
  for (int n = 0; n < 70; ++n) h.subscriber.follow("sip:g" + std::to_string(n) + "@mcx.test");
  h.subscriber.tick(0);
  assert(listed(h.sent.back().body).size() == GroupDocumentSubscriber::max_groups);
}
} // namespace

//------------------------------------------------------------------------------
int main() {
  InitialSubscribe();
  ResubscribeWithModifiedList();
  RefreshAndEnd();
  Failures();
  Notifications();
  Parsing();
  std::cout << "group document subscriber tests passed\n";
  return 0;
}
