//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCS server as a subscriber to the group documents of its groups (group_document_subscriber.hpp).
//
// Specifications: TS 24.481 V19.3.0 (Rel-19), RFC 5875, RFC 6665.

#include "parts/group_document_subscriber.hpp"

#include "mcx/http.hpp"
#include "mcx/protocol.hpp"
#include "mcx/service.hpp"
#include "request_values.hpp"

#include <algorithm>

namespace mcx {
namespace {
// The subscription's duration asked for (RFC 6665 section 4.1.2.1), refreshed at four fifths of the duration granted.
constexpr unsigned subscription_s = 3600;
// The retries after a failed SUBSCRIBE, and after the GMS ended the subscription.
constexpr std::uint64_t retry_ms = 30000, renew_ms = 2000;
// TS 24.481 clause 7.2.10.2: the path of a group document addressed by a group ID, relative to the XCAP root.
constexpr std::string_view by_group_id = "org.openmobilealliance.groups/global/byGroupID/";

//------------------------------------------------------------------------------
// Helper: the value of an attribute of an element's start tag ("" when absent).
std::string attribute(std::string_view element, std::string_view name) {
  const auto key = " " + std::string(name) + "=\"";
  const auto at = element.find(key);
  if (at == std::string_view::npos) return {};
  const auto start = at + key.size();
  const auto end = element.find('"', start);
  return std::string(element.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start));
}
} // namespace

//------------------------------------------------------------------------------
std::string group_document_resource_list(const std::set<std::string> &groups) {
  std::vector<std::string> references;
  for (const auto &group : groups) references.push_back(std::string(by_group_id) + xcap_segment(group));
  return xcap_resource_list(references);
}

//------------------------------------------------------------------------------
// RFC 5874 section 4: <document sel="..." previous-etag="..." new-etag="..."/>; the "sel" is the path relative to
// the XCAP root, which a leading "/" or a path before the AUID does not change; an element selector ("/~~/") names
// the same document.
std::vector<GroupDocumentChange> group_document_changes(std::string_view xcap_diff) {
  std::vector<GroupDocumentChange> changes;
  for (auto at = xcap_diff.find("<document"); at != std::string_view::npos; at = xcap_diff.find("<document", at + 1)) {
    const auto end = xcap_diff.find('>', at);
    const auto element = xcap_diff.substr(at, end == std::string_view::npos ? std::string_view::npos : end - at);
    const auto sel = attribute(element, "sel");
    const auto path = sel.find(by_group_id);
    if (path == std::string::npos) continue;
    auto segment = sel.substr(path + by_group_id.size());
    if (const auto selector = segment.find("/~~/"); selector != std::string::npos) segment.resize(selector);
    // A selector with a malformed percent-encoding names no group (RFC 3986 section 2.1).
    const auto group = percent_decode(segment);
    if (!group || group->empty()) continue;
    GroupDocumentChange change{*group, attribute(element, "previous-etag"), attribute(element, "new-etag")};
    change.removed = element.find(" new-etag=\"") == std::string_view::npos;
    changes.push_back(std::move(change));
  }
  return changes;
}

//------------------------------------------------------------------------------
GroupDocumentSubscriber::GroupDocumentSubscriber(std::string psi, Callbacks callbacks)
    : psi_(std::move(psi)), callbacks_(std::move(callbacks)) {}

//------------------------------------------------------------------------------
void GroupDocumentSubscriber::follow(const std::string &group) {
  if (!enabled() || group.empty() || wanted_.contains(group) || wanted_.size() >= max_groups) return;
  wanted_.insert(group);
}

//------------------------------------------------------------------------------
void GroupDocumentSubscriber::forget(const std::string &group) {
  wanted_.erase(group);
  etags_.erase(group);
}

//------------------------------------------------------------------------------
// Covered once a NOTIFY of the subscription named the document (its full state follows each SUBSCRIBE): a change from
// before is reported by then.
bool GroupDocumentSubscriber::following(const std::string &group) const {
  return active_ && accepted_.contains(group) && etags_.contains(group);
}

//------------------------------------------------------------------------------
// The initial SUBSCRIBE when the first group is followed; a re-SUBSCRIBE when the list changed or the refresh is due.
void GroupDocumentSubscriber::tick(std::uint64_t now) {
  now_ = now;
  if (!enabled() || pending_ || now < retry_at_) return;
  if (!active_) {
    if (!wanted_.empty()) send(now);
    return;
  }
  if (wanted_ != accepted_ || now >= refresh_at_) send(now);
}

//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13.2.2: the initial SUBSCRIBE (p1, steps a), b), e), f)) or the re-SUBSCRIBE in its dialog
// with the modified list (p5, steps a) and b)); the list is the whole set of the groups followed.
void GroupDocumentSubscriber::send(std::uint64_t now) {
  const auto sent = wanted_;
  const bool ending = sent.empty();
  const auto body = ending ? std::string{} : group_document_resource_list(sent);
  const auto type = ending ? std::string{} : std::string(resource_lists_mime);
  std::vector<SipHeader> headers{
      {"P-Asserted-Service", mcptt_service.icsi},
      {"Accept", "application/xcap-diff+xml"},
      {"Contact", "<" + callbacks_.contact() + ">;+g.3gpp.icsi-ref=\"" + mcptt_service.icsi_encoded + "\""}};
  pending_ = true;
  const auto generation = ++generation_;
  const auto handler = [this, generation, sent, ending](bool in_dialog) {
    return [this, generation, sent, ending, in_dialog](const SipResponse &response) {
      if (response.status_code < 200) return;
      callbacks_.defer([this, generation, sent, ending, in_dialog, status = response.status_code,
                        granted = parse_expires(get_header(response.headers, "Expires")).value_or(subscription_s)] {
        if (generation == generation_) answered(status, granted, sent, in_dialog, ending);
      });
    };
  };
  if (active_ && !dialog_.empty()) {
    auto in_dialog = headers;
    in_dialog.push_back({"Event", "xcap-diff"});
    in_dialog.push_back({"Expires", ending ? "0" : std::to_string(subscription_s)});
    try {
      callbacks_.resubscribe(dialog_, in_dialog, type, body, handler(true));
      ++resubscribes_;
      return;
    } catch (const std::exception &) {
      // The dialog is gone: a new subscription below.
      active_ = false;
      end_dialog();
      accepted_.clear();
    }
  }
  if (ending) {
    pending_ = false;
    return;
  }
  try {
    dialog_ = callbacks_.subscribe(psi_, subscription_s, headers, type, body, handler(false));
    ++subscribes_;
  } catch (const std::exception &error) {
    pending_ = false;
    ++failures_;
    retry_at_ = now + retry_ms;
    callbacks_.event("group_document_subscription_failed", Json{{"reason", error.what()}, {"psi", psi_}});
  }
}

//------------------------------------------------------------------------------
// RFC 6665 sections 4.1.2.1 and 4.1.2.2: the final response to a SUBSCRIBE. A refused initial SUBSCRIBE, or 481 to a
// re-SUBSCRIBE, leaves no subscription (a new one follows); any other refused re-SUBSCRIBE leaves the subscription as
// it was (retried later).
void GroupDocumentSubscriber::answered(int status, std::uint64_t granted, const std::set<std::string> &sent,
                                       bool in_dialog, bool ending) {
  pending_ = false;
  if (status < 300 && ending) {
    active_ = false;
    end_dialog();
    accepted_.clear();
    etags_.clear();
    callbacks_.event("group_document_subscription_ended", Json{{"psi", psi_}});
    return;
  }
  if (status < 300) {
    active_ = true;
    accepted_ = sent;
    std::erase_if(etags_, [&sent](const auto &entry) { return !sent.contains(entry.first); });
    refresh_at_ = now_ + std::max<std::uint64_t>(granted, 10) * 800;
    callbacks_.event(
        "group_document_subscription",
        Json{{"psi", psi_}, {"groups", std::vector<std::string>(sent.begin(), sent.end())}, {"in_dialog", in_dialog}});
    return;
  }
  ++failures_;
  retry_at_ = now_ + retry_ms;
  if (!in_dialog || status == 481 || ending) {
    active_ = false;
    end_dialog();
    accepted_.clear();
    etags_.clear();
  } else if (wanted_ == accepted_) {
    // A refused refresh: tried again after the retry time.
    refresh_at_ = retry_at_;
  }
  callbacks_.event("group_document_subscription_failed",
                   Json{{"status", status}, {"psi", psi_}, {"in_dialog", in_dialog}});
}

//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13.2.2 p2 with RFC 5875 section 4: each document the NOTIFY names whose entity tag differs from
// the one known (the first one, after the full state that follows every SUBSCRIBE, too) changed; one without a new
// entity tag was removed, and is no longer followed (the next tick sends the modified list). "terminated" ends the
// subscription, and a new one follows.
std::optional<SipResponse> GroupDocumentSubscriber::notified(const SipMessage &notify) {
  SipResponse response;
  response.status_code = 200;
  // RFC 6665 section 4.1.2.3: the final NOTIFY of a subscription that has ended here.
  if (!ended_.empty() && notify.dialog_id == ended_) return response;
  if (dialog_.empty() || notify.dialog_id != dialog_) return std::nullopt;
  ++notifies_;
  const auto body = notify.parts.empty() ? std::string_view(notify.body) : std::string_view(notify.parts.front().body);
  std::vector<std::string> changed, removed;
  for (const auto &change : group_document_changes(body)) {
    if (!wanted_.contains(change.group)) continue;
    if (change.removed) {
      removed.push_back(change.group);
      forget(change.group);
      callbacks_.changed(change.group, true);
      continue;
    }
    auto &etag = etags_[change.group];
    if (etag == change.new_etag && !etag.empty()) continue;
    etag = change.new_etag;
    ++changes_;
    changed.push_back(change.group);
    callbacks_.changed(change.group, false);
  }
  const auto state = get_header(notify.headers, "Subscription-State");
  if (state.starts_with("terminated")) {
    active_ = false;
    pending_ = false;
    ++generation_;
    end_dialog();
    accepted_.clear();
    etags_.clear();
    retry_at_ = now_ + renew_ms;
  }
  callbacks_.event("group_documents_notified",
                   Json{{"changed", changed}, {"removed", removed}, {"subscription_state", std::string(state)}});
  return response;
}

//------------------------------------------------------------------------------
GroupDocumentSubscriber::Callbacks
group_document_callbacks(SipEngine &sip, std::function<void(std::function<void()>)> defer,
                         std::function<void(const std::string &, const Json &)> event,
                         std::function<void(const std::string &group, bool removed)> changed) {
  return {[&sip](const std::string &uri, unsigned expires, const std::vector<SipHeader> &headers,
                 const std::string &type, const std::string &body, SipResponseHandler handler) {
            return sip.subscribe(uri, "xcap-diff", expires, headers, std::move(handler), type, body);
          },
          [&sip](const std::string &dialog, const std::vector<SipHeader> &headers, const std::string &type,
                 const std::string &body, SipResponseHandler handler) {
            sip.request_in_dialog(dialog, "SUBSCRIBE", type, body, headers, std::move(handler));
          },
          [&sip] { return sip.contact_target(); },
          std::move(defer),
          std::move(event),
          std::move(changed)};
}

//------------------------------------------------------------------------------
// Helper: the dialog no longer stands (its late NOTIFYs are still answered).
void GroupDocumentSubscriber::end_dialog() {
  if (!dialog_.empty()) ended_ = dialog_;
  dialog_.clear();
}

//------------------------------------------------------------------------------
Json GroupDocumentSubscriber::status() const {
  return Json{{"psi", psi_},
              {"subscribed", active_},
              {"groups", std::vector<std::string>(accepted_.begin(), accepted_.end())},
              {"followed", wanted_.size()},
              {"subscribes", subscribes_},
              {"resubscribes", resubscribes_},
              {"notifies", notifies_},
              {"changes", changes_},
              {"failures", failures_}};
}
} // namespace mcx
