//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCS server as a subscriber to the group documents of its groups (TS 24.481 clause 6.3.13.2.2): one subscription
// at the PSI of the GMS subscription proxy function whose resource list names the documents it follows, changed and
// refreshed by a re-SUBSCRIBE in its dialog, and the NOTIFYs of their changes (RFC 5875). Shared by the MCData server
// (DataServer) and the MCPTT and MCVideo servers (McServer).
//
// Specifications: TS 24.481 V19.3.0 (Rel-19), RFC 5875, RFC 6665.
#pragma once

#include "mcx/runtime.hpp"
#include "mcx/sip.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace mcx {
//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13.2.2 step a) 1): the application/resource-lists+xml body of the SUBSCRIBE and re-SUBSCRIBE:
// one <entry> per group, its "uri" the path, relative to the XCAP root (step A), of the group document addressed by
// the group ID (step B, clause 7.2.10.2).
std::string group_document_resource_list(const std::set<std::string> &groups);

//------------------------------------------------------------------------------
// RFC 5875 section 4 (RFC 5874 section 4): a <document> of an xcap-diff body that names a group document by its
// group ID (clause 7.2.10.2), with its entity tags; "removed" when it has no new-etag (the document was deleted).
struct GroupDocumentChange {
  std::string group, previous_etag, new_etag;
  bool removed = false;
};

std::vector<GroupDocumentChange> group_document_changes(std::string_view xcap_diff);

//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13.2.2: the subscription of an MCS server to the group documents it follows (follow, forget).
// The first group sends the initial SUBSCRIBE (Event xcap-diff) to the configured PSI of the GMS subscription proxy
// function (step b), with the MCPTT ICSI in a P-Asserted-Service header field (step e) and in the g.3gpp.icsi-ref
// media feature tag of the Contact (step f); the SIP core asserts the server's PSI (step c). Every later change of
// the followed groups is a re-SUBSCRIBE in the dialog with the modified list (p5, steps a) and b)), sent once the
// answer to the one before has come; the refresh is a re-SUBSCRIBE in the dialog as well, at four fifths of the
// duration granted. When no group is left the subscription ends (re-SUBSCRIBE with Expires 0). A document the GMS
// reports removed is no longer followed. A subscription the GMS ends (NOTIFY "terminated", or 481 to a re-SUBSCRIBE)
// is replaced by a new initial SUBSCRIBE; any other refused re-SUBSCRIBE leaves the subscription as it was and is
// retried (RFC 6665 section 4.1.2.2). At most max_groups groups are followed (the GMS reads at most 64 entries of a
// resource list, parse_xcap_resource_list).
class GroupDocumentSubscriber {
public:
  struct Callbacks {
    // The initial SUBSCRIBE (SipEngine::subscribe): the dialog ID; throws when it cannot be sent.
    std::function<std::string(const std::string &uri, unsigned expires, const std::vector<SipHeader> &headers,
                              const std::string &type, const std::string &body, SipResponseHandler handler)>
        subscribe;
    // A SUBSCRIBE in the dialog (SipEngine::request_in_dialog); throws when the dialog is gone.
    std::function<void(const std::string &dialog, const std::vector<SipHeader> &headers, const std::string &type,
                       const std::string &body, SipResponseHandler handler)>
        resubscribe;
    // This server's Contact target (SipEngine::contact_target).
    std::function<std::string()> contact;
    // A task for the run loop (the SIP response handlers run there).
    std::function<void(std::function<void()>)> defer;
    // An event line of the server.
    std::function<void(const std::string &, const Json &)> event;
    // A followed group's document changed, or was removed.
    std::function<void(const std::string &group, bool removed)> changed;
  };

  static constexpr std::size_t max_groups = 64;

  // psi: the PSI of the GMS subscription proxy function (empty: no subscription).
  GroupDocumentSubscriber(std::string psi, Callbacks callbacks);

  [[nodiscard]] bool enabled() const { return !psi_.empty(); }

  [[nodiscard]] const std::string &psi() const { return psi_; }

  // The dialog of the subscription (empty when none).
  [[nodiscard]] const std::string &dialog() const { return dialog_; }

  // The groups followed: a change is sent at the next tick.
  void follow(const std::string &group);
  void forget(const std::string &group);
  // Whether the standing subscription covers the group (its list was accepted, and a NOTIFY named the document): its
  // NOTIFYs report its changes.
  [[nodiscard]] bool following(const std::string &group) const;

  // The SUBSCRIBE or re-SUBSCRIBE that is due.
  void tick(std::uint64_t now);
  // RFC 6665 section 4.1.3: a NOTIFY of the subscription (the response), or none when it is another dialog's.
  std::optional<SipResponse> notified(const SipMessage &notify);
  // The status file's view.
  [[nodiscard]] Json status() const;

private:
  void send(std::uint64_t now);
  void end_dialog();
  void answered(int status, std::uint64_t granted, const std::set<std::string> &sent, bool in_dialog, bool ending);

  std::string psi_;
  Callbacks callbacks_;
  // The groups to follow, and those of the list the GMS accepted last.
  std::set<std::string> wanted_, accepted_;
  // The dialog of the subscription, and that of the one ended last.
  std::string dialog_, ended_;
  bool active_ = false, pending_ = false;
  // The time of the last tick, the answer awaited (an answer of another is stale), and when the next SUBSCRIBE is
  // allowed after a failure and the refresh is due.
  std::uint64_t now_ = 0, generation_ = 0, retry_at_ = 0, refresh_at_ = 0;
  // The entity tag each followed document was last notified with.
  std::map<std::string, std::string> etags_;
  std::uint64_t subscribes_ = 0, resubscribes_ = 0, notifies_ = 0, changes_ = 0, failures_ = 0;
};

//------------------------------------------------------------------------------
// Helper: the callbacks of a server's subscriber whose SUBSCRIBEs go out through its SIP engine.
GroupDocumentSubscriber::Callbacks
group_document_callbacks(SipEngine &sip, std::function<void(std::function<void()>)> defer,
                         std::function<void(const std::string &, const Json &)> event,
                         std::function<void(const std::string &group, bool removed)> changed);
} // namespace mcx
