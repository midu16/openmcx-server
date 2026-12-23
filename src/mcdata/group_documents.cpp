//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Group documents: their retrieval from the GMS (TS 24.282 clause 6.3.3) and the subscription to their changes as
// an MCS server (TS 24.481 clause 6.3.13.2.2) (member functions of DataServer, declared in data_server.hpp).
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19), IETF RFC 5875.

#include "data_server.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.3 with TS 24.481 clause 6.3.3.2.3: the group document from the GMS; nullopt when the group
// does not exist. With mcdata.group_subscription_uri, the documents read are subscribed to (TS 24.481 clause
// 6.3.13.2.2, group_subscriber_) and kept, and a notified change drops the kept copy.
std::optional<Json> DataServer::group_document(const std::string &group) {
  // TS 24.282 clause 23 (regroup.cpp): an ongoing regroup's document; a constituent group of a group regroup is
  // "regrouped" (clause 23.2.4.1 step 3 d)) while it lasts.
  if (const auto regroup = regroups_.find(group); regroup != regroups_.end())
    return regroup_document(group, regroup->second);
  auto document = fetch_group_document(group);
  if (document && regrouped_by_.contains(group)) (*document)["regrouped"] = true;
  return document;
}

//------------------------------------------------------------------------------
// The group document of the GMS (kept while the subscription covers it), or none for a group the GMS does not know.
// With mcdata.group_subscription_uri a group read is followed (TS 24.481 clause 6.3.13.2.2): the next tick adds it
// to the subscription's list.
std::optional<Json> DataServer::fetch_group_document(const std::string &group) {
  const bool subscribed = group_subscriber_.following(group);
  if (subscribed)
    if (const auto kept = group_cache_.find(group); kept != group_cache_.end()) {
      ++group_docs_["hits"];
      return kept->second;
    }
  HttpResponse reply;
  try {
    reply = group_document_response(http_, cfg_.at("common"), cfg_.at("mcdata").at("service_uri"), group);
  } catch (const std::exception &error) {
    throw GroupDocumentUnavailable(0, error.what());
  }
  if (reply.status == 404) return std::nullopt;
  if (reply.status != 200)
    throw GroupDocumentUnavailable(reply.status, "the GMS answered " + std::to_string(reply.status));
  auto document = group_from(reply);
  if (group_subscriber_.enabled()) {
    ++group_docs_["reads"];
    if (subscribed)
      group_cache_[group] = document;
    else
      group_subscriber_.follow(group);
  }
  return document;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 6.3.3 step 2): the warning of the 404 (Not Found) for a group without a group document; clause
// 9.2.2.4.2 step 6 b) ii) A): 163 for the identity of a regroup based on a preconfigured group that has ended.
const char *DataServer::unknown_group(const std::string &group) const {
  return ended_regroups_.contains(group) ? "163 the group identity indicated in the request does not exist"
                                         : "113 group document does not exist";
}

//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13.2.2 with RFC 5875: a notified document changed (or was removed); its kept copy goes.
void DataServer::group_document_changed(const std::string &group, bool removed) {
  if (group_cache_.erase(group)) ++group_docs_["changes"];
  event("mcdata_group_document_changed", Json{{"group", group}, {"removed", removed}});
}

} // namespace mcx
