//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The group document (TS 24.481 clause 7.2) as the MC service servers read it: the settings of the group for the three
// MC services, in the JSON form the servers work with. The GMS reads the documents in the same way
// (services/internal/common/group_document.go); tests/group_documents holds documents and what both take from them.
//
// Specifications: TS 24.481 V19.3.0 (Rel-19), TS 23.032 (cited), RFC 4745, W3C XML Schema Part 2 (xs:duration).

#include "protocol_internal.hpp"

#include "mcx/group_document.hpp"

#include <cmath>
#include <regex>

namespace mcx {
using namespace protocol_detail;
using Json = nlohmann::json;

namespace {
constexpr const char *icsi_root = "urn:urn-7:3gpp-service.ims.icsi.";
// The project's element with the settings that have no standard one (JSON).
constexpr const char *configuration_ns = "urn:openmcx:ns:groupConfiguration:1.0";
// The largest group document read: the limit of the GMS's clients.
constexpr std::size_t max_group_document = 1 << 20;
// The maximum duration the GMS writes for a group without one (TS 24.481 clause 7.2.7 requires the element).
constexpr double default_maximum_duration_ms = 3600000;

//------------------------------------------------------------------------------
// Helper: the child elements with a name, of an MCS group information element unless another namespace is given.
std::vector<xmlNode *> children(xmlNode *parent, const char *name, const char *ns = mcpttgi_ns) {
  std::vector<xmlNode *> out;
  for (auto node = parent ? parent->children : nullptr; node; node = node->next)
    if (is(node, name, ns)) out.push_back(node);
  return out;
}

//------------------------------------------------------------------------------
// Helper: the one child element with a name; none when absent.
xmlNode *child(xmlNode *parent, const char *name, const char *ns = mcpttgi_ns) {
  const auto found = children(parent, name, ns);
  return found.empty() ? nullptr : found.back();
}

//------------------------------------------------------------------------------
// Helper: the trimmed text of a child element, empty without it.
std::string value(xmlNode *parent, const char *name) {
  const auto node = child(parent, name);
  return node ? trim(text(node)) : std::string{};
}

//------------------------------------------------------------------------------
// Helper: an xs:boolean child element; none when absent.
std::optional<bool> flag(xmlNode *parent, const char *name, const char *ns = mcpttgi_ns) {
  const auto node = child(parent, name, ns);
  if (!node) return std::nullopt;
  const auto content = trim(text(node));
  if (content == "true" || content == "1") return true;
  if (content == "false" || content == "0") return false;
  invalid("a group document element is not a boolean");
}

//------------------------------------------------------------------------------
// Helper: a whole number in a child element of at most max; 0 without it.
std::uint32_t count(xmlNode *parent, const char *name, std::uint32_t max = 0x7FFFFFFF) {
  const auto content = value(parent, name);
  return content.empty() ? 0 : number(content, max);
}

//------------------------------------------------------------------------------
// Helper: the milliseconds of an xs:duration of days, hours, minutes and seconds; years and months, which have no fixed
// length, and a negative duration are refused.
double duration_ms(const std::string &duration) {
  static const std::regex form(R"(P(?:(\d{1,9})D)?(?:T(?:(\d{1,9})H)?(?:(\d{1,9})M)?(?:(\d{1,9}(?:\.\d{1,9})?)S)?)?)");
  std::smatch found;
  if (!std::regex_match(duration, found, form) || duration == "P" || duration.back() == 'T')
    invalid("unsupported duration in a group document");
  double total = 0;
  const double units[] = {86400, 3600, 60, 1};
  for (std::size_t index = 0; index < 4; ++index)
    if (found[index + 1].matched) total += std::stod(found[index + 1].str()) * units[index];
  return std::round(total * 1000);
}

//------------------------------------------------------------------------------
// Helper: a number as JSON, a whole one as an integer.
Json numeric(double number_value) { return static_cast<std::int64_t>(number_value); }

//------------------------------------------------------------------------------
// Helper: sets a key of the policy object `key` of a group that does not have it.
void set_policy(Json &group, const char *policy, const char *key, Json setting) {
  auto &object = group[policy];
  if (!object.is_object()) object = Json::object();
  if (!object.contains(key)) object[key] = std::move(setting);
}

//------------------------------------------------------------------------------
// Helper: adds an ID to a list that does not have it.
void add_to(Json &list, const std::string &id) {
  if (!list.is_array()) list = Json::array();
  if (std::find(list.begin(), list.end(), id) == list.end()) list.push_back(id);
}

void add_to_policy(Json &group, const char *policy, const char *key, const std::string &id) {
  auto &object = group[policy];
  if (!object.is_object()) object = Json::object();
  add_to(object[key], id);
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: a duration element as a key of a policy that does not have it; an absent or zero one adds
// nothing.
void policy_duration(Json &group, const char *policy, const char *key, const std::string &duration,
                     double unless = 0) {
  if (duration.empty()) return;
  const auto ms = duration_ms(duration);
  if (ms > 0 && ms != unless) set_policy(group, policy, key, numeric(ms));
}

//------------------------------------------------------------------------------
// TS 24.379 and TS 24.281 clause 6.3.3.5.1: without the maximum duration element in the group document (and without
// the duration in the policy) the controlling function does not start TNG3; the part of a prearranged group says so
// with "no_maximum_duration" (McServer::group_call_policy), so that the server's default does not stand for it.
void maximum_duration_absent(Json &part, std::initializer_list<std::string> elements) {
  for (const auto &element : elements)
    if (!element.empty()) return;
  if (const auto policy = part.find("call_policy");
      policy != part.end() && policy->is_object() && policy->contains("maximum_duration_ms"))
    return;
  part["no_maximum_duration"] = true;
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: the hang timer and the time limits of the in-progress emergency and imminent peril states.
void timers(Json &group, xmlNode *list_service) {
  policy_duration(group, "call_policy", "inactivity_timeout_ms", value(list_service, "on-network-hang-timer"));
  // TS 24.581 table 11.1.3-1: T5 (Reception Inactivity) of an MCVideo group call.
  policy_duration(group, "call_policy", "reception_inactivity_timeout_ms",
                  value(list_service, "on-network-reception-hang-timer"));
  policy_duration(group, "priority_policy", "emergency_timeout_ms",
                  value(list_service, "on-network-in-progress-emergency-state-cancellation-timeout"));
  policy_duration(group, "priority_policy", "imminent_timeout_ms",
                  value(list_service, "on-network-in-progress-imminent-peril-state-cancellation-timeout"));
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: a protection element's value "true" "is used when the element is not present": protected when
// an element of any MC service says so or when there is none.
bool is_protected(xmlNode *list_service, std::initializer_list<const char *> names) {
  bool present = false;
  for (const auto *name : names)
    if (const auto element = flag(list_service, name)) {
      if (*element) return true;
      present = true;
    }
  return !present;
}

//------------------------------------------------------------------------------
// Helper: the URIs of a ListEntryType element (TS 24.481 clause 7.2.4.2).
Json entry_uris(xmlNode *list) {
  Json out = Json::array();
  for (auto entry : children(list, "entry")) {
    auto uri = value(entry, "uri-entry");
    if (uri.empty()) invalid("an entry of a group document without its URI");
    out.push_back(std::move(uri));
  }
  return out;
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2 with TS 23.032 clause 6.1: the polygons and ellipsoid arcs of a geographic area, as
// [latitude, longitude] in degrees at the centre of the coded interval.
Json areas(xmlNode *area) {
  const auto point = [](xmlNode *node) {
    const auto latitude = count(node, "Latitude", 0xFFFFFF), longitude = count(node, "Longitude", 0xFFFFFF);
    const auto round = [](double degrees) { return std::round(degrees * 1e7) / 1e7; };
    const double north = ((latitude & 0x7FFFFF) + 0.5) * 90 / 8388608;
    const auto east = static_cast<std::int32_t>(longitude) - (longitude & 0x800000 ? 0x1000000 : 0);
    return Json::array({round(latitude & 0x800000 ? -north : north), round((east + 0.5) * 360 / 16777216)});
  };
  Json out = Json::array();
  for (auto polygon : children(area, "PolygonArea")) {
    Json corners = Json::array();
    for (auto corner : children(polygon, "Corner")) corners.push_back(point(corner));
    out.push_back({{"polygon", std::move(corners)}});
  }
  for (auto arc : children(area, "EllipsoidArcArea")) {
    Json shape{{"center", point(child(arc, "Center"))}};
    if (const auto radius = count(arc, "Radius", 0xFFFFFFFF)) shape["radius"] = radius;
    if (const auto offset = count(arc, "OffsetAngle", 255)) shape["offset_angle"] = offset;
    if (const auto included = count(arc, "IncludedAngle", 255)) shape["included_angle"] = included;
    out.push_back(std::move(shape));
  }
  return out;
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: the members of the <list>, with the settings of their <entry>.
void members(Json &group, const std::vector<xmlNode *> &entries) {
  group["members"] = Json::array();
  auto &list = group["members"];
  for (auto entry : entries) {
    const auto uri = attr(entry, "uri");
    if (uri.empty() || std::find(list.begin(), list.end(), uri) != list.end())
      invalid("empty or repeated group entry");
    list.push_back(uri);
    if (child(entry, "multi-talker-allowed") && group.contains("multi_talker"))
      group["multi_talker"]["allowed"].push_back(uri);
    if (auto type = value(entry, "participant-type"); !type.empty()) group["participant_types"][uri] = std::move(type);
    if (const auto priority = count(entry, "user-priority")) group["user_priorities"][uri] = priority;
  }
}

//------------------------------------------------------------------------------
// TS 24.481 clauses 7.2.2 and 7.2.8: the MCVideo and MCData part: the members by <mcvideo-mcvideo-id> and
// <mcdata-mcdata-id>, to which the project's element adds those without an <entry>; of a part that element does not
// have also the services, by the enablers of <supported-services>, and the elements of each service; an absent
// <mcdata-allow-...> element means "true".
void service_parts(Json &group, xmlNode *list_service, const std::vector<xmlNode *> &entries) {
  std::set<std::string> enablers;
  const auto supported = child(list_service, "supported-services", xdm_extensions_ns);
  for (auto service : children(supported, "service", xdm_extensions_ns))
    enablers.insert(trim(attr(service, "enabler")));
  const auto supports = [&](const char *service) { return enablers.contains(std::string(icsi_root) + service); };

  Json video{{"members", Json::array()}}, data{{"members", Json::array()}};
  std::vector<std::string> video_receive_only;
  for (auto entry : entries) {
    if (auto id = child(entry, "mcdata-mcdata-id"); id && !attr(id, "uri").empty())
      add_to(data["members"], attr(id, "uri"));
    const auto node = child(entry, "mcvideo-mcvideo-id");
    const auto id = node ? attr(node, "uri") : std::string{};
    auto &listed = video["members"];
    if (id.empty() || std::find(listed.begin(), listed.end(), id) != listed.end()) continue;
    listed.push_back(id);
    // TS 24.581 clauses 6.3.4.3.3 step 1b and 6.3.4.4.7A step 1b: <on-network-recvonly> makes the member's MCVideo ID
    // receive only (its Transmission Requests rejected with cause #5).
    if (child(entry, "on-network-recvonly")) video_receive_only.push_back(id);
    if (const auto priority = count(entry, "user-priority")) video["user_priorities"][id] = priority;
    if (const auto priority = count(entry, "user-reception-priority"))
      video["user_reception_priorities"][id] = priority;
  }
  for (auto [name, part] : {std::pair{"mcvideo", &video}, std::pair{"mcdata", &data}})
    if (group.contains(name)) {
      Json all = (*part)["members"];
      if (const auto listed = group[name].find("members"); listed != group[name].end() && listed->is_array())
        for (const auto &id : *listed) add_to(all, id.get<std::string>());
      group[name]["members"] = std::move(all);
    }

  if (!group.contains("mcvideo") && (supports("mcvideo") || !video["members"].empty())) {
    policy_duration(video, "call_policy", "maximum_duration_ms",
                    value(list_service, "mcvideo-on-network-maximum-duration"), default_maximum_duration_ms);
    timers(video, list_service);
    if (flag(list_service, "preconfigured-group-use-only").value_or(false)) video["preconfigured_use_only"] = true;
    group["mcvideo"] = std::move(video);
  }
  if (group.contains("mcvideo"))
    for (const auto &id : video_receive_only)
      add_to_policy(group["mcvideo"], "priority_policy", "receive_only_users", id);
  const auto sds = flag(list_service, "mcdata-allow-short-data-service");
  const auto fd = flag(list_service, "mcdata-allow-file-distribution");
  if (group.contains("mcdata") || !(supports("mcdata") || supports("mcdata.sds") || supports("mcdata.fd") ||
                                    supports("mcdata.es") || !data["members"].empty() || sds || fd))
    return;
  // The plain MCData ICSI stands for the short data service.
  data["sds_supported"] = supports("mcdata") || supports("mcdata.sds");
  data["allow_sds"] = sds.value_or(true);
  if (supports("mcdata.fd")) data["fd_supported"] = true;
  if (fd.value_or(true)) data["allow_fd"] = true;
  if (flag(list_service, "mcdata-allow-enhanced-status").value_or(true)) data["allow_enhanced_status"] = true;
  for (const auto &[key, element] : {std::pair{"max_sds_bytes", "mcdata-on-network-max-data-size-for-SDS"},
                                     std::pair{"max_fd_bytes", "mcdata-on-network-max-data-size-for-FD"},
                                     std::pair{"max_auto_recv_bytes", "mcdata-on-network-max-data-size-auto-recv"}})
    if (const auto bytes = count(list_service, element)) data[key] = bytes;
  // The children of <mcdata-enhanced-status-operational-values> are taken with any namespace, or none.
  const auto local = [](xmlNode *parent, const char *name) {
    std::vector<xmlNode *> out;
    for (auto node = parent ? parent->children : nullptr; node; node = node->next)
      if (node->type == XML_ELEMENT_NODE && xmlStrEqual(node->name, BAD_CAST name)) out.push_back(node);
    return out;
  };
  const auto local_text = [&](xmlNode *parent, const char *name) {
    const auto found = local(parent, name);
    return found.empty() ? std::string{} : text(found.back());
  };
  for (auto status : local(child(list_service, "mcdata-enhanced-status-operational-values"), "status")) {
    const auto texts = local(status, "shortText");
    data["enhanced_status_values"].push_back(
        {{"id", local_text(status, "id")}, {"value", texts.empty() ? "" : local_text(texts.back(), "langText")}});
  }
  group["mcdata"] = std::move(data);
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: whether an element is of a namespace clause 7.2.2 specifies for an MCS group document (those
// of the schemas of clause 7.2.4 and the ones they import), or this project's configuration element, understood.
bool specified(const xmlNode *node) {
  static constexpr const char *namespaces[] = {poc_ns,
                                               mcpttgi_ns,
                                               common_policy_ns,
                                               "urn:oma:xml:xdm:common-policy",
                                               xdm_extensions_ns,
                                               resource_lists_ns,
                                               "urn:oma:xml:xdm:resource-list:oma-uriusage",
                                               configuration_ns};
  if (!node->ns) return false;
  for (const auto *ns : namespaces)
    if (xmlStrEqual(node->ns->href, BAD_CAST ns)) return true;
  return false;
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: a group document with an element not specified in clause 7.2.2 whose "must-understand"
// attribute is "true" (xs:boolean: also "1") is ignored: it is refused here, so the server has no such group.
void must_understand(xmlNode *node) {
  for (auto element = node; element; element = element->next) {
    if (element->type != XML_ELEMENT_NODE) continue;
    if (!specified(element)) {
      const auto mandatory = trim(attr(element, "must-understand"));
      if (mandatory == "true" || mandatory == "1")
        invalid("a group document with an unknown element whose \"must-understand\" is \"true\" is ignored "
                "(TS 24.481 clause 7.2.8)");
    }
    if (element->children) must_understand(element->children);
  }
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8 with RFC 4745 section 7: whether a rule's <conditions> hold only conditions this server
// knows (<is-list-member>, <identity>); an unknown one evaluates to FALSE, so the rule does not apply.
bool known_conditions(xmlNode *conditions) {
  for (auto node = conditions->children; node; node = node->next)
    if (node->type == XML_ELEMENT_NODE && !is(node, "is-list-member", poc_ns) &&
        !is(node, "identity", common_policy_ns))
      return false;
  return true;
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.12.1 (RFC 4745): the rules: the actions of an <is-list-member> rule are settings for every
// member, those of an <identity> rule lists of the members it names.
void rules(Json &group, xmlNode *ruleset) {
  struct Action {
    const char *element, *part, *every, *listed;
  };
  static constexpr Action actions[] = {
      {"on-network-allow-getting-member-list", nullptr, "allow_getting_member_list", nullptr},
      {"allow-MCPTT-emergency-call", nullptr, "allow_emergency_call", "emergency_users"},
      {"allow-imminent-peril-call", nullptr, "allow_imminent_peril", "imminent_users"},
      {"allow-MCPTT-emergency-alert", nullptr, "allow_emergency_alert", "alert_users"},
      {"mcvideo-allow-emergency-call", "mcvideo", "allow_emergency_call", "emergency_users"},
      {"mcvideo-allow-imminent-peril-call", "mcvideo", "allow_imminent_peril", "imminent_users"},
      {"mcvideo-allow-emergency-alert", "mcvideo", "allow_emergency_alert", "alert_users"},
      {"mcdata-allow-emergency-alert", "mcdata", "allow_emergency_alert", nullptr}};
  for (auto rule : children(ruleset, "rule", common_policy_ns)) {
    const auto conditions = child(rule, "conditions", common_policy_ns);
    const auto granted = child(rule, "actions", common_policy_ns);
    if (!conditions || !granted || !known_conditions(conditions)) continue;
    const bool every = child(conditions, "is-list-member", poc_ns) != nullptr;
    std::vector<std::string> named;
    if (!every)
      for (auto one : children(child(conditions, "identity", common_policy_ns), "one", common_policy_ns))
        named.push_back(attr(one, "id"));
    for (const auto &action : actions) {
      if (!flag(granted, action.element).value_or(false) || (action.part && !group.contains(action.part))) continue;
      auto &target = action.part ? group[action.part] : group;
      if (every)
        target[action.every] = true;
      else if (action.listed)
        for (const auto &id : named) add_to_policy(target, "priority_policy", action.listed, id);
    }
    // TS 24.282 clause 11.1 2): who may send data in the group.
    if (group.contains("mcdata") && flag(granted, "mcdata-allow-transmit-data-in-this-group").value_or(false)) {
      if (every) group["mcdata"]["transmit_all"] = true;
      for (const auto &id : named) add_to(group["mcdata"]["transmit_members"], id);
    }
    // TS 24.379 clause 6.3.5.3: who may join.
    if (flag(granted, "join-handling", poc_ns).value_or(false))
      for (const auto &id : named) add_to_policy(group, "call_policy", "join_members", id);
  }
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: <on-network-temporary> and <on-network-regrouped>.
void regrouping(Json &group, xmlNode *list_service) {
  const auto constituents = [](xmlNode *node) {
    Json ids = Json::array();
    for (auto id : children(child(node, "constituent-MCPTT-group-IDs"), "constituent-MCPTT-group-ID"))
      ids.push_back(trim(text(id)));
    return ids;
  };
  if (auto temporary = child(list_service, "on-network-temporary")) {
    group["temporary_constituents"] = constituents(temporary);
    if (group["temporary_constituents"].empty()) invalid("a temporary group without constituent groups");
  }
  const auto marks = children(list_service, "on-network-regrouped");
  // One temporary group at a time combines a group (TS 24.379 clause 16.2.4.1 step 2a).
  if (marks.size() > 1) invalid("a group regrouped more than once");
  if (marks.empty()) return;
  const auto mark = marks.front();
  Json by{{"temporary_group_id", attr(mark, "temporary-MCPTT-group-ID")},
          {"requestor", attr(mark, "temporary-MCPTT-group-requestor")},
          {"constituents", constituents(mark)}};
  if (by["temporary_group_id"].get_ref<const std::string &>().empty() ||
      by["requestor"].get_ref<const std::string &>().empty())
    invalid("<on-network-regrouped> without its attributes");
  if (child(mark, "on-network-group-priority")) by["group_priority"] = count(mark, "on-network-group-priority", 255);
  if (const auto media = flag(mark, "protect-media")) by["protect_media"] = *media;
  if (const auto floor = flag(mark, "protect-floor-control-signalling")) by["protect_floor"] = *floor;
  group["regrouped_by"] = std::move(by);
}

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: the acknowledged group call, for the keys the project's element does not carry: the
// <on-network-required> members, the minimum number to start (minimum_participants counts the originator too), the
// value of timer TNG1 and the action at its expiry.
void acknowledgement(Json &group, xmlNode *list_service, const std::vector<xmlNode *> &entries) {
  Json required = Json::array();
  for (auto entry : entries)
    if (child(entry, "on-network-required")) required.push_back(attr(entry, "uri"));
  if (!required.empty()) set_policy(group, "call_policy", "required_members", std::move(required));
  if (child(list_service, "on-network-minimum-number-to-start"))
    set_policy(group, "call_policy", "minimum_participants",
               count(list_service, "on-network-minimum-number-to-start", 0x7FFFFFFE) + 1);
  if (const auto timeout = value(list_service, "on-network-timeout-for-acknowledgement-of-required-members");
      !timeout.empty())
    set_policy(group, "call_policy", "acknowledgement_timeout_ms", numeric(duration_ms(timeout)));
  if (auto action = value(
          list_service,
          "on-network-action-upon-expiration-of-timeout-for-acknowledgement-of-required-members");
      !action.empty())
    set_policy(group, "call_policy", "acknowledgement_action", std::move(action));
}
} // namespace

//------------------------------------------------------------------------------
// TS 24.481 clauses 7.2.2, 7.2.4.2 and 7.2.8.
Json parse_group_document(std::string_view xml) {
  auto doc = document(xml, max_group_document);
  auto root = xmlDocGetRootElement(doc.get());
  if (!is(root, "group", poc_ns)) invalid("not a group document");
  must_understand(root);
  const auto list_service = child(root, "list-service", poc_ns);
  Json group{{"id", list_service ? attr(list_service, "uri") : std::string{}}};
  if (group["id"].get_ref<const std::string &>().empty()) invalid("group document without a list-service uri");
  const auto entries = children(child(list_service, "list", poc_ns), "entry", poc_ns);

  if (child(list_service, "on-network-group-priority"))
    group["group_priority"] = count(list_service, "on-network-group-priority", 255);
  group["protect_media"] =
      is_protected(list_service, {"protect-media", "mcvideo-protect-media", "mcdata-protect-media"});
  group["protect_floor"] =
      is_protected(list_service, {"protect-floor-control-signalling", "mcvideo-protect-transmission-control",
                                  "mcdata-protect-transmission-control"});
  if (flag(list_service, "preconfigured-group-use-only").value_or(false)) group["preconfigured_use_only"] = true;
  if (flag(list_service, "mcptt-on-network-audio-cut-in").value_or(false)) group["audio_cut_in"] = true;
  if (child(list_service, "on-network-disabled")) group["disabled"] = true;
  if (flag(list_service, "multi-talker-control").value_or(false)) {
    group["multi_talker"] = Json::object();
    if (const auto talkers = count(list_service, "max-number-simultaneous-talkers"))
      group["multi_talker"]["max_talkers"] = talkers;
    if (auto entity = value(list_service, "audio-mixing-entity"); !entity.empty())
      group["multi_talker"]["audio_mixing_entity"] = std::move(entity);
  }
  members(group, entries);
  for (const auto &[key, element] : {std::pair{"permitted_area", "permitted-geographic-area"},
                                     std::pair{"mandatory_area", "mandatory-geographic-area"}})
    if (auto shapes = areas(child(list_service, element)); !shapes.empty()) group[key] = std::move(shapes);
  for (const auto &[key, element] :
       {std::pair{"forbidden_deaffiliation_fas", "forbidden-deaffiliation-FAs"},
        std::pair{"forbidden_deaffiliation_if_last_fas", "forbidden-deaffiliation-if-last-FAs"}})
    if (auto uris = entry_uris(child(list_service, element)); !uris.empty()) group[key] = std::move(uris);
  // TS 24.379 clause 10.1.2: the members of a chat group are not invited.
  if (!flag(list_service, "on-network-invite-members").value_or(true)) group["type"] = "chat";
  regrouping(group, list_service);

  if (auto configuration = child(list_service, "configuration", configuration_ns)) {
    const auto extension = Json::parse(text(configuration));
    if (!extension.is_object()) invalid("invalid group configuration element");
    group.erase("type");
    for (const auto *key : {"type", "subordinate_groups", "regrouped", "call_policy", "floor_priority_caps",
                            "priority_policy", "mcdata", "mcvideo"})
      if (const auto found = extension.find(key); found != extension.end() && !found->is_null()) group[key] = *found;
  }
  // What that element does not carry comes from the standard ones, before the rules that grant rights in the MCVideo
  // and MCData parts.
  service_parts(group, list_service, entries);
  rules(group, child(list_service, "ruleset", common_policy_ns));
  for (auto entry : entries)
    if (child(entry, "on-network-recvonly"))
      add_to_policy(group, "priority_policy", "receive_only_users", attr(entry, "uri"));
  if (const auto most = count(list_service, "on-network-max-participant-count"))
    set_policy(group, "call_policy", "max_participants", most);
  policy_duration(group, "call_policy", "maximum_duration_ms", value(list_service, "on-network-maximum-duration"),
                  default_maximum_duration_ms);
  timers(group, list_service);
  // TS 24.379 and TS 24.281 clause 6.3.3.5.1: a prearranged group's document without the maximum duration (TS 24.481
  // clause 7.2.7 requires it, but another GMS may leave it out); a chat group without it has no TNG3 anyway. For the
  // MCVideo part <mcvideo-on-network-maximum-duration> (TS 24.481 clause 7.2.8), or <on-network-maximum-duration>,
  // which TS 24.281 clause 6.3.3.5.1 names.
  if (group.value("type", std::string{}) != "chat") {
    maximum_duration_absent(group, {value(list_service, "on-network-maximum-duration")});
    if (group.contains("mcvideo"))
      maximum_duration_absent(group["mcvideo"], {value(list_service, "mcvideo-on-network-maximum-duration"),
                                                 value(list_service, "on-network-maximum-duration")});
  }
  acknowledgement(group, list_service, entries);
  return group;
}
} // namespace mcx
