//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MC server as a client of its service configuration document (service_config_client.hpp).
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19),
// TS 24.282 V19.7.0 (Rel-19), RFC 5875, RFC 6665, RFC 4825.

#include "parts/service_config_client.hpp"

#include "request_values.hpp"

#include <type_traits>

namespace mcx {
namespace {
// The subscription's duration asked for (RFC 6665 section 4.1.2.1), refreshed at four fifths of the duration granted.
constexpr unsigned subscription_s = 3600;
// The retries while no document is known, and after it (a failed retrieval or SUBSCRIBE).
constexpr std::uint64_t first_retry_ms = 2000, retry_ms = 30000;
} // namespace

//------------------------------------------------------------------------------
std::string service_config_auid(const ServiceProfile &svc) {
  return std::string("org.3gpp.") + svc.name + ".service-config";
}

//------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.8, 9.4.2.8 and 10.4.2.8: "service-config.xml", "mcvideo-service-config.xml" and
// "mcdata-service-config.xml".
std::string service_config_document_name(std::string_view auid) {
  if (auid == "org.3gpp.mcvideo.service-config") return "mcvideo-service-config.xml";
  if (auid == "org.3gpp.mcdata.service-config") return "mcdata-service-config.xml";
  return "service-config.xml";
}

//------------------------------------------------------------------------------
Json service_config_values(std::string_view xml, const ServiceProfile &svc) {
  // The document's namespace is the service's (parse_service_floor_control and parse_mcdata_file_availability check
  // it for MCPTT and MCData; MCVideo by its server protection element below).
  // A document without <on-network>, or an MCData one without its <anyExt>, has no resource priorities: no values then.
  const auto priorities = parse_service_resource_priorities(xml);
  const auto protection = parse_service_protection(xml);
  if (svc.service == Service::mcvideo && xml.find("urn:3gpp:ns:mcvideoServiceConfig:1.0") == std::string_view::npos)
    throw std::invalid_argument("not an MCVideo service configuration document");
  Json levels = Json::object();
  for (const auto &[level, value] : priorities) levels[level] = value;
  if (levels.contains("imminent")) levels["imminent_peril"] = levels["imminent"];
  Json out{{"resource_priority", std::move(levels)},
           {"signalling_protection",
            {{"confidentiality", protection.confidentiality}, {"integrity", protection.integrity}}},
           {"protection_between_servers", {{"allow_signalling", protection.between_servers}}}};
  // The values a document sets replace the server's own (call_settings); one it does not have leaves them.
  const auto calls = parse_service_call_settings(xml);
  Json settings = Json::object();
  const auto setting = [&](const char *name, const auto &value) {
    if (value) settings[name] = *value;
  };
  setting("private_hang_ms", calls.private_hang_ms);
  setting("private_max_ms", calls.private_max_ms);
  // A zero length would end each emergency as it starts: read as not set.
  if (calls.private_emergency_ms.value_or(0)) setting("private_emergency_ms", calls.private_emergency_ms);
  if (calls.group_emergency_ms.value_or(0)) setting("group_emergency_ms", calls.group_emergency_ms);
  setting("adhoc_hang_ms", calls.adhoc_hang_ms);
  setting("adhoc_max_ms", calls.adhoc_max_ms);
  setting("priority_levels", calls.priority_levels);
  // A retransmission timer of zero, or no transmission at all, is read as not set (T2 and C2 may be zero: no repeats).
  auto timers = calls.transmission_timers;
  std::erase_if(timers, [](const auto &timer) { return !timer.second && timer.first != "t2" && timer.first != "c2"; });
  if (!timers.empty()) settings["transmission_timers"] = timers;
  out["call_settings"] = std::move(settings);
  // TS 24.281 clause 22.4.2.2 step 5 and TS 24.379 clause 17.4.2.2 step 5: whether the system supports ad hoc group
  // calls is the document's <allow-adhoc-group-call-support> (TS 24.484 clauses 8.4.2.1 and 9.4.2.1 c), MCData
  // <allow-adhoc-group-data-comn-support> (clause 10.4.2.1), with its <max-no-participants>; a document without the
  // element leaves the server's own "adhoc_call" (McServer::adhoc_service).
  if (const auto adhoc = parse_service_adhoc(xml); adhoc.present) {
    out["adhoc_call"] = {{"enabled", adhoc.supported}};
    if (adhoc.max_participants) out["adhoc_call"]["max_participants"] = adhoc.max_participants;
  }
  if (svc.service == Service::mcptt) {
    out["protection_between_servers"]["allow_floor_control"] = protection.between_servers_control;
    const auto floor = parse_service_floor_control(xml);
    out["transmit_time_limit_ms"] = floor.time_limit_ms;
    out["floor_queue"] = floor.queue;
    out["floor_queue_depth"] = std::max(floor.queue_depth, 1u);
    out["fc_timers_counters"] = floor.timers_counters;
    out["max_immediate_forwardings"] = floor.max_immediate_forwardings;
  } else if (svc.service == Service::mcvideo) {
    out["protection_between_servers"]["allow_transmission_control"] = protection.between_servers_control;
  } else {
    const auto availability = parse_mcdata_file_availability(xml);
    if (availability.default_s) out["default_file_availability_s"] = *availability.default_s;
    out["max_file_availability_s"] = availability.max_s.value_or(max_expires_s);
  }
  return out;
}

//------------------------------------------------------------------------------
FloorArbitratorOptions floor_arbitrator_options(std::string_view service, const Json &settings,
                                                const Json &service_config) {
  const auto call_settings = [&] { return service_config.value("call_settings", Json::object()); };
  FloorArbitratorOptions options;
  if (service == "mcptt") {
    // TS 24.380 clause 11 with TS 24.484 clause 8.4: <transmit-time>/<time-limit> (T2), <floor-control-queue> and
    // <fc-timers-counters> of the MCPTT service configuration document.
    const auto timers = service_config.value("fc_timers_counters", Json::object());
    options.max_talk_ms = service_config.value("transmit_time_limit_ms", 30000u);
    options.media_idle_ms = timers.value("t1", 4000u);
    options.revoke_grace_ms = timers.value("t3", 3000u);
    options.revoke_retry_ms = timers.value("t8", 1000u);
    options.grant_retry_ms = timers.value("t20", 1000u);
    options.max_grant_transmissions = timers.value("c20", 3u);
    options.idle_retry_ms = timers.value("t7", 1000u);
    options.max_idle_transmissions = timers.value("c7", 10u);
    // TS 24.380 clause 6.3.6 (dual floor control): T11 (End of RTP dual) and T12 (Stop talking dual), by default as
    // T1 and T2 (local configuration: TS 24.484 has no element for them).
    options.dual_media_idle_ms = timers.value("t11", options.media_idle_ms);
    options.dual_max_talk_ms = timers.value("t12", options.max_talk_ms);
    options.queue_enabled = service_config.value("floor_queue", false);
    options.queue_depth = service_config.value("floor_queue_depth", 1u);
    return options;
  }
  // MCVideo transmission control (TS 24.581): the MCVideo server's settings.
  options.max_talk_ms = settings.value("max_talk_ms", 30000u);
  options.media_idle_ms = settings.value("floor_media_idle_ms", 4000u);
  options.revoke_grace_ms = settings.value("floor_revoke_grace_ms", 3000u);
  options.revoke_retry_ms = settings.value("floor_revoke_retry_ms", 1000u);
  options.grant_retry_ms = settings.value("floor_grant_retry_ms", 1000u);
  options.max_grant_transmissions = settings.value("floor_grant_transmissions", 3u);
  options.idle_retry_ms = settings.value("floor_idle_retry_ms", 0u);
  options.max_idle_transmissions = settings.value("floor_idle_transmissions", 10u);
  options.queue_enabled = settings.value("floor_queue", false);
  options.queue_depth = settings.value("floor_queue_depth", 253u);
  // TS 24.581 clause 11.1.3: T2, T3 and T4 and their counters as the MCVideo service configuration document sets them.
  const auto timers = call_settings().value("transmission_timers", Json::object());
  options.revoke_retry_ms = timers.value("t3", options.revoke_retry_ms);
  options.grant_retry_ms = timers.value("t4", options.grant_retry_ms);
  options.max_grant_transmissions = timers.value("c4", options.max_grant_transmissions);
  options.idle_retry_ms = timers.value("t2", options.idle_retry_ms);
  options.max_idle_transmissions = timers.value("c2", options.max_idle_transmissions);
  return options;
}

//------------------------------------------------------------------------------
MbmsTimers mbms_timers(std::string_view service, const Json &service_config) {
  MbmsTimers out;
  const auto take = [](const Json &values, const char *name, auto &value) {
    const auto set = values.value(name, std::remove_reference_t<decltype(value)>{0});
    if (set) value = set;
  };
  if (service == "mcptt") {
    const auto timers = service_config.value("fc_timers_counters", Json::object());
    take(timers, "t15", out.t15);
    take(timers, "t16", out.t16);
    take(timers, "t17", out.t17);
    take(timers, "c17", out.c17);
    return out;
  }
  const auto timers =
      service_config.value("call_settings", Json::object()).value("transmission_timers", Json::object());
  take(timers, "t300", out.t15);
  take(timers, "t301", out.t16);
  take(timers, "t303", out.t17);
  return out;
}

//------------------------------------------------------------------------------
std::string service_config_subscription_uri(const std::string &cms_psi, const ServiceProfile &svc) {
  return cms_psi + ";auid=" + service_config_auid(svc);
}

//------------------------------------------------------------------------------
bool xcap_diff_names_service_config(std::string_view body, const ServiceProfile &svc) {
  const auto wanted = service_config_auid(svc) + "/global/" + service_config_document_name(service_config_auid(svc));
  for (auto at = body.find("<document"); at != std::string_view::npos; at = body.find("<document", at + 1)) {
    const auto end = body.find('>', at);
    const auto element = body.substr(at, end == std::string_view::npos ? std::string_view::npos : end - at);
    const auto sel = element.find("sel=\"");
    if (sel == std::string_view::npos) continue;
    const auto value = element.substr(sel + 5, element.find('"', sel + 5) - sel - 5);
    // RFC 5875 section 4.1: the path relative to the XCAP root, which a leading "/" or a path before the AUID
    // does not change.
    const auto decoded = percent_decode(value);
    if (decoded && decoded->ends_with(wanted) &&
        (decoded->size() == wanted.size() || (*decoded)[decoded->size() - wanted.size() - 1] == '/'))
      return true;
  }
  return false;
}

//------------------------------------------------------------------------------
ServiceConfigClient::ServiceConfigClient(SipEngine &sip, const HttpClient &http, const Json &cfg,
                                         const ServiceProfile &svc, Callbacks callbacks)
    : sip_(sip), http_(http), cfg_(cfg), svc_(svc), callbacks_(std::move(callbacks)),
      cms_psi_(cfg.at(svc.name).value("cms_psi", std::string{})),
      poll_ms_(cfg.at(svc.name).value("configuration_poll_ms", 5000u)) {}

//------------------------------------------------------------------------------
void ServiceConfigClient::tick(std::uint64_t now) {
  if (!cms_psi_.empty() && !pending_ && ((!active_ && now >= subscribe_at_) || (active_ && now >= refresh_at_)))
    subscribe(now);
  // Retrieved when a NOTIFY names the document, until the first document, and while no subscription stands.
  if (now >= retrieve_at_ && (stale_ || values_.is_null() || !active_)) retrieve(now);
}

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.2.3: the initial SUBSCRIBE: the Request-URI of item a), the MCPTT ICSI in a
// P-Asserted-Service header field (item c) and in the g.3gpp.icsi-ref media feature tag of the Contact (item d); the
// SIP core asserts the server's PSI (item b, the server sends its PSI as its identity). The re-SUBSCRIBE refreshes it
// in its dialog.
void ServiceConfigClient::subscribe(std::uint64_t now) {
  pending_ = true;
  ++subscribes_;
  const auto handler = [this](const SipResponse &response) {
    if (response.status_code < 200) return;
    callbacks_.defer([this, status = response.status_code,
                      granted = parse_expires(get_header(response.headers, "Expires")).value_or(subscription_s)] {
      pending_ = false;
      const auto at = monotonic_ms();
      if (status < 300) {
        active_ = true;
        refresh_at_ = at + std::max<std::uint64_t>(granted, 10) * 800;
        return;
      }
      active_ = false;
      dialog_.clear();
      subscribe_at_ = at + (values_.is_null() ? first_retry_ms : retry_ms);
      callbacks_.event("service_config_subscription_failed", Json{{"status", status}, {"cms_psi", cms_psi_}});
    });
  };
  const std::vector<SipHeader> headers{
      {"P-Asserted-Service", mcptt_service.icsi},
      {"Accept", "application/xcap-diff+xml"},
      {"Contact", "<" + sip_.contact_target() + ">;+g.3gpp.icsi-ref=\"" + mcptt_service.icsi_encoded + "\""}};
  if (active_ && !dialog_.empty()) {
    try {
      sip_.request_in_dialog(dialog_, "SUBSCRIBE", "", "",
                             {{"Event", "xcap-diff"},
                              {"Expires", std::to_string(subscription_s)},
                              {"Accept", "application/xcap-diff+xml"},
                              {"P-Asserted-Service", mcptt_service.icsi}},
                             handler);
      return;
    } catch (const std::exception &) {
      // The dialog is gone: a new subscription below.
      active_ = false;
    }
  }
  try {
    dialog_ = sip_.subscribe(service_config_subscription_uri(cms_psi_, svc_), "xcap-diff", subscription_s, headers,
                             handler);
    callbacks_.event("service_config_subscription", Json{{"cms_psi", cms_psi_}, {"auid", service_config_auid(svc_)}});
  } catch (const std::exception &error) {
    pending_ = false;
    subscribe_at_ = now + (values_.is_null() ? first_retry_ms : retry_ms);
    callbacks_.event("service_config_subscription_failed", Json{{"reason", error.what()}, {"cms_psi", cms_psi_}});
  }
}

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.2.3 with RFC 5875 section 4: a NOTIFY that names the document (the first one of a
// subscription carries the full state) has it retrieved; "terminated" ends the subscription, and a new one follows.
std::optional<SipResponse> ServiceConfigClient::notified(const SipMessage &notify) {
  if (dialog_.empty() || notify.dialog_id != dialog_) return std::nullopt;
  SipResponse response;
  response.status_code = 200;
  ++notifies_;
  // RFC 6665 section 4.1.2.4: a NOTIFY may come before the 2xx to the SUBSCRIBE; it establishes the subscription.
  const auto state = get_header(notify.headers, "Subscription-State");
  const auto body = notify.parts.empty() ? std::string_view(notify.body) : std::string_view(notify.parts.front().body);
  const bool named = xcap_diff_names_service_config(body, svc_);
  if (named) {
    stale_ = true;
    retrieve_at_ = 0;
  }
  if (state.starts_with("terminated")) {
    active_ = false;
    dialog_.clear();
    subscribe_at_ = monotonic_ms() + first_retry_ms;
  } else if (!pending_) {
    active_ = true;
  }
  callbacks_.event("service_config_notified", Json{{"changed", named}, {"subscription_state", std::string(state)}});
  return response;
}

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.3.2.3: the XCAP GET of the document (RFC 4825 section 7.3), with the server's credentials,
// conditional on the entity tag of the last retrieval (RFC 4825 section 7.11). A document that changed is applied; a
// failure keeps the last known values and is retried.
void ServiceConfigClient::retrieve(std::uint64_t now) {
  const bool known = !values_.is_null();
  const auto &common = cfg_.at("common");
  const auto uri = common.at("cms").get<std::string>() + "/xcap-root/" + service_config_auid(svc_) + "/global/" +
                   service_config_document_name(service_config_auid(svc_));
  ++retrievals_;
  try {
    std::map<std::string, std::string> headers{{"Accept", "application/vnd.3gpp." + std::string(svc_.name) +
                                                              "-service-config+xml"}};
    if (!etag_.empty()) headers["If-None-Match"] = etag_;
    const auto reply = http_.request("GET", uri, {}, headers, common.at("client_id"), common.at("secret"));
    if (reply.status == 304 && known) {
      stale_ = false;
      failing_ = false;
      retrieve_at_ = now + poll_ms_;
      return;
    }
    if (reply.status != 200) throw std::runtime_error("HTTP status " + std::to_string(reply.status));
    auto values = service_config_values(reply.body, svc_);
    const auto protection = parse_service_protection(reply.body);
    const auto etag = reply.headers.find("etag");
    etag_ = etag == reply.headers.end() ? std::string{} : etag->second;
    stale_ = false;
    failing_ = false;
    retrieve_at_ = now + poll_ms_;
    if (values == values_) return;
    ++changes_;
    callbacks_.event(known ? "service_config_changed" : "service_config_read",
                     Json{{"resource_priority", values.at("resource_priority")},
                          {"signalling_protection", values.at("signalling_protection")},
                          {"protection_between_servers", values.at("protection_between_servers")},
                          {"subscribed", active_}});
    values_ = values;
    callbacks_.apply(std::move(values), protection);
  } catch (const std::exception &error) {
    ++failures_;
    const bool reported = failing_;
    failing_ = true;
    retrieve_at_ = now + (known ? std::min(retry_ms, std::max(poll_ms_, first_retry_ms)) : first_retry_ms);
    // Once per failure: while no document is known (the server sends nothing whose protection is unknown), or when
    // the last known values stay in force.
    if (!reported)
      callbacks_.event("service_config_unavailable", Json{{"reason", error.what()}, {"kept", known}});
  }
}

//------------------------------------------------------------------------------
Json ServiceConfigClient::status() const {
  return Json{{"cms_psi", cms_psi_},     {"subscribed", active_},     {"known", !values_.is_null()},
              {"subscribes", subscribes_}, {"notifies", notifies_},  {"retrievals", retrievals_},
              {"changes", changes_},       {"failures", failures_}};
}

} // namespace mcx
