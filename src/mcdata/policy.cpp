//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCData server in the AF role towards policy control (TS 24.282 clause 4.13, member functions of DataServer), for the
// QoS of the media of each client: MSRP (SDS, SDS sessions and files over the media plane) and the tunnels of IP
// connectivity. N5 for a UE on 5G access (TS 29.514, "pcf" block), Rx for one on EPS access (TS 29.214, "rx" block), as
// for the MCPTT and MCVideo servers (src/server/policy.cpp, docs/POLICY.md). A UE in neither block's ue_subnets is on an
// access without dedicated bearers and gets no request. N33 (an untrusted AF) is not done.
//
// With separate servers the client's participating server asks for its MSRP (split_media.cpp), the controlling server for
// the tunnels of IP connectivity.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 29.514 V19.4.0 (Rel-19), TS 29.214 V19.3.0 (Rel-19).

#include "data_server.hpp"

#include "mcx/rx.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// N5 and Rx: the policy clients of the enabled "pcf" and "rx" blocks (none: no QoS requests).
void DataServer::policy_start() {
  if (cfg_.contains("pcf")) {
    auto block = cfg_.at("pcf");
    if (!block.contains("af_app_id")) block["af_app_id"] = "mcdata";
    if (!block.contains("dnn")) block["dnn"] = "mcdata";
    auto pcf = af::PcfConfig::parse(block);
    if (pcf.enabled) {
      if (pcf.notif_uri_base.empty())
        pcf.notif_uri_base =
            "http://" + media_address() + ":" + pcf.notif_bind.substr(pcf.notif_bind.rfind(':') + 1);
      event("pcf_enabled", {{"pcf_uri", pcf.pcf_uri},
                            {"nrf_uri", pcf.nrf_uri},
                            {"notif_uri_base", pcf.notif_uri_base},
                            {"ue_subnets", pcf.ue_subnets},
                            {"required", pcf.required}});
      policy_clients_.push_back(std::make_unique<af::PolicyAuthorizationClient>(std::move(pcf)));
    }
  }
  if (cfg_.contains("rx")) {
    auto rx = af::RxConfig::parse(cfg_.at("rx"));
    if (rx.enabled) {
      if (rx.diameter_config.empty()) throw std::runtime_error("rx.enabled needs rx.diameter_config");
      DiameterApplications applications;
      applications.rx = true;
      diameter_core_ = start_diameter_core(rx.diameter_config, applications);
      if (rx.af_application_identifier.empty()) rx.af_application_identifier = mcdata::icsi;
      event("rx_enabled", {{"destination_realm", rx.destination_realm},
                           {"destination_host", rx.destination_host},
                           {"af_application_identifier", rx.af_application_identifier},
                           {"ue_subnets", rx.ue_subnets},
                           {"required", rx.required}});
      policy_clients_.push_back(std::make_unique<af::RxClient>(std::move(rx), diameter_core_));
    }
  }
}

//------------------------------------------------------------------------------
// TS 24.282 clause 4.13: the client of the access a UE address is on, or null (WLAN: no policy session).
af::PolicyClient *DataServer::policy_client_for(const std::string &address) const {
  if (address.empty()) return nullptr;
  for (const auto &client : policy_clients_)
    if (client->covers(address)) return client.get();
  return nullptr;
}

//------------------------------------------------------------------------------
// What policy control is asked for a leg: the UE address, the flow of its media and its priority, which also decides the
// Resource-Priority (clause 6.3.7.1.4); nothing when its media are not known yet or have ended.
std::optional<af::SessionRequest> DataServer::policy_request(const std::string &dialog) {
  af::SessionRequest request;
  request.id_attribute.clear();
  std::string level = "normal";
  if (const auto found = media_.find(dialog); found != media_.end()) {
    const auto &leg = *found->second;
    if (leg.remote_address.empty() || leg.sdp.empty()) return std::nullopt;
    const auto local = parse_msrp_sdp(leg.sdp);
    request.ue_ipv4 = leg.remote_address;
    request.mc_id = leg.owner;
    request.flows.data = af::DataFlow{{local.address, leg.remote_address, local.port, leg.remote_port}, true};
    level = leg.emergency ? "emergency" : leg.imminent ? "imminent_peril" : "normal";
  } else if (const auto relayed = dialog_relays_.find(dialog);
             relayed != dialog_relays_.end() && relayed->second->media && relayed->second->answered) {
    const auto &relay = *relayed->second;
    if (dialog != relay.client_dialog || relay.client_media.address.empty()) return std::nullopt;
    const auto &own = relay.media->client_own;
    request.ue_ipv4 = relay.client_media.address;
    request.mc_id = relay.user;
    const std::uint16_t port = own.setup == "active" ? relay.client_media.port : 0; // 0: the client connects
    request.flows.data = af::DataFlow{{own.address, relay.client_media.address, own.port, port}, true};
    level = relay.level;
  } else if (const auto tunnel = ipcons_.find(dialog); tunnel != ipcons_.end() && tunnel->second->established) {
    const bool origin = tunnel->second->origin_dialog == dialog;
    const auto &peer = origin ? tunnel->second->origin_peer : tunnel->second->target_peer;
    const auto &socket = origin ? tunnel->second->origin_socket : tunnel->second->target_socket;
    request.ue_ipv4 = peer.address;
    request.mc_id = origin ? tunnel->second->originator : tunnel->second->target;
    // The client may send from another port than it receives on: then any port of it.
    const bool one_port = !peer.source_port || *peer.source_port == peer.port;
    request.flows.data = af::DataFlow{
        {tunnel_address(), peer.address, socket->port(), one_port ? peer.port : static_cast<std::uint16_t>(0)}, false};
  } else {
    return std::nullopt;
  }
  request.priority = level == "imminent_peril" ? "imminent" : level;
  request.resource_priority = service_config_.value("resource_priority", Json::object()).value(level, std::string{});
  return request;
}

//------------------------------------------------------------------------------
// A result or notification from policy control, as an event; best effort unless the client is "required" (a refused or
// failed QoS ends the leg, Reason cause 503), and a termination by the network ends it only with release_on_terminate.
void DataServer::policy_event(af::PolicyClient &client, const af::Event &result) {
  const bool rx = client.interface_name() == std::string_view("rx");
  Json detail = {{"dialog", result.key}, {rx ? "session_id" : "app_session_id", result.app_session_id}};
  if (result.status) detail["status"] = result.status;
  if (!result.detail.empty()) detail["detail"] = result.detail;
  const auto leg = media_.find(result.key);
  if (leg != media_.end()) detail["user_id"] = leg->second->owner;
  event(client.event_name(result.kind), detail);
  const std::string controller = rx ? "PCRF" : "PCF";
  std::string why;
  if (client.required() && result.kind == af::Event::Kind::create_failed)
    why = "QoS not authorised by the " + controller;
  else if (client.required() && result.kind == af::Event::Kind::notified &&
           result.detail.find("FAILED_RESOURCES_ALLOCATION") != std::string::npos)
    why = "QoS resources not allocated";
  else if (client.release_on_terminate() && result.kind == af::Event::Kind::terminated)
    why = "QoS session terminated by the " + controller;
  if (why.empty()) return;
  if (const auto tunnel = ipcons_.find(result.key); tunnel != ipcons_.end()) {
    event(std::string(client.interface_name()) + "_leg_released", {{"dialog", result.key}, {"reason", why}});
    release_tunnel(tunnel->second, why, "releases_server");
    return;
  }
  if (const auto relayed = dialog_relays_.find(result.key); relayed != dialog_relays_.end()) {
    event(std::string(client.interface_name()) + "_leg_released",
          {{"dialog", result.key}, {"user_id", relayed->second->user}, {"reason", why}});
    end_relay(std::shared_ptr<DialogRelay>(relayed->second), why);
    return;
  }
  if (leg == media_.end()) return;
  event(std::string(client.interface_name()) + "_leg_released",
        {{"dialog", result.key}, {"user_id", leg->second->owner}, {"reason", why}});
  if (leg->second->originating && leg->second->owner == leg->second->originator && !leg->second->key.empty()) {
    release_communication(leg->second->key, why, "releases_server");
    return;
  }
  if (leg->second->originating && leg->second->adhoc) hand_over_origin(*leg->second);
  media_.erase(leg);
  end_media_leg(result.key, {{"Reason", "SIP;cause=503;text=\"" + why + "\""},
                             {"P-Asserted-Identity", "<" + service_uri_ + ">"}});
}

//------------------------------------------------------------------------------
// The results and notifications of each client; then every leg whose media are known gets its policy session, every
// session is brought up to date (a priority change becomes an update), and that of a leg that is gone is ended.
void DataServer::policy_tick(std::uint64_t now) {
  if (policy_clients_.empty()) return;
  for (const auto &client : policy_clients_)
    for (const auto &result : client->poll()) policy_event(*client, result);
  if (now - policy_checked_ < 100) return;
  policy_checked_ = now;
  const auto open = [this](const std::string &dialog) {
    if (auto request = policy_request(dialog))
      if (auto *client = policy_client_for(request->ue_ipv4)) client->open(dialog, std::move(*request));
  };
  for (const auto &[dialog, leg] : media_)
    if (!leg->policy_asked && !leg->remote_address.empty()) {
      leg->policy_asked = true;
      open(dialog);
    }
  for (const auto &[dialog, relay] : dialog_relays_)
    if (relay->media && relay->answered && !relay->policy_asked && dialog == relay->client_dialog) {
      relay->policy_asked = true;
      open(dialog);
    }
  for (const auto &[dialog, tunnel] : ipcons_)
    if (tunnel->established && !tunnel->policy_asked) {
      open(tunnel->origin_dialog);
      open(tunnel->target_dialog);
      tunnel->policy_asked = true;
    }
  for (const auto &client : policy_clients_)
    for (const auto &key : client->keys()) {
      if (const auto request = policy_request(key); request && policy_client_for(request->ue_ipv4) == client.get())
        client->refresh(key, *request);
      else
        client->close(key);
    }
}

//------------------------------------------------------------------------------
// At shutdown, every policy session ends (bounded wait).
void DataServer::policy_stop() {
  for (const auto &client : policy_clients_)
    for (const auto &result : client->shutdown(std::chrono::milliseconds(1500)))
      event(client->event_name(result.kind), {{"dialog", result.key}});
  policy_clients_.clear();
}

} // namespace mcx
