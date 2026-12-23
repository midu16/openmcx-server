//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Separate MCData servers: the MSRP media of a communication at the participating function (member functions of
// DataServer), between the client and the controlling function: its own address and MSRP URI in the SDP it passes on,
// the connections with both sides, the protection of the MCData signalling towards each, and the QoS of the client's
// media. The relay itself: media_relay.hpp.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), TS 33.180 V19.5.0 (Rel-19).

#include "data_server.hpp"

namespace mcx {

namespace {

//------------------------------------------------------------------------------
// Helper: whether an SDP has MSRP media (not a tunnel of IP connectivity).
bool has_msrp(const std::string &sdp) { return sdp.find("m=message ") != std::string::npos; }

} // namespace

//------------------------------------------------------------------------------
// TS 24.582 clauses 6.2.1.4.3 step 1, 10.3.3 and 10.3.4: an SDS message or disposition notification of one side before it
// goes to the other. From the client: a standalone one-to-one SDS above <MaxData1To1> of the user profile is refused 403;
// its MCData signalling is opened with the client's CSK and protected with the SPK of the controlling function. From the
// controlling function the reverse. The DATA PAYLOAD goes on as received ("shall forward it to the next entity without
// any additional action related to the security framework").
MediaRelay::Status DataServer::media_relay_pass(const std::string &id, const std::string &peer,
                                                const std::string &request_type, bool from_client,
                                                MediaRelay::Bodies &bodies) {
  const auto *user = by_id(id);
  if (!user || !peers_.contains(peer)) return {msrp_forbidden, "Forbidden"};
  if (from_client && request_type == "one-to-one-sds") {
    const auto payload = bodies.find(std::string(mcdata::payload_mime));
    const std::uint64_t size = payload == bodies.end() ? 0 : payload->second.size();
    const auto max = limit(profile(id).value("mcdata", Json::object()), "max_data_1to1");
    if (standalone_sds_send_status(size, max) != msrp_ok) {
      count("media_sds_refused");
      event("mcdata_media_sds_refused",
            {{"user_id", id}, {"bytes", size}, {"limit", max}, {"status", msrp_forbidden}, {"relay", true}});
      return {msrp_forbidden, "Forbidden"};
    }
  }
  std::vector<BodyPart> parts;
  for (const auto &[type, body] : bodies) parts.push_back({type, body});
  try {
    if (from_client) {
      if (signalling_key(user->sip)) parts = open_from(*user, std::move(parts));
      parts = protect_for_peer(std::move(parts), peers_.at(peer), service_uri_, between_servers_protection(),
                               peer_protection_rules(), peer_protection_counts_);
    } else {
      parts = unprotect_from_peer(std::move(parts), peers_.at(peer), peer_protection_rules(), peer_protection_counts_);
      parts = seal_for(user->sip, std::move(parts));
    }
  } catch (const CskExpired &error) {
    csk_expired_not_sent(id, "media", error);
    return {msrp_forbidden, "Forbidden"};
  } catch (const std::exception &error) {
    ++signalling_refused_;
    event("mcdata_signalling_refused",
          {{"user_id", id}, {"media", true}, {"from_client", from_client}, {"reason", error.what()}});
    return {msrp_forbidden, "Forbidden"};
  }
  bodies.clear();
  for (auto &part : parts) bodies[part.content_type] = std::move(part.body);
  return {msrp_ok, "OK"};
}

//------------------------------------------------------------------------------
// The relay between this function's two MSRP ends, for a communication of its own or over a pre-established session
// (client_stays: the session's MSRP media outlive it, TS 24.582 clause 12).
std::shared_ptr<MediaRelay> DataServer::media_relay(const std::string &user, const std::string &peer,
                                                    const std::string &request_type,
                                                    std::shared_ptr<msrp::Endpoint> client,
                                                    std::shared_ptr<msrp::Endpoint> controller, bool client_stays) {
  MediaRelay::Hooks hooks;
  hooks.client_stays = client_stays;
  hooks.pass = [this, user, peer, request_type](bool from_client, MediaRelay::Bodies &bodies) {
    return media_relay_pass(user, peer, request_type, from_client, bodies);
  };
  hooks.report = [this, user](const char *what, bool from_client, unsigned status, const std::string &detail) {
    counters_.add(std::string("media_relay_") + what, 1);
    event(std::string("mcdata_media_relay_") + what,
          {{"user_id", user}, {"from_client", from_client}, {"status", status}, {"detail", detail}});
  };
  return std::make_shared<MediaRelay>(std::move(client), std::move(controller), std::move(hooks));
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3.1, 9.2.4.3.1 and 10.2.5.3.1: the SDP offer passed on, with this function's address, port and
// MSRP URI. It listens for the other side ("a=setup:actpass"), as the client or the controlling function that made the
// offer does; which side connects follows from the answer (relay_media_answer). SDP without MSRP media (a tunnel of IP
// connectivity, clause 20) goes on as received. Throws when the offer cannot be used.
std::string DataServer::relay_media_offer(const std::shared_ptr<DialogRelay> &relay, const std::string &sdp,
                                          bool from_client) {
  if (!has_msrp(sdp)) return sdp;
  const auto offer = parse_msrp_sdp(sdp);
  const auto offered = msrp::parse_uri(offer.path);
  const auto tls = offer.secure ? msrp_tls(offer) : std::nullopt;
  if (const auto plan = msrp_answer_plan(offer.setup, offer.port, offer.secure, tls.has_value(), false); plan.refused)
    throw std::runtime_error(plan.reason);
  relay->client_endpoint = std::make_shared<msrp::Endpoint>();
  relay->controller_endpoint = std::make_shared<msrp::Endpoint>();
  relay->media = media_relay(relay->user, relay->peer, relay->request_type, relay->client_endpoint,
                             relay->controller_endpoint, false);
  (from_client ? relay->client_media : relay->controller_media) = offer;
  // The end towards the other side, whose certificate, for an msrps offer, is checked once its SDP has come
  // (expect_peer, or connect).
  auto config = tls;
  if (config) config->expected_name = config->expected_fingerprint = {};
  const auto address = media_address();
  auto &other = from_client ? *relay->controller_endpoint : *relay->client_endpoint;
  auto &own = from_client ? relay->media->controller_own : relay->media->client_own;
  const auto local = other.listen(address, relay->media->callbacks(!from_client), config ? &*config : nullptr);
  own.address = address;
  own.port = local.port;
  own.path = local.text();
  own.secure = local.secure;
  if (config) own.fingerprint = msrp::certificate_fingerprint(config->cert_file);
  own.setup = "actpass";
  return relay_sdp(sdp, own);
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 9.2.3.3.2, 9.2.4.3.2 and 10.2.5.3.2 with TS 24.582 clauses 6.2.1.2, 6.2.1.3, 6.2.2.2, 6.2.2.3, 7.2.2
// and 7.2.3: the SDP answer passed on in the same way, and the connections with both sides: this function connects to a
// side that answered "a=setup:passive" and is connected to by one that answered "active"; towards the side that made
// the offer it takes the role the answer has (an offer that only connects is always listened for).
std::string DataServer::relay_media_answer(const std::shared_ptr<DialogRelay> &relay, const std::string &sdp,
                                           bool from_client) {
  if (!relay->media || !has_msrp(sdp)) return sdp;
  auto &answered = from_client ? relay->client_media : relay->controller_media;
  auto &offerer = from_client ? relay->controller_media : relay->client_media;
  auto &answered_own = from_client ? relay->media->client_own : relay->media->controller_own;
  auto &offerer_own = from_client ? relay->media->controller_own : relay->media->client_own;
  if (!offerer_own.path.empty()) return relay_sdp(sdp, offerer_own); // answered already (a reliable 183)
  answered = parse_msrp_sdp(sdp);
  const auto address = media_address();
  const auto answered_uri = msrp::parse_uri(answered.path), offerer_uri = msrp::parse_uri(offerer.path);
  const auto hops = [](const msrp::Uri &uri) {
    std::vector<msrp::Uri> path{uri};
    path.insert(path.end(), uri.beyond.begin(), uri.beyond.end());
    path.front().beyond.clear();
    return path;
  };
  auto &answered_end = from_client ? *relay->client_endpoint : *relay->controller_endpoint;
  auto &offerer_end = from_client ? *relay->controller_endpoint : *relay->client_endpoint;

  if (answered.setup == "active") {
    answered_end.expect_peer(answered_uri, answered.fingerprint);
    answered_own.setup = "passive";
  } else {
    auto local = answered_end.local();
    local.beyond = hops(offerer_uri);
    const auto tls = answered.secure ? msrp_tls(answered) : std::nullopt;
    answered_end.connect(answered_uri, local, relay->media->callbacks(from_client), tls ? &*tls : nullptr);
    answered_own.setup = "active";
  }

  const auto tls = offerer.secure ? msrp_tls(offerer) : std::nullopt;
  // The controlling function always listens (media_deliver) and is connected to, as the client would.
  const bool connects = from_client || answered.setup == "active";
  offerer_own.setup =
      msrp_answer_plan(offerer.setup, offerer.port, offerer.secure, tls.has_value(), connects).setup;
  offerer_own.address = address;
  auto local = offerer_end.listen(address, relay->media->callbacks(!from_client), tls ? &*tls : nullptr);
  offerer_own.port = local.port;
  offerer_own.path = local.text();
  offerer_own.secure = local.secure;
  if (tls) offerer_own.fingerprint = msrp::certificate_fingerprint(tls->cert_file);
  if (offerer_own.setup == "active") {
    local.beyond = hops(answered_uri);
    // After the answer has gone, which gives the other side this function's MSRP URI to check the connection by.
    pending_.push_back([this, relay, local, offerer_uri, tls, from_client] {
      if (relay->ended) return;
      try {
        (from_client ? *relay->controller_endpoint : *relay->client_endpoint)
            .connect(offerer_uri, local, relay->media->callbacks(!from_client), tls ? &*tls : nullptr);
      } catch (const std::exception &error) {
        event("mcdata_media_relay_failed", {{"user_id", relay->user}, {"detail", error.what()}});
      }
    });
  } else {
    offerer_end.expect_peer(offerer_uri, offerer.fingerprint);
  }
  event("mcdata_media_relay_connected", {{"user_id", relay->user},
                                         {"server", relay->peer},
                                         {"client", relay->media->client_own.setup},
                                         {"controller", relay->media->controller_own.setup}});
  return relay_sdp(sdp, offerer_own);
}

//------------------------------------------------------------------------------
// The SDP of a request or response within the two dialogs (a re-INVITE or UPDATE and its answer): the connections stay,
// with this function's address, MSRP URI and role as they are towards the side it goes to.
std::string DataServer::relay_media_again(const DialogRelay &relay, const std::string &sdp, bool from_client) {
  if (!relay.media || !has_msrp(sdp)) return sdp;
  return relay_sdp(sdp, from_client ? relay.media->controller_own : relay.media->client_own);
}

//------------------------------------------------------------------------------
// The priority of the communication passed on, for the QoS of the client's media (policy_request).
void DataServer::relay_level(DialogRelay &relay, const mcdata::Info &info) {
  if (info.emergency)
    relay.level = *info.emergency ? "emergency" : "normal";
  else if (info.imminent_peril)
    relay.level = *info.imminent_peril ? "imminent_peril" : "normal";
}

//------------------------------------------------------------------------------
// The media of the communications passed on; then the releases whose client has everything sent to it, or whose time is
// up.
void DataServer::relay_media_tick(std::uint64_t now) {
  std::vector<std::shared_ptr<DialogRelay>> relays;
  for (const auto &[dialog, relay] : dialog_relays_)
    if (relay->media && dialog == relay->client_dialog) relays.push_back(relay);
  for (const auto &relay : relays) relay->media->tick(now);
  for (std::size_t at = 0; at < draining_relays_.size();) {
    draining_relays_[at].relay->media->tick(now);
    if (!draining_relays_[at].relay->media->drained() && now < draining_relays_[at].deadline) {
      ++at;
      continue;
    }
    const auto entry = std::move(draining_relays_[at]);
    draining_relays_.erase(draining_relays_.begin() + static_cast<std::ptrdiff_t>(at));
    entry.release();
  }
}

//------------------------------------------------------------------------------
// This function ends a communication passed on (policy control ended the QoS of the client's media): BYE to both sides.
void DataServer::end_relay(const std::shared_ptr<DialogRelay> &relay, const std::string &why) {
  if (relay->ended) return;
  relay->ended = true;
  dialog_relays_.erase(relay->client_dialog);
  dialog_relays_.erase(relay->peer_dialog);
  for (const auto &dialog : {relay->client_dialog, relay->peer_dialog}) try {
      sip_.bye(dialog, {}, {{"Reason", "SIP;cause=503;text=\"" + why + "\""},
                            {"P-Asserted-Identity", "<" + service_uri_ + ">"}});
    } catch (const std::exception &error) {
      event("mcdata_relay_release_failed", {{"reason", error.what()}});
    }
  event("mcdata_media_relay_ended", {{"user_id", relay->user}, {"server", relay->peer}, {"reason", why}});
}

} // namespace mcx
