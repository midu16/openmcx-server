//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Subscriptions to functional alias status (members of DataServer; the status changes and their NOTIFYs are in
// functional_alias.cpp). A user follows its own aliases or, with <allow-query-functional-alias-other-user>, those of
// another user (TS 24.282 clause 22.2.2.2.4) and the users of an alias (clause 22.2.2.2.10). With separate servers the
// first goes on to the server serving that user (clause 22.2.2.2.9), the second to the server owning the alias as a
// functional alias resolution (clauses 22.2.2.2.8, 22.2.2.3.7 and 22.2.2.3.8); both are passed on as a subscription to
// affiliation status is (relay_affiliation_subscribe), answers, NOTIFYs and the requests in the dialog included.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.484 (Rel-19) clause 10.3.2, RFC 6665, RFC 4661.

#include "data_server.hpp"

#include <ctime>

namespace mcx {

namespace {
constexpr std::int64_t query_lifetime_s = 32; // 64*T1: no NOTIFY comes any more
} // namespace

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.10 step 1) (TS 24.484 clause 10.3.2.7): <allow-query-functional-alias-other-user>, also this
// server's authorisation of clause 22.2.2.2.4 step 4).
bool DataServer::alias_query_allowed(const std::string &id) {
  return profile_grants(id, [](const Json &user) {
    return user.value("mcdata", Json::object()).value("functional_alias_query", false);
  });
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.3.7 at the server owning the aliases: step 2), 423 unless Expires is 0 or 4294967295; step 3),
// 403 for an alias it does not have; step 4), 200 (OK).
SipResponse DataServer::alias_resolution_answer(const std::string &alias, std::string_view expires) {
  SipResponse response;
  if (expires != "0" && expires != "4294967295") {
    response.status_code = 423;
    response.headers = {{"Min-Expires", "4294967295"}};
    return response;
  }
  bool known = false;
  try {
    known = alias_definition(alias).has_value();
  } catch (const std::exception &) {
    known = false; // the configuration service cannot tell
  }
  response.status_code = known ? 200 : 403;
  if (known) response.headers = {{"Expires", std::string(expires)}};
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.4: a subscription to the functional alias status of a served MCData ID: the subscriber's own,
// or another user's with the right (step 4), else 403), 200 (step 5)) and the NOTIFY of the status; one of a user served
// elsewhere goes on to its server (clause 22.2.2.2.9), one no server is known to serve: 404. Clause 22.2.2.2.10: to the
// users of an alias, with the right (step 1), else 403), answered here when this server owns the aliases, else passed on.
// Expires 0 fetches the status once or ends the subscription in its dialog.
SipResponse DataServer::alias_status_subscribe(const SipMessage &request, const std::string &subscriber,
                                               const std::string &peer) {
  const auto refused = [&](int status) { return reject(status, "", subscriber, "functional-alias-subscription"); };
  const auto expires = get_header(request.headers, "Expires");
  const bool ended = expires == "0";
  SipResponse response;
  response.status_code = 200;
  response.headers = {{"Expires", ended ? "0" : "4294967295"}};
  auto subscription = AliasSubscription{subscriber, {}, {}, peer};
  if (const auto held = alias_subscriptions_.find(request.dialog_id); held != alias_subscriptions_.end()) {
    if (held->second.subscriber != subscriber) return refused(403);
    subscription = held->second;
  } else {
    const auto *info_part = part(request, mcdata::info_mime);
    const auto info = info_part ? mcdata::parse_info(info_part->body) : mcdata::Info{};
    if (info.request_uri.empty()) return refused(403);
    const auto pass_on = [&](const std::string &to) {
      const auto *client = peer.empty() ? by_id(subscriber) : nullptr;
      // Without Expires: the default of the package (RFC 3856 section 6.4).
      const auto asked = expires.empty() ? 3600ull : std::strtoull(std::string(expires).c_str(), nullptr, 10);
      return relay_affiliation_subscribe(request, subscriber, info.request_uri, to,
                                         std::min<std::uint64_t>(asked, 4294967295u),
                                         client ? client->sip : std::string{}, "presence", info.request_type);
    };
    if (info.request_type == alias_users_request) {
      if (!alias_query_allowed(subscriber)) return refused(403);
      if (aliases_owned_elsewhere()) return pass_on(controller_);
      response = alias_resolution_answer(info.request_uri, expires);
      if (response.status_code != 200) {
        event("mcdata_functional_alias_subscription_rejected",
              {{"user_id", subscriber}, {"alias", info.request_uri}, {"status", response.status_code}});
        return response;
      }
      subscription.alias = info.request_uri;
    } else {
      if (info.request_uri != subscriber) {
        const auto route = affiliation_route_of(info.request_uri, peer);
        if (route.kind == AffiliationRoute::Kind::to_peer) return pass_on(route.peer);
        if (route.kind == AffiliationRoute::Kind::unknown) return refused(404);
        if (!alias_query_allowed(subscriber)) return refused(403);
      }
      subscription.user = info.request_uri;
    }
  }
  alias_subscriptions_[request.dialog_id] = subscription;
  Json fields{{"user_id", subscriber}, {"target", subscription.alias.empty() ? subscription.user : subscription.alias}};
  if (!peer.empty()) fields["server"] = peer;
  event(ended ? "mcdata_functional_alias_unsubscribed" : "mcdata_functional_alias_subscribed", fields);
  pending_.push_back([this, dialog = request.dialog_id, ended] { notify_alias_dialog(dialog, {}, ended); });
  return response;
}

//------------------------------------------------------------------------------
// TS 24.282 clauses 22.2.2.3.7 (last paragraph) and 22.2.2.3.8: the subscribers to the users of these aliases, whose
// users changed, are notified: this server's clients and the servers that passed a subscription on.
void DataServer::notify_alias_users(const std::set<std::string> &aliases) {
  std::vector<std::string> clients, servers;
  for (const auto &[dialog, subscription] : alias_subscriptions_)
    if (aliases.contains(subscription.alias)) clients.push_back(dialog);
  for (const auto &[dialog, subscription] : peer_alias_subscriptions_)
    if (subscription.user.empty() && aliases.contains(subscription.alias)) servers.push_back(dialog);
  for (const auto &dialog : clients) notify_alias_dialog(dialog, {}, false);
  for (const auto &dialog : servers) notify_peer_alias(dialog);
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.8: who has activated the alias, asked of the server owning it: a SUBSCRIBE to its PSI (step
// 1)) with the alias in the mcdata-info (2)), the MCData ICSI (3)), Expires 0 (4)), Accept (5)), Event (6)) and the filter
// naming the alias (7)); its NOTIFY has the users. At that server itself: its own entries. A refusal: nobody.
void DataServer::ask_alias_users(const std::string &alias, std::function<void(const std::vector<std::string> &)> then) {
  if (!aliases_owned_elsewhere()) return then(functional_aliases_.users(alias, {}));
  const auto now = static_cast<std::int64_t>(std::time(nullptr));
  std::erase_if(alias_queries_, [&](const auto &entry) { return entry.second.sent + query_lifetime_s < now; });
  mcdata::Info info;
  info.request_uri = alias;
  const auto [type, body] = message_body({{std::string(mcdata::info_mime), mcdata::info_xml(info)},
                                          {std::string(simple_filter_mime), functional_alias_filter_xml(alias, true)}},
                                         "mcdata-" + random_id());
  auto dialog = std::make_shared<std::string>();
  *dialog = sip_.subscribe(
      peers_.at(controller_).service_uri, "presence", 0u,
      towards_peer(controller_, {{"P-Asserted-Service", mcdata::icsi}, {"Accept", "application/pidf+xml"}}),
      [this, dialog, alias](const SipResponse &answer) {
        if (answer.status_code < 300) return;
        pending_.push_back([this, dialog, alias, status = answer.status_code] {
          event("mcdata_functional_alias_query_refused", {{"alias", alias}, {"status", status}});
          alias_queries_.erase(*dialog);
        });
      },
      type, body);
  alias_queries_[*dialog] = {alias, std::move(then), now};
  event("mcdata_functional_alias_query_sent", {{"alias", alias}, {"server", controller_}});
}

//------------------------------------------------------------------------------
// TS 24.282 clause 22.2.2.2.8, last paragraph: the NOTIFY of the owning server with the per-functional alias status.
SipResponse DataServer::alias_query_notified(const SipMessage &request) {
  SipResponse response;
  response.status_code = 200;
  std::vector<std::string> users;
  for (const auto &body : parts_of(request))
    if (body.content_type == "application/pidf+xml") try {
        for (const auto &entry : parse_functional_alias_status(body.body).entries)
          if (!entry.user.empty()) users.push_back(entry.user);
      } catch (const std::exception &) {
        response.status_code = 400;
        return response;
      }
  auto query = alias_queries_.extract(request.dialog_id);
  event("mcdata_functional_alias_query_answered", {{"alias", query.mapped().alias}, {"users", users}});
  pending_.push_back([then = std::move(query.mapped().then), users] { then(users); });
  return response;
}

} // namespace mcx
