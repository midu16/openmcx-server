//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCVideo server (McvideoServer, src/mcvideo/mcvideo_server.hpp, on the shared core McServer of
// src/server/server.hpp) driven member function by member function: what its controlling and participating MCVideo
// functions keep for themselves and no SIP message shows: the service authorisation binding and the cached service
// settings, the protection of the client's XML bodies, the affiliations, the group's in-progress emergency and
// imminent peril states with timer TNG2, timer TNG1, the ad hoc group call, the ambient viewing call, the regroups,
// the functional aliases and the private call's emergency state.
//
// The server is built from its sources (main.cpp apart) and constructed without starting its SIP engine; nothing is
// sent. The CMS and the GMS are a local HTTPS server in the test serving the user profiles and group
// documents of each check. The test reaches the members of McServer and McvideoServer by compiling their declarations
// with every member public (the access macros below, set after the standard and third-party headers); the classes
// and their layout are those of the server.
//
// Specifications: TS 24.281 V19.6.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19),
// TS 24.481 V19.3.0 (Rel-19).

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <openssl/ssl.h>
#include <unistd.h>

#define protected public
#define private public
#include "mcvideo_server.hpp"
#include "mcx/group_document.hpp"
#include "mcx/transmission.hpp"
#undef private
#undef protected

using namespace mcx;

namespace {
const std::string alice = "sip:alice.mcvideo@mcx.test", bob = "sip:bob.mcvideo@mcx.test",
                  carol = "sip:carol.mcvideo@mcx.test";
const std::string alice_sip = "sip:alice@mcx.test", bob_sip = "sip:bob@mcx.test", carol_sip = "sip:carol@mcx.test";
const std::string group = "sip:video-group@mcx.test", other_group = "sip:video-other@mcx.test";

//------------------------------------------------------------------------------
// Throws the message when the condition does not hold.
void check(bool condition, const std::string &message) {
  if (!condition) throw std::runtime_error(message);
}

//------------------------------------------------------------------------------
// The local CMS and GMS: an HTTPS server in this process (certificates made with the openssl tool, as test_http's),
// answering a GET with the document set for its request target (path and query as the server writes them).
class Services {
public:
  Services() {
    dir_ = std::filesystem::temp_directory_path() / ("mcx-test-mcvideo-" + std::to_string(getpid()));
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
    const auto d = dir_.string();
    const std::string make =
        "cd " + d + " && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1"
        " -subj '/O=OpenMCS test/CN=CA' -addext basicConstraints=critical,CA:TRUE,pathlen:0"
        " -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.pem >/dev/null 2>&1"
        " && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj '/O=OpenMCS test/CN=localhost'"
        " -keyout key.pem -out server.csr >/dev/null 2>&1"
        " && printf '%s\\n' subjectAltName=DNS:localhost keyUsage=critical,digitalSignature"
        " crlDistributionPoints=URI:http://127.0.0.1:9/ca.crl > server.ext"
        " && openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile server.ext"
        " -out cert.pem >/dev/null 2>&1 && : > index.txt && echo 01 > crlnumber"
        " && printf '%s\\n' '[ca]' 'default_ca=t' '[t]' 'database=index.txt' 'crlnumber=crlnumber' 'default_md=sha256'"
        " 'default_crl_days=1' > ca.cnf"
        " && openssl ca -config ca.cnf -keyfile ca.key -cert ca.pem -gencrl -out crl.pem >/dev/null 2>&1";
    if (std::system(make.c_str()) != 0) throw std::runtime_error("test certificate");
    // The HTTPS server: one connection at a time, one request each (HTTP/1.1 with Connection: close).
    context_ = SSL_CTX_new(TLS_server_method());
    if (!context_ || SSL_CTX_use_certificate_file(context_, (dir_ / "cert.pem").c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(context_, (dir_ / "key.pem").c_str(), SSL_FILETYPE_PEM) != 1)
      throw std::runtime_error("test TLS context");
    listener_ = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(address);
    if (bind(listener_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 || listen(listener_, 8) != 0)
      throw std::runtime_error("test listener");
    getsockname(listener_, reinterpret_cast<sockaddr *>(&address), &length);
    port_ = ntohs(address.sin_port);
    thread_ = std::thread([this] { run(); });
  }
  ~Services() {
    stop_ = true;
    shutdown(listener_, SHUT_RDWR);
    close(listener_);
    thread_.join();
    SSL_CTX_free(context_);
    std::filesystem::remove_all(dir_);
  }
  [[nodiscard]] std::string base() const { return "https://localhost:" + std::to_string(port_); }
  [[nodiscard]] std::string ca() const { return (dir_ / "ca.pem").string(); }
  // The CA's CRL: TS 33.310 clause 6.1.3a has the server certificate name a distribution point, and nothing serves it.
  [[nodiscard]] std::string crl() const { return (dir_ / "crl.pem").string(); }
  [[nodiscard]] std::filesystem::path dir() const { return dir_; }

  // The content answering a GET of the request target ("/internal/user?mcvideo_id=..."); 404 for any other.
  void serve(const std::string &target, const std::string &content) {
    const std::lock_guard lock(mutex_);
    documents_[target] = content;
  }
  // The CMS's user profile of an MCVideo ID (McServer::user_profile, TS 24.484 clause 9.3): the MCVideo part.
  void user_profile(const std::string &id, const Json &mcvideo, const std::string &query = {}) {
    serve("/internal/user?mcvideo_id=" + url_encode(id) + query, Json{{"mcvideo_id", id}, {"mcvideo", mcvideo}}.dump());
  }
  // The GMS's group document (TS 24.481 clause 7.2) of an MCVideo group with its members (McServer::gms_group).
  // receive_only: the members whose <entry> has <on-network-recvonly>.
  void group_document(const std::string &id, const std::vector<std::string> &members,
                      const std::set<std::string> &receive_only = {}) {
    std::string entries;
    for (const auto &member : members)
      entries += "<ls:entry uri=\"" + member + "\"><gi:mcvideo-mcvideo-id uri=\"" + member + "\"/>" +
                 (receive_only.contains(member) ? "<gi:on-network-recvonly/>" : "") + "</ls:entry>";
    serve("/xcap-root/org.openmobilealliance.groups/global/byGroupID/" + xcap_segment(id),
          "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ls:group xmlns:ls=\"urn:oma:xml:poc:list-service\" "
          "xmlns:oxe=\"urn:oma:xml:xdm:extensions\" xmlns:gi=\"urn:3gpp:ns:mcpttGroupInfo:1.0\"><ls:list-service uri=\"" +
              id + "\"><ls:list>" + entries +
              "</ls:list><oxe:supported-services><oxe:service enabler=\"urn:urn-7:3gpp-service.ims.icsi.mcvideo\"/>"
              "</oxe:supported-services><gi:protect-media>false</gi:protect-media>"
              "<gi:protect-floor-control-signalling>false</gi:protect-floor-control-signalling>"
              "</ls:list-service></ls:group>");
  }

private:
  void run() {
    while (!stop_) {
      const int connection = accept(listener_, nullptr, nullptr);
      if (connection < 0) continue;
      SSL *ssl = SSL_new(context_);
      SSL_set_fd(ssl, connection);
      if (SSL_accept(ssl) == 1) {
        std::string request;
        char buffer[4096];
        int read = 0;
        while (request.find("\r\n\r\n") == std::string::npos && (read = SSL_read(ssl, buffer, sizeof buffer)) > 0)
          request.append(buffer, static_cast<std::size_t>(read));
        const auto first = request.find(' '), second = request.find(' ', first + 1);
        const auto target = first == std::string::npos ? std::string{} : request.substr(first + 1, second - first - 1);
        std::string answer;
        {
          const std::lock_guard lock(mutex_);
          const auto found = documents_.find(target);
          const std::string body = found == documents_.end() ? std::string{} : found->second;
          answer = std::string(found == documents_.end() ? "HTTP/1.1 404 Not Found" : "HTTP/1.1 200 OK") +
                   "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
        }
        SSL_write(ssl, answer.data(), static_cast<int>(answer.size()));
        SSL_shutdown(ssl);
      }
      SSL_free(ssl);
      close(connection);
    }
  }

  std::filesystem::path dir_;
  SSL_CTX *context_ = nullptr;
  int listener_ = -1, port_ = 0;
  std::atomic<bool> stop_ = false;
  std::thread thread_;
  std::mutex mutex_;
  std::map<std::string, std::string> documents_;
};

Services *services = nullptr;
unsigned instances = 0;

//------------------------------------------------------------------------------
// A combined MCVideo server (controlling and participating functions) of the test site, not started.
std::unique_ptr<McvideoServer> make_server() {
  const auto dir = services->dir() / ("server-" + std::to_string(++instances));
  std::filesystem::create_directories(dir);
  Json cfg = {{"sip",
               {{"listen", "127.0.0.1"},
                {"advertise", "127.0.0.1"},
                {"port", 5999},
                {"identity", "sip:mcvideo@mcx.test"},
                {"core_uri", "sip:127.0.0.1:5998;transport=tcp"},
                {"username", ""},
                {"password", ""}}},
              {"tls", {{"ca_file", services->ca()}}},
              {"control_fifo", (dir / "control").string()},
              {"status_file", (dir / "status.json").string()},
              {"trusted_core", "127.0.0.1"},
              {"media",
               {{"bind", "127.0.0.1"}, {"advertise", "127.0.0.1"}, {"rtp_port", 24000}, {"floor_port", 25000}, {"mode", 0}}},
              {"common",
               {{"idms", services->base()},
                {"gms", services->base()},
                {"cms", services->base()},
                {"client_id", "server"},
                {"secret", "secret"}}},
              {"service", "mcvideo"},
              {"mcvideo", {{"service_uri", "sip:mcvideo@mcx.test"}, {"adhoc_call", {{"max_participants", 2}}}}}};
  auto server = std::make_unique<McvideoServer>(cfg, true);
  // The server's HTTPS client with the local CA's CRL in place of the distribution point's.
  server->http_ = HttpClient(services->ca(), {}, {}, HttpTrust::configured, services->crl());
  // The service configuration document (TS 24.484 clause 9.4) as read: the Resource-Priority values and TNG2 of an
  // ad hoc group call (<emergency-call>/<group-time-limit>).
  server->service_config_ = {{"call_settings", {{"group_emergency_ms", 120000}}},
                             {"resource_priority",
                              {{"normal", "mcpttp.5"}, {"emergency", "mcpttp.15"}, {"imminent", "mcpttp.12"}}}};
  return server;
}

//------------------------------------------------------------------------------
// A service authorised user served by the server (the binding of TS 24.281 clause 7.3.3 step 5) a)).
McServer::User &serve_user(McvideoServer &server, const std::string &id, const std::string &sip,
                           const std::set<std::string> &groups = {}) {
  McServer::User user;
  user.id = id;
  user.client = "client-" + id.substr(4, id.find('.') - 4);
  user.sip = sip;
  user.expires = std::time(nullptr) + 3600;
  user.groups = groups;
  return server.users_[sip] = user;
}

//------------------------------------------------------------------------------
// A request from a served user through the SIP core: asserted identity and From.
SipMessage request_from(const std::string &sip, const std::string &method = "INVITE") {
  SipMessage message;
  message.method = method;
  message.request_uri = "sip:mcvideo@mcx.test";
  message.from_uri = sip;
  message.source_address = "127.0.0.1";
  message.headers = {{"P-Asserted-Identity", "<" + sip + ">"}};
  return message;
}

//------------------------------------------------------------------------------
// An emergency alert location (TS 24.281 clause 6.2.9 with TS 24.379 annex F.3).
EmergencyLocation somewhere() {
  EmergencyLocation location;
  location.latitude = 100;
  location.longitude = 200;
  return location;
}

//------------------------------------------------------------------------------
// The application/vnd.3gpp.mcvideo-info+xml of a service settings PUBLISH (TS 24.281 clause 7.2.3).
std::string settings_info(const std::string &id, const std::string &client) {
  return "<?xml version=\"1.0\"?><mcvideoinfo xmlns=\"urn:3gpp:ns:mcvideoInfo:1.0\"><mcvideo-Params>"
         "<mcvideo-request-uri type=\"Normal\"><mcvideoURI>" + id + "</mcvideoURI></mcvideo-request-uri>"
         "<mcvideo-client-id type=\"Normal\"><mcvideoString>" + client + "</mcvideoString></mcvideo-client-id>"
         "</mcvideo-Params></mcvideoinfo>";
}

//------------------------------------------------------------------------------
// The application/poc-settings+xml of a client (RFC 4354 with TS 24.379 clause 7.4.1.2.2).
std::string poc_settings(const std::string &client, const std::string &answer_mode, std::optional<unsigned> index) {
  return "<?xml version=\"1.0\"?><poc-settings xmlns=\"urn:oma:params:xml:ns:poc:poc-settings\"><entity id=\"" + client +
         "\"><am-settings><answer-mode>" + answer_mode + "</answer-mode></am-settings>" +
         (index ? "<selected-user-profile-index xmlns=\"urn:3gpp:mcsSettings:1.0\"><user-profile-index>" +
                      std::to_string(*index) + "</user-profile-index></selected-user-profile-index>"
                : std::string{}) +
         "</entity></poc-settings>";
}

//------------------------------------------------------------------------------
// A SIP PUBLISH for the client's service settings (TS 24.281 clause 7.3.4).
SipMessage settings_publish(const McServer::User &user, const std::string &info, const std::string &settings) {
  auto message = request_from(user.sip, "PUBLISH");
  message.headers.push_back({"Event", "poc-settings"});
  message.headers.push_back({"Expires", "600"});
  message.headers.push_back({"SIP-If-Match", user.auth_etag});
  message.parts = {{mcvideo_service.info_mime, info}, {"application/poc-settings+xml", settings}};
  return message;
}
} // namespace

//------------------------------------------------------------------------------
// The calling user of a request reaching the participating (or combined) MCVideo function: the MCVideo ID bound to the
// public user identity the SIP core asserts, while its service authorisation lasts; any other request is refused
// (McServer::authenticated).
// TS 24.281 10.2.2.3.1.1 p1 3), TS 24.281 10.2.2.3.1.3 p2 3), TS 24.281 11.2.2.1 p1 2), TS 24.281 12.1A.2.1 p1 2),
// TS 24.281 12.1A.2.5 p1 2), TS 24.281 15.3.1.1 p1 2), TS 24.281 22.3.2.1.1 p2 2), TS 24.281 22.3.5.1.1 p1 2):
// "shall determine the MCVideo ID of the calling user from public user identity in the P-Asserted-Identity header
// field" (and authorise the user); at the controlling function of the combined server the same binding:
// TS 24.281 9.2.1.4.5.1 p1 5), TS 24.281 22.4.4.1.1 p1 5).
void CallingUserFromAssertedIdentity() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  auto &expired = serve_user(*server, bob, bob_sip);
  expired.expires = std::time(nullptr) - 1;
  check(server->authenticated(request_from(alice_sip)).id == alice, "calling user from P-Asserted-Identity");
  for (const auto *method : {"MESSAGE", "INVITE"}) {
    // An identity this server binds to no MCVideo ID, or whose authorisation has ended: not authorised.
    bool refused = false;
    try {
      (void)server->authenticated(request_from(carol_sip, method));
    } catch (const std::exception &) {
      refused = true;
    }
    check(refused, "an unbound identity accepted");
    refused = false;
    try {
      (void)server->authenticated(request_from(bob_sip, method));
    } catch (const std::exception &) {
      refused = true;
    }
    check(refused, "an expired binding accepted");
  }
  // The identity must be the one asserted, and the request must come from the SIP core.
  auto spoofed = request_from(alice_sip);
  spoofed.headers = {{"P-Asserted-Identity", "<" + carol_sip + ">"}};
  bool refused = false;
  try {
    (void)server->authenticated(spoofed);
  } catch (const std::exception &) {
    refused = true;
  }
  check(refused, "From and P-Asserted-Identity differ");
  auto outside = request_from(alice_sip);
  outside.source_address = "192.0.2.7";
  refused = false;
  try {
    (void)server->authenticated(outside);
  } catch (const std::exception &) {
    refused = true;
  }
  check(refused, "a request not from the SIP core");
}

//------------------------------------------------------------------------------
// The terminating participating function finds the called user's binding by the MCVideo ID of <mcvideo-request-uri>:
// the public user identity its requests go to (McServer::by_id, the binding of clause 7.3.3 step 5) a)).
// TS 24.281 10.2.2.3.2 p2 4), TS 24.281 11.2.2.2 p2 2), TS 24.281 11.2.2.3 p1 2), TS 24.281 12.1A.2.2 p2 2),
// TS 24.281 12.1A.2.3 p1 2), TS 24.281 12.1A.2.6 p1 2), TS 24.281 15.3.2.1 p1 3), TS 24.281 22.3.2.1.2 p2 4): "shall
// use the MCVideo ID present in the <mcvideo-request-uri> element [...] to retrieve the binding between the MCVideo ID
// and public user identity".
void BindingOfTheCalledUser() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  const auto *found = server->by_id(bob);
  check(found && found->sip == bob_sip && found->id == bob, "binding of the called MCVideo ID");
  check(server->by_id(carol) == nullptr, "an MCVideo ID without binding");
}

//------------------------------------------------------------------------------
// TS 24.281 clause 7.3.3 (McServer::bind_authorized_user and cache_service_settings): the binding of a successful
// service authorisation and the settings of its PUBLISH.
// TS 24.281 7.3.3 p3 5)a): "shall bind the MCVideo ID and the MCVideo Client ID to the IMS public user identity"; the
// same binding for the service authorisation of a third-party REGISTER, TS 24.281 7.3.2 p2 4).
// TS 24.281 7.3.3 p3 8): "shall cache the received MCVideo service settings until the MCVideo service settings
// expiration timer expires".
// TS 24.281 7.3.3 p3 11): the user profile is downloaded with the <selected-user-profile-index> of the settings;
// TS 24.281 7.3.3 p3 12): without one, the CMS's pre-selected profile (no index asked for).
void ServiceAuthorisationBinding() {
  auto server = make_server();
  McpttInfo info;
  info.client_id = "client-alice";
  SipResponse response;
  response.status_code = 200;
  server->bind_authorized_user({{"mcvideo_id", alice}, {"exp", std::time(nullptr) + 600}}, info, alice_sip,
                               server->users_.end(), "", false, std::nullopt, "", "", response);
  const auto found = server->users_.find(alice_sip);
  check(found != server->users_.end() && found->second.id == alice && found->second.client == "client-alice" &&
            found->second.sip == alice_sip && found->second.expires > std::time(nullptr),
        "binding of MCVideo ID, client ID and public user identity");
  check(server->by_id(alice) == &found->second, "the binding found by MCVideo ID");
  auto &user = found->second;
  // The settings of the PUBLISH, cached until they expire.
  auto publish = request_from(alice_sip, "PUBLISH");
  publish.parts = {{"application/poc-settings+xml", poc_settings("client-alice", "automatic", 2)}};
  check(server->cache_service_settings(user, publish, 60), "settings cached");
  check(user.settings && user.settings->answer_mode == "Auto" && user.settings->profile_index == 2u,
        "the cached settings");
  check(cached_answer_mode(user, std::time(nullptr)) == "Auto", "the cached Answer-Mode Indication applies");
  check(cached_answer_mode(user, user.settings->expires + 1).empty(), "the settings expire");
  // The user profile asked for with the selected index; served under that query only.
  services->user_profile(alice, {{"private_call", {{"allow", true}}}}, "&profile_index=2");
  check(server->user_profile(alice).at("private_call").at("allow") == true, "user profile of the selected index");
  // Without a selected index the CMS's pre-selected profile is asked for (no index in the query).
  publish.parts = {{"application/poc-settings+xml", poc_settings("client-alice", "manual", std::nullopt)}};
  check(server->cache_service_settings(user, publish, 60) && !user.settings->profile_index, "settings without index");
  services->user_profile(alice, {{"private_call", {{"allow", false}}}});
  check(server->user_profile(alice).at("private_call").at("allow") == false, "pre-selected user profile");
}

//------------------------------------------------------------------------------
// TS 24.281 clause 7.3.4 (McServer::service_settings_publish): a SIP PUBLISH for the service settings only.
// TS 24.281 7.3.4 p2 1): "shall identify the IMS public user identity from the P-Asserted-Identity header field";
// TS 24.281 7.3.4 p2 2): the procedures of clause 7.3.1A (content left protected, without a key, is refused);
// TS 24.281 7.3.4 p2 4): "shall verify that a binding between the IMS public user identity [...] and the MCVideo ID in
// the <mcvideo-request-uri> element [...] exists"; TS 24.281 7.3.4 p2 5): only a binding whose validity has not
// expired is used, with the profile of the authorisation;
// TS 24.281 7.3.4 p2 8): "shall cache the received MCVideo service settings until the MCVideo service settings
// expiration timer expires"; TS 24.281 7.3.4 p2 11) and TS 24.281 7.3.4 p2 12): the <selected-user-profile-index>
// names the user profile asked of the CMS, and without one the CMS's pre-selected profile is used.
// TS 24.281 7.3.1A p6 4)a) and TS 24.281 7.3.1A p6 4)b): content not protected: the MCVideo ID of <mcvideo-request-uri>
// and the client ID of <mcvideo-client-id> as received.
void ServiceSettingsPublish() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip);
  user.auth_etag = "etag-1";
  SipResponse response;
  response.status_code = 200;
  server->service_settings_publish(
      settings_publish(user, settings_info(alice, user.client), poc_settings(user.client, "automatic", 3)), response);
  check(response.status_code == 200 && user.settings && user.settings->answer_mode == "Auto" &&
            user.settings->profile_index == 3u && user.settings->expires > std::time(nullptr) &&
            user.settings->expires <= std::time(nullptr) + 600,
        "settings cached for the publication's lifetime");
  check(active_profile_query(&user, std::time(nullptr)) == "&profile_index=3", "the selected profile asked for");
  check(user.auth_etag != "etag-1", "a new entity tag");
  // Another MCVideo ID, another client ID, an ended binding: no binding, 404.
  for (const auto &[id, client] : std::vector<std::pair<std::string, std::string>>{{bob, user.client}, {alice, "x"}}) {
    SipResponse refused;
    refused.status_code = 200;
    server->service_settings_publish(settings_publish(user, settings_info(id, client), poc_settings(client, "manual", 1)),
                                     refused);
    check(refused.status_code == 404, "a PUBLISH naming no binding of the asserted identity");
  }
  user.expires = std::time(nullptr) - 1;
  SipResponse ended;
  ended.status_code = 200;
  server->service_settings_publish(
      settings_publish(user, settings_info(alice, user.client), poc_settings(user.client, "manual", 1)), ended);
  check(ended.status_code == 404 && user.settings->answer_mode == "Auto", "a binding whose validity has expired");
  user.expires = std::time(nullptr) + 600;
  // Another asserted identity than the From: refused.
  auto spoofed = settings_publish(user, settings_info(alice, user.client), poc_settings(user.client, "manual", 1));
  spoofed.headers[0] = {"P-Asserted-Identity", "<" + bob_sip + ">"};
  SipResponse forbidden;
  forbidden.status_code = 200;
  server->service_settings_publish(spoofed, forbidden);
  check(forbidden.status_code == 403, "the identity is the asserted one");
  // Content still protected (no key held for it): 403 with warning 140 (clause 6.6.2.4.2).
  xmlsec::Key key{{}, 77, alice};
  key.xpk.fill(9);
  const auto sealed = xmlsec::encrypt(settings_info(alice, user.client), key, xmlsec::signalling_profile("mcvideo"));
  SipResponse unopened;
  unopened.status_code = 200;
  server->service_settings_publish(settings_publish(user, sealed, poc_settings(user.client, "manual", 1)), unopened);
  check(unopened.status_code == 403 && unopened.headers.size() == 1 && unopened.headers[0].name == "Warning",
        "protected content without a key");
  // Without a selected index: the pre-selected profile.
  SipResponse plain;
  plain.status_code = 200;
  server->service_settings_publish(
      settings_publish(user, settings_info(alice, user.client), poc_settings(user.client, "manual", std::nullopt)),
      plain);
  check(plain.status_code == 200 && active_profile_query(&user, std::time(nullptr)).empty(),
        "no index: the CMS's pre-selected profile");
}

//------------------------------------------------------------------------------
// TS 24.281 clause 7.3.1A for the XML bodies of a client's request, with the client's CSK as XPK (clause 6.6.2.2;
// McServer::protect_incoming and verify_parts).
// TS 24.281 7.3.1A p3 1), TS 24.281 7.3.1A p3 2), TS 24.281 7.3.1A p3 3): whether the XML bodies are integrity
// protected, their signatures verified with the CSK; a body changed after signing fails and nothing goes on.
// TS 24.281 7.3.1A p6 1), TS 24.281 7.3.1A p6 2)a)i), TS 24.281 7.3.1A p6 2)a)ii), TS 24.281 7.3.1A p6 2)b): the
// encrypted <mcvideo-request-uri> and <mcvideo-client-id> are decrypted with the CSK, and the MCVideo ID and client ID
// read from the decrypted values; TS 24.281 7.3.1A p6 2)c): a decryption that fails (no CSK with that XPK-ID) is not
// successful. The same for the <mcvideo-access-token> and <mcvideo-client-id> of a service authorisation:
// TS 24.281 7.3.1A p5 1), TS 24.281 7.3.1A p5 2)a)i), TS 24.281 7.3.1A p5 2)a)ii), TS 24.281 7.3.1A p5 2)b),
// TS 24.281 7.3.1A p5 2)c); not protected, the client ID as received: TS 24.281 7.3.1A p5 4)b).
void ClientBodyProtection() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip);
  keying::KeyMessage csk;
  csk.key.fill(0x42);
  csk.csb_id = 0x01020304;
  user.csk = csk;
  const xmlsec::Key key{csk.key, csk.csb_id, alice};
  SipTransmission from_core;
  from_core.address = "127.0.0.1";
  from_core.method = "PUBLISH";
  const auto clear = settings_info(alice, user.client);
  const auto sealed = xmlsec::encrypt(clear, key, xmlsec::signalling_profile("mcvideo"));
  check(xmlsec::is_protected(sealed) && sealed.find(alice) == std::string::npos &&
            sealed.find(user.client) == std::string::npos,
        "both elements encrypted");
  const auto opened = server->protect_incoming(from_core, {{mcvideo_service.info_mime, sealed}});
  check(opened.size() == 1 && !xmlsec::is_protected(opened[0].body), "decrypted with the CSK");
  SipMessage message;
  message.parts = opened;
  const auto info = message_info(message, mcvideo_service);
  check(info.request_uri == alice && info.client_id == user.client, "MCVideo ID and client ID from the decrypted values");
  // The access token and the client ID of a service authorisation (clause 7.3.1A's second case), both encrypted.
  McpttInfo authorisation;
  authorisation.access_token = "header.claims.signature";
  authorisation.client_id = user.client;
  const auto token_sealed = xmlsec::encrypt(service_info_xml(authorisation, mcvideo_service), key,
                                            xmlsec::signalling_profile("mcvideo"));
  check(token_sealed.find("header.claims.signature") == std::string::npos &&
            token_sealed.find(user.client) == std::string::npos,
        "access token and client ID encrypted");
  SipMessage token_message;
  token_message.parts = server->protect_incoming(from_core, {{mcvideo_service.info_mime, token_sealed}});
  const auto token_info = message_info(token_message, mcvideo_service);
  check(token_info.access_token == "header.claims.signature" && token_info.client_id == user.client,
        "access token and client ID from the decrypted values");
  // Not protected: the values as received.
  SipMessage plain_message;
  plain_message.parts = server->protect_incoming(from_core, {{mcvideo_service.info_mime,
                                                              service_info_xml(authorisation, mcvideo_service)}});
  check(message_info(plain_message, mcvideo_service).client_id == user.client, "client ID as received");
  // Under an XPK-ID of no CSK: not successful.
  const xmlsec::Key other{csk.key, 99, alice};
  bool failed = false;
  try {
    (void)server->protect_incoming(from_core, {{mcvideo_service.info_mime, xmlsec::encrypt(clear, other,
                                                                                         xmlsec::signalling_profile(
                                                                                             "mcvideo"))}});
  } catch (const std::exception &) {
    failed = true;
  }
  check(failed, "content under an unknown XPK-ID opened");
  // Integrity: signed bodies verify with the CSK and the signatures body goes; a changed body fails.
  const auto signed_parts = server->sign_parts({{mcvideo_service.info_mime, clear}}, key);
  check(signed_parts.size() == 2, "a signatures body added");
  const auto verified = server->verify_parts(signed_parts, key);
  check(verified.size() == 1 && verified[0].body == clear, "integrity verified");
  auto tampered = signed_parts;
  tampered[0].body.replace(tampered[0].body.find("alice"), 5, "carol");
  failed = false;
  try {
    (void)server->verify_parts(tampered, key);
  } catch (const std::exception &) {
    failed = true;
  }
  check(failed, "a body changed after signing verified");
}

//------------------------------------------------------------------------------
// TS 24.281 clause 7.3.5 (McServer::service_log_off): a SIP PUBLISH for poc-settings with Expires 0.
// TS 24.281 7.3.5 p2 1): the IMS public user identity is the asserted one; TS 24.281 7.3.5 p2 3): "shall remove the
// MCVideo service settings"; TS 24.281 7.3.5 p2 4): "shall remove the binding between the MCVideo ID and public user
// identity".
void ServiceLogOff() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip, {group});
  user.auth_etag = "etag-1";
  user.settings = ServiceSettings{"Auto", 1u, false, std::time(nullptr) + 600};
  serve_user(*server, bob, bob_sip);
  auto publish = request_from(alice_sip, "PUBLISH");
  publish.headers.push_back({"Expires", "0"});
  publish.headers.push_back({"SIP-If-Match", "etag-1"});
  SipResponse response;
  response.status_code = 200;
  server->service_log_off(publish, response);
  check(response.status_code == 200, "log-off answered");
  check(!server->users_.contains(alice_sip) && server->by_id(alice) == nullptr,
        "the binding and its settings are removed");
  check(server->users_.contains(bob_sip), "another user's binding stays");
}

//------------------------------------------------------------------------------
// The affiliation status of a user at a group as the MCVideo server determines it (McServer::affiliated): the user's
// entry (its MCVideo ID), the client entry (the client of the binding) and the group entry, while the binding lasts.
// TS 24.281 6.3.6 p1 1., TS 24.281 6.3.6 p1 2., TS 24.281 6.3.6 p1 5.: the group information entry, the user
// information entry in it, and the determination that the user is affiliated.
// TS 24.281 8.2.2.2.11 p2 1), TS 24.281 8.2.2.2.11 p2 2), TS 24.281 8.2.2.2.11 p2 3), TS 24.281 8.2.2.2.11 p2 3)a),
// TS 24.281 8.2.2.2.11 p2 3)c): the user entry, its client entry, the group entry: affiliated when found, not when
// not; TS 24.281 8.2.2.2.11 p2 1)a), TS 24.281 8.2.2.2.11 p2 2)a): no user or client entry: not affiliated.
// TS 24.281 8.2.2.2.2 p1, TS 24.281 8.2.2.2.2 p2 1), TS 24.281 8.2.2.2.2 p2 2), TS 24.281 8.2.2.2.2 p3 1),
// TS 24.281 8.2.2.2.2 p3 2), TS 24.281 8.2.2.2.2 p4 1), TS 24.281 8.2.2.2.2 p4 3): the list of user information entries
// (one per served MCVideo ID), each with its client entry (its client ID) holding the group entries (by group ID),
// which end with the expiration of the binding.
// TS 24.281 8.2.2.2.5 p1 1)a), TS 24.281 8.2.2.2.5 p1 1)b), TS 24.281 8.2.2.2.5 p1 2): the affiliation status
// notified for a served user is that of its user entry (its MCVideo ID), with the list of its client entries
// (McServer::affiliation_status).
void AffiliationDetermination() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip, {group});
  serve_user(*server, bob, bob_sip);
  check(server->affiliated(alice, group), "affiliated: the group entry of the user's client");
  check(!server->affiliated(alice, other_group), "no group entry: not affiliated");
  check(!server->affiliated(bob, group), "another user's entries");
  check(!server->affiliated(carol, group), "no user entry: not affiliated");
  check(server->by_id(alice)->client == user.client, "the client entry of the user entry");
  const auto status = affiliation_status(mcvideo_service, user, "pid-1");
  check(status.user_id == alice && status.client_id == user.client && status.groups == std::vector<std::string>{group},
        "the user's client entry and its group entries");
  user.expires = std::time(nullptr) - 1;
  check(!server->affiliated(alice, group), "entries past their expiration time");
}

//------------------------------------------------------------------------------
// The implicit affiliation of a group call or emergency alert's originator and its cancellation
// (McServer::begin_implicit_affiliation, end_implicit_affiliation).
// TS 24.281 8.2.2.2.14 p2 1)a), TS 24.281 8.2.2.2.14 p2 1)b), TS 24.281 8.2.2.2.14 p2 1)c): the group entry of the
// targeted group, of the client of the request, of the user of the request, is the one removed by the cancellation.
void ImplicitAffiliationCancelled() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip, {other_group});
  serve_user(*server, bob, bob_sip, {group});
  services->group_document(group, {alice, bob});
  McpttInfo info;
  info.request_uri = group;
  info.session_type = "prearranged";
  info.emergency = true;
  const auto implicit = server->begin_implicit_affiliation(*server->by_id(alice), info, false);
  check(implicit == group && server->affiliated(alice, group), "implicit affiliation of the originator");
  // TS 24.281 8.2.2.2.12 p2 7)b)ii): its new group information entry is "affiliating" until the controlling
  // function's answer (clause 8.2.2.2.13).
  check(server->by_id(alice)->entries.at(group).status == AffiliationState::affiliating,
        "the new group information entry is affiliating");
  server->end_implicit_affiliation(alice, group, false);
  check(!server->affiliated(alice, group) && server->affiliated(alice, other_group) && server->affiliated(bob, group),
        "only the entry of that user, client and group is removed");
}

//------------------------------------------------------------------------------
// TS 24.281 7.3.3 p3 13), TS 24.281 7.3.4 p2 13), TS 24.281 8.2.2.2.15 (McServer::configured_affiliation): after its
// service authorisation the user is affiliated to the groups of its profile's <ImplicitAffiliations> of which it is a
// member, up to N2; the groups owned here are "affiliated" at once (TS 24.281 8.2.2.2.7, one server); a second
// run adds nothing (8.2.2.2.15 p2 8)c)). Without <ImplicitAffiliations> nothing changes (8.2.2.2.15 p2 4)).
void ConfiguredAffiliation() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  services->group_document(group, {alice, bob});
  services->group_document(other_group, {bob});
  const std::string third = "sip:video-third@mcx.test";
  services->group_document(third, {alice});
  services->user_profile(alice, {{"implicit_affiliations", {other_group, group, third}}, {"max_affiliations", 1}});
  services->user_profile(bob, Json::object());
  server->configured_affiliation(alice_sip);
  auto *user = server->by_id(alice);
  check(server->affiliated(alice, group) && !server->affiliated(alice, other_group) &&
            !server->affiliated(alice, third),
        "implicit affiliation: the member's groups, reduced to N2 1 in their order");
  check(user->entries.at(group).status == AffiliationState::affiliated && user->entries.at(group).next_publish > 0,
        "the group information entry: affiliated, with its next publishing time");
  server->configured_affiliation(alice_sip);
  check(user->groups == std::set<std::string>{group}, "a second run adds nothing (N2 reached)");
  server->configured_affiliation(bob_sip);
  check(server->by_id(bob)->groups.empty(), "no <ImplicitAffiliations>: no affiliation");
  // A de-affiliation by the client: "deaffiliating", then owned here, gone; the next service settings publication
  // affiliates the user again.
  server->apply_affiliation(*user, {});
  check(user->groups.empty() && user->entries.empty(), "de-affiliated: the entry ends (owned here)");
  server->configured_affiliation(alice_sip);
  check(user->groups == std::set<std::string>{group}, "implicit affiliation again at the next publication");
  // Every configured group already has a live entry: step 8 b adds no new entry.
  services->user_profile(alice, {{"implicit_affiliations", {group}}});
  const auto held = user->entries.at(group);
  user->entries.at(group).expires = held.expires - 1000; // a mark: steps 10 and 11 (apply_affiliation) would reset it
  server->configured_affiliation(alice_sip);
  // TS 24.281 8.2.2.2.15 p2 8)c), TS 24.281 8.2.2.2.15 p2 8)c)i): the candidate list is discarded: the user's groups
  // and entries are those of before.
  check(user->groups == std::set<std::string>{group} && user->entries.size() == 1 &&
            user->entries.at(group).status == AffiliationState::affiliated &&
            user->entries.at(group).next_publish == held.next_publish,
        "no new entry: the candidate list discarded, the entries kept");
  // TS 24.281 8.2.2.2.15 p2 8)c)ii): the remaining steps are skipped: no new expiration time (steps 10 and 11).
  check(user->entries.at(group).expires == held.expires - 1000, "no new entry: the remaining steps skipped");
  services->user_profile(alice, Json::object());
}

//------------------------------------------------------------------------------
// The group's in-progress emergency and imminent peril states and their caches at the controlling MCVideo function
// (McServer::apply_priority) for an authorised request, as each procedure applies them.
//
// Initial INVITE, emergency (call not ongoing: 13), ongoing: 14)): TS 24.281 9.2.1.4.2 p2 13)g)iii)A),
// TS 24.281 9.2.1.4.2 p2 13)g)iii)B), TS 24.281 9.2.1.4.2 p2 13)g)iii)C)I), TS 24.281 9.2.1.4.2 p2 13)g)iii)C)II),
// TS 24.281 9.2.1.4.2 p2 14)f)i), TS 24.281 9.2.1.4.2 p2 14)f)ii), TS 24.281 9.2.1.4.2 p2 14)f)iii)A),
// TS 24.281 9.2.1.4.2 p2 14)f)iii)B); chat group call: TS 24.281 9.2.2.4.1.1 p2 13)b)ii),
// TS 24.281 9.2.2.4.1.1 p2 13)b)iii), TS 24.281 9.2.2.4.1.1 p2 13)c)i), TS 24.281 9.2.2.4.1.1 p2 13)c)ii),
// TS 24.281 9.2.2.4.1.1 p2 13)c)v), TS 24.281 9.2.2.4.1.1 p2 13)c)vi), TS 24.281 9.2.2.4.1.1 p2 13)c)vii).
// re-INVITE, emergency: TS 24.281 9.2.1.4.7 p2 6)i), TS 24.281 9.2.1.4.7 p2 6)ii), TS 24.281 9.2.1.4.7 p2 6)iii)C),
// TS 24.281 9.2.1.4.7 p2 6)iv)A), TS 24.281 9.2.1.4.7 p2 6)iv)B); chat: TS 24.281 9.2.2.4.1.2 p2 4)b)i),
// TS 24.281 9.2.2.4.1.2 p2 4)b)ii), TS 24.281 9.2.2.4.1.2 p2 4)c)i), TS 24.281 9.2.2.4.1.2 p2 4)c)ii),
// TS 24.281 9.2.2.4.1.2 p2 4)c)iii), TS 24.281 9.2.2.4.1.2 p2 4)c)iv), TS 24.281 9.2.2.4.1.2 p2 4)c)vii).
// re-INVITE, emergency cancellation: TS 24.281 9.2.1.4.7 p2 8)a), TS 24.281 9.2.1.4.7 p2 8)b),
// TS 24.281 9.2.1.4.7 p2 8)c)i), TS 24.281 9.2.1.4.7 p2 8)c)ii), TS 24.281 9.2.1.4.7 p2 8)e); chat:
// TS 24.281 9.2.2.4.1.2 p2 6)b), TS 24.281 9.2.2.4.1.2 p2 6)c), TS 24.281 9.2.2.4.1.2 p2 6)d)i),
// TS 24.281 9.2.2.4.1.2 p2 6)d)ii).
void GroupEmergencyState() {
  auto server = make_server();
  const Json profile = {{"priority_policy", {{"emergency_timeout_ms", 90000}}}};
  McpttInfo emergency;
  emergency.emergency = true;
  emergency.alert = true;
  // A group in the in-progress imminent peril state first.
  McpttInfo imminent;
  imminent.imminent_peril = true;
  server->apply_priority(group, bob, imminent, profile);
  check(server->priorities_.at(group).imminent, "imminent peril state");
  const auto before = monotonic_ms();
  server->apply_priority(group, alice, emergency, profile, somewhere());
  auto &state = server->priorities_.at(group);
  check(state.emergency, "the in-progress emergency state of the group is set to true");
  check(state.emergency_users.contains(alice), "the user that initiated the emergency call is cached");
  check(state.alerts.contains(alice) && state.alert_locations.contains(alice), "the emergency alert is cached");
  check(state.emergency_deadline >= before + 90000 && state.emergency_deadline <= monotonic_ms() + 90000,
        "TNG2 started with the group's value");
  check(!state.imminent && state.imminent_users.empty() && !state.imminent_deadline,
        "the in-progress imminent peril state is set to false");
  // A second emergency request while the state is true: that user is cached too, TNG2 is not restarted.
  const auto deadline = state.emergency_deadline;
  McpttInfo second;
  second.emergency = true;
  server->apply_priority(group, bob, second, profile);
  check(state.emergency_users == std::set<std::string>{alice, bob} && state.emergency_deadline == deadline &&
            !state.alerts.contains(bob),
        "an additional emergency user, without alert");
  // TS 24.281 8.2.2.3.2 p2 2): the group's status with the user that last changed it.
  check(state.status_by == bob && server->group_dynamic_data(group).status_changer == bob,
        "the group status kept with the user that last changed it");
  // Cancellation by a user for another's alert (<originated-by>), then by the sender for its own.
  McpttInfo cancel;
  cancel.emergency = false;
  cancel.alert = false;
  cancel.originated_by = alice;
  server->apply_priority(group, carol, cancel, profile);
  check(!state.emergency && state.emergency_users.empty() && state.emergency_deadline == 0,
        "the emergency state is false, the users' cache cleared and TNG2 stopped");
  check(!state.alerts.contains(alice), "the alert of the <originated-by> user cleared");
  server->apply_priority(group, bob, emergency, profile, somewhere());
  McpttInfo own;
  own.emergency = false;
  own.alert = false;
  server->apply_priority(group, bob, own, profile);
  check(!state.emergency && state.alerts.empty(), "the sender's own alert cleared");
}

//------------------------------------------------------------------------------
// The in-progress imminent peril state of the group and its cache (McServer::apply_priority).
// Initial INVITE: TS 24.281 9.2.1.4.2 p2 13)g)iv)A), TS 24.281 9.2.1.4.2 p2 13)g)iv)B), TS 24.281 9.2.1.4.2 p2 14)g)i),
// TS 24.281 9.2.1.4.2 p2 14)g)ii)A); chat: TS 24.281 9.2.2.4.1.1 p2 14)b)ii), TS 24.281 9.2.2.4.1.1 p2 14)c)i),
// TS 24.281 9.2.2.4.1.1 p2 14)c)iv). re-INVITE: TS 24.281 9.2.1.4.8 p3 1)b)i), TS 24.281 9.2.1.4.8 p3 1)c),
// TS 24.281 9.2.1.4.8 p3 3)a), TS 24.281 9.2.1.4.8 p3 3)b); chat: TS 24.281 9.2.2.4.1.3 p2 2)b)ii),
// TS 24.281 9.2.2.4.1.3 p2 2)c)i), TS 24.281 9.2.2.4.1.3 p2 2)c)iv), TS 24.281 9.2.2.4.1.3 p2 4)b),
// TS 24.281 9.2.2.4.1.3 p2 4)c).
void GroupImminentPerilState() {
  auto server = make_server();
  const Json profile = {{"priority_policy", Json::object()}};
  McpttInfo imminent;
  imminent.imminent_peril = true;
  server->apply_priority(group, alice, imminent, profile);
  auto &state = server->priorities_.at(group);
  check(state.imminent && state.imminent_users == std::set<std::string>{alice},
        "imminent peril state true and the user cached");
  server->apply_priority(group, bob, imminent, profile);
  check(state.imminent && state.imminent_users == std::set<std::string>{alice, bob}, "a further imminent peril user");
  McpttInfo cancel;
  cancel.imminent_peril = false;
  server->apply_priority(group, alice, cancel, profile);
  check(!state.imminent && state.imminent_users.empty(),
        "imminent peril state false, no user with an outstanding imminent peril call");
  // Not while the group is in the in-progress emergency state.
  McpttInfo emergency;
  emergency.emergency = true;
  server->apply_priority(other_group, alice, emergency, profile);
  server->apply_priority(other_group, bob, imminent, profile);
  check(!server->priorities_.at(other_group).imminent, "no imminent peril state during an emergency");
}

//------------------------------------------------------------------------------
// Timer TNG1 (acknowledged call setup timer, TS 24.281 clause 6.3.3.3) at the controlling MCVideo function: started for
// a group call with affiliated <on-network-required> members (McServer::start_acknowledged_setup), stopped by
// acknowledged_decision. TS 24.281 9.2.1.4.2 p2 13)g)ii): "if necessary, shall start timer TNG1 [...] according to the
// conditions stated in clause 6.3.3.3"; TS 24.281 9.2.1.4.2 p6 1): stopped once the required members have answered;
// TS 24.281 6.3.3.3 p5 1): stopped on a required member's final 4xx, 5xx or 6xx when the policy abandons the call.
void AcknowledgedCallTimer() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip, {group});
  serve_user(*server, bob, bob_sip, {group});
  serve_user(*server, carol, carol_sip); // not affiliated
  const auto session_with = [&](std::vector<std::string> required) {
    auto session = std::make_shared<McServer::Session>();
    session->group = group;
    session->uri = "sip:mcvideo@mcx.test;session=1";
    session->members = {alice, bob, carol};
    session->policy = {{"required_members", required}, {"acknowledgement_timeout_ms", 5000}};
    auto leg = std::make_shared<McServer::Leg>();
    leg->dialog = "dialog-" + std::to_string(server->legs_.size());
    leg->user = alice;
    leg->awaiting_answer = true;
    leg->session = session;
    server->legs_[leg->dialog] = leg;
    session->dialogs.insert(leg->dialog);
    return session;
  };
  auto session = session_with({bob, carol});
  server->start_acknowledged_setup(session, alice);
  check(session->tng1_deadline > monotonic_ms() && session->tng1_deadline <= monotonic_ms() + 5000 &&
            session->required == std::set<std::string>{bob},
        "TNG1 started for the affiliated required members");
  auto none = session_with({carol});
  server->start_acknowledged_setup(none, alice);
  check(none->tng1_deadline == 0, "no affiliated required member: TNG1 not started");
  // TNG1 is stopped (a decision other than wait) when every required member answered, or on a refusal with the policy
  // to abandon; it runs on while answers are outstanding.
  AcknowledgedSetup setup;
  setup.required_outstanding = 1;
  setup.minimum = 1;
  check(acknowledged_decision(setup) == AcknowledgedDecision::wait, "TNG1 runs on");
  setup.required_outstanding = 0;
  setup.answered = 1;
  check(acknowledged_decision(setup) == AcknowledgedDecision::answer, "all required answered: TNG1 stopped");
  setup.required_refused = 1;
  setup.abandon = true;
  check(acknowledged_decision(setup) == AcknowledgedDecision::forward_refusal, "a refusal, policy abandon: stopped");
}

//------------------------------------------------------------------------------
// TS 24.281 9.2.1.4.2 p2 9): "shall determine if an MCVideo group call for the group identity is already ongoing by
// determining if an MCVideo session identity has already been allocated for the group call and the MCVideo session is
// active" (group_session_releasing: a session all of whose dialogs this server is ending is no longer active).
void GroupCallOngoing() {
  check(!group_session_releasing({"a", "b"}, {"a"}), "an active session");
  check(group_session_releasing({"a", "b"}, {"a", "b"}), "a session being released");
  check(!group_session_releasing({}, {}), "a session without dialogs");
}

//------------------------------------------------------------------------------
// TS 24.281 6.3.5.2 p3 4)b)i), TS 24.281 6.3.5.2 p3 4)b)ii), TS 24.281 6.3.5.2 p3 4)b)iii): whether a group document is
// for a TGI (<on-network-temporary>), for a group not regrouped, or for a group regrouped (<on-network-regrouped>
// without <on-network-temporary>), as the server reads the document (parse_group_document).
void GroupDocumentKind() {
  const std::string head = "<?xml version=\"1.0\"?><group xmlns=\"urn:oma:xml:poc:list-service\"><list-service uri=\"" +
                           group + "\"><list></list>";
  const std::string gi = " xmlns=\"urn:3gpp:ns:mcpttGroupInfo:1.0\"";
  const std::string constituents =
      "<constituent-MCPTT-group-IDs" + gi + "><constituent-MCPTT-group-ID" + gi + ">sip:a@mcx.test" +
      "</constituent-MCPTT-group-ID></constituent-MCPTT-group-IDs>";
  const auto temporary = parse_group_document(head + "<on-network-temporary" + gi + ">" + constituents +
                                              "</on-network-temporary></list-service></group>");
  check(temporary.contains("temporary_constituents") && !temporary.contains("regrouped_by"), "a TGI");
  const auto plain = parse_group_document(head + "</list-service></group>");
  check(!plain.contains("temporary_constituents") && !plain.contains("regrouped_by"), "a group not regrouped");
  const auto regrouped = parse_group_document(head + "<on-network-regrouped" + gi +
                                              " temporary-MCPTT-group-ID=\"sip:tgi@mcx.test\" "
                                              "temporary-MCPTT-group-requestor=\"" + alice + "\">" + constituents +
                                              "</on-network-regrouped></list-service></group>");
  check(!regrouped.contains("temporary_constituents") && regrouped.contains("regrouped_by") &&
            regrouped["regrouped_by"]["temporary_group_id"] == "sip:tgi@mcx.test",
        "a group regrouped");
}

//------------------------------------------------------------------------------
// The ambient viewing call at the controlling MCVideo function (McServer::make_ambient_session): what it caches.
// TS 24.281 15.4.2 p2 6)a), TS 24.281 15.4.2 p2 6)b): remote-init: the caller is the viewing user, the called user the
// viewed-to user, the type "remote-init"; TS 24.281 15.4.2 p2 7)a), TS 24.281 15.4.2 p2 7)b): local-init: the caller
// is the viewed-to user, the type "local-init". TS 24.281 15.4.2 p1 6): an MCVideo session identity is allocated for
// the call.
void AmbientViewingCache() {
  auto server = make_server();
  auto &caller = serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  SipMessage message = request_from(alice_sip);
  MediaDescription media;
  media.control = MediaControl::transmission;
  media.video = VideoMedia{};
  message.remote_media = media;
  const PrivateCallRequest request{alice, bob, "", ""};
  const auto remote = server->make_ambient_session(message, caller, "remote-init", request, Json::object());
  check(remote->ambient == "remote-init" && remote->listening == alice && remote->listened_to == bob,
        "remote-init: viewing user, viewed-to user and type cached");
  const auto local = server->make_ambient_session(message, caller, "local-init", request, Json::object());
  check(local->ambient == "local-init" && local->listening == bob && local->listened_to == alice,
        "local-init: viewing user, viewed-to user and type cached");
  check(!remote->uri.empty() && remote->uri != local->uri &&
            remote->uri.starts_with(server->session_service_ + ";"),
        "a session identity of its own");
}

//------------------------------------------------------------------------------
// The new ad hoc group call at the controlling MCVideo function (McServer::adhoc_priority, adhoc_resolve_invitees,
// make_adhoc_session).
// TS 24.281 22.4.2.2 p2 6): the number of invited participants is checked against the maximum (here 2): more are
// refused with 403 and warning 189. TS 24.281 22.4.2.2 p2 9a): the Resource-Priority of the INVITE is checked: one the
// call's state does not authorise is refused. TS 24.281 22.4.2.2 p2 10): the ad hoc group is created with a group
// identity of its own. TS 24.281 22.4.2.2 p2 14A)i), TS 24.281 22.4.2.2 p2 14A)ii)A), TS 24.281 22.4.2.2 p2 14A)ii)B):
// emergency: the initiator cached, the in-progress emergency state true, TNG2 started with the <group-time-limit> of
// the service configuration; TS 24.281 22.4.2.2 p2 14B)i), TS 24.281 22.4.2.2 p2 14B)ii): imminent peril: the
// initiator cached, the in-progress imminent peril state true.
void AdhocGroupCall() {
  auto server = make_server();
  auto &caller = serve_user(*server, alice, alice_sip);
  const Json adhoc_policy = {{"emergency", true}, {"imminent", true}};
  // Number of invitees.
  {
    SipResponse response;
    std::vector<std::string> invitees{bob, carol, "sip:dave.mcvideo@mcx.test"};
    std::map<std::string, std::string> via;
    const auto refused = server->adhoc_resolve_invitees(caller, {}, false, server->adhoc_call_policy(), response,
                                                        invitees, via);
    check(refused && refused->status_code == 403 && refused->headers.size() == 1 &&
              refused->headers[0].value.find("\"189 ") != std::string::npos,
          "too many participants refused with warning 189");
    invitees = {bob, carol};
    check(!server->adhoc_resolve_invitees(caller, {}, false, server->adhoc_call_policy(), response, invitees, via),
          "within the maximum");
  }
  // Emergency.
  McpttInfo info;
  info.adhoc_emergency = true;
  auto message = request_from(alice_sip);
  message.headers.push_back({"Resource-Priority", "mcpttp.15"});
  SipResponse response;
  McServer::PriorityState priority;
  check(!server->adhoc_priority(message, caller, info, adhoc_policy, response, priority), "emergency admitted");
  check(priority.emergency && priority.emergency_users == std::set<std::string>{alice},
        "the initiator of the emergency ad hoc group call cached, the state true");
  const auto before = monotonic_ms();
  const auto session = server->make_adhoc_session(caller, info, false, false, priority, {bob}, {});
  check(session->priority.emergency_deadline >= before + 120000 &&
            session->priority.emergency_deadline <= monotonic_ms() + 120000,
        "TNG2 with the service configuration's group time limit");
  check(session->adhoc && session->group.starts_with("sip:adhoc-") && session->group.ends_with("@mcx.test") &&
            session->members == std::vector<std::string>{alice, bob},
        "the ad hoc group and its identity");
  const auto another = server->make_adhoc_session(caller, {}, false, false, {}, {bob}, {});
  check(another->group != session->group, "each ad hoc group its own identity");
  // Imminent peril.
  McpttInfo peril;
  peril.imminent_peril = true;
  auto plain = request_from(alice_sip);
  McServer::PriorityState imminent;
  check(!server->adhoc_priority(plain, caller, peril, adhoc_policy, response, imminent), "imminent peril admitted");
  check(imminent.imminent && imminent.imminent_users == std::set<std::string>{alice} && !imminent.emergency,
        "the initiator cached, the imminent peril state true");
  // A Resource-Priority the state does not authorise.
  McServer::PriorityState normal;
  SipResponse refused;
  const auto rejected = server->adhoc_priority(message, caller, McpttInfo{}, adhoc_policy, refused, normal);
  check(rejected && rejected->status_code == 403, "Resource-Priority not authorised by the call state");
  // TS 24.281 22.4.2.1.1 p2 8): the location-info body of the initiator's INVITE kept for the invitees' INVITEs
  // (McServer::keep_adhoc_location), without a profile condition for an initiator served here (TS 24.281 22.3.2.1.1 p2
  // 17), no implicit request); none kept from an INVITE without one.
  const std::string location_mime = "application/vnd.3gpp.mcvideo-location-info+xml";
  const std::string report = "<?xml version=\"1.0\"?><location-info xmlns=\"urn:3gpp:ns:mcpttLI:1.0\"><Report "
                             "ReportType=\"Emergency\"><CurrentLocation/></Report></location-info>";
  McpttInfo adhoc;
  adhoc.session_type = "adhoc";
  auto located = request_from(alice_sip);
  located.parts = {{"application/sdp", "v=0"}, {"application/vnd.3gpp.mcvideo-info+xml", "<mcvideoinfo/>"},
                   {location_mime, report}};
  server->keep_adhoc_location(*session, located, caller, adhoc);
  check(session->initiator_location && session->initiator_location->content_type == location_mime &&
            session->initiator_location->body == report,
        "the initiator's location-info body kept");
  located.parts.pop_back();
  server->keep_adhoc_location(*session, located, caller, adhoc);
  check(!session->initiator_location, "no location-info body, none kept");
}

//------------------------------------------------------------------------------
// Captures what the server reports (event(), one JSON line per event on standard output) while it lives, and returns
// the events of a kind.
class Events {
public:
  Events() : saved_(std::cout.rdbuf(captured_.rdbuf())) {}
  ~Events() { std::cout.rdbuf(saved_); }
  std::vector<Json> of(const std::string &kind) const {
    std::vector<Json> out;
    std::istringstream lines(captured_.str());
    for (std::string line; std::getline(lines, line);) {
      const auto event = Json::parse(line, nullptr, false);
      if (!event.is_discarded() && event.value("event", std::string{}) == kind) out.push_back(event);
    }
    return out;
  }

private:
  std::ostringstream captured_;
  std::streambuf *saved_;
};

//------------------------------------------------------------------------------
// The legs of an ad hoc group call (make_adhoc_session) of alice with bob and carol at the controlling function, kept
// off the SIP engine: each leg is bound to a pre-established session the server does not have, so that its answer
// (answer_leg) goes nowhere and its BYE (bye, pre_session_end_call) only reports the dialog disconnected (state).
struct AdhocLegs {
  std::shared_ptr<McServer::Session> session;
  std::shared_ptr<McServer::Leg> origin, bob, carol;
};
AdhocLegs adhoc_call(McvideoServer &server, McServer::User &caller) {
  AdhocLegs call;
  call.session = server.make_adhoc_session(caller, {}, false, false, {}, {bob, carol}, {});
  server.sessions_[call.session->group] = call.session;
  const auto leg = [&](const std::string &user) {
    auto made = std::make_shared<McServer::Leg>();
    made->user = user;
    static unsigned next = 0;
    made->dialog = "adhoc-" + std::to_string(++next) + "-" + user.substr(4, user.find('.') - 4);
    made->pre_session = "unbound";
    made->session = call.session;
    server.add_leg(made);
    return made;
  };
  call.origin = leg(alice);
  call.origin->origin = true;
  call.origin->awaiting_answer = true;
  call.origin->answer.status_code = 200;
  call.bob = leg(bob);
  call.carol = leg(carol);
  call.session->invited = {bob, carol};
  return call;
}

//------------------------------------------------------------------------------
// Runs the server's scheduled tasks until none is left (those they schedule included).
void run_tasks(McvideoServer &server) {
  for (int round = 0; round < 20 && !server.pending_.empty(); ++round) server.pending_.run();
  check(server.pending_.empty(), "the scheduled tasks settle");
}

//------------------------------------------------------------------------------
// The controlling MCVideo function of an ad hoc group call: its counter of the SIP 200 (OK) responses of the invited
// members, and timer TNG3 (group call timer). The counter is not a variable of its own: complete_setup counts, each time
// it runs, the invited members' legs made active by their SIP 200 (OK) (leg_confirmed) with the originator ("accepted",
// reported in call_admitted); an ad hoc group call has no minimum number to start (adhoc_call_policy:
// minimum_participants 2, the originator and one member), so the first 200 (OK) admits the call. TNG3 is not a timer
// object either: supervise_call_timers, run by the tick for each call in sessions_, releases the call once
// maximum_duration_ms (<max-duration-of-call>) has passed since normal_since.
void AdhocCounterAndGroupCallTimer() {
  auto server = make_server();
  auto &caller = serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  serve_user(*server, carol, carol_sip);
  {
    auto call = adhoc_call(*server, caller);
    Events events;
    // TS 24.281 22.4.2.2 p2 9): the local counter of the SIP 200 (OK) responses received from invited members is
    // maintained for the new ad hoc group session and starts at zero: no member has answered, so the originator is
    // not answered yet.
    server->complete_setup(call.session);
    check(call.origin->awaiting_answer && events.of("call_admitted").empty(), "no 200 (OK) counted at the start");
    // TS 24.281 22.4.2.1.1 p4 2): bob's SIP 200 (OK) increments the counter by 1: with the originator, 2 accepted,
    // and the call is admitted (no minimum number to start).
    server->leg_confirmed(call.bob, call.session);
    server->pending_ = {};
    server->complete_setup(call.session);
    const auto admitted = events.of("call_admitted");
    check(!call.origin->awaiting_answer && admitted.size() == 1 && admitted[0].value("accepted", 0) == 2,
          "one 200 (OK) counted");
  }
  {
    // The counter counts every member's 200 (OK) (here with a minimum of the originator and two members, set for the
    // test only, so that the count shows before the call is admitted).
    auto call = adhoc_call(*server, caller);
    call.session->policy["minimum_participants"] = 3;
    Events events;
    server->leg_confirmed(call.bob, call.session);
    server->pending_ = {};
    server->complete_setup(call.session);
    check(call.origin->awaiting_answer && events.of("call_admitted").empty(), "one 200 (OK) of the two needed");
    // TS 24.281 22.4.2.1.1 p4 2): carol's SIP 200 (OK) increments it again: 3 accepted.
    server->leg_confirmed(call.carol, call.session);
    server->pending_ = {};
    server->complete_setup(call.session);
    const auto admitted = events.of("call_admitted");
    check(!call.origin->awaiting_answer && admitted.size() == 1 && admitted[0].value("accepted", 0) == 3,
          "two 200 (OK) counted");
  }
  {
    // TNG3 running: on its expiry the call is released (BYE to each participant).
    auto call = adhoc_call(*server, caller);
    call.session->policy["maximum_duration_ms"] = 1000;
    for (const auto &leg : {call.origin, call.bob, call.carol}) server->leg_confirmed(leg, call.session);
    server->pending_ = {};
    call.origin->awaiting_answer = false;
    check(call.session->established, "the call established");
    const auto now = monotonic_ms();
    call.session->normal_since = call.session->last_media = now;
    server->supervise_call_timers(call.session->group, call.session, now + 999);
    check(server->ended_here_.empty(), "TNG3 running: nothing released before its expiry");
    // TS 24.281 22.4.2.2 p2 13) (its third sentence, "on expiry of timer TNG3, shall release the MCVideo session"):
    // the BYE to every participant at the expiry.
    server->supervise_call_timers(call.session->group, call.session, now + 1000);
    check(server->ended_here_ ==
              std::set<std::string>{call.origin->dialog, call.bob->dialog, call.carol->dialog},
          "TNG3 expired: every participant released");
    run_tasks(*server);
    check(!server->sessions_.contains(call.session->group) && call.session->dialogs.empty(), "the call released");
  }
  {
    // TS 24.281 22.4.2.2 p2 13) (its third sentence, "When the last MCVideo client leaves the MCVideo session, shall
    // stop timer TNG3"): the participants leave one after the other (their own BYE, the dialog ending with 200);
    // with one left the server releases it (TS 24.281 6.3.8.1 item 2), and once the last has left the call is no
    // longer in sessions_, the only calls the tick supervises (McServer::tick, supervise_session): TNG3 is stopped
    // with an expiry still ahead, and no BYE comes from it afterwards.
    auto call = adhoc_call(*server, caller);
    call.session->policy["maximum_duration_ms"] = 60000;
    for (const auto &leg : {call.origin, call.bob, call.carol}) server->leg_confirmed(leg, call.session);
    server->pending_ = {};
    call.origin->awaiting_answer = false;
    server->state(call.carol->dialog, SipCallState::disconnected, 200);
    run_tasks(*server);
    check(server->sessions_.contains(call.session->group) && call.session->dialogs.size() == 2,
          "two participants left: the call and TNG3 go on");
    server->state(call.bob->dialog, SipCallState::disconnected, 200);
    run_tasks(*server);
    check(!server->sessions_.contains(call.session->group) && call.session->dialogs.empty() &&
              !server->legs_.contains(call.origin->dialog),
          "the last participant gone: the call is no longer supervised, TNG3 stopped");
    check(server->ended_here_.empty(), "no BYE pending");
  }
}

//------------------------------------------------------------------------------
// Regroups (TS 24.281 clause 21) as the MCVideo server keeps them (McServer::regroup_store, regroup_from_function,
// regroup_affiliated, affiliated).
// Controlling function of a group regroup: TS 24.281 21.2.3.1 p1 6)b), TS 24.281 21.2.3.1 p1 6)c),
// TS 24.281 21.2.3.1 p1 6)d): the constituent groups, the regroup identity and the preconfigured group stored.
// Participating function, group regroup: TS 24.281 21.2.2.4 p1 4)a), TS 24.281 21.2.2.4 p1 4)b),
// TS 24.281 21.2.2.4 p1 4)c): the regroup identity, the preconfigured group and the users stored until the regroup is
// removed; TS 24.281 21.2.2.4 p1 3)h): the users (affiliated to its constituent groups) are affiliated with the
// regroup; TS 24.281 21.2.2.5 p1 3)h): de-affiliated once it is removed.
// User regroup: TS 24.281 21.3.2.4 p1 4)a), TS 24.281 21.3.2.4 p1 4)b), TS 24.281 21.3.2.4 p1 4)c),
// TS 24.281 21.3.2.4 p1 3)h).
void RegroupStored() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip, {group});
  serve_user(*server, bob, bob_sip);
  Regroup regroup;
  regroup.action = "create";
  regroup.regroup_uri = "sip:regroup-1@mcx.test";
  regroup.preconfigured_group = "sip:preconfigured@mcx.test";
  regroup.groups = {group};
  regroup.users = {alice};
  auto &stored = server->regroup_store(regroup, alice, true, {}, {});
  check(stored.groups == std::vector<std::string>{group} && stored.preconfigured == "sip:preconfigured@mcx.test" &&
            server->regroups_.contains("sip:regroup-1@mcx.test") && server->is_regrouped(group),
        "group regroup stored at the controlling function");
  check(stored.users == std::vector<std::string>{alice}, "the users of the regroup stored");
  check(server->regroup_affiliated(*server->by_id(alice), "sip:regroup-1@mcx.test") &&
            !server->regroup_affiliated(*server->by_id(bob), "sip:regroup-1@mcx.test"),
        "affiliated with the regroup through its constituent group");
  // User regroup from the controlling function of another server (this server the terminating participating function).
  server->peers_["controller"] = {};
  Regroup users;
  users.action = "create";
  users.regroup_uri = "sip:regroup-2@mcx.test";
  users.preconfigured_group = "sip:preconfigured@mcx.test";
  users.users = {alice, bob};
  auto response = server->regroup_from_function("controller", regroup_xml(users, mcvideo_service), {});
  check(response.status_code == 200, "user regroup accepted");
  const auto &user_regroup = server->regroups_.at("sip:regroup-2@mcx.test");
  check(user_regroup.preconfigured == "sip:preconfigured@mcx.test" &&
            user_regroup.users == std::vector<std::string>{alice, bob},
        "regroup identity, preconfigured group and users stored");
  check(server->affiliated(alice, "sip:regroup-2@mcx.test") && server->affiliated(bob, "sip:regroup-2@mcx.test"),
        "each user affiliated with the regroup");
  users.action = "remove";
  users.users.clear();
  response = server->regroup_from_function("controller", regroup_xml(users, mcvideo_service), {});
  check(response.status_code == 200 && !server->regroups_.contains("sip:regroup-2@mcx.test") &&
            !server->affiliated(alice, "sip:regroup-2@mcx.test"),
        "de-affiliated from the removed regroup");
}

//------------------------------------------------------------------------------
// Regroups across servers and the implicit affiliation's owner check.
// TS 24.281 21.2.2.2 p2 1) and 21.3.2.2 p2 1): after a 480 the originating participating function selects a different
// controlling function: the preconfigured group's own first, then the configured "regroup_controllers" (configured
// peers only, no repeats).
// TS 24.281 21.2.2.4 p1 3)h) and 4): a creation notice at this participating function's PSI naming in
// <users-for-regroup> a user it serves is taken as such (not as a creation request to a non-controlling function):
// stored, the user affiliated with the regroup; one naming no user served here is not.
// TS 24.281 8.2.2.3.8 p2 5): no implicit affiliation to a group another function controls (no group information
// entry here), as for a non-member (p2 4)).
void RegroupAcrossServers() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip);
  server->peers_["ctl"] = {};
  server->peers_["ctl2"] = {};
  server->cfg_["mcvideo"]["regroup_controllers"] = {"ctl2", "ctl", "unknown"};
  check(server->regroup_controllers("ctl") == std::vector<std::string>{"ctl", "ctl2"},
        "the preconfigured group's controller first, then the configured ones");
  Regroup notice;
  notice.action = "create";
  notice.regroup_uri = "sip:regroup-x@mcx.test";
  notice.preconfigured_group = "sip:preconfigured@mcx.test";
  notice.groups = {other_group};
  notice.users = {alice};
  const auto body = regroup_xml(notice, mcvideo_service);
  // The SIP engine is not started here: the copy to the user cannot go out, which comes after the storing.
  bool taken = false;
  try {
    taken = server->regroup_participating_notice("ctl", body, notice, {});
  } catch (const std::exception &) {
    taken = true;
  }
  check(taken, "a notice for a served user");
  check(server->regroups_.contains("sip:regroup-x@mcx.test") &&
            server->regroups_.at("sip:regroup-x@mcx.test").affiliated.contains(alice),
        "the regroup stored, the user affiliated with it");
  notice.regroup_uri = "sip:regroup-y@mcx.test";
  notice.users = {carol};
  check(!server->regroup_participating_notice("ctl", regroup_xml(notice, mcvideo_service), notice, {}),
        "no user served here: not a notice");
  notice.users.clear();
  check(!server->regroup_participating_notice("ctl", regroup_xml(notice, mcvideo_service), notice, {}),
        "no <users-for-regroup>: a creation request to the non-controlling function");
  const Json profile = {{"members", {alice}}};
  SipResponse response;
  {
    McServer::ImplicitAffiliation guard;
    server->cfg_["mcvideo"]["group_controllers"] = {{group, "ctl"}};
    check(!server->implicitly_affiliate(user, group, profile, response, guard) && !user.groups.contains(group),
          "a group controlled by another function: not affiliated");
  }
}

//------------------------------------------------------------------------------
// Functional alias activations at the MCVideo server (the combined server serves the users and owns the aliases:
// McServer::functional_aliases_, AliasRegistry).
// Owning server: TS 24.281 20.2.2.3.2 p1, TS 24.281 20.2.2.3.2 p2 1), TS 24.281 20.2.2.3.2 p2 2),
// TS 24.281 20.2.2.3.2 p3 1): a list of functional alias entries, one per alias ID, each with its list of user entries
// by MCVideo ID; TS 24.281 20.2.2.3.5 p1 1)a), TS 24.281 20.2.2.3.5 p1 1)b), TS 24.281 20.2.2.3.5 p1 2)a),
// TS 24.281 20.2.2.3.5 p1 2)b): the entry of the served alias, and in it the entry of the handled user.
// Serving server: TS 24.281 20.2.2.2.2 p1, TS 24.281 20.2.2.2.2 p2 1), TS 24.281 20.2.2.2.2 p2 2),
// TS 24.281 20.2.2.2.2 p3 1): one entry per served MCVideo ID with its functional alias entries by alias ID;
// TS 24.281 20.2.2.2.3 p2 10)a), TS 24.281 20.2.2.2.3 p2 10)b), TS 24.281 20.2.2.2.3 p2 11): the user's entry, and a
// copy of its list as the served list, changed and committed only when every alias passes.
// TS 24.281 10.2.2.4.2 p3 7a)a): the users that have activated a called functional alias (functional_alias_users).
void FunctionalAliasEntries() {
  auto server = make_server();
  const Json definition = {{"mcvideo_users", {alice, bob}}, {"max_simultaneous_activations", 2}};
  const AliasAdmissionRules rules{Service::mcvideo, false, true, false, [] { return false; }};
  auto change = server->functional_aliases_.change();
  check(change.next == server->functional_aliases_.activations(), "a copy of the served list");
  check(AliasRegistry::admit(change, "sip:fa-1@mcx.test", alice, definition, rules) == AliasAdmission::Admitted &&
            AliasRegistry::admit(change, "sip:fa-2@mcx.test", alice, definition, rules) == AliasAdmission::Admitted,
        "activations admitted");
  check(!server->functional_alias_active("sip:fa-1@mcx.test", alice), "the copy is not the served list");
  server->functional_aliases_.commit(std::move(change));
  auto more = server->functional_aliases_.change();
  check(AliasRegistry::admit(more, "sip:fa-1@mcx.test", bob, definition, rules) == AliasAdmission::Admitted &&
            AliasRegistry::admit(more, "sip:fa-1@mcx.test", carol, definition, rules) == AliasAdmission::NotListed,
        "one user admitted, one refused");
  server->functional_aliases_.commit(std::move(more));
  check(server->functional_alias_users("sip:fa-1@mcx.test") == std::vector<std::string>{alice, bob} &&
            server->functional_alias_users("sip:fa-2@mcx.test") == std::vector<std::string>{alice},
        "the user entries of each alias entry");
  check(server->functional_alias_active("sip:fa-1@mcx.test", bob) &&
            !server->functional_alias_active("sip:fa-2@mcx.test", bob),
        "the entry of the handled user in the served alias's entry");
  std::set<std::string> of_alice;
  for (const auto &[alias, ids] : server->functional_aliases_.activations())
    if (std::find(ids.begin(), ids.end(), alice) != ids.end()) of_alice.insert(alias);
  check(of_alice == std::set<std::string>{"sip:fa-1@mcx.test", "sip:fa-2@mcx.test"},
        "the functional alias entries of the user's entry");
  check(server->functional_alias_users("sip:fa-3@mcx.test").empty(), "an alias nobody activated");
}

//------------------------------------------------------------------------------
// The participating function of a call controlled elsewhere (McServer::relay_packets, F-S3): the controlling
// function's transmission control message that comes before its SIP 200 (OK) (an early Transmission Granted of an
// implicit request) is kept and forwarded to the client once the answer gives the controlling function's address.
// TS 24.581 6.4.2 p1 2.: "shall forward the transmission control messages ... immediately" (here: as soon as the relay
// knows both sides; before, they were dropped).
void EarlyTransmissionControlRelayed() {
  auto server = make_server();
  McServer::Relay relay;
  relay.user = alice;
  relay.floor = std::make_unique<UdpSocket>("127.0.0.1", 0);
  UdpSocket client("127.0.0.1", 0), peer("127.0.0.1", 0);
  MediaDescription client_media;
  client_media.control = MediaControl::transmission;
  client_media.floor_address = "127.0.0.1";
  client_media.floor_port = client.port();
  relay.client_remote = client_media;
  const auto granted = transmission::encode({transmission::Type::Granted, false, 0x1234, {}});
  peer.send(granted, "127.0.0.1", relay.floor->port());
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  server->relay_packets(relay, McServer::RelayStream::floor);
  check(relay.early_floor.size() == 1 && !client.receive(), "kept while the controlling function's answer is awaited");
  MediaDescription peer_media = client_media;
  peer_media.floor_port = peer.port();
  relay.peer_remote = peer_media;
  server->relay_packets(relay, McServer::RelayStream::floor);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  const auto forwarded = client.receive();
  check(relay.early_floor.empty() && forwarded && forwarded->bytes == granted,
        "forwarded to the client once the answer names the controlling function");
  // An ended relay keeps nothing.
  relay.ended = true;
  relay.peer_remote.reset();
  peer.send(granted, "127.0.0.1", relay.floor->port());
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  server->relay_packets(relay, McServer::RelayStream::floor);
  check(relay.early_floor.empty(), "nothing kept for an ended relay");
}

//------------------------------------------------------------------------------
// The implicit Transmission Request granted by the 200 (OK) (McvideoServer::grant_implicit_in_answer, local policy
// mcvideo.implicit_grant_in_answer). TS 24.581 6.3.4.2.2 p2 3.b.: with "mc_granted" negotiated the general state
// machine enters 'G: Transmit Taken' at once, the answer has "mc_granted" with the SSRCs of the grant (clauses 14.3.4,
// 14.3.7, 14.3.8); not without the policy, nor while another participant transmits.
void ImplicitGrantInAnswer() {
  for (const bool configured : {false, true}) {
    auto server = make_server();
    server->cfg_["mcvideo"]["implicit_grant_in_answer"] = configured;
    auto session = std::make_shared<McServer::Session>();
    session->group = group;
    session->members = {alice, bob};
    session->arbitrator = server->make_media_control(session->members, server->floor_options());
    auto leg = std::make_shared<McServer::Leg>();
    leg->dialog = "leg-a";
    leg->user = alice;
    leg->session = session;
    leg->implicit_floor = true;
    MediaDescription offer;
    offer.control = MediaControl::transmission;
    offer.video = VideoMedia{};
    offer.granted = true;
    leg->remote = offer;
    leg->local = offer;
    server->legs_[leg->dialog] = leg;
    SipResponse response;
    response.local_media = offer;
    response.local_media->granted = false;
    server->grant_implicit_in_answer(leg, session, response);
    if (!configured) {
      check(!response.local_media->granted && !session->arbitrator->owner() && leg->implicit_floor,
            "not granted in the answer without the local policy");
      continue;
    }
    check(response.local_media->granted && session->arbitrator->owner() == alice && leg->granted_by_answer &&
              !leg->implicit_floor,
          "granted in the answer: 'G: Transmit Taken'");
    check(response.local_media->granted_video_ssrc && response.local_media->granted_video_ssrc == leg->video_ssrc &&
              response.local_media->granted_audio_ssrc == leg->audio_ssrc,
          "the answer's mc_audio_ssrc and mc_video_ssrc are the grant's");
    // Bob's implicit request while Alice transmits: not granted in the answer.
    auto other = std::make_shared<McServer::Leg>();
    other->dialog = "leg-b";
    other->user = bob;
    other->session = session;
    other->implicit_floor = true;
    other->remote = offer;
    other->local = offer;
    server->legs_[other->dialog] = other;
    SipResponse second;
    second.local_media = offer;
    second.local_media->granted = false;
    server->grant_implicit_in_answer(other, session, second);
    check(!second.local_media->granted && session->arbitrator->owner() == alice, "no grant while another transmits");
  }
}

//------------------------------------------------------------------------------
// The media distribution stopped at a call release (McServer::eligible with receiving, McServer::releasing_here):
// TS 24.581 6.3.4.6.2 p2 1., TS 24.581 6.3.6.5.2 p2 1. (TS 24.380 6.3.4.6.2 p2 1. for MCPTT): the media distributor
// stops sending RTP media to a participant once the controlling function decides to end its leg with a BYE, before
// the BYE is sent, until the leg is disconnected; the leg still counts as a participant for the rest.
void MediaStoppedAtRelease() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  auto session = std::make_shared<McServer::Session>();
  session->group = group;
  session->private_call = true;
  session->policy = Json::object();
  session->members = {alice, bob};
  session->arbitrator = server->make_media_control(session->members, server->floor_options());
  server->sessions_[group] = session;
  auto leg = std::make_shared<McServer::Leg>();
  leg->dialog = "leg-b";
  leg->user = bob;
  leg->session = session;
  leg->active = true;
  MediaDescription media;
  media.control = MediaControl::transmission;
  media.video = VideoMedia{};
  leg->remote = media;
  leg->local = media;
  server->legs_[leg->dialog] = leg;
  check(server->eligible(*leg, true) && !server->releasing_here(*leg), "an active participant receives the media");
  // The BYE itself cannot go out (the SIP engine is not started): the leg is 'Releasing' before it is sent.
  try {
    server->bye(leg->dialog);
  } catch (const std::exception &) {
  }
  check(server->releasing_here(*leg) && !server->eligible(*leg, true), "no media once its BYE is decided");
  check(server->eligible(*leg), "still a participant of the call until it is disconnected");
  server->ended_here_.erase(leg->dialog);
  check(server->eligible(*leg, true), "the dialog's disconnection ends the release");
}

//------------------------------------------------------------------------------
// The receive-only participants of the transmission control server (McvideoServer::receive_only, whose requests
// transmission_packet and initial_service_state reject with cause #5), with the group document as the server reads
// it (parse_group_document: the MCVideo part's priority_policy.receive_only_users).
// TS 24.581 6.3.4.3.3 p1 1.b., TS 24.581 6.3.4.4.7A p1 1.b., TS 24.581 6.3.5.4.4 p3 1.a.ii.: a member whose <entry>
// has <on-network-recvonly> (TS 24.481) is receive only; the others are not.
// TS 24.581 6.3.5.4.4 p2 1.: in a broadcast group call every participant but the initiator is receive only.
void ReceiveOnlyParticipants() {
  auto server = make_server();
  services->group_document(group, {alice, bob, carol}, {bob});
  const auto document = server->group_profile(group);
  check(document.at("priority_policy").at("receive_only_users") == Json::array({bob}),
        "the MCVideo ID of the <on-network-recvonly> entry is receive only");
  auto session = std::make_shared<McServer::Session>();
  session->group = group;
  session->initiator = alice;
  McServer::Leg a, b, c;
  a.user = alice;
  b.user = bob;
  c.user = carol;
  check(!server->receive_only(a, *session) && server->receive_only(b, *session) && !server->receive_only(c, *session),
        "only the <on-network-recvonly> member is receive only");
  session->broadcast = true;
  check(!server->receive_only(a, *session) && server->receive_only(c, *session),
        "in a broadcast group call only the initiator transmits");
}

//------------------------------------------------------------------------------
// The group document of the call's group retrieved from the GMS and the stored information of a regroup
// (McServer::group_profile): TS 24.281 9.2.1.4.2 p2 5)a), TS 24.281 9.2.2.4.1.1 p2 4): the group document(s) for the
// group identity of the Request-URI retrieved from the group management server. For a regroup based on a preconfigured
// group, the stored information of the group identity is used (9.2.1.4.2 step 6) a), not cited: the dashboard reads
// that citation as step 6a) too).
void GroupDocumentRetrieved() {
  auto server = make_server();
  services->group_document(group, {alice, bob});
  const auto document = server->group_profile(group);
  check(document.at("members") == Json::array({alice, bob}), "the group document from the GMS");
  services->group_document("sip:preconfigured@mcx.test", {carol});
  Regroup regroup;
  regroup.action = "create";
  regroup.regroup_uri = "sip:regroup-9@mcx.test";
  regroup.preconfigured_group = "sip:preconfigured@mcx.test";
  regroup.users = {alice, bob};
  server->regroup_store(regroup, alice, true, {}, {});
  const auto stored = server->group_profile("sip:regroup-9@mcx.test");
  check(stored.at("id") == "sip:regroup-9@mcx.test" && stored.at("members") == Json::array({alice, bob}),
        "the stored information of the regroup's group identity");
}

//------------------------------------------------------------------------------
// The emergency alert of a group (TS 24.281 clause 11.2.3) at the MCVideo server: implicit affiliation of the sender
// and the alert cache (McServer::begin_implicit_affiliation with an alert, apply_priority).
// TS 24.281 11.2.3.1 p1 4)b)i)I): whether the user is eligible to be implicitly affiliated (a member of the group);
// TS 24.281 11.2.3.1 p1 4)b)i)III): eligible, the implicit affiliation performed;
// TS 24.281 11.2.3.1 p1 4)b)iii)A): the user that initiated the emergency alert cached;
// TS 24.281 11.2.3.2 p1 2)a): a cancellation with <originated-by> clears the cache of that user's alert.
void GroupEmergencyAlert() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  serve_user(*server, carol, carol_sip);
  services->group_document(group, {alice, bob});
  McpttInfo info;
  info.request_uri = group;
  info.alert = true;
  check(server->begin_implicit_affiliation(*server->by_id(alice), info, true) == group &&
            server->affiliated(alice, group),
        "an eligible sender implicitly affiliated");
  check(server->begin_implicit_affiliation(*server->by_id(carol), info, true).empty() &&
            !server->affiliated(carol, group),
        "a user not eligible is not affiliated");
  McpttInfo alert;
  alert.emergency = true;
  alert.alert = true;
  server->apply_priority(group, alice, alert, Json::object(), somewhere());
  check(server->priorities_.at(group).alerts.contains(alice), "the emergency alert of the user cached");
  McpttInfo cancel;
  cancel.alert = false;
  cancel.originated_by = alice;
  server->apply_priority(group, bob, cancel, Json::object());
  check(!server->priorities_.at(group).alerts.contains(alice), "the <originated-by> user's alert cleared");
}

//------------------------------------------------------------------------------
// The Resource-Priority of a request at the controlling MCVideo function (McServer::validate_priority): the header is
// checked against the values of the service configuration and the call's state, a value the state does not authorise
// refused with 403. TS 24.281 9.2.1.4.2 p2 13)d), TS 24.281 9.2.1.4.2 p2 14)c) (initial INVITE),
// TS 24.281 9.2.1.4.5.1 p1 9) (INVITE to an ongoing session). In the combined server the participating function's
// check of the same request is this one: TS 24.281 9.2.1.3.6 p2 1), TS 24.281 9.2.2.3.1.4 p2 1).
// TS 24.281 9.2.1.4.2 p2 13)c): an emergency group call request is authorised (clause 6.3.3.1.13.2) before anything
// else is done: refused for a user without the right.
void GroupResourcePriority() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip, {group});
  serve_user(*server, bob, bob_sip, {group});
  services->user_profile(alice, {{"group_call", {{"emergency", true}, {"imminent", true}, {"emergency_cancel", true}}}});
  services->user_profile(bob, {{"group_call", Json::object()}});
  const Json profile = {{"allow_emergency_call", true}, {"allow_imminent_peril", true}, {"priority_policy", Json::object()}};
  const auto attempt = [&](const std::string &sip, std::optional<bool> emergency, const std::string &priority) {
    auto message = request_from(sip);
    message.parts = {{"application/sdp", "v=0\r\n"}};
    if (!priority.empty()) message.headers.push_back({"Resource-Priority", priority});
    McpttInfo info;
    info.request_uri = group;
    info.session_type = "prearranged";
    info.emergency = emergency;
    if (emergency == true) info.alert = false;
    SipResponse response;
    response.status_code = 200;
    std::optional<McpttInfo> correction;
    const bool admitted = server->validate_priority(message, server->users_.at(sip), profile, info, response, correction);
    return std::pair{admitted, response.status_code};
  };
  check(attempt(alice_sip, true, "mcpttp.15").first, "an emergency call with the emergency value");
  check(attempt(alice_sip, std::nullopt, "mcpttp.5").first, "a call with the normal value");
  const auto refused = attempt(alice_sip, std::nullopt, "mcpttp.15");
  check(!refused.first && refused.second == 403, "the emergency value without an emergency: 403");
  const auto unknown = attempt(alice_sip, std::nullopt, "mcpttp.9");
  check(!unknown.first && unknown.second == 403, "a value not configured: 403");
  const auto unauthorised = attempt(bob_sip, true, "mcpttp.15");
  check(!unauthorised.first && unauthorised.second == 403, "an emergency call the user may not make: 403");
}

//------------------------------------------------------------------------------
// The emergency private call at the controlling MCVideo function (McServer::private_call_emergency for the INVITE,
// private_priority_request for a re-INVITE), with the caller's user profile from the CMS.
// TS 24.281 10.2.2.4.2 p3 8)+2a), TS 24.281 10.2.2.4.2 p3 8)+2b): the initiator of the emergency private call cached,
// the in-progress emergency private call state with the target; TS 24.281 10.2.2.4.3 p2 5)a),
// TS 24.281 10.2.2.4.3 p2 5)b): by re-INVITE, the state and the emergency alert to the target cached;
// TS 24.281 10.2.2.4.4 p2 4)a), TS 24.281 10.2.2.4.4 p2 4)b)i), TS 24.281 10.2.2.4.4 p2 4)b)ii): the cancellation
// clears the originator from the cache and the alert of the <originated-by> user, or of the sender without one.
void PrivateCallEmergency() {
  auto server = make_server();
  auto &caller = serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  services->user_profile(alice, {{"private_call",
                                  {{"emergency", true}, {"emergency_any", true}, {"alert", true}, {"alert_any", true},
                                   {"emergency_cancel", true}, {"alert_cancel", true}}}});
  services->user_profile(bob, {{"private_call", {{"emergency_cancel", true}, {"alert_cancel", true}}}});
  const PrivateCallRequest request{alice, bob, "", ""};
  McpttInfo info;
  info.emergency = true;
  std::vector<std::string> invitees{bob};
  SipResponse response;
  McServer::PriorityState state;
  std::optional<McpttInfo> correction;
  check(!server->private_call_emergency(request_from(alice_sip), caller, info, false, request, invitees, response, state,
                                        correction),
        "emergency private call admitted");
  check(state.emergency && state.emergency_users == std::set<std::string>{alice},
        "initiator cached, in-progress emergency private call state");
  // re-INVITE of a call not in that state: the state and the alert.
  McServer::Session session;
  session.initiator = alice;
  session.private_request = request;
  McpttInfo upgrade;
  upgrade.emergency = true;
  SipResponse upgraded;
  McServer::PriorityState next;
  check(!server->private_priority_request(request_from(alice_sip), caller, upgrade, session, upgraded, next, correction),
        "re-INVITE upgrade admitted");
  check(next.emergency && next.emergency_users.contains(alice), "the in-progress emergency private call state cached");
  next.alerts = {alice, bob};
  next.alert_locations = {{alice, somewhere()}, {bob, somewhere()}};
  session.priority = next;
  // Cancellation by bob for alice's alert (<originated-by>), then by alice for her own.
  McpttInfo cancel;
  cancel.emergency = false;
  cancel.alert = false;
  cancel.originated_by = alice;
  McServer::PriorityState after = session.priority;
  SipResponse cancelled;
  check(!server->private_priority_request(request_from(bob_sip), *server->by_id(bob), cancel, session, cancelled, after,
                                          correction),
        "cancellation admitted");
  check(!after.emergency && after.emergency_users.empty() && !after.alerts.contains(alice) && after.alerts.contains(bob),
        "originator cleared, the <originated-by> user's alert cleared");
  McpttInfo own;
  own.emergency = false;
  own.alert = false;
  McServer::PriorityState last = after;
  check(!server->private_priority_request(request_from(bob_sip), *server->by_id(bob), own, session, cancelled, last,
                                          correction) &&
            last.alerts.empty(),
        "without <originated-by>, the sender's alert cleared");
}

//------------------------------------------------------------------------------
// TS 24.281 20.4.2.3.2 p2 6)a), TS 24.281 20.4.2.3.2 p2 6)b): the binding of a functional alias to groups stored for
// the user (<binding-ind> "true"), and removed (<binding-ind> "false") (McServer::alias_binding_message).
void FunctionalAliasBinding() {
  auto server = make_server();
  const auto &user = serve_user(*server, alice, alice_sip);
  services->user_profile(alice, {{"functional_alias_binding", true}});
  const auto request = [&](bool binding, bool accept_contact = true) {
    auto message = request_from(alice_sip, "MESSAGE");
    message.parts = {{"application/resource-lists+xml", resource_list_xml({group, other_group})}};
    if (accept_contact)
      message.headers.push_back(
          {"Accept-Contact", "*;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo\";require;explicit"});
    McpttInfo info;
    info.service["binding-ind"] = binding ? "true" : "false";
    info.service[binding ? "binding-fa-uri" : "unbinding-fa-uri"] = "sip:fa-1@mcx.test";
    return server->alias_binding_message(message, user, info);
  };
  // TS 24.281 20.4.2.3.2 p2 2): without the MCVideo ICSI in Accept-Contact, 403 and nothing bound.
  check(request(true, false).status_code == 403 && !server->alias_bindings_.contains(alice),
        "binding without the MCVideo ICSI in Accept-Contact refused");
  check(request(true).status_code == 200, "binding accepted");
  check(server->alias_bindings_.at(alice).at(group) == "sip:fa-1@mcx.test" &&
            server->alias_bindings_.at(alice).at(other_group) == "sip:fa-1@mcx.test",
        "the binding stored for each group");
  check(request(false).status_code == 200 && !server->alias_bindings_.contains(alice), "the binding removed");
}

//------------------------------------------------------------------------------
// A request from another MCVideo server to this server's PSI with the mcvideo-info naming `target` and `calling`.
SipMessage peer_request_of(McvideoServer &server, const std::string &method, const std::string &target,
                           const std::string &calling, const std::map<std::string, std::string> &service = {}) {
  SipMessage message;
  message.method = method;
  message.request_uri = "sip:mcvideo@mcx.test";
  message.dialog_id = "peer-" + method + "-" + target + "-" + calling;
  message.headers = {{"P-Asserted-Identity", "<sip:mcvideo-other@mcx.test>"}, {"Event", "presence"}};
  McpttInfo info;
  info.request_uri = target;
  info.calling_user = calling;
  info.service = service;
  message.parts = {{mcvideo_service.info_mime, server.service_info_xml_(info)}};
  return message;
}

//------------------------------------------------------------------------------
// TS 24.281 20.2.2.2.4 p2 3), TS 24.281 20.2.2.2.4 p2 4): at the terminating participating function, a functional
// alias status subscription passed on by another server: the originating ID is <mcvideo-calling-user-id>; another
// user's status needs its authorisation (here <allow-query-functional-alias-other-user>), else 403; a target not
// served here (and no server known for it), 404 (McServer::peer_alias_status_subscribe).
// TS 24.281 20.2.2.2.3 p2 3), TS 24.281 20.2.2.2.3 p2 4): a PUBLISH of a served user's functional alias status passed
// on by another server: the originating ID is <mcvideo-calling-user-id>, one other than the served ID refused 403
// (McServer::peer_served_alias_publish).
void PeerFunctionalAliasStatus() {
  auto server = make_server();
  serve_user(*server, bob, bob_sip);
  services->user_profile(alice, {{"functional_alias_query", true}});
  services->user_profile(carol, Json::object());
  const std::map<std::string, std::string> status{{"req-type", "functional-alias-status-determination"}};
  const auto subscribe = [&](const std::string &target, const std::string &calling) {
    auto message = peer_request_of(*server, "SUBSCRIBE", target, calling, status);
    message.headers.push_back({"Expires", "3600"});
    SipResponse response;
    check(server->peer_alias_status_subscribe(message, "mcvideo-other", "presence", response),
          "the subscription taken at the terminating PSI");
    return std::pair{response.status_code, message.dialog_id};
  };
  const auto [own, own_dialog] = subscribe(bob, bob);
  check(own == 200 && server->alias_subscriptions_.at(own_dialog).user == bob &&
            server->alias_subscriptions_.at(own_dialog).subscriber == bob,
        "the served user's own status: 200");
  const auto [other, other_dialog] = subscribe(bob, alice);
  check(other == 200 && server->alias_subscriptions_.at(other_dialog).user == bob &&
            server->alias_subscriptions_.at(other_dialog).subscriber == alice,
        "another user's status with <allow-query-functional-alias-other-user>: 200, the served user's entries");
  check(subscribe(bob, carol).first == 403, "another user's status without the right: 403");
  check(subscribe(carol, alice).first == 404, "a user served nowhere known: 404");
  SipResponse ignored;
  check(!server->peer_alias_status_subscribe(peer_request_of(*server, "SUBSCRIBE", bob, alice), "mcvideo-other",
                                             "presence", ignored),
        "an affiliation status subscription (no <req-type>) left to its procedure");

  const auto publish = [&](const std::string &calling) {
    auto message = peer_request_of(*server, "PUBLISH", bob, calling);
    message.headers.push_back({"Expires", "4294967295"});
    message.parts.push_back(
        {"application/pidf+xml",
         "<?xml version=\"1.0\"?><presence xmlns=\"urn:ietf:params:xml:ns:pidf\" xmlns:fa=\"urn:3gpp:ns:"
         "mcvideoPresInfoFA:1.0\" entity=\"" + bob + "\"><tuple id=\"client-bob\"><status><fa:functionalAlias "
         "functionalAliasID=\"sip:fa-1@mcx.test\"/></status></tuple><fa:p-id-fa>p1</fa:p-id-fa></presence>"});
    SipResponse response;
    const bool taken = server->peer_served_alias_publish(message, "mcvideo-other", response);
    return taken ? response.status_code : 0;
  };
  check(publish(bob) == 200, "the served user's PUBLISH passed on: 200");
  check(publish(alice) == 403, "another originating ID: 403");
  auto owned = peer_request_of(*server, "PUBLISH", "sip:fa-1@mcx.test", bob);
  SipResponse response;
  check(!server->peer_served_alias_publish(owned, "mcvideo-other", response),
        "a per-functional alias PUBLISH to the owning server left to its procedure");
}

//------------------------------------------------------------------------------
// TS 24.281 15.3.2.1 p1 4): the viewed user without a binding between its MCVideo ID and a public user identity: 404
// (McServer::ambient_callee_refusal).
void AmbientViewingUnboundTarget() {
  auto server = make_server();
  const auto &user = serve_user(*server, alice, alice_sip);
  PrivateCallRequest request;
  request.caller = alice;
  request.target = bob;
  SipResponse response;
  const auto refusal = server->ambient_callee_refusal(request_from(alice_sip), user, request, response);
  check(refusal && refusal->status_code == 404, "no binding of the viewed user: 404");
}

//------------------------------------------------------------------------------
// TS 24.281 22.4.2.2 p2 5): ad hoc group call support from the MCVideo service configuration document's
// <allow-adhoc-group-call-support> and <max-no-participants> when it has them; otherwise the server's own
// (McServer::adhoc_service).
// TS 24.281 6.3.3.5.1 p2: TNG3 not started without the maximum duration in the group document (chat group without it,
// a prearranged one whose document leaves it out); with it, its value (McServer::group_call_policy).
void ServiceSettingsFromDocuments() {
  auto server = make_server();
  server->cfg_["mcvideo"]["adhoc_call"]["enabled"] = true;
  check(server->adhoc_service().value("enabled", false) && server->adhoc_service().value("max_participants", 0) == 2,
        "the server's own ad hoc settings without the document's element");
  server->service_config_["adhoc_call"] = {{"enabled", false}, {"max_participants", 5}};
  check(!server->adhoc_service().value("enabled", true) && server->adhoc_service().value("max_participants", 0) == 5,
        "the document's <adhoc-group-call>");
  std::vector<std::string> invitees{bob};
  const auto decision = authorize_adhoc_call(server->adhoc_service(), {{"allow", true}}, alice, invitees, false,
                                             mcvideo_service);
  check(decision.status == 403 && decision.warning.starts_with("186"), "unsupported ad hoc: 403 with warning 186");

  const auto duration = [&](const Json &profile) {
    return server->group_call_policy(profile).value("maximum_duration_ms", 3600000u);
  };
  check(duration({{"type", "chat"}}) == 0, "chat group without a maximum duration: no TNG3");
  check(duration({{"type", "chat"}, {"call_policy", {{"maximum_duration_ms", 9000}}}}) == 9000,
        "chat group with a maximum duration");
  check(duration({{"no_maximum_duration", true}, {"call_policy", {{"max_participants", 3}}}}) == 0,
        "prearranged group whose document has no maximum duration: no TNG3");
  check(duration(Json::object()) == 3600000, "prearranged group with the default element: one hour");
  // The reading of the documents (src/protocol/group_document.cpp).
  const auto read = [](const std::string &elements) {
    return parse_group_document(
        "<?xml version=\"1.0\"?><ls:group xmlns:ls=\"urn:oma:xml:poc:list-service\" xmlns:oxe=\"urn:oma:xml:xdm:"
        "extensions\" xmlns:gi=\"urn:3gpp:ns:mcpttGroupInfo:1.0\"><ls:list-service uri=\"" + group + "\"><ls:list>"
        "<ls:entry uri=\"" + alice + "\"><gi:mcvideo-mcvideo-id uri=\"" + alice + "\"/></ls:entry></ls:list>"
        "<oxe:supported-services><oxe:service enabler=\"urn:urn-7:3gpp-service.ims.icsi.mcvideo\"/>"
        "</oxe:supported-services>" + elements + "</ls:list-service></ls:group>");
  };
  const auto none = read("");
  check(none.value("no_maximum_duration", false) && none.at("mcvideo").value("no_maximum_duration", false),
        "a prearranged group document without the maximum durations");
  const auto video = read("<gi:mcvideo-on-network-maximum-duration>PT60S</gi:mcvideo-on-network-maximum-duration>");
  check(!video.at("mcvideo").contains("no_maximum_duration") &&
            video.at("mcvideo").at("call_policy").at("maximum_duration_ms") == 60000,
        "<mcvideo-on-network-maximum-duration>: TNG3 of the MCVideo calls");
  const auto chat =
      read("<gi:on-network-invite-members>false</gi:on-network-invite-members>");
  check(!chat.contains("no_maximum_duration") && !chat.at("mcvideo").contains("no_maximum_duration"),
        "a chat group: no marker, chat groups have no TNG3 without the element");
}

//------------------------------------------------------------------------------
// TS 24.281 7.3.2 p2 5), TS 24.281 7.3.3 p3 5)c): a Resource-Share "supported" in the message/sip body of the
// third-party REGISTER: the registration of the public user identity the binding is keyed by is recorded with the UE's
// +g.3gpp.registration-token and that resource sharing is supported (McServer::record_core_registration).
void ResourceShareRegistration() {
  auto server = make_server();
  const auto register_with = [&](const std::string &resource_share) {
    SipMessage message;
    message.method = "REGISTER";
    message.headers = {{"Contact", "<sip:ue@192.0.2.1:5060>;+g.3gpp.registration-token=\"7f3a\""}};
    message.parts = {{"message/sip", "REGISTER sip:mcx.test SIP/2.0\r\nCall-ID: reg-1\r\n" + resource_share +
                                         "Content-Length: 0\r\n\r\n"}};
    server->record_core_registration(message, alice_sip);
    return server->core_registrations_.at(alice_sip);
  };
  const auto shared = register_with("Resource-Share: supported\r\n");
  check(shared.resource_sharing && shared.registration_token == "7f3a" && shared.call_id == "reg-1",
        "registration with resource sharing and the UE's registration token");
  check(!register_with("").resource_sharing, "without Resource-Share");
}

//------------------------------------------------------------------------------
//------------------------------------------------------------------------------
// The non-controlling MCVideo function of a constituent group (src/server/non_controlling.cpp) and the controlling
// function towards it, the parts that need no SIP message to be judged.
// TS 24.281 6.3.4.1.2 p3 5): the INVITE to a user served by a peer goes to the PSI of that peer (the terminating
// participating function), the user in <mcvideo-request-uri>; a user served here keeps its public user identity.
// TS 24.281 6.3.4.1.1 p2 2) and p2 4): the offer to a client of the group has every media-level attribute of the
// controlling function's offer, its a=ssrc included.
// TS 24.281 9.2.3.5.3 (NOTIFY steps 1 and 2) with 6.3.4.3 p3 2): the controlling function's NOTIFYs are stored, a
// partial one changing the users it names, a terminated one ending the subscription.
// TS 24.281 9.2.3.4.1 for the SUBSCRIBE of 9.2.3.5.3: accepted from the peer holding the constituent group's leg,
// refused from another.
// TS 24.281 9.2.3.5.1 p1 1)a) with 9.2.3.2 p2 8): a client's conference SUBSCRIBE at the non-controlling function
// names the constituent or the temporary group.
// TS 24.581 6.5.5.4.8 p1 4.: at the split the client permitted to send media is permitted in the new transmission
// control.
void NonControllingFunction() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  server->peers_["south"] = McServer::Peer{"south", {}, "sip:south;lr", "sip:south-psi@mcx.test", true, {}, {}};
  auto &remote = server->peer_served(bob, "south");
  check(server->user_request_uri(remote) == "sip:south-psi@mcx.test" &&
            server->user_request_uri(*server->by_id(alice)) == alice_sip,
        "a user served by a peer is addressed at that peer's PSI");

  // The offer from the received one.
  const std::string temporary = "sip:temp@mcx.test", constituent = "sip:south@mcx.test";
  auto session = std::make_shared<McServer::Session>();
  session->group = constituent;
  session->uri = "sip:mcvideo@mcx.test;mcptt-session=nc";
  auto link = std::make_shared<McServer::Leg>();
  link->dialog = "link";
  link->user = temporary;
  link->function_link = true;
  link->link_peer = "south";
  link->incoming_offer = true;
  link->active = true;
  link->session = session;
  MediaDescription received;
  received.control = MediaControl::transmission;
  received.payload_type = 100;
  received.audio_ssrc = 402445777;
  received.octet_aligned = true;
  received.mode_set = {2, 8};
  received.video = VideoMedia{};
  received.video->payload_type = 102;
  received.video->ssrc = 3344;
  received.video->profile_level_id = "640c1f";
  link->remote = received;
  server->legs_[link->dialog] = link;
  session->dialogs.insert(link->dialog);
  session->nc_link = link->dialog;
  McServer::Leg member;
  member.local.audio_ssrc = 1;
  member.local.video = VideoMedia{};
  member.local.video->ssrc = 2;
  server->offer_from_received(member, *session);
  check(member.local.audio_ssrc == 402445777 && member.local.payload_type == 100 && member.local.octet_aligned &&
            member.local.mode_set == std::vector<std::uint8_t>{2, 8} && member.local.video->ssrc == 3344 &&
            member.local.video->payload_type == 102 && member.local.video->profile_level_id == "640c1f",
        "the media-level attributes of the received offer kept");
  McServer::Leg untouched;
  untouched.local.audio_ssrc = 5;
  link->incoming_offer = false; // the function placed the call itself (TS 24.281 9.2.1.5.5): no received offer
  server->offer_from_received(untouched, *session);
  check(untouched.local.audio_ssrc == 5, "no received offer, the function's own");
  link->incoming_offer = true;

  // The stored conference status.
  server->sessions_[constituent] = session;
  session->nc_conference = "upstream";
  const auto notify = [](const std::string &state, const std::string &users, bool full) {
    SipMessage message;
    message.method = "NOTIFY";
    message.dialog_id = "upstream";
    message.headers = {{"Event", "conference"}, {"Subscription-State", state}};
    message.parts = {{"application/conference-info+xml",
                      "<?xml version=\"1.0\"?><conference-info xmlns=\"urn:ietf:params:xml:ns:conference-info\" "
                      "entity=\"sip:temp@mcx.test\" state=\"" + std::string(full ? "full" : "partial") +
                          "\" version=\"1\"><users>" + users + "</users></conference-info>"}};
    return message;
  };
  const auto user_xml = [](const std::string &id) {
    return "<user entity=\"" + id + "\"><endpoint entity=\"" + id + "\"><status>connected</status></endpoint></user>";
  };
  SipResponse answer;
  check(server->nc_conference_notify(notify("active;expires=3600", user_xml(alice) + user_xml(carol), true), answer) &&
            answer.status_code == 200 && session->nc_conference_users.size() == 2,
        "the controlling function's participants stored");
  answer = {};
  server->nc_conference_notify(notify("active;expires=3600", "<user entity=\"" + carol + "\" state=\"deleted\"/>", false),
                               answer);
  check(session->nc_conference_users.size() == 1 && session->nc_conference_users[0].user_id == alice,
        "a partial notification removes the user it deletes");
  answer = {};
  server->nc_conference_notify(notify("terminated;reason=noresource", "", true), answer);
  check(session->nc_conference.empty() && session->nc_conference_users.empty(), "a terminated subscription ends");
  SipMessage other = notify("active", "", true);
  other.dialog_id = "elsewhere";
  check(!server->nc_conference_notify(other, answer), "a NOTIFY of another dialog is not this subscription's");

  // A client's conference SUBSCRIBE at the non-controlling function: the session identity with the constituent group
  // (TS 24.281 9.2.3.5.1 step 1 a)) or with the temporary group its INVITE named (6.3.4.1.2 step 6 a), the client's
  // "group ID of the group session", 9.2.3.2 step 8); another group, or another session identity, is none.
  session->non_controlling = server->make_non_controlling();
  session->nc_temporary = temporary;
  check(server->conference_session(session->uri, constituent) == session &&
            server->conference_session(session->uri, temporary) == session,
        "the non-controlling function's session found by the constituent or the temporary group");
  check(!server->conference_session(session->uri, "sip:north@mcx.test") &&
            !server->conference_session("sip:mcvideo@mcx.test;mcptt-session=other", temporary),
        "another group or session identity finds no session");
  session->nc_temporary.clear();
  check(!server->conference_session(session->uri, temporary), "a split call is no longer the temporary group's");
  session->non_controlling.reset();

  // The controlling function's side: the SUBSCRIBE of the non-controlling function holding the constituent's leg.
  auto controlled = std::make_shared<McServer::Session>();
  controlled->group = temporary;
  controlled->uri = "sip:mcvideo@mcx.test;mcptt-session=tg";
  auto constituent_leg = std::make_shared<McServer::Leg>();
  constituent_leg->dialog = "constituent";
  constituent_leg->user = constituent;
  constituent_leg->function_link = true;
  constituent_leg->link_peer = "south";
  constituent_leg->session = controlled;
  server->legs_[constituent_leg->dialog] = constituent_leg;
  controlled->dialogs.insert(constituent_leg->dialog);
  server->sessions_[temporary] = controlled;
  McpttInfo upstream;
  upstream.request_uri = temporary;
  upstream.calling_group = constituent;
  SipMessage subscribe;
  subscribe.method = "SUBSCRIBE";
  subscribe.request_uri = controlled->uri;
  subscribe.dialog_id = "nc-sub";
  subscribe.headers = {{"Event", "conference"}, {"Accept", "application/conference-info+xml"}, {"Expires", "4294967295"}};
  subscribe.parts = {{mcvideo_service.info_mime, service_info_xml(upstream, mcvideo_service)}};
  SipResponse accepted;
  check(server->function_conference_subscribe(subscribe, "south", accepted) && accepted.status_code == 200 &&
            accepted.contact_uri == controlled->uri && controlled->subscriptions.contains("nc-sub") &&
            controlled->subscriptions.at("nc-sub").function,
        "the non-controlling function's subscription accepted");
  server->peers_["west"] = McServer::Peer{"west", {}, "sip:west;lr", "sip:west-psi@mcx.test", true, {}, {}};
  subscribe.dialog_id = "west-sub";
  SipResponse refused;
  check(server->function_conference_subscribe(subscribe, "west", refused) && refused.status_code == 403,
        "a peer without the constituent group's leg refused");

  // TS 24.281 9.2.3.4.3 p4 1) to 3): the NOTIFY of the non-controlling function to the controlling function's own
  // subscription (ctl_conference_subscribe) is answered 200 (OK), its participants stored and passed on to the other
  // subscribers, not back to the function that gave them.
  constituent_leg->link_conference = "down";
  server->ctl_conference_["down"] = constituent_leg;
  auto down_notify = notify("active;expires=3600", user_xml(carol), true);
  down_notify.dialog_id = "down";
  answer = {};
  check(server->ctl_conference_notify(down_notify, answer) && answer.status_code == 200 &&
            constituent_leg->link_conference_users.size() == 1 &&
            constituent_leg->link_conference_users[0].user_id == carol,
        "the non-controlling function's participants stored at the controlling function");
  const auto lists = [](const std::vector<ConferenceUser> &users, const std::string &id) {
    return std::any_of(users.begin(), users.end(), [&id](const ConferenceUser &user) { return user.user_id == id; });
  };
  McServer::ConferenceSubscription client_sub;
  client_sub.user = alice;
  check(lists(server->conference_users_for(*controlled, client_sub), carol),
        "a participant's NOTIFY names the non-controlling function's participants");
  check(!lists(server->conference_users_for(*controlled, controlled->subscriptions.at("nc-sub")), carol),
        "the non-controlling function is not told its own participants back");
  down_notify = notify("terminated;reason=noresource", "", true);
  down_notify.dialog_id = "down";
  answer = {};
  check(server->ctl_conference_notify(down_notify, answer) && answer.status_code == 200 &&
            constituent_leg->link_conference.empty() && constituent_leg->link_conference_users.empty() &&
            !server->ctl_conference_.contains("down"),
        "a terminated subscription of the controlling function ends");
  answer = {};
  check(!server->ctl_conference_notify(down_notify, answer), "after it, a NOTIFY in that dialog is not its");

  // TS 24.281 9.2.3.5.1 and 6.3.4.3 p2 5)c): the non-controlling function accepts the controlling function's
  // SUBSCRIBE of clause 9.2.3.4.3 (to its PSI, <mcvideo-request-uri> the constituent group, <mcvideo-calling-group-id>
  // the temporary group) from the peer of its link only; its NOTIFYs give its own participants, not those it stored
  // from the controlling function; in a broadcast group call 480 with warning 105 (p3).
  session->non_controlling = server->make_non_controlling();
  session->nc_temporary = temporary;
  auto ctl_link = std::make_shared<McServer::Leg>();
  ctl_link->dialog = "ctl-link";
  ctl_link->user = temporary;
  ctl_link->function_link = true;
  ctl_link->link_peer = "north";
  ctl_link->session = session;
  server->legs_[ctl_link->dialog] = ctl_link;
  session->dialogs.insert(ctl_link->dialog);
  session->nc_link = ctl_link->dialog;
  const std::string dave = "sip:dave.mcvideo@mcx.test";
  session->nc_conference_users = {{dave, dave, "connected", ""}};
  McpttInfo downstream;
  downstream.request_uri = constituent;
  downstream.calling_group = temporary;
  SipMessage ctl_subscribe;
  ctl_subscribe.method = "SUBSCRIBE";
  ctl_subscribe.request_uri = "sip:mcvideo@mcx.test";
  ctl_subscribe.dialog_id = "ctl-sub";
  ctl_subscribe.headers = {
      {"Event", "conference"}, {"Accept", "application/conference-info+xml"}, {"Expires", "4294967295"}};
  ctl_subscribe.parts = {{mcvideo_service.info_mime, service_info_xml(downstream, mcvideo_service)}};
  refused = {};
  check(server->controlling_conference_subscribe(ctl_subscribe, "west", refused) && refused.status_code == 403,
        "another peer's SUBSCRIBE for the temporary group refused");
  check(!server->function_conference_subscribe(ctl_subscribe, "north", refused),
        "not taken as a non-controlling function's subscription");
  accepted = {};
  check(server->controlling_conference_subscribe(ctl_subscribe, "north", accepted) && accepted.status_code == 200 &&
            accepted.contact_uri == session->uri && session->subscriptions.contains("ctl-sub") &&
            session->subscriptions.at("ctl-sub").function && session->subscriptions.at("ctl-sub").user == temporary,
        "the controlling function's subscription accepted (" + std::to_string(accepted.status_code) + ")");
  check(!lists(server->conference_users_for(*session, session->subscriptions.at("ctl-sub")), dave) &&
            lists(server->conference_users_for(*session, client_sub), dave),
        "the controlling function is not told back the participants it gave");
  session->subscriptions.erase("ctl-sub");
  session->broadcast = true;
  refused = {};
  check(server->controlling_conference_subscribe(ctl_subscribe, "north", refused) && refused.status_code == 480 &&
            !refused.headers.empty() && refused.headers[0].value.find("105") != std::string::npos,
        "a broadcast group call: 480 with warning 105");
  session->broadcast = false;
  session->nc_conference_users.clear();
  session->nc_link.clear();
  session->nc_temporary.clear();
  session->non_controlling.reset();
  session->dialogs.erase(ctl_link->dialog);
  server->legs_.erase(ctl_link->dialog);

  // The split: the permitted client keeps the transmission.
  auto permitted = std::make_shared<McServer::Leg>();
  permitted->dialog = "bob-leg";
  permitted->user = bob;
  permitted->active = true;
  permitted->session = session;
  server->legs_[permitted->dialog] = permitted;
  session->dialogs.insert(permitted->dialog);
  auto watcher = std::make_shared<McServer::Leg>();
  watcher->dialog = "alice-leg";
  watcher->user = alice;
  watcher->active = true;
  watcher->session = session;
  server->legs_[watcher->dialog] = watcher;
  session->dialogs.insert(watcher->dialog);
  session->members = {alice, bob};
  session->arbitrator = server->make_media_control(session->members, server->floor_options());
  server->split_keeps_permission(*session, bob);
  check(session->arbitrator->owner() == bob && permitted->floor_granted, "the permitted client keeps the permission");
  check(server->reception(session).state(watcher->dialog) == ParticipantReception::permitted &&
            server->reception(session).forwards(watcher->dialog, permitted->video_ssrc),
        "the other clients go on receiving it (automatic reception at the non-controlling function)");
}

//------------------------------------------------------------------------------
// The refusals of the non-controlling MCVideo function that no lab client can provoke (the INVITE reaching it is built
// by the controlling function or by the client's participating function, which always offer transmission control
// and name the feature tags), and its fallback when the controlling function refuses its own INVITE.
// TS 24.281 9.2.1.5.2.2 p1 2) and 9.2.1.5.2.3 p1 1): an offer without the MCVideo transmission control: 488.
// TS 24.281 9.2.1.5.2.2 p1 3)a) and b), 9.2.1.5.2.3 p1 2)a) and b): an Accept-Contact without g.3gpp.mcvideo or
// without the MCVideo ICSI: 403 (link_offer_refused, the first step of non_controlling_invite for a new or an ongoing
// call of the group).
// TS 24.281 9.2.1.5.5 p1 3)a) and b): a client's INVITE on the temporary group from the constituent group without the
// feature tags: 403 (temporary_origin_request, group_media_acceptable); p1 2): without transmission control: 488.
// TS 24.281 9.2.1.5.5 p3 2): "upon receipt of other final SIP responses" to its INVITE the function acts as the
// controlling function of the group's call: the group's own transmission control, the client answered without warning
// 148, its members invited (link_gone with the origin pending).
void NonControllingRefusals() {
  auto server = make_server();
  const std::string temporary = "sip:temp@mcx.test", constituent = "sip:south@mcx.test";
  server->peers_["north"] = McServer::Peer{"north", {}, "sip:north;lr", "sip:north-psi@mcx.test", true, {}, {}};
  const std::string video_ac = "*;+g.3gpp.mcvideo;require;explicit",
                    icsi_ac = "*;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo\";require;explicit";
  SipMessage link;
  link.method = "INVITE";
  MediaDescription none;
  none.control = MediaControl::none;
  link.remote_media = none;
  link.headers = {{"Accept-Contact", video_ac}, {"Accept-Contact", icsi_ac}};
  SipResponse refused;
  check(server->link_offer_refused(link, refused) && refused.status_code == 488,
        "an offer without transmission control: 488");
  MediaDescription controlled;
  controlled.control = MediaControl::transmission;
  link.remote_media = controlled;
  refused = {};
  check(!server->link_offer_refused(link, refused), "the offer and both feature tags: taken");
  link.headers = {{"Accept-Contact", icsi_ac}};
  refused = {};
  check(server->link_offer_refused(link, refused) && refused.status_code == 403, "no g.3gpp.mcvideo: 403");
  link.headers = {{"Accept-Contact", video_ac}};
  refused = {};
  check(server->link_offer_refused(link, refused) && refused.status_code == 403, "no MCVideo ICSI: 403");
  // The same for an ongoing call of the group (clause 9.2.1.5.2.3): non_controlling_invite refuses before it looks
  // at the call.
  auto ongoing = std::make_shared<McServer::Session>();
  ongoing->group = constituent;
  server->sessions_[constituent] = ongoing;
  McpttInfo link_info;
  link_info.request_uri = constituent;
  link_info.calling_group = temporary;
  check(server->non_controlling_invite(link, "north", link_info).status_code == 403,
        "an ongoing call of the group: the same refusal");
  link.remote_media = none;
  link.headers = {{"Accept-Contact", video_ac}, {"Accept-Contact", icsi_ac}};
  // TS 24.281 9.2.1.5.2.3 p1 1): the group's call ongoing, an offer whose media parameters are not acceptable (no
  // MCVideo transmission control): 488 (Not Acceptable Here).
  check(server->non_controlling_invite(link, "north", link_info).status_code == 488,
        "an ongoing call of the group: 488 for the media");
  server->sessions_.erase(constituent);

  // A client's call on the temporary group from the constituent group (clause 9.2.1.5.5).
  services->group_document(constituent, {alice, bob});
  auto &user = serve_user(*server, alice, alice_sip, {constituent, temporary});
  server->cfg_["peers"] = {{alice, "127.0.0.1"}};
  server->regrouped_[constituent] = temporary;
  McServer::RegroupState held;
  held.preconfigured = temporary;
  held.groups = {constituent, "sip:north@mcx.test"};
  held.controller = "north";
  held.temporary = true;
  server->regroups_[temporary] = held;
  McpttInfo info;
  info.session_type = "prearranged";
  info.request_uri = temporary;
  info.associated_group = constituent;
  info.client_id = user.client;
  auto call = request_from(alice_sip);
  call.remote_media = parse_sdp("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=MCVideo\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
                                "m=audio 21000 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000/1\r\na=sendrecv\r\n"
                                "m=video 21002 RTP/AVP 97\r\na=rtpmap:97 H264/90000\r\n"
                                "a=fmtp:97 profile-level-id=42e01f;packetization-mode=1\r\na=sendrecv\r\n"
                                "m=application 21004 udp MCVideo\r\na=fmtp:MCVideo mc_transmission_ssrc=3581950179\r\n");
  call.headers.push_back({"Accept-Contact", icsi_ac});
  SipResponse answer;
  check(server->temporary_origin_request(call, user, info, answer) && answer.status_code == 403,
        "a client's call without g.3gpp.mcvideo: 403 (" + std::to_string(answer.status_code) + ")");
  call.headers.back() = {"Accept-Contact", video_ac};
  answer = {};
  check(server->temporary_origin_request(call, user, info, answer) && answer.status_code == 403,
        "a client's call without the MCVideo ICSI: 403 (" + std::to_string(answer.status_code) + ")");
  // TS 24.281 9.2.1.5.5 p1 2): an offer without the MCVideo transmission control: 488.
  call.headers.back() = {"Accept-Contact", icsi_ac};
  call.headers.push_back({"Accept-Contact", video_ac});
  auto plain = *call.remote_media;
  call.remote_media->control = MediaControl::none;
  answer = {};
  check(server->temporary_origin_request(call, user, info, answer) && answer.status_code == 488,
        "a client's call without transmission control: 488 (" + std::to_string(answer.status_code) + ")");
  call.remote_media = plain;

  // The controlling function refuses the function's own INVITE.
  auto session = std::make_shared<McServer::Session>();
  session->group = constituent;
  session->uri = "sip:mcvideo@mcx.test;mcptt-session=origin";
  session->initiator = alice;
  session->members = {alice, bob};
  session->arbitrator = server->make_media_control(session->members, server->floor_options());
  const auto *relaying = session->arbitrator.get();
  session->non_controlling = server->make_non_controlling();
  session->nc_temporary = temporary;
  session->nc_originated = session->nc_origin_pending = true;
  auto origin = std::make_shared<McServer::Leg>();
  origin->dialog = "origin";
  origin->user = alice;
  origin->session = session;
  origin->awaiting_answer = true;
  origin->answer.status_code = 200;
  origin->answer.headers = {{"Warning", "399 mcx.test \"148 group is regrouped\""}};
  auto up = std::make_shared<McServer::Leg>();
  up->dialog = "up";
  up->user = temporary;
  up->function_link = true;
  up->link_peer = "north";
  up->session = session;
  for (const auto &leg : {origin, up}) {
    server->legs_[leg->dialog] = leg;
    session->dialogs.insert(leg->dialog);
  }
  session->nc_link = up->dialog;
  server->sessions_[constituent] = session;
  server->pending_ = {};
  server->link_gone(up, session);
  check(!session->non_controlling && session->arbitrator && session->arbitrator.get() != relaying &&
            session->nc_temporary.empty() && !server->legs_.contains("up"),
        "acting as the controlling function of the group's call: its own transmission control, no link");
  check(origin->awaiting_answer && std::none_of(origin->answer.headers.begin(), origin->answer.headers.end(),
                                                [](const SipHeader &h) { return h.name == "Warning"; }),
        "the client is answered as an originator, without warning 148");
  check(!server->pending_.empty() && server->sessions_.contains(constituent),
        "the members are invited (fanout scheduled), the call goes on");
}

//------------------------------------------------------------------------------
// TS 24.481 clause 6.3.13.3.2.2 and RFC 6665 section 4.1.2: a new GKTP subscription of a user to a group does not end
// the user's earlier ones (RFC 6665 section 4.1.3 has no reason that fits: "timeout" is for one not refreshed,
// "noresource" makes the client delete its GMK); they are notified again in full (RFC 5875 section 4.7), and a gone
// client's dialog ends on the answer to that NOTIFY (RFC 6665 section 4.2.2). Other users and groups are left as
// they were. Shared by the MCPTT, MCVideo and MCData servers (McServer::key_subscribe).
void GktpSubscriptionsKept() {
  auto server = make_server();
  const std::string group = "sip:g1@mcx.test", other_group = "sip:g2@mcx.test";
  const auto until = std::time(nullptr) + 600;
  server->key_subscriptions_["earlier"] = {"usr-alice.mcx.test", group, "earlier", until, 7, 99999, false, false};
  server->key_subscriptions_["pending"] = {"usr-alice.mcx.test", group, "pending", until, 7, 99999, true, false};
  server->key_subscriptions_["group2"] = {"usr-alice.mcx.test", other_group, "group2", until, 7, 99999, false, false};
  server->key_subscriptions_["bob"] = {"usr-bob.mcx.test", group, "bob", until, 7, 99999, false, false};
  server->pending_ = {};
  server->probe_key_subscriptions("new", "usr-alice.mcx.test", group);
  const auto &earlier = server->key_subscriptions_.at("earlier");
  check(earlier.expires == until && earlier.key_id == 0 && earlier.next_poll == 0,
        "the user's earlier subscription to the group kept, its full state to be notified again");
  const auto &pending = server->key_subscriptions_.at("pending");
  check(pending.expires == until && pending.key_id == 0 && pending.next_poll == 0,
        "one with a NOTIFY under way kept, notified again at the next poll");
  check(server->key_subscriptions_.at("group2").key_id == 7 && server->key_subscriptions_.at("group2").next_poll == 99999,
        "the user's subscription to another group untouched");
  check(server->key_subscriptions_.at("bob").key_id == 7 && server->key_subscriptions_.at("bob").next_poll == 99999,
        "another user's subscription to the group untouched");
  check(server->pending_.tasks_.size() == 2 && server->key_subscriptions_.size() == 4, "two NOTIFYs scheduled, none ended");
}

//------------------------------------------------------------------------------
// TS 24.281 7.3.1A p5 3)a) and p6 3)a): an authorisation or settings PUBLISH with only one of the access token (or the
// request URI) and the client ID encrypted is "not successful" protection: refused before any decryption (the 403
// with warning 140 of refuse_unprotectable). Both encrypted or both clear pass. TS 24.281 4.8 with 6.6.2.5 p2
// 2)b)i) and ii): the MCVideo protection profile encrypts the functional alias URIs.
void PairProtection() {
  auto server = make_server();
  auto &user = serve_user(*server, alice, alice_sip);
  keying::KeyMessage csk;
  csk.key.fill(0x42);
  csk.csb_id = 0x01020304;
  user.csk = csk;
  const xmlsec::Key key{csk.key, csk.csb_id, alice};
  const auto clear = settings_info(alice, user.client);
  xmlsec::Profile only_client{{"mcvideo-client-id"}, {}};
  const auto partial = xmlsec::encrypt(clear, key, only_client);
  const auto both = xmlsec::encrypt(clear, key, xmlsec::signalling_profile("mcvideo"));
  check(McServer::partly_protected_pair(partial, "mcvideo") && !McServer::partly_protected_pair(both, "mcvideo") &&
            !McServer::partly_protected_pair(clear, "mcvideo"),
        "only one element of the pair encrypted");
  McpttInfo authorisation;
  authorisation.access_token = "header.claims.signature";
  authorisation.client_id = user.client;
  const auto token_partial = xmlsec::encrypt(service_info_xml(authorisation, mcvideo_service), key, only_client);
  check(McServer::partly_protected_pair(token_partial, "mcvideo"), "the access token clear, the client ID encrypted");
  SipTransmission publish;
  publish.address = "127.0.0.1";
  publish.method = "PUBLISH";
  bool refused = false;
  try {
    (void)server->protect_incoming(publish, {{mcvideo_service.info_mime, partial}});
  } catch (const std::exception &error) {
    refused = std::string(error.what()).starts_with("140");
  }
  check(refused, "a partly protected PUBLISH refused with 140");
  check(server->protect_incoming(publish, {{mcvideo_service.info_mime, both}}).size() == 1, "both encrypted pass");
  const auto &video = xmlsec::signalling_profile("mcvideo");
  check(video.elements.contains("functional-alias-URI") && video.elements.contains("called-functional-alias-URI"),
        "functional alias URIs in the MCVideo profile");
}

//------------------------------------------------------------------------------
// Helper: whether two header field lists are the same, in order.
bool same_headers(const std::vector<SipHeader> &a, const std::vector<SipHeader> &b) {
  return std::equal(a.begin(), a.end(), b.begin(), b.end(),
                    [](const SipHeader &x, const SipHeader &y) { return x.name == y.name && x.value == y.value; });
}

//------------------------------------------------------------------------------
// The controlling function's cache of the SIP feature tags of the Contact it receives (McServer::contact_of_invite,
// McServer::contact_of_answer, McServer::supported_contact_tags; Leg::contact_tags).
void ContactFeatureTagsCached() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  // Only the feature tags this server supports are kept; a quoted value is unquoted, names lose their '+'.
  const auto tags = McServer::supported_contact_tags(
      "<sip:alice@192.0.2.1:5060;transport=tcp>;+g.3gpp.mcvideo;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims."
      "icsi.mcvideo\";audio;video;application;+sip.instance=\"<urn:uuid:1>\";expires=600;+g.3gpp.unknown-tag");
  check(tags == std::map<std::string, std::string>{{"g.3gpp.mcvideo", ""},
                                                   {"g.3gpp.icsi-ref", "urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo"},
                                                   {"audio", ""},
                                                   {"video", ""}},
        "the supported feature tags of a Contact");
  check(McServer::supported_contact_tags("<sip:x@192.0.2.1>").empty(), "a Contact without feature tags");
  check(McServer::supported_contact_tags("<sip:cf@192.0.2.2>;isfocus;+g.3gpp.mcptt").size() == 2,
        "isfocus and the MCPTT feature tag");

  auto session = std::make_shared<McServer::Session>();
  session->group = group;
  session->uri = "sip:mcvideo@mcx.test;mcvideo-session=tags";
  const auto leg_of = [&](const std::string &dialog, const std::string &user) {
    auto leg = std::make_shared<McServer::Leg>();
    leg->dialog = dialog;
    leg->user = user;
    leg->session = session;
    server->add_leg(leg);
    return leg;
  };
  // TS 24.281 6.3.3.2.2 p1: "On receipt of an initial SIP INVITE request the controlling MCVideo function shall cache
  // SIP feature tags, if received in the Contact header field and if the specific feature tags are supported."
  const auto origin = leg_of("call-origin", alice);
  auto invite = request_from(alice_sip);
  invite.dialog_id = "call-origin";
  invite.headers.push_back({"To", "<sip:mcvideo@mcx.test>"});
  invite.headers.push_back({"Contact", "<sip:alice@192.0.2.1:5060>;+g.3gpp.mcvideo;video;expires=60"});
  server->contact_of_invite(invite);
  check(origin->contact_tags &&
            *origin->contact_tags == std::map<std::string, std::string>{{"g.3gpp.mcvideo", ""}, {"video", ""}},
        "TS 24.281 6.3.3.2.2 p1: the initial INVITE's supported Contact feature tags cached");
  // A re-INVITE in the dialog (a To tag) is no initial INVITE: the cache stays.
  auto reinvite = invite;
  reinvite.headers = {{"To", "<sip:mcvideo@mcx.test>;tag=abc"}, {"Contact", "<sip:alice@192.0.2.1:5060>;audio"}};
  server->contact_of_invite(reinvite);
  check(origin->contact_tags->contains("g.3gpp.mcvideo") && !origin->contact_tags->contains("audio"),
        "a re-INVITE's Contact does not replace the cache");

  // TS 24.281 6.3.3.1.3.1 p1 2): "On receipt of the SIP 200 (OK) response to the initial outgoing SIP INVITE request
  // the controlling MCVideo function [...] shall cache SIP feature tags, if received in the Contact header field, and
  // if the specific feature tags are supported."
  const auto invited = leg_of("call-invited", bob);
  SipResponse ringing;
  ringing.status_code = 180;
  ringing.dialog_id = "call-invited";
  ringing.headers = {{"CSeq", "1 INVITE"}, {"Contact", "<sip:bob@192.0.2.3:5060>;+g.3gpp.mcvideo"}};
  server->contact_of_answer(ringing);
  check(!invited->contact_tags, "a provisional response caches nothing");
  SipResponse ok = ringing;
  ok.status_code = 200;
  ok.headers = {{"CSeq", "1 INVITE"},
                {"Contact", "<sip:bob@192.0.2.3:5060>;+g.3gpp.mcvideo;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims."
                            "icsi.mcvideo\";+g.3gpp.other"}};
  server->contact_of_answer(ok);
  check(invited->contact_tags &&
            *invited->contact_tags ==
                std::map<std::string, std::string>{{"g.3gpp.mcvideo", ""},
                                                   {"g.3gpp.icsi-ref", "urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo"}},
        "TS 24.281 6.3.3.1.3.1 p1 2): the 200 (OK)'s supported Contact feature tags cached");
  // The 200 (OK) to a later re-INVITE, or to another request of the dialog, changes nothing.
  SipResponse later = ok;
  later.headers = {{"CSeq", "3 INVITE"}, {"Contact", "<sip:bob@192.0.2.3:5060>;audio"}};
  server->contact_of_answer(later);
  SipResponse info_ok = ok;
  info_ok.headers = {{"CSeq", "4 INFO"}, {"Contact", "<sip:bob@192.0.2.3:5060>;audio"}};
  server->contact_of_answer(info_ok);
  check(!invited->contact_tags->contains("audio"), "the cache is that of the initial INVITE's 200 (OK)");
  // A response of a dialog that is no leg of a call here (a relayed call, a subscription) caches nothing.
  SipResponse other = ok;
  other.dialog_id = "not-a-leg";
  server->contact_of_answer(other);
  check(!server->legs_.contains("not-a-leg"), "no leg made for another dialog");
}

//------------------------------------------------------------------------------
// TS 24.281 7.3.2 p2 2c) (service authorisation by the third-party REGISTER, McServer::third_party_register) and
// TS 24.281 7.3.3 p3 3c) (by the PUBLISH, McServer::service_authorization), both binding in
// McServer::bind_authorized_user: "if the <gw-mcvideo-usage> element is present and set to true, the MCVideo server
// shall determine that the MCVideo client is using an MCVideo gateway UE to access the MCVideo services".
void GatewayUeDetermined() {
  auto server = make_server();
  const auto authorise = [&](const std::string &info_xml, const std::string &etag) {
    const auto info = parse_service_info(info_xml, mcvideo_service);
    SipResponse response;
    response.status_code = 200;
    const auto old = server->users_.find(alice_sip);
    server->bind_authorized_user({{"mcvideo_id", alice}, {"exp", std::time(nullptr) + 600}}, info, alice_sip, old,
                                 etag, false, std::nullopt, "", "", response);
    return server->users_.at(alice_sip);
  };
  const std::string head = "<?xml version=\"1.0\"?><mcvideoinfo xmlns=\"urn:3gpp:ns:mcvideoInfo:1.0\"><mcvideo-Params>"
                           "<mcvideo-client-id type=\"Normal\"><mcvideoString>client-alice</mcvideoString>"
                           "</mcvideo-client-id>";
  const std::string tail = "</mcvideo-Params></mcvideoinfo>";
  // The element present and true: the client uses an MCVideo gateway UE (also in the status file).
  const auto gateway = authorise(head + "<gw-mcvideo-usage>true</gw-mcvideo-usage>" + tail, "");
  // TS 24.281 7.3.2 p2 2c), TS 24.281 7.3.3 p3 3c): <gw-mcvideo-usage> true: the client uses a gateway UE.
  check(gateway.gateway_ue, "<gw-mcvideo-usage> true: gateway UE determined");
  server->save_status(0);
  check(server->status_.at("gateway_ue_users") == Json::array({alice}), "the gateway UE user in the status");
  // Set to false, or absent (a renewal of the authorisation determines it anew): no gateway UE.
  // TS 24.281 7.3.2 p2 2c), TS 24.281 7.3.3 p3 3c): only "present and set to true" makes the determination.
  check(!authorise(head + "<gw-mcvideo-usage>false</gw-mcvideo-usage>" + tail, gateway.auth_etag).gateway_ue,
        "<gw-mcvideo-usage> false: no gateway UE");
  check(!authorise(head + tail, server->users_.at(alice_sip).auth_etag).gateway_ue,
        "no <gw-mcvideo-usage>: no gateway UE");
}

//------------------------------------------------------------------------------
// TS 24.281 6.7 p1 (the participating MCVideo function enables or disables priority sharing as specified in TS 24.229)
// with TS 24.229 clauses 4.16 and 5.7.1.23: the g.3gpp.priority-share feature-capability indicator in the Feature-Caps
// of the client's REGISTER (the message/sip body of the third-party REGISTER) is recorded; the served user's initial
// INVITE requests and the 18x and 2xx responses to its initial INVITE then carry the Priority-Share header field
// (McServer::priority_share_headers, the SIP engine's served_user_headers), as the local policy says. The wire is
// shown by the probe case MV.session.105.
void PriorityShareHeaders() {
  auto server = make_server();
  serve_user(*server, alice, alice_sip);
  serve_user(*server, bob, bob_sip);
  const auto registers = [&](const std::string &user, const std::string &feature_caps) {
    SipMessage message;
    message.method = "REGISTER";
    message.headers = {{"Contact", "<sip:sip-core@mcx.test>"}};
    message.parts = {{"message/sip", "REGISTER sip:mcx.test SIP/2.0\r\nCall-ID: reg-" + user + "\r\n" + feature_caps +
                                         "Content-Length: 0\r\n\r\n"}};
    server->record_core_registration(message, user);
  };
  registers(alice_sip, "Feature-Caps: *;+g.3gpp.priority-share\r\n");
  registers(bob_sip, "Feature-Caps: *;+g.3gpp.registration-token=\"9\"\r\n");
  check(server->core_registrations_.at(alice_sip).priority_share &&
            !server->core_registrations_.at(bob_sip).priority_share,
        "the g.3gpp.priority-share indicator of the client's REGISTER recorded");
  // TS 24.281 6.7 p1 with TS 24.229 5.7.1.23.2 item 1) and 5.7.1.23.3 item 1): "allowed" for the user whose
  // registration indicated support
  // (by Request-URI, or by the P-Asserted-Identity or From value of its INVITE); nothing for another user or URI.
  const std::vector<SipHeader> allowed{{"Priority-Share", "allowed"}};
  check(same_headers(server->priority_share_headers(alice_sip), allowed) &&
            same_headers(server->priority_share_headers("<" + alice_sip + ">;tag=1"), allowed),
        "Priority-Share allowed toward the served user whose P-CSCF supports priority sharing");
  check(server->priority_share_headers(bob_sip).empty() && server->priority_share_headers(carol_sip).empty() &&
            server->priority_share_headers("sip:mcvideo-other@mcx.test").empty(),
        "no Priority-Share without the indicator, for an unserved URI or toward a peer");
  // Local policy: not-allowed, or no priority sharing at all.
  server->cfg_["mcvideo"]["priority_sharing"] = "not-allowed";
  check(same_headers(server->priority_share_headers(alice_sip), {{"Priority-Share", "not-allowed"}}),
        "priority sharing disabled by local policy: not-allowed");
  server->cfg_["mcvideo"]["priority_sharing"] = "none";
  check(server->priority_share_headers(alice_sip).empty(), "no priority sharing supported: no header field");
  // TS 24.229 5.7.1.23.1: the header field is removed in all other cases: the header fields passed on are a list
  // without it.
  check(same_headers(McServer::relayed_headers({{"Priority-Share", "allowed"}, {"Answer-Mode", "Auto"}}),
                     {{"Answer-Mode", "Auto"}}),
        "Priority-Share not passed on");
}

//------------------------------------------------------------------------------
int main() {
  Services local;
  services = &local;
  const std::vector<std::pair<const char *, void (*)()>> tests{
      {"calling user", CallingUserFromAssertedIdentity},
      {"called user binding", BindingOfTheCalledUser},
      {"service authorisation", ServiceAuthorisationBinding},
      {"service settings", ServiceSettingsPublish},
      {"body protection", ClientBodyProtection},
      {"log-off", ServiceLogOff},
      {"affiliation", AffiliationDetermination},
      {"implicit affiliation", ImplicitAffiliationCancelled},
      {"configured implicit affiliation", ConfiguredAffiliation},
      {"emergency state", GroupEmergencyState},
      {"imminent peril state", GroupImminentPerilState},
      {"TNG1", AcknowledgedCallTimer},
      {"group call ongoing", GroupCallOngoing},
      {"group document kind", GroupDocumentKind},
      {"ambient viewing", AmbientViewingCache},
      {"ad hoc group call", AdhocGroupCall},
      {"ad hoc counter and TNG3", AdhocCounterAndGroupCallTimer},
      {"regroup", RegroupStored},
      {"regroup across servers", RegroupAcrossServers},
      {"functional alias", FunctionalAliasEntries},
      {"group document", GroupDocumentRetrieved},
      {"group emergency alert", GroupEmergencyAlert},
      {"Resource-Priority", GroupResourcePriority},
      {"private call emergency", PrivateCallEmergency},
      {"functional alias binding", FunctionalAliasBinding},
      {"peer functional alias status", PeerFunctionalAliasStatus},
      {"ambient viewing without binding", AmbientViewingUnboundTarget},
      {"settings from the documents", ServiceSettingsFromDocuments},
      {"Resource-Share", ResourceShareRegistration},
      {"receive only", ReceiveOnlyParticipants},
      {"implicit grant in the answer", ImplicitGrantInAnswer},
      {"media stopped at release", MediaStoppedAtRelease},
      {"early transmission control relayed", EarlyTransmissionControlRelayed},
      {"non-controlling function", NonControllingFunction},
      {"non-controlling refusals", NonControllingRefusals},
      {"pair protection", PairProtection},
      {"GKTP subscriptions kept", GktpSubscriptionsKept},
      {"Contact feature tags", ContactFeatureTagsCached},
      {"gateway UE", GatewayUeDetermined},
      {"Priority-Share", PriorityShareHeaders},
  };
  int failed = 0;
  for (const auto &[name, test] : tests) {
    try {
      test();
      std::cerr << "pass: " << name << '\n';
    } catch (const std::exception &error) {
      std::cerr << "FAIL: " << name << ": " << error.what() << '\n';
      ++failed;
    }
  }
  if (failed) return 1;
  std::cout << "mcvideo server tests passed\n";
  return 0;
}
