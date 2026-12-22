//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The harness of the MCPTT server unit tests (tests/test_mcptt_server.cpp, tests/test_mcptt_services.cpp,
// tests/test_floor_control.cpp): an MCPTT server (McpttServer, src/mcptt/mcptt_server.hpp, on the shared core McServer
// of src/server/server.hpp) built from its sources but main.cpp, constructed without starting its SIP engine, its
// member functions driven directly, as tests/test_mcvideo_server.cpp does for the MCVideo server.
//
// Two things differ from the MCVideo harness:
//   - An MCPTT server reads user profiles over MCPTT-2 (TS 29.283), so it is constructed with a freeDiameter
//     configuration (TCP on the loopback address, no peer). libfdcore keeps its state in globals and runs one core per
//     process, so every test runs in a child process of its own (run_tests) with its own CMS/GMS (Services). A test
//     that needs the CMS's user profile drops the Diameter client (no_diameter), after which the profile is read from
//     the CMS as on an MCVideo server.
//   - The documents are those of MCPTT (TS 24.484 <mcptt>, TS 24.481 mcptt group documents).
//
// The test reaches the members of McServer and McpttServer by compiling their declarations with every member public
// (the access macros below, set after the standard and third-party headers); the classes and their layout are those of
// the server.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19),
// TS 24.484 V19.4.0 (Rel-19).
#pragma once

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
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define protected public
#define private public
#include "mcptt_server.hpp"
#include "mcx/floor.hpp"
#include "mcx/group_document.hpp"
#undef private
#undef protected

namespace mcptt_test {
using namespace mcx;

inline const std::string alice = "sip:alice.mcptt@mcx.test", bob = "sip:bob.mcptt@mcx.test",
                         carol = "sip:carol.mcptt@mcx.test", dave = "sip:dave.mcptt@mcx.test";
inline const std::string alice_sip = "sip:alice@mcx.test", bob_sip = "sip:bob@mcx.test",
                         carol_sip = "sip:carol@mcx.test", dave_sip = "sip:dave@mcx.test";
inline const std::string group = "sip:ptt-group@mcx.test", other_group = "sip:ptt-other@mcx.test";

//------------------------------------------------------------------------------
// Throws the message when the condition does not hold.
inline void check(bool condition, const std::string &message) {
  if (!condition) throw std::runtime_error(message);
}

//------------------------------------------------------------------------------
// The local CMS and GMS: an HTTPS server in this process (certificates made with the openssl tool, as test_http's),
// answering a GET with the document set for its request target (path and query as the server writes them).
class Services {
public:
  Services() {
    dir_ = std::filesystem::temp_directory_path() / ("mcx-test-mcptt-" + std::to_string(getpid()));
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
  Services(const Services &) = delete;
  Services &operator=(const Services &) = delete;
  [[nodiscard]] std::string base() const { return "https://localhost:" + std::to_string(port_); }
  [[nodiscard]] std::string ca() const { return (dir_ / "ca.pem").string(); }
  // The CA's CRL: TS 33.310 clause 6.1.3a has the server certificate name a distribution point, and nothing serves it.
  [[nodiscard]] std::string crl() const { return (dir_ / "crl.pem").string(); }
  [[nodiscard]] std::filesystem::path dir() const { return dir_; }

  // The content answering a GET of the request target ("/internal/user?mcptt_id=..."); 404 for any other.
  void serve(const std::string &target, const std::string &content) {
    const std::lock_guard lock(mutex_);
    documents_[target] = content;
  }
  // The CMS's user profile of an MCPTT ID (McServer::user_profile, TS 24.484 clause 8.3): for MCPTT the whole
  // document is the profile (McpttServer::service_user_profile), its MCPTT ID with it.
  void user_profile(const std::string &id, Json mcptt, const std::string &query = {}) {
    mcptt["mcptt_id"] = id;
    serve("/internal/user?mcptt_id=" + url_encode(id) + query, mcptt.dump());
  }
  // The GMS's group document (TS 24.481 clause 7.2) of an MCPTT group with its members (McServer::gms_group).
  // receive_only: the members whose <entry> has <on-network-recvonly>; extra: elements added to <list-service>.
  void group_document(const std::string &id, const std::vector<std::string> &members,
                      const std::set<std::string> &receive_only = {}, const std::string &extra = {}) {
    std::string entries;
    for (const auto &member : members)
      entries += "<ls:entry uri=\"" + member + "\"><gi:mcptt-mcptt-id uri=\"" + member + "\"/>" +
                 (receive_only.contains(member) ? "<gi:on-network-recvonly/>" : "") + "</ls:entry>";
    serve("/xcap-root/org.openmobilealliance.groups/global/byGroupID/" + xcap_segment(id),
          "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ls:group xmlns:ls=\"urn:oma:xml:poc:list-service\" "
          "xmlns:oxe=\"urn:oma:xml:xdm:extensions\" xmlns:gi=\"urn:3gpp:ns:mcpttGroupInfo:1.0\"><ls:list-service uri=\"" +
              id + "\"><ls:list>" + entries +
              "</ls:list><oxe:supported-services><oxe:service enabler=\"urn:urn-7:3gpp-service.ims.icsi.mcptt\"/>"
              "</oxe:supported-services><gi:protect-media>false</gi:protect-media>"
              "<gi:protect-floor-control-signalling>false</gi:protect-floor-control-signalling>" +
              extra + "</ls:list-service></ls:group>");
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

inline Services *services = nullptr;
inline unsigned instances = 0;

//------------------------------------------------------------------------------
// Helper: a free TCP port of the loopback address (for the freeDiameter core's listener).
inline unsigned free_port() {
  const int probe = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t length = sizeof(address);
  if (bind(probe, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) throw std::runtime_error("free port");
  getsockname(probe, reinterpret_cast<sockaddr *>(&address), &length);
  close(probe);
  return ntohs(address.sin_port);
}

//------------------------------------------------------------------------------
// The configuration of a combined MCPTT server (controlling and participating functions) of the test site; extra is
// merged into its "mcptt" block.
inline Json server_config(const Json &extra = Json::object()) {
  const auto dir = services->dir() / ("server-" + std::to_string(++instances));
  std::filesystem::create_directories(dir);
  // MCPTT-2 (TS 29.283): a freeDiameter core, TCP on the loopback address, whose one user database peer is never
  // there (nothing listens on its port).
  const auto diameter = dir / "diameter.conf";
  std::ofstream(diameter) << "Identity = \"mcptt-server.mcx.test\";\nRealm = \"mcx.test\";\nPort = " << free_port()
                          << ";\nSecPort = 0;\nNo_SCTP;\nNo_IPv6;\nNoRelay;\nAppServThreads = 1;\n"
                             "ListenOn = \"127.0.0.1\";\nConnectPeer = \"user-db.mcx.test\" { ConnectTo = \"127.0.0.1\"; Port = "
                          << free_port() << "; No_TLS; No_SCTP; Realm = \"mcx.test\"; TcTimer = 60; };\n";
  Json mcptt = {{"service_uri", "sip:mcptt@mcx.test"}, {"adhoc_call", {{"max_participants", 3}}}};
  mcptt.merge_patch(extra);
  return {{"sip",
           {{"listen", "127.0.0.1"},
            {"advertise", "127.0.0.1"},
            {"port", 5999},
            {"identity", "sip:mcptt@mcx.test"},
            {"core_uri", "sip:127.0.0.1:5998;transport=tcp"},
            {"username", ""},
            {"password", ""}}},
          {"tls", {{"ca_file", services->ca()}}},
          {"control_fifo", (dir / "control").string()},
          {"status_file", (dir / "status.json").string()},
          {"trusted_core", "127.0.0.1"},
          {"diameter_config", diameter.string()},
          {"media",
           {{"bind", "127.0.0.1"}, {"advertise", "127.0.0.1"}, {"rtp_port", 24000}, {"floor_port", 25000}, {"mode", 0}}},
          {"common",
           {{"idms", services->base()},
            {"gms", services->base()},
            {"cms", services->base()},
            {"client_id", "server"},
            {"secret", "secret"}}},
          {"service", "mcptt"},
          {"mcptt", mcptt}};
}

//------------------------------------------------------------------------------
// A combined MCPTT server of the test site, not started (its SIP engine idle). One per test process (run_tests).
inline std::unique_ptr<McpttServer> make_server(const Json &cfg) {
  auto server = std::make_unique<McpttServer>(cfg, true);
  // The server's HTTPS client with the local CA's CRL in place of the distribution point's.
  server->http_ = HttpClient(services->ca(), {}, {}, HttpTrust::configured, services->crl());
  // The service configuration document (TS 24.484 clause 9.4) as read: the Resource-Priority values and TNG2.
  server->service_config_ = {{"call_settings", {{"group_emergency_ms", 120000}}},
                             {"resource_priority",
                              {{"normal", "mcpttp.5"}, {"emergency", "mcpttp.15"}, {"imminent", "mcpttp.12"}}}};
  return server;
}
inline std::unique_ptr<McpttServer> make_server() { return make_server(server_config()); }

//------------------------------------------------------------------------------
// Drops the MCPTT-2 client: the user profiles of the service authorisation are then read from the CMS (Services).
inline void no_diameter(McpttServer &server) { server.diameter_.reset(); }

//------------------------------------------------------------------------------
// A service authorised user served by the server (the binding of TS 24.379 clause 7.3.3 step 5) a)).
inline McServer::User &serve_user(McpttServer &server, const std::string &id, const std::string &sip,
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
inline SipMessage request_from(const std::string &sip, const std::string &method = "INVITE") {
  SipMessage message;
  message.method = method;
  message.request_uri = "sip:mcptt@mcx.test";
  message.from_uri = sip;
  message.source_address = "127.0.0.1";
  message.headers = {{"P-Asserted-Identity", "<" + sip + ">"}};
  return message;
}

//------------------------------------------------------------------------------
// Captures what the server reports (event(), one JSON line per event on standard output) while it lives, and returns
// the events of a kind.
class Events {
public:
  Events() : saved_(std::cout.rdbuf(captured_.rdbuf())) {}
  ~Events() { std::cout.rdbuf(saved_); }
  Events(const Events &) = delete;
  Events &operator=(const Events &) = delete;
  [[nodiscard]] std::vector<Json> of(const std::string &kind) const {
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
// Runs the server's scheduled tasks until none is left (those they schedule included).
inline void run_tasks(McServer &server) {
  for (int round = 0; round < 20 && !server.pending_.empty(); ++round) server.pending_.run();
  check(server.pending_.empty(), "the scheduled tasks settle");
}

//------------------------------------------------------------------------------
// Runs each test in a child process of its own (one freeDiameter core per process) with its own CMS/GMS; prints
// "pass: <name>" or "FAIL: <name>: <reason>" and returns the exit status of the program (0: all passed).
using Test = std::pair<const char *, void (*)()>;
inline int run_tests(const char *program, const std::vector<Test> &tests) {
  int failed = 0;
  for (const auto &[name, test] : tests) {
    std::cerr.flush();
    std::cout.flush();
    const pid_t child = fork();
    if (child < 0) throw std::runtime_error("fork");
    if (child == 0) {
      int status = 0;
      try {
        Services local;
        services = &local;
        test();
      } catch (const std::exception &error) {
        std::cerr << "FAIL: " << name << ": " << error.what() << '\n';
        status = 1;
      }
      std::cerr.flush();
      std::cout.flush();
      // The server's threads (freeDiameter, HTTP) are not joined: the process ends here.
      _exit(status);
    }
    int status = 0;
    waitpid(child, &status, 0);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
      std::cerr << "pass: " << name << '\n';
    } else {
      if (!WIFEXITED(status)) std::cerr << "FAIL: " << name << ": ended by signal " << WTERMSIG(status) << '\n';
      ++failed;
    }
  }
  if (failed) {
    std::cerr << program << ": " << failed << " of " << tests.size() << " failed\n";
    return 1;
  }
  std::cout << program << ": " << tests.size() << " tests passed\n";
  return 0;
}
} // namespace mcptt_test
