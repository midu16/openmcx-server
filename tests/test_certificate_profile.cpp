//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The certificate profile of TLS server certificates (mcx/certificate_profile.hpp), on certificates openssl makes: those
// in the profile pass, each of the others has one fault; and the HTTPS client refuses a server with such a certificate.
//
// Specifications: TS 33.310 V19.5.0 (Rel-19) clauses 6.1, 6.1.1, 6.1.3a and 6.1.4a.
#include "mcx/certificate_profile.hpp"
#include "mcx/crl.hpp"
#include "mcx/http.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/pem.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>

namespace {

//------------------------------------------------------------------------------
// Helper: runs a shell command in dir, quietly; throws when it fails.
void run(const std::string &dir, const std::string &command) {
  if (std::system(("cd " + dir + " && (" + command + ") >/dev/null 2>&1").c_str()) != 0)
    throw std::runtime_error("command failed: " + command);
}

//------------------------------------------------------------------------------
// Helper: the certificate of a PEM file.
std::unique_ptr<X509, decltype(&X509_free)> read(const std::string &path) {
  const std::unique_ptr<std::FILE, int (*)(std::FILE *)> file(std::fopen(path.c_str(), "r"), std::fclose);
  std::unique_ptr<X509, decltype(&X509_free)> certificate(
      file ? PEM_read_X509(file.get(), nullptr, nullptr, nullptr) : nullptr, X509_free);
  if (!certificate) throw std::runtime_error("no certificate: " + path);
  return certificate;
}

//------------------------------------------------------------------------------
// Helper: a free TCP port of the loopback interface.
int free_port() {
  const int probe = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t length = sizeof(address);
  bind(probe, reinterpret_cast<sockaddr *>(&address), sizeof(address));
  getsockname(probe, reinterpret_cast<sockaddr *>(&address), &length);
  close(probe);
  return ntohs(address.sin_port);
}

struct Case {
  std::string name, key, usage, point, digest, fault; // fault: part of what is reported; empty: in the profile
};

const std::string usage = "keyUsage=critical,digitalSignature", point = "crlDistributionPoints=URI:http://127.0.0.1:9/ca.crl";
const std::string p256 = "-algorithm EC -pkeyopt ec_paramgen_curve:P-256";
const std::string rsa = "-algorithm RSA -pkeyopt rsa_keygen_bits:";

const Case cases[] = {
    {"good", p256, usage, point, "sha256", ""},
    {"good-rsa", rsa + "2048", usage, point, "sha256", ""},
    {"no-point", p256, usage, "", "sha256", "distribution point"},
    {"no-usage", p256, "", point, "sha256", "key usage"},
    {"usage-not-critical", p256, "keyUsage=digitalSignature", point, "sha256", "key usage"},
    {"other-usage", p256, "keyUsage=critical,keyAgreement", point, "sha256", "key usage"},
    {"exponent-3", rsa + "2048 -pkeyopt rsa_keygen_pubexp:3", usage, point, "sha256", "exponent"},
    {"rsa-1024", rsa + "1024", usage, point, "sha256", "1024"},
    {"p-224", "-algorithm EC -pkeyopt ec_paramgen_curve:P-224", usage, point, "sha256", "224"},
    {"sha1", p256, usage, point, "sha1", "hash"},
};

} // namespace

//------------------------------------------------------------------------------
int main() {
  const std::string dir = "/tmp/mcx-test-certificate-profile-" + std::to_string(getpid());
  if (std::system(("mkdir -p " + dir).c_str()) != 0) return 1;
  int result = 0;
  try {
    run(dir, "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj '/O=OpenMCS test/CN=CA'"
             " -addext basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign,cRLSign"
             " -keyout ca.key -out ca.crt");
    run(dir, ": > index.txt && echo 01 > crlnumber && printf '%s\\n' '[ca]' 'default_ca=t' '[t]' 'database=index.txt'"
             " 'crlnumber=crlnumber' 'default_md=sha256' 'default_crl_days=1' > ca.cnf"
             " && openssl ca -config ca.cnf -keyfile ca.key -cert ca.crt -gencrl -out crl.pem");
    if (!mcx::certificate_profile_fault(read(dir + "/ca.crt").get(), true).empty())
      throw std::runtime_error("the CA's certificate was refused");
    std::string reported;
    mcx::set_crl_event_sink([&](std::string_view kind, const std::string &, const std::string &detail) {
      if (kind == "certificate_refused") reported = detail;
    });
    for (const auto &c : cases) {
      // A platform whose crypto policy refuses SHA-1 signatures (CentOS Stream 10, RHEL 9 and later by default) cannot
      // make the SHA-1 certificate; it verifies no SHA-1 signature either.
      if (c.digest == "sha1" && std::system(("cd " + dir + " && openssl req -x509 -sha1 -key ca.key -subj /CN=t -days 1"
                                               " -out sha1-probe.crt >/dev/null 2>&1").c_str()) != 0) {
        std::cout << "skipped: " << c.name << ", the platform's crypto policy refuses SHA-1 signatures\n";
        continue;
      }
      run(dir, "openssl genpkey " + c.key + " -out " + c.name + ".key && openssl req -new -key " + c.name +
                   ".key -subj '/O=OpenMCS test/CN=profile.test' -out server.csr && printf '%s\\n'"
                   " subjectAltName=DNS:profile.test extendedKeyUsage=serverAuth '" + c.usage + "' '" + c.point +
                   "' > server.ext && openssl x509 -req -" + c.digest + " -in server.csr -CA ca.crt -CAkey ca.key"
                   " -CAcreateserial -days 1 -extfile server.ext -out " + c.name + ".crt");
      const auto fault = mcx::certificate_profile_fault(read(dir + "/" + c.name + ".crt").get(), false);
      if (fault.empty() != c.fault.empty() || fault.find(c.fault) == std::string::npos)
        throw std::runtime_error(c.name + ": " + (fault.empty() ? "in the profile" : fault));
    }
    if (mcx::certificate_profile_fault(read(dir + "/good.crt").get(), true).empty())
      throw std::runtime_error("a server certificate passed for a CA's");
    // In a handshake, where OpenSSL alone takes the certificate: a current CRL in the CRL file covers each of them.
    for (const std::string name : {"good", "no-point", "no-usage", "exponent-3"}) {
      const auto port = std::to_string(free_port());
      run(dir, "openssl s_server -quiet -www -accept 127.0.0.1:" + port + " -cert " + name + ".crt -key " + name +
                   ".key & echo $! > server.pid");
      std::this_thread::sleep_for(std::chrono::milliseconds(500));
      reported.clear();
      bool accepted = false;
      try {
        accepted = mcx::HttpClient(dir + "/ca.crt", {}, {{"profile.test:8443", "127.0.0.1:" + port}},
                                   mcx::HttpTrust::configured, dir + "/crl.pem")
                       .request("GET", "https://profile.test:8443/")
                       .status == 200;
      } catch (const std::exception &) {
      }
      run(dir, "kill $(cat server.pid)");
      if (accepted != (name == "good") || reported.empty() != accepted)
        throw std::runtime_error("handshake, " + name + ": " + (accepted ? "accepted" : "refused: " + reported));
    }
    std::cout << "certificate profile tests passed\n";
  } catch (const std::exception &error) {
    std::cerr << "FAIL: " << error.what() << '\n';
    result = 1;
  }
  mcx::set_crl_event_sink({});
  return std::system(("rm -rf " + dir).c_str()) == 0 ? result : 1;
}
