//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The certificate profile of TLS server certificates (mcx/certificate_profile.hpp).
//
// Specifications: TS 33.310 V19.5.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19); RFC 5280.
#include "mcx/certificate_profile.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509v3.h>

#include <memory>

namespace mcx {
namespace {

//------------------------------------------------------------------------------
// Helper: TS 33.310 clause 6.1.1, "Public key algorithm": what is wrong with the key, empty when nothing is.
std::string key_fault(const EVP_PKEY *key) {
  if (!key) return "no usable public key";
  const int bits = EVP_PKEY_get_bits(key);
  if (EVP_PKEY_is_a(key, "RSA") || EVP_PKEY_is_a(key, "RSA-PSS")) {
    if (bits < 2048) return "RSA key of " + std::to_string(bits) + " bits";
    BIGNUM *value = nullptr;
    if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &value) != 1) return "no RSA exponent";
    const std::unique_ptr<BIGNUM, decltype(&BN_free)> exponent(value, BN_free);
    if (BN_num_bits(exponent.get()) <= 64 && BN_get_word(exponent.get()) < 65537) return "RSA exponent below 65537";
    return {};
  }
  if (EVP_PKEY_is_a(key, "EC")) return bits < 256 ? "curve of " + std::to_string(bits) + " bits" : std::string();
  // "Except curve25519, ed25519, and W-25519".
  return EVP_PKEY_is_a(key, "ED25519") ? std::string() : "public key algorithm";
}

} // namespace

//------------------------------------------------------------------------------
// TS 33.310 clauses 6.1.1, 6.1.3a and 6.1.4a: see mcx/certificate_profile.hpp.
std::string certificate_profile_fault(X509 *certificate, bool ca) {
  if (X509_get_version(certificate) != X509_VERSION_3) return "not version 3 (TS 33.310 clause 6.1.1)";
  int digest = NID_undef;
  if (X509_get_signature_info(certificate, &digest, nullptr, nullptr, nullptr) != 1 || digest == NID_md2 ||
      digest == NID_md5 || digest == NID_sha1) {
    ERR_clear_error();
    return "signature hash (TS 33.310 clause 6.1.1)";
  }
  const auto key = key_fault(X509_get0_pubkey(certificate));
  ERR_clear_error();
  if (!key.empty()) return key + " (TS 33.310 clause 6.1.1)";
  const int index = X509_get_ext_by_NID(certificate, NID_key_usage, -1);
  const auto usage = index < 0 ? 0U : X509_get_key_usage(certificate);
  if (ca) return (usage & KU_KEY_CERT_SIGN) ? std::string() : "CA without keyCertSign (TS 33.310 clause 6.1.4a)";
  if (!(usage & KU_DIGITAL_SIGNATURE) || X509_EXTENSION_get_critical(X509_get_ext(certificate, index)) != 1)
    return "no critical key usage with digitalSignature (TS 33.310 clause 6.1.3a)";
  if (X509_get_ext_by_NID(certificate, NID_crl_distribution_points, -1) < 0)
    return "no CRL distribution point (TS 33.310 clause 6.1.3a)";
  return {};
}

} // namespace mcx
