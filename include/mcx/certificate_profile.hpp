//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The certificate profile that a received TLS server certificate must follow: "TLS entities shall check compliance of
// certificates with the NDS/AF profiles and shall only accept compliant certificates".
//
// Specifications: TS 33.310 V19.5.0 (Rel-19) clauses 6.1, 6.1.1, 6.1.3a and 6.1.4a, TS 33.180 V19.4.0 (Rel-19) clause
// 6.1.1; RFC 5280.
#pragma once
#include <openssl/x509.h>

#include <string>

namespace mcx {

// What of the certificate is outside the profile, empty when nothing is. Every certificate (clause 6.1.1): version 3,
// not signed with MD2, MD5 or SHA-1, an RSA key of at least 2048 bits with an exponent of at least 65537, or a curve
// of at least 256 bits. A TLS server's (clause 6.1.3a): critical key usage with digitalSignature, a CRL distribution
// point. A CA's (clause 6.1.4a): key usage with keyCertSign. Not looked at: the form of the names, the relative
// strength of the CA's key and the path length of a CA (docs/LIMITATIONS.md).
std::string certificate_profile_fault(X509 *certificate, bool ca);

} // namespace mcx
