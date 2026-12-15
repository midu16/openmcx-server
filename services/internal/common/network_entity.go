//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The HTTP client in a network entity (TS 24.482 annex A.2.1.3) of the common services: the MCData content server and
// message store, in their requests to the other servers of this system.
//
// Specifications: TS 24.482 V19.1.0 (Rel-19), TS 24.109, RFC 9110.
package common

import (
	"cmp"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// networkEntity is the http.RoundTripper of an HTTP client in a network entity (TS 24.482 annex A.2.1.3).
type networkEntity struct {
	base     http.RoundTripper
	identity string
	// The home HTTP proxy (for trusted entities): its "host:port", empty for direct requests; and the
	// Proxy-Authorization field of the trusted entities.
	proxy, authorization string
	// The authorities of this system's servers ("host:port"), the ones whose requests the proxy passes on.
	servers map[string]bool
}

// ------------------------------------------------------------------------------
// TS 24.482 annex A.2.1.3: the transport of the HTTP client of a network entity of the given role, on top of base:
// every request to a server of this system (the GMS, CMS, LMS, KMS and IdMS and the MCData content server, message
// store and notification server) carries the X-3GPP-Asserted-Identity header field "set to the identity of the HTTP
// client in the network entity", a public service identity (the MCData server's for the MCData content server and
// message store), and goes through the configured home HTTP proxy for trusted entities ("http_proxy", an https URI of
// its FQDN and port, items 1 and 2; "shall send and receive all HTTP messages via the home HTTP proxy"), whose
// Proxy-Authorization (RFC 9110 section 11.7.2) holds the servers' client credentials. The request keeps its target:
// its authority goes in Host (an origin-form request, the proxy acting as reverse proxy, A.2.2.3 step 2). A request to
// another server (MCX Admin, a CRL distribution point, a third party's callback) is sent as it is.
func (cfg Config) NetworkEntityTransport(role Role, base http.RoundTripper) (http.RoundTripper, error) {
	if base == nil {
		base = http.DefaultTransport
	}
	entity := &networkEntity{base: base, servers: map[string]bool{}}
	switch role {
	case RoleContent, RoleMsgStore:
		entity.identity = cmp.Or(cfg.MCDataService.ServiceURI, cfg.ServiceURI)
	default:
		return base, nil
	}
	endpoints := cfg.Endpoints
	for _, endpoint := range []string{endpoints.IDMS, endpoints.GMS, endpoints.CMS, endpoints.KMS, endpoints.LMS, endpoints.Content,
		endpoints.MsgStore, endpoints.Notification, endpoints.MsgStoreInternal, endpoints.ContentInternal, endpoints.NotificationInternal} {
		if parsed, err := url.Parse(endpoint); err == nil && parsed.Scheme == "https" && parsed.Host != "" {
			entity.servers[strings.ToLower(parsed.Host)] = true
		}
	}
	if cfg.HTTPProxy != "" {
		proxy, err := url.Parse(cfg.HTTPProxy)
		if err != nil || proxy.Scheme != "https" || proxy.Host == "" || proxy.User != nil || (proxy.Path != "" && proxy.Path != "/") ||
			proxy.RawQuery != "" || proxy.Fragment != "" {
			return nil, errors.New("http_proxy: an https URI of the home HTTP proxy's FQDN and port")
		}
		entity.proxy = proxy.Host
		entity.authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.ServerClientID+":"+cfg.ServerSecret))
	}
	return entity, nil
}

// ------------------------------------------------------------------------------
// Helper: sends one request as the network entity (NetworkEntityTransport).
func (entity *networkEntity) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "https" || !entity.servers[strings.ToLower(request.URL.Host)] {
		return entity.base.RoundTrip(request)
	}
	out := request.Clone(request.Context())
	if out.Header.Get(assertedIdentityHeader) == "" {
		out.Header.Set(assertedIdentityHeader, strconv.Quote(entity.identity))
	}
	if entity.proxy != "" {
		out.Host = request.URL.Host
		out.URL.Host = entity.proxy
		out.Header.Set("Proxy-Authorization", entity.authorization)
	}
	return entity.base.RoundTrip(out)
}
