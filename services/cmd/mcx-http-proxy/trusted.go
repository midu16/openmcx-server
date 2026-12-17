//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The HTTP proxy for trusted entities: the listener of TS 24.482 annex A.2.2.3 for the HTTP clients in the network
// entities of the trust domain (annex A.2.1.3: the MC servers and the MCData content server and message store).
//
// Specifications: TS 24.482 V19.1.0 (Rel-19), TS 24.109, RFC 9110, RFC 9112, RFC 9113.
package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
)

// trustedOptions: the credentials of the trusted entities (the servers' client credentials, which only the network
// entities of this system hold) and the largest request body passed on.
type trustedOptions struct {
	clientID, secret string
	limit            int64
}

// The realm of the Proxy-Authenticate challenge of the listener for trusted entities (RFC 9110 section 11.7.1).
const trustedRealm = `Basic realm="mcx-trusted-entities"`

// ------------------------------------------------------------------------------
// TS 24.482 annex A.2.2.3 (with D-166: on the FQDN and port of the HTTP proxy for trusted entities): the requests of
// the HTTP clients in network entities within the trust domain. "If the TCP connection is between network elements
// within trusted domain as specified in 3GPP TS 33.180": the trust domain is proven by the servers' client credentials
// in Proxy-Authorization (RFC 9110 section 11.7.2), which a UE never holds; without them the answer is 407 (section
// 15.5.8). A trusted request:
//   - names a resource of the own MC service provider (step 2), in absolute-form (RFC 9112 section 3.2.2), by the
//     Host of an origin-form request or the :authority of HTTP/2 (RFC 9113 section 8.3.1): the authority of one of the
//     configured servers (the GMS, CMS, LMS, KMS, IdMS and the MCData content server, message store and notification
//     server), or one under which the UEs address this proxy, with the server's path prefix; the provider has no
//     partner (step 1), so any other authority is refused with 403;
//   - is passed on as a reverse proxy with any path of the server (the network entities' resources included) and its
//     header fields: the X-3GPP-Asserted-Identity the entity inserted (annex A.2.1.3) and its Authorization, without
//     Proxy-Authorization (a hop-by-hop field).
func trustedHandlerWith(endpoints map[string]string, public []string, transport http.RoundTripper, options trustedOptions) (http.Handler, error) {
	if options.clientID == "" || options.secret == "" {
		return nil, errors.New("the proxy for trusted entities requires server_client_id and server_secret")
	}
	if options.limit <= 0 {
		return nil, errors.New("the proxy for trusted entities requires a positive request body limit")
	}
	served := map[string]string{} // authority -> role
	proxies := map[string]*httputil.ReverseProxy{}
	for _, role := range []string{"gms", "cms", "lms", "kms", "idms", "content", "msgstore", "notification"} {
		if endpoints[role] == "" {
			continue
		}
		target, err := url.Parse(endpoints[role])
		if err != nil || target.Scheme != "https" || target.Host == "" || target.User != nil || target.RawQuery != "" || target.Fragment != "" || (target.Path != "" && target.Path != "/") {
			return nil, fmt.Errorf("%s requires an HTTPS origin URL", role)
		}
		served[normalAuthority("https", target.Host)] = role
		proxies[role] = &httputil.ReverseProxy{
			Transport: transport,
			Rewrite: func(proxyRequest *httputil.ProxyRequest) {
				proxyRequest.SetURL(target)
				proxyRequest.Out.URL.Path, proxyRequest.Out.URL.RawPath = proxyRequest.In.URL.Path, proxyRequest.In.URL.RawPath
				proxyRequest.Out.Header.Del("Forwarded")
				proxyRequest.SetXForwarded()
				// The entity named the server itself: its own URIs stay as they are.
				proxyRequest.Out.Header.Set("X-Forwarded-Host", proxyRequest.In.Host)
			},
			ErrorHandler: func(writer http.ResponseWriter, request *http.Request, err error) {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					http.Error(writer, "request body too large", http.StatusRequestEntityTooLarge)
					return
				}
				http.Error(writer, "upstream unavailable", http.StatusBadGateway)
			},
		}
	}
	own := map[string]bool{}
	for _, authority := range public {
		if authority == "" || strings.ContainsAny(authority, "/@?# ") {
			return nil, fmt.Errorf("public_authorities: %q is not a host[:port]", authority)
		}
		own[normalAuthority("https", authority)] = true
	}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet && !request.URL.IsAbs() && (request.URL.Path == "/healthz" || request.URL.Path == "/readyz") {
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte("{\"ready\":true}\n"))
			return
		}
		if !trustedEntity(request, options) {
			writer.Header().Set("Proxy-Authenticate", trustedRealm)
			http.Error(writer, "proxy authentication required", http.StatusProxyAuthRequired)
			return
		}
		authority := request.Host
		if request.URL.IsAbs() {
			if request.URL.Scheme != "https" || request.URL.User != nil {
				http.Error(writer, "no server of this MC service provider", http.StatusForbidden)
				return
			}
			authority = request.URL.Host
		}
		authority = normalAuthority("https", authority)
		target := &url.URL{Path: request.URL.Path, RawPath: request.URL.RawPath, RawQuery: request.URL.RawQuery}
		role := served[authority]
		if own[authority] {
			// A URI of a server at a path prefix of this proxy (a file URL of the content server, for one).
			role = ""
			for name := range proxies {
				if prefix := "/" + name + "/"; strings.HasPrefix(target.Path, prefix) {
					role = name
					target.Path = strings.TrimPrefix(target.Path, "/"+name)
					target.RawPath = strings.TrimPrefix(target.RawPath, "/"+name)
				}
			}
		}
		if role == "" {
			http.Error(writer, "no server of this MC service provider", http.StatusForbidden)
			return
		}
		if target.Path == "" || path.Clean(target.Path) != target.Path && path.Clean(target.Path)+"/" != target.Path {
			http.Error(writer, "invalid path", http.StatusBadRequest)
			return
		}
		forwarded := request.Clone(request.Context())
		forwarded.URL, forwarded.Host, forwarded.RequestURI = target, authority, ""
		if request.ContentLength > options.limit {
			http.Error(writer, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		forwarded.Body = http.MaxBytesReader(writer, request.Body, options.limit)
		proxies[role].ServeHTTP(writer, forwarded)
	}), nil
}

// ------------------------------------------------------------------------------
// Helper: whether the request carries the trusted entities' credentials in Proxy-Authorization (RFC 9110 section
// 11.7.2, the Basic scheme of RFC 7617).
func trustedEntity(request *http.Request, options trustedOptions) bool {
	probe := &http.Request{Header: http.Header{"Authorization": request.Header.Values("Proxy-Authorization")}}
	if len(request.Header.Values("Proxy-Authorization")) != 1 {
		return false
	}
	user, password, ok := probe.BasicAuth()
	return ok && subtle.ConstantTimeCompare([]byte(user), []byte(options.clientID)) == 1 &&
		subtle.ConstantTimeCompare([]byte(password), []byte(options.secret)) == 1
}
