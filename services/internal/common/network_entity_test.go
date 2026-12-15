//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// The public service identity of the MC server in the test configurations (testConfig).
const testServerIdentity = "https://mcx.test"

// ------------------------------------------------------------------------------
// Helper: the request as an HTTP client in a network entity of this system sends it (TS 24.482 annex A.2.1.3): the
// servers' client credentials and its identity in X-3GPP-Asserted-Identity.
func asNetworkEntity(request *http.Request, user, password, identity string) {
	request.SetBasicAuth(user, password)
	request.Header.Set(assertedIdentityHeader, strconv.Quote(identity))
}

// ------------------------------------------------------------------------------
// TS 24.482 annex A.2.3: the internal interface takes a network entity of this system only: the servers' client
// credentials with the X-3GPP-Asserted-Identity of one of this system's MC service servers; HTTP Basic credentials
// alone (step 1), an identity the system does not have, an identity without the credentials, wrong credentials and
// a second identity are refused with 403.
func TestInternalInterfaceTakesNetworkEntitiesOnly(test *testing.T) {
	cfg := testConfig()
	key := testKey(test)
	handler := roleHandler(test, RoleCMS, cfg, key, test.TempDir())
	target := "/internal/user?mcptt_id=" + "sip%3Aalice%40mcx.test"
	send := func(prepare func(*http.Request)) int {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		prepare(request)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder.Code
	}
	if code := send(func(r *http.Request) { asNetworkEntity(r, cfg.ServerClientID, cfg.ServerSecret, testServerIdentity) }); code != http.StatusOK {
		test.Fatalf("network entity: %d", code)
	}
	for name, prepare := range map[string]func(*http.Request){
		"nothing":           func(*http.Request) {},
		"credentials only":  func(r *http.Request) { r.SetBasicAuth(cfg.ServerClientID, cfg.ServerSecret) },
		"identity only":     func(r *http.Request) { r.Header.Set(assertedIdentityHeader, strconv.Quote(testServerIdentity)) },
		"unknown identity":  func(r *http.Request) { asNetworkEntity(r, cfg.ServerClientID, cfg.ServerSecret, "sip:alice@mcx.test") },
		"wrong credentials": func(r *http.Request) { asNetworkEntity(r, cfg.ServerClientID, "wrong", testServerIdentity) },
		"two identities": func(r *http.Request) {
			asNetworkEntity(r, cfg.ServerClientID, cfg.ServerSecret, testServerIdentity)
			r.Header.Add(assertedIdentityHeader, strconv.Quote(testServerIdentity))
		},
	} {
		if code := send(prepare); code != http.StatusForbidden {
			test.Errorf("%s: %d, want 403", name, code)
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.482 annex A.2.1.3: the MCData content server's and message store's requests to a server of this system carry
// X-3GPP-Asserted-Identity (the MCData server's public service identity) and go to the configured home HTTP proxy,
// with the target's authority in Host and the trusted entities' Proxy-Authorization; any other request goes as it is.
func TestNetworkEntityTransport(test *testing.T) {
	var seen []*http.Request
	base := roundTripper(func(request *http.Request) (*http.Response, error) {
		seen = append(seen, request)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
	})
	cfg := testConfig()
	cfg.MCDataService.ServiceURI = "sip:mcdata@mcx.test"
	cfg.Endpoints.ContentInternal = "https://content-server:8443"
	cfg.HTTPProxy = "https://http-proxy:8444"
	transport, err := cfg.NetworkEntityTransport(RoleMsgStore, base)
	if err != nil {
		test.Fatal(err)
	}
	client := &http.Client{Transport: transport}
	for _, target := range []string{"https://content-server:8443/mcdata/files/1/a.txt", "https://admin.example:8443/internal/v1/accounts"} {
		response, err := client.Get(target)
		if err != nil {
			test.Fatal(err)
		}
		_ = response.Body.Close()
	}
	proxied, other := seen[0], seen[1]
	if proxied.URL.Host != "http-proxy:8444" || proxied.Host != "content-server:8443" || proxied.URL.Path != "/mcdata/files/1/a.txt" ||
		proxied.Header.Get(assertedIdentityHeader) != `"sip:mcdata@mcx.test"` || !strings.HasPrefix(proxied.Header.Get("Proxy-Authorization"), "Basic ") {
		test.Fatalf("through the proxy: %s %s %v", proxied.URL, proxied.Host, proxied.Header)
	}
	if other.URL.Host != "admin.example:8443" || other.Header.Get(assertedIdentityHeader) != "" || other.Header.Get("Proxy-Authorization") != "" {
		test.Fatalf("another server: %s %v", other.URL, other.Header)
	}
	cfg.HTTPProxy = "http://http-proxy:8444"
	if _, err := cfg.NetworkEntityTransport(RoleContent, base); err == nil {
		test.Fatal("an http proxy URI was taken")
	}
}

// roundTripper is an http.RoundTripper of a function.
type roundTripper func(*http.Request) (*http.Response, error)

// ------------------------------------------------------------------------------
// Helper: calls the function.
func (send roundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return send(request)
}
