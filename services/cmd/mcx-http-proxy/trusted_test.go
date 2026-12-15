//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// ------------------------------------------------------------------------------
// TS 24.482 annex A.2.2.3 (the HTTP proxy for trusted entities): with the trusted entities' Proxy-Authorization, a
// request for a server of the own MC service provider (absolute-form, origin-form with its Host, or a URI of a server
// at a path prefix of the proxy) reaches that server with any of its paths, with X-3GPP-Asserted-Identity and the
// Authorization the entity sent, and without Proxy-Authorization; without the credentials the answer is 407, for
// another authority 403.
func TestTrustedEntities(test *testing.T) {
	upstream := func(role string) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, forwarded *http.Request) {
			if forwarded.Header.Get("Proxy-Authorization") != "" {
				test.Error("Proxy-Authorization passed on")
			}
			writer.Header().Set("X-Seen", role+" "+forwarded.URL.RequestURI()+" "+forwarded.Header.Get("X-3GPP-Asserted-Identity")+" "+
				forwarded.Header.Get("Authorization"))
		}))
	}
	cms, content := upstream("cms"), upstream("content")
	defer cms.Close()
	defer content.Close()
	handler, err := trustedHandlerWith(map[string]string{"cms": cms.URL, "content": content.URL}, []string{"http-proxy:8443"},
		cms.Client().Transport, trustedOptions{clientID: "server", secret: "secret", limit: 1 << 20})
	if err != nil {
		test.Fatal(err)
	}
	cmsAuthority, _ := url.Parse(cms.URL)
	serve := func(target, host string, credentials bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest("GET", target, nil)
		if host != "" {
			request.Host = host
		}
		request.Header.Set("X-3GPP-Asserted-Identity", `"sip:mcptt@mcx.test"`)
		request.Header.Set("Authorization", "Basic c2VydmVyOnNlY3JldA==")
		if credentials {
			request.Header.Set("Proxy-Authorization", "Basic c2VydmVyOnNlY3JldA==")
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	for _, tc := range []struct{ target, host, want string }{
		{cms.URL + "/internal/user?mcptt_id=a", "", "cms /internal/user?mcptt_id=a"},
		{"/internal/configuration-document?auid=x", cmsAuthority.Host, "cms /internal/configuration-document?auid=x"},
		{"https://http-proxy:8443/content/mcdata/files/1/a.txt", "", "content /mcdata/files/1/a.txt"},
	} {
		recorder := serve(tc.target, tc.host, true)
		if want := tc.want + ` "sip:mcptt@mcx.test" Basic c2VydmVyOnNlY3JldA==`; recorder.Code != 200 || recorder.Header().Get("X-Seen") != want {
			test.Errorf("%s: %d %q, want %q", tc.target, recorder.Code, recorder.Header().Get("X-Seen"), want)
		}
	}
	if recorder := serve(cms.URL+"/internal/user", "", false); recorder.Code != http.StatusProxyAuthRequired ||
		recorder.Header().Get("Proxy-Authenticate") == "" {
		test.Errorf("without credentials: %d", recorder.Code)
	}
	for _, target := range []string{"https://other.test/internal/user", "https://http-proxy:8443/idms/token", "http://" + cmsAuthority.Host + "/a"} {
		if recorder := serve(target, "", true); recorder.Code != http.StatusForbidden {
			test.Errorf("%s: %d, want 403", target, recorder.Code)
		}
	}
	if _, err := trustedHandlerWith(map[string]string{"cms": cms.URL}, nil, cms.Client().Transport, trustedOptions{limit: 1}); err == nil {
		test.Error("a proxy for trusted entities without credentials accepted")
	}
}
