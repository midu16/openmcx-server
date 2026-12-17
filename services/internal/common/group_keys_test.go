//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ------------------------------------------------------------------------------
// TS 33.180 clause 5.7.2: the GMS provides the GKTP of a protected group's GMK only to an MC service server with
// its credentials, for a member (an MCVideo ID as an MCVideo member); a poll with the current GMK-ID costs no key
// operation; the GMK and RAND have 128 bits with an NTP activation time (TS 33.180 annex E.6.4); the GMK is
// persisted privately and kept at a restart, rotated at expiry and at a membership change with an ordered
// activation time, and unsafe or corrupt key files fail closed.
func TestGroupKeyAccessPersistenceAndRotation(test *testing.T) {
	now := time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC)
	var kmsRequests atomic.Int32
	kms := testKeyServer(test, &kmsRequests)
	defer kms.Close()
	svc := &service{dataDir: test.TempDir(), now: func() time.Time { return now }, cfg: Config{ServerClientID: "server", ServerSecret: "secret", ServiceURI: "sip:mcptt@example.org", Issuer: kms.URL, KeyClients: []KeyClient{testGMSKeyClient}, Endpoints: Endpoints{KMS: kms.URL, GMS: "https://gms.example.org"}, Users: []User{{MCPTTID: "sip:alice@example.org", MCVideoID: "sip:alice.video@example.org"}, {MCPTTID: "sip:bob@example.org", MCVideoID: "sip:bob.video@example.org"}}, Groups: []Group{{ID: "sip:group@example.org", Members: []string{"sip:alice@example.org"}, ProtectMedia: true, MCVideo: &GroupMCVideo{Members: []string{"sip:alice.video@example.org"}}}}}}
	var operations []map[string]any
	svc.keyTool = func(in map[string]any) (json.RawMessage, error) {
		operations = append(operations, in)
		return json.RawMessage(`{"document":"<group>encrypted-recipient-payload</group>"}`), nil
	}
	handler := newGroupKeyHandler(svc, kms.Client(), time.Hour)
	call := func(handler http.HandlerFunc, user string, auth bool, knownKey ...uint32) *httptest.ResponseRecorder {
		request := httptest.NewRequest("GET", "/internal/gktp?group_id=sip%3Agroup%40example.org&user_id="+user, nil)
		if len(knownKey) > 0 {
			query := request.URL.Query()
			query.Set("known_document_id", strconv.FormatUint(uint64(knownKey[0]), 10))
			request.URL.RawQuery = query.Encode()
		}
		if auth {
			asNetworkEntity(request, "server", "secret", "sip:mcptt@example.org")
		}
		recorder := httptest.NewRecorder()
		handler(recorder, request)
		return recorder
	}
	if recorder := call(handler, "sip:alice@example.org", false); recorder.Code != 403 {
		test.Fatalf("missing auth = %d", recorder.Code)
	}
	if recorder := call(handler, "sip:bob@example.org", true); recorder.Code != 403 {
		test.Fatalf("nonmember = %d", recorder.Code)
	}
	// An MCVideo ID gets the group's GMK only as one of its MCVideo members.
	if recorder := call(handler, "sip:bob.video@example.org", true); recorder.Code != 403 {
		test.Fatalf("MCVideo nonmember = %d", recorder.Code)
	}
	if len(operations) != 0 {
		test.Fatal("unauthorized native key operation")
	}
	if recorder := call(handler, "sip:alice@example.org", true); recorder.Code != 200 || strings.Contains(recorder.Body.String(), "key_hex") {
		test.Fatalf("key fetch = %d %s", recorder.Code, recorder.Body.String())
	}
	if len(operations) != 1 {
		test.Fatal("missing native encapsulation")
	}
	first := operations[0]
	beforePoll := kmsRequests.Load()
	if recorder := call(handler, "sip:alice@example.org", true, first["csb_id"].(uint32)); recorder.Code != http.StatusNotModified || recorder.Body.Len() != 0 {
		test.Fatalf("unchanged poll = %d %s", recorder.Code, recorder.Body.String())
	}
	if len(operations) != 1 || kmsRequests.Load() != beforePoll {
		test.Fatal("unchanged poll invoked native crypto or KMS")
	}
	if first["valid_from"] != uint64(now.Unix()) || first["ntp_seconds"] != uint64(now.Unix()+2208988800) {
		test.Fatal("validity must be Unix seconds and MIKEY timestamp NTP")
	}
	if len(first["key_hex"].(string)) != 32 || len(first["random_hex"].(string)) != 32 {
		test.Fatal("GMK and RAND must have 128 bits")
	}
	restarted := newGroupKeyHandler(svc, kms.Client(), time.Hour)
	if recorder := call(restarted, "sip:alice@example.org", true); recorder.Code != 200 {
		test.Fatal("restart fetch failed")
	}
	if operations[1]["key_hex"] != first["key_hex"] || operations[1]["csb_id"] != first["csb_id"] {
		test.Fatal("restart replaced live GMK")
	}
	now = now.Add(time.Hour)
	if recorder := call(restarted, "sip:alice@example.org", true); recorder.Code != 200 {
		test.Fatal("rotation fetch failed")
	}
	if operations[2]["key_hex"] == first["key_hex"] || operations[2]["csb_id"] == first["csb_id"] {
		test.Fatal("expired GMK not rotated")
	}
	old := operations[2]["key_hex"]
	svc.cfg.Groups[0].Members = append(svc.cfg.Groups[0].Members, "sip:bob@example.org")
	if recorder := call(restarted, "sip:bob@example.org", true); recorder.Code != 503 {
		test.Fatal("same-second rotation must wait for an ordered activation time")
	}
	now = now.Add(time.Second)
	if recorder := call(restarted, "sip:bob@example.org", true, operations[2]["csb_id"].(uint32)); recorder.Code != 200 {
		test.Fatal("new member key failed")
	}
	if operations[3]["key_hex"] == old {
		test.Fatal("membership change did not rotate GMK")
	}
	files, _ := filepath.Glob(filepath.Join(svc.dataDir, "group-key-*.json"))
	if len(files) != 1 {
		test.Fatal("missing persisted GMK")
	}
	info, _ := os.Stat(files[0])
	if info.Mode().Perm() != 0600 {
		test.Fatal("GMK permissions")
	}
	if err := os.Chmod(files[0], 0644); err != nil {
		test.Fatal(err)
	}
	if recorder := call(restarted, "sip:alice@example.org", true); recorder.Code != 503 || !strings.Contains(recorder.Body.String(), "group_key_permissions_invalid") {
		test.Fatal("unsafe key permissions accepted or error hidden")
	}
	if err := os.Chmod(files[0], 0600); err != nil {
		test.Fatal(err)
	}
	if err := os.WriteFile(files[0], []byte("broken"), 0600); err != nil {
		test.Fatal(err)
	}
	if recorder := call(restarted, "sip:alice@example.org", true); recorder.Code != 503 {
		test.Fatalf("corrupt state must fail closed: %d", recorder.Code)
	}
}

// ------------------------------------------------------------------------------
// TS 24.281 clause 4.7.1 with TS 33.180 clause 5.7.2: an MCVideo server asks for the GMK of its user's MCVideo ID,
// which is delivered to MCVideo members only, and encapsulated for that identity.
func TestGroupKeyForMCVideoMember(test *testing.T) {
	now := time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC)
	kms := testKeyServer(test, nil)
	defer kms.Close()
	svc := &service{dataDir: test.TempDir(), now: func() time.Time { return now }, cfg: Config{ServerClientID: "server", ServerSecret: "secret", ServiceURI: "sip:mcptt@example.org", Issuer: kms.URL, KeyClients: []KeyClient{testGMSKeyClient}, Endpoints: Endpoints{KMS: kms.URL, GMS: "https://gms.example.org"},
		Users:  []User{{MCPTTID: "sip:alice@example.org", MCVideoID: "sip:alice.video@example.org"}, {MCPTTID: "sip:bob@example.org", MCVideoID: "sip:bob.video@example.org"}},
		Groups: []Group{{ID: "sip:group@example.org", Members: []string{"sip:alice@example.org", "sip:bob@example.org"}, ProtectMedia: true, MCVideo: &GroupMCVideo{Members: []string{"sip:alice.video@example.org"}}}}}}
	var recipients []any
	svc.keyTool = func(in map[string]any) (json.RawMessage, error) {
		recipients = append(recipients, in["recipient"])
		return json.RawMessage(`{"document":"<group>encrypted-recipient-payload</group>"}`), nil
	}
	handler := newGroupKeyHandler(svc, kms.Client(), time.Hour)
	for user, want := range map[string]int{"sip:alice.video@example.org": 200, "sip:bob.video@example.org": 403} {
		request := httptest.NewRequest("GET", "/internal/gktp?group_id=sip%3Agroup%40example.org&user_id="+user, nil)
		asNetworkEntity(request, "server", "secret", "sip:mcptt@example.org")
		recorder := httptest.NewRecorder()
		handler(recorder, request)
		if recorder.Code != want {
			test.Fatalf("%s = %d want %d", user, recorder.Code, want)
		}
	}
	if len(recipients) != 1 || recipients[0] != "sip:alice.video@example.org" {
		test.Fatalf("one encapsulation for the MCVideo ID expected, got %v", recipients)
	}
}

// ------------------------------------------------------------------------------
// TS 33.180 clause 7.3.5: "the group-broadcast group ID is predefined and assigned a GMK", given by the GMS to the
// members of the group (clause 7.3.1): those of its subordinate groups (TS 23.379 clause 10.6.2.5.2.1), whom its
// calls reach, as well as its own; a user of neither is refused.
func TestGroupKeyForGroupBroadcastSubordinateMember(test *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	kms := testKeyServer(test, nil)
	defer kms.Close()
	svc := &service{dataDir: test.TempDir(), now: func() time.Time { return now }, cfg: Config{ServerClientID: "server", ServerSecret: "secret", ServiceURI: "sip:mcptt@example.org", Issuer: kms.URL, KeyClients: []KeyClient{testGMSKeyClient}, Endpoints: Endpoints{KMS: kms.URL, GMS: "https://gms.example.org"},
		Users: []User{{MCPTTID: "sip:alice@example.org"}, {MCPTTID: "sip:bob@example.org"}, {MCPTTID: "sip:carol@example.org"}, {MCPTTID: "sip:dave@example.org"}},
		Groups: []Group{
			{ID: "sip:first@example.org", Members: []string{"sip:alice@example.org", "sip:bob@example.org"}, ProtectMedia: true},
			{ID: "sip:second@example.org", Members: []string{"sip:carol@example.org"}, ProtectMedia: true},
			{ID: "sip:all@example.org", Type: "group-broadcast", SubordinateGroups: []string{"sip:first@example.org", "sip:second@example.org"}, Members: []string{"sip:alice@example.org"}, ProtectMedia: true},
		}}}
	svc.keyTool = func(in map[string]any) (json.RawMessage, error) {
		return json.RawMessage(`{"document":"<group>encrypted-recipient-payload</group>"}`), nil
	}
	handler := newGroupKeyHandler(svc, kms.Client(), time.Hour)
	for user, want := range map[string]int{"sip:alice@example.org": 200, "sip:bob@example.org": 200, "sip:carol@example.org": 200, "sip:dave@example.org": 403} {
		request := httptest.NewRequest("GET", "/internal/gktp?group_id=sip%3Aall%40example.org&user_id="+url.QueryEscape(user), nil)
		asNetworkEntity(request, "server", "secret", "sip:mcptt@example.org")
		recorder := httptest.NewRecorder()
		handler(recorder, request)
		if recorder.Code != want {
			test.Fatalf("%s = %d want %d", user, recorder.Code, want)
		}
	}
}

// ------------------------------------------------------------------------------
// TS 33.180 clause 5.7 with TS 24.481 clause 6.3.14: a temporary group is keyed for the members of its constituent
// groups in each service: an MCVideo server asking for its user's MCVideo ID gets the GMK when that ID is an MCVideo
// member of a constituent group, and a non-member is refused.
func TestGroupKeyForTemporaryGroupMCVideoMember(test *testing.T) {
	now := time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC)
	kms := testKeyServer(test, nil)
	defer kms.Close()
	svc := &service{dataDir: test.TempDir(), now: func() time.Time { return now }, cfg: Config{ServerClientID: "server", ServerSecret: "secret", ServiceURI: "sip:mcptt@example.org", Issuer: kms.URL, KeyClients: []KeyClient{testGMSKeyClient}, Endpoints: Endpoints{KMS: kms.URL, GMS: "https://gms.example.org"},
		Users: []User{{MCPTTID: "sip:alice@example.org", MCVideoID: "sip:alice.video@example.org"},
			{MCPTTID: "sip:bob@example.org", MCVideoID: "sip:bob.video@example.org"},
			{MCPTTID: "sip:carol@example.org", MCVideoID: "sip:carol.video@example.org"}},
		Groups: []Group{
			{ID: "sip:a@example.org", Members: []string{"sip:alice@example.org"}, ProtectMedia: true, MCVideo: &GroupMCVideo{Members: []string{"sip:alice.video@example.org"}}},
			{ID: "sip:b@example.org", Members: []string{"sip:bob@example.org"}, ProtectMedia: true, MCVideo: &GroupMCVideo{Members: []string{"sip:bob.video@example.org"}}},
			{ID: "sip:t@example.org", ProtectMedia: true, TemporaryConstituents: []string{"sip:a@example.org", "sip:b@example.org"}}}}}
	svc.keyTool = func(in map[string]any) (json.RawMessage, error) {
		return json.RawMessage(`{"document":"<group>encrypted-recipient-payload</group>"}`), nil
	}
	handler := newGroupKeyHandler(svc, kms.Client(), time.Hour)
	for user, want := range map[string]int{"sip:alice.video@example.org": 200, "sip:bob.video@example.org": 200,
		"sip:carol.video@example.org": 403, "sip:alice@example.org": 200} {
		request := httptest.NewRequest("GET", "/internal/gktp?group_id=sip%3At%40example.org&user_id="+url.QueryEscape(user), nil)
		asNetworkEntity(request, "server", "secret", "sip:mcptt@example.org")
		recorder := httptest.NewRecorder()
		handler(recorder, request)
		if recorder.Code != want {
			test.Fatalf("%s = %d want %d (%s)", user, recorder.Code, want, recorder.Body.String())
		}
	}
	if group, _ := svc.group("sip:t@example.org"); group.MCVideo != nil {
		test.Fatalf("the stored temporary group was changed: %+v", group.MCVideo)
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clauses 7.7.2 (p6 b)) and 7.7.8 with TS 33.180 clause 7.3.3.2: while a group is a constituent group of a
// temporary group with protected media, its GKTP document carries the temporary group's GMK (the one the temporary
// group's own GKTP document carries) in an <on-network-regrouped-GKTPs> for it, to a member of the temporary group;
// the document identifier changes with it, so that a poll with the former one gets the new document. Without the
// regroup (or with the temporary group unprotected) only the group's own GMK; no MKFC is ever made (TS 33.180 annex
// H.1).
func TestGroupKeyRegroupedGKTPs(test *testing.T) {
	now := time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC)
	kms := testKeyServer(test, nil)
	defer kms.Close()
	temporary := Group{ID: "sip:t@example.org", ProtectMedia: true, TemporaryConstituents: []string{"sip:a@example.org", "sip:b@example.org"}}
	constituent := Group{ID: "sip:a@example.org", Members: []string{"sip:alice@example.org"}, ProtectMedia: true}
	svc := &service{dataDir: test.TempDir(), now: func() time.Time { return now }, cfg: Config{ServerClientID: "server", ServerSecret: "secret", ServiceURI: "sip:mcptt@example.org", Issuer: kms.URL, KeyClients: []KeyClient{testGMSKeyClient}, Endpoints: Endpoints{KMS: kms.URL, GMS: "https://gms.example.org"},
		Users:  []User{{MCPTTID: "sip:alice@example.org"}, {MCPTTID: "sip:bob@example.org"}},
		Groups: []Group{constituent, {ID: "sip:b@example.org", Members: []string{"sip:bob@example.org"}, ProtectMedia: true}, temporary}}}
	var operations []map[string]any
	svc.keyTool = func(in map[string]any) (json.RawMessage, error) {
		operations = append(operations, in)
		return json.RawMessage(`{"document":"<group>encrypted-recipient-payload</group>"}`), nil
	}
	handler := newGroupKeyHandler(svc, kms.Client(), time.Hour)
	ask := func(group string, known uint32) (int, map[string]any) {
		target := "/internal/gktp?group_id=" + url.QueryEscape(group) + "&user_id=sip%3Aalice%40example.org"
		if known != 0 {
			target += "&known_document_id=" + strconv.FormatUint(uint64(known), 10)
		}
		request := httptest.NewRequest("GET", target, nil)
		asNetworkEntity(request, "server", "secret", "sip:mcptt@example.org")
		recorder := httptest.NewRecorder()
		handler(recorder, request)
		var body map[string]any
		_ = json.Unmarshal(recorder.Body.Bytes(), &body)
		return recorder.Code, body
	}
	code, plain := ask("sip:a@example.org", 0)
	if code != 200 || operations[0]["regrouped"] != nil || plain["document_id"] != plain["key_id"] {
		test.Fatalf("not regrouped = %d %v %v", code, plain, operations[0]["regrouped"])
	}
	// The regroup marks the constituent group (<on-network-regrouped>).
	svc.cfg.Groups[0].RegroupedBy = regroupMark(temporary, "sip:alice@example.org")
	code, regrouped := ask("sip:a@example.org", uint32(plain["document_id"].(float64)))
	if code != 200 || regrouped["key_id"] != plain["key_id"] || regrouped["document_id"] == plain["document_id"] {
		test.Fatalf("regrouped = %d %v", code, regrouped)
	}
	entries, _ := operations[1]["regrouped"].([]map[string]any)
	if len(entries) != 1 || entries[0]["group_id"] != "sip:t@example.org" || operations[1]["group_id"] != "sip:a@example.org" {
		test.Fatalf("regrouped GKTPs = %v", operations[1]["regrouped"])
	}
	if _, has := operations[1]["mkfc"]; has {
		test.Fatal("an MKFC was made")
	}
	if code, _ := ask("sip:a@example.org", uint32(regrouped["document_id"].(float64))); code != http.StatusNotModified {
		test.Fatalf("unchanged regrouped poll = %d", code)
	}
	// The temporary group's own GKTP document carries the same GMK.
	if code, _ := ask("sip:t@example.org", 0); code != 200 || operations[2]["key_hex"] != entries[0]["key_hex"] || operations[2]["csb_id"] != entries[0]["csb_id"] {
		test.Fatalf("temporary group GMK = %d %v", code, operations[2])
	}
	// A temporary group without protected media: no regrouped GKTP.
	svc.cfg.Groups[2].ProtectMedia = false
	if code, body := ask("sip:a@example.org", 0); code != 200 || operations[3]["regrouped"] != nil || body["document_id"] != body["key_id"] {
		test.Fatalf("unprotected temporary group = %d %v", code, operations[3]["regrouped"])
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.7.11 c), d): the GMK of a group with protected media is generated when its group document is
// created (an XCAP PUT, a provisioning, the GMS starting with configured groups), before any request for it, and
// kept by the first request; a group without protected media gets none.
func TestGroupKeyGeneratedAtGroupCreation(test *testing.T) {
	now := time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC)
	svc := &service{dataDir: test.TempDir(), now: func() time.Time { return now }, cfg: Config{
		Groups: []Group{{ID: "sip:p@example.org", ProtectMedia: true}, {ID: "sip:c@example.org"}}}}
	svc.generateStartupGroupKeys()
	path := groupKeyPath(svc.dataDir, "sip:p@example.org")
	raw, err := os.ReadFile(path)
	if err != nil {
		test.Fatalf("no GMK at the group's creation: %v", err)
	}
	if _, err := os.Stat(groupKeyPath(svc.dataDir, "sip:c@example.org")); !os.IsNotExist(err) {
		test.Fatal("a GMK for a group without protected media")
	}
	var record groupKeyRecord
	if json.Unmarshal(raw, &record) != nil || record.GroupID != "sip:p@example.org" {
		test.Fatalf("GMK record %s", raw)
	}
	group, _ := svc.group("sip:p@example.org")
	epoch, err := groupKeyEpoch(svc.dataDir, group, uint64(now.Add(time.Minute).Unix()), groupKeyLifetime)
	if err != nil || epoch.ID != record.ID || epoch.Key != record.Key {
		test.Fatalf("the first request replaced the GMK made at creation: %v", err)
	}
}

// ------------------------------------------------------------------------------
// TS 33.180 clause 5.7.2: GKTP requests may come at once; the KMS client made by the first is shared without a
// data race (run with -race).
func TestGroupKeyRequestsShareKMSClient(test *testing.T) {
	now := time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC)
	kms := testKeyServer(test, nil)
	defer kms.Close()
	svc := &service{dataDir: test.TempDir(), now: func() time.Time { return now }, gmsKMSClient: kms.Client(),
		cfg: Config{ServerClientID: "server", ServerSecret: "secret", ServiceURI: "sip:mcptt@example.org", Issuer: kms.URL, KeyClients: []KeyClient{testGMSKeyClient},
			Endpoints: Endpoints{KMS: kms.URL, GMS: "https://gms.example.org"}, Users: []User{{MCPTTID: "sip:alice@example.org"}},
			Groups: []Group{{ID: "sip:group@example.org", Members: []string{"sip:alice@example.org"}, ProtectMedia: true}}}}
	svc.keyTool = func(map[string]any) (json.RawMessage, error) {
		return json.RawMessage(`{"document":"<group>encrypted-recipient-payload</group>"}`), nil
	}
	handler := newGroupKeyHandler(svc, nil, time.Hour)
	request := func(group string) int {
		httpRequest := httptest.NewRequest("GET", "/internal/gktp?group_id="+url.QueryEscape(group)+"&user_id=sip%3Aalice%40example.org", nil)
		asNetworkEntity(httpRequest, "server", "secret", "sip:mcptt@example.org")
		recorder := httptest.NewRecorder()
		handler(recorder, httpRequest)
		return recorder.Code
	}
	var wait sync.WaitGroup
	var local atomic.Int64
	for range 4 {
		wait.Go(func() {
			if request("sip:group@example.org") == http.StatusOK {
				local.Add(1)
			}
		})
	}
	wait.Wait()
	if local.Load() != 4 {
		test.Fatalf("%d of 4 local GKTP requests served", local.Load())
	}
}

// The GMS's key management client in these tests.
var testGMSKeyClient = KeyClient{ClientID: "gms-key", Secret: "gms-secret", Identity: "https://gms.example.org/xcap-root/org.openmobilealliance.groups", Scope: scopePTTKeys}

// ------------------------------------------------------------------------------
// Helper: an HTTPS server that is the IdMS (its discovery document and the client credentials grant of
// testGMSKeyClient) and the KMS (annex D.2 init and keyprov of the GMS URI with that token); it counts the KMS
// requests when count is not nil.
func testKeyServer(test *testing.T, count *atomic.Int32) *httptest.Server {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(writer, 200, map[string]string{"issuer": server.URL, "token_endpoint": server.URL + "/token"})
			return
		case "/token":
			client, secret, ok := request.BasicAuth()
			if !ok || client != "gms-key" || secret != "gms-secret" || request.FormValue("grant_type") != "client_credentials" || request.FormValue("scope") != scopePTTKeys {
				test.Errorf("invalid client credentials grant")
				writer.WriteHeader(401)
				return
			}
			writeJSON(writer, 200, map[string]any{"access_token": "gms-token", "token_type": "Bearer", "expires_in": 300})
			return
		}
		if count != nil {
			count.Add(1)
		}
		gms := "/keymanagement/identity/v1/keyprov/" + url.PathEscape(testGMSKeyClient.Identity)
		if request.Header.Get("Authorization") != "Bearer gms-token" || request.Method != "POST" ||
			(request.URL.Path != "/keymanagement/identity/v1/init" && request.URL.EscapedPath() != gms) {
			test.Errorf("invalid KMS access %s %s", request.Method, request.URL.EscapedPath())
			writer.WriteHeader(401)
			return
		}
		writer.Header().Set("Content-Type", "application/xml")
		_, _ = writer.Write([]byte("<KmsResponse/>"))
	}))
	return server
}
