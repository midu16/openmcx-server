//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// Helper: a CMS whose configuration manager is bob, with the requests of the tests below.
type cmsTest struct {
	*testing.T
	cfg     Config
	dir     string
	cms     http.Handler
	restart func()
	send    func(method, path, token, body, mime string, headers ...string) *httptest.ResponseRecorder
	alice   string
	bob     string
}

func newCMSTest(test *testing.T, cfg Config) *cmsTest {
	key := testKey(test)
	cfg.Users[1].ConfigManagement = true
	run := &cmsTest{T: test, cfg: cfg, dir: test.TempDir()}
	run.restart = func() { run.cms = roleHandler(test, RoleCMS, run.cfg, key, run.dir) }
	run.restart()
	run.alice = tokenFor(test, cfg, key, "alice", testNow, cfg.ServerClientID)
	run.bob = tokenFor(test, cfg, key, "bob", testNow, cfg.ServerClientID)
	run.send = func(method, path, token, body, mime string, headers ...string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		request := bearerRequest(method, "/xcap-root/"+path, token, strings.NewReader(body))
		if mime != "" {
			request.Header.Set("Content-Type", mime)
		}
		for i := 0; i+1 < len(headers); i += 2 {
			request.Header.Set(headers[i], headers[i+1])
		}
		run.cms.ServeHTTP(rr, request)
		return rr
	}
	return run
}

// ------------------------------------------------------------------------------
// Helper: sends a request and checks its status.
func (run *cmsTest) want(status int, method, path, token, body, mime string, headers ...string) string {
	run.Helper()
	rr := run.send(method, path, token, body, mime, headers...)
	if rr.Code != status {
		run.Fatalf("%s %s: %d want %d %s", method, path, rr.Code, status, rr.Body.String())
	}
	return rr.Body.String()
}

// ------------------------------------------------------------------------------
// Helper: the user record the MC service servers get, as the JSON they read; index: the profile the client selected.
func (run *cmsTest) internal(claim, id string, index ...string) map[string]any {
	run.Helper()
	rr := httptest.NewRecorder()
	query := url.Values{claim: {id}}
	if len(index) > 0 {
		query.Set("profile_index", index[0])
	}
	request := httptest.NewRequest(http.MethodGet, "/internal/user?"+query.Encode(), nil)
	asNetworkEntity(request, run.cfg.ServerClientID, run.cfg.ServerSecret, testServerIdentity)
	run.cms.ServeHTTP(rr, request)
	user := map[string]any{}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &user) != nil {
		run.Fatalf("internal user %s: %d %s", id, rr.Code, rr.Body.String())
	}
	return user
}

// ------------------------------------------------------------------------------
// Helper: a member of nested JSON objects, nil when absent.
func at(value any, path ...string) any {
	for _, name := range path {
		object, _ := value.(map[string]any)
		value = object[name]
	}
	return value
}

const (
	alicePTT   = "sip:alice@mcx.test"
	aliceData  = "sip:alice.mcdata@mcx.test"
	aliceVideo = "sip:alice.mcvideo@mcx.test"
)

// ------------------------------------------------------------------------------
// TS 24.484 clause 6.3.5.3: a deleted user profile or location document is gone (404) and grants nothing, also after a
// restart; a user without the right and a failed condition are refused; a PUT creates it again (201), and a change of
// the user's configuration brings the configured one back.
func TestCMSDeleteUserDocuments(test *testing.T) {
	for _, testCase := range []struct {
		name, path, mime, claim, id string
		right                       []string // a right of the document in the servers' record
		change                      func(user *User)
	}{
		{"MCPTT user profile", "org.3gpp.mcptt.user-profile/users/" + alicePTT + "/mcptt-user-profile-1.xml", userProfileMIME, "mcptt_id", alicePTT,
			[]string{"private_call", "allow"}, func(user *User) { user.MaxAffiliations = 7 }},
		{"MCVideo user profile", "org.3gpp.mcvideo.user-profile/users/" + aliceVideo + "/mcvideo-user-profile-1.xml", mcvideoProfileMIME, "mcvideo_id", aliceVideo,
			[]string{"mcvideo", "private_call", "allow"}, func(user *User) { user.MCVideo["max_affiliations"] = 7 }},
		{"MCData user profile", "org.3gpp.mcdata.user-profile/users/" + aliceData + "/mcdata-user-profile-1.xml", mcdataProfileMIME, "mcdata_id", aliceData,
			[]string{"mcdata", "transmit_data"}, func(user *User) { user.MCData.MaxData1To1 = 7 }},
		{"location document", locationConfigAUID + "/users/" + alicePTT + "/location-user-config-1.xml", locationConfigMIME, "mcptt_id", alicePTT,
			[]string{"location", "request"}, func(user *User) { user.Location.Configure = false }},
	} {
		test.Run(testCase.name, func(test *testing.T) {
			cfg := mcvideoConfig(mcdataLocationConfig(testConfig()))
			cfg.Users[0].PrivateCall = &PrivateCallPolicy{Allow: true}
			run := newCMSTest(test, cfg)
			granted := func() bool { return at(run.internal(testCase.claim, testCase.id), testCase.right...) == true }
			document := run.want(200, "GET", testCase.path, run.alice, "", "")
			if !granted() {
				test.Fatal("the right is not configured")
			}
			run.want(403, "DELETE", testCase.path, run.alice, "", "")
			run.want(412, "DELETE", testCase.path, run.bob, "", "", "If-Match", `"stale"`)
			run.want(200, "DELETE", testCase.path, run.bob, "", "", "If-Match", documentETag([]byte(document)))
			for range 2 {
				run.want(404, "GET", testCase.path, run.alice, "", "")
				run.want(404, "DELETE", testCase.path, run.bob, "", "")
				if granted() {
					test.Fatal("the deleted document still grants the right")
				}
				run.restart()
			}
			run.want(412, "PUT", testCase.path, run.bob, document, testCase.mime, "If-Match", "*")
			run.want(201, "PUT", testCase.path, run.bob, document, testCase.mime, "If-None-Match", "*")
			if got := run.want(200, "GET", testCase.path, run.alice, "", ""); got != document || !granted() {
				test.Fatalf("not created again: %s", got)
			}
			run.want(200, "PUT", testCase.path, run.bob, document, testCase.mime)
			run.want(200, "DELETE", testCase.path, run.bob, "", "")
			testCase.change(&run.cfg.Users[0])
			run.restart()
			if run.want(200, "GET", testCase.path, run.alice, "", ""); !granted() {
				test.Fatal("the change of the configuration did not supersede the deletion")
			}
		})
	}
}

// ------------------------------------------------------------------------------
// The documents are independent: without the MCPTT user profile the MCData rights stay, and without the MCData one the
// MCPTT rights; a deleted location document shares the location with nobody, at the MCVideo server as well.
func TestCMSDeletedDocumentsAreIndependent(test *testing.T) {
	cfg := mcvideoConfig(mcdataLocationConfig(testConfig()))
	cfg.Users[0].PrivateCall = &PrivateCallPolicy{Allow: true}
	cfg.Users[0].Regroup = true
	run := newCMSTest(test, cfg)
	ptt := "org.3gpp.mcptt.user-profile/users/" + alicePTT + "/mcptt-user-profile-1.xml"
	document := run.want(200, "GET", ptt, run.alice, "", "")
	run.want(200, "DELETE", ptt, run.bob, "", "")
	user := run.internal("mcptt_id", alicePTT)
	if at(user, "private_call", "callable") != false || at(user, "regroup") == true || at(user, "mcdata", "transmit_data") != true {
		test.Fatalf("after the MCPTT user profile: %v", user)
	}
	if user = run.internal("mcdata_id", aliceData); at(user, "regroup") != true {
		test.Fatalf("the MCData regroup right went with the MCPTT user profile: %v", user)
	}
	run.want(201, "PUT", ptt, run.bob, document, userProfileMIME)
	run.want(200, "DELETE", "org.3gpp.mcdata.user-profile/users/"+aliceData+"/mcdata-user-profile-1.xml", run.bob, "", "")
	if user = run.internal("mcdata_id", aliceData); at(user, "regroup") == true || at(user, "mcdata", "transmit_data") == true ||
		at(user, "private_call", "allow") != true {
		test.Fatalf("after the MCData user profile: %v", user)
	}
	run.want(200, "DELETE", locationConfigAUID+"/users/"+alicePTT+"/location-user-config-1.xml", run.bob, "", "")
	run.want(404, "GET", locationConfigAUID+"/users/"+aliceData+"/location-user-config-1.xml", run.alice, "", "")
	user = run.internal("mcptt_id", alicePTT)
	for _, with := range []any{at(user, "location", "share_with"), at(user, "mcvideo", "location", "share_with")} {
		if list, ok := with.([]any); !ok || len(list) != 0 {
			test.Fatalf("shares its location with %v", with)
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 6.3.5.3: the configuration's service configuration cannot be deleted, so that a service always has
// one; deleting a stored one brings it back.
func TestCMSDeleteServiceConfiguration(test *testing.T) {
	run := newCMSTest(test, testConfig())
	for auid := range serviceConfigScopes {
		path := auid + "/global/" + serviceConfigName(auid)
		mime := "application/vnd." + strings.ReplaceAll(strings.TrimPrefix(auid, "org."), ".service-config", "-service-config+xml")
		document := run.want(200, "GET", path, run.alice, "", "")
		if body := run.want(409, "DELETE", path, run.bob, "", ""); !strings.Contains(body, "constraint-failure") {
			test.Fatal(body)
		}
		stored := strings.Replace(document, "</service-configuration-params>", "<!-- stored --></service-configuration-params>", 1)
		run.want(200, "PUT", path, run.bob, stored, mime)
		run.want(403, "DELETE", path, run.alice, "", "")
		run.want(200, "DELETE", path, run.bob, "", "")
		run.restart()
		if got := run.want(200, "GET", path, run.alice, "", ""); got != document {
			test.Fatalf("%s: not the configured document: %s", auid, got)
		}
	}
	run.want(404, "DELETE", "org.3gpp.mcptt.service-config/global/other.xml", run.bob, "", "")
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.3.2.1: a stored MCData user profile document is served and its rights are the servers'; one read
// and stored unchanged changes none of them.
func TestCMSStoredMCDataProfile(test *testing.T) {
	cfg := mcdataLocationConfig(testConfig())
	policy := cfg.Users[0].MCData
	policy.AlertGroups = []string{cfg.Groups[0].ID, "sip:second@mcx.test"}
	policy.EmergencyPrivate = true
	policy.EmergencyPrivateRecipients = []string{"sip:bob.mcdata@mcx.test", "sip:carol.mcdata@mcx.test"}
	policy.EmergencyGroupCancel, policy.ReleaseAnyUser = true, true
	run := newCMSTest(test, cfg)
	path := "org.3gpp.mcdata.user-profile/users/" + aliceData + "/mcdata-user-profile-1.xml"
	before := run.internal("mcdata_id", aliceData)
	document := run.want(200, "GET", path, run.alice, "", "")
	run.want(200, "PUT", path, run.bob, document, mcdataProfileMIME)
	if after := run.internal("mcdata_id", aliceData); !reflect.DeepEqual(before, after) {
		test.Fatalf("the document stored unchanged changes the rights:\n%v\n%v", before["mcdata"], after["mcdata"])
	}
	transmit := `<allow-transmit-data xmlns="urn:3gpp:ns:mcdata:user-profile:1.0">true<`
	changed := strings.NewReplacer(transmit, strings.Replace(transmit, "true", "false", 1),
		"<MaxData1To1>2048<", "<MaxData1To1>512<",
		"<MaxAffiliationsN2>4294967295<", "<MaxAffiliationsN2>3<").Replace(document)
	if !strings.Contains(document, transmit) || !strings.Contains(changed, "<MaxData1To1>512<") {
		test.Fatal(document)
	}
	run.want(403, "PUT", path, run.alice, changed, mcdataProfileMIME)
	run.want(200, "PUT", path, run.bob, changed, mcdataProfileMIME)
	run.restart()
	if got := run.want(200, "GET", path, run.alice, "", ""); got != changed {
		test.Fatalf("served: %s", got)
	}
	if user := run.internal("mcdata_id", aliceData); at(user, "mcdata", "transmit_data") == true || at(user, "mcdata", "max_data_1to1") != 512.0 ||
		at(user, "mcdata", "max_affiliations") != 3.0 {
		test.Fatalf("the stored profile is not applied: %v", user["mcdata"])
	}
	for name, testCase := range map[string]struct {
		old, new, want string
	}{
		"XUI":            {`XUI-URI="` + aliceData + `"`, `XUI-URI="sip:x@mcx.test"`, "Wrong User Profile URI"},
		"index":          {`user-profile-index="1"`, `user-profile-index="2"`, "does not comply with the format"},
		"priority":       {"<RelativePresentationPriority>0<", "<RelativePresentationPriority>256<", "Priority value out of range"},
		"User-Info-ID":   {">000000000000<", ">0000<", "Invalid User Info ID"},
		"MaxAffiliation": {"<MaxAffiliationsN2>4294967295<", "<MaxAffiliationsN2>99999999999999999999<", "cannot be applied"},
		"schema":         {"<Status>true</Status>", "<Status>maybe</Status>", "schema-validation-error"},
	} {
		body := strings.Replace(document, testCase.old, testCase.new, 1)
		if body == document {
			test.Fatalf("%s: nothing to change in %s", name, document)
		}
		if got := run.want(409, "PUT", path, run.bob, body, mcdataProfileMIME); !strings.Contains(got, testCase.want) {
			test.Fatalf("%s: %s", name, got)
		}
	}
	run.want(415, "PUT", path, run.bob, document, userProfileMIME)
	run.want(409, "PUT", strings.Replace(path, "-1.xml", "-2.xml", 1), run.bob, document, mcdataProfileMIME)
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.3.2.6: the ProSe identities, which this system's own documents do not have.
func TestMCDataProfileProSeConstraints(test *testing.T) {
	wrap := func(element string) []byte {
		return []byte(`<mcdata-user-profile xmlns="` + mcdataProfileNS + `" XUI-URI="sip:a@mcx.test" user-profile-index="1">` + element + `</mcdata-user-profile>`)
	}
	for element, phrase := range map[string]string{
		"<DiscoveryGroupID>0000</DiscoveryGroupID>":                   "Invalid Discovery Group ID",
		"<DiscoveryGroupID>0000zz</DiscoveryGroupID>":                 "Invalid Discovery Group ID",
		"<ApplicationLayerGroupID>00000000</ApplicationLayerGroupID>": "Invalid Application Layer Group ID",
		"<DiscoveryGroupID>a1B2c3</DiscoveryGroupID>":                 "",
		"<ApplicationLayerGroupID>a1B2c3</ApplicationLayerGroupID>":   "",
	} {
		err := mcdataProfileConstraints(wrap(element), "sip:a@mcx.test", "mcdata-user-profile-1.xml")
		if (err == nil) != (phrase == "") || err != nil && !strings.Contains(err.Error(), phrase) {
			test.Errorf("%s: %v", element, err)
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.4.3 and 7.4.2.1: the rights of a stored location document are the servers'; a right for some
// users only, which the servers cannot apply, is not taken for all of them.
func TestCMSStoredLocationDocument(test *testing.T) {
	run := newCMSTest(test, mcvideoConfig(mcdataLocationConfig(testConfig())))
	bobPath := locationConfigAUID + "/users/sip:bob@mcx.test/location-user-config-1.xml"
	path := locationConfigAUID + "/users/" + alicePTT + "/location-user-config-1.xml"
	for _, unchanged := range []string{path, bobPath} {
		claim := "sip:" + strings.SplitN(strings.Split(unchanged, "sip:")[1], "/", 2)[0]
		before := at(run.internal("mcptt_id", claim), "location").(map[string]any)
		run.want(200, "PUT", unchanged, run.bob, run.want(200, "GET", unchanged, run.bob, "", ""), locationConfigMIME)
		after := at(run.internal("mcptt_id", claim), "location").(map[string]any)
		if before["share_with"] == nil {
			before["share_with"] = []any{"*"} // the same meaning
		}
		if !reflect.DeepEqual(before, after) {
			test.Fatalf("%s: stored unchanged: %v, before %v", claim, after, before)
		}
	}
	document := func(rules string) string {
		return `<location-user-configuration-data xmlns="` + locationConfigNS + `" domain="mcx.test"><mc-service-id>` + alicePTT +
			`</mc-service-id><cp:ruleset xmlns:cp="` + commonPolicyNS + `">` + rules + `</cp:ruleset></location-user-configuration-data>`
	}
	identity := func(inner string) string { return `<cp:conditions>` + inner + `</cp:conditions>` }
	one := `<cp:identity><cp:one id="sip:bob@mcx.test"/></cp:identity>`
	request := `<allow-request-location-of-users>true</allow-request-location-of-users><allow-request-location-of-groups>true</allow-request-location-of-groups>` +
		`<allow-subscription-on-location-information>true</allow-subscription-on-location-information>`
	share := `<allow-to-share-location-information>true</allow-to-share-location-information>`
	for name, testCase := range map[string]struct {
		conditions, actions string
		request             bool
		share               []string
	}{
		"for all":               {"", request + share, true, []string{"*"}},
		"withdrawn":             {"", strings.ReplaceAll(request+share, "true", "false"), false, []string{}},
		"for one user":          {identity(one), request + share, false, []string{"sip:bob@mcx.test"}},
		"with a validity":       {identity(one + `<cp:validity><cp:from>2026-01-01T00:00:00Z</cp:from><cp:until>2026-01-02T00:00:00Z</cp:until></cp:validity>`), request + share, false, []string{}},
		"one request right":     {"", `<allow-request-location-of-users>true</allow-request-location-of-users>`, false, []string{}},
		"empty list of actions": {"", "", false, []string{}},
	} {
		run.want(200, "PUT", path, run.bob, document(`<cp:rule id="a">`+testCase.conditions+`<cp:actions>`+testCase.actions+`</cp:actions></cp:rule>`), locationConfigMIME)
		user := run.internal("mcptt_id", alicePTT)
		for _, rights := range []any{at(user, "location"), at(user, "mcvideo", "location")} {
			var with []string
			list, _ := at(rights, "share_with").([]any)
			for _, id := range list {
				with = append(with, id.(string))
			}
			if (at(rights, "request") == true) != testCase.request || !slices.Equal(with, testCase.share) || list == nil {
				test.Errorf("%s: %v", name, rights)
			}
		}
	}
	run.want(403, "PUT", path, run.alice, document(""), locationConfigMIME)
	run.want(409, "PUT", path, run.bob, "<x/>", locationConfigMIME)
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.2.1A and 8.2.2.6: a document provisioned for one UE is served in place of the generated one until
// it is deleted; each validation constraint is answered 409 with <constraint-failure>.
func TestCMSStoredUEConfiguration(test *testing.T) {
	run := newCMSTest(test, testConfig())
	path := mcpttUEConfigAUID + "/users/" + alicePTT + "/" + testUE
	generated := run.want(200, "GET", path, run.alice, "", "")
	run.want(409, "DELETE", path, run.bob, "", "")
	stored := strings.Replace(generated, "<Max-Simul-Call-N4>3<", "<Max-Simul-Call-N4>4<", 1)
	if stored == generated {
		test.Fatal(generated)
	}
	run.want(403, "PUT", path, run.alice, stored, mcpttUEConfigMIME)
	run.want(200, "PUT", path, run.bob, stored, mcpttUEConfigMIME)
	run.restart()
	if got := run.want(200, "GET", path, run.alice, "", ""); got != stored {
		test.Fatalf("served: %s", got)
	}
	insert := func(element string) func(string) string {
		return func(doc string) string { return strings.Replace(doc, "<common>", element+"<common>", 1) }
	}
	replace := func(old, new string) func(string) string {
		return func(doc string) string { return strings.Replace(doc, old, new, 1) }
	}
	imei := func(inner string) func(string) string {
		return insert("<mcptt-UE-id><IMEI-range>" + inner + "</IMEI-range></mcptt-UE-id>")
	}
	for name, testCase := range map[string]struct {
		change func(string) string
		want   string // empty: accepted
	}{
		"domain syntax":     {replace(`domain="mcx.test"`, `domain="-mcx..test"`), "syntactically incorrect domain name"},
		"another domain":    {replace(`domain="mcx.test"`, `domain="other.test"`), "unknown domain name"},
		"XUI-URI":           {replace(`domain="mcx.test"`, `domain="mcx.test" XUI-URI="sip:bob@mcx.test"`), "invalid XUI"},
		"no on-network":     {func(doc string) string { return doc[:strings.Index(doc, "<on-network>")] + "</mcptt-UE-configuration>" }, "semantic error"},
		"instance ID":       {insert("<mcptt-UE-id><Instance-ID-URN>urn:gsma:imei:123</Instance-ID-URN></mcptt-UE-id>"), "syntactically incorrect Instance ID URN: urn:gsma:imei:123"},
		"IMEI instance ID":  {insert("<mcptt-UE-id><Instance-ID-URN>urn:gsma:imei:90420156-025763-0</Instance-ID-URN></mcptt-UE-id>"), ""},
		"TAC":               {imei("<TAC>1234567</TAC>"), "syntactically incorrect Type Allocation Code: 1234567"},
		"SNR":               {imei("<TAC>12345678</TAC><SNR>12345</SNR>"), "syntactically incorrect Serial Number: 12345"},
		"SNR range":         {imei("<TAC>12345678</TAC><SNR-range><Low-SNR>000001</Low-SNR><High-SNR>x</High-SNR></SNR-range>"), "syntactically incorrect Serial Number range: x"},
		"IMEI range":        {imei("<TAC>12345678</TAC><SNR-range><Low-SNR>000001</Low-SNR><High-SNR>000009</High-SNR></SNR-range>"), ""},
		"N10":               {replace("<Max-Simul-Call-N10>2<", "<Max-Simul-Call-N10>5<"), "element value out of range"},
		"N4":                {replace("<Max-Simul-Call-N4>3<", "<Max-Simul-Call-N4>0<"), "element value out of range"},
		"N5":                {replace("<Max-Simul-Trans-N5>5<", "<Max-Simul-Trans-N5>0<"), "element value out of range"},
		"group ID":          {replace("<MCPTT-Group-ID>sip:", "<MCPTT-Group-ID>"), "semantic error"},
		"group priority":    {replace("<group-priority-hierarchy>7<", "<group-priority-hierarchy>8<"), "element value out of range"},
		"IPv6Preferred":     {replace("<IPv6Preferred>false<", "<IPv6Preferred>maybe<"), "element value out of range"},
		"Relay-Service":     {replace("<Relay-Service>false<", "<Relay-Service><"), "element value out of range"},
		"undefined element": {insert("<colour/>"), "schema-validation-error"},
		"not well-formed":   {func(doc string) string { return doc[:len(doc)/2] }, "not-well-formed"},
	} {
		body := testCase.change(generated)
		if body == generated {
			test.Fatalf("%s: nothing to change in %s", name, generated)
		}
		rr := run.send("PUT", path, run.bob, body, mcpttUEConfigMIME)
		if testCase.want == "" && rr.Code != 200 || testCase.want != "" && (rr.Code != 409 || !strings.Contains(rr.Body.String(), testCase.want)) {
			test.Errorf("%s: %d %s", name, rr.Code, rr.Body.String())
		}
	}
	run.want(409, "PUT", mcpttUEConfigAUID+"/users/sip:nobody@mcx.test/"+testUE, run.bob, generated, mcpttUEConfigMIME)
	run.want(404, "PUT", mcpttUEConfigAUID+"/users/"+alicePTT+"/other.xml", run.bob, generated, mcpttUEConfigMIME)
	run.want(200, "DELETE", path, run.bob, "", "")
	if got := run.want(200, "GET", path, run.alice, "", ""); got != generated {
		test.Fatalf("not the generated document: %s", got)
	}
}

// ------------------------------------------------------------------------------
// A record that cannot be stored changes nothing: the document stays.
func TestCMSDocumentNotStored(test *testing.T) {
	svc := &service{cfg: mcdataLocationConfig(testConfig()), dataDir: test.TempDir() + "/missing"}
	user := svc.cfg.Users[0]
	if err := svc.setStoredDocument(cmsDocumentKey(mcdataProfileAUID, aliceData, ""), &storedCMSDocument{Deleted: true}); err == nil {
		test.Fatal("stored without a directory")
	}
	raw, _, status := svc.mcdataProfileDocument(aliceData)
	var doc mcdataProfileXML
	if status != http.StatusOK || xml.Unmarshal(raw, &doc) != nil || !svc.effectiveUser(user).MCData.TransmitData {
		test.Fatalf("status %d", status)
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.4.3 and 9.3.2.1: the rights of a stored MCVideo user profile document are the servers'; one
// read and stored unchanged changes none of them; a later change of the configuration supersedes it.
func TestCMSStoredMCVideoProfile(test *testing.T) {
	cfg := mcvideoConfig(testConfig())
	id, team := "sip:alice.mcvideo@mcx.test", cfg.Groups[0].ID
	cfg.Users[0].MCVideo["private_call"] = PrivateCallPolicy{Allow: true, ManualCommencement: true, FirstToAnswer: true,
		Targets:   []string{"sip:bob.mcvideo@mcx.test", "sip:carol.mcvideo@mcx.test"},
		TargetKMS: map[string]string{"sip:carol.mcvideo@mcx.test": "https://kms.other.test"}, IncomingAny: true,
		Emergency: true, EmergencyRecipients: []string{"sip:bob.mcvideo@mcx.test", "sip:carol.mcvideo@mcx.test"},
		EmergencyCancel: true, Alert: true, AlertCancel: true, AmbientLocal: true,
		AlertRecipients: []string{"sip:bob.mcvideo@mcx.test", "sip:carol.mcvideo@mcx.test"}}
	cfg.Users[0].MCVideo["group_call"] = GroupCallPolicy{Emergency: true, EmergencyGroup: team, EmergencyCancel: true,
		Imminent: true, ImminentGroup: team, ImminentCancel: true, Alert: true, AlertGroup: team, AlertCancel: true,
		NonAcknowledgedUsers: true, Priority: 7}
	cfg.Users[0].MCVideo["adhoc_call"] = AdhocCallPolicy{Allow: true, Participation: true, Alert: true}
	cfg.Users[0].MCVideo["affiliation_rules"] = map[string]any{team: map[string]any{}}
	cfg.Users[0].MCVideo["allow_remote_transmit"] = true
	run := newCMSTest(test, cfg)
	path := "org.3gpp.mcvideo.user-profile/users/" + id + "/mcvideo-user-profile-1.xml"
	before := run.internal("mcvideo_id", id)
	document := run.want(200, "GET", path, run.alice, "", "")
	run.want(200, "PUT", path, run.bob, document, mcvideoProfileMIME)
	if after := run.internal("mcvideo_id", id); !reflect.DeepEqual(before, after) {
		test.Fatalf("the document stored unchanged changes the rights:\n%v\n%v", before["mcvideo"], after["mcvideo"])
	}
	carol := "<PrivateCallOnNetwork>" + strings.SplitN(strings.SplitN(document, "<PrivateCallOnNetwork>", 3)[2], "</PrivateCallOnNetwork>", 2)[0] +
		"</PrivateCallOnNetwork>"
	changed := strings.Replace(document, carol, "", 1)
	withdrawn := []string{"allow-private-call", "allow-emergency-group-call", "allow-activate-emergency-alert",
		"allow-adhoc-group-call", "allow-revoke-transmit", "allow-video-push-to-server"}
	for _, name := range withdrawn {
		element := regexp.MustCompile(`(<` + name + `[ >][^<]*?)true<`)
		if !element.MatchString(changed) {
			test.Fatalf("no %s in %s", name, changed)
		}
		changed = element.ReplaceAllString(changed, "${1}false<")
	}
	changed = strings.Replace(changed, "<MaxAffiliationsN2>2<", "<MaxAffiliationsN2>1<", 1)
	run.want(403, "PUT", path, run.alice, changed, mcvideoProfileMIME)
	run.want(200, "PUT", path, run.bob, changed, mcvideoProfileMIME)
	run.restart()
	user := run.internal("mcvideo_id", id)
	for _, keys := range [][]string{{"private_call", "allow"}, {"private_call", "alert"}, {"group_call", "emergency"},
		{"group_call", "alert"}, {"adhoc_call", "allow"}, {"allow_revoke_transmit"}, {"allow_video_push_to_server"}} {
		if at(user, append([]string{"mcvideo"}, keys...)...) == true {
			test.Errorf("%v is still granted", keys)
		}
	}
	for _, keys := range [][]string{{"private_call", "emergency"}, {"private_call", "first_to_answer"}, {"group_call", "imminent"},
		{"group_call", "non_acknowledged_users"}, {"adhoc_call", "participation"}, {"allow_remote_transmit"},
		{"regroup"}, {"location", "request"}} {
		if at(user, append([]string{"mcvideo"}, keys...)...) != true {
			test.Errorf("%v is lost", keys)
		}
	}
	if targets := at(user, "mcvideo", "private_call", "targets").([]any); len(targets) != 1 || at(user, "mcvideo", "max_affiliations") != 1.0 {
		test.Errorf("targets or limit: %v", user["mcvideo"])
	}
	// TS 24.484 clause 9.3.2.7: "false" for the participation in private calls.
	right := `<allow-regroup xmlns="` + mcvideoProfileNS + `">true</allow-regroup>`
	for value, want := range map[string]any{"false": false, "true": nil} {
		body := strings.Replace(document, right, right+strings.NewReplacer("allow-regroup", "allow-private-call-participation",
			">true<", ">"+value+"<").Replace(right), 1)
		run.want(200, "PUT", path, run.bob, body, mcvideoProfileMIME)
		if got := at(run.internal("mcvideo_id", id), "mcvideo", "private_call", "callable"); got != want {
			test.Errorf("participation %s: callable %v want %v", value, got, want)
		}
	}
	run.cfg.Users[0].MCVideo["max_affiliations"] = 5
	run.restart()
	if user = run.internal("mcvideo_id", id); at(user, "mcvideo", "max_affiliations") != 5.0 || at(user, "mcvideo", "private_call", "allow") != true {
		test.Errorf("a later change of the configuration does not supersede the document: %v", user["mcvideo"])
	}
}
