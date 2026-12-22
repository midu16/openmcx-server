//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2 and clause 7.2.4.2: a group document carries everything a server enforces (with the MCData
// and MCVideo members) and reads back into the same group; without members (TS 24.481
// clause 6.3.16.3) it has no <list>; a document without the uri attribute is refused.
func TestGroupDocumentRoundTrip(test *testing.T) {
	group := Group{ID: "sip:ops@mcx.test", Type: "chat", Members: []string{"sip:alice@mcx.test", "sip:erin@other.test"},
		UserPriorities: map[string]int{"sip:erin@other.test": 3}, ProtectMedia: false, ProtectFloor: true,
		ParticipantTypes:     map[string]string{"sip:alice@mcx.test": "dispatcher"},
		PreconfiguredUseOnly: true, AllowGettingMemberList: true, SubordinateGroups: []string{"sip:sub@mcx.test"},
		AudioCutIn:                      true,
		MultiTalker:                     &GroupMultiTalker{MaxTalkers: 3, MixingEntity: "UE", Allowed: []string{"sip:erin@other.test"}},
		CallPolicy:                      map[string]interface{}{"max_participants": float64(5), "setup_timeout_ms": float64(4000)},
		PriorityPolicy:                  map[string]interface{}{"emergency_users": []interface{}{"sip:alice@mcx.test"}},
		FloorPriorityCaps:               map[string]uint8{"sip:alice@mcx.test": 7},
		ForbiddenDeaffiliationFAs:       []string{"sip:dispatcher.fa@mcx.test"},
		ForbiddenDeaffiliationIfLastFAs: []string{"sip:commander.fa@mcx.test", "sip:medic.fa@mcx.test"},
		MCData: &GroupMCData{Members: []string{"sip:alice.data@mcx.test"}, SDSSupported: true, AllowSDS: true,
			AllowEnhancedStatus: true, EnhancedStatusValues: []EnhancedStatusValue{{ID: "1", Value: "On scene"}}},
		// The MCVideo server reads the MCVideo members with the group.
		MCVideo: &GroupMCVideo{Members: []string{"sip:alice.mcvideo@mcx.test", "sip:erin.mcvideo@other.test"},
			UserPriorities: map[string]int{"sip:erin.mcvideo@other.test": 2}}}
	raw, err := (Config{}).groupDocument(group, true)
	if err != nil {
		test.Fatal(err)
	}
	back, err := parseGroupDocument(raw)
	if err != nil {
		test.Fatal(err)
	}
	if !reflect.DeepEqual(back, group) {
		test.Fatalf("round trip changed the group:\n%#v\n%#v\n%s", group, back, raw)
	}
	for _, want := range []string{`<group xmlns="urn:oma:xml:poc:list-service">`, `<list-service uri="sip:ops@mcx.test">`,
		`<entry uri="sip:erin@other.test">`, `enabler="urn:urn-7:3gpp-service.ims.icsi.mcptt"`,
		`enabler="urn:urn-7:3gpp-service.ims.icsi.mcdata.sds"`, `enabler="urn:urn-7:3gpp-service.ims.icsi.mcvideo"`, `<on-network-max-participant-count xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">5<`,
		`<forbidden-deaffiliation-FAs xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0"><entry `, `sip:dispatcher.fa@mcx.test</uri-entry>`,
		// TS 24.481 clause 7.2.4.2: the multi-talker elements of <list-service> and of the member's <entry>.
		`<multi-talker-control xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">true<`,
		`<max-number-simultaneous-talkers xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">3<`,
		`<audio-mixing-entity xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">UE<`,
		`<mcptt-on-network-audio-cut-in xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">true<`,
		`<multi-talker-allowed xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0"></multi-talker-allowed>`,
		// TS 24.481 clause 7.2.8: the member's <participant-type>.
		`<participant-type xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">dispatcher<`} {
		if !strings.Contains(string(raw), want) {
			test.Fatalf("document lacks %s: %s", want, raw)
		}
	}
	// TS 24.481 clause 6.3.16.3: without <list>.
	bare, err := (Config{}).groupDocument(group, false)
	if err != nil || strings.Contains(string(bare), "<list>") || strings.Contains(string(bare), "<entry uri=") {
		test.Fatalf("document excluding members still lists them: %v %s", err, bare)
	}
	if back, err := parseGroupDocument(bare); err != nil || len(back.MCData.Members)+len(back.MCVideo.Members) != 0 {
		test.Fatalf("document excluding members lists them in the extension: %v %s", err, bare)
	}
	if _, err := parseGroupDocument([]byte(`<group xmlns="urn:oma:xml:poc:list-service"><list-service/></group>`)); err == nil {
		test.Fatal("document without uri accepted")
	}
	// TS 24.481 clause 7.2.4.2: an <entry> of <forbidden-deaffiliation-FAs> names its alias in <uri-entry>.
	empty := `<group xmlns="urn:oma:xml:poc:list-service"><list-service uri="sip:ops@mcx.test"><forbidden-deaffiliation-FAs ` +
		`xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0"><entry/></forbidden-deaffiliation-FAs></list-service></group>`
	if _, err := parseGroupDocument([]byte(empty)); err == nil {
		test.Fatal("forbidden de-affiliation entry without uri-entry accepted")
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.12.1: what each identity may read: nothing for a non-member, its own entry for a member, all
// for an authorized MCS server, and all for a member when <on-network-allow-getting-member-list> allows it.
func TestReadableGroup(test *testing.T) {
	group := Group{ID: "sip:ops@mcx.test", Members: []string{"sip:a@mcx.test", "sip:b@mcx.test"},
		UserPriorities:   map[string]int{"sip:a@mcx.test": 1, "sip:b@mcx.test": 2},
		ParticipantTypes: map[string]string{"sip:a@mcx.test": "dispatcher", "sip:b@mcx.test": "first responder"}}
	if _, ok := readableGroup(group, "sip:c@mcx.test", false); ok {
		test.Fatal("non-member reads the group")
	}
	own, ok := readableGroup(group, "sip:a@mcx.test", false)
	if !ok || !reflect.DeepEqual(own.Members, []string{"sip:a@mcx.test"}) || len(own.UserPriorities) != 1 ||
		!reflect.DeepEqual(own.ParticipantTypes, map[string]string{"sip:a@mcx.test": "dispatcher"}) {
		test.Fatalf("member view: %#v", own)
	}
	// the member's MCData rights, under its MCData ID, are its own (TS 24.282 clause 11.1 2))
	group.MCData = &GroupMCData{Members: []string{"sip:a.d@mcx.test", "sip:b.d@mcx.test"},
		TransmitMembers: []string{"sip:a.d@mcx.test", "sip:b.d@mcx.test"}}
	if own, _ := readableGroup(group, "sip:a@mcx.test", false, "sip:a.d@mcx.test"); !reflect.DeepEqual(own.MCData.TransmitMembers, []string{"sip:a.d@mcx.test"}) {
		test.Fatalf("member's own MCData right: %#v", own.MCData)
	}
	group.MCData = nil
	if all, _ := readableGroup(group, "", true); len(all.Members) != 2 {
		test.Fatal("server view reduced")
	}
	group.AllowGettingMemberList = true
	if all, _ := readableGroup(group, "sip:a@mcx.test", false); len(all.Members) != 2 {
		test.Fatal("member-list rule ignored")
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 6.3.16.3: an HTTP POST with a GMOP document requesting the group document excluding the members
// (TS 24.481 clause 7.3.4.2) returns the group without <list>; another MIME type gets 415, an empty request 400.
func TestGMSGroupDocumentExcludingMembers(test *testing.T) {
	cfg, key := testConfig(), testKey(test)
	cfg.Groups[0].AllowGettingMemberList = true
	handler := roleHandler(test, RoleGMS, cfg, key, test.TempDir())
	target := "/xcap-root/org.openmobilealliance.groups/global/byGroupID/" + url.PathEscape("sip:team@mcx.test")
	token := tokenFor(test, cfg, key, "alice", testNow, cfg.ServerClientID)
	gmop := `<document xmlns="urn:3gpp:ns:mcpttGMOP:1.0"><request><get-excluding-memberlist/></request></document>`
	for _, testCase := range []struct {
		contentType, body string
		status            int
	}{{gmopMIME, gmop, http.StatusOK}, {"application/xml", gmop, http.StatusUnsupportedMediaType},
		{gmopMIME, `<document xmlns="urn:3gpp:ns:mcpttGMOP:1.0"><request/></document>`, http.StatusBadRequest}} {
		rr := httptest.NewRecorder()
		req := bearerRequest(http.MethodPost, target, token, strings.NewReader(testCase.body))
		req.Header.Set("Content-Type", testCase.contentType)
		handler.ServeHTTP(rr, req)
		if rr.Code != testCase.status {
			test.Fatalf("%s: status=%d body=%s", testCase.contentType, rr.Code, rr.Body.String())
		}
		if testCase.status == http.StatusOK && (strings.Contains(rr.Body.String(), "<entry") || !strings.Contains(rr.Body.String(), "list-service")) {
			test.Fatalf("members not excluded: %s", rr.Body.String())
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 6.3.16.3: the same request at the document's address in the users tree: the owner, who is no member,
// and a member get it without <list>; another user 403, an address without a document 404.
func TestGroupDocumentExcludingMembersInUsersTree(test *testing.T) {
	cfg, key := testConfig(), testKey(test)
	cfg.Users[0].GroupManagement = &GroupManagementPolicy{Create: true}
	handler := roleHandler(test, RoleGMS, cfg, key, test.TempDir())
	send := func(user, method, document, contentType, body string) *httptest.ResponseRecorder {
		request := bearerRequest(method, groupsAUID+"/users/"+url.PathEscape("sip:alice@mcx.test")+"/"+document,
			tokenFor(test, cfg, key, user, testNow, cfg.ServerClientID), strings.NewReader(body))
		request.Header.Set("Content-Type", contentType)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, request)
		return rr
	}
	for name, member := range map[string]string{"one": "sip:bob@mcx.test", "two": "sip:erin@mcx.test"} {
		document := `<group xmlns="urn:oma:xml:poc:list-service"><list-service uri="sip:` + name + `@mcx.test"><list><entry uri="` + member + `"/></list>` +
			`<oxe:supported-services xmlns:oxe="urn:oma:xml:xdm:extensions"><oxe:service enabler="urn:urn-7:3gpp-service.ims.icsi.mcptt"/></oxe:supported-services></list-service></group>`
		if rr := send("alice", http.MethodPut, name, groupDocumentMIME, document); rr.Code != http.StatusCreated {
			test.Fatalf("creation: %d %s", rr.Code, rr.Body.String())
		}
	}
	ask := `<document xmlns="urn:3gpp:ns:mcpttGMOP:1.0"><request><get-excluding-memberlist/></request></document>`
	for _, testCase := range []struct {
		user, document string
		status         int
	}{{"alice", "one", 200}, {"bob", "one", 200}, {"bob", "two", 403}, {"alice", "none", 404}} {
		rr := send(testCase.user, http.MethodPost, testCase.document, gmopMIME, ask)
		if rr.Code != testCase.status || (rr.Code == 200 && (strings.Contains(rr.Body.String(), "sip:bob@") ||
			!strings.Contains(rr.Body.String(), `uri="sip:one@mcx.test"`) || !strings.HasPrefix(rr.Header().Get("Content-Type"), groupDocumentMIME))) {
			test.Errorf("%s at %s: %d %s", testCase.user, testCase.document, rr.Code, rr.Body.String())
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: an uploaded MCData group document without the project extension keeps its MCData elements
// and the transmit right of its <is-list-member> rule.
func TestUploadedMCDataGroup(test *testing.T) {
	raw := []byte(`<group xmlns="urn:oma:xml:poc:list-service" xmlns:gi="urn:3gpp:ns:mcpttGroupInfo:1.0" ` +
		`xmlns:cp="urn:ietf:params:xml:ns:common-policy"><list-service uri="sip:t@mcx.test">` +
		`<cp:ruleset><cp:rule id="m"><cp:conditions><is-list-member/></cp:conditions><cp:actions>` +
		`<gi:mcdata-allow-transmit-data-in-this-group>true</gi:mcdata-allow-transmit-data-in-this-group>` +
		`<gi:mcdata-allow-emergency-alert>true</gi:mcdata-allow-emergency-alert>` +
		`</cp:actions></cp:rule></cp:ruleset><gi:mcdata-protect-media>true</gi:mcdata-protect-media>` +
		`<gi:mcdata-allow-short-data-service>true</gi:mcdata-allow-short-data-service>` +
		`<gi:on-network-temporary><gi:constituent-MCPTT-group-IDs><gi:constituent-MCPTT-group-ID>sip:a@mcx.test` +
		`</gi:constituent-MCPTT-group-ID></gi:constituent-MCPTT-group-IDs></gi:on-network-temporary></list-service></group>`)
	group, err := parseGroupDocument(raw)
	if err != nil || group.MCData == nil || !group.MCData.AllowSDS || !group.MCData.TransmitAll || !group.ProtectMedia ||
		!group.MCData.AllowEmergencyAlert {
		test.Fatalf("MCData part: %v %#v", err, group.MCData)
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clauses 7.2.2 c), 7.2.8: an MCData group that allows emergency alerts grants its members the
// <mcdata-allow-emergency-alert> action (TS 24.282 clause 6.2.8.1.6 b)).
func TestMCDataEmergencyAlertAction(test *testing.T) {
	rules := groupRules(Group{ID: "sip:a@mcx.test", MCData: &GroupMCData{AllowEmergencyAlert: true}})
	if rules == nil || !rules.Rules[0].Actions.DataAllowEmergencyAlert {
		test.Fatalf("no <mcdata-allow-emergency-alert> action: %#v", rules)
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2 (TS 24.379 clause 6.3.3.3): the acknowledged group call elements of the group document:
// <on-network-required> in the <entry> of each required member, <on-network-minimum-number-to-start> (call_policy
// minimum_participants counts the originator), <on-network-timeout-for-acknowledgement-of-required-members> (TNG1) and
// the action at its expiry; read back from a document without the project extension.
func TestGroupDocumentAcknowledgedCall(test *testing.T) {
	group := Group{ID: "sip:ops@mcx.test", Members: []string{"sip:alice@mcx.test", "sip:bob@mcx.test", "sip:carol@mcx.test"},
		CallPolicy: map[string]interface{}{"required_members": []interface{}{"sip:bob@mcx.test"},
			"minimum_participants": float64(3), "acknowledgement_timeout_ms": float64(4500),
			"acknowledgement_action": "proceed"}}
	raw, err := (Config{}).groupDocument(group, true)
	if err != nil {
		test.Fatal(err)
	}
	gi := ` xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0"`
	for _, want := range []string{
		`<entry uri="sip:bob@mcx.test"><on-network-required` + gi + `></on-network-required></entry>`,
		`<entry uri="sip:alice@mcx.test"></entry>`,
		`<on-network-minimum-number-to-start` + gi + `>2</on-network-minimum-number-to-start>`,
		`<on-network-timeout-for-acknowledgement-of-required-members` + gi + `>PT4.5S<`,
		`<on-network-action-upon-expiration-of-timeout-for-acknowledgement-of-required-members` + gi + `>proceed<`} {
		if !strings.Contains(string(raw), want) {
			test.Fatalf("group document lacks %s:\n%s", want, raw)
		}
	}
	if err := groupDocumentSchema.validate(raw); err != nil {
		test.Fatalf("the document is not schema-valid: %v\n%s", err, raw)
	}
	back, err := parseGroupDocument(raw)
	if err != nil || !reflect.DeepEqual(back.CallPolicy, group.CallPolicy) {
		test.Fatalf("round trip: %v %#v", err, back.CallPolicy)
	}
	// A group management client's document: no project extension, the elements alone.
	extension := regexp.MustCompile(`<configuration [^>]*>[^<]*</configuration>`)
	plain := extension.ReplaceAll(raw, nil)
	if bytes.Equal(plain, raw) {
		test.Fatalf("no project extension found in\n%s", raw)
	}
	back, err = parseGroupDocument(plain)
	if err != nil || !reflect.DeepEqual(back.CallPolicy, group.CallPolicy) {
		test.Fatalf("document without the extension: %v %#v", err, back.CallPolicy)
	}
	// Item u): another action is kept as written (the MCPTT server reads it as "abandon").
	other := bytes.Replace(plain, []byte(">proceed<"), []byte(">later<"), 1)
	if back, err = parseGroupDocument(other); err != nil || back.CallPolicy["acknowledgement_action"] != "later" {
		test.Fatalf("unknown action: %v %#v", err, back.CallPolicy)
	}
	for duration, want := range map[string]float64{"PT30S": 30000, "PT1M30.5S": 90500, "P1DT1H": 90000000, "PT0S": 0} {
		if got, err := acknowledgementMs(duration); err != nil || got != want {
			test.Fatalf("%s: %v %v", duration, got, err)
		}
	}
	for _, duration := range []string{"", "P", "PT", "30", "P1Y", "-PT5S", "PT5"} {
		if _, err := acknowledgementMs(duration); err == nil {
			test.Fatalf("%q accepted as a duration", duration)
		}
	}
	// A group without the keys has none of the elements.
	raw, err = (Config{}).groupDocument(Group{ID: "sip:ops@mcx.test", Members: []string{"sip:alice@mcx.test"}}, true)
	if err != nil || strings.Contains(string(raw), "on-network-required") ||
		strings.Contains(string(raw), "minimum-number-to-start") || strings.Contains(string(raw), "acknowledgement") {
		test.Fatalf("acknowledged call elements without a call policy: %v\n%s", err, raw)
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: a group document without a protection element means a protected group; the elements of the
// document's own MC service say otherwise.
func TestGroupProtectionDefault(test *testing.T) {
	for _, tc := range []struct {
		name, elements string
		media, floor   bool
	}{
		{"no element", "", true, true},
		{"media only", "<g:protect-media>false</g:protect-media>", false, true},
		{"floor control only", "<g:protect-floor-control-signalling>false</g:protect-floor-control-signalling>", true, false},
		{"both false", "<g:protect-media>false</g:protect-media><g:protect-floor-control-signalling>0</g:protect-floor-control-signalling>", false, false},
		{"MCVideo", "<g:mcvideo-protect-media>false</g:mcvideo-protect-media><g:mcvideo-protect-transmission-control>false</g:mcvideo-protect-transmission-control>", false, false},
		{"MCData", "<g:mcdata-protect-media>false</g:mcdata-protect-media><g:mcdata-protect-transmission-control>false</g:mcdata-protect-transmission-control>", false, false},
		{"MCVideo media true", "<g:protect-media>false</g:protect-media><g:mcvideo-protect-media>true</g:mcvideo-protect-media>", true, true},
	} {
		group, err := parseGroupDocument([]byte(`<group xmlns="urn:oma:xml:poc:list-service" xmlns:g="urn:3gpp:ns:mcpttGroupInfo:1.0">` +
			`<list-service uri="sip:t@mcx.test">` + tc.elements + `</list-service></group>`))
		if err != nil || group.ProtectMedia != tc.media || group.ProtectFloor != tc.floor {
			test.Errorf("%s: media %v floor %v, %v", tc.name, group.ProtectMedia, group.ProtectFloor, err)
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clauses 7.2.2 and 7.2.8: the MCVideo part, the MCData part and the maximum duration of a group document with
// the standard elements only; the settings of the project extension, where present, have precedence, and its members are
// added to those of the entries.
func TestStandardGroupDocumentServices(test *testing.T) {
	document := func(extension string) []byte {
		return []byte(`<group xmlns="urn:oma:xml:poc:list-service" xmlns:g="urn:3gpp:ns:mcpttGroupInfo:1.0" xmlns:cp="urn:ietf:params:xml:ns:common-policy"` +
			` xmlns:oxe="urn:oma:xml:xdm:extensions"><list-service uri="sip:t@mcx.test"><list>` +
			`<entry uri="sip:a@mcx.test"><g:user-priority>7</g:user-priority><g:user-reception-priority>4</g:user-reception-priority>` +
			`<g:mcvideo-mcvideo-id uri="sip:a.v@mcx.test"/><g:mcdata-mcdata-id uri="sip:a.d@mcx.test"/></entry>` +
			`<entry uri="sip:b@mcx.test"><g:mcvideo-mcvideo-id uri="sip:b.v@mcx.test"/><g:mcdata-mcdata-id uri="sip:b.d@mcx.test"/></entry></list>` +
			`<cp:ruleset><cp:rule id="m"><cp:conditions><is-list-member/></cp:conditions><cp:actions>` +
			`<g:mcvideo-allow-emergency-call>true</g:mcvideo-allow-emergency-call>` +
			`<g:mcdata-allow-transmit-data-in-this-group>true</g:mcdata-allow-transmit-data-in-this-group></cp:actions></cp:rule></cp:ruleset>` +
			`<oxe:supported-services><oxe:service enabler="urn:urn-7:3gpp-service.ims.icsi.mcvideo"><oxe:group-media><g:mcvideo-video-media/></oxe:group-media></oxe:service>` +
			`<oxe:service enabler="urn:urn-7:3gpp-service.ims.icsi.mcdata.sds"/><oxe:service enabler="urn:urn-7:3gpp-service.ims.icsi.mcdata.fd"/></oxe:supported-services>` +
			`<g:on-network-max-participant-count>5</g:on-network-max-participant-count><g:on-network-maximum-duration>PT2M</g:on-network-maximum-duration>` +
			`<g:mcvideo-on-network-maximum-duration>PT90S</g:mcvideo-on-network-maximum-duration>` +
			`<g:mcdata-on-network-max-data-size-for-SDS>1000</g:mcdata-on-network-max-data-size-for-SDS>` + extension + `</list-service></group>`)
	}
	raw := document("")
	if err := groupDocumentSchema.validate(raw); err != nil {
		test.Fatalf("the test document is not schema-valid: %v", err)
	}
	group, err := parseGroupDocument(raw)
	if err != nil {
		test.Fatal(err)
	}
	if want := (map[string]interface{}{"max_participants": 5.0, "maximum_duration_ms": 120000.0}); !reflect.DeepEqual(group.CallPolicy, want) {
		test.Errorf("call policy %v", group.CallPolicy)
	}
	if want := (&GroupMCVideo{Members: []string{"sip:a.v@mcx.test", "sip:b.v@mcx.test"}, CallPolicy: map[string]interface{}{"maximum_duration_ms": 90000.0},
		UserPriorities: map[string]int{"sip:a.v@mcx.test": 7}, UserReceptionPriorities: map[string]int{"sip:a.v@mcx.test": 4},
		AllowEmergencyCall: true}); !reflect.DeepEqual(group.MCVideo, want) {
		test.Errorf("MCVideo part %#v", group.MCVideo)
	}
	if want := (&GroupMCData{Members: []string{"sip:a.d@mcx.test", "sip:b.d@mcx.test"}, SDSSupported: true, FDSupported: true, AllowSDS: true,
		AllowFD: true, AllowEnhancedStatus: true, TransmitAll: true, MaxSDSBytes: 1000}); !reflect.DeepEqual(group.MCData, want) {
		test.Errorf("MCData part %#v", group.MCData)
	}
	// The parts survive the GMS writing the document again (a group regroup marks it).
	written, err := (Config{}).groupDocument(group, true)
	if err != nil {
		test.Fatal(err)
	}
	if back, err := parseGroupDocument(written); err != nil || !reflect.DeepEqual(back, group) {
		test.Errorf("round trip %v\n%#v\n%#v", err, group, back)
	}
	extended, err := parseGroupDocument(document(`<configuration xmlns="urn:openmcx:ns:groupConfiguration:1.0">` +
		`{"call_policy":{"maximum_duration_ms":5000},"mcvideo":{"members":["sip:x.v@mcx.test"]}}</configuration>`))
	if err != nil || extended.CallPolicy["maximum_duration_ms"] != 5000.0 ||
		!reflect.DeepEqual(extended.MCVideo.Members, []string{"sip:a.v@mcx.test", "sip:b.v@mcx.test", "sip:x.v@mcx.test"}) {
		test.Errorf("the extension: %v %#v", err, extended)
	}
	// An MCPTT group document has neither part.
	plain, err := parseGroupDocument([]byte(`<group xmlns="urn:oma:xml:poc:list-service"><list-service uri="sip:t@mcx.test"><list><entry uri="sip:a@mcx.test"/></list></list-service></group>`))
	if err != nil || plain.MCVideo != nil || plain.MCData != nil || plain.CallPolicy != nil {
		test.Errorf("an MCPTT group document: %v %#v", err, plain)
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clauses 7.2.2 and 7.2.8: what the GMS writes of an MCVideo and MCData group for a client that does not know
// the project extension: the members' IDs in the entries, the media of the services and the MCData enablers.
func TestGroupDocumentServiceMembers(test *testing.T) {
	user := func(name string) User {
		return User{MCPTTID: "sip:" + name + "@x", MCVideoID: "sip:" + name + ".v@x", MCDataID: "sip:" + name + ".d@x"}
	}
	cfg := Config{Users: []User{user("c"), user("b"), user("a"), {MCPTTID: "sip:p@x"}}}
	group := Group{ID: "sip:g@x", Members: []string{"sip:a@x", "sip:b@x", "sip:p@x"},
		// c is a member of the MCVideo part only, b not of the MCData part.
		MCVideo: &GroupMCVideo{Members: []string{"sip:a.v@x", "sip:b.v@x", "sip:c.v@x"}},
		MCData:  &GroupMCData{Members: []string{"sip:a.d@x"}, SDSSupported: true, FDSupported: true, AllowSDS: true}}
	raw, err := cfg.groupDocument(group, true)
	if err != nil {
		test.Fatal(err)
	}
	if err := validateGroupDocument(raw, ""); err != nil {
		test.Fatalf("%v\n%s", err, raw)
	}
	if back, err := parseGroupDocument(raw); err != nil || !reflect.DeepEqual(back.MCVideo, group.MCVideo) || !reflect.DeepEqual(back.MCData, group.MCData) {
		test.Errorf("round trip: %v %#v %#v", err, back.MCVideo, back.MCData)
	}
	// Another vendor's client reads no <configuration>.
	head, tail, _ := strings.Cut(string(raw), "<configuration")
	_, tail, _ = strings.Cut(tail, "</configuration>")
	other, err := parseGroupDocument([]byte(head + tail))
	if err != nil || !reflect.DeepEqual(other.MCVideo.Members, []string{"sip:a.v@x", "sip:b.v@x"}) || !reflect.DeepEqual(other.MCData.Members, []string{"sip:a.d@x"}) ||
		!other.MCData.SDSSupported || !other.MCData.FDSupported || other.MCData.AllowFD || other.ProtectMedia || other.ProtectFloor {
		test.Errorf("without the extension: %v %#v %#v", err, other.MCVideo, other.MCData)
	}
	const gi = ` xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0"`
	for _, want := range []string{`<mcptt-speech` + gi, `<mcvideo-video-media` + gi, `<mcvideo-protect-media` + gi + `>false<`,
		`<mcdata-protect-transmission-control` + gi + `>false<`} {
		if !strings.Contains(string(raw), want) {
			test.Errorf("the document lacks %s: %s", want, raw)
		}
	}
	// An entry another client removes takes the member's MCVideo and MCData membership with it.
	start, end := strings.Index(string(raw), `<entry uri="sip:a@x">`), strings.Index(string(raw), `<entry uri="sip:b@x">`)
	less, err := parseGroupDocument([]byte(string(raw[:start]) + string(raw[end:])))
	if err != nil || !reflect.DeepEqual(less.MCVideo.Members, []string{"sip:b.v@x", "sip:c.v@x"}) || len(less.MCData.Members) != 0 {
		test.Errorf("after removing an entry: %v %#v %#v", err, less.MCVideo, less.MCData)
	}
	// A member without the list right reads no one else's IDs.
	own, _ := readableGroup(group, "sip:a@x", false, "sip:a.v@x", "sip:a.d@x")
	raw, err = cfg.groupDocument(own, true)
	if err != nil || strings.Contains(string(raw), "sip:b") || strings.Contains(string(raw), "sip:c") || !strings.Contains(string(raw), `uri="sip:a.v@x"`) {
		test.Errorf("a member's own document: %v %s", err, raw)
	}
	// Neither SDS nor FD supported: no MCData service; a protected group leaves the elements out (absent means "true").
	group.MCData.SDSSupported, group.MCData.FDSupported, group.ProtectMedia, group.ProtectFloor = false, false, true, true
	if raw, _ = cfg.groupDocument(group, true); strings.Contains(string(raw), "icsi.mcdata") || strings.Contains(string(raw), "<mcvideo-protect") {
		test.Errorf("unsupported MCData, protected group: %s", raw)
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8 (gaps GM4, GM5): a document with an unknown element whose "must-understand" is "true" is
// stored and served whole to the owner and the MCS servers, but ignored where it is used: the GMS has no such group
// and a member reads nothing; an unknown condition of a rule evaluates to FALSE (RFC 4745 section 7), so a member does
// not get the other members; an unknown element without "must-understand" "true" outside <conditions> is ignored.
func TestGroupDocumentUnknownElements(test *testing.T) {
	cfg, key := testConfig(), testKey(test)
	cfg.Users[0].GroupManagement = &GroupManagementPolicy{Create: true}
	handler := roleHandler(test, RoleGMS, cfg, key, test.TempDir())
	send := func(user, method, path, body string) *httptest.ResponseRecorder {
		request := bearerRequest(method, path, tokenFor(test, cfg, key, user, testNow, cfg.ServerClientID), strings.NewReader(body))
		request.Header.Set("Content-Type", groupDocumentMIME)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, request)
		return rr
	}
	document := func(name, conditions, extra string) string {
		return `<group xmlns="urn:oma:xml:poc:list-service" xmlns:cp="urn:ietf:params:xml:ns:common-policy" ` +
			`xmlns:gi="urn:3gpp:ns:mcpttGroupInfo:1.0" xmlns:x="urn:example:new"><list-service uri="sip:` + name + `@mcx.test">` +
			`<list><entry uri="sip:alice@mcx.test"/><entry uri="sip:bob@mcx.test"/></list><cp:ruleset><cp:rule id="m">` +
			`<cp:conditions><is-list-member/>` + conditions + `</cp:conditions><cp:actions><gi:on-network-allow-getting-member-list>` +
			`true</gi:on-network-allow-getting-member-list></cp:actions></cp:rule></cp:ruleset>` + extra + `</list-service></group>`
	}
	users := groupsAUID + "/users/" + url.PathEscape("sip:alice@mcx.test") + "/"
	for _, testCase := range []struct {
		name, conditions, extra string
		ignored, others         bool
	}{
		{"known", "", `<x:new must-understand="false">1</x:new>`, false, true},
		{"mandatory", "", `<x:new must-understand="true">1</x:new>`, true, false},
		{"condition", "<x:unknown/>", "", false, false},
	} {
		raw := document(testCase.name, testCase.conditions, testCase.extra)
		if rr := send("alice", http.MethodPut, users+testCase.name, raw); rr.Code != http.StatusCreated {
			test.Fatalf("%s: stored %d %s", testCase.name, rr.Code, rr.Body.String())
		}
		id := "sip:" + testCase.name + "@mcx.test"
		server, rr := groupAsServer(handler, cfg, id)
		if rr.Code != http.StatusOK && !testCase.ignored {
			test.Errorf("%s: the MCS server read %d", testCase.name, rr.Code)
		}
		if testCase.ignored && (!strings.Contains(rr.Body.String(), "must-understand") || server.ID != "") {
			test.Errorf("%s: the MCS server gets the stored document and ignores it: %d %s", testCase.name, rr.Code, rr.Body.String())
		}
		if owner := send("alice", http.MethodGet, users+testCase.name, ""); owner.Code != http.StatusOK || owner.Body.String() != raw {
			test.Errorf("%s: the owner reads %d %s", testCase.name, owner.Code, owner.Body.String())
		}
		member := send("bob", http.MethodGet, groupPath(id), "")
		switch {
		case testCase.ignored && member.Code != http.StatusNotFound:
			test.Errorf("%s: a member of an ignored document reads %d %s", testCase.name, member.Code, member.Body.String())
		case !testCase.ignored && (member.Code != http.StatusOK || strings.Contains(member.Body.String(), "sip:alice@") != testCase.others):
			test.Errorf("%s: bob reads %d, alice listed %v (want %v)", testCase.name, member.Code,
				strings.Contains(member.Body.String(), "sip:alice@"), testCase.others)
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.379 and TS 24.281 clause 6.3.3.5.1 with TS 24.481 clauses 7.2.7 and 7.2.8: the GMS writes the maximum
// duration of a prearranged group (the call_policy's, else one hour) and of a chat group only when its call_policy
// sets one (without the element the controlling function starts no TNG3); <mcvideo-on-network-maximum-duration> of an
// MCVideo group likewise from the MCVideo call_policy.
func TestGroupDocumentMaximumDuration(test *testing.T) {
	video := func(policy map[string]interface{}) *GroupMCVideo {
		return &GroupMCVideo{Members: []string{"sip:a.v@mcx.test"}, CallPolicy: policy}
	}
	for _, tc := range []struct {
		name    string
		group   Group
		want    []string
		without []string
	}{
		{"prearranged", Group{MCVideo: video(nil)},
			[]string{">PT3600S</on-network-maximum-duration>", ">PT3600S</mcvideo-on-network-maximum-duration>"}, nil},
		{"prearranged with durations", Group{CallPolicy: map[string]interface{}{"maximum_duration_ms": 60000.0},
			MCVideo: video(map[string]interface{}{"maximum_duration_ms": 8000.0})},
			[]string{">PT60S</on-network-maximum-duration>", ">PT8S</mcvideo-on-network-maximum-duration>"}, nil},
		{"chat", Group{Type: "chat", MCVideo: video(nil)}, nil,
			[]string{"on-network-maximum-duration"}},
		{"chat with durations", Group{Type: "chat", CallPolicy: map[string]interface{}{"maximum_duration_ms": 30000.0},
			MCVideo: video(map[string]interface{}{"maximum_duration_ms": 20000.0})},
			[]string{">PT30S</on-network-maximum-duration>", ">PT20S</mcvideo-on-network-maximum-duration>"}, nil},
		{"MCPTT only", Group{}, []string{">PT3600S</on-network-maximum-duration>"},
			[]string{"mcvideo-on-network-maximum-duration"}},
	} {
		tc.group.ID, tc.group.Members = "sip:ops@mcx.test", []string{"sip:a@mcx.test"}
		raw, err := (Config{}).groupDocument(tc.group, true)
		if err != nil {
			test.Fatal(err)
		}
		if err := groupDocumentSchema.validate(raw); err != nil {
			test.Fatalf("%s: %v\n%s", tc.name, err, raw)
		}
		for _, want := range tc.want {
			if !strings.Contains(string(raw), want) {
				test.Errorf("%s lacks %s:\n%s", tc.name, want, raw)
			}
		}
		for _, absent := range tc.without {
			if strings.Contains(string(raw), absent) {
				test.Errorf("%s has %s:\n%s", tc.name, absent, raw)
			}
		}
		if back, err := parseGroupDocument(raw); err != nil || !reflect.DeepEqual(back, tc.group) {
			test.Errorf("%s round trip %v\n%#v\n%#v", tc.name, err, tc.group, back)
		}
	}
}
