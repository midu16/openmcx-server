//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Tests of the retrieval of group documents by the MC service servers (TS 24.481 clauses 5.2A, 6.2.5.1, 6.3.3.2.3 and
// 7.2.12.1, TS 24.482 annex A.2.3), and the documents and their reading which the C++ servers share
// (src/protocol/group_document.cpp, tests/test_group_document.cpp).
package common

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// Helper: a group document as an MCS server of the site reads it, and the answer.
func groupAsServer(gms http.Handler, cfg Config, id string) (Group, *httptest.ResponseRecorder) {
	request := httptest.NewRequest(http.MethodGet, groupPath(id), nil)
	request.SetBasicAuth(cfg.ServerClientID, cfg.ServerSecret)
	request.Header.Set(assertedIdentityHeader, strconv.Quote(cfg.ServiceURI))
	rr := httptest.NewRecorder()
	gms.ServeHTTP(rr, request)
	group, err := parseGroupDocument(rr.Body.Bytes())
	if err != nil && rr.Code == http.StatusOK {
		rr.Code = http.StatusInternalServerError
	}
	return group, rr
}

// ------------------------------------------------------------------------------
// TS 24.481 clauses 6.2.5.1 and 7.2.12.1 with TS 24.482 annex A.2.3: an MCS server of the list reads the whole document
// at both addresses of it, also an element and without the members; the header field without the servers' credentials,
// an identity not in the list, the credentials without the identity, and a write get 403; with a bearer access token the
// sender is its user.
func TestGroupDocumentForMCSServers(test *testing.T) {
	cfg, key := testConfig(), testKey(test)
	cfg.MCDataService.ServiceURI = "sip:mcdata@mcx.test"
	gms := roleHandler(test, RoleGMS, cfg, key, test.TempDir())
	id := cfg.Groups[0].ID
	send := func(method, path, identity string, credentials bool, token string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, nil)
		if credentials {
			request.SetBasicAuth(cfg.ServerClientID, cfg.ServerSecret)
		}
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		if identity != "" {
			request.Header.Set(assertedIdentityHeader, strconv.Quote(identity))
		}
		rr := httptest.NewRecorder()
		gms.ServeHTTP(rr, request)
		return rr
	}
	for _, identity := range []string{cfg.ServiceURI, "sip:mcdata@mcx.test"} {
		rr := send("GET", groupPath(id), identity, true, "")
		group, err := parseGroupDocument(rr.Body.Bytes())
		if rr.Code != 200 || err != nil || !reflect.DeepEqual(group.Members, cfg.Groups[0].Members) || rr.Header().Get("ETag") != documentETag(rr.Body.Bytes()) {
			test.Errorf("%s: %d %v %s", identity, rr.Code, err, rr.Body.String())
		}
	}
	element := groupPath(id) + "/~~/group/list-service/@uri"
	if rr := send("GET", element, cfg.ServiceURI, true, ""); rr.Code != 200 || rr.Body.String() != id {
		test.Errorf("an attribute: %d %s", rr.Code, rr.Body.String())
	}
	if rr := send("GET", groupPath("sip:none@mcx.test"), cfg.ServiceURI, true, ""); rr.Code != 404 {
		test.Errorf("an unknown group: %d", rr.Code)
	}
	for name, rr := range map[string]*httptest.ResponseRecorder{
		"no credentials":      send("GET", groupPath(id), cfg.ServiceURI, false, ""),
		"not in the list":     send("GET", groupPath(id), "sip:mcptt@other.test", true, ""),
		"an element, unknown": send("GET", element, "sip:mcptt@other.test", true, ""),
		"a user's identity":   send("GET", groupPath(id), cfg.Groups[0].Members[0], true, ""),
	} {
		if rr.Code != http.StatusForbidden || strings.Contains(rr.Body.String(), "list-service") {
			test.Errorf("%s: %d %s", name, rr.Code, rr.Body.String())
		}
	}
	for name, rr := range map[string]*httptest.ResponseRecorder{
		"no identity":           send("GET", groupPath(id), "", true, ""),
		"a DELETE":              send("DELETE", groupPath(id), cfg.ServiceURI, true, ""),
		"a bad token":           send("GET", groupPath(id), cfg.ServiceURI, false, "x.y.z"),
		"the private interface": send("GET", "/internal/group?id="+id, "", true, ""),
	} {
		if rr.Code < 400 || strings.Contains(rr.Body.String(), "list-service") {
			test.Errorf("%s: %d %s", name, rr.Code, rr.Body.String())
		}
	}
}

// ------------------------------------------------------------------------------
// The documents of tests/group_documents: each NAME.xml is read as NAME.json, by the GMS here and by the MC service
// servers in tests/test_group_document.cpp, so that both take the same group from a document. UPDATE_GROUP_DOCUMENTS=1
// writes the files from the groups below.
func TestSharedGroupDocuments(test *testing.T) {
	dir := filepath.Join("..", "..", "..", "tests", "group_documents")
	if os.Getenv("UPDATE_GROUP_DOCUMENTS") != "" {
		writeSharedGroupDocuments(test, dir)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.xml"))
	if err != nil || len(paths) == 0 {
		test.Skip("no shared documents beside the services")
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			test.Fatal(err)
		}
		want, err := os.ReadFile(strings.TrimSuffix(path, ".xml") + ".json")
		group, parseErr := parseGroupDocument(raw)
		if strings.HasPrefix(filepath.Base(path), "bad-") {
			if parseErr == nil {
				test.Errorf("%s accepted", path)
			}
			continue
		}
		if err != nil || parseErr != nil {
			test.Errorf("%s: %v %v", path, err, parseErr)
			continue
		}
		read, _ := json.Marshal(group)
		var got, expected any
		if json.Unmarshal(read, &got) != nil || json.Unmarshal(want, &expected) != nil || !reflect.DeepEqual(got, expected) {
			test.Errorf("%s read as %s", path, read)
		}
	}
}

// ------------------------------------------------------------------------------
// Helper: writes the shared documents: a group with all settings as this GMS writes it, a temporary and a regrouped
// group, and documents of another vendor's GMC, with the standard elements only.
func writeSharedGroupDocuments(test *testing.T, dir string) {
	yes, priority := true, uint8(5)
	cfg := testConfig()
	cfg.Users[0].MCVideoID, cfg.Users[0].MCDataID = "sip:alice.mcvideo@mcx.test", "sip:alice.mcdata@mcx.test"
	alice, bob := "sip:alice@mcx.test", "sip:bob@mcx.test"
	full := Group{ID: "sip:full&1@mcx.test", Type: "group-broadcast", SubordinateGroups: []string{"sip:team@mcx.test"}, Members: []string{alice, bob},
		PreconfiguredUseOnly: true, Regrouped: true, AudioCutIn: true, Disabled: true, AllowGettingMemberList: true, ProtectFloor: true,
		MultiTalker: &GroupMultiTalker{MaxTalkers: 3, MixingEntity: "UE", Allowed: []string{bob}}, GroupPriority: &priority,
		UserPriorities: map[string]int{alice: 7}, ParticipantTypes: map[string]string{bob: "dispatcher"},
		ForbiddenDeaffiliationFAs: []string{"sip:fa1@mcx.test"}, ForbiddenDeaffiliationIfLastFAs: []string{"sip:fa2@mcx.test"},
		PermittedArea: []GeoArea{{Polygon: [][2]float64{{50.1, 8.2}, {50.3, 8.2}, {-50.3, -8.6}}}},
		MandatoryArea: []GeoArea{{Center: &[2]float64{-33.5, 151.25}, Radius: 1000, OffsetAngle: 10, IncludedAngle: 179}},
		CallPolicy: map[string]any{"maximum_duration_ms": 120000.0, "max_participants": 8.0, "minimum_participants": 2.0, "inactivity_timeout_ms": 1500.0,
			"acknowledgement_timeout_ms": 2500.0, "acknowledgement_action": "proceed", "required_members": []any{bob}, "join_members": []any{alice}},
		AllowEmergencyCall: true, AllowImminentPeril: true, FloorPriorityCaps: map[string]uint8{alice: 4},
		PriorityPolicy: map[string]any{"emergency_users": []any{bob}, "alert_users": []any{bob}, "receive_only_users": []any{bob}, "emergency_timeout_ms": 60000.0},
		MCVideo: &GroupMCVideo{Members: []string{"sip:carol.mcvideo@mcx.test", "sip:alice.mcvideo@mcx.test"}, AllowEmergencyCall: true,
			UserReceptionPriorities: map[string]int{"sip:alice.mcvideo@mcx.test": 9}, PriorityPolicy: map[string]any{"imminent_users": []any{"sip:alice.mcvideo@mcx.test"}}},
		MCData: &GroupMCData{Members: []string{"sip:alice.mcdata@mcx.test"}, SDSSupported: true, AllowSDS: true, TransmitMembers: []string{"sip:alice.mcdata@mcx.test"},
			MaxSDSBytes: 1000, MaxRequestBytes: 2000, AllowEmergencyAlert: true, AllowEnhancedStatus: true, EnhancedStatusValues: []EnhancedStatusValue{{ID: "1", Value: "en route"}}}}
	documents := map[string]string{}
	for name, group := range map[string]Group{
		"full":      full,
		"plain":     {ID: "sip:team@mcx.test", Members: []string{alice}},
		"temporary": {ID: "sip:temp@mcx.test", Members: []string{}, TemporaryConstituents: []string{"sip:a@mcx.test", "sip:b@mcx.test"}},
		"regrouped": {ID: "sip:a@mcx.test", Type: "chat", Members: []string{bob}, RegroupedBy: &TemporaryRegroup{TGI: "sip:temp@mcx.test", Requestor: alice,
			Constituents: []string{"sip:a@mcx.test", "sip:b@mcx.test"}, GroupPriority: &priority, ProtectMedia: &yes}},
	} {
		raw, err := cfg.groupDocument(group, true)
		if err != nil {
			test.Fatal(err)
		}
		documents[name] = string(raw)
	}
	standard := func(content string) string {
		return `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<ls:group xmlns:ls="urn:oma:xml:poc:list-service" xmlns:cp="urn:ietf:params:xml:ns:common-policy"` + "\n" +
			`  xmlns:oxe="urn:oma:xml:xdm:extensions" xmlns:gi="urn:3gpp:ns:mcpttGroupInfo:1.0">` + "\n" + `  <ls:list-service uri="sip:other@mcx.test">` + "\n" +
			content + "\n  </ls:list-service>\n</ls:group>\n"
	}
	documents["silent"] = standard(`<ls:list/>`)
	documents["standard"] = standard(`    <ls:display-name xml:lang="en">Other</ls:display-name>
    <ls:list>
      <ls:entry uri="sip:alice@mcx.test"><gi:user-priority> 3 </gi:user-priority><gi:on-network-required/>
        <gi:mcvideo-mcvideo-id uri="sip:alice.mcvideo@mcx.test"/><gi:mcdata-mcdata-id uri="sip:alice.mcdata@mcx.test"/>
        <gi:user-reception-priority>4</gi:user-reception-priority></ls:entry>
      <ls:entry uri="sip:bob@mcx.test"><gi:on-network-recvonly/><gi:multi-talker-allowed/></ls:entry>
    </ls:list>
    <cp:ruleset>
      <cp:rule id="a"><cp:conditions><ls:is-list-member/></cp:conditions><cp:actions><ls:join-handling>true</ls:join-handling>
        <gi:allow-MCPTT-emergency-alert>1</gi:allow-MCPTT-emergency-alert><gi:mcvideo-allow-imminent-peril-call>true</gi:mcvideo-allow-imminent-peril-call>
        <gi:mcdata-allow-transmit-data-in-this-group>true</gi:mcdata-allow-transmit-data-in-this-group></cp:actions></cp:rule>
      <cp:rule id="b"><cp:conditions><cp:identity><cp:one id="sip:alice@mcx.test"/><cp:one id="sip:bob@mcx.test"/></cp:identity></cp:conditions>
        <cp:actions><gi:allow-imminent-peril-call>true</gi:allow-imminent-peril-call><gi:allow-MCPTT-emergency-call>false</gi:allow-MCPTT-emergency-call></cp:actions></cp:rule>
      <cp:rule id="c"><cp:actions><gi:allow-MCPTT-emergency-call>true</gi:allow-MCPTT-emergency-call></cp:actions></cp:rule>
    </cp:ruleset>
    <oxe:supported-services><oxe:service enabler="urn:urn-7:3gpp-service.ims.icsi.mcptt"><oxe:group-media><gi:mcptt-speech/></oxe:group-media></oxe:service>
      <oxe:service enabler="urn:urn-7:3gpp-service.ims.icsi.mcvideo"/><oxe:service enabler="urn:urn-7:3gpp-service.ims.icsi.mcdata.fd"/></oxe:supported-services>
    <gi:on-network-invite-members>false</gi:on-network-invite-members>
    <gi:on-network-maximum-duration>P1DT2H3M4.5S</gi:on-network-maximum-duration>
    <gi:mcvideo-on-network-maximum-duration>PT1H</gi:mcvideo-on-network-maximum-duration>
    <gi:on-network-hang-timer>PT0.25S</gi:on-network-hang-timer>
    <gi:on-network-in-progress-emergency-state-cancellation-timeout>PT10M</gi:on-network-in-progress-emergency-state-cancellation-timeout>
    <gi:on-network-in-progress-imminent-peril-state-cancellation-timeout>PT0S</gi:on-network-in-progress-imminent-peril-state-cancellation-timeout>
    <gi:on-network-max-participant-count>20</gi:on-network-max-participant-count>
    <gi:on-network-minimum-number-to-start>1</gi:on-network-minimum-number-to-start>
    <gi:on-network-timeout-for-acknowledgement-of-required-members>PT5S</gi:on-network-timeout-for-acknowledgement-of-required-members>
    <gi:on-network-action-upon-expiration-of-timeout-for-acknowledgement-of-required-members>abandon</gi:on-network-action-upon-expiration-of-timeout-for-acknowledgement-of-required-members>
    <gi:multi-talker-control>true</gi:multi-talker-control>
    <gi:protect-media>false</gi:protect-media><gi:mcdata-protect-media>true</gi:mcdata-protect-media>
    <gi:protect-floor-control-signalling>false</gi:protect-floor-control-signalling>
    <gi:mcdata-allow-enhanced-status>false</gi:mcdata-allow-enhanced-status>
    <gi:mcdata-enhanced-status-operational-values><status><id>7</id><shortText><langType>en</langType><langText>on scene</langText></shortText></status></gi:mcdata-enhanced-status-operational-values>
    <gi:mcdata-on-network-max-data-size-auto-recv>500</gi:mcdata-on-network-max-data-size-auto-recv>
    <gi:forbidden-deaffiliation-FAs><gi:entry><gi:uri-entry> sip:fa@mcx.test </gi:uri-entry></gi:entry></gi:forbidden-deaffiliation-FAs>`)
	bad := map[string]string{
		"no-uri":          strings.Replace(standard(""), ` uri="sip:other@mcx.test"`, "", 1),
		"repeated":        standard(`<ls:list><ls:entry uri="sip:a@mcx.test"/><ls:entry uri="sip:a@mcx.test"/></ls:list>`),
		"years":           standard(`<gi:on-network-maximum-duration>P1Y</gi:on-network-maximum-duration>`),
		"no-constituents": standard(`<gi:on-network-temporary/>`),
		"extension":       standard(`<configuration xmlns="urn:openmcx:ns:groupConfiguration:1.0">{"type":</configuration>`),
		"priority":        standard(`<gi:on-network-group-priority>256</gi:on-network-group-priority>`),
		"fa":              standard(`<gi:forbidden-deaffiliation-FAs><gi:entry/></gi:forbidden-deaffiliation-FAs>`),
		"boolean":         standard(`<gi:protect-media>maybe</gi:protect-media>`),
	}
	for name, document := range bad {
		documents["bad-"+name] = document
	}
	for name, document := range documents {
		group, err := parseGroupDocument([]byte(document))
		if (err != nil) != strings.HasPrefix(name, "bad-") {
			test.Fatalf("%s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".xml"), []byte(document), 0o644); err != nil {
			test.Fatal(err)
		}
		if strings.HasPrefix(name, "bad-") {
			continue
		}
		raw, _ := json.MarshalIndent(group, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, name+".json"), append(raw, '\n'), 0o644); err != nil {
			test.Fatal(err)
		}
	}
}
