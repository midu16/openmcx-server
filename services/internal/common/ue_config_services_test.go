//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Tests of the MCVideo and MCData UE configuration documents (ue_config_services.go; TS 24.484 clauses 9.2 and 10.2).
package common

import (
	"encoding/xml"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// Helper: a site whose user alice has a UE and a group of each MC service.
func ueServicesConfig() Config {
	cfg := testConfig()
	cfg.Users[0].UEs = []string{testUE}
	cfg.Users[0].MCVideoID, cfg.Users[0].MCDataID = "sip:alice.mcvideo@mcx.test", "sip:alice.mcdata@mcx.test"
	group := cfg.Users[0].Groups[0]
	for index := range cfg.Groups {
		if cfg.Groups[index].ID == group {
			cfg.Groups[index].MCVideo = &GroupMCVideo{Members: []string{"sip:alice.mcvideo@mcx.test"}}
			cfg.Groups[index].MCData = &GroupMCData{Members: []string{"sip:alice.mcdata@mcx.test"}}
		}
	}
	return cfg
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 9.2.1A, 9.2.2.1 to 9.2.2.6, 10.2.1A and 10.2.2.1 to 10.2.2.6: the CMS generates the document of a
// UE, valid against its schema; an administrator stores and deletes one, and a document that breaks a rule is answered
// 409 with the phrase of the rule.
func TestServiceUEConfigurations(test *testing.T) {
	for auid, testCase := range map[string]struct {
		xui, root, idElement, group string
		elements                    []string
		outOfRange                  map[string]string
	}{
		mcvideoUEConfigAUID: {"sip:alice.mcvideo@mcx.test", "mcvideo-UE-configuration", "mcvideo-UE-id", "MCVIDEO-Group-ID",
			[]string{"<Max-Simul-Call-Nc10>2<", "<Max-Simul-Call-Nc4>3<", "<Max-Simul-Trans-Nc5>5<", "<group-priority-hierarchy>7<"},
			map[string]string{"<Max-Simul-Call-Nc10>2<": "<Max-Simul-Call-Nc10>0<", "<Max-Simul-Call-Nc4>3<": "<Max-Simul-Call-Nc4>0<",
				"<Max-Simul-Trans-Nc5>5<": "<Max-Simul-Trans-Nc5>0<", "<group-priority-hierarchy>7<": "<group-priority-hierarchy>8<",
				"<Relay-Service>false<": "<Relay-Service>maybe<"}},
		mcdataUEConfigAUID: {"sip:alice.mcdata@mcx.test", "mcdata-UE-configuration", "mcdata-UE-id", "MCData-Group-ID",
			[]string{"<Max-Simul-SDS-Txns-Nc4>5<", "<Max-Simul-FD-Txns-Nc4>5<", "<Conversation-Presentation-Priority>",
				"<Max-Data-Transmissions-In-Group-Nc5>5<", "<Max-Simul-Data-Reception-Nc4>5<", "<group-priority-hierarchy>255<"},
			map[string]string{"<group-priority-hierarchy>255<": "<group-priority-hierarchy>256<",
				"<Relay-Service>false<": "<Relay-Service>maybe<"}},
	} {
		run := newCMSTest(test, ueServicesConfig())
		path := auid + "/users/" + testCase.xui + "/" + testUE
		mime, schema := cmsDocumentType(auid)
		generated := run.want(200, "GET", path, run.alice, "", "")
		for _, want := range append(testCase.elements, `domain="mcx.test"`, "<"+testCase.idElement+"><Instance-ID-URN>"+testUE+"</Instance-ID-URN>",
			"<IPv6Preferred>false</IPv6Preferred>", "<Relay-Service>false</Relay-Service>", "<"+testCase.group+">") {
			if !strings.Contains(generated, want) {
				test.Errorf("%s without %s: %s", auid, want, generated)
			}
		}
		if err := schemaError(schema.validate([]byte(generated))); err != nil {
			test.Errorf("%s not valid: %v", auid, err)
		}
		run.want(409, "DELETE", path, run.bob, "", "") // generated: nothing to delete
		run.want(403, "PUT", path, run.alice, generated, mime)
		stored := strings.Replace(generated, "<IPv6Preferred>false<", "<IPv6Preferred>true<", 1)
		run.want(200, "PUT", path, run.bob, stored, mime)
		run.restart()
		if got := run.want(200, "GET", path, run.alice, "", ""); got != stored {
			test.Errorf("%s served: %s", auid, got)
		}
		if got := run.want(200, "GET", path+"/~~/"+testCase.root+"/on-network/Relay-Service", run.alice, "", ""); !strings.Contains(got, "false") {
			test.Errorf("%s element: %s", auid, got)
		}

		refuse := func(name, body, phrase string) {
			test.Helper()
			if rr := run.send("PUT", path, run.bob, body, mime); body == generated || rr.Code != 409 || !strings.Contains(rr.Body.String(), phrase) {
				test.Errorf("%s, %s: %d %s", auid, name, rr.Code, rr.Body.String())
			}
		}
		for old, new := range testCase.outOfRange {
			refuse(new, strings.Replace(generated, old, new, 1), "element value out of range")
		}
		refuse("no on-network", generated[:strings.Index(generated, "<on-network>")]+"</"+testCase.root+">", "semantic error")
		refuse("another domain", strings.Replace(generated, `domain="mcx.test"`, `domain="other.test"`, 1), "unknown domain name")
		refuse("domain syntax", strings.Replace(generated, `domain="mcx.test"`, `domain="-mcx..test"`, 1), "syntactically incorrect domain name")
		refuse("group ID", strings.Replace(generated, "<"+testCase.group+">sip:", "<"+testCase.group+">", 1), "semantic error")
		refuse("instance ID", strings.Replace(generated, testUE, "urn:gsma:imei:12", 1), "syntactically incorrect Instance ID URN")
		refuse("undefined element", strings.Replace(generated, "<common>", "<colour/><common>", 1), "schema-validation-error")
		for inner, phrase := range map[string]string{
			"<TAC>1234567</TAC>":                  "syntactically incorrect Type Allocation Code",
			"<TAC>12345678</TAC><SNR>12345</SNR>": "syntactically incorrect Serial Number",
			"<TAC>12345678</TAC><SNR-range><Low-SNR>1</Low-SNR><High-SNR>000009</High-SNR></SNR-range>": "syntactically incorrect Serial Number range",
		} {
			refuse(inner, strings.Replace(generated, "<common>", "<"+testCase.idElement+"><IMEI-range>"+inner+"</IMEI-range></"+testCase.idElement+"><common>", 1), phrase)
		}
		run.want(409, "PUT", auid+"/users/sip:nobody@mcx.test/"+testUE, run.bob, generated, mime)
		run.want(404, "PUT", auid+"/users/"+testCase.xui+"/other.xml", run.bob, generated, mime)
		run.want(200, "DELETE", path, run.bob, "", "")
		if got := run.want(200, "GET", path, run.alice, "", ""); got != generated {
			test.Errorf("%s: not the generated document: %s", auid, got)
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 9.2.1 and 10.2.1: the master documents of the configuration, with their own values, and those out of
// range refused at start. A user without a group of the service has no document.
func TestServiceUEMasterDocuments(test *testing.T) {
	cfg := ueServicesConfig()
	cfg.MCVideoUEConfig = &MCVideoUEConfig{Name: "Video phones", MaxTransmissionsNc5: 2, PrioritizedGroups: []UEGroupPriority{{"sip:team@mcx.test", 3}}}
	cfg.MCDataUEConfig = &MCDataUEConfig{MaxFDTransactions: 2, PrioritizedGroups: []UEGroupPriority{{"sip:team@mcx.test", 200}}}
	if err := cfg.Validate(); err != nil {
		test.Fatal(err)
	}
	svc := &service{cfg: cfg}
	video, ok, err := svc.mcvideoUEConfigDocument(cfg.Users[0], testUE)
	if err != nil || !ok || xml.Unmarshal(video, new(mcvideoUEConfigXML)) != nil || !strings.Contains(string(video), "<name>Video phones</name>") ||
		!strings.Contains(string(video), "<Max-Simul-Trans-Nc5>2<") || !strings.Contains(string(video), "<group-priority-hierarchy>3<") {
		test.Errorf("MCVideo: %v %v %s", ok, err, video)
	}
	data, ok, err := svc.mcdataUEConfigDocument(cfg.Users[0], testUE)
	if err != nil || !ok || !strings.Contains(string(data), "<Max-Simul-FD-Txns-Nc4>2<") || strings.Count(string(data), "<group-priority-hierarchy>200<") != 4 {
		test.Errorf("MCData: %v %v %s", ok, err, data)
	}
	if _, ok, _ := (&service{cfg: testConfig()}).mcvideoUEConfigDocument(User{}, testUE); ok {
		test.Error("a document without a prioritized group")
	}
	for _, change := range []func(*Config){
		func(cfg *Config) { cfg.MCVideoUEConfig = &MCVideoUEConfig{MaxGroupCallsNc4: -1} },
		func(cfg *Config) {
			cfg.MCVideoUEConfig = &MCVideoUEConfig{PrioritizedGroups: []UEGroupPriority{{"sip:team@mcx.test", 8}}}
		},
		func(cfg *Config) {
			cfg.MCDataUEConfig = &MCDataUEConfig{PrioritizedGroups: []UEGroupPriority{{"sip:team@mcx.test", 256}}}
		},
	} {
		bad := ueServicesConfig()
		change(&bad)
		if bad.Validate() == nil {
			test.Error("a master document out of range accepted")
		}
	}
}
