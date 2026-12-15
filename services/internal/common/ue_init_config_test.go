//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Tests of the MCS UE initial configuration document (ue_init_config.go; TS 24.484 clause 7.2).
package common

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Helper: the path of the document of a UE under the XCAP root.
func initPath(id string) string { return ueInitConfigAUID + "/users/sip:" + id + "/" + id }

// ------------------------------------------------------------------------------
// TS 24.484 clauses 7.2.1.1, 7.2.2.1 to 7.2.2.5 and 7.2.2.11: the CMS generates the document of any UE from the master
// document; the document of a provisioned UE is for its user and the configuration managers.
func TestUEInitConfigGenerated(test *testing.T) {
	cfg := ueServicesConfig()
	cfg.UEInitConfig = &UEInitConfig{Name: "Radios", T103: 9, PLMN: "999-70", GMSURI: "sip:gms@mcx.test",
		GMS: "https://proxy.mcx.test/gms"}
	run := newCMSTest(test, cfg)
	generated := run.want(200, "GET", initPath(testUE), run.alice, "", "")
	for _, want := range []string{`domain="mcx.test"`, "<mcptt-UE-id><Instance-ID-URN>" + testUE + "</Instance-ID-URN></mcptt-UE-id>",
		"<name>Radios</name>", `<Default-user-profile User-ID="` + cfg.Users[0].MCPTTID + `" user-profile-index="1">`, "<T100>1<",
		"<T101>1<", "<T103>9<", "<T104>1<", "<T132>2<", `<HPLMN PLMN="999-70"><service><MCPTT-to-con-ref>`, "<GMS-URI>sip:gms@mcx.test<",
		"<idms-auth-endpoint>" + cfg.Issuer + "/authorize<", "<CMS-XCAP-root-URI>" + cfg.Endpoints.CMS + "/xcap-root<",
		"<gms>https://proxy.mcx.test/gms<", "<GMS-XCAP-root-URI>https://proxy.mcx.test/gms/xcap-root<",
		"<mutual-authentication>false<", "<MCPTT-Service-Details><IPv6-Required>false</IPv6-Required><Server-URI>" + cfg.ServiceURI,
		// Clause 7.2.2.7 items 14b), 14c) and 14e).
		"<MCIdM-Service-Details><IPv6-Required>false</IPv6-Required><Server-URI>" + cfg.Issuer + "</Server-URI><anyExt><Idm-Client-Id>" +
			cfg.OAuthClientID + "</Idm-Client-Id></anyExt></MCIdM-Service-Details>"} {
		if !strings.Contains(generated, want) {
			test.Errorf("without %s: %s", want, generated)
		}
	}
	run.want(200, "GET", initPath(testUE), run.bob, "", "")
	other := "urn:uuid:11111111-2222-4333-8444-555555555555"
	if got := run.want(200, "GET", initPath(other), run.alice, "", ""); strings.Contains(got, "Default-user-profile") || !strings.Contains(got, other) {
		test.Errorf("the document of another UE: %s", got)
	}
	run.want(404, "GET", initPath("phone"), run.alice, "", "")
	if got := run.want(409, "GET", ueInitConfigAUID+"/users/"+testUE+"/"+testUE, run.alice, "", ""); !strings.Contains(got, "invalid XUI") {
		test.Errorf("another XUI: %s", got)
	}

	// Clause 7.2.2.12: the entity tag the subscription function follows, for a reader who may have the document.
	tag := func(reader, id string) int {
		rr := httptest.NewRecorder()
		run.cms.ServeHTTP(rr, internalRequest(cfg, "/internal/configuration-document?"+url.Values{"auid": {ueInitConfigAUID},
			"xui": {"sip:" + id}, "document": {id}, "reader": {reader}}.Encode()))
		return rr.Code
	}
	if code := tag(cfg.Users[0].MCPTTID, testUE); code != http.StatusOK {
		test.Errorf("the owner's subscription: %d", code)
	}
	if code := tag("sip:carol@mcx.test", testUE); code != http.StatusForbidden {
		test.Errorf("another user's subscription: %d", code)
	}

	// Clause 7.2.2.7 items 9 and 14b): a site that requires IPv6 says so for the MC IDM service too.
	cfg.UEInitConfig.IPv6Required = true
	run = newCMSTest(test, cfg)
	if got := run.want(200, "GET", initPath(testUE), run.alice, "", ""); !strings.Contains(got,
		"<MCIdM-Service-Details><IPv6-Required>true<") || !strings.Contains(got, "<MCPTT-Service-Details><IPv6-Required>true<") {
		test.Errorf("IPv6 required: %s", got)
	}

	cfg.Users[0].UEs, cfg.Users[1].UEs = nil, []string{testUE}
	run = newCMSTest(test, cfg)
	run.want(403, "GET", initPath(testUE), run.alice, "", "")
	for _, conf := range []UEInitConfig{{T100: 256}, {PLMN: "1"}, {GMSURI: "gms"}, {CMS: "cms"}} {
		cfg.UEInitConfig = &conf
		if cfg.Validate() == nil {
			test.Errorf("accepted: %+v", conf)
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.4.3, 6.3.5.3 and 7.2.2.6: an administrator stores and deletes the document of a UE; a document
// that breaks a rule is answered 409 with the phrase of the rule.
func TestUEInitConfigConstraints(test *testing.T) {
	cfg := ueServicesConfig()
	cfg.Endpoints.GMS, cfg.Endpoints.CMS, cfg.Endpoints.KMS = "https://gms.mcx.test", "https://cms.mcx.test", "https://kms.mcx.test"
	run := newCMSTest(test, cfg)
	path, mime := initPath(testUE), ueInitConfigMIME
	generated := run.want(200, "GET", path, run.alice, "", "")
	run.want(409, "DELETE", path, run.bob, "", "")
	run.want(403, "PUT", path, run.alice, generated, mime)
	stored := strings.Replace(generated, "<T103>4<", "<T103>0<", 1)
	run.want(200, "PUT", path, run.bob, stored, mime)
	run.restart()
	if got := run.want(200, "GET", path, run.alice, "", ""); got != stored {
		test.Errorf("served: %s", got)
	}
	run.want(200, "PUT", path+"/~~/"+ueInitConfigRoot+"/on-network/Timers/T101", run.bob, "<T101>3</T101>", xcapElementMIME)
	if got := run.want(200, "GET", path+"/~~/"+ueInitConfigRoot+"/on-network/Timers/T101", run.alice, "", ""); !strings.Contains(got, "3") {
		test.Errorf("the element: %s", got)
	}

	refuse := func(old, new, phrase string) {
		test.Helper()
		body := strings.Replace(generated, old, new, 1)
		if rr := run.send("PUT", path, run.bob, body, mime); body == generated || rr.Code != 409 || !strings.Contains(rr.Body.String(), phrase) {
			test.Errorf("%s: %d %s", new, rr.Code, rr.Body.String())
		}
	}
	on := generated[strings.Index(generated, "<on-network>"):strings.Index(generated, "</"+ueInitConfigRoot)]
	refuse(on, "", "semantic error")
	refuse(on, on+on, "semantic error")
	refuse(`domain="mcx.test"`, `domain="other.test"`, "unknown domain name")
	refuse(`domain="mcx.test"`, `domain="-mcx..test"`, "syntactically incorrect domain name")
	refuse(`domain="mcx.test"`, `domain="mcx.test" XUI-URI="sip:other@mcx.test"`, "invalid XUI")
	refuse("<Instance-ID-URN>"+testUE, "<Instance-ID-URN>urn:gsma:imei:12", "syntactically incorrect Instance ID URN")
	ue := "<Instance-ID-URN>" + testUE + "</Instance-ID-URN>"
	refuse(ue, "<IMEI-range><TAC>1234567</TAC></IMEI-range>", "syntactically incorrect Type Allocation Code")
	refuse(ue, "<IMEI-range><TAC>12345678</TAC><SNR>1</SNR></IMEI-range>", "syntactically incorrect Serial Number")
	refuse(ue, "<IMEI-range><TAC>12345678</TAC><SNR-range><Low-SNR>1</Low-SNR><High-SNR>000009</High-SNR></SNR-range></IMEI-range>",
		"syntactically incorrect Serial Number range")
	user := `User-ID="` + run.cfg.Users[0].MCPTTID + `"`
	refuse(user, `User-ID="alice"`, "syntactically incorrect User ID URI")
	refuse(user, `User-ID="sip:nobody@mcx.test"`, "No MCS User Profile configuration document exists")
	refuse(`user-profile-index="1"`, `user-profile-index="77"`, "The user profile index does not identify")
	refuse("<T101>1<", "<T101>256<", "syntactically incorrect timer value: T101")
	for element, phrase := range ueInitConfigURIs {
		if element != "lms" {
			refuse("<"+element+">", "<"+element+">not a uri ", phrase)
		}
	}
	refuse("<mutual-authentication>false</mutual-authentication>", "<mutual-authentication>true</mutual-authentication>", "without a X.509 certificate")
	refuse("<mutual-authentication>false</mutual-authentication>",
		"<mutual-authentication>true</mutual-authentication><x509>c</x509><key>k</key>", "with both a X.509 certificate")
	refuse("<IPv6-Required>false<", "<IPv6-Required>0<", "semantic error")
	refuse("<Server-URI>", "<Server-URI>no uri ", "syntactically incorrect MCPTT server URI")
	refuse(`PLMN="001-01"`, `PLMN="1-1"`, "syntactically incorrect HPLMN value")
	service := generated[strings.Index(generated, "<service>"):strings.Index(generated, "</HPLMN>")]
	refuse(service, service+`<VPLMN PLMN="1-1">`+service+"</VPLMN>", "syntactically incorrect VPLMN value: 1-1")
	refuse("<MCPTT-Service-Details>", `<DN-Info DNN="a..b"/><MCPTT-Service-Details>`, "syntactically incorrect APN/DNN value: a..b")
	refuse("</HPLMN>", `<anyExt><SNSSAI SNSSAI="256-000001"/></anyExt></HPLMN>`, "syntactically incorrect S-NSSAI value: 256-000001")
	refuse("</tls-tunnel-auth-method>", "</tls-tunnel-auth-method><anyExt><lms>lms</lms></anyExt>", "location management server URI")
	refuse("<on-network>", "<colour/><on-network>", "schema-validation-error")
	refuse("<T100>1</T100>", "", "schema-validation-error")

	refuse("<MCPTT-Service-Details>", "<DN-Info/><MCPTT-Service-Details>", "schema-validation-error")
	// The optional parts of clause 7.2.2.1 together.
	whole := strings.Replace(generated, ue, "<IMEI-range><TAC>12345678</TAC><SNR>123456</SNR><SNR-range><Low-SNR>000001</Low-SNR>"+
		"<High-SNR>000009</High-SNR></SNR-range></IMEI-range>", 1)
	whole = strings.Replace(whole, "</HPLMN>", `<VPLMN PLMN="001-02">`+service+`</VPLMN><anyExt><SNSSAI SNSSAI="1-000001"/></anyExt></HPLMN>`, 1)
	whole = strings.Replace(whole, "<MCPTT-Service-Details>", `<DN-Info DNN="mcptt.example"/><MCPTT-Service-Details>`, 1)
	run.want(200, "PUT", path, run.bob, whole, mime)

	// <off-network> alone, with its timers and counters.
	off := "<off-network><Timers>"
	for _, name := range strings.Fields("TFG1 TFG2 TFG3 TFG4 TFG5 TFG11 TFG12 TFG13 TFG14 TFP1 TFP2 TFP3 TFP4 TFP5 TFP6 TFP7 TFB1 TFB2 TFB3 " +
		"T201 T203 T204 T205 T230 T233 TFE1 TFE2") {
		off += "<" + name + ">10</" + name + ">"
	}
	off += "</Timers><Counters>"
	for _, name := range strings.Fields("CFP1 CFP3 CFP4 CFP6 CFG11 CFG12 C201 C204 C205") {
		off += "<" + name + ">3</" + name + ">"
	}
	off += "</Counters></off-network>"
	run.want(200, "PUT", path, run.bob, strings.Replace(generated, on, off, 1), mime)
	refuse(on, strings.Replace(off, "<TFB2>10<", "<TFB2>11<", 1), "syntactically incorrect timer value: TFB2")
	refuse(on, strings.Replace(off, "<C204>3<", "<C204>256<", 1), "syntactically incorrect counter value: C204")

	run.want(200, "DELETE", path, run.bob, "", "")
	if got := run.want(200, "GET", path, run.alice, "", ""); got != generated {
		test.Errorf("not the generated document: %s", got)
	}
}
