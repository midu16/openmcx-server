//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"net/url"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.8, 9.4.2.8 and 10.4.2.8: each service configuration document is stored and deleted under its
// own name; "service-config.xml", which earlier clients ask for, still reads the MCVideo and MCData ones.
func TestServiceConfigurationDocumentNames(test *testing.T) {
	run := newCMSTest(test, testConfig())
	for service, name := range map[string]string{"mcptt": "service-config.xml", "mcvideo": "mcvideo-service-config.xml",
		"mcdata": "mcdata-service-config.xml"} {
		tree := "org.3gpp." + service + ".service-config/global/"
		mime := "application/vnd.3gpp." + service + "-service-config+xml"
		document := run.want(200, "GET", tree+name, run.alice, "", "")
		run.want(200, "PUT", tree+name, run.bob, document, mime)
		if run.want(200, "GET", tree+"service-config.xml", run.alice, "", "") != document {
			test.Errorf("%s: another document under the earlier name", service)
		}
		if service != "mcptt" {
			run.want(404, "PUT", tree+"service-config.xml", run.bob, document, mime)
			run.want(404, "DELETE", tree+"service-config.xml", run.bob, "", "")
		}
		run.want(200, "DELETE", tree+name, run.bob, "", "")
		run.want(404, "GET", tree+"other.xml", run.alice, "", "")
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.6.3 to 6.3.12.3: an element, an attribute and the namespace bindings of a document.
func TestCMSNodes(test *testing.T) {
	run := newCMSTest(test, mcvideoConfig(mcdataLocationConfig(testConfig())))
	path := "org.3gpp.mcptt.user-profile/users/" + alicePTT + "/mcptt-user-profile-1.xml"
	node := func(selector string) string { return path + "/~~/mcptt-user-profile" + selector }
	document := run.want(200, "GET", path, run.alice, "", "")

	// GET: the type of the node and the entity tag of the document; only of one's own document.
	whole := run.send("GET", path, run.alice, "", "")
	rr := run.send("GET", node("/ProfileName"), run.alice, "", "")
	if rr.Code != 200 || rr.Header().Get("Content-Type") != "application/xcap-el+xml" ||
		rr.Header().Get("ETag") != whole.Header().Get("ETag") ||
		rr.Body.String() != `<ProfileName xmlns="`+profileNS+`">mcptt-user-profile-1.xml</ProfileName>` {
		test.Fatalf("element: %d %v %s", rr.Code, rr.Header(), rr.Body.String())
	}
	if run.send("GET", node("/ProfileName"), run.alice, "", "", "If-None-Match", whole.Header().Get("ETag")).Code != 412 &&
		run.send("GET", node("/ProfileName"), run.alice, "", "", "If-None-Match", whole.Header().Get("ETag")).Code != 304 {
		test.Error("a conditional GET is not honoured")
	}
	if got := run.want(200, "GET", node("/@XUI-URI"), run.alice, "", ""); got != alicePTT {
		test.Errorf("attribute: %s", got)
	}
	if got := run.want(200, "GET", node("/namespace::*"), run.alice, "", ""); !strings.Contains(got, profileNS) {
		test.Errorf("namespace bindings: %s", got)
	}
	run.want(404, "GET", node("/Nothing"), run.alice, "", "")
	run.want(404, "GET", node("/@nothing"), run.alice, "", "")
	run.want(400, "GET", node("/x:Common"), run.alice, "", "")
	run.want(401, "GET", node("/ProfileName"), "none", "", "")
	prefixed := path + "/~~/p:mcptt-user-profile/r:ruleset?" + url.PathEscape("xmlns(p="+profileNS+")xmlns(r="+commonPolicyNS+")")
	run.want(200, "GET", prefixed, run.alice, "", "")

	// PUT and DELETE of an element: refused without the right; an optional element returns to its place in the order.
	element := `<ProfileName xmlns="` + profileNS + `">Night shift</ProfileName>`
	run.want(403, "PUT", node("/ProfileName"), run.alice, element, xcapElementMIME)
	run.want(200, "PUT", node("/ProfileName"), run.bob, element, xcapElementMIME)
	run.restart()
	if got := run.want(200, "GET", path, run.alice, "", ""); !strings.Contains(got, "<ProfileName>Night shift</ProfileName>") {
		test.Fatalf("not stored: %s", got)
	}
	run.want(403, "DELETE", node("/ProfileName"), run.alice, "", "")
	run.want(200, "DELETE", node("/ProfileName"), run.bob, "", "")
	run.want(404, "GET", node("/ProfileName"), run.alice, "", "")
	run.want(404, "DELETE", node("/ProfileName"), run.bob, "", "")
	run.want(201, "PUT", node("/ProfileName"), run.bob, "<ProfileName>Day shift</ProfileName>", xcapElementMIME)
	run.want(200, "PUT", path, run.bob, document, userProfileMIME)

	// The rights of a changed element are the servers'.
	actions := `/r:ruleset/r:rule/r:actions/allow-private-call?` + url.PathEscape("xmlns(r="+commonPolicyNS+")")
	if rr := run.send("PUT", node(actions), run.bob, "<allow-private-call>true</allow-private-call>", xcapElementMIME); rr.Code >= 300 {
		test.Fatalf("right: %d %s", rr.Code, rr.Body.String())
	}
	if at(run.internal("mcptt_id", alicePTT), "private_call", "allow") != true {
		test.Error("the right in the changed element is not applied")
	}

	// PUT and DELETE of an attribute.
	run.want(200, "PUT", node("/@user-profile-index"), run.bob, "1", xcapAttributeMIME)
	for name, testCase := range map[string]struct {
		method, selector, body, mime string
		status                       int
		want                         string
	}{
		"another index":         {"PUT", "/@user-profile-index", "2", xcapAttributeMIME, 409, "constraint-failure"},
		"not a value":           {"PUT", "/@user-profile-index", "<1", xcapAttributeMIME, 409, "not-xml-att-value"},
		"mandatory attribute":   {"DELETE", "/@XUI-URI", "", "", 409, ""},
		"mandatory element":     {"DELETE", "/Common/MCPTTUserID/uri-entry", "", "", 409, "schema-validation-error"},
		"root":                  {"DELETE", "", "", "", 409, "cannot-delete"},
		"not an element":        {"PUT", "/ProfileName", "<ProfileName>", xcapElementMIME, 409, "not-xml-frag"},
		"another element":       {"PUT", "/ProfileName", "<Status>true</Status>", xcapElementMIME, 409, "cannot-insert"},
		"unknown element":       {"PUT", "/Unknown", "<Unknown/>", xcapElementMIME, 409, "schema-validation-error"},
		"no parent":             {"PUT", "/Nothing/Status", "<Status>true</Status>", xcapElementMIME, 409, "no-parent"},
		"type of the document":  {"PUT", "/ProfileName", element, userProfileMIME, 415, ""},
		"type of the attribute": {"PUT", "/@user-profile-index", "1", xcapElementMIME, 415, ""},
		"namespace bindings":    {"PUT", "/namespace::*", "", "application/xcap-ns+xml", 405, ""},
	} {
		if got := run.want(testCase.status, testCase.method, node(testCase.selector), run.bob, testCase.body, testCase.mime); !strings.Contains(got, testCase.want) {
			test.Errorf("%s: %s", name, got)
		}
	}
	run.want(412, "PUT", node("/ProfileName"), run.bob, element, xcapElementMIME, "If-Match", `"other"`)
	run.want(409, "PUT", strings.Replace(node("/ProfileName"), "-1.xml", "-2.xml", 1), run.bob, element, xcapElementMIME)
	run.want(404, "DELETE", strings.Replace(node("/ProfileName"), "-1.xml", "-2.xml", 1), run.bob, "", "")
	run.want(405, "POST", node("/ProfileName"), run.bob, "", "")
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.6.3 and 6.3.8.3: the nodes of every document the CMS serves.
func TestCMSNodesOfEveryDocument(test *testing.T) {
	cfg := mcvideoConfig(mcdataLocationConfig(testConfig()))
	cfg.Users[0].UEs = []string{"urn:uuid:277e3711-2baa-49d0-afc5-d941ad318056"}
	run := newCMSTest(test, cfg)
	for _, path := range []string{
		"org.3gpp.mcptt.user-profile/users/" + alicePTT + "/mcptt-user-profile-1.xml",
		"org.3gpp.mcvideo.user-profile/users/sip:alice.mcvideo@mcx.test/mcvideo-user-profile-1.xml",
		"org.3gpp.mcdata.user-profile/users/" + aliceData + "/mcdata-user-profile-1.xml",
		locationConfigAUID + "/users/" + alicePTT + "/location-user-config-1.xml",
		mcpttUEConfigAUID + "/users/" + alicePTT + "/" + cfg.Users[0].UEs[0],
		"org.3gpp.mcptt.service-config/global/service-config.xml",
		"org.3gpp.mcvideo.service-config/global/mcvideo-service-config.xml",
		"org.3gpp.mcdata.service-config/global/mcdata-service-config.xml",
	} {
		root, err := parseXMLTree([]byte(run.want(200, "GET", path, run.alice, "", "")))
		if err != nil {
			test.Fatal(err)
		}
		at := path + "/~~/" + root.Name.Local + "/" + root.Children[0].Name.Local + "[1]"
		element := run.want(200, "GET", at, run.alice, "", "")
		run.want(403, "PUT", at, run.alice, element, xcapElementMIME)
		run.want(200, "PUT", at, run.bob, element, xcapElementMIME)
		if got := run.want(200, "GET", at, run.alice, "", ""); got != element {
			test.Errorf("%s: %s want %s", path, got, element)
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.3.2.11, 9.3.2.11 and 10.3.2.11: the user of a profile changes its aliases, where the site allows
// it, and nothing else.
func TestCMSOwnAlias(test *testing.T) {
	cfg := mcvideoConfig(mcdataLocationConfig(testConfig()))
	cfg.Users[0].AliasManagement = true
	run := newCMSTest(test, cfg)
	for _, testCase := range []struct{ service, id, claim string }{{"mcptt", alicePTT, "mcptt_id"},
		{"mcvideo", "sip:alice.mcvideo@mcx.test", "mcvideo_id"}, {"mcdata", aliceData, "mcdata_id"}} {
		root := testCase.service + "-user-profile"
		path := "org.3gpp." + testCase.service + ".user-profile/users/" + testCase.id + "/" + root + "-1.xml"
		common := path + "/~~/" + root + "/Common"
		entry := common + `/UserAlias/alias-entry`
		rights := func() [2]bool {
			user := run.internal(testCase.claim, testCase.id)
			return [2]bool{at(user, "private_call", "allow") == true, at(user, "private_call", "callable") != false}
		}
		before := rights()
		run.want(200, "PUT", entry+`[@index="0"]`, run.alice, `<alias-entry index="0">Falcon</alias-entry>`, xcapElementMIME)
		run.want(201, "PUT", entry+`[@index="1"]`, run.alice, `<alias-entry index="1">Night Falcon</alias-entry>`, xcapElementMIME)
		if got := run.want(200, "GET", entry+`[@index="1"]`, run.alice, "", ""); !strings.Contains(got, ">Night Falcon<") {
			test.Errorf("%s: %s", testCase.service, got)
		}
		run.want(200, "DELETE", entry+`[@index="1"]`, run.alice, "", "")
		if after := rights(); before != after {
			test.Errorf("%s: the rights changed with the alias: %v %v", testCase.service, before, after)
		}
		document := run.want(200, "GET", path, run.alice, "", "")
		whole := run.want(200, "GET", common+"/UserAlias", run.alice, "", "")
		for name, request := range map[string][2]string{"all aliases": {common + "/UserAlias", whole},
			"profile name": {path + "/~~/" + root + "/ProfileName", "<ProfileName>x</ProfileName>"},
			"any element":  {common + "/UserAlias/*[1]", `<alias-entry index="0">x</alias-entry>`}} {
			if rr := run.send("PUT", request[0], run.alice, request[1], xcapElementMIME); rr.Code != 403 {
				test.Errorf("%s: %s: %d %s", testCase.service, name, rr.Code, rr.Body.String())
			}
		}
		run.want(409, "PUT", entry+`[@index="0"]`, run.alice, `<alias-entry index="0"><allow-regroup>true</allow-regroup></alias-entry>`, xcapElementMIME)
		if run.want(200, "GET", path, run.alice, "", "") != document {
			test.Errorf("%s: a refused request changed the document", testCase.service)
		}
	}
	run.cfg.Users[0].AliasManagement = false
	run.restart()
	run.want(403, "PUT", "org.3gpp.mcptt.user-profile/users/"+alicePTT+`/mcptt-user-profile-1.xml/~~/mcptt-user-profile/Common/UserAlias/alias-entry[@index="0"]`,
		run.alice, `<alias-entry index="0">Falcon</alias-entry>`, xcapElementMIME)
}

// ------------------------------------------------------------------------------
// Namespaces in XML 1.0 section 3: "xml" is not declared, and no other prefix is bound to its namespace.
func TestSerializeKeepsXMLPrefix(test *testing.T) {
	root, err := parseXMLTree([]byte(`<a xmlns="urn:a"><b xml:lang="en">x</b></a>`))
	if err != nil {
		test.Fatal(err)
	}
	if got := string(root.serialize()); !strings.HasSuffix(got, `<a xmlns="urn:a"><b xml:lang="en">x</b></a>`) {
		test.Error(got)
	}
}
