//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"encoding/xml"
	"regexp"
	"testing"
)

// ------------------------------------------------------------------------------
// Helper: doc without the element name (any namespace prefix, with its content), unmarshalled into out.
func withoutElement(test *testing.T, doc []byte, name string, out any) {
	test.Helper()
	pattern := regexp.MustCompile(`<(?:[A-Za-z0-9]+:)?` + regexp.QuoteMeta(name) + `(?:\s[^>]*)?>[^<]*</(?:[A-Za-z0-9]+:)?` +
		regexp.QuoteMeta(name) + `>`)
	if !pattern.Match(doc) {
		test.Fatalf("the document has no <%s>: %s", name, doc)
	}
	if err := xml.Unmarshal(pattern.ReplaceAll(doc, nil), out); err != nil {
		test.Fatal(err)
	}
}

// ------------------------------------------------------------------------------
// The default of an absent element (TS 24.484 clause 8.3.2.7 p54, p114, p177, p183, p186, p189, p192, p195 and p234): each
// "true" element of the MCPTT user profile grants its right; the same document without it does not, which is the
// "false" the clause makes the default: <allow-private-call> (p54), <allow-private-call-to-any-user> (p114),
// <allow-to-receive-private-call-from-any-user> (p177), <allow-call-transfer> (p183),
// <allow-call-transfer-to-any-user> (p186: absent, only the listed transfer targets), <allow-call-forwarding> (p189),
// <call-forwarding-on> (p192), <forward-to-functional-alias> (p195) and <allow-trigger-remote-floor-request> (p234).
func TestMCPTTProfileAbsentElementDefaults(test *testing.T) {
	user := User{MCPTTID: "sip:a@mcx.test", TriggerRemoteFloorRequest: true,
		PrivateCall: &PrivateCallPolicy{Allow: true, AnyTarget: true, IncomingAny: true, Transfer: true, TransferAny: true, AllowForwarding: true,
			ForwardingOn: true, ForwardToFunctionalAlias: true, ForwardingCondition: "immediate", ForwardingTarget: "sip:fa@mcx.test"}}
	rendered, err := xml.Marshal(userProfileXML(user))
	if err != nil {
		test.Fatal(err)
	}
	read := func(doc profileXML) User { return applyProfile(User{MCPTTID: user.MCPTTID}, doc) }
	var full profileXML
	if err := xml.Unmarshal(rendered, &full); err != nil {
		test.Fatal(err)
	}
	granted := read(full)
	for _, testCase := range []struct {
		element string
		right   func(User) bool
	}{
		{"allow-private-call", func(u User) bool { return u.PrivateCall.Allow }},
		{"allow-private-call-to-any-user", func(u User) bool { return u.PrivateCall.AnyTarget }},
		{"allow-to-receive-private-call-from-any-user", func(u User) bool { return u.PrivateCall.IncomingAny }},
		{"allow-call-transfer", func(u User) bool { return u.PrivateCall.Transfer }},
		{"allow-call-transfer-to-any-user", func(u User) bool { return u.PrivateCall.TransferAny }},
		{"allow-call-forwarding", func(u User) bool { return u.PrivateCall.AllowForwarding }},
		{"call-forwarding-on", func(u User) bool { return u.PrivateCall.ForwardingOn }},
		{"forward-to-functional-alias", func(u User) bool { return u.PrivateCall.ForwardToFunctionalAlias }},
		{"allow-trigger-remote-floor-request", func(u User) bool { return u.TriggerRemoteFloorRequest }},
	} {
		if !testCase.right(granted) {
			test.Fatalf("<%s>true</%s> does not grant its right", testCase.element, testCase.element)
		}
		var doc profileXML
		withoutElement(test, rendered, testCase.element, &doc)
		if testCase.right(read(doc)) {
			test.Fatalf("without <%s> the right is granted: the default is false", testCase.element)
		}
	}
}

// ------------------------------------------------------------------------------
// The default of an absent element (TS 24.484 clause 9.3.2.7 p48, p105 and p141): <allow-private-call> (p48),
// <allow-private-call-to-any-user> (p105) and <allow-to-receive-private-call-from-any-user> (p141) of the MCVideo user
// profile grant their right when "true" and not when absent.
func TestMCVideoProfileAbsentElementDefaults(test *testing.T) {
	const ns = `xmlns="urn:3gpp:ns:mcvideo:user-profile:1.0"`
	doc := []byte(`<mcvideo-user-profile ` + ns + ` XUI-URI="sip:a.mcvideo@mcx.test" user-profile-index="1"><Status>true</Status>` +
		`<cp:ruleset xmlns:cp="urn:ietf:params:xml:ns:common-policy"><cp:rule id="r"><cp:actions>` +
		`<allow-private-call>true</allow-private-call><allow-private-call-to-any-user>true</allow-private-call-to-any-user>` +
		`<allow-to-receive-private-call-from-any-user>true</allow-to-receive-private-call-from-any-user>` +
		`</cp:actions></cp:rule></cp:ruleset></mcvideo-user-profile>`)
	var full mcvideoProfileXML
	if err := xml.Unmarshal(doc, &full); err != nil {
		test.Fatal(err)
	}
	for _, testCase := range []struct {
		element string
		right   func(*PrivateCallPolicy) bool
	}{
		{"allow-private-call", func(p *PrivateCallPolicy) bool { return p.Allow }},
		{"allow-private-call-to-any-user", func(p *PrivateCallPolicy) bool { return p.AnyTarget }},
		{"allow-to-receive-private-call-from-any-user", func(p *PrivateCallPolicy) bool { return p.IncomingAny }},
	} {
		if rights := full.rights(); rights.PrivateCall == nil || !testCase.right(rights.PrivateCall) {
			test.Fatalf("<%s>true</%s> does not grant its right", testCase.element, testCase.element)
		}
		var without mcvideoProfileXML
		withoutElement(test, doc, testCase.element, &without)
		if rights := without.rights(); rights.PrivateCall != nil && testCase.right(rights.PrivateCall) {
			test.Fatalf("without <%s> the right is granted: the default is false", testCase.element)
		}
	}
}

// ------------------------------------------------------------------------------
// The default of an absent element (TS 24.484 clause 10.3.2.7 p94): <allow-one-to-one-communication-from-any-user> of
// the MCData user profile grants its right when "true" and not when absent.
func TestMCDataProfileAbsentElementDefaults(test *testing.T) {
	doc := []byte(`<mcdata-user-profile xmlns="urn:3gpp:ns:mcdata:user-profile:1.0" XUI-URI="sip:a.mcdata@mcx.test" ` +
		`user-profile-index="1"><Status>true</Status><cp:ruleset xmlns:cp="urn:ietf:params:xml:ns:common-policy"><cp:rule id="r">` +
		`<cp:actions><allow-one-to-one-communication-from-any-user>true</allow-one-to-one-communication-from-any-user>` +
		`</cp:actions></cp:rule></cp:ruleset></mcdata-user-profile>`)
	var full mcdataProfileXML
	if err := xml.Unmarshal(doc, &full); err != nil {
		test.Fatal(err)
	}
	if !applyMCDataProfile(nil, full, "").IncomingAny {
		test.Fatal("<allow-one-to-one-communication-from-any-user>true does not grant its right")
	}
	var without mcdataProfileXML
	withoutElement(test, doc, "allow-one-to-one-communication-from-any-user", &without)
	if applyMCDataProfile(&MCDataPolicy{IncomingAny: true}, without, "").IncomingAny {
		test.Fatal("without <allow-one-to-one-communication-from-any-user> the right is granted: the default is false")
	}
}
