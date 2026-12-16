//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.3.2.6, 9.3.2.6 and 10.3.2.6 with TS 24.379 clause 7.3.3 steps 11 and 12: a user's further
// profiles of each MC service are stored, read, deleted and kept over a restart; the servers get the rights of the
// selected one, else of the pre-selected one, and only one document has the <Pre-selected-indication>.
func TestSeveralUserProfiles(test *testing.T) {
	const marker = "<Pre-selected-indication></Pre-selected-indication>"
	for _, service := range []struct {
		name, auid, claim, id, mime string
		right                       string   // the action withdrawn in the further profile
		path                        []string // of the right in the servers' record
	}{
		{"mcptt", mcpttProfileAUID, "mcptt_id", alicePTT, userProfileMIME, "allow-activate-emergency-alert", []string{"group_call", "alert"}},
		{"mcvideo", mcvideoProfileAUID, "mcvideo_id", aliceVideo, mcvideoProfileMIME, "allow-private-call", []string{"mcvideo", "private_call", "allow"}},
		{"mcdata", mcdataProfileAUID, "mcdata_id", aliceData, mcdataProfileMIME, "allow-transmit-data", []string{"mcdata", "transmit_data"}},
	} {
		test.Run(service.name, func(test *testing.T) {
			cfg := mcvideoConfig(mcdataLocationConfig(testConfig()))
			cfg.Users[0].GroupCall = &GroupCallPolicy{Alert: true, AlertGroup: cfg.Groups[0].ID}
			cfg.Users[0].MCVideo["private_call"] = PrivateCallPolicy{Allow: true, Targets: []string{"sip:bob.mcvideo@mcx.test"}}
			run := newCMSTest(test, cfg)
			path := func(index string) string {
				return service.auid + "/users/" + service.id + "/" + service.name + "-user-profile-" + index + ".xml"
			}
			configured := run.want(200, "GET", path("1"), run.alice, "", "")
			if strings.Contains(configured, "Pre-selected") {
				test.Fatal("an indication on the only profile")
			}
			further := func(index string, marked bool) string {
				doc := strings.NewReplacer(`user-profile-index="1"`, `user-profile-index="`+index+`"`,
					"user-profile-1.xml</ProfileName>", "user-profile-"+index+".xml</ProfileName>").Replace(configured)
				if at := strings.Index(doc, "<"+service.right); at < 0 {
					test.Fatalf("no <%s> in %s", service.right, doc)
				} else {
					doc = doc[:at] + strings.Replace(doc[at:], ">true<", ">false<", 1)
				}
				if marked {
					doc = strings.Replace(doc, "</ProfileName>", "</ProfileName>"+marker, 1)
				}
				return doc
			}
			granted := func(want bool, index ...string) {
				test.Helper()
				if got := at(run.internal(service.claim, service.id, index...), service.path...) == true; got != want {
					test.Fatalf("index %v: %v %t, want %t", index, service.path, got, want)
				}
			}
			before := run.internal(service.claim, service.id)
			granted(true)

			// Only a configuration manager stores one, at its own index.
			run.want(404, "GET", path("2"), run.alice, "", "")
			run.want(404, "DELETE", path("2"), run.bob, "", "")
			run.want(403, "PUT", path("2"), run.alice, further("2", false), service.mime)
			run.want(409, "PUT", path("3"), run.bob, further("2", false), service.mime)
			run.want(404, "PUT", path("02"), run.bob, further("2", false), service.mime)
			run.want(404, "PUT", path("256"), run.bob, further("256", false), service.mime)
			run.want(201, "PUT", path("2"), run.bob, further("2", false), service.mime)
			run.want(200, "PUT", path("2"), run.bob, further("2", false), service.mime)
			if got := run.want(200, "GET", path("2"), run.alice, "", ""); got != further("2", false) {
				test.Fatalf("not the document stored: %s", got)
			}

			// The configured profile is the pre-selected one while no other has the indication.
			if got := run.want(200, "GET", path("1"), run.alice, "", ""); strings.Count(got, marker) != 1 {
				test.Fatalf("no indication: %s", got)
			}
			granted(true)
			granted(true, "1")
			granted(false, "2")
			granted(true, "7") // no such profile: the pre-selected one
			if got := at(run.internal(service.claim, service.id, "2"), "profile_index"); got != 2.0 {
				test.Fatalf("active profile %v", got)
			}
			if after := run.internal(service.claim, service.id, "1"); !reflect.DeepEqual(before, after) {
				test.Fatalf("the further profile changes the configured one:\n%v\n%v", before, after)
			}

			// Only one document has it: 409 names the profile that does.
			if got := run.want(409, "PUT", path("3"), run.bob, further("3", true), service.mime); !strings.Contains(got,
				"Pre-selected User Profile Indication already exists in: "+service.name+"-user-profile-1.xml") {
				test.Fatal(got)
			}
			run.want(200, "PUT", path("1"), run.bob, configured, service.mime) // without the indication
			run.want(201, "PUT", path("3"), run.bob, further("3", true), service.mime)
			run.want(200, "PUT", path("3"), run.bob, further("3", true), service.mime)
			for _, index := range []string{"1", "2"} {
				doc := further(index, true)
				if got := run.want(409, "PUT", path(index), run.bob, doc, service.mime); !strings.Contains(got,
					"already exists in: "+service.name+"-user-profile-3.xml") {
					test.Fatal(got)
				}
			}
			granted(false) // the pre-selected one is active
			granted(true, "1")
			run.restart()
			granted(false)

			// A change of the configuration leaves the further profiles; a deleted one is gone.
			run.cfg.Users[0].Username = "alice-renamed"
			run.restart()
			granted(false)
			run.want(200, "DELETE", path("3"), run.bob, "", "")
			run.want(404, "GET", path("3"), run.alice, "", "")
			granted(true)
			granted(true, "3")

			// The configured profile deleted: the only one left is the pre-selected one by default.
			run.want(200, "DELETE", path("1"), run.bob, "", "")
			if got := at(run.internal(service.claim, service.id), "profile_index"); got != 2.0 {
				test.Fatalf("active profile %v", got)
			}
			run.want(200, "DELETE", path("2"), run.bob, "", "")
			granted(false)
		})
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.3.2.2 step e with RFC 5875 and RFC 5874: the subscription function gets the entity tag of
// each document a subscription names under that name: the configured profile and a further profile; a name of no
// document is not found (nothing to report) until the document is created, and again once it is deleted. The
// retrieval of the documents is the same.
func TestFurtherProfileInSubscription(test *testing.T) {
	for _, service := range []struct{ name, auid, id, mime string }{
		{"mcptt", mcpttProfileAUID, alicePTT, userProfileMIME},
		{"mcvideo", mcvideoProfileAUID, aliceVideo, mcvideoProfileMIME},
		{"mcdata", mcdataProfileAUID, aliceData, mcdataProfileMIME},
	} {
		test.Run(service.name, func(test *testing.T) {
			run := newCMSTest(test, mcvideoConfig(mcdataLocationConfig(testConfig())))
			name := func(index string) string { return service.name + "-user-profile-" + index + ".xml" }
			path := func(index string) string { return service.auid + "/users/" + service.id + "/" + name(index) }
			tag := func(index string, code int, want string) {
				test.Helper()
				rr := httptest.NewRecorder()
				run.cms.ServeHTTP(rr, internalRequest(run.cfg, "/internal/configuration-document?"+url.Values{
					"auid": {service.auid}, "xui": {service.id}, "document": {name(index)}, "reader": {alicePTT}}.Encode()))
				reply := map[string]string{}
				_ = json.Unmarshal(rr.Body.Bytes(), &reply)
				if rr.Code != code || code == 200 && (reply["document"] != name(index) || reply["document_etag"] != want) {
					test.Fatalf("%s: %d %s, want %d %s", name(index), rr.Code, rr.Body.String(), code, want)
				}
			}
			configured := run.want(200, "GET", path("1"), run.alice, "", "")
			tag("1", 200, documentETag([]byte(configured)))
			// No document of this name: neither read nor reported.
			run.want(404, "GET", path("5"), run.alice, "", "")
			tag("5", 404, "")
			further := strings.Replace(configured, `user-profile-index="1"`, `user-profile-index="5"`, 1)
			run.want(201, "PUT", path("5"), run.bob, further, service.mime)
			tag("5", 200, documentETag([]byte(further)))
			tag("1", 200, documentETag([]byte(run.want(200, "GET", path("1"), run.alice, "", "")))) // as read
			run.want(200, "DELETE", path("5"), run.bob, "", "")
			tag("5", 404, "")
		})
	}
	// The location user configuration document of another index is not found either.
	run := newCMSTest(test, mcdataLocationConfig(testConfig()))
	for document, code := range map[string]int{"location-user-config-1.xml": 200, "location-user-config-7.xml": 404} {
		rr := httptest.NewRecorder()
		run.cms.ServeHTTP(rr, internalRequest(run.cfg, "/internal/configuration-document?"+url.Values{
			"auid": {locationConfigAUID}, "xui": {alicePTT}, "document": {document}, "reader": {alicePTT}}.Encode()))
		if rr.Code != code || code == 200 && !strings.Contains(rr.Body.String(), document) {
			test.Fatalf("%s: %d %s", document, rr.Code, rr.Body.String())
		}
	}
}

// ------------------------------------------------------------------------------
// The generated documents stay valid with the <Pre-selected-indication> element.
func TestPreselectedIndicationConforms(test *testing.T) {
	cfg := testConfig()
	svc := &service{cfg: cfg}
	doc := svc.servedProfileXML(cfg.Users[0]).completed(cfg.Users[0])
	doc.Preselected = &struct{}{}
	raw, err := xml.Marshal(doc)
	if err == nil {
		err = schemaError(userProfileSchema.validate(raw))
	}
	if err != nil {
		test.Fatal(err)
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 9.3.2.12, 10.3.2.12 and 7.4.2.12: the subscription function gets the entity tag of the MCVideo
// and MCData user profiles and of the location user configuration document, the latter under each MC service ID of
// the user; and follows a change of a document.
func TestOtherUsagesInSubscription(test *testing.T) {
	run := newCMSTest(test, mcvideoConfig(mcdataLocationConfig(testConfig())))
	location := locationConfigAUID + "/users/%s/location-user-config-1.xml"
	tag := func(auid, xui, name string) (int, map[string]string) {
		rr := httptest.NewRecorder()
		run.cms.ServeHTTP(rr, internalRequest(run.cfg, "/internal/configuration-document?"+url.Values{"auid": {auid},
			"xui": {xui}, "document": {name}, "reader": {alicePTT}}.Encode()))
		reply := map[string]string{}
		_ = json.Unmarshal(rr.Body.Bytes(), &reply)
		return rr.Code, reply
	}
	for _, tc := range []struct{ auid, xui, name, path string }{
		{mcvideoProfileAUID, aliceVideo, "mcvideo-user-profile-1.xml", mcvideoProfileAUID + "/users/" + aliceVideo + "/mcvideo-user-profile-1.xml"},
		{mcdataProfileAUID, aliceData, "mcdata-user-profile-1.xml", mcdataProfileAUID + "/users/" + aliceData + "/mcdata-user-profile-1.xml"},
		{locationConfigAUID, alicePTT, "location-user-config-1.xml", fmt.Sprintf(location, alicePTT)},
		{locationConfigAUID, aliceVideo, "location-user-config-1.xml", fmt.Sprintf(location, alicePTT)},
		{locationConfigAUID, aliceData, "location-user-config-1.xml", fmt.Sprintf(location, alicePTT)},
	} {
		served := run.want(200, "GET", tc.path, run.alice, "", "")
		code, reply := tag(tc.auid, tc.xui, tc.name)
		if code != 200 || reply["document"] != tc.name || reply["document_etag"] != documentETag([]byte(served)) {
			test.Fatalf("%s %s: %d %v", tc.auid, tc.xui, code, reply)
		}
	}
	// A document of no user is not found.
	for _, auid := range []string{mcvideoProfileAUID, mcdataProfileAUID, locationConfigAUID} {
		if code, _ := tag(auid, "sip:nobody@mcx.test", "x.xml"); code != 404 {
			test.Fatalf("%s of nobody: %d", auid, code)
		}
	}
	// A deleted document is not found (the subscription function then notifies its deletion), a stored one has the
	// entity tag of its content.
	for _, path := range []string{mcvideoProfileAUID + "/users/" + aliceVideo + "/mcvideo-user-profile-1.xml", fmt.Sprintf(location, aliceData)} {
		auid, xui, name := strings.Split(path, "/")[0], strings.Split(path, "/")[2], strings.Split(path, "/")[3]
		document := run.want(200, "GET", path, run.alice, "", "")
		run.want(200, "DELETE", path, run.bob, "", "")
		if code, _ := tag(auid, xui, name); code != 404 {
			test.Fatalf("deleted %s: %d", path, code)
		}
		run.want(201, "PUT", path, run.bob, document, map[string]string{mcvideoProfileAUID: mcvideoProfileMIME, locationConfigAUID: locationConfigMIME}[auid])
		if code, reply := tag(auid, xui, name); code != 200 || reply["document_etag"] != documentETag([]byte(document)) {
			test.Fatalf("stored %s: %d %v", path, code, reply)
		}
	}
}
