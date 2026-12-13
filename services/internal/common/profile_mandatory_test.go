//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.3.2.1, 9.3.2.1 and 10.3.2.1: the user profile documents the CMS serves have the mandatory
// elements whatever the configuration sets, every <entry> has an "index", and they conform to their schemas. They read
// back as the configuration: "no limit" and "no target" do not become limits or targets.
func TestProfileMandatoryElements(test *testing.T) {
	cfg := mcvideoConfig(testConfig())
	cfg.Users[0].MaxAffiliations = 0
	delete(cfg.Users[0].MCVideo, "max_affiliations")
	cfg.Users[0].MCDataID = "sip:alice.mcdata@mcx.test"
	cfg.Users[1].MCDataID = "sip:bob.mcdata@mcx.test"
	cfg.Users[1].MCData = &MCDataPolicy{ReleaseAnyUser: true}
	cfg.FunctionalAliases = []FunctionalAlias{{ID: "sip:a@mcx.test", Users: []string{cfg.Users[0].MCPTTID}},
		{ID: "sip:b@mcx.test", Users: []string{cfg.Users[0].MCPTTID}}}
	svc := &service{cfg: cfg}
	user := cfg.Users[0]
	video, err := svc.mcvideoProfileXML(user)
	if err != nil {
		test.Fatal(err)
	}
	none := `<entry entry-info="UsePreConfigured" index="0"><uri-entry></uri-entry></entry>`
	alias := `<UserAlias><alias-entry index="0">alice</alias-entry></UserAlias>`
	for _, testCase := range []struct {
		name   string
		doc    any
		schema *documentSchema
		want   []string
	}{
		{"MCPTT", svc.servedProfileXML(user).completed(user), userProfileSchema, []string{alias,
			"<MaxAffiliationsN2>4294967295</MaxAffiliationsN2><MaxSimultaneousTransmissionsN7>1</MaxSimultaneousTransmissionsN7>",
			`<FunctionalAliasList><entry index="0"><uri-entry>sip:a@mcx.test</uri-entry></entry><entry index="1">`}},
		{"MCVideo", video.completed(user), mcvideoProfileSchema, []string{alias,
			"<MaxAffiliationsN2>4294967295</MaxAffiliationsN2>", "<PrivateEmergencyAlert>" + none,
			"<EmergencyCall><MCVideoPrivateRecipient><entry "}},
		{"MCData", svc.mcdataProfileXML(user).completed(svc, user), mcdataProfileSchema, []string{alias,
			"<MaxAffiliationsN2>4294967295</MaxAffiliationsN2>",
			`<FileDistribution><FD-Cancel-List-Entry index="0"><MCData-ID><uri-entry>sip:alice.mcdata@mcx.test</uri-entry></MCData-ID>`,
			`<FD-Cancel-List-Entry index="1"><MCData-ID><uri-entry>sip:bob.mcdata@mcx.test</uri-entry></MCData-ID>`}},
	} {
		raw, err := xml.Marshal(testCase.doc)
		if err == nil {
			err = schemaError(testCase.schema.validate(raw))
		}
		if err != nil {
			test.Fatalf("%s: %v\n%s", testCase.name, err, raw)
		}
		for _, want := range testCase.want {
			if !strings.Contains(string(raw), want) {
				test.Errorf("%s: no %s in\n%s", testCase.name, want, raw)
			}
		}
		for _, entry := range regexp.MustCompile(`<entry[ >][^<]*`).FindAllString(string(raw), -1) {
			if !strings.Contains(entry, ` index="`) {
				test.Errorf("%s: an <entry> without an index: %s", testCase.name, entry)
			}
		}
	}
	back := applyProfile(user, svc.servedProfileXML(user).completed(user))
	if back.MaxAffiliations != 0 || back.PrivateCall.AlertAny || len(back.PrivateCall.AlertRecipients) != 0 {
		test.Errorf("the mandatory elements read back as limits or targets: %d %+v", back.MaxAffiliations, back.PrivateCall)
	}
	if limit := video.completed(user).rights().MaxAffiliations; limit != 0 {
		test.Errorf("MCVideo: no limit reads back as %d", limit)
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 6.3.4.3: a profile an administrator stored before the mandatory elements were added stays: the
// entity tag it is kept under is the one of the document built from the configuration, without them.
func TestUploadedProfileSurvivesMandatoryElements(test *testing.T) {
	cfg := testConfig()
	svc := &service{cfg: cfg, profileDocs: map[string][]byte{}, profileBases: map[string]string{}}
	user := cfg.Users[0]
	raw, err := xml.Marshal(svc.servedProfileXML(user))
	if err != nil {
		test.Fatal(err)
	}
	for _, added := range []string{"UserAlias", "MaxSimultaneousTransmissionsN7", "4294967295", `entry index="`} {
		if strings.Contains(string(raw), added) {
			test.Fatalf("the document of the configuration has %s: its stored entity tag changes", added)
		}
	}
	svc.profileDocs[user.MCPTTID] = []byte("<stored/>")
	svc.profileBases[user.MCPTTID] = documentETag(append([]byte(xml.Header), raw...))
	if stored, ok := svc.uploadedProfile(user); !ok || string(stored) != "<stored/>" {
		test.Fatal("the stored profile was dropped")
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.3.2.6, 9.3.2.6, 8.4.2.6, 9.4.2.6 and 10.4.2.6: a document URI that breaks a validation constraint
// is answered 409 with <constraint-failure>; a document that does not exist stays 404.
func TestCMSDocumentURIConstraints(test *testing.T) {
	key := testKey(test)
	cfg := mcvideoConfig(testConfig())
	cfg.Users[1].ConfigManagement = true
	cms := roleHandler(test, RoleCMS, cfg, key, test.TempDir())
	bob := tokenFor(test, cfg, key, "bob", testNow, cfg.ServerClientID)
	mcptt, video := url.PathEscape(cfg.Users[0].MCPTTID), url.PathEscape("sip:alice.mcvideo@mcx.test")
	for _, testCase := range []struct {
		method, path, token string
		status              int
		phrase              string
	}{
		{"GET", "org.3gpp.other/users/" + mcptt + "/x.xml", bob, 409, "invalid application id used"},
		{"PUT", "org.3gpp.other/global/service-config.xml", bob, 409, "invalid application id used"},
		{"DELETE", "other", bob, 409, "invalid application id used"},
		{"GET", "org.3gpp.other/global/service-config.xml", "", 403, ""},
		{"GET", "org.3gpp.mcvideo.service-config/users/" + video + "/service-config.xml", bob, 409, "invalid XUI"},
		{"GET", "org.3gpp.mcdata.service-config/users/" + video + "/service-config.xml", bob, 409, "invalid XUI"},
		{"GET", "org.3gpp.mcptt.service-config/users/" + mcptt + "/service-config.xml", bob, 404, ""},
		{"PUT", "org.3gpp.mcptt.user-profile/users/" + mcptt + "/mcptt-profile.xml", bob, 409, "does not comply with the format"},
		{"PUT", "org.3gpp.mcptt.user-profile/users/" + mcptt + "/mcptt-user-profile-a.xml", bob, 409, "does not comply with the format"},
		{"PUT", "org.3gpp.mcptt.user-profile/users/" + mcptt + "/mcptt-user-profile-2.xml", bob, 404, ""},
		{"PUT", "org.3gpp.mcvideo.user-profile/users/" + video + "/mcvideo-profile.xml", bob, 409, "does not comply with the format"},
		{"GET", "org.3gpp.mcptt.user-profile/users/" + mcptt + "/mcptt-profile.xml", bob, 404, ""},
		{"GET", "org.3gpp.mcdata.ue-config/users/" + mcptt + "/x.xml", bob, 404, ""},
		{"GET", "org.3gpp.mcptt.user-profile/users/" + mcptt + "/mcptt-user-profile-1.xml", bob, 200, ""},
		{"PUT", "org.3gpp.mcdata.user-profile/users/" + mcptt + "/mcdata-profile.xml", bob, 409, "does not comply with the format"},
		{"DELETE", "org.3gpp.mcptt.user-profile/users/" + mcptt + "/mcptt-user-profile-2.xml", bob, 404, ""},
	} {
		request := httptest.NewRequest(testCase.method, "/xcap-root/"+testCase.path, strings.NewReader("<x/>"))
		if testCase.token != "" {
			request.Header.Set("Authorization", "Bearer "+testCase.token)
		}
		rr := httptest.NewRecorder()
		cms.ServeHTTP(rr, request)
		body := rr.Body.String()
		if rr.Code != testCase.status || (testCase.status == http.StatusConflict) != strings.Contains(body, "constraint-failure") ||
			!strings.Contains(body, testCase.phrase) {
			test.Errorf("%s %s: %d %s", testCase.method, testCase.path, rr.Code, body)
		}
	}
}
