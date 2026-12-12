//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.6, 9.4.2.6 and 10.4.2.6: each service configuration document within the rules is taken and each
// one outside of them is a 409 <constraint-failure>, whatever its schema says.
func TestServiceConfigurationConstraints(test *testing.T) {
	cfg := testConfig()
	svc := &service{cfg: cfg}
	for _, name := range []string{"mcptt", "mcvideo", "mcdata"} {
		served, _, schema, _ := svc.serviceConfigDocument("org.3gpp." + name + ".service-config")
		doc := string(served)
		on := regexp.MustCompile(`(?s)<on-network>.*</on-network>`).FindString(doc)
		params := regexp.MustCompile(`(?s)<service-configuration-params.*</service-configuration-params>`).FindString(doc)
		if on == "" || params == "" {
			test.Fatalf("%s: unexpected document %s", name, doc)
		}
		replace := func(old, new string) string {
			if !strings.Contains(doc, old) {
				test.Fatalf("%s: no %s in %s", name, old, doc)
			}
			return strings.Replace(doc, old, new, 1)
		}
		priority := func(kind, space, level string) string {
			return regexp.MustCompile(`(?s)<`+kind+`-resource-priority>.*</`+kind+`-resource-priority>`).ReplaceAllString(doc,
				`<`+kind+`-resource-priority><resource-priority-namespace>`+space+`</resource-priority-namespace><resource-priority-priority>`+
					level+`</resource-priority-priority></`+kind+`-resource-priority>`)
		}
		// One xs:duration of each service, with the value in place.
		duration := func(value string) string {
			switch name {
			case "mcptt":
				return regexp.MustCompile(`<T3-stop-talking-grace>[^<]*<`).ReplaceAllString(doc, "<T3-stop-talking-grace>"+value+"<")
			case "mcvideo":
				return replace(on, on+"<off-network><private-call><mcvideo-max-duration>"+value+"</mcvideo-max-duration></private-call></off-network>")
			}
			return replace("<on-network>", "<common><tx-and-rx-control><time-temp-data-waiting>"+value+
				"</time-temp-data-waiting></tx-and-rx-control></common><on-network>")
		}
		call := map[string]string{"mcptt": "mcptt-private-call-media", "mcvideo": "mcvideo-private-call-media", "mcdata": "mcdata-one-to-one-call-media"}[name]
		off := func(list, value string) string {
			return replace(on, on+"<off-network><"+list+"><"+call+">"+value+"</"+call+"></"+list+"></off-network>")
		}
		for label, body := range map[string]string{
			"as served": doc, "common only": replace(on, "<common/>"), "off-network only": replace(on, "<off-network/>"),
			"all three": replace(on, "<common/>"+on+"<off-network/>"), "the domain in capitals": replace(`domain="`+cfg.Domain, `domain="`+strings.ToUpper(cfg.Domain)),
			"PT30S": duration("PT30S"), "PT1H2M3S": duration("PT1H2M3S"), "PT5.5S": duration("PT5.5S"), "a PQI of 55": off("default-pqi", "55"),
			"a per-packet priority of 8": off("default-prose-per-packet-priority", "8"), "equal priorities": priority("imminent-peril", "mcpttp", "15"),
			"the other namespace": priority("emergency", "mcpttq", "15"),
		} {
			if err := schemaError(schema.validate([]byte(body))); err != nil {
				test.Errorf("%s: %s is not valid against the schema: %v", name, label, err)
			} else if err := serviceConfigConstraints([]byte(body), cfg.Domain); err != nil {
				test.Errorf("%s: %s is refused: %v", name, label, err)
			}
		}
		refused := map[string]string{
			"no params": replace(params, ""), "an empty params": replace(on, ""), "two on-network": replace(on, on+on),
			"two common": replace(on, "<common/><common/>"+on), "not a domain name": replace(`domain="`+cfg.Domain, `domain="not..a-domain-`),
			"an unknown domain": replace(`domain="`+cfg.Domain, `domain="unknown.example`), "another namespace": priority("emergency", "dsn", "15"),
			"a level of 16": priority("emergency", "mcpttp", "16"), "emergency below imminent peril": priority("emergency", "mcpttp", "1"),
			"imminent peril below normal": priority("normal", "mcpttp", "12"), "a month": duration("P1M"), "a day": duration("P1DT1S"),
			"a negative duration": duration("-PT30S"), "a duration of 33 bits": duration("PT4294967296S"), "a PQI of 99": off("default-pqi", "99"),
			"a PQI of 27": off("default-pqi", "27"), "a per-packet priority of 9": off("default-prose-per-packet-priority", "9"),
			"a per-packet priority of 0":   off("default-prose-per-packet-priority", "0"),
			"an element twice in <anyExt>": regexp.MustCompile(`<max-simultaneous-authorizations>[^<]*</max-simultaneous-authorizations>`).ReplaceAllString(doc, "$0$0"),
		}
		if name == "mcdata" {
			refused["no normal priority"] = regexp.MustCompile(`(?s)<normal-resource-priority>.*</normal-resource-priority>`).ReplaceAllString(doc, "")
		} else {
			refused["an alias of 256"] = replace("<on-network>", "<common><min-length-alias>256</min-length-alias></common><on-network>")
		}
		for label, body := range refused {
			if body == doc {
				test.Errorf("%s: %s changes nothing", name, label)
			}
			if err := schemaError(schema.validate([]byte(body))); err != nil {
				test.Errorf("%s: %s: the schema refuses it first: %v", name, label, err)
				continue
			}
			var failure *xcapError
			if err := serviceConfigConstraints([]byte(body), cfg.Domain); !errors.As(err, &failure) || failure.Status != 409 || failure.Element != "constraint-failure" {
				test.Errorf("%s: %s: %v", name, label, err)
			}
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.6: the CMS answers 409 <constraint-failure> to a PUT and keeps its document; a CMS whose data
// directory holds such a document, stored by an earlier release, starts and takes a correct one in its place.
func TestServiceConfigurationConstraintPut(test *testing.T) {
	key, cfg, dir := testKey(test), testConfig(), test.TempDir()
	cfg.Users[1].ConfigManagement = true // bob manages the configuration
	bob := tokenFor(test, cfg, key, "bob", testNow, cfg.ServerClientID)
	const auid, path = "org.3gpp.mcptt.service-config", "/xcap-root/org.3gpp.mcptt.service-config/global/service-config.xml"
	send := func(h http.Handler, method, body string) *httptest.ResponseRecorder {
		rr, request := httptest.NewRecorder(), bearerRequest(method, path, bob, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/vnd.3gpp.mcptt-service-config+xml")
		h.ServeHTTP(rr, request)
		return rr
	}
	cms := roleHandler(test, RoleCMS, cfg, key, dir)
	original := send(cms, http.MethodGet, "").Body.String()
	bad := strings.Replace(original, ">mcpttp<", ">nonsense<", 1)
	if rr := send(cms, http.MethodPut, bad); rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "<constraint-failure") {
		test.Fatalf("a bad namespace: %d %s", rr.Code, rr.Body.String())
	}
	if got := send(cms, http.MethodGet, "").Body.String(); got != original {
		test.Fatalf("a refused document is served: %s", got)
	}
	old := &service{cfg: cfg, dataDir: dir, serviceConfigDocs: map[string][]byte{auid: []byte(bad)}}
	if err := old.saveServiceConfigDocumentsLocked(); err != nil {
		test.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "service-config-documents.json")); err != nil {
		test.Fatal(err)
	}
	again := roleHandler(test, RoleCMS, cfg, key, dir)
	if got := send(again, http.MethodGet, "").Body.String(); got != bad {
		test.Fatalf("the stored document is not served: %s", got)
	}
	if rr := send(again, http.MethodPut, original); rr.Code != http.StatusOK {
		test.Fatalf("a correct document: %d %s", rr.Code, rr.Body.String())
	}
}
