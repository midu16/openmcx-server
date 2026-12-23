//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"encoding/xml"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// TestMCDataOneToOneEmergencyAlert: the <entry> of <One-To-One-EmergencyAlert> (TS 24.484 clause 10.3.2.1; TS 24.282
// clauses 6.2.8.3.1.3 and 6.3.7.2.1): "LocallyDetermined" without private_alert_recipients, "UsePreConfigured" with the
// one it names.
func TestMCDataOneToOneEmergencyAlert(test *testing.T) {
	cfg := mcvideoConfig(testConfig())
	cfg.Users[0].MCDataID = "sip:alice.mcdata@mcx.test"
	svc := &service{cfg: cfg}
	const bob = "sip:bob.mcdata@mcx.test"
	for _, item := range []struct {
		recipients []string
		info, uri  string
	}{{nil, "LocallyDetermined", ""}, {[]string{bob}, "UsePreConfigured", bob}} {
		cfg.Users[0].MCData = &MCDataPolicy{PrivateAlertRecipients: item.recipients}
		doc := svc.mcdataProfileXML(cfg.Users[0])
		if got := doc.OnNetwork.OneToOneAlert.Entry; got.EntryInfo != item.info || got.URI != item.uri {
			test.Errorf("%v: entry %+v", item.recipients, got)
		}
		data, err := xml.Marshal(doc)
		if err != nil {
			test.Fatal(err)
		}
		if !strings.Contains(string(data), `<One-To-One-EmergencyAlert`) {
			test.Errorf("%v: no <One-To-One-EmergencyAlert>", item.recipients)
		}
	}
}
