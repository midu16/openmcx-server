//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The settings a stored document has that nothing applies (settings_effect.go), the group timers of TS 24.481 clause
// 7.2.8 and the MCVideo and MCData profile limits that the servers apply.

package common

import (
	"encoding/xml"
	"reflect"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// A document's settings without effect are named once and sorted: not a right that is "false", an element the document
// had before, one of another namespace, or an off-network one.
func TestSettingsWithoutEffect(test *testing.T) {
	profile := `<mcptt-user-profile xmlns="urn:3gpp:mcptt:user-profile:1.0"><OffNetwork><allow-request-presence>true</allow-request-presence>` +
		`</OffNetwork><a><allow-presence-status> true </allow-presence-status><allow-enable-disable-user>false</allow-enable-disable-user>` +
		`<allow-private-call>true</allow-private-call><x:allow-enable-disable-UE xmlns:x="urn:other">true</x:allow-enable-disable-UE>` +
		`<allow-transmit-during-override>true</allow-transmit-during-override></a></mcptt-user-profile>`
	if got, want := settingsWithoutEffect([]byte(profile), nil),
		[]string{"allow-presence-status", "allow-transmit-during-override"}; !reflect.DeepEqual(got, want) {
		test.Errorf("profile: %v", got)
	}
	if got := settingsWithoutEffect([]byte(profile), []byte(profile)); len(got) != 0 {
		test.Errorf("nothing new: %v", got)
	}
	service := `<service-configuration-info xmlns="urn:3gpp:ns:mcvideoServiceConfig:1.0"><T6-reception-granted>PT1S</T6-reception-granted>` +
		`<T4-transmission-granted>PT1S</T4-transmission-granted></service-configuration-info>`
	if got := settingsWithoutEffect([]byte(service), nil); !reflect.DeepEqual(got, []string{"T6-reception-granted"}) {
		test.Errorf("service configuration: %v", got)
	}
	if got := settingsWithoutEffect([]byte("not xml"), nil); len(got) != 0 {
		test.Errorf("no document: %v", got)
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: the hang timer and the time limits of the emergency and imminent peril states of a group
// document without the project extension are the MCPTT and the MCVideo server's; the GMS writes them back, and the
// extension's own values stand.
func TestGroupTimers(test *testing.T) {
	raw := []byte(`<group xmlns="urn:oma:xml:poc:list-service" xmlns:g="urn:3gpp:ns:mcpttGroupInfo:1.0" xmlns:oxe="urn:oma:xml:xdm:extensions">` +
		`<list-service uri="sip:t@mcx.test"><list><entry uri="sip:a@mcx.test"><g:mcvideo-mcvideo-id uri="sip:a.v@mcx.test"/></entry></list>` +
		`<g:on-network-hang-timer>PT20S</g:on-network-hang-timer>` +
		`<g:on-network-in-progress-emergency-state-cancellation-timeout>PT10M</g:on-network-in-progress-emergency-state-cancellation-timeout>` +
		`<g:on-network-in-progress-imminent-peril-state-cancellation-timeout>PT5M</g:on-network-in-progress-imminent-peril-state-cancellation-timeout>` +
		`</list-service></group>`)
	group, err := parseGroupDocument(raw)
	if err != nil {
		test.Fatal(err)
	}
	call := map[string]interface{}{"inactivity_timeout_ms": 20000.0}
	priority := map[string]interface{}{"emergency_timeout_ms": 600000.0, "imminent_timeout_ms": 300000.0}
	if !reflect.DeepEqual(group.CallPolicy, call) || !reflect.DeepEqual(group.PriorityPolicy, priority) {
		test.Errorf("MCPTT: %v %v", group.CallPolicy, group.PriorityPolicy)
	}
	if !reflect.DeepEqual(group.MCVideo.CallPolicy, call) || !reflect.DeepEqual(group.MCVideo.PriorityPolicy, priority) {
		test.Errorf("MCVideo: %v %v", group.MCVideo.CallPolicy, group.MCVideo.PriorityPolicy)
	}
	written, err := (Config{}).groupDocument(group, true)
	if err != nil {
		test.Fatal(err)
	}
	for _, want := range []string{"hang-timer", "emergency-state-cancellation-timeout", "imminent-peril-state-cancellation-timeout"} {
		if !strings.Contains(string(written), want) {
			test.Errorf("%s not written", want)
		}
	}
	if err := groupDocumentSchema.validate(written); err != nil {
		test.Errorf("the written document is not schema-valid: %v", err)
	}
	group.CallPolicy["inactivity_timeout_ms"] = 7000.0
	written, _ = (Config{}).groupDocument(group, true)
	changed := strings.Replace(string(written), ">PT7S<", ">PT9S<", 1)
	if again, err := parseGroupDocument([]byte(changed)); err != nil || again.CallPolicy["inactivity_timeout_ms"] != 7000.0 {
		test.Errorf("the extension's value: %v %v", again.CallPolicy, err)
	}
	if _, err := parseGroupDocument([]byte(strings.Replace(string(raw), "PT20S", "P1M", 1))); err == nil {
		test.Error("a duration without a fixed length is refused")
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.3.2.7 <MaxTime1To1> and <allow-recommend-to-affiliate-other-users>, and clause 9.3.2.7
// <MaxSimultaneousCallsN6>: the records the MCData and the MCVideo server read.
func TestProfileLimitsApplied(test *testing.T) {
	var data mcdataProfileXML
	data.Common.TxRx = mcdataTxRxControl{MaxData1To1: mcdataNoDataLimit, MaxTime1To1: "PT1M30S"}
	if policy := applyMCDataProfile(nil, data, ""); policy.MaxTime1To1Ms != 90000 {
		test.Errorf("MaxTime1To1: %d", policy.MaxTime1To1Ms)
	}
	data.Common.TxRx.MaxTime1To1 = mcdataMaxTime1To1
	if policy := applyMCDataProfile(nil, data, ""); policy.MaxTime1To1Ms != 0 {
		test.Errorf("no time limit: %d", policy.MaxTime1To1Ms)
	}
	var video mcvideoProfileXML
	if err := xml.Unmarshal([]byte(`<mcvideo-user-profile xmlns="`+mcvideoProfileNS+`"><Common><MCVideo-group-call>`+
		`<MaxSimultaneousCallsN6>2</MaxSimultaneousCallsN6></MCVideo-group-call></Common></mcvideo-user-profile>`), &video); err != nil {
		test.Fatal(err)
	}
	if rights := video.rights(); rights.GroupCall == nil || rights.GroupCall.MaxCalls != 2 || rights.PrivateCall != nil {
		test.Errorf("MCVideo N6: %+v", rights)
	}
}
