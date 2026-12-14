//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The settings of the configuration and group documents that OpenMCX stores and serves but nothing applies. A document
// with such a setting is accepted: it may come from another vendor's client, which needs the element, and the schemas
// require some of them. The CMS and the GMS name them in an event when the document is stored, so that an administrator
// knows that the setting changes nothing (docs/LIMITATIONS.md).

package common

import (
	"bytes"
	"encoding/xml"
	"slices"
	"strings"
)

// ------------------------------------------------------------------------------
// settingsWithoutEffectNames: per namespace, the element names (TS 24.481 clause 7.2.8, TS 24.484 clauses 8.3.2.7,
// 8.4.2.7, 9.3.2.7, 9.4.2.7 and 10.3.2.7) no OpenMCX server or client applies. Elements that only concern off-network
// service are not listed.
var settingsWithoutEffectNames = map[string][]string{
	profileNS: append([]string{"allow-imminent-peril-change", "allow-transmit-during-override",
		"allow-listen-both-overriding-and-overridden"}, rightsWithoutEffect...),
	mcvideoProfileNS: rightsWithoutEffect,
	mcdataProfileNS:  append([]string{"allow-create-delete-user-alias"}, rightsWithoutEffect...),
	"urn:3gpp:ns:mcpttServiceConfig:1.0": {"time-warning", "hang-time-warning", "max-user-request-time", "num-levels-group-hierarchy",
		"num-levels-user-hierarchy", "T11-end-of-RTP-dual", "T12-stop-talking-dual"},
	"urn:3gpp:ns:mcvideoServiceConfig:1.0": {"num-levels-group-hierarchy", "num-levels-user-hierarchy", "reception-hang-time",
		"T6-reception-granted", "T11-stream-reception-idle", "C6-reception-granted", "C7-reception-accpeted",
		"C11-media-receivers"},
	mcpttgiNS: {"on-network-group-priority", "mcvideo-on-network-group-priority", "mcdata-on-network-group-priority",
		"on-network-reception-hang-timer", "preferred-voice-encodings", "level-within-group-hierarchy",
		"level-within-user-hierarchy", "mcvideo-maximum-simultaneous-mcvideo-transmitting-group-members"},
}

// ------------------------------------------------------------------------------
// The rights of the three user profiles for which OpenMCX has no feature, or whose function cannot check them.
var rightsWithoutEffect = []string{"allow-presence-status", "allow-request-presence",
	"allow-query-availability-for-private-calls", "allow-enable-disable-user", "allow-enable-disable-UE",
	"allow-create-group-broadcast-group",
	"allow-create-user-broadcast-group", "RelativePresentationPriority"}

// ------------------------------------------------------------------------------
// settingsWithoutEffect names the elements of a document that nothing applies, sorted, each once. A right that is
// "false" is left out: not having what OpenMCX does not offer is what happens. So are the <off-network> elements and
// those the document had before (previous), such as the ones the CMS writes itself in every document.
func settingsWithoutEffect(raw, previous []byte) []string {
	names := elementsWithoutEffect(raw)
	before := elementsWithoutEffect(previous)
	var out []string
	for name := range names {
		if !before[name] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// ------------------------------------------------------------------------------
// Helper: the names of settingsWithoutEffectNames in a document, outside its off-network parts.
func elementsWithoutEffect(raw []byte) map[string]bool {
	found := map[string]bool{}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	name, text := "", ""
	for {
		token, err := decoder.Token()
		if err != nil {
			return found // the end, or a document the schema check refuses
		}
		switch token := token.(type) {
		case xml.StartElement:
			name, text = "", ""
			if token.Name.Local == "off-network" || token.Name.Local == "OffNetwork" {
				if decoder.Skip() != nil {
					return found
				}
			} else if slices.Contains(settingsWithoutEffectNames[token.Name.Space], token.Name.Local) {
				name = token.Name.Local
				found[name] = true
			}
		case xml.CharData:
			text += string(token)
		case xml.EndElement:
			if value := strings.TrimSpace(text); name != "" && token.Name.Local == name && (value == "false" || value == "0") &&
				strings.HasPrefix(name, "allow-") {
				delete(found, name)
			}
			name = ""
		}
	}
}

// ------------------------------------------------------------------------------
// Helper: the event that names the settings of a stored document that change nothing; none without any.
func (svc *service) reportSettingsWithoutEffect(document, by string, raw, previous []byte) {
	if names := settingsWithoutEffect(raw, previous); len(names) > 0 {
		svc.logEvent("settings_without_effect", map[string]any{"document": document, "by": by, "settings": names})
	}
}
