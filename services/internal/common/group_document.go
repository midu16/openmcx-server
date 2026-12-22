//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCS group document: rendering a group as the document, reading a document back, the part of it an
// authenticated identity may read, and the GMOP request for the document without its members.
//
// Specifications: TS 24.481 V19.3.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19),
// OMA XDM (Group XDM), OMA PoC list service.
package common

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ------------------------------------------------------------------------------
// The MCS group document of TS 24.481 clause 7.2: a <group> of the OMA
// list-service namespace holding one <list-service>, with the MCS elements of
// clause 7.2.4.2 in the mcpttGroupInfo namespace.
const (
	groupDocumentMIME = "application/vnd.oma.poc.groups+xml"
	gmopMIME          = "application/vnd.3gpp.GMOP+xml"
	pocNS             = "urn:oma:xml:poc:list-service"
	mcpttgiNS         = "urn:3gpp:ns:mcpttGroupInfo:1.0"
	commonPolicyNS    = "urn:ietf:params:xml:ns:common-policy"
	xdmExtensionsNS   = "urn:oma:xml:xdm:extensions"
	gmopNS            = "urn:3gpp:ns:mcpttGMOP:1.0"
	// Project extension (TS 24.481 clause 7.2.2 NOTE 1 allows elements of any namespace): the
	// rest of the configuration the MCPTT and MCData servers enforce, for which
	// the supplied specifications define no element, carried as JSON.
	groupConfigurationNS = "urn:openmcx:ns:groupConfiguration:1.0"
	mcpttICSI            = "urn:urn-7:3gpp-service.ims.icsi.mcptt"
	mcdataICSI           = "urn:urn-7:3gpp-service.ims.icsi.mcdata"
	mcvideoICSI          = "urn:urn-7:3gpp-service.ims.icsi.mcvideo"
	// TS 24.481 clause 7.2.2: the enablers of an MCData group document are the ICSI values of the MCData services (TS
	// 24.282): short data service, file distribution and enhanced service.
	mcdataSDSICSI = mcdataICSI + ".sds"
	mcdataFDICSI  = mcdataICSI + ".fd"
	mcdataESICSI  = mcdataICSI + ".es"
	// The maximum duration of a group call when the group's call_policy names none.
	defaultMaximumDurationMs = 3600000.0
)

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: the <group> root element with its <list-service>.
type groupDocXML struct {
	XMLName     xml.Name       `xml:"urn:oma:xml:poc:list-service group"`
	ListService listServiceXML `xml:"list-service"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2 and clause 7.2.4.2: the <list-service> element with the MCS elements this GMS uses.
type listServiceXML struct {
	URI  string        `xml:"uri,attr"`
	List *groupListXML `xml:"list"`
	// <cp:ruleset>: <on-network-allow-getting-member-list> for the members (TS 24.481 clause 7.2.12.1).
	Ruleset           *rulesetXML          `xml:"urn:ietf:params:xml:ns:common-policy ruleset"`
	SupportedServices supportedServicesXML `xml:"urn:oma:xml:xdm:extensions supported-services"`
	GroupPriority     *uint8               `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-group-priority"`
	InviteMembers     *bool                `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-invite-members,omitempty"`
	MaxDuration       string               `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-maximum-duration,omitempty"`
	// TS 24.481 clause 7.2.8: the group call hang timer (T4 of TS 24.380 clause 11.1.3, T1 of TS 24.581 clause 11.1.3) and
	// the time limits of the in-progress emergency and imminent peril states.
	HangTimer            string        `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-hang-timer,omitempty"`
	EmergencyTimeout     string        `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-in-progress-emergency-state-cancellation-timeout,omitempty"`
	ImminentTimeout      string        `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-in-progress-imminent-peril-state-cancellation-timeout,omitempty"`
	MaxParticipants      int           `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-max-participant-count,omitempty"`
	PreconfiguredUseOnly bool          `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 preconfigured-group-use-only,omitempty"`
	PermittedArea        *groupAreaXML `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 permitted-geographic-area,omitempty"`
	MandatoryArea        *groupAreaXML `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mandatory-geographic-area,omitempty"`
	Disabled             *struct{}     `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-disabled,omitempty"`
	// The protection of the group (protected): <protect-media> and <protect-floor-control-signalling> of an MCPTT group
	// document, and the elements of an MCVideo and of an MCData one (TS 24.481 clause 7.2.2).
	ProtectMedia        *bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 protect-media"`
	MCVideoProtectMedia *bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcvideo-protect-media,omitempty"`
	MCDataProtectMedia  *bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-protect-media,omitempty"`
	ProtectFloor        *bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 protect-floor-control-signalling"`
	MCVideoProtectTx    *bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcvideo-protect-transmission-control,omitempty"`
	MCDataProtectTx     *bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-protect-transmission-control,omitempty"`
	// <mcvideo-on-network-maximum-duration> (TS 24.481 clause 7.2.2): the maximum duration of the group's MCVideo calls.
	MCVideoMaxDuration string `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcvideo-on-network-maximum-duration,omitempty"`
	// The acknowledged group call (TS 24.481 clause 7.2.4.2, TS 24.379 clause 6.3.3.3): the minimum number of members
	// acknowledging before the call starts, the value of timer TNG1 (xs:duration) and the action at its expiry
	// ("proceed" or "abandon", table 7.2.2-1); the required members carry <on-network-required> in their <entry>.
	MinimumToStart *int   `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-minimum-number-to-start,omitempty"`
	AckTimeout     string `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-timeout-for-acknowledgement-of-required-members,omitempty"`
	AckAction      string `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-action-upon-expiration-of-timeout-for-acknowledgement-of-required-members,omitempty"`
	// TS 24.481 clause 7.2.4.2: <mcptt-on-network-audio-cut-in>, <multi-talker-control>,
	// <max-number-simultaneous-talkers> and <audio-mixing-entity> ("UE" or "NW", table 7.2.2-1).
	AudioCutIn             bool   `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcptt-on-network-audio-cut-in,omitempty"`
	MultiTalkerControl     bool   `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 multi-talker-control,omitempty"`
	MaxSimultaneousTalkers int    `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 max-number-simultaneous-talkers,omitempty"`
	AudioMixingEntity      string `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 audio-mixing-entity,omitempty"`
	// MCData group (TS 24.481 clause 7.2.2): the short data service, file distribution and their size limits.
	AllowSDS             *bool                  `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-allow-short-data-service,omitempty"`
	AllowFD              *bool                  `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-allow-file-distribution,omitempty"`
	AllowEnhancedStatus  *bool                  `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-allow-enhanced-status,omitempty"`
	EnhancedStatusValues *enhancedStatusListXML `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-enhanced-status-operational-values"`
	MaxSDSBytes          int                    `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-on-network-max-data-size-for-SDS,omitempty"`
	MaxFDBytes           int                    `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-on-network-max-data-size-for-FD,omitempty"`
	MaxAutoRecvBytes     int                    `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-on-network-max-data-size-auto-recv,omitempty"`
	OnNetworkTemporary   *temporaryXML          `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-temporary"`
	OnNetworkRegrouped   []regroupedXML         `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-regrouped"`
	ForbiddenFAs         *listEntryXML          `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 forbidden-deaffiliation-FAs"`
	ForbiddenIfLastFAs   *listEntryXML          `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 forbidden-deaffiliation-if-last-FAs"`
	Configuration        *groupConfigurationXML `xml:"urn:openmcx:ns:groupConfiguration:1.0 configuration"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: a ListEntryType element, one <entry> with a <uri-entry> per URI.
type listEntryXML struct {
	Entries []listEntryEntryXML `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 entry"`
}

type listEntryEntryXML struct {
	URI string `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 uri-entry"`
}

// ------------------------------------------------------------------------------
// Helper: the ListEntryType element of URIs; nil without any.
func listEntries(uris []string) *listEntryXML {
	if len(uris) == 0 {
		return nil
	}
	list := &listEntryXML{}
	for _, uri := range uris {
		list.Entries = append(list.Entries, listEntryEntryXML{URI: uri})
	}
	return list
}

// ------------------------------------------------------------------------------
// Helper: the URIs of a ListEntryType element; an empty <uri-entry> is an error.
func listEntryURIs(list *listEntryXML) ([]string, error) {
	if list == nil {
		return nil, nil
	}
	var uris []string
	for _, entry := range list.Entries {
		uri := strings.TrimSpace(entry.URI)
		if uri == "" {
			return nil, errors.New("an <entry> without its <uri-entry>")
		}
		uris = append(uris, uri)
	}
	return uris, nil
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2 and clause 7.2.4.2: <on-network-temporary> and <on-network-regrouped>.
type temporaryXML struct {
	Constituents constituentsXML `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 constituent-MCPTT-group-IDs"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: the <constituent-MCPTT-group-IDs> element.
type constituentsXML struct {
	IDs []string `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 constituent-MCPTT-group-ID"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2 and clause 7.2.4.2: the <on-network-regrouped> element.
type regroupedXML struct {
	XMLName       xml.Name        `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-regrouped"`
	TGI           string          `xml:"temporary-MCPTT-group-ID,attr"`
	Requestor     string          `xml:"temporary-MCPTT-group-requestor,attr"`
	Constituents  constituentsXML `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 constituent-MCPTT-group-IDs"`
	GroupPriority *uint8          `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-group-priority"`
	ProtectMedia  *bool           `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 protect-media"`
	ProtectFloor  *bool           `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 protect-floor-control-signalling"`
}

// ------------------------------------------------------------------------------
// Helper: the regroup mark an <on-network-regrouped> element carries.
func (regrouped regroupedXML) mark() *TemporaryRegroup {
	return &TemporaryRegroup{TGI: regrouped.TGI, Requestor: regrouped.Requestor, Constituents: regrouped.Constituents.IDs,
		GroupPriority: regrouped.GroupPriority, ProtectMedia: regrouped.ProtectMedia, ProtectFloor: regrouped.ProtectFloor}
}

// ------------------------------------------------------------------------------
// Helper: the <on-network-regrouped> element of a regroup mark.
func regroupedElement(mark *TemporaryRegroup) regroupedXML {
	return regroupedXML{TGI: mark.TGI, Requestor: mark.Requestor, Constituents: constituentsXML{IDs: mark.Constituents},
		GroupPriority: mark.GroupPriority, ProtectMedia: mark.ProtectMedia, ProtectFloor: mark.ProtectFloor}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: the <list> of the members.
type groupListXML struct {
	Entries []groupEntryXML `xml:"entry"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2 and clause 7.2.4.2: one member <entry> with its <user-priority>.
type groupEntryXML struct {
	URI          string `xml:"uri,attr"`
	UserPriority int    `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 user-priority,omitempty"`
	// <participant-type> (TS 24.481 clauses 7.2.4.2 and 7.2.8): the member's functional category.
	ParticipantType string `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 participant-type,omitempty"`
	// <on-network-recvonly> (TS 24.481 clause 7.2.4.2): the member only receives in the group's calls.
	RecvOnly *struct{} `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-recvonly,omitempty"`
	// <multi-talker-allowed> (TS 24.481 clause 7.2.4.2): the member is authorized for multi-talker floor control.
	MultiTalkerAllowed *struct{} `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 multi-talker-allowed,omitempty"`
	// <on-network-required> (TS 24.481 clause 7.2.4.2): the member is a required member of the group's calls (TS 24.379
	// clause 6.3.3.3).
	Required *struct{} `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-required,omitempty"`
	// <mcvideo-mcvideo-id> and <mcdata-mcdata-id> (TS 24.481 clause 7.2.2): the member's IDs in an MCVideo and an MCData
	// group document; <user-reception-priority> is read from an uploaded document.
	MCVideoID             *serviceIDXML `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcvideo-mcvideo-id,omitempty"`
	MCDataID              *serviceIDXML `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-mcdata-id,omitempty"`
	UserReceptionPriority int           `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 user-reception-priority,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: <mcvideo-mcvideo-id> and <mcdata-mcdata-id>, with the ID in the "uri" attribute.
type serviceIDXML struct {
	URI string `xml:"uri,attr"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.12.1: the <cp:ruleset> of the group document.
type rulesetXML struct {
	Rules []ruleXML `xml:"rule"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.12.1: one <rule> with its <conditions> and <actions>.
type ruleXML struct {
	ID         string        `xml:"id,attr"`
	Conditions *conditionXML `xml:"conditions"`
	Actions    actionsXML    `xml:"actions"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.1: the <is-list-member> condition (every member), or an <identity> condition naming one
// member (RFC 4745 <one>).
type conditionXML struct {
	IsListMember *struct{}    `xml:"urn:oma:xml:poc:list-service is-list-member"`
	Identity     *identityXML `xml:"urn:ietf:params:xml:ns:common-policy identity"`
	// TS 24.481 clause 7.2.8 (RFC 4745 section 7): any other condition is one this GMS does not know.
	Unknown []unknownXML `xml:",any"`
}

// ------------------------------------------------------------------------------
// Helper: an element read only for its name.
type unknownXML struct {
	XMLName xml.Name
}

// ------------------------------------------------------------------------------
// RFC 4745 clause 7.1: an <identity> condition with its <one> identities.
type identityXML struct {
	One []oneXML `xml:"urn:ietf:params:xml:ns:common-policy one"`
}

// ------------------------------------------------------------------------------
// RFC 4745 clause 7.1.1: one identity, by its "id" attribute.
type oneXML struct {
	ID string `xml:"id,attr"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: the <actions> of a rule this GMS writes: getting the member list, the MCPTT and MCVideo
// emergency group call, imminent peril call and emergency alert (TS 24.379 clause 6.3.3.1.13 and TS 24.281 clause 6.3.3.1.12), and
// transmitting data in the group (TS 24.282 clause 11.1).
type actionsXML struct {
	JoinHandling               bool `xml:"urn:oma:xml:poc:list-service join-handling,omitempty"`
	AllowGettingMemberList     bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 on-network-allow-getting-member-list,omitempty"`
	AllowEmergencyCall         bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 allow-MCPTT-emergency-call,omitempty"`
	AllowImminentPeril         bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 allow-imminent-peril-call,omitempty"`
	AllowEmergencyAlert        bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 allow-MCPTT-emergency-alert,omitempty"`
	VideoAllowEmergencyCall    bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcvideo-allow-emergency-call,omitempty"`
	VideoAllowEmergencyAlert   bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcvideo-allow-emergency-alert,omitempty"`
	VideoAllowImminentPeril    bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcvideo-allow-imminent-peril-call,omitempty"`
	DataAllowTransmitThisGroup bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-allow-transmit-data-in-this-group,omitempty"`
	// TS 24.481 clauses 7.2.2 c), 7.2.8: the MCData emergency alert action (TS 24.282 clauses 6.2.8.1.6, 6.3.7.2.1).
	DataAllowEmergencyAlert bool `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcdata-allow-emergency-alert,omitempty"`
}

// ------------------------------------------------------------------------------
// Helper: whether a rule grants anything.
func (actions actionsXML) any() bool { return actions != actionsXML{} }

// ------------------------------------------------------------------------------
// Helper: the identities a priority policy lists under a key (MCPTT or MCVideo IDs).
func policyIDs(policy map[string]any, key string) []string {
	var out []string
	list, _ := policy[key].([]any)
	for _, item := range list {
		if id, ok := item.(string); ok {
			out = append(out, id)
		}
	}
	if typed, ok := policy[key].([]string); ok {
		out = append(out, typed...)
	}
	return out
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.12.1: the rules of a group: one for every member (<is-list-member>) with the actions the group
// allows all its members, and one per member listed (<identity>) with the actions the group allows that member: the
// emergency, imminent peril and emergency alert lists of the MCPTT and MCVideo priority policies, and the MCData
// members that may transmit.
func groupRules(group Group) *rulesetXML {
	all := actionsXML{AllowGettingMemberList: group.AllowGettingMemberList, AllowEmergencyCall: group.AllowEmergencyCall,
		AllowImminentPeril: group.AllowImminentPeril, AllowEmergencyAlert: group.AllowEmergencyAlert}
	var order []string
	byID := map[string]*actionsXML{}
	grant := func(ids []string, set func(*actionsXML)) {
		for _, id := range ids {
			if byID[id] == nil {
				byID[id] = &actionsXML{}
				order = append(order, id)
			}
			set(byID[id])
		}
	}
	// <join-handling> (TS 24.379 clause 6.3.5.3): every member may join, unless call_policy join_members names who may.
	if joiners := policyIDs(group.CallPolicy, "join_members"); group.CallPolicy != nil && group.CallPolicy["join_members"] != nil {
		grant(joiners, func(a *actionsXML) { a.JoinHandling = true })
	} else {
		all.JoinHandling = true
	}
	grant(policyIDs(group.PriorityPolicy, "emergency_users"), func(a *actionsXML) { a.AllowEmergencyCall = true })
	grant(policyIDs(group.PriorityPolicy, "imminent_users"), func(a *actionsXML) { a.AllowImminentPeril = true })
	grant(policyIDs(group.PriorityPolicy, "alert_users"), func(a *actionsXML) { a.AllowEmergencyAlert = true })
	if video := group.MCVideo; video != nil {
		all.VideoAllowEmergencyCall, all.VideoAllowImminentPeril = video.AllowEmergencyCall, video.AllowImminentPeril
		all.VideoAllowEmergencyAlert = video.AllowEmergencyAlert
		grant(policyIDs(video.PriorityPolicy, "emergency_users"), func(a *actionsXML) { a.VideoAllowEmergencyCall = true })
		grant(policyIDs(video.PriorityPolicy, "imminent_users"), func(a *actionsXML) { a.VideoAllowImminentPeril = true })
		grant(policyIDs(video.PriorityPolicy, "alert_users"), func(a *actionsXML) { a.VideoAllowEmergencyAlert = true })
	}
	if data := group.MCData; data != nil {
		all.DataAllowTransmitThisGroup = data.TransmitAll
		all.DataAllowEmergencyAlert = data.AllowEmergencyAlert
		grant(data.TransmitMembers, func(a *actionsXML) { a.DataAllowTransmitThisGroup = true })
	}
	ruleset := &rulesetXML{}
	if all.any() {
		ruleset.Rules = append(ruleset.Rules, ruleXML{ID: "members", Conditions: &conditionXML{IsListMember: &struct{}{}},
			Actions: all})
	}
	for index, id := range order {
		ruleset.Rules = append(ruleset.Rules, ruleXML{ID: fmt.Sprintf("member-%d", index+1),
			Conditions: &conditionXML{Identity: &identityXML{One: []oneXML{{ID: id}}}}, Actions: *byID[id]})
	}
	if len(ruleset.Rules) == 0 {
		return nil
	}
	return ruleset
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: the <supported-services> of the group (OMA Group XDM).
type supportedServicesXML struct {
	Services []serviceXML `xml:"service"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: one supported <service>, named by its ICSI.
type serviceXML struct {
	Enabler string         `xml:"enabler,attr"`
	Media   *groupMediaXML `xml:"urn:oma:xml:xdm:extensions group-media"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: the <group-media> of a service: <mcptt-speech> for MCPTT, <mcvideo-video-media> for MCVideo.
type groupMediaXML struct {
	Speech *struct{} `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcptt-speech"`
	Video  *struct{} `xml:"urn:3gpp:ns:mcpttGroupInfo:1.0 mcvideo-video-media"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clauses 7.2.2 and 7.2.8: the services of a group with their enablers: MCPTT; the short data service and
// file distribution of MCData, each when the group supports it; MCVideo.
func supportedServices(group Group) []serviceXML {
	services := []serviceXML{{Enabler: mcpttICSI, Media: &groupMediaXML{Speech: &struct{}{}}}}
	if group.MCData != nil && group.MCData.SDSSupported {
		services = append(services, serviceXML{Enabler: mcdataSDSICSI})
	}
	if group.MCData != nil && group.MCData.FDSupported {
		services = append(services, serviceXML{Enabler: mcdataFDICSI})
	}
	if group.MCVideo != nil {
		services = append(services, serviceXML{Enabler: mcvideoICSI, Media: &groupMediaXML{Video: &struct{}{}}})
	}
	return services
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: <mcdata-enhanced-status-operational-values>.
type enhancedStatusListXML struct {
	Status []enhancedStatusXML `xml:"status"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: one operational value of the enhanced status.
type enhancedStatusXML struct {
	ID        string            `xml:"id"`
	ShortText languageStringXML `xml:"shortText"`
	// <description> is mandatory in enhancedStatusType; the value is repeated.
	Description languageStringXML `xml:"description"`
}

// ------------------------------------------------------------------------------
// Helper: a text with its language.
type languageStringXML struct {
	LangType string `xml:"langType"`
	LangText string `xml:"langText"`
}

// ------------------------------------------------------------------------------
// Helper: the project extension element, carrying JSON.
type groupConfigurationXML struct {
	JSON string `xml:",chardata"`
}

// ------------------------------------------------------------------------------
// Helper: groupExtension is the part of Group carried in the project extension.
type groupExtension struct {
	Type              string                 `json:"type,omitempty"`
	SubordinateGroups []string               `json:"subordinate_groups,omitempty"`
	Regrouped         bool                   `json:"regrouped,omitempty"`
	CallPolicy        map[string]interface{} `json:"call_policy,omitempty"`
	FloorPriorityCaps map[string]uint8       `json:"floor_priority_caps,omitempty"`
	PriorityPolicy    map[string]interface{} `json:"priority_policy,omitempty"`
	MCData            *GroupMCData           `json:"mcdata,omitempty"`
	// The MCVideo members and settings, which the MCVideo server
	// reads with the group (TS 24.281 clause 6.3.2.1.8 and clause 6.3.5, TS 24.481).
	MCVideo *GroupMCVideo `json:"mcvideo,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: writeServiceIDs gives each <entry> the <mcvideo-mcvideo-id> and <mcdata-mcdata-id> of its user
// when the user is a member of the group's MCVideo and MCData part. An <entry> is an MCPTT member (clause 7.2.8: its
// "uri" is the MCPTT ID), so a member of one of these parts only has none: it stays in the project extension.
func (cfg Config) writeServiceIDs(entries []groupEntryXML, group Group) {
	if group.MCVideo == nil && group.MCData == nil {
		return
	}
	videoMembers, dataMembers := map[string]bool{}, map[string]bool{}
	if group.MCVideo != nil {
		videoMembers = setOf(group.MCVideo.Members)
	}
	if group.MCData != nil {
		dataMembers = setOf(group.MCData.Members)
	}
	byMCPTTID := make(map[string]*groupEntryXML, len(entries))
	for index := range entries {
		byMCPTTID[entries[index].URI] = &entries[index]
	}
	for _, user := range cfg.Users {
		entry := byMCPTTID[user.MCPTTID]
		if entry == nil {
			continue
		}
		if videoMembers[user.MCVideoID] {
			entry.MCVideoID = &serviceIDXML{URI: user.MCVideoID}
		}
		if dataMembers[user.MCDataID] {
			entry.MCDataID = &serviceIDXML{URI: user.MCDataID}
		}
	}
}

// ------------------------------------------------------------------------------
// Helper: the non-empty strings of a list as a set.
func setOf(list []string) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, item := range list {
		if item != "" {
			set[item] = true
		}
	}
	return set
}

// ------------------------------------------------------------------------------
// Helper: the members of an MCVideo or MCData part that no <entry> carries, for the project extension; none for a
// document without its member list (TS 24.481 clause 6.3.16.3).
func membersWithoutEntry(members []string, list *groupListXML, id func(groupEntryXML) *serviceIDXML) []string {
	rest := []string{}
	if list == nil {
		return rest
	}
	written := map[string]bool{}
	for _, entry := range list.Entries {
		if serviceID := id(entry); serviceID != nil {
			written[serviceID.URI] = true
		}
	}
	for _, member := range members {
		if !written[member] {
			rest = append(rest, member)
		}
	}
	return rest
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: groupDocument renders a group, already reduced to what the requester may
// read, as the group document. withList false leaves out <list> (TS 24.481 clause 6.3.16.3).
func (cfg Config) groupDocument(group Group, withList bool) ([]byte, error) {
	ls := listServiceXML{URI: group.ID, GroupPriority: group.GroupPriority, ProtectMedia: &group.ProtectMedia, ProtectFloor: &group.ProtectFloor,
		PreconfiguredUseOnly: group.PreconfiguredUseOnly, AudioCutIn: group.AudioCutIn,
		PermittedArea: groupAreaOf(group.PermittedArea), MandatoryArea: groupAreaOf(group.MandatoryArea)}
	if group.MultiTalker != nil {
		ls.MultiTalkerControl = true
		ls.MaxSimultaneousTalkers = group.MultiTalker.MaxTalkers
		ls.AudioMixingEntity = group.MultiTalker.MixingEntity
	}
	if group.Disabled {
		ls.Disabled = &struct{}{}
	}
	ls.ForbiddenFAs = listEntries(group.ForbiddenDeaffiliationFAs)
	ls.ForbiddenIfLastFAs = listEntries(group.ForbiddenDeaffiliationIfLastFAs)
	if withList {
		list := &groupListXML{Entries: []groupEntryXML{}}
		receiveOnly := policyIDs(group.PriorityPolicy, "receive_only_users")
		required := policyIDs(group.CallPolicy, "required_members")
		for _, id := range group.Members {
			entry := groupEntryXML{URI: id, UserPriority: group.UserPriorities[id], ParticipantType: group.ParticipantTypes[id]}
			if slices.Contains(receiveOnly, id) {
				entry.RecvOnly = &struct{}{}
			}
			if group.MultiTalker != nil && slices.Contains(group.MultiTalker.Allowed, id) {
				entry.MultiTalkerAllowed = &struct{}{}
			}
			if slices.Contains(required, id) {
				entry.Required = &struct{}{}
			}
			list.Entries = append(list.Entries, entry)
		}
		cfg.writeServiceIDs(list.Entries, group)
		ls.List = list
	}
	ls.Ruleset = groupRules(group)
	// <on-network-invite-members> (TS 24.481 clause 7.2.4.2): true for a prearranged group, whose members are invited
	// to its calls; a chat group has none (TS 24.379 clause 10.1.2).
	// <on-network-maximum-duration>, which TS 24.481 clause 7.2.7 requires with it: the duration the MCPTT server
	// enforces (call_policy maximum_duration_ms, by default one hour). A chat group has it only when its call_policy
	// sets one (optional for a chat group, TS 24.379 clause 6.3.3.5.1 NOTE 1): without it no TNG3 runs (p2).
	if group.Type != "chat" {
		invite := true
		ls.InviteMembers = &invite
	}
	ls.MaxDuration = maximumDurationElement(group.CallPolicy, group.Type != "chat")
	// <mcvideo-on-network-maximum-duration> of the MCVideo group document (TS 24.481 clause 7.2.8): the value of TNG3
	// of the group's MCVideo calls (TS 24.281 clause 6.3.3.5.1), from the MCVideo call_policy as the MCPTT one.
	if group.MCVideo != nil {
		ls.MCVideoMaxDuration = maximumDurationElement(group.MCVideo.CallPolicy, group.Type != "chat")
	}
	ls.SupportedServices.Services = supportedServices(group)
	// TS 24.481 clause 7.2.8: an absent protection element means "true", so an unprotected group says "false" for its
	// MCVideo and MCData too.
	unprotected := func(protect bool) *bool {
		if protect {
			return nil
		}
		return &protect
	}
	if group.MCVideo != nil {
		ls.MCVideoProtectMedia, ls.MCVideoProtectTx = unprotected(group.ProtectMedia), unprotected(group.ProtectFloor)
	}
	if group.MCData != nil {
		ls.MCDataProtectMedia, ls.MCDataProtectTx = unprotected(group.ProtectMedia), unprotected(group.ProtectFloor)
	}
	ls.HangTimer = policyDuration(group.CallPolicy, "inactivity_timeout_ms")
	ls.EmergencyTimeout = policyDuration(group.PriorityPolicy, "emergency_timeout_ms")
	ls.ImminentTimeout = policyDuration(group.PriorityPolicy, "imminent_timeout_ms")
	if max, ok := group.CallPolicy["max_participants"].(float64); ok {
		ls.MaxParticipants = int(max)
	}
	// The acknowledged group call (TS 24.481 clause 7.2.4.2): call_policy minimum_participants counts the originator,
	// <on-network-minimum-number-to-start> the members acknowledging; acknowledgement_timeout_ms is the value of TNG1
	// and acknowledgement_action the action at its expiry.
	if minimum, ok := group.CallPolicy["minimum_participants"].(float64); ok && minimum >= 1 {
		toStart := int(minimum) - 1
		ls.MinimumToStart = &toStart
	}
	if timeout, ok := group.CallPolicy["acknowledgement_timeout_ms"].(float64); ok && timeout > 0 {
		ls.AckTimeout = acknowledgementDuration(timeout)
	}
	if action, ok := group.CallPolicy["acknowledgement_action"].(string); ok {
		ls.AckAction = action
	}
	if data := group.MCData; data != nil {
		ls.AllowSDS, ls.AllowFD = &data.AllowSDS, &data.AllowFD
		ls.MaxSDSBytes, ls.MaxFDBytes, ls.MaxAutoRecvBytes = data.MaxSDSBytes, data.MaxFDBytes, data.MaxAutoRecvBytes
	}
	if group.MCData != nil && group.MCData.AllowEnhancedStatus {
		ls.AllowEnhancedStatus = &group.MCData.AllowEnhancedStatus
		values := &enhancedStatusListXML{}
		for _, value := range group.MCData.EnhancedStatusValues {
			text := languageStringXML{LangType: "en", LangText: value.Value}
			values.Status = append(values.Status, enhancedStatusXML{ID: value.ID, ShortText: text, Description: text})
		}
		ls.EnhancedStatusValues = values
	}
	if len(group.TemporaryConstituents) > 0 {
		ls.OnNetworkTemporary = &temporaryXML{Constituents: constituentsXML{IDs: group.TemporaryConstituents}}
	}
	if group.RegroupedBy != nil {
		ls.OnNetworkRegrouped = []regroupedXML{regroupedElement(group.RegroupedBy)}
	}
	extension := groupExtension{Type: group.Type, SubordinateGroups: group.SubordinateGroups, Regrouped: group.Regrouped,
		CallPolicy: group.CallPolicy, FloorPriorityCaps: group.FloorPriorityCaps, PriorityPolicy: group.PriorityPolicy, MCData: group.MCData,
		MCVideo: group.MCVideo}
	if group.MCVideo != nil {
		video := *group.MCVideo
		video.Members = membersWithoutEntry(video.Members, ls.List, func(entry groupEntryXML) *serviceIDXML { return entry.MCVideoID })
		extension.MCVideo = &video
	}
	if group.MCData != nil {
		data := *group.MCData
		data.Members = membersWithoutEntry(data.Members, ls.List, func(entry groupEntryXML) *serviceIDXML { return entry.MCDataID })
		extension.MCData = &data
	}
	raw, err := json.Marshal(extension)
	if err != nil {
		return nil, err
	}
	if string(raw) != "{}" {
		ls.Configuration = &groupConfigurationXML{JSON: string(raw)}
	}
	doc, err := xml.Marshal(groupDocXML{ListService: ls})
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), doc...), nil
}

// ------------------------------------------------------------------------------
// Helper: the xs:duration of a number of milliseconds (TS 24.481 clause 7.2.2:
// <on-network-timeout-for-acknowledgement-of-required-members>), in seconds with the fraction it needs.
func acknowledgementDuration(ms float64) string {
	return "PT" + strconv.FormatFloat(ms/1000, 'f', -1, 64) + "S"
}

// Helper: the xs:duration forms read: days, hours, minutes and seconds.
var acknowledgementDurationForm = regexp.MustCompile(`^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$`)

// ------------------------------------------------------------------------------
// Helper: the milliseconds of an xs:duration of days, hours, minutes and seconds ("PT30S", "PT1M30.5S", "P1DT1H");
// years and months, which have no fixed length, and a negative duration are refused.
func acknowledgementMs(duration string) (float64, error) {
	found := acknowledgementDurationForm.FindStringSubmatch(duration)
	if found == nil || duration == "P" || strings.HasSuffix(duration, "T") {
		return 0, fmt.Errorf("unsupported duration %q", duration)
	}
	total := 0.0
	for index, unit := range []float64{86400, 3600, 60, 1} {
		if found[index+1] == "" {
			continue
		}
		value, err := strconv.ParseFloat(found[index+1], 64)
		if err != nil {
			return 0, err
		}
		total += value * unit
	}
	return math.Round(total * 1000), nil
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2: the acknowledged group call elements of an uploaded group document, for the keys the
// project extension's call_policy does not carry: the <on-network-required> members (required_members),
// <on-network-minimum-number-to-start> (minimum_participants, which counts the originator),
// <on-network-timeout-for-acknowledgement-of-required-members> (acknowledgement_timeout_ms) and the action at its
// expiry (acknowledgement_action; a value other than "proceed" and "abandon" is kept and read as "abandon", item u)).
func readAcknowledgement(group *Group, ls listServiceXML) error {
	set := func(key string, value interface{}) { setPolicy(&group.CallPolicy, key, value) }
	if ls.List != nil {
		var required []interface{}
		for _, entry := range ls.List.Entries {
			if entry.Required != nil {
				required = append(required, entry.URI)
			}
		}
		if len(required) > 0 {
			set("required_members", required)
		}
	}
	if ls.MinimumToStart != nil {
		if *ls.MinimumToStart < 0 {
			return errors.New("a negative <on-network-minimum-number-to-start>")
		}
		set("minimum_participants", float64(*ls.MinimumToStart+1))
	}
	if ls.AckTimeout != "" {
		ms, err := acknowledgementMs(strings.TrimSpace(ls.AckTimeout))
		if err != nil {
			return err
		}
		set("acknowledgement_timeout_ms", ms)
	}
	if action := strings.TrimSpace(ls.AckAction); action != "" {
		set("acknowledgement_action", action)
	}
	return nil
}

// ------------------------------------------------------------------------------
// Helper: sets a key of a policy that does not have it.
func setPolicy(policy *map[string]interface{}, key string, value interface{}) {
	if _, ok := (*policy)[key]; ok {
		return
	}
	if *policy == nil {
		*policy = map[string]interface{}{}
	}
	(*policy)[key] = value
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: a protection element's value "true" "is used when the element is not present". The group has
// one value for its MC services: protected when any of their elements says so or when there is none, not protected when
// those present say "false" (a document of one MC service has only that service's elements).
func protected(elements ...*bool) bool {
	present := false
	for _, element := range elements {
		if element != nil && *element {
			return true
		}
		present = present || element != nil
	}
	return !present
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: a maximum duration element as the policy's maximum_duration_ms, unless the policy has one. The
// default, which the GMS writes for a group without the key, adds nothing.
func readMaximumDuration(policy *map[string]interface{}, duration string) error {
	if duration = strings.TrimSpace(duration); duration == "" {
		return nil
	}
	ms, err := acknowledgementMs(duration)
	if err != nil {
		return err
	}
	if ms > 0 && ms != defaultMaximumDurationMs {
		setPolicy(policy, "maximum_duration_ms", ms)
	}
	return nil
}

// ------------------------------------------------------------------------------
// Helper: the maximum duration element of a call_policy (maximum_duration_ms), the default when the group needs one
// (prearranged, TS 24.481 clause 7.2.7), empty otherwise.
func maximumDurationElement(policy map[string]interface{}, required bool) string {
	durationMs := 0.0
	if value, ok := policy["maximum_duration_ms"].(float64); ok && value > 0 {
		durationMs = value
	} else if required {
		durationMs = defaultMaximumDurationMs
	}
	if durationMs == 0 {
		return ""
	}
	return fmt.Sprintf("PT%dS", int(durationMs/1000))
}

// ------------------------------------------------------------------------------
// Helper: a policy's positive number of milliseconds as an xs:duration, empty without one.
func policyDuration(policy map[string]interface{}, key string) string {
	if ms, ok := policy[key].(float64); ok && ms > 0 {
		return acknowledgementDuration(ms)
	}
	return ""
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: a duration element as a key of a policy that does not have it; none for an absent element or a
// zero one.
func readPolicyDuration(policy *map[string]interface{}, key, duration string) error {
	if duration = strings.TrimSpace(duration); duration == "" {
		return nil
	}
	ms, err := acknowledgementMs(duration)
	if err != nil {
		return err
	}
	if ms > 0 {
		setPolicy(policy, key, ms)
	}
	return nil
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: the timers of a group's calls (the MCVideo group calls use the same elements, TS 24.581 clause
// 11.1.3), in the policies the MC servers read.
func readGroupTimers(callPolicy, priorityPolicy *map[string]interface{}, ls listServiceXML) error {
	if err := readPolicyDuration(callPolicy, "inactivity_timeout_ms", ls.HangTimer); err != nil {
		return err
	}
	if err := readPolicyDuration(priorityPolicy, "emergency_timeout_ms", ls.EmergencyTimeout); err != nil {
		return err
	}
	return readPolicyDuration(priorityPolicy, "imminent_timeout_ms", ls.ImminentTimeout)
}

// ------------------------------------------------------------------------------
// TS 24.481 clauses 7.2.2 and 7.2.8: the MCVideo and the MCData part of a group document: the members by
// <mcvideo-mcvideo-id> and <mcdata-mcdata-id>, to which the project extension adds those without an <entry>. Of a part
// the extension does not have (another GMC's document), also the services, by the enablers of <supported-services>, and
// the elements of each service; an absent <mcdata-allow-...> element means "true".
func readServiceParts(group *Group, ls listServiceXML) error {
	supports := func(enablers ...string) bool {
		return slices.ContainsFunc(ls.SupportedServices.Services, func(service serviceXML) bool {
			return slices.Contains(enablers, strings.TrimSpace(service.Enabler))
		})
	}
	video := &GroupMCVideo{Members: []string{}}
	data := &GroupMCData{Members: []string{}}
	if ls.List != nil {
		for _, entry := range ls.List.Entries {
			if id := entry.MCDataID; id != nil && id.URI != "" && !slices.Contains(data.Members, id.URI) {
				data.Members = append(data.Members, id.URI)
			}
			id := entry.MCVideoID
			if id == nil || id.URI == "" || slices.Contains(video.Members, id.URI) {
				continue
			}
			video.Members = append(video.Members, id.URI)
			if entry.UserPriority != 0 {
				if video.UserPriorities == nil {
					video.UserPriorities = map[string]int{}
				}
				video.UserPriorities[id.URI] = entry.UserPriority
			}
			if entry.UserReceptionPriority != 0 {
				if video.UserReceptionPriorities == nil {
					video.UserReceptionPriorities = map[string]int{}
				}
				video.UserReceptionPriorities[id.URI] = entry.UserReceptionPriority
			}
		}
	}
	withOthers := func(members, others []string) []string {
		for _, id := range others {
			if !slices.Contains(members, id) {
				members = append(members, id)
			}
		}
		return members
	}
	if group.MCVideo != nil {
		group.MCVideo.Members = withOthers(video.Members, group.MCVideo.Members)
	}
	if group.MCData != nil {
		group.MCData.Members = withOthers(data.Members, group.MCData.Members)
	}
	if group.MCVideo == nil && (supports(mcvideoICSI) || len(video.Members) > 0) {
		if err := readMaximumDuration(&video.CallPolicy, ls.MCVideoMaxDuration); err != nil {
			return err
		}
		if err := readGroupTimers(&video.CallPolicy, &video.PriorityPolicy, ls); err != nil {
			return err
		}
		video.PreconfiguredUseOnly = ls.PreconfiguredUseOnly
		group.MCVideo = video
	}
	if group.MCData == nil && (supports(mcdataICSI, mcdataSDSICSI, mcdataFDICSI, mcdataESICSI) || len(data.Members) > 0 ||
		ls.AllowSDS != nil || ls.AllowFD != nil) {
		allowed := func(element *bool) bool { return element == nil || *element }
		// The plain MCData ICSI, which earlier OpenMCX clients and servers write, stands for the short data service.
		data.SDSSupported, data.FDSupported = supports(mcdataICSI, mcdataSDSICSI), supports(mcdataFDICSI)
		data.AllowSDS, data.AllowFD, data.AllowEnhancedStatus = allowed(ls.AllowSDS), allowed(ls.AllowFD), allowed(ls.AllowEnhancedStatus)
		data.MaxSDSBytes, data.MaxFDBytes, data.MaxAutoRecvBytes = ls.MaxSDSBytes, ls.MaxFDBytes, ls.MaxAutoRecvBytes
		if ls.EnhancedStatusValues != nil {
			for _, status := range ls.EnhancedStatusValues.Status {
				data.EnhancedStatusValues = append(data.EnhancedStatusValues, EnhancedStatusValue{ID: status.ID, Value: status.ShortText.LangText})
			}
		}
		group.MCData = data
	}
	return nil
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: errIgnoredGroupDocument: a group document with an element not specified in clause 7.2.2
// whose "must-understand" attribute is "true" is ignored.
var errIgnoredGroupDocument = errors.New(`a group document with an unknown element whose "must-understand" is "true" is ignored (TS 24.481 clause 7.2.8)`)

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: the namespaces of the elements clause 7.2.2 specifies for an MCS group document (those of
// the schemas of clause 7.2.4 and the ones they import), and this project's configuration element, which it
// understands.
var groupDocumentNamespaces = map[string]bool{pocNS: true, mcpttgiNS: true, commonPolicyNS: true, omaCommonPolicyNS: true,
	xdmExtensionsNS: true, resourceListsNS: true, "urn:oma:xml:xdm:resource-list:oma-uriusage": true, groupConfigurationNS: true}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.8: mandatoryUnknownElement gives the first element of a group document not specified in clause
// 7.2.2 that has the "must-understand" attribute (OMA XDM extensions, also unqualified) with value "true" (xs:boolean:
// also "1"), and whether there is one.
func mandatoryUnknownElement(node *xmlNode) (xml.Name, bool) {
	if !groupDocumentNamespaces[node.Name.Space] {
		for _, name := range []xml.Name{{Local: "must-understand"}, {Space: xdmExtensionsNS, Local: "must-understand"}} {
			if value, ok := node.attrNamed(name); ok && (strings.TrimSpace(value) == "true" || strings.TrimSpace(value) == "1") {
				return node.Name, true
			}
		}
	}
	for _, childNode := range node.Children {
		if name, ok := mandatoryUnknownElement(childNode); ok {
			return name, true
		}
	}
	return xml.Name{}, false
}

// ------------------------------------------------------------------------------
// TS 24.481 clauses 7.2.2 and 7.2.8: parseGroupDocument reads a group document back into the Group the GMS and the
// servers use; one with an unknown element whose "must-understand" is "true" is ignored (errIgnoredGroupDocument).
func parseGroupDocument(raw []byte) (Group, error) {
	if root, err := parseXMLTree(raw); err == nil {
		if _, ok := mandatoryUnknownElement(root); ok {
			return Group{}, errIgnoredGroupDocument
		}
	}
	return readGroupDocument(raw)
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: readGroupDocument reads a group document into a Group, whatever its unknown elements: the
// GMS stores such a document (RFC 4825 section 8.2.5) and only its use ignores it (parseGroupDocument).
func readGroupDocument(raw []byte) (Group, error) {
	var doc groupDocXML
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return Group{}, err
	}
	ls := doc.ListService
	if ls.URI == "" {
		return Group{}, errors.New("group document without a list-service uri")
	}
	group := Group{ID: ls.URI, GroupPriority: ls.GroupPriority, ProtectMedia: protected(ls.ProtectMedia, ls.MCVideoProtectMedia, ls.MCDataProtectMedia),
		ProtectFloor:         protected(ls.ProtectFloor, ls.MCVideoProtectTx, ls.MCDataProtectTx),
		PreconfiguredUseOnly: ls.PreconfiguredUseOnly, AudioCutIn: ls.AudioCutIn, Members: []string{},
		PermittedArea: geoAreasOf(ls.PermittedArea), MandatoryArea: geoAreasOf(ls.MandatoryArea)}
	if ls.MultiTalkerControl {
		group.MultiTalker = &GroupMultiTalker{MaxTalkers: ls.MaxSimultaneousTalkers, MixingEntity: ls.AudioMixingEntity}
	}
	if ls.List != nil {
		for _, entry := range ls.List.Entries {
			if entry.URI == "" || slices.Contains(group.Members, entry.URI) {
				return Group{}, errors.New("empty or repeated group entry")
			}
			group.Members = append(group.Members, entry.URI)
			if entry.MultiTalkerAllowed != nil && group.MultiTalker != nil {
				group.MultiTalker.Allowed = append(group.MultiTalker.Allowed, entry.URI)
			}
			if entry.ParticipantType != "" {
				if group.ParticipantTypes == nil {
					group.ParticipantTypes = map[string]string{}
				}
				group.ParticipantTypes[entry.URI] = entry.ParticipantType
			}
			if entry.UserPriority != 0 {
				if group.UserPriorities == nil {
					group.UserPriorities = map[string]int{}
				}
				group.UserPriorities[entry.URI] = entry.UserPriority
			}
		}
	}
	group.Disabled = ls.Disabled != nil
	var err error
	if group.ForbiddenDeaffiliationFAs, err = listEntryURIs(ls.ForbiddenFAs); err != nil {
		return Group{}, err
	}
	if group.ForbiddenDeaffiliationIfLastFAs, err = listEntryURIs(ls.ForbiddenIfLastFAs); err != nil {
		return Group{}, err
	}
	if ls.InviteMembers != nil && !*ls.InviteMembers && group.Type == "" {
		group.Type = "chat"
	}
	if ls.OnNetworkTemporary != nil {
		group.TemporaryConstituents = ls.OnNetworkTemporary.Constituents.IDs
		if len(group.TemporaryConstituents) == 0 {
			return Group{}, errors.New("a temporary group without constituent groups")
		}
	}
	// One temporary group at a time combines a group (TS 24.379 clause 16.2.4.1 step 2a).
	if len(ls.OnNetworkRegrouped) > 1 {
		return Group{}, errors.New("a group regrouped more than once")
	}
	if len(ls.OnNetworkRegrouped) == 1 {
		group.RegroupedBy = ls.OnNetworkRegrouped[0].mark()
		if group.RegroupedBy.TGI == "" || group.RegroupedBy.Requestor == "" {
			return Group{}, errors.New("<on-network-regrouped> without its attributes")
		}
	}
	if ls.Configuration != nil {
		var extension groupExtension
		if err := json.Unmarshal([]byte(ls.Configuration.JSON), &extension); err != nil {
			return Group{}, err
		}
		group.Type, group.SubordinateGroups, group.Regrouped = extension.Type, extension.SubordinateGroups, extension.Regrouped
		group.CallPolicy, group.FloorPriorityCaps, group.PriorityPolicy = extension.CallPolicy, extension.FloorPriorityCaps, extension.PriorityPolicy
		group.MCData, group.MCVideo = extension.MCData, extension.MCVideo
	}
	// What the project extension does not carry comes from the standard elements, before the rules that grant rights in
	// the MCVideo and MCData parts.
	if err := readServiceParts(&group, ls); err != nil {
		return Group{}, err
	}
	if ls.Ruleset != nil {
		readRules(&group, ls.Ruleset.Rules)
	}
	// <on-network-recvonly> members: the priority policy's receive_only_users.
	if ls.List != nil {
		for _, entry := range ls.List.Entries {
			if entry.RecvOnly == nil {
				continue
			}
			if group.PriorityPolicy == nil {
				group.PriorityPolicy = map[string]any{}
			}
			if ids := policyIDs(group.PriorityPolicy, "receive_only_users"); !slices.Contains(ids, entry.URI) {
				group.PriorityPolicy["receive_only_users"] = append(ids, entry.URI)
			}
		}
	}
	if ls.MaxParticipants > 0 {
		setPolicy(&group.CallPolicy, "max_participants", float64(ls.MaxParticipants))
	}
	if err := readMaximumDuration(&group.CallPolicy, ls.MaxDuration); err != nil {
		return Group{}, err
	}
	if err := readGroupTimers(&group.CallPolicy, &group.PriorityPolicy, ls); err != nil {
		return Group{}, err
	}
	if err := readAcknowledgement(&group, ls); err != nil {
		return Group{}, err
	}
	// TS 24.379 and TS 24.281 clause 6.3.3.5.1 p2: a prearranged group's document without the maximum duration
	// (TS 24.481 clause 7.2.7 requires it; another GMS may leave it out): no TNG3 (the MC servers read it so,
	// src/protocol/group_document.cpp). For the MCVideo part <mcvideo-on-network-maximum-duration> (TS 24.481 clause
	// 7.2.8), or <on-network-maximum-duration>, which TS 24.281 clause 6.3.3.5.1 names.
	if group.Type != "chat" {
		_, limited := group.CallPolicy["maximum_duration_ms"]
		group.NoMaximumDuration = strings.TrimSpace(ls.MaxDuration) == "" && !limited
		if video := group.MCVideo; video != nil {
			_, limited := video.CallPolicy["maximum_duration_ms"]
			video.NoMaximumDuration = strings.TrimSpace(ls.MCVideoMaxDuration) == "" && strings.TrimSpace(ls.MaxDuration) == "" && !limited
		}
	}
	return group, nil
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.12.1: readableGroup is the part of a group an authenticated identity may read: an authorized MCS
// server reads the whole document; a member reads <list-service> without <list>, except its own <entry>, unless the
// group grants <on-network-allow-getting-member-list>. ok is false when the identity may read nothing. own: the
// requester's other MC service IDs (MCVideo, MCData): its own entries and rights under them are its own too (e.g. the
// <mcdata-allow-transmit-data-in-this-group> of its MCData ID, TS 24.282 clause 11.1 2)).
func readableGroup(group Group, identity string, server bool, own ...string) (Group, bool) {
	if server {
		return group, true
	}
	if !slices.Contains(group.Members, identity) {
		return Group{}, false
	}
	if group.AllowGettingMemberList {
		return group, true
	}
	return onlyMembers(group, func(id string) bool { return id == identity || (id != "" && slices.Contains(own, id)) }), true
}

// ------------------------------------------------------------------------------
// Helper: the MCVideo and MCData IDs of the user with an MCPTT ID (readableGroup).
func (svc *service) otherServiceIDs(mcpttID string) []string {
	user, ok := svc.cfg.userByMCPTTID(mcpttID)
	if !ok {
		return nil
	}
	return []string{user.MCVideoID, user.MCDataID}
}

// ------------------------------------------------------------------------------
// Helper: onlyMembers keeps the entries, priorities and MCData entries a filter allows.
func onlyMembers(group Group, keep func(string) bool) Group {
	out := group
	out.Members = []string{}
	out.UserPriorities = nil
	out.ParticipantTypes = nil
	for _, id := range group.Members {
		if !keep(id) {
			continue
		}
		out.Members = append(out.Members, id)
		if participantType, ok := group.ParticipantTypes[id]; ok {
			if out.ParticipantTypes == nil {
				out.ParticipantTypes = map[string]string{}
			}
			out.ParticipantTypes[id] = participantType
		}
		if priority, ok := group.UserPriorities[id]; ok {
			if out.UserPriorities == nil {
				out.UserPriorities = map[string]int{}
			}
			out.UserPriorities[id] = priority
		}
	}
	if group.MCData != nil {
		data := *group.MCData
		data.Members = []string{}
		for _, id := range group.MCData.Members {
			if keep(id) {
				data.Members = append(data.Members, id)
			}
		}
		data.TransmitMembers = slices.DeleteFunc(slices.Clone(group.MCData.TransmitMembers), func(id string) bool { return !keep(id) })
		out.MCData = &data
	}
	if group.MCVideo != nil {
		video := *group.MCVideo
		video.Members = slices.DeleteFunc(slices.Clone(group.MCVideo.Members), func(id string) bool { return !keep(id) })
		video.UserPriorities = nil
		for id, priority := range group.MCVideo.UserPriorities {
			if keep(id) {
				if video.UserPriorities == nil {
					video.UserPriorities = map[string]int{}
				}
				video.UserPriorities[id] = priority
			}
		}
		out.MCVideo = &video
	}
	return out
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.3.4.2: gmopGetExcludingMemberList reports whether a GMOP document asks for
// the group document without its members.
func gmopGetExcludingMemberList(raw []byte) (bool, error) {
	var doc struct {
		XMLName xml.Name `xml:"urn:3gpp:ns:mcpttGMOP:1.0 document"`
		Request *struct {
			Get *struct{} `xml:"urn:3gpp:ns:mcpttGMOP:1.0 get-excluding-memberlist"`
		} `xml:"urn:3gpp:ns:mcpttGMOP:1.0 request"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return false, err
	}
	return doc.Request != nil && doc.Request.Get != nil, nil
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.12.1: the rules of an uploaded group document read back: the actions of the <is-list-member>
// rule become the group's settings for every member, those of <identity> rules the lists of the members they name.
func readRules(group *Group, rules []ruleXML) {
	add := func(policy *map[string]any, key, id string) {
		if *policy == nil {
			*policy = map[string]any{}
		}
		ids := policyIDs(*policy, key)
		if !slices.Contains(ids, id) {
			(*policy)[key] = append(ids, id)
		}
	}
	for _, rule := range rules {
		actions := rule.Actions
		// TS 24.481 clause 7.2.8 with RFC 4745 section 7: a condition this GMS does not know evaluates to FALSE, so a
		// rule with one does not apply.
		if rule.Conditions != nil && len(rule.Conditions.Unknown) > 0 {
			continue
		}
		if rule.Conditions != nil && rule.Conditions.IsListMember != nil {
			group.AllowGettingMemberList = group.AllowGettingMemberList || actions.AllowGettingMemberList
			group.AllowEmergencyCall = group.AllowEmergencyCall || actions.AllowEmergencyCall
			group.AllowImminentPeril = group.AllowImminentPeril || actions.AllowImminentPeril
			group.AllowEmergencyAlert = group.AllowEmergencyAlert || actions.AllowEmergencyAlert
			if group.MCVideo != nil {
				group.MCVideo.AllowEmergencyCall = group.MCVideo.AllowEmergencyCall || actions.VideoAllowEmergencyCall
				group.MCVideo.AllowImminentPeril = group.MCVideo.AllowImminentPeril || actions.VideoAllowImminentPeril
				group.MCVideo.AllowEmergencyAlert = group.MCVideo.AllowEmergencyAlert || actions.VideoAllowEmergencyAlert
			}
			if group.MCData != nil {
				group.MCData.TransmitAll = group.MCData.TransmitAll || actions.DataAllowTransmitThisGroup
				group.MCData.AllowEmergencyAlert = group.MCData.AllowEmergencyAlert || actions.DataAllowEmergencyAlert
			}
			continue
		}
		if rule.Conditions == nil || rule.Conditions.Identity == nil {
			continue
		}
		for _, one := range rule.Conditions.Identity.One {
			if actions.JoinHandling {
				add(&group.CallPolicy, "join_members", one.ID)
			}
			if actions.AllowEmergencyCall {
				add(&group.PriorityPolicy, "emergency_users", one.ID)
			}
			if actions.AllowImminentPeril {
				add(&group.PriorityPolicy, "imminent_users", one.ID)
			}
			if actions.AllowEmergencyAlert {
				add(&group.PriorityPolicy, "alert_users", one.ID)
			}
			if video := group.MCVideo; video != nil {
				if actions.VideoAllowEmergencyCall {
					add(&video.PriorityPolicy, "emergency_users", one.ID)
				}
				if actions.VideoAllowImminentPeril {
					add(&video.PriorityPolicy, "imminent_users", one.ID)
				}
				if actions.VideoAllowEmergencyAlert {
					add(&video.PriorityPolicy, "alert_users", one.ID)
				}
			}
			if data := group.MCData; data != nil && actions.DataAllowTransmitThisGroup &&
				!slices.Contains(data.TransmitMembers, one.ID) {
				data.TransmitMembers = append(data.TransmitMembers, one.ID)
			}
		}
	}
}
