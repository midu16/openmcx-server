//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCVideo user profile document the CMS serves: rendering a user's "mcvideo" record as the document, reading
// it back, and the validation constraints the schema does not express.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19),
// TS 23.280 V19.10.1 (Rel-19), TS 33.180 V19.4.0 (Rel-19), RFC 4745.
package common

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// ------------------------------------------------------------------------------
// The MCVideo user profile document of TS 24.484 clause 9.3, which the CMS
// serves from a user's "mcvideo" record (TS 24.281 uses it as TS 24.379 uses the
// MCPTT profile). It conforms to the schema of TS 24.484 clause 9.3.2.3. The record maps to the
// schema's elements where the schema has one:
//
//   - the identity: the "XUI-URI" attribute and <Common>/<MCVideoUserID>;
//   - the private call targets: <Common>/<PrivateCall>/<PrivateCallList>, each
//     <PrivateCallOnNetwork> with the target's KMS in <PrivateCallKMSURI>;
//   - the groups of which the user is an MCVideo member: <OnNetwork>/<MCVideoGroupInfo>, with the affiliation rules
//     of the group in its <anyExt> (<RulesForAffiliation>, <RulesForDeaffiliation>,
//     <manual-deaffiliation-not-allowed-if-affiliation-rules-are-met>; TS 24.484 clause 9.3.2.1 item 9 b vi;
//     TS 24.281 clauses 8.2.1.7.2 and 8.2.1.2; affiliation_rules.go);
//     the N2 limit: <MaxAffiliationsN2>; <RemoteGroupSelectionURIList>;
//   - <IncomingPrivateCallList> in the <anyExt> of <OnNetwork> (TS 24.484 clause 9.3.2.1 item 9 h);
//   - the granted rights: boolean elements of the <cp:ruleset> actions, the ones
//     TS 24.484 clause 9.3.2.1 item 11 b lists directly and the later ones in its <anyExt>.
//
// What the schema cannot express goes in this implementation's namespace, as for
// the MCPTT profile: several emergency private call recipients (the schema has a
// single <MCVideoPrivateRecipient>, profile_mandatory.go), a user who cannot be
// called, and the rights of TS 24.281 that TS 24.484 has no element for (starting
// a remote transmission, video push to and pull from the server).
const (
	mcvideoProfileNS   = "urn:3gpp:ns:mcvideo:user-profile:1.0"
	mcvideoProfileMIME = "application/vnd.3gpp.mcvideo-user-profile+xml"
)

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1: the <mcvideo-user-profile> root element.
type mcvideoProfileXML struct {
	XMLName      xml.Name                 `xml:"urn:3gpp:ns:mcvideo:user-profile:1.0 mcvideo-user-profile"`
	XUIURI       string                   `xml:"XUI-URI,attr"`
	ProfileIndex int                      `xml:"user-profile-index,attr"`
	Status       bool                     `xml:"Status"`
	ProfileName  string                   `xml:"ProfileName,omitempty"`
	Preselected  *struct{}                `xml:"Pre-selected-indication"`
	Common       mcvideoCommon            `xml:"Common"`
	OnNetwork    *mcvideoOnNetwork        `xml:"OnNetwork,omitempty"`
	Ruleset      *profileRuleset          `xml:"urn:ietf:params:xml:ns:common-policy ruleset,omitempty"`
	Extension    *mcvideoProfileExtension `xml:"urn:openmcx:ns:userProfile:1.0 mcvideo-profile-extension,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1 item 8: the <Common> element.
type mcvideoCommon struct {
	Index string `xml:"index,attr"`
	// Added when the document is served (profile_mandatory.go).
	UserAlias   *profileUserAlias   `xml:"UserAlias,omitempty"`
	UserID      profileEntry        `xml:"MCVideoUserID"`
	PrivateCall *mcvideoPrivateCall `xml:"PrivateCall,omitempty"`
	GroupCall   mcvideoGroupCall    `xml:"MCVideo-group-call"`
	// TS 24.484 clause 9.3.2.1: one <MissionCriticalOrganization>, the system's.
	Organization string          `xml:"MissionCriticalOrganization"`
	AnyExt       *locationURIExt `xml:"anyExt,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1 item 8 e: the <MCVideo-group-call> element of <Common>, as <MCPTT-group-call>
// (TS 24.281 clause 6.3.3.1.12 reads its group entries).
type mcvideoGroupCall struct {
	MaxCallsN6 int                    `xml:"MaxSimultaneousCallsN6"`
	Emergency  mcvideoGroupInitiation `xml:"EmergencyCall"`
	Imminent   mcvideoGroupInitiation `xml:"ImminentPerilCall"`
	Alert      profileAlert           `xml:"EmergencyAlert"`
	Priority   int                    `xml:"Priority"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.3: <MCVideoGroupInitiation> with its <entry>.
type mcvideoGroupInitiation struct {
	Entry profileEntry `xml:"MCVideoGroupInitiation>entry"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1 item 8 d: the <PrivateCall> element of <Common>.
type mcvideoPrivateCall struct {
	List mcvideoPrivateCallList `xml:"PrivateCallList"`
	// Item 8 d ii): added when the document is served (profile_mandatory.go).
	Emergency *mcvideoPrivateEmergency `xml:"EmergencyCall,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.3 (EmergencyCallType, MCVideoPrivateRecipientEntryType): the emergency private call's
// recipient, as profilePrivateEmergency; its zero <User-Info-ID> names no ProSe user.
type mcvideoPrivateEmergency struct {
	Recipient struct {
		Entry profileEntry `xml:"entry"`
		ProSe struct {
			UserInfoID string `xml:"User-Info-ID"`
		} `xml:"ProSeUserID-entry"`
	} `xml:"MCVideoPrivateRecipient"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1 item 8 d: the <PrivateCallList> of on-network private call targets.
type mcvideoPrivateCallList struct {
	OnNetwork []mcvideoPrivateCallEntry `xml:"PrivateCallOnNetwork"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.3: mcvideoPrivateCallEntry is the PrivateCallOnNetworkType.
type mcvideoPrivateCallEntry struct {
	URI profileEntry `xml:"PrivateCallURI"`
	KMS struct {
		Entry profileEntry `xml:"PrivateCallKMSURI"`
	} `xml:"PrivateCallKMSURI"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1 item 9: the <OnNetwork> element.
type mcvideoOnNetwork struct {
	Index             string             `xml:"index,attr"`
	GroupInfo         []mcvideoGroupInfo `xml:"MCVideoGroupInfo"`
	MaxAffiliationsN2 int                `xml:"MaxAffiliationsN2,omitempty"`
	// <ImplicitAffiliations> (TS 24.281 clause 8.2.2.2.15).
	ImplicitAffiliations *profileEntryList `xml:"ImplicitAffiliations,omitempty"`
	// Item 9 e: <MaxSimultaneousVideoStreams>, the upper limit of the server's counter C9 (Reception Active, TS 24.581
	// table 11.2.3-1).
	MaxVideoStreams int `xml:"MaxSimultaneousVideoStreams,omitempty"`
	// Item 9 f: <PrivateEmergencyAlert> with its <entry> (TS 24.281 clause 6.2.8.3.1.3 2)).
	PrivateAlert    *profileAlert           `xml:"PrivateEmergencyAlert,omitempty"`
	RemoteSelection *profileEntryList       `xml:"RemoteGroupSelectionURIList,omitempty"`
	AnyExt          *mcvideoOnNetworkExtXML `xml:"anyExt,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1 item 9 b: one <MCVideoGroupInfo> element.
type mcvideoGroupInfo struct {
	GroupID profileEntry `xml:"MCVideo-Group-ID"`
	// Item 9 b vi: the <anyExt> with the affiliation rules of the group (affiliation_rules.go).
	AnyExt *mcvideoGroupInfoExt `xml:"anyExt,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1 item 9 b vi A)-C): the <anyExt> of <MCVideoGroupInfo>.
type mcvideoGroupInfoExt struct {
	RulesForAffiliation       *profileAffiliationRule `xml:"RulesForAffiliation,omitempty"`
	RulesForDeaffiliation     *profileAffiliationRule `xml:"RulesForDeaffiliation,omitempty"`
	ManualDeaffiliationLocked *bool                   `xml:"manual-deaffiliation-not-allowed-if-affiliation-rules-are-met,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1 item 9 h: the <anyExt> of <OnNetwork>.
type mcvideoOnNetworkExtXML struct {
	IncomingList *privateCallList `xml:"IncomingPrivateCallList,omitempty"`
	// <FunctionalAliasList>: the functional aliases the user may activate (TS 24.484 clause 9.3.2.1).
	FunctionalAliasList *profileEntryList `xml:"FunctionalAliasList,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1 (project extension): the element of this implementation's own namespace.
type mcvideoProfileExtension struct {
	EmergencyRecipients *profileRecipients `xml:"emergency-private-call-recipients,omitempty"`
	// Several recipients of a private emergency alert, where the schema has one; added when the document is served
	// (profile_mandatory.go).
	AlertRecipients *profileRecipients `xml:"private-emergency-alert-recipients,omitempty"`
	NotCallable     bool               `xml:"not-callable,omitempty"`
}

// ------------------------------------------------------------------------------
// Helper: mcvideoRights is the part of a user's "mcvideo" record the profile document
// carries, under the keys the MCVideo server reads.
type mcvideoRights struct {
	PrivateCall              *PrivateCallPolicy `json:"private_call,omitempty"`
	GroupCall                *GroupCallPolicy   `json:"group_call,omitempty"`
	AdhocCall                *AdhocCallPolicy   `json:"adhoc_call,omitempty"`
	Regroup                  bool               `json:"regroup,omitempty"`
	RemoteGroupSelection     []string           `json:"remote_group_selection,omitempty"`
	FunctionalAliasTakeover  bool               `json:"functional_alias_takeover,omitempty"`
	FunctionalAliasBinding   bool               `json:"functional_alias_binding,omitempty"`
	AllowRemoteTransmit      bool               `json:"allow_remote_transmit,omitempty"`
	AllowRevokeTransmit      bool               `json:"allow_revoke_transmit,omitempty"`
	AllowVideoPushToServer   bool               `json:"allow_video_push_to_server,omitempty"`
	AllowVideoPullFromServer bool               `json:"allow_video_pull_from_server,omitempty"`
	MaxAffiliations          int                `json:"max_affiliations,omitempty"`
	MaxVideoStreams          int                `json:"max_video_streams,omitempty"`
	// <ImplicitAffiliations> in <OnNetwork> (TS 24.484 clause 9.3.2.1, TS 24.281 clause 8.2.2.2.15): the groups the user
	// is affiliated to after service authorisation (TS 24.281 clauses 7.3.3 and 7.3.4 step 13).
	ImplicitAffiliations []string `json:"implicit_affiliations,omitempty"`
	// <allow-request-affiliated-groups> and <allow-request-to-affiliate-other-users> (TS 24.484 clause 9.3.2.7).
	RequestAffiliatedGroups bool `json:"request_affiliated_groups,omitempty"`
	AffiliateOthers         bool `json:"affiliate_others,omitempty"`
	RecommendAffiliation    bool `json:"recommend_affiliation,omitempty"`
	// <allow-query-functional-alias-other-user> (TS 24.281 clause 20.2.2.2.10 step 1).
	FunctionalAliasQuery bool `json:"functional_alias_query,omitempty"`
	// The affiliation rules of the user's MCVideo groups, by group ID, in the form of the MCPTT and MCData ones
	// (TS 24.484 clause 9.3.2.1 item 9 b vi; TS 24.281 clause 8.2.1.7.2; affiliation_rules.go).
	AffiliationRules map[string]*GroupAffiliationRules `json:"affiliation_rules,omitempty"`
}

// ------------------------------------------------------------------------------
// Helper: the MCVideo rights of a user's "mcvideo" record.
func mcvideoRightsOf(user User) (mcvideoRights, error) {
	var rights mcvideoRights
	if user.MCVideo == nil {
		return rights, nil
	}
	raw, err := json.Marshal(user.MCVideo)
	if err == nil {
		err = json.Unmarshal(raw, &rights)
	}
	return rights, err
}

// ------------------------------------------------------------------------------
// The <actions> children that TS 24.484 clause 9.3.2.1 item 11 b lists directly; the others go in
// the <anyExt> of <actions>.
var mcvideoDirectActions = map[string]bool{
	"allow-private-call": true, "allow-manual-commencement": true, "allow-automatic-commencement": true,
	"allow-force-auto-answer": true, "allow-emergency-private-call": true, "allow-cancel-private-emergency-call": true,
	"allow-private-call-to-any-user": true, "allow-regroup": true, "allow-revoke-transmit": true,
	"allow-emergency-group-call": true, "allow-cancel-group-emergency": true, "allow-imminent-peril-call": true,
	"allow-cancel-imminent-peril": true, "allow-activate-emergency-alert": true, "allow-cancel-emergency-alert": true,
	"allow-request-affiliated-groups": true, "allow-request-to-affiliate-other-users": true,
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1 item 11 b: mcvideoProfileRights lists the rights of a record as elements of the MCVideo user
// profile schema, or of this implementation's namespace where it has none.
func mcvideoProfileRights(rights mcvideoRights) []profileRight {
	var out []profileRight
	add := func(space string) func(bool, string) {
		return func(ok bool, name string) {
			if ok {
				out = append(out, profileRight{space: space, name: name})
			}
		}
	}
	video, own := add(mcvideoProfileNS), add(profileExtensionNS)
	if private := rights.PrivateCall; private != nil {
		video(private.Allow, "allow-private-call")
		video(private.AutomaticCommencement, "allow-automatic-commencement")
		video(private.ManualCommencement, "allow-manual-commencement")
		video(private.ForceAutoAnswer, "allow-force-auto-answer")
		video(private.AnyTarget, "allow-private-call-to-any-user")
		video(private.Emergency, "allow-emergency-private-call")
		video(private.EmergencyCancel, "allow-cancel-private-emergency-call")
		video(private.IncomingAny, "allow-to-receive-private-call-from-any-user")
		video(private.AmbientRemote, "allow-request-remote-initiated-ambient-viewing")
		video(private.AmbientLocal, "allow-request-locally-initiated-ambient-viewing")
		if private.DenyMediaProtection {
			out = append(out, profileRight{mcvideoProfileNS, "allow-private-call-media-protection", true})
		}
	}
	alert, alertCancel := false, false
	if private := rights.PrivateCall; private != nil {
		alert, alertCancel = private.Alert, private.AlertCancel
	}
	if groupCall := rights.GroupCall; groupCall != nil {
		video(groupCall.Emergency, "allow-emergency-group-call")
		video(groupCall.EmergencyCancel, "allow-cancel-group-emergency")
		video(groupCall.Imminent, "allow-imminent-peril-call")
		video(groupCall.ImminentCancel, "allow-cancel-imminent-peril")
		alert, alertCancel = alert || groupCall.Alert, alertCancel || groupCall.AlertCancel
	}
	// One element each for group and private emergency alerts (TS 24.281 clause 6.3.3.1.12).
	video(alert, "allow-activate-emergency-alert")
	video(alertCancel, "allow-cancel-emergency-alert")
	if adhoc := rights.AdhocCall; adhoc != nil {
		video(adhoc.Allow, "allow-adhoc-group-call")
		video(adhoc.Participation, "allow-adhoc-group-call-participation")
		video(adhoc.Emergency, "allow-emergency-adhoc-group-call")
		video(adhoc.Imminent, "allow-imminent-peril-adhoc-group-call")
		video(adhoc.Modify, "allow-to-modify-adhoc-group-call-participants-info")
		video(adhoc.Alert, "allow-activate-adhoc-group-emergency-alert")
		video(adhoc.AlertCancel, "allow-cancel-adhoc-group-emergency-alert")
		video(adhoc.AlertParticipants, "allow-to-recv-adhoc-group-emergency-alert-participants-info")
	}
	video(rights.Regroup, "allow-regroup")
	video(rights.RequestAffiliatedGroups, "allow-request-affiliated-groups")
	video(rights.AffiliateOthers, "allow-request-to-affiliate-other-users")
	video(rights.RecommendAffiliation, "allow-recommend-to-affiliate-other-users")
	video(rights.AllowRevokeTransmit, "allow-revoke-transmit")
	video(rights.FunctionalAliasTakeover, "allow-takeover-functional-alias-other-user")
	video(rights.FunctionalAliasQuery, "allow-query-functional-alias-other-user")
	video(rights.FunctionalAliasBinding, "allow-functional-alias-binding-with-group")
	own(rights.AllowRemoteTransmit, "allow-remote-transmit")
	own(rights.AllowVideoPushToServer, "allow-video-push-to-server")
	own(rights.AllowVideoPullFromServer, "allow-video-pull-from-server")
	return out
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1: the MCVideo user profile document of a user: identity, private call targets with their
// KMS, groups, N2 limit, remote group selection, emergency recipients and granted rights.
func (svc *service) mcvideoProfileXML(user User) (mcvideoProfileXML, error) {
	rights, err := mcvideoRightsOf(user)
	if err != nil {
		return mcvideoProfileXML{}, err
	}
	doc := mcvideoProfileXML{XUIURI: user.MCVideoID, ProfileIndex: user.profileIndex(), Status: true,
		ProfileName: mcvideoProfileDocumentName(user.profileIndex()),
		Common: mcvideoCommon{Index: "0", UserID: profileEntry{URI: user.MCVideoID}, Organization: svc.cfg.organization(),
			GroupCall: mcvideoGroupCall{MaxCallsN6: 1, Emergency: mcvideoGroupInitiation{Entry: groupInitiationEntry("")},
				Imminent: mcvideoGroupInitiation{Entry: groupInitiationEntry("")}, Alert: profileAlert{Entry: groupInitiationEntry("")}}},
		Ruleset: rulesetOf(mcvideoProfileRights(rights), mcvideoProfileNS, mcvideoDirectActions)}
	if groupCall := rights.GroupCall; groupCall != nil {
		doc.Common.GroupCall.Emergency.Entry = groupInitiationEntry(groupCall.EmergencyGroup)
		doc.Common.GroupCall.Imminent.Entry = groupInitiationEntry(groupCall.ImminentGroup)
		doc.Common.GroupCall.Alert.Entry = groupInitiationEntry(groupCall.AlertGroup)
		// TS 24.484 clause 9.3.2.1 item 8 e) v): <Priority> (PriorityType, 0 to 255).
		if groupCall.Priority < 0 || groupCall.Priority > 255 {
			return mcvideoProfileXML{}, fmt.Errorf("MCVideo group call priority %d out of range", groupCall.Priority)
		}
		doc.Common.GroupCall.Priority = groupCall.Priority
		doc.Common.GroupCall.MaxCallsN6 = max(groupCall.MaxCalls, 1)
	}
	doc.Common.AnyExt = &locationURIExt{LocationURI: svc.locationDocumentURI(user.MCVideoID, user.profileIndex())}
	ext := &mcvideoProfileExtension{}
	on := &mcvideoOnNetwork{Index: "0", MaxAffiliationsN2: rights.MaxAffiliations, MaxVideoStreams: rights.MaxVideoStreams}
	if svc.cfg.AdminAccounts != nil {
		// Admin mode: MCX Admin, which writes the GMS's groups, names them (slice D4).
		for _, id := range user.MCVideoGroups {
			on.GroupInfo = append(on.GroupInfo, mcvideoGroupInfo{GroupID: profileEntry{URI: id},
				AnyExt: rights.AffiliationRules[id].mcvideoGroupInfoExt()})
		}
	} else {
		for _, group := range svc.cfg.Groups {
			if group.MCVideo != nil && slices.Contains(group.MCVideo.Members, user.MCVideoID) {
				on.GroupInfo = append(on.GroupInfo, mcvideoGroupInfo{GroupID: profileEntry{URI: group.ID},
					AnyExt: rights.AffiliationRules[group.ID].mcvideoGroupInfoExt()})
			}
		}
	}
	if len(rights.RemoteGroupSelection) > 0 {
		on.RemoteSelection = &profileEntryList{}
		for _, id := range rights.RemoteGroupSelection {
			on.RemoteSelection.Entries = append(on.RemoteSelection.Entries, profileEntry{URI: id})
		}
	}
	if private := rights.PrivateCall; private != nil {
		call := &mcvideoPrivateCall{}
		for _, target := range private.Targets {
			entry := mcvideoPrivateCallEntry{URI: profileEntry{URI: target}}
			entry.KMS.Entry = profileEntry{URI: svc.cfg.Endpoints.KMS}
			if kms, ok := private.TargetKMS[target]; ok {
				entry.KMS.Entry = profileEntry{URI: kms}
			}
			call.List.OnNetwork = append(call.List.OnNetwork, entry)
		}
		doc.Common.PrivateCall = call
		if len(private.IncomingFrom) > 0 {
			list := newPrivateCallList(private.IncomingFrom)
			on.AnyExt = &mcvideoOnNetworkExtXML{IncomingList: &list}
		}
		if private.Emergency {
			ext.EmergencyRecipients = recipients(private.EmergencyAny, private.EmergencyRecipients)
		}
		// TS 24.484 clause 9.3.2.1 item 9 f: the target of an emergency alert to a user (TS 24.281 clause
		// 6.2.8.3.1.3 2)): "LocallyDetermined", or "UsePreConfigured" with the configuration's single recipient.
		if private.Alert {
			if private.AlertAny {
				on.PrivateAlert = &profileAlert{Entry: profileEntry{EntryInfo: "LocallyDetermined"}}
			} else if len(private.AlertRecipients) == 1 {
				on.PrivateAlert = &profileAlert{Entry: profileEntry{EntryInfo: "UsePreConfigured", URI: private.AlertRecipients[0]}}
			}
		}
		ext.NotCallable = private.Callable != nil && !*private.Callable
	}
	// The functional aliases whose <mcvideo-user-list> names the user (TS 24.281 clause 20.2.2.2.3).
	if aliases := svc.cfg.functionalAliasList(user.MCVideoID, func(alias FunctionalAlias) []string { return alias.MCVideoUsers }); aliases != nil {
		if on.AnyExt == nil {
			on.AnyExt = &mcvideoOnNetworkExtXML{}
		}
		on.AnyExt.FunctionalAliasList = aliases
	}
	on.ImplicitAffiliations = newProfileEntryList(rights.ImplicitAffiliations)
	if len(on.GroupInfo) > 0 || on.MaxAffiliationsN2 > 0 || on.MaxVideoStreams > 0 || on.RemoteSelection != nil || on.AnyExt != nil ||
		on.PrivateAlert != nil || on.ImplicitAffiliations != nil {
		doc.OnNetwork = on
	}
	if ext.EmergencyRecipients != nil || ext.NotCallable {
		doc.Extension = ext
	}
	return doc, nil
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.8: mcvideoProfileDocumentName is the naming convention.
func mcvideoProfileDocumentName(index int) string {
	return "mcvideo-user-profile-" + strconv.Itoa(index) + ".xml"
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1: rights reads a profile document back into a record: the inverse of mcvideoProfileXML.
func (doc mcvideoProfileXML) rights() mcvideoRights {
	var rights mcvideoRights
	private := func() *PrivateCallPolicy {
		if rights.PrivateCall == nil {
			rights.PrivateCall = &PrivateCallPolicy{}
		}
		return rights.PrivateCall
	}
	adhoc := func() *AdhocCallPolicy {
		if rights.AdhocCall == nil {
			rights.AdhocCall = &AdhocCallPolicy{}
		}
		return rights.AdhocCall
	}
	group := func() *GroupCallPolicy {
		if rights.GroupCall == nil {
			rights.GroupCall = &GroupCallPolicy{}
		}
		return rights.GroupCall
	}
	setters := map[string]func(){
		"allow-private-call":                              func() { private().Allow = true },
		"allow-automatic-commencement":                    func() { private().AutomaticCommencement = true },
		"allow-manual-commencement":                       func() { private().ManualCommencement = true },
		"allow-force-auto-answer":                         func() { private().ForceAutoAnswer = true },
		"allow-private-call-to-any-user":                  func() { private().AnyTarget = true },
		"allow-emergency-private-call":                    func() { private().Emergency = true },
		"allow-cancel-private-emergency-call":             func() { private().EmergencyCancel = true },
		"allow-to-receive-private-call-from-any-user":     func() { private().IncomingAny = true },
		"allow-request-remote-initiated-ambient-viewing":  func() { private().AmbientRemote = true },
		"allow-request-locally-initiated-ambient-viewing": func() { private().AmbientLocal = true },
		"allow-adhoc-group-call":                          func() { adhoc().Allow = true },
		"allow-adhoc-group-call-participation":            func() { adhoc().Participation = true },
		"allow-emergency-group-call":                      func() { group().Emergency = true },
		"allow-cancel-group-emergency":                    func() { group().EmergencyCancel = true },
		"allow-imminent-peril-call":                       func() { group().Imminent = true },
		"allow-cancel-imminent-peril":                     func() { group().ImminentCancel = true },
		// One element each for group and private emergency alerts (TS 24.281 clause 6.3.3.1.12).
		"allow-activate-emergency-alert":                              func() { private().Alert, group().Alert = true, true },
		"allow-cancel-emergency-alert":                                func() { private().AlertCancel, group().AlertCancel = true, true },
		"allow-emergency-adhoc-group-call":                            func() { adhoc().Emergency = true },
		"allow-imminent-peril-adhoc-group-call":                       func() { adhoc().Imminent = true },
		"allow-to-modify-adhoc-group-call-participants-info":          func() { adhoc().Modify = true },
		"allow-activate-adhoc-group-emergency-alert":                  func() { adhoc().Alert = true },
		"allow-cancel-adhoc-group-emergency-alert":                    func() { adhoc().AlertCancel = true },
		"allow-to-recv-adhoc-group-emergency-alert-participants-info": func() { adhoc().AlertParticipants = true },
		"allow-regroup":                              func() { rights.Regroup = true },
		"allow-revoke-transmit":                      func() { rights.AllowRevokeTransmit = true },
		"allow-takeover-functional-alias-other-user": func() { rights.FunctionalAliasTakeover = true },
		"allow-functional-alias-binding-with-group":  func() { rights.FunctionalAliasBinding = true },
		"allow-query-functional-alias-other-user":    func() { rights.FunctionalAliasQuery = true },
		"allow-request-affiliated-groups":            func() { rights.RequestAffiliatedGroups = true },
		"allow-request-to-affiliate-other-users":     func() { rights.AffiliateOthers = true },
		"allow-recommend-to-affiliate-other-users":   func() { rights.RecommendAffiliation = true },
	}
	own := map[string]func(){
		"allow-remote-transmit":        func() { rights.AllowRemoteTransmit = true },
		"allow-video-push-to-server":   func() { rights.AllowVideoPushToServer = true },
		"allow-video-pull-from-server": func() { rights.AllowVideoPullFromServer = true },
	}
	for name := range doc.Ruleset.granted(mcvideoProfileNS, mcvideoProfileNS) {
		if set, ok := setters[name]; ok {
			set()
		}
	}
	for name := range doc.Ruleset.granted(profileExtensionNS, mcvideoProfileNS) {
		if set, ok := own[name]; ok {
			set()
		}
	}
	// TS 24.484 clause 9.3.2.7: "false" is "not authorised to participate in private calls". TS 24.281 gives an absent
	// element no meaning, and the documents generated here leave it out.
	if doc.Ruleset.denied(mcvideoProfileNS, "allow-private-call-participation") {
		no := false
		private().Callable = &no
	}
	// Protection is allowed by default: only "false" denies it.
	if doc.Ruleset.denied(mcvideoProfileNS, "allow-private-call-media-protection") {
		private().DenyMediaProtection = true
	}
	if limit := profileLimit(doc.Common.GroupCall.MaxCallsN6); limit > 0 {
		group().MaxCalls = limit
	}
	dedicated := func(entry profileEntry, set func(string)) {
		if entry.EntryInfo == "DedicatedGroup" && entry.URI != "" {
			set(entry.URI)
		}
	}
	dedicated(doc.Common.GroupCall.Emergency.Entry, func(id string) { group().EmergencyGroup = id })
	dedicated(doc.Common.GroupCall.Imminent.Entry, func(id string) { group().ImminentGroup = id })
	dedicated(doc.Common.GroupCall.Alert.Entry, func(id string) { group().AlertGroup = id })
	if doc.Common.GroupCall.Priority != 0 {
		group().Priority = doc.Common.GroupCall.Priority
	}
	if call := doc.Common.PrivateCall; call != nil {
		for _, entry := range call.List.OnNetwork {
			private().Targets = append(private().Targets, entry.URI.URI)
		}
		// The extension below takes precedence: the schema has one recipient.
		if emergency := call.Emergency; emergency != nil {
			if entry := emergency.Recipient.Entry; entry.EntryInfo == "LocallyDetermined" {
				private().EmergencyAny = true
			} else if entry.EntryInfo == "UsePreConfigured" && entry.URI != "" {
				private().EmergencyRecipients = []string{entry.URI}
			}
		}
	}
	if on := doc.OnNetwork; on != nil {
		rights.MaxAffiliations = profileLimit(on.MaxAffiliationsN2)
		rights.MaxVideoStreams = on.MaxVideoStreams
		rights.ImplicitAffiliations = nil
		if on.ImplicitAffiliations != nil {
			rights.ImplicitAffiliations = on.ImplicitAffiliations.uris()
		}
		if on.RemoteSelection != nil {
			for _, entry := range on.RemoteSelection.Entries {
				rights.RemoteGroupSelection = append(rights.RemoteGroupSelection, entry.URI)
			}
		}
		if on.AnyExt != nil && on.AnyExt.IncomingList != nil {
			private().IncomingFrom = on.AnyExt.IncomingList.uris()
		}
		// The alert's target only: the right itself is the ruleset's <allow-activate-emergency-alert>.
		if alert := on.PrivateAlert; alert != nil {
			if alert.Entry.EntryInfo == "LocallyDetermined" {
				private().AlertAny = true
			} else if alert.Entry.URI != "" {
				private().AlertRecipients = []string{alert.Entry.URI}
			}
		}
	}
	if ext := doc.Extension; ext != nil {
		if rc := ext.EmergencyRecipients; rc != nil {
			private().EmergencyAny = rc.EntryInfo == "LocallyDetermined"
			private().EmergencyRecipients = rc.URIs
		}
		if rc := ext.AlertRecipients; rc != nil {
			private().AlertAny = rc.EntryInfo == "LocallyDetermined"
			private().AlertRecipients = rc.URIs
		}
		if ext.NotCallable {
			no := false
			private().Callable = &no
		}
	}
	return rights
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.6: mcvideoProfileConstraints are the validation constraints
// that the schema does not express. xui is the XUI of the document URI, and name
// its document name.
func mcvideoProfileConstraints(raw []byte, xui, name string) error {
	root, err := parseXMLTree(raw)
	if err != nil {
		return xcapFail(409, "not-well-formed", err.Error())
	}
	if value, _ := root.attr("XUI-URI"); value != xui {
		return constraintFailure("Wrong User Profile URI")
	}
	index, _ := root.attr("user-profile-index")
	if name != "mcvideo-user-profile-"+index+".xml" {
		return constraintFailure("The user profile document name does not comply with the format: 'mcvideo-user-profile-<profile-index>.xml'")
	}
	var check func(node *xmlNode) error
	check = func(node *xmlNode) error {
		if node.Name.Space == mcvideoProfileNS {
			text := strings.TrimSpace(node.Text)
			switch node.Name.Local {
			case "RelativePresentationPriority":
				if value, err := strconv.Atoi(strings.TrimPrefix(text, "+")); err != nil || value < 0 || value > 255 {
					return constraintFailure("Priority value out of range")
				}
			case "User-Info-ID":
				if octets(text) != 6 {
					return constraintFailure("Invalid User Info ID")
				}
			}
		}
		for _, childNode := range node.Children {
			if err := check(childNode); err != nil {
				return err
			}
		}
		return nil
	}
	if err := check(root); err != nil {
		return err
	}
	return authorizationLimitConstraint(root)
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 6.3.3.3: mcvideoProfileDocument is the MCVideo user profile document of a user, by MCVideo
// ID, and its profile index.
func (svc *service) mcvideoProfileDocument(id string) ([]byte, int, int) {
	user, ok := svc.siteUser("mcvideo_id", id)
	if !ok {
		return nil, 0, http.StatusNotFound
	}
	generated, index, err := svc.generatedMCVideoProfile(user)
	if err != nil {
		return nil, 0, http.StatusInternalServerError
	}
	if svc.mcvideoProfileDeleted(user) {
		return nil, index, http.StatusNotFound
	}
	// TS 24.484 clause 6.3.4.3: the document an authorised CMC stored, while it is the latest change.
	if stored, updated := svc.uploadedMCVideoProfile(user, generated); updated {
		return stored, index, http.StatusOK
	}
	doc, err := svc.mcvideoProfileXML(user)
	if err != nil {
		return nil, 0, http.StatusInternalServerError
	}
	doc = doc.completed(user)
	doc.Preselected = svc.generatedPreselected(mcvideoProfileAUID, user)
	raw, err := xml.Marshal(doc)
	if err != nil {
		return nil, 0, http.StatusInternalServerError
	}
	return append([]byte(xml.Header), raw...), index, http.StatusOK
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.1A and clause 6.3.3.3: getMCVideoProfile: the MCVideo client reads its user profile at
// CMSXCAPROOTURI/org.3gpp.mcvideo.user-profile/users/sip:MCVIDEOID/mcvideo-user-profile-INDEX.xml.
func (svc *service) getMCVideoProfile(writer http.ResponseWriter, request *http.Request) {
	claims, ok := svc.authenticateBearer(writer, request)
	if !ok || !requireScope(writer, claims, scopeVideoConfig) {
		return
	}
	id := request.PathValue("mcvideoID")
	if id != claims.MCVideoID && !svc.configManager(claims.MCPTTID) {
		writeJSON(writer, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	raw, index, status := svc.mcvideoProfileDocument(id)
	if user, known := svc.siteUser("mcvideo_id", id); known {
		if further, ok := svc.furtherProfileNamed(mcvideoProfileAUID, user, request.PathValue("document")); ok {
			writeDocument(writer, request, further, mcvideoProfileMIME)
			return
		}
	}
	if status == http.StatusOK && request.PathValue("document") != mcvideoProfileDocumentName(index) {
		status = http.StatusNotFound
	}
	if status != http.StatusOK {
		writeJSON(writer, status, map[string]string{"error": http.StatusText(status)})
		return
	}
	writeDocument(writer, request, raw, mcvideoProfileMIME)
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.3 and clause 9.3.2.6: checkMCVideoProfileDocuments validates the MCVideo user profile
// documents the CMS generates from its configuration.
func (svc *service) checkMCVideoProfileDocuments() error {
	for _, user := range svc.cfg.Users {
		if user.MCVideoID == "" {
			continue
		}
		doc, err := svc.mcvideoProfileXML(user)
		var raw []byte
		if err == nil {
			raw, err = xml.Marshal(doc.completed(user))
		}
		if err == nil {
			err = schemaError(mcvideoProfileSchema.validate(raw))
		}
		if err == nil {
			err = mcvideoProfileConstraints(raw, user.MCVideoID, mcvideoProfileDocumentName(user.profileIndex()))
		}
		if err != nil {
			return fmt.Errorf("MCVideo user profile document of %s: %w", user.MCVideoID, err)
		}
	}
	return nil
}
