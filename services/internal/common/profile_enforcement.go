//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCPTT user profile document an authorised CMC has uploaded (TS 24.484 clause 6.3.4.3) is the user's profile:
// the CMS serves it, and the MC service servers apply the rights it grants. This file reads such a document back
// into the user record the servers enforce.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), RFC 4745.
package common

import (
	"encoding/json"
	"encoding/xml"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.1: applyProfile returns the user with the parts the MCPTT user profile document governs
// replaced by what doc says: the private call, ad hoc and group call rights and lists, the emergency entries, the
// groups (<MCPTTGroupInfo>), <MaxAffiliationsN2>, the functional alias rights and the MCData rights of the ruleset.
// An element absent from the document grants nothing (TS 24.379: absent or "false" is not authorised); so are the call
// forwarding settings (TS 24.484 clause 8.3.2.7). The parts the document has no element for (the MCVideo and location
// records) stay as configured.
func applyProfile(user User, doc profileXML) User {
	rights := doc.grantedRights(profileNS)
	own := doc.Ruleset.granted(profileExtensionNS, profileNS)
	data := doc.grantedRights(mcdataProfileNS)

	private := &PrivateCallPolicy{}
	private.Allow = rights["allow-private-call"]
	private.AutomaticCommencement = rights["allow-automatic-commencement"]
	private.ManualCommencement = rights["allow-manual-commencement"]
	private.ForceAutoAnswer = rights["allow-force-auto-answer"]
	private.FirstToAnswer = rights["allow-request-first-to-answer-call"]
	private.AnyTarget = rights["allow-private-call-to-any-user"]
	private.Emergency = rights["allow-emergency-private-call"]
	private.EmergencyCancel = rights["allow-cancel-private-emergency-call"]
	private.Callback = rights["allow-request-private-call-call-back"]
	private.CallbackCancel = rights["allow-cancel-private-call-call-back"]
	private.RemoteInit = rights["allow-request-remote-init-private-call"]
	private.Transfer = rights["allow-call-transfer"]
	private.TransferAny = rights["allow-call-transfer-to-any-user"]
	private.ForwardManual = rights["allow-call-forward-manual-input"]
	private.AllowForwarding = rights["allow-call-forwarding"]
	private.IncomingAny = rights["allow-to-receive-private-call-from-any-user"]
	private.AmbientRemote = rights["allow-request-remote-initiated-ambient-listening"]
	private.AmbientLocal = rights["allow-request-locally-initiated-ambient-listening"]
	private.OverrideTransmission = rights["allow-override-of-transmission"]
	// TS 24.484 tables 8.3.2.7-22 and 8.3.2.7-23: protection is allowed by default, so only "false" denies it.
	private.DenyMediaProtection = doc.Ruleset.denied(profileNS, "allow-private-call-media-protection")
	private.DenyFloorProtection = doc.Ruleset.denied(profileNS, "allow-private-call-floor-control-protection")
	callable := rights["allow-private-call-participation"]
	private.Callable = &callable
	if call := doc.Common.PrivateCall; call != nil {
		private.Targets = call.List.uris()
		// TS 24.484 clause 8.3.2.7 (<PrivateCallKMSURI>; TS 24.379 clause 6.2.8.3.9 1)).
		private.TargetKMS = call.List.targetKMS()
		if emergency := call.Emergency; emergency != nil {
			entry := emergency.Recipient.Entry
			private.EmergencyAny = entry.EntryInfo == "LocallyDetermined"
			if entry.EntryInfo == "UsePreConfigured" && entry.URI != "" {
				private.EmergencyRecipients = []string{entry.URI}
			}
		}
	}
	// One <allow-activate-emergency-alert> and <allow-cancel-emergency-alert> for private and group alerts
	// (TS 24.379 clauses 6.3.3.1.13.1 and 6.3.3.1.13.3).
	private.Alert = rights["allow-activate-emergency-alert"]
	private.AlertCancel = rights["allow-cancel-emergency-alert"]
	if on := doc.OnNetwork; on != nil {
		if on.AnyExt != nil {
			private.IncomingFrom = on.AnyExt.IncomingList.uris()
			on.AnyExt.forwarding(private)
			private.TransferTargets = on.AnyExt.TransferTargets.uris()
			private.TransferAliasTargets = on.AnyExt.TransferAliasTargets.uris()
		}
		if alert := on.EmergencyAlert; alert != nil && alert.Entry.EntryInfo == "LocallyDetermined" {
			private.AlertAny = true
		} else if alert != nil && alert.Entry.URI != "" {
			private.AlertRecipients = []string{alert.Entry.URI}
		}
	}
	// This implementation's extension: several recipients, where the schema has one.
	if ext := doc.Extension; ext != nil {
		if rc := ext.EmergencyRecipients; rc != nil {
			private.EmergencyAny = rc.EntryInfo == "LocallyDetermined"
			private.EmergencyRecipients = slices.Clone(rc.URIs)
		}
		if rc := ext.AlertRecipients; rc != nil {
			private.AlertAny = rc.EntryInfo == "LocallyDetermined"
			private.AlertRecipients = slices.Clone(rc.URIs)
		}
	}
	user.PrivateCall = private

	user.AdhocCall = &AdhocCallPolicy{Allow: rights["allow-adhoc-group-call"],
		Participation: rights["allow-adhoc-group-call-participation"], Emergency: rights["allow-emergency-adhoc-group-call"],
		Imminent: rights["allow-imminent-peril-adhoc-group-call"], Modify: rights["allow-to-modify-adhoc-group-call-participants-info"],
		Alert: rights["allow-activate-adhoc-group-emergency-alert"], AlertCancel: rights["allow-cancel-adhoc-group-emergency-alert"],
		AlertParticipants: rights["allow-to-recv-adhoc-group-emergency-alert-participants-info"]}

	dedicated := func(entry profileEntry) string {
		if entry.EntryInfo == "DedicatedGroup" {
			return entry.URI
		}
		return ""
	}
	groupCall := doc.Common.GroupCall
	user.GroupCall = &GroupCallPolicy{MaxCalls: profileLimit(groupCall.MaxCallsN6), RemoteInit: rights["allow-request-remote-init-group-call"],
		Emergency: rights["allow-emergency-group-call"], EmergencyGroup: dedicated(groupCall.Emergency.Entry),
		EmergencyCancel: rights["allow-cancel-group-emergency"],
		Imminent:        rights["allow-imminent-peril-call"], ImminentGroup: dedicated(groupCall.Imminent.Entry),
		ImminentCancel: rights["allow-cancel-imminent-peril"],
		Alert:          rights["allow-activate-emergency-alert"], AlertGroup: dedicated(groupCall.Alert.Entry),
		AlertCancel:          rights["allow-cancel-emergency-alert"],
		NonAcknowledgedUsers: rights["allow-to-receive-non-acknowledged-users-information"]}

	user.FunctionalAliasTakeover = rights["allow-takeover-functional-alias-other-user"]
	user.FunctionalAliasQuery = rights["allow-query-functional-alias-other-user"]
	user.FunctionalAliasBinding = rights["allow-functional-alias-binding-with-group"]
	user.LocationWhenTalking = rights["allow-location-info-when-talking"]
	user.TriggerRemoteFloorRequest = rights["allow-trigger-remote-floor-request"]
	user.RequestAffiliatedGroups = rights["allow-request-affiliated-groups"]
	user.AffiliateOthers = rights["allow-request-to-affiliate-other-users"]
	user.RecommendAffiliation = rights["allow-recommend-to-affiliate-other-users"]
	user.AliasManagement = rights["allow-create-delete-user-alias"]
	user.Groups, user.MaxAffiliations, user.RemoteGroupSelection, user.ImplicitAffiliations = nil, 0, nil, nil
	if on := doc.OnNetwork; on != nil {
		user.MaxAffiliations = profileLimit(on.MaxAffiliationsN2)
		if on.ImplicitAffiliations != nil {
			for _, entry := range on.ImplicitAffiliations.Entries {
				user.ImplicitAffiliations = append(user.ImplicitAffiliations, entry.URI)
			}
		}
		if on.AnyExt != nil && on.AnyExt.RemoteSelection != nil {
			for _, entry := range on.AnyExt.RemoteSelection.Entries {
				user.RemoteGroupSelection = append(user.RemoteGroupSelection, entry.URI)
			}
		}
		if on.GroupInfo != nil {
			for _, entry := range on.GroupInfo.Entries {
				user.Groups = append(user.Groups, entry.URI)
			}
		}
	}

	// The MCData rights the profile carries in its ruleset (TS 24.484 clause 10.3.2.1 item 11 b); the MCData lists
	// and limits are not in this document and stay as configured.
	if user.MCDataID != "" {
		policy := MCDataPolicy{}
		if user.MCData != nil {
			policy = *user.MCData
		}
		policy.TransmitData = data["allow-transmit-data"]
		policy.IncomingAny = data["allow-one-to-one-communication-from-any-user"]
		policy.Adhoc = data["allow-adhoc-group-data-comn"]
		policy.AdhocParticipation = data["allow-adhoc-group-data-comn-participation"]
		policy.FunctionalAliasTakeover = data["allow-takeover-functional-alias-other-user"]
		policy.FunctionalAliasQuery = data["allow-query-functional-alias-other-user"]
		policy.EmergencyAlert = data["allow-activate-emergency-alert"]
		policy.AlertCancel = data["allow-cancel-emergency-alert"]
		policy.AlertCancelAnyUser = data["allow-cancel-emergency-alert-any-user"]
		policy.EmergencyGroup = data["allow-emergency-group-call"]
		policy.ImminentPeril = data["allow-imminent-peril-call"]
		policy.ImminentPerilCancel = data["allow-cancel-imminent-peril"]
		policy.RequestAffiliatedGroups = data["allow-request-affiliated-groups"]
		policy.AffiliateOthers = data["allow-request-to-affiliate-other-users"]
		policy.EmergencyGroupCancel = own["allow-cancel-group-emergency"]
		user.MCData = &policy
	}
	return user
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 6.3.4.3: uploadedProfile is the MCPTT user profile document an authorised CMC stored for the
// user, while it is the latest change of the user's profile: a change of the user's configuration made afterwards
// (MCX Admin, the configuration file) updates the profile again, and the stored document is then dropped.
func (svc *service) uploadedProfile(user User) ([]byte, bool) {
	generated, err := xml.Marshal(svc.servedProfileXML(user))
	if err != nil {
		return nil, false
	}
	current := documentETag(append([]byte(xml.Header), generated...))
	svc.mu.Lock()
	defer svc.mu.Unlock()
	stored, ok := svc.profileDocs[user.MCPTTID]
	if !ok {
		return nil, false
	}
	if base, known := svc.profileBases[user.MCPTTID]; known && base != current {
		delete(svc.profileDocs, user.MCPTTID)
		delete(svc.profileBases, user.MCPTTID)
		if err := svc.saveProfileDocumentsLocked(); err != nil {
			svc.logEvent("user_profile_save_failed", map[string]any{"user_id": user.MCPTTID, "error": err.Error()})
		}
		svc.logEvent("user_profile_superseded", map[string]any{"user_id": user.MCPTTID})
		return nil, false
	}
	return stored, true
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.4.3 and 6.3.5.3: effectiveUser is the user as the servers enforce it: with the rights of the
// MCPTT, MCVideo and MCData user profile documents and of the location document an administrator stored, and without
// those of a deleted document. The MCData document comes last: it decides the MCData rights, which the MCPTT one
// carries too. Of several profiles of a service it is the active one (activeProfile) with no index selected.
func (svc *service) effectiveUser(user User) User { return svc.effectiveUserWith(user, nil) }

// ------------------------------------------------------------------------------
// TS 24.379 clause 7.3.3 steps 11 and 12 (TS 24.281, TS 24.282 likewise): effectiveUserWith is effectiveUser with the
// profile index the client selected, by the AUID of the service's user profiles. A further MCPTT profile decides the
// MCPTT rights only: the MCData ones are those of the MCData profiles, or as without it.
func (svc *service) effectiveUserWith(user User, selected map[string]*int) User {
	configured := user
	if svc.mcpttProfileDeleted(configured) {
		user = applyProfile(user, profileXML{})
		user.Regroup, user.MCData = false, configured.MCData
	} else if raw, ok := svc.uploadedProfile(configured); ok {
		var doc profileXML
		if err := xml.Unmarshal(raw, &doc); err != nil {
			svc.logEvent("user_profile_unreadable", map[string]any{"user_id": user.MCPTTID, "error": err.Error()})
		} else {
			user = applyProfile(user, doc)
		}
	}
	if raw, _ := svc.activeProfile(mcpttProfileAUID, configured, selected[mcpttProfileAUID]); raw != nil {
		var doc profileXML
		if err := xml.Unmarshal(raw, &doc); err != nil { // checked when it was stored
			svc.logEvent("user_profile_unreadable", map[string]any{"user_id": user.MCPTTID, "error": err.Error()})
			doc = profileXML{}
		}
		data := user.MCData
		user = applyProfile(configured, doc)
		user.MCData = data
	}
	if raw, _ := svc.activeProfile(mcvideoProfileAUID, configured, selected[mcvideoProfileAUID]); raw != nil {
		var doc mcvideoProfileXML
		err := xml.Unmarshal(raw, &doc)
		record := map[string]any{"private_call": map[string]any{"callable": false}}
		if err == nil {
			var applied map[string]any
			if applied, err = applyMCVideoProfile(configured.MCVideo, doc, svc.cfg.Endpoints.KMS); err == nil {
				record = applied
			}
		}
		if err != nil {
			svc.logEvent("mcvideo_user_profile_unreadable", map[string]any{"user_id": user.MCVideoID, "error": err.Error()})
		}
		user.MCVideo = record
	} else if svc.mcvideoProfileDeleted(configured) {
		user.MCVideo = map[string]any{"private_call": map[string]any{"callable": false}}
		if location, ok := configured.MCVideo["location"]; ok { // the location document's rights, not the profile's
			user.MCVideo["location"] = location
		}
	} else if doc, ok := svc.storedMCVideoProfile(configured); ok {
		if record, err := applyMCVideoProfile(configured.MCVideo, doc, svc.cfg.Endpoints.KMS); err != nil {
			svc.logEvent("mcvideo_user_profile_unreadable", map[string]any{"user_id": user.MCVideoID, "error": err.Error()})
		} else {
			user.MCVideo = record
		}
	}
	if record, ok := svc.activeMCDataProfile(configured, selected[mcdataProfileAUID]); ok {
		var doc mcdataProfileXML
		if record.Deleted || xml.Unmarshal(record.XML, &doc) != nil { // checked when it was stored
			user.MCData = &MCDataPolicy{}
		} else {
			user.MCData = applyMCDataProfile(configured.MCData, doc, svc.cfg.Endpoints.KMS)
			if limit := profileLimit(doc.OnNetwork.MaxAffiliationsN2); limit != user.MaxAffiliations {
				user.MCData.MaxAffiliations = &limit
			}
		}
	}
	if record, ok := svc.storedLocationDocument(configured); ok {
		user.Location = locationPolicyOf(configured.Location, record.XML)
		// The MCVideo server has the location rights in its own record; the document is valid for each of the user's IDs.
		if user.MCVideoID != "" {
			var video *LocationPolicy
			raw, err := json.Marshal(configured.MCVideo["location"])
			if err == nil {
				err = json.Unmarshal(raw, &video)
			}
			if err != nil {
				video = nil
			}
			user.MCVideo = maps.Clone(user.MCVideo)
			if user.MCVideo == nil {
				user.MCVideo = map[string]any{}
			}
			user.MCVideo["location"] = locationPolicyOf(video, record.XML)
		}
	} else if user.Location != nil && len(user.Location.ShareWith) == 0 {
		policy := *user.Location
		policy.ShareWith = nil
		user.Location = &policy
	}
	return user
}

// ------------------------------------------------------------------------------
// Helper: the record of the user's active MCData user profile, when it is not the one of the configuration.
func (svc *service) activeMCDataProfile(user User, selected *int) (storedCMSDocument, bool) {
	if raw, _ := svc.activeProfile(mcdataProfileAUID, user, selected); raw != nil {
		return storedCMSDocument{XML: raw}, true
	}
	return svc.storedMCDataProfile(user)
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.3.2.1 item 11 b: mcdataRegroup is the user's <allow-regroup> for MCData: of the MCData user
// profile document an administrator stored or deleted, else as configured (one setting for the services).
func (svc *service) mcdataRegroup(user User, selected *int) bool {
	record, ok := svc.activeMCDataProfile(user, selected)
	if !ok {
		return user.Regroup
	}
	var doc mcdataProfileXML
	return !record.Deleted && xml.Unmarshal(record.XML, &doc) == nil && doc.Ruleset.granted(mcdataProfileNS, mcdataProfileNS)["allow-regroup"]
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.3.2.1: applyMCDataProfile returns the MCData record with what the MCData user profile document
// says, the inverse of mcdataProfileXML; kms is the system's. An element absent from the document grants nothing. These
// parts of the record have no element in the document, or are applied by the client alone, and stay as configured:
// <allow-cancel-group-emergency>, the right to release any user's communication (it is in the <FileDistribution> of the
// other users' documents), the affiliation rules and the groups of an emergency or imminent peril communication.
// Where the schema has one entry and the record a list, the document generated shows the list's first entry or
// "LocallyDetermined": read back unchanged, it keeps the list.
func applyMCDataProfile(configured *MCDataPolicy, doc mcdataProfileXML, kms string) *MCDataPolicy {
	policy := MCDataPolicy{}
	if configured != nil {
		policy = *configured
	}
	rights := doc.Ruleset.granted(mcdataProfileNS, mcdataProfileNS)
	policy.TransmitData = rights["allow-transmit-data"]
	policy.EmergencyAlert = rights["allow-activate-emergency-alert"]
	policy.AlertCancel = rights["allow-cancel-emergency-alert"]
	policy.AlertCancelAnyUser = rights["allow-cancel-emergency-alert-any-user"]
	policy.StoreComms = rights["allow-store-comms-in-msgstore"]
	policy.StorePrivateComms = rights["allow-store-private-comms-in-msgstore"]
	policy.FunctionalAliasTakeover = rights["allow-takeover-functional-alias-other-user"]
	policy.FunctionalAliasQuery = rights["allow-query-functional-alias-other-user"]
	policy.FunctionalAliasBinding = rights["allow-functional-alias-binding-with-group"]
	policy.IncomingAny = rights["allow-one-to-one-communication-from-any-user"]
	policy.EmergencyGroup = rights["allow-emergency-group-call"]
	policy.ImminentPeril = rights["allow-imminent-peril-call"]
	policy.ImminentPerilCancel = rights["allow-cancel-imminent-peril"]
	policy.EmergencyPrivate = rights["allow-emergency-private-call"]
	policy.EmergencyPrivateCancel = rights["allow-cancel-private-emergency-call"]
	policy.Adhoc = rights["allow-adhoc-group-data-comn"]
	policy.AdhocParticipation = rights["allow-adhoc-group-data-comn-participation"]
	policy.RequestAffiliatedGroups = rights["allow-request-affiliated-groups"]
	policy.AffiliateOthers = rights["allow-request-to-affiliate-other-users"]
	policy.RecommendAffiliation = rights["allow-recommend-to-affiliate-other-users"]
	policy.AdhocAlert = rights["allow-activate-adhoc-group-emergency-alert"]
	policy.AdhocAlertCancel = rights["allow-cancel-adhoc-group-emergency-alert"]
	policy.AdhocAlertParticipants = rights["allow-to-recv-adhoc-group-emergency-alert-participants-info"]

	policy.Organization = doc.Common.Organization
	policy.MaxData1To1 = 0 // no limit
	if limit := doc.Common.TxRx.MaxData1To1; limit < mcdataNoDataLimit {
		policy.MaxData1To1 = int(limit)
	}
	policy.MaxTime1To1Ms = 0 // no limit
	if limit := strings.TrimSpace(doc.Common.TxRx.MaxTime1To1); limit != mcdataMaxTime1To1 {
		if ms, err := acknowledgementMs(limit); err == nil {
			policy.MaxTime1To1Ms = int(ms)
		}
	}
	if alert := doc.Common.GroupAlert.Entry; alert.EntryInfo != "DedicatedGroup" {
		policy.AlertGroups = nil
	} else if len(policy.AlertGroups) == 0 || policy.AlertGroups[0] != alert.URI {
		policy.AlertGroups = []string{alert.URI}
	}

	if alert := doc.OnNetwork.OneToOneAlert.Entry; alert.EntryInfo == "UsePreConfigured" && alert.URI != "" {
		policy.PrivateAlertRecipients = []string{alert.URI}
	} else if len(policy.PrivateAlertRecipients) < 2 {
		policy.PrivateAlertRecipients = nil
	}

	policy.Targets, policy.TargetKMS, policy.IncomingFrom = nil, nil, nil
	recipients, any := policy.EmergencyPrivateRecipients, policy.EmergencyPrivateAny
	policy.EmergencyPrivateRecipients, policy.EmergencyPrivateAny = nil, false
	if list := doc.Common.OneToOne; list != nil {
		for _, entry := range list.Entries {
			policy.Targets = append(policy.Targets, entry.ID.URI)
			if entry.KMS.URI != kms {
				if policy.TargetKMS == nil {
					policy.TargetKMS = map[string]string{}
				}
				policy.TargetKMS[entry.ID.URI] = entry.KMS.URI
			}
		}
		if list.AnyExt != nil {
			switch info, uri := mcdataPrivateRecipient(list.AnyExt.EmergencyCall); {
			case info == "LocallyDetermined" && !any && len(recipients) > 1:
				policy.EmergencyPrivateRecipients = recipients
			case info == "LocallyDetermined":
				policy.EmergencyPrivateAny = true
			case info == "UsePreConfigured" && uri != "":
				policy.EmergencyPrivateRecipients = []string{uri}
			}
		}
	}
	if list := doc.OnNetwork.AnyExt.IncomingList; list != nil {
		for _, entry := range list.Entries {
			policy.IncomingFrom = append(policy.IncomingFrom, entry.ID.URI)
		}
	}
	policy.MaxAffiliations = nil // the user's own limit, unless the document has another (the caller)
	policy.ImplicitAffiliations, policy.StoreGroupComms = nil, nil
	if list := doc.OnNetwork.ImplicitAffiliations; list != nil {
		for _, entry := range list.Entries {
			policy.ImplicitAffiliations = append(policy.ImplicitAffiliations, entry.URI)
		}
	}
	for _, group := range doc.OnNetwork.GroupInfo {
		if group.AnyExt != nil && group.AnyExt.Store {
			policy.StoreGroupComms = append(policy.StoreGroupComms, group.GroupID.URI)
		}
	}
	return &policy
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 6.3.4.3: storedMCVideoProfile is the MCVideo user profile document an administrator stored for the
// user, while it is the latest change of the profile.
func (svc *service) storedMCVideoProfile(user User) (doc mcvideoProfileXML, ok bool) {
	svc.mu.Lock()
	_, stored := svc.mcvideoProfileDocs[user.MCVideoID]
	svc.mu.Unlock()
	if !stored || user.MCVideoID == "" {
		return doc, false
	}
	generated, _, err := svc.generatedMCVideoProfile(user)
	if err != nil {
		return doc, false // the configured profile's error, reported at the start
	}
	raw, ok := svc.uploadedMCVideoProfile(user, generated)
	if !ok {
		return doc, false
	}
	if err := xml.Unmarshal(raw, &doc); err != nil { // checked when it was stored
		svc.logEvent("mcvideo_user_profile_unreadable", map[string]any{"user_id": user.MCVideoID, "error": err.Error()})
		return mcvideoProfileXML{}, true
	}
	return doc, true
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1: applyMCVideoProfile returns the "mcvideo" record with what the MCVideo user profile
// document says; kms is the system's. An element absent from the document grants nothing. The parts of the record the
// document of this system has no element for stay as configured: the affiliation rules (applied by the client), the
// call types MCVideo does not have, the location rights (effectiveUser) and any other setting.
func applyMCVideoProfile(configured map[string]any, doc mcvideoProfileXML, kms string) (map[string]any, error) {
	before, err := mcvideoRightsOf(User{MCVideo: configured})
	if err != nil {
		return nil, err
	}
	rights := doc.rights()
	rights.AffiliationRules = before.AffiliationRules
	if old := before.PrivateCall; old != nil {
		if rights.PrivateCall == nil {
			rights.PrivateCall = &PrivateCallPolicy{}
		}
		call := rights.PrivateCall
		call.FirstToAnswer, call.Callback, call.CallbackCancel = old.FirstToAnswer, old.Callback, old.CallbackCancel
		call.RemoteInit, call.Transfer, call.ForwardManual = old.RemoteInit, old.Transfer, old.ForwardManual
		call.TransferAny, call.TransferTargets, call.TransferAliasTargets = old.TransferAny, old.TransferTargets, old.TransferAliasTargets
		call.AllowForwarding, call.ForwardingOn, call.ForwardingCondition = old.AllowForwarding, old.ForwardingOn, old.ForwardingCondition
		call.ForwardingTarget, call.ForwardToFunctionalAlias = old.ForwardingTarget, old.ForwardToFunctionalAlias
		call.NoAnswerTimeout = old.NoAnswerTimeout
	}
	if old := before.GroupCall; old != nil && (old.RemoteInit || old.NonAcknowledgedUsers) {
		if rights.GroupCall == nil {
			rights.GroupCall = &GroupCallPolicy{}
		}
		rights.GroupCall.RemoteInit, rights.GroupCall.NonAcknowledgedUsers = old.RemoteInit, old.NonAcknowledgedUsers
	}
	if list := doc.Common.PrivateCall; list != nil {
		for _, entry := range list.List.OnNetwork {
			if target := entry.KMS.Entry.URI; target != "" && target != kms {
				if rights.PrivateCall.TargetKMS == nil {
					rights.PrivateCall.TargetKMS = map[string]string{}
				}
				rights.PrivateCall.TargetKMS[entry.URI.URI] = target
			}
		}
	}
	record := maps.Clone(configured)
	if record == nil {
		record = map[string]any{}
	}
	governed := reflect.TypeFor[mcvideoRights]()
	for i := range governed.NumField() {
		key, _, _ := strings.Cut(governed.Field(i).Tag.Get("json"), ",")
		delete(record, key)
	}
	raw, err := json.Marshal(rights)
	if err == nil {
		err = json.Unmarshal(raw, &record)
	}
	return record, err
}

// ------------------------------------------------------------------------------
// Helper: the "entry-info" and the <uri-entry> of the <MCDataPrivateRecipient> of an <EmergencyCall>.
func mcdataPrivateRecipient(call profileElement) (info, uri string) {
	for _, recipient := range call.Children {
		if recipient.XMLName.Local != "MCDataPrivateRecipient" {
			continue
		}
		for _, entry := range recipient.Children {
			if entry.XMLName.Local != "entry" {
				continue
			}
			for _, attr := range entry.Attrs {
				if attr.Name.Local == "entry-info" {
					info = attr.Value
				}
			}
			for _, item := range entry.Children {
				if item.XMLName.Local == "uri-entry" {
					uri = strings.TrimSpace(item.Text)
				}
			}
		}
	}
	return info, uri
}
