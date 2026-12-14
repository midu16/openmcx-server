//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Several user profiles per MC service user (TS 24.484 clauses 8.3, 9.3 and 10.3: the documents
// <service>-user-profile-<profile-index>.xml in the user's directory).
//
// The configuration gives each user one profile of each MC service, at its own profile index. Every other one is a
// document an authorised configuration management client stores at another index and deletes again; it has no part in
// the configuration, so no change of the configuration supersedes it. At most one document of a user and service has the
// <Pre-selected-indication> element; the configured profile has it while there are others and none of them has it.
//
// The active profile is the one the MC client selected (the <selected-user-profile-index> of its service settings,
// TS 24.379 clause 7.3.3 steps 11 and 12, TS 24.281 and TS 24.282 likewise), which the MC service server names when it
// asks for the user, else the pre-selected one.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19).
package common

import (
	"cmp"
	"encoding/xml"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// ------------------------------------------------------------------------------
// profileUsage is what the user profile documents of an MC service have of their own.
type profileUsage struct {
	prefix, mime string
	schema       *documentSchema
	constraints  func(raw []byte, xui, name string) error
	id           func(user User) string
}

// ------------------------------------------------------------------------------
// Helper: the usage of an application usage that has user profile documents.
func profileUsageOf(auid string) (profileUsage, bool) {
	switch auid {
	case mcpttProfileAUID:
		return profileUsage{"mcptt-user-profile-", userProfileMIME, userProfileSchema, profileConstraints,
			func(user User) string { return user.MCPTTID }}, true
	case mcvideoProfileAUID:
		return profileUsage{"mcvideo-user-profile-", mcvideoProfileMIME, mcvideoProfileSchema, mcvideoProfileConstraints,
			func(user User) string { return user.MCVideoID }}, true
	case mcdataProfileAUID:
		return profileUsage{"mcdata-user-profile-", mcdataProfileMIME, mcdataProfileSchema, mcdataProfileConstraints,
			func(user User) string { return user.MCDataID }}, true
	}
	return profileUsage{}, false
}

// ------------------------------------------------------------------------------
// Helper: the profile index of a document name, an xs:unsignedByte written without leading zeros.
func (usage profileUsage) index(name string) (int, bool) {
	text, ok := strings.CutPrefix(name, usage.prefix)
	if !ok {
		return 0, false
	}
	if text, ok = strings.CutSuffix(text, ".xml"); !ok {
		return 0, false
	}
	index, err := strconv.Atoi(text)
	return index, err == nil && index >= 0 && index <= 255 && strconv.Itoa(index) == text
}

// ------------------------------------------------------------------------------
// furtherProfile is a user profile document stored at another index than the configured one.
type furtherProfile struct {
	index int
	name  string
	raw   []byte
}

// ------------------------------------------------------------------------------
// Helper: the further profile documents of a user, by index.
func (svc *service) furtherProfiles(auid string, user User) []furtherProfile {
	usage, ok := profileUsageOf(auid)
	if !ok || usage.id(user) == "" {
		return nil
	}
	prefix := cmsDocumentKey(auid, usage.id(user), "")
	var found []furtherProfile
	svc.mu.Lock()
	defer svc.mu.Unlock()
	for key, record := range svc.cmsDocs {
		name, ok := strings.CutPrefix(key, prefix)
		if !ok {
			continue
		}
		if index, ok := usage.index(name); ok && index != user.profileIndex() && !record.Deleted {
			found = append(found, furtherProfile{index, name, record.XML})
		}
	}
	slices.SortFunc(found, func(a, b furtherProfile) int { return cmp.Compare(a.index, b.index) })
	return found
}

// ------------------------------------------------------------------------------
// Helper: the further profile document of a user with this name.
func (svc *service) furtherProfileNamed(auid string, user User, name string) ([]byte, bool) {
	for _, profile := range svc.furtherProfiles(auid, user) {
		if profile.name == name {
			return profile.raw, true
		}
	}
	return nil, false
}

// ------------------------------------------------------------------------------
// Helper: the document an administrator stored in place of the user's configured profile (nil: none), and whether the
// configured profile is deleted.
func (svc *service) storedConfiguredProfile(auid string, user User) (raw []byte, deleted bool) {
	switch auid {
	case mcpttProfileAUID:
		if svc.mcpttProfileDeleted(user) {
			return nil, true
		}
		raw, _ = svc.uploadedProfile(user)
	case mcvideoProfileAUID:
		if svc.mcvideoProfileDeleted(user) {
			return nil, true
		}
		if generated, _, err := svc.generatedMCVideoProfile(user); err == nil {
			raw, _ = svc.uploadedMCVideoProfile(user, generated)
		}
	case mcdataProfileAUID:
		if record, ok := svc.storedMCDataProfile(user); ok {
			return record.XML, record.Deleted
		}
	}
	return raw, false
}

// ------------------------------------------------------------------------------
// Helper: whether a user profile document has the <Pre-selected-indication> element, and its <ProfileName>.
func preselectedProfile(raw []byte) (selected bool, profileName string) {
	root, err := parseXMLTree(raw)
	if err != nil {
		return false, ""
	}
	for _, child := range root.Children {
		if child.Name.Space != root.Name.Space {
			continue
		}
		switch child.Name.Local {
		case "Pre-selected-indication":
			selected = true
		case "ProfileName":
			profileName = strings.TrimSpace(child.Text)
		}
	}
	return selected, profileName
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.6 (9.3.2.6, 10.3.2.6): "If more than one MCPTT user profile document is specified for the
// MCPTT user [...] then only one [...] shall contain the <Pre-selected-indication> element": whether the document
// generated from the configuration is that one: there are others, and none of them has it.
func (svc *service) generatedPreselected(auid string, user User) *struct{} {
	further := svc.furtherProfiles(auid, user)
	for _, profile := range further {
		if selected, _ := preselectedProfile(profile.raw); selected {
			return nil
		}
	}
	if len(further) == 0 {
		return nil
	}
	return &struct{}{}
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.6 (9.3.2.6, 10.3.2.6): a document with the <Pre-selected-indication> element is refused while
// another one of the user's profiles has it; the phrase names that profile.
func (svc *service) preselectedConstraint(auid string, user User, name string, raw []byte) error {
	usage, ok := profileUsageOf(auid)
	if selected, _ := preselectedProfile(raw); !ok || !selected {
		return nil
	}
	taken := func(other string) error {
		return constraintFailure("Pre-selected User Profile Indication already exists in: " + other)
	}
	for _, profile := range svc.furtherProfiles(auid, user) {
		if selected, profileName := preselectedProfile(profile.raw); selected && profile.name != name {
			return taken(cmp.Or(profileName, profile.name))
		}
	}
	configured := usage.prefix + strconv.Itoa(user.profileIndex()) + ".xml"
	if name == configured {
		return nil
	}
	stored, deleted := svc.storedConfiguredProfile(auid, user)
	if deleted {
		return nil
	}
	if stored == nil {
		if svc.generatedPreselected(auid, user) != nil {
			return taken(configured)
		}
		return nil
	}
	if selected, profileName := preselectedProfile(stored); selected {
		return taken(cmp.Or(profileName, configured))
	}
	return nil
}

// ------------------------------------------------------------------------------
// TS 24.379 clause 7.3.3 steps 11 and 12 (TS 24.281 clause 7.3.3, TS 24.282 clause 7.3.3 steps 10 and 11): the active
// profile of a user: the one at the selected index (nil: the client selected none), else the pre-selected one, which is
// the only one when there is one (NOTE 5), and without any indication the configured one. An index without a document
// is as if none was selected: the client could not read that profile. Returns the document of a further profile, or nil
// for the configured profile, and the profile index.
func (svc *service) activeProfile(auid string, user User, selected *int) ([]byte, int) {
	further := svc.furtherProfiles(auid, user)
	if len(further) == 0 || selected != nil && *selected == user.profileIndex() {
		return nil, user.profileIndex()
	}
	if selected != nil {
		for _, profile := range further {
			if profile.index == *selected {
				return profile.raw, profile.index
			}
		}
	}
	for _, profile := range further {
		if marked, _ := preselectedProfile(profile.raw); marked {
			return profile.raw, profile.index
		}
	}
	if _, deleted := svc.storedConfiguredProfile(auid, user); deleted && len(further) == 1 {
		return further[0].raw, further[0].index
	}
	return nil, user.profileIndex()
}

// ------------------------------------------------------------------------------
// Helper: the profile a request of the internal interface names (profile_index), or nil.
func selectedProfileIndex(request *http.Request) *int {
	index, err := strconv.Atoi(request.URL.Query().Get("profile_index"))
	if err != nil || index < 0 {
		return nil
	}
	return &index
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.2.3, 6.3.4.3 and 6.3.5.3: the document a PUT or a DELETE names when it is not the user's
// configured profile; false for a name without a valid profile index.
func (svc *service) furtherCMSDocument(auid string, user User, name string) (cmsDocument, bool) {
	usage, ok := profileUsageOf(auid)
	if !ok {
		return cmsDocument{}, false
	}
	if _, ok = usage.index(name); !ok {
		return cmsDocument{}, false
	}
	id := usage.id(user)
	doc := cmsDocument{key: cmsDocumentKey(auid, id, name), mime: usage.mime, schema: usage.schema, further: true}
	doc.current, _ = svc.furtherProfileNamed(auid, user, name)
	doc.constraints = func(raw []byte) error {
		if err := usage.constraints(raw, id, name); err != nil {
			return err
		}
		return svc.preselectedConstraint(auid, user, name, raw)
	}
	var generated []byte
	switch auid {
	case mcpttProfileAUID:
		generated, _ = xml.Marshal(svc.servedProfileXML(user))
	case mcvideoProfileAUID:
		generated, _, _ = svc.generatedMCVideoProfile(user)
	case mcdataProfileAUID:
		generated, _ = xml.Marshal(svc.mcdataProfileXML(user))
	}
	doc.configured = generated
	return doc, true
}
