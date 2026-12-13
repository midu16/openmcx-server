//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The elements and attributes a user profile document must have whatever the user's configuration says: they are added
// to the document when it is served.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19).
package common

import (
	"cmp"
	"encoding/xml"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.3.2.1, 9.3.2.1 and 10.3.2.1: completed() adds the elements and attributes these clauses require
// and the user's configuration has no value for. It is a step of its own, after the document is built from the
// configuration: the CMS keeps an uploaded profile while the document built from the configuration is unchanged, by its
// entity tag (uploadedProfile, uploadedMCVideoProfile), and those tags are stored. Elements added while building would
// change the tags, and the CMS would drop every uploaded profile after an update.
//
// Values that stand for "none" or "no limit", where the configuration sets none:
//   - <MaxAffiliationsN2>: the largest unsignedInt, as <MaxData1To1>; 0 would allow no affiliation;
//   - <MaxSimultaneousCallsN6>: the same value;
//   - the <entry> of a private recipient: "UsePreConfigured" without a <uri-entry> value, so no target is authorised.
const profileNoLimit = mcdataNoDataLimit

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.1 item 8 b) (9.3.2.1, 10.3.2.1): the <UserAlias> with its <alias-entry> elements.
type profileUserAlias struct {
	Entries []profileAliasEntry `xml:"alias-entry"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.3: the AliasEntryType, a token with an "index".
type profileAliasEntry struct {
	Index string `xml:"index,attr,omitempty"`
	Alias string `xml:",chardata"`
}

// ------------------------------------------------------------------------------
// Helper: the user's alias, "an alphanumeric alias of the MCPTT user" (TS 24.484 clause 8.3.2.7): the user name, as in
// the MCPTT user database (src/user_db); the user part of the MC service ID when there is none.
func userAlias(user User, id string) *profileUserAlias {
	_, part, _ := strings.Cut(id, ":")
	part, _, _ = strings.Cut(part, "@")
	return &profileUserAlias{Entries: []profileAliasEntry{{Index: "0", Alias: cmp.Or(user.Username, part, id)}}}
}

// ------------------------------------------------------------------------------
// Helper: a <MaxAffiliationsN2> or <MaxSimultaneousCallsN6> read back from a document: the configuration's 0 for no limit.
func profileLimit(value int) int {
	if value >= profileNoLimit {
		return 0
	}
	return value
}

// ------------------------------------------------------------------------------
// Helper: the <entry> of a private recipient that authorises no target.
func noRecipientEntry() profileEntry { return profileEntry{EntryInfo: "UsePreConfigured"} }

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.3.2.1: the MCPTT user profile document with every mandatory element: items 8 b), 8 d) ii),
// 10 c), 10 e) and 10 f), and the "index" of each <entry>.
func (doc profileXML) completed(user User) profileXML {
	doc.Common.UserAlias = userAlias(user, user.MCPTTID)
	if user.GroupCall == nil || user.GroupCall.MaxCalls <= 0 {
		doc.Common.GroupCall.MaxCallsN6 = profileNoLimit
	}
	if call := doc.Common.PrivateCall; call != nil && call.Emergency == nil {
		call.Emergency = &profilePrivateEmergency{}
		call.Emergency.Recipient.Entry = noRecipientEntry()
		call.Emergency.Recipient.ProSe.UserInfoID = "000000000000"
	}
	if on := doc.OnNetwork; on != nil {
		on.MaxAffiliationsN2 = cmp.Or(on.MaxAffiliationsN2, profileNoLimit)
		// <MaxSimultaneousTransmissionsN7>: "the maximum number of simultaneous transmissions received in one MCPTT
		// group call for override" (clause 8.3.2.7): one, as the floor control server has no dual floor.
		on.MaxTransmissionsN7 = 1
		if on.EmergencyAlert == nil {
			on.EmergencyAlert = &profileAlert{Entry: noRecipientEntry()}
		}
	}
	indexEntries(reflect.ValueOf(&doc))
	return doc
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.3.2.1: the MCVideo user profile document with every mandatory element: items 8 b), 8 d) ii), 9 c)
// and 9 f), and the "index" of each <entry>.
func (doc mcvideoProfileXML) completed(user User) mcvideoProfileXML {
	doc.Common.UserAlias = userAlias(user, user.MCVideoID)
	if rights, err := mcvideoRightsOf(user); err == nil && (rights.GroupCall == nil || rights.GroupCall.MaxCalls <= 0) {
		doc.Common.GroupCall.MaxCallsN6 = profileNoLimit
	}
	if call := doc.Common.PrivateCall; call != nil {
		// The schema has one recipient: with several, or any, the user chooses, and the server checks the choice against
		// the list in this implementation's extension.
		entry := noRecipientEntry()
		if ext := doc.Extension; ext != nil && ext.EmergencyRecipients != nil {
			if rc := ext.EmergencyRecipients; rc.EntryInfo == "LocallyDetermined" || len(rc.URIs) > 1 {
				entry = profileEntry{EntryInfo: "LocallyDetermined"}
			} else if len(rc.URIs) == 1 {
				entry.URI = rc.URIs[0]
			}
		}
		call.Emergency = &mcvideoPrivateEmergency{}
		call.Emergency.Recipient.Entry = entry
		call.Emergency.Recipient.ProSe.UserInfoID = "000000000000"
	}
	if on := doc.OnNetwork; on != nil {
		on.MaxAffiliationsN2 = cmp.Or(on.MaxAffiliationsN2, profileNoLimit)
		if on.PrivateAlert == nil {
			// The schema has one recipient: several are in this implementation's extension.
			if rights, err := mcvideoRightsOf(user); err == nil && rights.PrivateCall != nil && rights.PrivateCall.Alert &&
				len(rights.PrivateCall.AlertRecipients) > 1 {
				ext := mcvideoProfileExtension{}
				if doc.Extension != nil {
					ext = *doc.Extension
				}
				ext.AlertRecipients = recipients(false, rights.PrivateCall.AlertRecipients)
				doc.Extension = &ext
			}
			on.PrivateAlert = &profileAlert{Entry: noRecipientEntry()}
		}
	}
	indexEntries(reflect.ValueOf(&doc))
	return doc
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.3.2.1: the MCData user profile document with every mandatory element: items 8 b), 8 g) i) and
// 9 c), and the "index" of each <entry>.
func (doc mcdataProfileXML) completed(svc *service, user User) mcdataProfileXML {
	doc.Common.UserAlias = userAlias(user, user.MCDataID)
	// Item 8 g) i): the users "allowed to cancel distribution of files being sent or waiting to be sent" (clause
	// 10.3.2.7): the user, for its own distributions (TS 24.282 clause 10.2.4.4.2 step 17), and those who may release
	// anyone's (clause 13.2.5.3.4.1 step 2a). With MCX Admin the CMS has no list of the users: only the user.
	ids := []string{user.MCDataID}
	for _, other := range svc.cfg.Users {
		if other.MCData != nil && other.MCData.ReleaseAnyUser && !slices.Contains(ids, other.MCDataID) && other.MCDataID != "" {
			ids = append(ids, other.MCDataID)
		}
	}
	for index, id := range ids {
		doc.Common.FileDist.Cancel = append(doc.Common.FileDist.Cancel, mcdataCancelEntry{Index: strconv.Itoa(index),
			ID: profileEntry{URI: id}, KMS: profileEntry{URI: svc.cfg.Endpoints.KMS}})
	}
	doc.OnNetwork.MaxAffiliationsN2 = cmp.Or(doc.OnNetwork.MaxAffiliationsN2, profileNoLimit)
	indexEntries(reflect.ValueOf(&doc))
	return doc
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.3.2.1, 9.3.2.1 and 10.3.2.1, "The <entry> elements: 2) shall contain an "index" attribute":
// gives every <entry> of a document without one its position among the <entry> elements of its parent. An <entry> is a
// profileEntry in a field of that XML name, or a profileElement so named.
func indexEntries(value reflect.Value) {
	switch value.Kind() {
	case reflect.Pointer:
		if !value.IsNil() {
			indexEntries(value.Elem())
		}
	case reflect.Slice:
		position := 0
		for i := range value.Len() {
			if element, ok := value.Index(i).Addr().Interface().(*profileElement); ok && element.XMLName.Local == "entry" {
				if !slices.ContainsFunc(element.Attrs, func(attr xml.Attr) bool { return attr.Name.Local == "index" }) {
					element.Attrs = append(element.Attrs, xml.Attr{Name: xml.Name{Local: "index"}, Value: strconv.Itoa(position)})
				}
				position++
			}
			indexEntries(value.Index(i))
		}
	case reflect.Struct:
		for i := range value.NumField() {
			name, _, _ := strings.Cut(value.Type().Field(i).Tag.Get("xml"), ",")
			if field := value.Field(i); name == "entry" || strings.HasSuffix(name, ">entry") {
				switch entries := field.Addr().Interface().(type) {
				case *profileEntry:
					entries.Index = cmp.Or(entries.Index, "0")
				case *[]profileEntry:
					for position := range *entries {
						(*entries)[position].Index = cmp.Or((*entries)[position].Index, strconv.Itoa(position))
					}
				}
			}
			indexEntries(value.Field(i))
		}
	}
}
