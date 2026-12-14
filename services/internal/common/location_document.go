//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The location user configuration data document the CMS serves: rendering a user's "location" record as the
// document of TS 24.484 clause 7.4.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 23.280 V19.10.1 (Rel-19), TS 24.379 V19.7.0 (Rel-19), RFC 4745.
package common

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.4: the location user configuration data document, one per user, valid for each of the user's
// MC service IDs (<mc-service-id>). The record's rights map to the actions of clause 7.4.2.1 item 5:
//
//   - "request": <allow-request-location-of-users>, <allow-request-location-of-groups> and
//     <allow-subscription-on-location-information>, for any target (a rule without conditions);
//   - "configure": <allow-change-location-configuration-of-users>;
//   - "share_with": <allow-to-share-location-information>, for every user ("*", the default) or for the identities
//     listed (a rule with <identity>);
//
// and "report" (whether the user reports its location at all), which the schema has no element for, goes in the
// document's <anyExt>, in this implementation's namespace.
const (
	locationConfigNS   = "urn:3gpp:mcs:location-user-config:1.0"
	locationConfigMIME = "application/vnd.3gpp.mcs-location-user-config+xml"
	locationConfigAUID = "org.3gpp.mcs.location-user-config"
)

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.4.2.1: the <location-user-configuration-data> root element.
type locationConfigXML struct {
	XMLName    xml.Name           `xml:"urn:3gpp:mcs:location-user-config:1.0 location-user-configuration-data"`
	Domain     string             `xml:"domain,attr"`
	ServiceIDs []string           `xml:"mc-service-id"`
	AnyExt     *locationConfigExt `xml:"anyExt,omitempty"`
	Ruleset    *profileRuleset    `xml:"urn:ietf:params:xml:ns:common-policy ruleset"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.4.2.1 item 4: the <anyExt> with this implementation's reporting setting.
type locationConfigExt struct {
	NoReport *struct{} `xml:"urn:openmcx:ns:userProfile:1.0 location-reporting-disabled,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.4.2.1 item 5: the rules of a user's location record.
func locationRuleset(policy *LocationPolicy) *profileRuleset {
	action := func(name string) profileElement {
		return profileElement{XMLName: xml.Name{Space: locationConfigNS, Local: name}, Text: "true"}
	}
	var any []profileElement
	if policy != nil && policy.Request {
		any = append(any, action("allow-request-location-of-users"), action("allow-request-location-of-groups"),
			action("allow-subscription-on-location-information"))
	}
	if policy != nil && policy.Configure {
		any = append(any, action("allow-change-location-configuration-of-users"))
	}
	shareAll := policy == nil || len(policy.ShareWith) == 0
	var named []string
	if policy != nil {
		for _, id := range policy.ShareWith {
			if id == "*" {
				shareAll = true
			} else {
				named = append(named, id)
			}
		}
	}
	if shareAll {
		any = append(any, action("allow-to-share-location-information"))
	}
	ruleset := &profileRuleset{}
	if len(any) > 0 {
		ruleset.Rules = append(ruleset.Rules, profileRule{ID: "location", Actions: profileElements{Items: any}})
	}
	if !shareAll && len(named) > 0 {
		rule := profileRule{ID: "share", Actions: profileElements{Items: []profileElement{action("allow-to-share-location-information")}}}
		rule.Conditions = &profileConditions{}
		for _, id := range named {
			rule.Conditions.Identity.One = append(rule.Conditions.Identity.One, profileOne{ID: id})
		}
		ruleset.Rules = append(ruleset.Rules, rule)
	}
	return ruleset
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.4.2.1: the location user configuration data document of a user.
func (svc *service) locationConfigXML(user User) locationConfigXML {
	doc := locationConfigXML{Domain: svc.cfg.Domain, Ruleset: locationRuleset(user.Location)}
	for _, id := range []string{user.MCPTTID, user.MCVideoID, user.MCDataID} {
		if id != "" {
			doc.ServiceIDs = append(doc.ServiceIDs, id)
		}
	}
	if user.Location != nil && user.Location.Report != nil && !*user.Location.Report {
		doc.AnyExt = &locationConfigExt{NoReport: &struct{}{}}
	}
	return doc
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.4.2.8: locationDocumentName is the naming convention.
func locationDocumentName(index int) string {
	return "location-user-config-" + strconv.Itoa(index) + ".xml"
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.4.1.2: the XCAP URI of a user's location user configuration data document, by one of the user's
// MC service IDs (the <LocationUserProfileURI> of the user profiles).
func (svc *service) locationDocumentURI(id string, index int) string {
	return svc.cfg.Endpoints.CMS + "/xcap-root/" + locationConfigAUID + "/users/" + url.PathEscape(id) + "/" + locationDocumentName(index)
}

// ------------------------------------------------------------------------------
// Helper: the user one of whose MC service IDs is id.
func (svc *service) userByServiceID(id string) (User, bool) {
	for _, key := range []string{"mcptt_id", "mcvideo_id", "mcdata_id"} {
		if user, ok := svc.siteUser(key, id); ok {
			return user, true
		}
	}
	return User{}, false
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.4.1.2 and clause 7.4.2.11: getLocationConfig: an MC service client reads its location user
// configuration data document at CMSXCAPROOTURI/org.3gpp.mcs.location-user-config/users/sip:<MCSERVICEID>/
// location-user-config-<INDEX>.xml; every MC service ID of the user may read it.
func (svc *service) getLocationConfig(writer http.ResponseWriter, request *http.Request) {
	claims, ok := svc.authenticateBearer(writer, request)
	if !ok {
		return
	}
	id := request.PathValue("serviceID")
	user, found := svc.userByServiceID(id)
	own := found && (claims.MCPTTID == user.MCPTTID || (claims.MCDataID != "" && claims.MCDataID == user.MCDataID) ||
		(claims.MCVideoID != "" && claims.MCVideoID == user.MCVideoID))
	if !own && !svc.configManager(claims.MCPTTID) {
		writeJSON(writer, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	if !found || request.PathValue("document") != locationDocumentName(user.profileIndex()) {
		writeJSON(writer, http.StatusNotFound, map[string]string{"error": http.StatusText(http.StatusNotFound)})
		return
	}
	raw, status := svc.locationDocument(user)
	if status != http.StatusOK {
		writeJSON(writer, status, map[string]string{"error": http.StatusText(status)})
		return
	}
	writeDocument(writer, request, raw, locationConfigMIME)
}

// ------------------------------------------------------------------------------
// Helper: the location user configuration data document served for a user: the one an administrator stored (TS 24.484
// clause 6.3.4.3), else the one of the configuration; 404 once it is deleted.
func (svc *service) locationDocument(user User) ([]byte, int) {
	if record, ok := svc.storedLocationDocument(user); ok {
		if record.Deleted {
			return nil, http.StatusNotFound
		}
		return record.XML, http.StatusOK
	}
	raw, err := xml.Marshal(svc.locationConfigXML(user))
	if err != nil {
		return nil, http.StatusInternalServerError
	}
	return append([]byte(xml.Header), raw...), http.StatusOK
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.4.2.1: locationPolicyOf reads a document an administrator stored back into the user's location
// record, the inverse of locationConfigXML; what the document has no element for (the reporting configuration) stays
// as in the record configured. The record has one right for all targets, so a right is taken only when it is granted
// for all of them: "request" needs its three actions, and an action of a rule with conditions does not count, except
// the <identity> of <allow-to-share-location-information>, which names the users to share with. A nil document (a
// deleted one) grants nothing.
func locationPolicyOf(configured *LocationPolicy, raw []byte) *LocationPolicy {
	policy := LocationPolicy{}
	if configured != nil {
		policy = *configured
	}
	policy.Request, policy.Configure, policy.ShareWith = false, false, []string{}
	root, err := parseXMLTree(raw)
	if raw == nil || err != nil {
		return &policy
	}
	policy.Report = nil
	for _, ext := range root.Children {
		if ext.Name.Local == "anyExt" && child(ext, profileExtensionNS, "location-reporting-disabled") != nil {
			no := false
			policy.Report = &no
		}
	}
	granted := map[string]bool{}
	if ruleset := child(root, commonPolicyNS, "ruleset"); ruleset != nil {
		for _, rule := range ruleset.Children {
			actions := child(rule, commonPolicyNS, "actions")
			if actions == nil {
				continue
			}
			ids, all := ruleIdentities(child(rule, commonPolicyNS, "conditions"))
			for _, action := range actions.Children {
				if text := strings.TrimSpace(action.Text); action.Name.Space != locationConfigNS || text != "true" && text != "1" {
					continue
				}
				if all {
					granted[action.Name.Local] = true
				} else if action.Name.Local == "allow-to-share-location-information" {
					policy.ShareWith = append(policy.ShareWith, ids...)
				}
			}
		}
	}
	policy.Request = granted["allow-request-location-of-users"] && granted["allow-request-location-of-groups"] &&
		granted["allow-subscription-on-location-information"]
	policy.Configure = granted["allow-change-location-configuration-of-users"]
	if granted["allow-to-share-location-information"] {
		policy.ShareWith = []string{"*"}
	}
	return &policy
}

// ------------------------------------------------------------------------------
// RFC 4745 section 7: whom a rule's <conditions> name: everyone without any condition, the <one> entries of an
// <identity> that is the only condition, and nobody with a condition the servers do not evaluate.
func ruleIdentities(conditions *xmlNode) ([]string, bool) {
	if conditions == nil || len(conditions.Children) == 0 {
		return nil, true
	}
	identity := child(conditions, commonPolicyNS, "identity")
	if identity == nil || len(conditions.Children) != 1 {
		return nil, false
	}
	var ids []string
	for _, one := range identity.Children {
		if id, ok := one.attr("id"); ok && one.Name.Local == "one" && len(one.Children) == 0 {
			ids = append(ids, id)
		}
	}
	return ids, false
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.4.2.3: checkLocationDocuments validates the location user configuration data documents the CMS
// generates from its configuration.
func (svc *service) checkLocationDocuments() error {
	for _, user := range svc.cfg.Users {
		raw, err := xml.Marshal(svc.locationConfigXML(user))
		if err == nil {
			err = schemaError(locationConfigSchema.validate(raw))
		}
		if err != nil {
			return fmt.Errorf("location user configuration document of %s: %w", user.MCPTTID, err)
		}
	}
	return nil
}
