//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MCS UE initial configuration document the CMS serves (TS 24.484 clause 7.2): the master document of the
// organisation (the "ue_init_config" record of the configuration and the addresses of this system's servers) and the
// document of each MCS UE generated from it (clause 7.2.1.1), unless an administrator provisioned one for the UE.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 24.483 (cited), TS 23.003 (cited), RFC 3986, RFC 4825.
package common

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// TS 24.484 clauses 7.2.2.2 and 7.2.2.5 (the namespace is ueInitConfigNS).
	ueInitConfigAUID = "org.3gpp.mcptt.ue-init-config"
	ueInitConfigMIME = "application/vnd.3gpp.mcptt-ue-init-config+xml"
	ueInitConfigRoot = "mcptt-UE-initial-configuration"
)

// ------------------------------------------------------------------------------
// UEInitConfig is the master MCS UE initial configuration document of the organisation (TS 24.484 clauses 7.2.1.0 and
// 7.2.2.7): the values that are not the address of a server of this system. Zero values take the defaults of
// ueInitConfigDocument.
type UEInitConfig struct {
	Name string `json:"name,omitempty"`
	// <Timers> of <on-network>, in seconds.
	T100 int `json:"t100,omitempty"`
	T101 int `json:"t101,omitempty"`
	T103 int `json:"t103,omitempty"`
	T104 int `json:"t104,omitempty"`
	T132 int `json:"t132,omitempty"`
	// <HPLMN>: its "PLMN" attribute and the references of its <service>.
	PLMN             string `json:"plmn,omitempty"`
	MCPTTConRef      string `json:"mcptt_con_ref,omitempty"`
	CommonCoreConRef string `json:"common_core_con_ref,omitempty"`
	IDConRef         string `json:"id_con_ref,omitempty"`
	// <http-proxy>; none when empty.
	HTTPProxy string `json:"http_proxy,omitempty"`
	// <gms>, <cms>, <kms> and <lms>, where the clients do not reach these servers at their own addresses (behind a proxy
	// that tells them apart by the path); the XCAP root URIs are "/xcap-root" under the first two. Empty: the endpoints.
	GMS string `json:"gms,omitempty"`
	CMS string `json:"cms,omitempty"`
	KMS string `json:"kms,omitempty"`
	LMS string `json:"lms,omitempty"`
	// <GMS-URI>: the PSI of the GMS subscription proxy; the MCPTT server's when empty.
	GMSURI                    string `json:"gms_uri,omitempty"`
	IntegrityProtection       bool   `json:"integrity_protection,omitempty"`
	ConfidentialityProtection bool   `json:"confidentiality_protection,omitempty"`
	// <IPv6-Required> of the <...-Service-Details>, those of the MC services and of the MC IDM service (TS 24.484 clause
	// 7.2.2.7 items 9, 11, 13 and 14b)).
	IPv6Required bool `json:"ipv6_required,omitempty"`
}

// Helper: the values of TS 24.484 clause 7.2.2.6 that TS 23.003 gives a form: a PLMN code (MCC and MNC), an S-NSSAI
// (the SST and, after a hyphen, the SD).
var (
	plmnForm   = regexp.MustCompile(`^\d{3}-?\d{2,3}$`)
	snssaiForm = regexp.MustCompile(`^(\d{1,3})(?:-[0-9A-Fa-f]{6})?$`)
)

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.2.2.6: the values of the master document.
func (conf *UEInitConfig) validate() error {
	if conf == nil {
		return nil
	}
	for _, timer := range []int{conf.T100, conf.T101, conf.T103, conf.T104, conf.T132} {
		if timer < 0 || timer > 255 {
			return errors.New("ue_init_config: the timers must be 0 to 255 seconds")
		}
	}
	if conf.PLMN != "" && !plmnForm.MatchString(conf.PLMN) {
		return errors.New("ue_init_config: plmn must be an MCC and an MNC")
	}
	for _, address := range []string{conf.GMSURI, conf.HTTPProxy, conf.GMS, conf.CMS, conf.KMS, conf.LMS} {
		if address != "" && !validURI(address) {
			return errors.New("ue_init_config: not a URI: " + address)
		}
	}
	return nil
}

// ------------------------------------------------------------------------------
// Helper: RFC 3986: whether a value is a URI with a scheme.
func validURI(text string) bool {
	parsed, err := url.Parse(text)
	return err == nil && parsed.Scheme != "" && parsed.Opaque+parsed.Host+parsed.Path != "" && !strings.ContainsAny(text, " \t\r\n<>\"")
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.2.2.3: the <mcptt-UE-initial-configuration> document.
type ueInitConfigXML struct {
	XMLName        xml.Name `xml:"urn:3gpp:mcptt:mcpttUEinitConfig:1.0 mcptt-UE-initial-configuration"`
	Domain         string   `xml:"domain,attr"`
	UEID           *ueIDXML `xml:"mcptt-UE-id,omitempty"`
	Name           string   `xml:"name,omitempty"`
	DefaultProfile *struct {
		UserID string `xml:"User-ID,attr"`
		Index  int    `xml:"user-profile-index,attr"`
	} `xml:"Default-user-profile,omitempty"`
	OnNetwork struct {
		Timers struct {
			T100, T101, T103, T104, T132 int
		} `xml:"Timers"`
		HPLMN struct {
			PLMN    string `xml:"PLMN,attr"`
			Service struct {
				MCPTT      string `xml:"MCPTT-to-con-ref"`
				CommonCore string `xml:"MC-common-core-to-con-ref"`
				ID         string `xml:"MC-ID-to-con-ref"`
			} `xml:"service"`
		} `xml:"HPLMN"`
		AppServer struct {
			AuthEndpoint  string `xml:"idms-auth-endpoint"`
			TokenEndpoint string `xml:"idms-token-endpoint"`
			HTTPProxy     string `xml:"http-proxy"`
			GMS           string `xml:"gms"`
			CMS           string `xml:"cms"`
			KMS           string `xml:"kms"`
			Mutual        bool   `xml:"tls-tunnel-auth-method>mutual-authentication"`
			AnyExt        *struct {
				LMS string `xml:"lms"`
			} `xml:"anyExt,omitempty"`
		} `xml:"App-Server-Info"`
		GMSURI                    string `xml:"GMS-URI"`
		GroupCreationXUI          string `xml:"group-creation-XUI"`
		GMSRoot                   string `xml:"GMS-XCAP-root-URI"`
		CMSRoot                   string `xml:"CMS-XCAP-root-URI"`
		IntegrityProtection       bool   `xml:"integrity-protection-enabled"`
		ConfidentialityProtection bool   `xml:"confidentiality-protection-enabled"`
		AnyExt                    struct {
			MCPTT   *serviceDetailsXML `xml:"MCPTT-Service-Details,omitempty"`
			MCVideo *serviceDetailsXML `xml:"MCVideo-Service-Details,omitempty"`
			MCData  *serviceDetailsXML `xml:"MCData-Service-Details,omitempty"`
			MCIdM   *idmDetailsXML     `xml:"MCIdM-Service-Details,omitempty"`
		} `xml:"anyExt"`
	} `xml:"on-network"`
}

type serviceDetailsXML struct {
	IPv6Required bool   `xml:"IPv6-Required"`
	ServerURI    string `xml:"Server-URI"`
}

// TS 24.484 clause 7.2.2.7 items 14b), 14c) and 14e): the <MCIdM-Service-Details>, with the <Idm-Client-Id> in its
// <anyExt>.
type idmDetailsXML struct {
	IPv6Required bool   `xml:"IPv6-Required"`
	ServerURI    string `xml:"Server-URI"`
	ClientID     string `xml:"anyExt>Idm-Client-Id"`
}

// ------------------------------------------------------------------------------
// Helper: the user an MCS UE is provisioned for (User.UEs).
func (svc *service) ueOwner(instanceID string) (User, bool) {
	for _, user := range svc.cfg.Users {
		if slices.Contains(user.UEs, instanceID) {
			return user, true
		}
	}
	return User{}, false
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.2.1.1: the CMS generates the MCS UE initial configuration document of a UE from the master
// document, its <MCPTT-UE-id> set to the UE's ID, its <Default-user-profile> the one of the user the UE is provisioned
// for. <group-creation-XUI> is the GMS XCAP root URI (TS 24.483 clause 8.2.9A). The <MCIdM-Service-Details> (clause
// 7.2.2.7 items 14b) to 14e)) name this system's IdMS: its issuer, which the IdMS endpoints are under, and the client ID
// of the authorization request; no <PDUSessionType> (item 14d)), as for the MC services.
func (svc *service) ueInitConfigDocument(instanceID string) ([]byte, error) {
	conf := svc.cfg.UEInitConfig
	if conf == nil {
		conf = &UEInitConfig{}
	}
	orText := func(value, fallback string) string {
		if value != "" {
			return value
		}
		return fallback
	}
	doc := ueInitConfigXML{Domain: svc.cfg.Domain, Name: conf.Name, UEID: ueIDOf(instanceID)}
	if owner, ok := svc.ueOwner(instanceID); ok && owner.MCPTTID != "" {
		doc.DefaultProfile = &struct {
			UserID string `xml:"User-ID,attr"`
			Index  int    `xml:"user-profile-index,attr"`
		}{owner.MCPTTID, owner.profileIndex()}
	}
	on, endpoints := &doc.OnNetwork, svc.cfg.Endpoints
	endpoints.GMS, endpoints.CMS = orText(conf.GMS, endpoints.GMS), orText(conf.CMS, endpoints.CMS)
	endpoints.KMS, endpoints.LMS = orText(conf.KMS, endpoints.KMS), orText(conf.LMS, endpoints.LMS)
	on.Timers.T100, on.Timers.T101 = orDefault(conf.T100, 1), orDefault(conf.T101, 1)
	on.Timers.T103, on.Timers.T104, on.Timers.T132 = orDefault(conf.T103, 4), orDefault(conf.T104, 1), orDefault(conf.T132, 2)
	on.HPLMN.PLMN = orText(conf.PLMN, "001-01")
	on.HPLMN.Service.MCPTT = orText(conf.MCPTTConRef, "mcptt")
	on.HPLMN.Service.CommonCore = orText(conf.CommonCoreConRef, "mc-common-core")
	on.HPLMN.Service.ID = orText(conf.IDConRef, "mc-id")
	issuer := strings.TrimSuffix(svc.cfg.Issuer, "/")
	on.AppServer.AuthEndpoint, on.AppServer.TokenEndpoint = issuer+"/authorize", issuer+"/token"
	on.AppServer.HTTPProxy = conf.HTTPProxy
	on.AppServer.GMS, on.AppServer.CMS, on.AppServer.KMS = endpoints.GMS, endpoints.CMS, endpoints.KMS
	if endpoints.LMS != "" {
		on.AppServer.AnyExt = &struct {
			LMS string `xml:"lms"`
		}{endpoints.LMS}
	}
	on.GMSURI = orText(conf.GMSURI, svc.cfg.ServiceURI)
	on.GMSRoot = strings.TrimRight(endpoints.GMS, "/") + "/xcap-root"
	on.CMSRoot = strings.TrimRight(endpoints.CMS, "/") + "/xcap-root"
	on.GroupCreationXUI = on.GMSRoot
	on.IntegrityProtection, on.ConfidentialityProtection = conf.IntegrityProtection, conf.ConfidentialityProtection
	details := func(uri string) *serviceDetailsXML {
		if uri == "" {
			return nil
		}
		return &serviceDetailsXML{IPv6Required: conf.IPv6Required, ServerURI: uri}
	}
	on.AnyExt.MCPTT = details(svc.cfg.ServiceURI)
	on.AnyExt.MCVideo, on.AnyExt.MCData = details(svc.cfg.MCVideoService.ServiceURI), details(svc.cfg.MCDataService.ServiceURI)
	on.AnyExt.MCIdM = &idmDetailsXML{IPv6Required: conf.IPv6Required, ServerURI: issuer, ClientID: svc.cfg.OAuthClientID}
	raw, _, err := marshalUEConfig(doc)
	return raw, err
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.2.1.1: the XUI of the documents of a UE: "sip:" and its UE ID.
func ueInitConfigXUI(instanceID string) string { return "sip:" + instanceID }

// ------------------------------------------------------------------------------
// Helper: the MCS UE initial configuration document of a UE by its UE ID, with the HTTP status: the one an
// administrator provisioned, else the generated one. The UE is one of a user or any other named by an instance ID.
func (svc *service) ueInitConfigFor(instanceID string) ([]byte, int) {
	if _, provisioned := svc.ueOwner(instanceID); !provisioned && !validInstanceID(instanceID) {
		return nil, http.StatusNotFound
	}
	key := cmsDocumentKey(ueInitConfigAUID, ueInitConfigXUI(instanceID), instanceID)
	if record, stored := svc.storedDocument(key, ""); stored {
		return record.XML, http.StatusOK
	}
	raw, err := svc.ueInitConfigDocument(instanceID)
	if err != nil {
		return nil, http.StatusInternalServerError
	}
	return raw, http.StatusOK
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.2.2.11: whether a user may read (and follow) the MCS UE initial configuration document of a UE: one
// of its own UEs, or one provisioned for nobody; a configuration manager reads any.
func (svc *service) mayReadUEInitConfig(mcpttID, instanceID string) bool {
	owner, provisioned := svc.ueOwner(instanceID)
	return !provisioned || owner.MCPTTID == mcpttID || svc.configManager(mcpttID)
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 7.2.1.1 and 6.3.3.3: the handler of the GET of an MCS UE initial configuration document at
// CMSXCAPROOTURI/org.3gpp.mcptt.ue-init-config/users/sip:<MCSUEID>/<MCSUEID> (checkCMSDocumentURI checked the XUI). It is
// common to the MC services: any configuration management scope will do.
func (svc *service) getUEInitConfig(writer http.ResponseWriter, request *http.Request) {
	claims, ok := svc.authenticateBearer(writer, request)
	if !ok {
		return
	}
	id := request.PathValue("document")
	if !svc.mayReadUEInitConfig(claims.MCPTTID, id) {
		writeJSON(writer, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	raw, status := svc.ueInitConfigFor(id)
	if status != http.StatusOK {
		writeJSON(writer, status, map[string]string{"error": http.StatusText(status)})
		return
	}
	writeDocument(writer, request, raw, ueInitConfigMIME)
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.2.2.3: checkUEInitConfigDocuments validates the documents the CMS generates from its configuration:
// one per provisioned UE and one for another UE.
func (svc *service) checkUEInitConfigDocuments() error {
	ids := []string{"urn:uuid:00000000-0000-0000-0000-000000000000"}
	for _, user := range svc.cfg.Users {
		ids = append(ids, user.UEs...)
	}
	for _, id := range ids {
		raw, err := svc.ueInitConfigDocument(id)
		if err == nil {
			err = schemaError(ueInitConfigSchema.validate(raw))
		}
		if err != nil {
			return fmt.Errorf("UE initial configuration document of %s: %w", id, err)
		}
	}
	return nil
}

// ---- validation constraints (TS 24.484 clause 7.2.2.6) ----

// The elements whose value is a URI, with the phrase of their rule.
var ueInitConfigURIs = map[string]string{
	"idms-auth-endpoint":  "syntactically incorrect identity management server URI",
	"idms-token-endpoint": "syntactically incorrect identity management server URI",
	"gms":                 "syntactically incorrect group management server URI",
	"cms":                 "syntactically incorrect configuration management server URI",
	"kms":                 "syntactically incorrect key management server URI",
	"lms":                 "syntactically incorrect location management server URI",
	"GMS-URI":             "syntactically incorrect GMS-URI",
	"group-creation-XUI":  "syntactically incorrect group creation XUI",
	"GMS-XCAP-root-URI":   "syntactically incorrect GMS XCAP root URI",
	"CMS-XCAP-root-URI":   "syntactically incorrect CMS XCAP root URI",
}

// The MC service named by the rules of the <...-Service-Details>.
var ueInitConfigDetails = map[string]string{
	"MCPTT-Service-Details": "MCPTT", "MCVideo-Service-Details": "MCVideo", "MCData-Service-Details": "MCData",
}

// The highest value of each timer and counter, of <on-network> and <off-network>; the text's <CFP11> and <CFP12> are the
// schema's <CFG11> and <CFG12>.
var ueInitConfigTimers = map[string]int{
	"T100": 255, "T101": 255, "T103": 255, "T104": 255, "T132": 255,
	"TFG1": 65535, "TFG2": 65535, "TFG3": 65535, "TFG4": 60, "TFG5": 255, "TFG11": 65535, "TFG12": 65535, "TFG13": 255,
	"TFG14": 255, "TFP1": 65535, "TFP2": 60, "TFP3": 65535, "TFP4": 65535, "TFP5": 600, "TFP6": 65535, "TFP7": 255,
	"TFB1": 600, "TFB2": 10, "TFB3": 60, "T201": 65535, "T203": 255, "T204": 255, "T205": 255, "T230": 255, "T233": 255,
	"TFE1": 65535, "TFE2": 10,
}

var ueInitConfigCounters = []string{"CFP1", "CFP3", "CFP4", "CFP6", "CFP11", "CFP12", "CFG11", "CFG12", "C201", "C204", "C205"}

// ------------------------------------------------------------------------------
// TS 24.484 clause 7.2.2.6: ueInitConfigConstraints checks the document of the UE with this XUI before its schema, whose
// types would answer some of these values with <schema-validation-error> in place of <constraint-failure>. An element or
// attribute that is missing is left to the schema, but for <on-network> and <off-network>.
func (svc *service) ueInitConfigConstraints(raw []byte, xui string) error {
	root, err := parseXMLTree(raw)
	if err != nil {
		return xcapFail(409, "not-well-formed", err.Error())
	}
	if root.Name.Space != ueInitConfigNS || root.Name.Local != ueInitConfigRoot {
		return nil
	}
	if value, ok := root.attr("XUI-URI"); ok && value != xui {
		return constraintFailure("invalid XUI")
	}
	count := map[string]int{}
	for _, node := range root.Children {
		count[node.Name.Local]++
	}
	if on, off := count["on-network"], count["off-network"]; on > 1 || off > 1 || on+off == 0 {
		return constraintFailure("semantic error")
	}
	if name, ok := root.attr("domain"); ok && !strings.EqualFold(name, svc.cfg.Domain) {
		if len(name) > 253 || !domainNameForm.MatchString(name) {
			return constraintFailure("syntactically incorrect domain name")
		}
		return constraintFailure("unknown domain name")
	}
	return svc.ueInitConfigValues(root)
}

// ------------------------------------------------------------------------------
// Helper: the values of the elements below node, each with its own rule.
func (svc *service) ueInitConfigValues(node *xmlNode) error {
	for _, item := range node.Children {
		if item.Name.Space != ueInitConfigNS {
			continue
		}
		if phrase := svc.ueInitConfigRefusal(item); phrase != "" {
			return constraintFailure(phrase)
		}
		if err := svc.ueInitConfigValues(item); err != nil {
			return err
		}
	}
	return nil
}

// ------------------------------------------------------------------------------
// Helper: the phrase of the rule an element breaks; empty for none.
func (svc *service) ueInitConfigRefusal(item *xmlNode) string {
	local, text := item.Name.Local, strings.TrimSpace(item.Text)
	inRange := func(high int) bool {
		value, err := strconv.Atoi(strings.TrimPrefix(text, "+"))
		return err == nil && value >= 0 && value <= high
	}
	if high, ok := ueInitConfigTimers[local]; ok && !inRange(high) {
		return "syntactically incorrect timer value: " + local
	}
	if slices.Contains(ueInitConfigCounters, local) && !inRange(255) {
		return "syntactically incorrect counter value: " + local
	}
	// An empty <kms> is that of a system without a KMS.
	if phrase, ok := ueInitConfigURIs[local]; ok && !validURI(text) && !(local == "kms" && text == "") {
		return phrase
	}
	switch local {
	case "Instance-ID-URN":
		if !instanceIDForm.MatchString(text) {
			return "syntactically incorrect Instance ID URN: " + text
		}
	case "TAC":
		if !tacForm.MatchString(text) {
			return "syntactically incorrect Type Allocation Code: " + text
		}
	case "SNR":
		if !snrForm.MatchString(text) {
			return "syntactically incorrect Serial Number: " + text
		}
	case "Low-SNR", "High-SNR":
		if !snrForm.MatchString(text) {
			return "syntactically incorrect Serial Number range: " + text
		}
	case "Default-user-profile":
		return svc.defaultProfileRefusal(item)
	case "tls-tunnel-auth-method":
		return tunnelAuthRefusal(item)
	case "IPv6-Required":
		if ueInitConfigDetails[item.Parent.Name.Local] != "" && text != "true" && text != "false" {
			return "semantic error"
		}
	case "Server-URI":
		if service := ueInitConfigDetails[item.Parent.Name.Local]; service != "" && !validURI(text) {
			return "syntactically incorrect " + service + " server URI"
		}
	case "HPLMN":
		if plmn, ok := item.attr("PLMN"); ok && !plmnForm.MatchString(plmn) {
			return "syntactically incorrect HPLMN value"
		}
	case "VPLMN":
		if plmn, ok := item.attr("PLMN"); ok && !plmnForm.MatchString(plmn) {
			return "syntactically incorrect VPLMN value: " + plmn
		}
	case "DN-Info":
		// TS 23.003 clause 9.1: labels of letters, digits and hyphens, at most 100 octets.
		if dnn, ok := item.attr("DNN"); ok && (len(dnn) > 100 || !domainNameForm.MatchString(dnn)) {
			return "syntactically incorrect APN/DNN value: " + dnn
		}
	case "SNSSAI":
		if value, ok := item.attr("SNSSAI"); ok {
			parts := snssaiForm.FindStringSubmatch(value)
			if parts == nil || len(parts[1]) == 3 && parts[1] > "255" {
				return "syntactically incorrect S-NSSAI value: " + value
			}
		}
	}
	return ""
}

// ------------------------------------------------------------------------------
// Helper: the rules of <Default-user-profile>: its "User-ID" is the MC service ID of a user with a user profile document
// of that service, and its "user-profile-index" the index of one.
func (svc *service) defaultProfileRefusal(item *xmlNode) string {
	id, ok := item.attr("User-ID")
	if !ok {
		return ""
	}
	if !validURI(id) {
		return "syntactically incorrect User ID URI"
	}
	index, ok := item.attr("user-profile-index")
	number, err := strconv.ParseUint(index, 10, 8)
	known := false
	for _, profile := range []struct {
		auid, idKey string
		name        func(int) string
	}{
		{mcpttProfileAUID, "mcptt_id", profileDocumentName}, {mcvideoProfileAUID, "mcvideo_id", mcvideoProfileDocumentName},
		{mcdataProfileAUID, "mcdata_id", mcdataProfileDocumentName},
	} {
		if _, found := svc.siteUser(profile.idKey, id); !found {
			continue
		}
		known = true
		if doc, found := svc.userCMSDocument(profile.auid, id, profile.name(int(number))); found && doc.current != nil && err == nil {
			return ""
		}
	}
	if !known {
		return "No MCS User Profile configuration document exists for the user identified by the User ID URI"
	}
	if !ok {
		return "" // the schema requires it
	}
	return "The user profile index does not identify an MCS User Profile configuration document identified of the user " +
		"identified by the User ID URI"
}

// ------------------------------------------------------------------------------
// Helper: the rules of <tls-tunnel-auth-method>: mutual authentication with either a certificate or a pre-shared key.
func tunnelAuthRefusal(item *xmlNode) string {
	has := map[string]bool{}
	for _, part := range item.Children {
		text := strings.TrimSpace(part.Text)
		has[part.Name.Local] = part.Name.Local != "mutual-authentication" || text == "true" || text == "1"
	}
	if !has["mutual-authentication"] {
		return ""
	}
	if !has["x509"] && !has["key"] {
		return "mutual authentication enabled without a X.509 certificate or pre-shared key"
	}
	if has["x509"] && has["key"] {
		return "mutual authentication enabled with both a X.509 certificate and a pre-shared key"
	}
	return ""
}
