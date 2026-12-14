//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The UE configuration documents of the three MC services at the CMS: what differs between them, their retrieval, and
// the MCVideo and MCData documents (TS 24.484 clauses 9.2 and 10.2), generated like the MCPTT one (ue_config.go) from a
// master document of the organisation, here the "mcvideo_ue_config" and "mcdata_ue_config" records of the configuration.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 33.180 (cited).
package common

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"slices"
)

const (
	// TS 24.484 clauses 9.2.2.2 and 10.2.2.2; the target namespaces of the schemas (clauses 9.2.2.3 and 10.2.2.3), from
	// which the default document namespaces of clauses 9.2.2.4 and 10.2.2.4 differ; clauses 9.2.2.5 and 10.2.2.5.
	mcvideoUEConfigAUID = "org.3gpp.mcvideo.ue-config"
	mcvideoUEConfigNS   = "urn:3gpp:mcvideo:mcvideoUEConfig:1.0"
	mcvideoUEConfigMIME = "application/vnd.3gpp.mcvideo-ue-config+xml"
	mcdataUEConfigAUID  = "org.3gpp.mcdata.ue-config"
	mcdataUEConfigNS    = "urn:3gpp:mcdata:mcdataUEConfig:1.0"
	mcdataUEConfigMIME  = "application/vnd.3gpp.mcdata-ue-config+xml"
	// TS 24.484 clauses 9.2.2.7 and 10.2.2.7: the highest <group-priority-hierarchy> (7 for MCPTT too).
	mcvideoTopGroupPriority = 7
	mcdataTopGroupPriority  = 255
)

// ------------------------------------------------------------------------------
// ueConfigUsage is what differs between the UE configuration documents of the MC services.
type ueConfigUsage struct {
	// The kind of MC service ID that is the XUI (siteUser) and the ID of a user.
	idKey string
	id    func(User) string
	scope string // TS 33.180 table B.4.2.2-1
	mime  string
	// The namespace and the name of the root element, and the highest <group-priority-hierarchy>.
	namespace, root string
	topPriority     int
	generate        func(svc *service, user User, instanceID string) ([]byte, bool, error)
}

// ------------------------------------------------------------------------------
// The UE configuration documents by AUID.
var ueConfigUsages = map[string]ueConfigUsage{
	mcpttUEConfigAUID: {"mcptt_id", func(user User) string { return user.MCPTTID }, scopePTTConfig, mcpttUEConfigMIME,
		mcpttUEConfigNS, "mcptt-UE-configuration", 7, (*service).mcpttUEConfigDocument},
	mcvideoUEConfigAUID: {"mcvideo_id", func(user User) string { return user.MCVideoID }, scopeVideoConfig, mcvideoUEConfigMIME,
		mcvideoUEConfigNS, "mcvideo-UE-configuration", mcvideoTopGroupPriority, (*service).mcvideoUEConfigDocument},
	mcdataUEConfigAUID: {"mcdata_id", func(user User) string { return user.MCDataID }, scopeDataConfig, mcdataUEConfigMIME,
		mcdataUEConfigNS, "mcdata-UE-configuration", mcdataTopGroupPriority, (*service).mcdataUEConfigDocument},
}

// ------------------------------------------------------------------------------
// MCVideoUEConfig is the master MCVideo UE configuration document of the organisation (TS 24.484 clause 9.2.2.7). Zero
// values take the defaults of the MCPTT one; without prioritized groups the user's MCVideo groups are listed.
type MCVideoUEConfig struct {
	Name string `json:"name,omitempty"`
	// <Max-Simul-Call-Nc10>, <Max-Simul-Call-Nc4> and <Max-Simul-Trans-Nc5>.
	MaxPrivateCallsNc10 int `json:"max_private_calls_nc10,omitempty"`
	MaxGroupCallsNc4    int `json:"max_group_calls_nc4,omitempty"`
	MaxTransmissionsNc5 int `json:"max_transmissions_nc5,omitempty"`
	// <Prioritized-MCVIDEO-Group>, priorities 0 to 7.
	PrioritizedGroups []UEGroupPriority `json:"prioritized_groups,omitempty"`
	IPv6Preferred     bool              `json:"ipv6_preferred,omitempty"`
}

// ------------------------------------------------------------------------------
// MCDataUEConfig is the master MCData UE configuration document of the organisation (TS 24.484 clause 10.2.2.7). Zero
// values take the defaults of mcdataUEConfigDocument; the group priorities are those of each of the four presentation
// priority lists.
type MCDataUEConfig struct {
	Name string `json:"name,omitempty"`
	// <Max-Simul-SDS-Txns-Nc4> and <Max-Simul-FD-Txns-Nc4>.
	MaxSDSTransactions int `json:"max_sds_transactions,omitempty"`
	MaxFDTransactions  int `json:"max_fd_transactions,omitempty"`
	// <Max-Simul-Data-Transmissions-Nc4> and <Max-Data-Transmissions-In-Group-Nc5>.
	MaxTransmissions        int `json:"max_transmissions,omitempty"`
	MaxTransmissionsInGroup int `json:"max_transmissions_in_group,omitempty"`
	// <Max-Simul-Data-Reception-Nc4> and <Max-Data-Receptions-In-Group-Nc5>.
	MaxReceptions        int `json:"max_receptions,omitempty"`
	MaxReceptionsInGroup int `json:"max_receptions_in_group,omitempty"`
	// The <MCData-Group-Priority> elements, priorities 0 to 255.
	PrioritizedGroups []UEGroupPriority `json:"prioritized_groups,omitempty"`
	IPv6Preferred     bool              `json:"ipv6_preferred,omitempty"`
}

// ------------------------------------------------------------------------------
// Helper: the limits (0: the default) and the group priorities of a master document are in range.
func validUEMaster(record string, limits []int, groups []UEGroupPriority, top int) error {
	if slices.ContainsFunc(limits, func(limit int) bool { return limit < 0 }) {
		return errors.New(record + ": the limits must be positive")
	}
	for _, entry := range groups {
		if entry.Group == "" || entry.Priority < 0 || entry.Priority > top {
			return fmt.Errorf("%s: each prioritized group needs a group and a priority 0 to %d", record, top)
		}
	}
	return nil
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.2.2.6: the values of the master MCVideo document.
func (conf *MCVideoUEConfig) validate() error {
	if conf == nil {
		return nil
	}
	return validUEMaster("mcvideo_ue_config", []int{conf.MaxPrivateCallsNc10, conf.MaxGroupCallsNc4, conf.MaxTransmissionsNc5},
		conf.PrioritizedGroups, mcvideoTopGroupPriority)
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.2.2.6: the values of the master MCData document.
func (conf *MCDataUEConfig) validate() error {
	if conf == nil {
		return nil
	}
	return validUEMaster("mcdata_ue_config", []int{conf.MaxSDSTransactions, conf.MaxFDTransactions, conf.MaxTransmissions,
		conf.MaxTransmissionsInGroup, conf.MaxReceptions, conf.MaxReceptionsInGroup}, conf.PrioritizedGroups, mcdataTopGroupPriority)
}

// ------------------------------------------------------------------------------
// Helper: the prioritized groups of a UE: those of the master document, else the user's groups of the service, the
// first at the top priority and each further one a step lower.
func uePriorities(configured []UEGroupPriority, groups []string, top int) []UEGroupPriority {
	if len(configured) > 0 {
		return configured
	}
	var out []UEGroupPriority
	for index, group := range groups {
		out = append(out, UEGroupPriority{Group: group, Priority: max(top-index, 0)})
	}
	return out
}

// ------------------------------------------------------------------------------
// Helper: the user's groups that support an MC service.
func (svc *service) serviceGroups(user User, supports func(Group) bool) []string {
	var out []string
	for _, id := range user.Groups {
		if group, ok := svc.cfg.groupByID(id); ok && supports(group) {
			out = append(out, id)
		}
	}
	return out
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 9.2.2.1 and 10.2.2.1: the elements the MCVideo and MCData documents share.
type ueIDXML struct {
	InstanceIDs []string `xml:"Instance-ID-URN"`
}

type ueOnNetworkXML struct {
	IPv6Preferred bool `xml:"IPv6Preferred"`
	RelayService  bool `xml:"Relay-Service"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.2.2.3: the <mcvideo-UE-configuration> document, with the element names of the schema
// ("MCVIDEO", where the text has "MCVideo").
type mcvideoUEConfigXML struct {
	XMLName xml.Name `xml:"urn:3gpp:mcvideo:mcvideoUEConfig:1.0 mcvideo-UE-configuration"`
	Domain  string   `xml:"domain,attr"`
	UEID    *ueIDXML `xml:"mcvideo-UE-id,omitempty"`
	Name    string   `xml:"name,omitempty"`
	Common  struct {
		N10       int `xml:"MCVIDEO-Private-Call>Max-Simul-Call-Nc10"`
		GroupCall struct {
			N4         int                  `xml:"Max-Simul-Call-Nc4"`
			N5         int                  `xml:"Max-Simul-Trans-Nc5"`
			Priorities []mcvideoUEGroupPrio `xml:"Prioritized-MCVIDEO-Group>MCVIDEO-Group-Priority"`
		} `xml:"MCVIDEO-Group-Call"`
	} `xml:"common"`
	OnNetwork ueOnNetworkXML `xml:"on-network"`
	// The schema requires it, the text does not (schemas/mcvideo-ue-config.xsd): empty.
	AnyExt struct{} `xml:"anyExt"`
}

type mcvideoUEGroupPrio struct {
	Group     string `xml:"MCVIDEO-Group-ID"`
	Hierarchy int    `xml:"group-priority-hierarchy"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.2.2.3: the <mcdata-UE-configuration> document, with the element names of the schema
// (<Max-Simul-Data-Reception-Nc4>, where the text has "Receptions").
type mcdataUEConfigXML struct {
	XMLName xml.Name `xml:"urn:3gpp:mcdata:mcdataUEConfig:1.0 mcdata-UE-configuration"`
	Domain  string   `xml:"domain,attr"`
	UEID    *ueIDXML `xml:"mcdata-UE-id,omitempty"`
	Name    string   `xml:"name,omitempty"`
	Common  struct {
		SDS struct {
			N4         int                 `xml:"Max-Simul-SDS-Txns-Nc4"`
			Priorities []mcdataUEGroupPrio `xml:"SDS-Presentation-Priority>MCData-Group-Priority"`
		} `xml:"short-data-service"`
		FD struct {
			N4         int                 `xml:"Max-Simul-FD-Txns-Nc4"`
			Priorities []mcdataUEGroupPrio `xml:"FD-Presentation-Priority>MCData-Group-Priority"`
		} `xml:"file-distribution"`
		Conversation struct {
			Priorities []mcdataUEGroupPrio `xml:"Conversation-Presentation-Priority>MCData-Group-Priority"`
		} `xml:"conversation-management"`
		Transmission struct {
			N4         int                 `xml:"Max-Simul-Data-Transmissions-Nc4"`
			N5         int                 `xml:"Max-Data-Transmissions-In-Group-Nc5"`
			Priorities []mcdataUEGroupPrio `xml:"Data-Presentation-Priority>MCData-Group-Priority"`
		} `xml:"transmission-control"`
		Reception struct {
			N4 int `xml:"Max-Simul-Data-Reception-Nc4"`
			N5 int `xml:"Max-Data-Receptions-In-Group-Nc5"`
		} `xml:"reception-control"`
	} `xml:"common"`
	OnNetwork ueOnNetworkXML `xml:"on-network"`
	// The schema requires it, the text does not (schemas/mcdata-ue-config.xsd): empty.
	AnyExt struct{} `xml:"anyExt"`
}

type mcdataUEGroupPrio struct {
	Group     string `xml:"MCData-Group-ID"`
	Hierarchy int    `xml:"group-priority-hierarchy"`
}

// ------------------------------------------------------------------------------
// Helper: the <...-UE-id> of a document for one UE, none without an instance ID.
func ueIDOf(instanceID string) *ueIDXML {
	if instanceID == "" {
		return nil
	}
	return &ueIDXML{InstanceIDs: []string{instanceID}}
}

// ------------------------------------------------------------------------------
// Helper: a document with its XML declaration.
func marshalUEConfig(doc any) ([]byte, bool, error) {
	raw, err := xml.Marshal(doc)
	if err != nil {
		return nil, false, err
	}
	return append([]byte(xml.Header), raw...), true, nil
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.2.1A: the CMS generates the MCVideo UE configuration document of a user's UE from the master
// document. As for MCPTT, there is none (false) without a prioritized group, which the schema requires.
func (svc *service) mcvideoUEConfigDocument(user User, instanceID string) ([]byte, bool, error) {
	conf := svc.cfg.MCVideoUEConfig
	if conf == nil {
		conf = &MCVideoUEConfig{}
	}
	groups := svc.serviceGroups(user, func(group Group) bool { return group.MCVideo != nil })
	priorities := uePriorities(conf.PrioritizedGroups, groups, mcvideoTopGroupPriority)
	if len(priorities) == 0 {
		return nil, false, nil
	}
	doc := mcvideoUEConfigXML{Domain: svc.cfg.Domain, Name: conf.Name, UEID: ueIDOf(instanceID)}
	doc.Common.N10 = orDefault(conf.MaxPrivateCallsNc10, 2)
	doc.Common.GroupCall.N4 = orDefault(conf.MaxGroupCallsNc4, 3)
	doc.Common.GroupCall.N5 = orDefault(conf.MaxTransmissionsNc5, 5)
	for _, entry := range priorities {
		doc.Common.GroupCall.Priorities = append(doc.Common.GroupCall.Priorities, mcvideoUEGroupPrio{entry.Group, entry.Priority})
	}
	doc.OnNetwork.IPv6Preferred = conf.IPv6Preferred
	return marshalUEConfig(doc)
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.2.1A: the CMS generates the MCData UE configuration document of a user's UE from the master
// document; none without a prioritized group, as for MCVideo.
func (svc *service) mcdataUEConfigDocument(user User, instanceID string) ([]byte, bool, error) {
	conf := svc.cfg.MCDataUEConfig
	if conf == nil {
		conf = &MCDataUEConfig{}
	}
	groups := svc.serviceGroups(user, func(group Group) bool { return group.MCData != nil })
	var priorities []mcdataUEGroupPrio
	for _, entry := range uePriorities(conf.PrioritizedGroups, groups, mcdataTopGroupPriority) {
		priorities = append(priorities, mcdataUEGroupPrio{entry.Group, entry.Priority})
	}
	if len(priorities) == 0 {
		return nil, false, nil
	}
	doc := mcdataUEConfigXML{Domain: svc.cfg.Domain, Name: conf.Name, UEID: ueIDOf(instanceID)}
	common := &doc.Common
	common.SDS.N4, common.FD.N4 = orDefault(conf.MaxSDSTransactions, 5), orDefault(conf.MaxFDTransactions, 5)
	common.Transmission.N4, common.Transmission.N5 = orDefault(conf.MaxTransmissions, 5), orDefault(conf.MaxTransmissionsInGroup, 5)
	common.Reception.N4, common.Reception.N5 = orDefault(conf.MaxReceptions, 5), orDefault(conf.MaxReceptionsInGroup, 5)
	common.SDS.Priorities, common.FD.Priorities = priorities, priorities
	common.Conversation.Priorities, common.Transmission.Priorities = priorities, priorities
	doc.OnNetwork.IPv6Preferred = conf.IPv6Preferred
	return marshalUEConfig(doc)
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.2.1A, 9.2.1A, 10.2.1A and 6.3.3.3: the handler of the GET of a UE configuration document at
// CMSXCAPROOTURI/<AUID>/users/<MC service ID>/<MCSUEID>, under the configuration management scope of its service (TS
// 33.180 clause 5.1.3.1): a user reads the documents of its own UEs, a configuration manager any user's.
func (svc *service) getUEConfig(auid string) http.HandlerFunc {
	usage := ueConfigUsages[auid]
	return func(writer http.ResponseWriter, request *http.Request) {
		claims, ok := svc.authenticateBearer(writer, request)
		if !ok || !requireScope(writer, claims, usage.scope) {
			return
		}
		id := request.PathValue("xui")
		user, found := svc.siteUser("mcptt_id", claims.MCPTTID)
		if !(found && id != "" && usage.id(user) == id) && id != claims.MCPTTID && !svc.configManager(claims.MCPTTID) {
			writeJSON(writer, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		raw, status := svc.ueConfigFor(auid, id, request.PathValue("document"))
		if status != http.StatusOK {
			writeJSON(writer, status, map[string]string{"error": http.StatusText(status)})
			return
		}
		writeDocument(writer, request, raw, usage.mime)
	}
}

// ------------------------------------------------------------------------------
// Helper: the UE configuration document of a user's UE by the document name, with the HTTP status.
func (svc *service) ueConfigFor(auid, id, name string) ([]byte, int) {
	usage := ueConfigUsages[auid]
	user, found := svc.siteUser(usage.idKey, id)
	if !found || id == "" {
		return nil, http.StatusNotFound
	}
	instanceID, ok := user.ueDocument(auid, name)
	if !ok {
		return nil, http.StatusNotFound
	}
	// The document an administrator provisioned for this UE, else the one generated from the master document.
	if record, stored := svc.storedDocument(cmsDocumentKey(auid, id, name), ""); stored {
		return record.XML, http.StatusOK
	}
	raw, ok, err := usage.generate(svc, user, instanceID)
	if err != nil {
		return nil, http.StatusInternalServerError
	}
	if !ok {
		return nil, http.StatusNotFound
	}
	return raw, http.StatusOK
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.2.2.3, 9.2.2.3 and 10.2.2.3: checkUEConfigDocuments validates the UE configuration documents the
// CMS generates from its configuration, one per provisioned UE (and the document without a UE ID).
func (svc *service) checkUEConfigDocuments() error {
	for auid, usage := range ueConfigUsages {
		_, schema := cmsDocumentType(auid)
		for _, user := range svc.cfg.Users {
			if usage.id(user) == "" {
				continue
			}
			for _, id := range append([]string{""}, user.UEs...) {
				raw, ok, err := usage.generate(svc, user, id)
				if err == nil && ok {
					err = schemaError(schema.validate(raw))
				}
				if err != nil {
					return fmt.Errorf("UE configuration document (%s) of %s: %w", auid, usage.id(user), err)
				}
			}
		}
	}
	return nil
}
