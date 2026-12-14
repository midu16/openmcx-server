//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The validation constraints of a service configuration document: what its schema does not express. An MC service
// server refuses a document with such a value, and a server without a service configuration authorises nobody.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19) clauses 8.4.2.6, 9.4.2.6 and 10.4.2.6, RFC 4825, RFC 8101.
package common

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Helper: the xs:duration elements of each service configuration schema, by the namespace of its documents.
var serviceConfigDurations = map[string][]string{
	"urn:3gpp:ns:mcpttServiceConfig:1.0":   schemaDurations("mcptt-service-config.xsd"),
	"urn:3gpp:ns:mcvideoServiceConfig:1.0": schemaDurations("mcvideo-service-config.xsd"),
	"urn:3gpp:ns:mcdataServiceConfig:1.0":  schemaDurations("mcdata-service-config.xsd"),
}

// Helper: the durations taken: "PT<h>H<m>M<n>S" of the rules' first sentence with any part left out, hence "PT<n>S" of
// the next one, the seconds with up to three decimals as the servers read them (src/protocol/profiles.cpp).
var serviceConfigDurationForm = regexp.MustCompile(`^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)(?:\.\d{1,3})?S)?$`)

// Helper: a domain name (RFC 1123 section 2.1 labels, separated by dots).
var domainNameForm = regexp.MustCompile(`^(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$`)

// ------------------------------------------------------------------------------
// Helper: the names of the xs:duration elements of an embedded schema.
func schemaDurations(file string) []string {
	raw, err := schemaFS.ReadFile("schemas/" + file)
	if err != nil {
		panic(err) // an embedded file
	}
	var names []string
	for _, found := range regexp.MustCompile(`<xs:element name="([^"]+)" type="xs:duration"`).FindAllSubmatch(raw, -1) {
		names = append(names, string(found[1]))
	}
	return names
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.6, 9.4.2.6 and 10.4.2.6: serviceConfigConstraints checks a service configuration document
// after its schema; domain is the MC system's. The limits without a range in the text ("semantically valid" levels and
// queue depth) are the schema's.
func serviceConfigConstraints(raw []byte, domain string) error {
	root, err := parseXMLTree(raw)
	if err != nil {
		return xcapFail(409, "not-well-formed", err.Error())
	}
	ns := root.Name.Space
	params := child(root, ns, "service-configuration-params")
	if params == nil {
		return constraintFailure("The service-configuration-params element is missing")
	}

	// One of the seven choices: <common>, <on-network> and <off-network>, at least one and each at most once.
	count := map[string]int{}
	for _, node := range params.Children {
		if node.Name.Space == ns {
			count[node.Name.Local]++
		}
	}
	if count["common"]+count["on-network"]+count["off-network"] == 0 {
		return constraintFailure("A common, on-network or off-network element is required")
	}
	if count["common"] > 1 || count["on-network"] > 1 || count["off-network"] > 1 {
		return constraintFailure("No more than one common, on-network and off-network element allowed")
	}

	name, _ := params.attr("domain")
	if !strings.EqualFold(name, domain) {
		if len(name) > 253 || !domainNameForm.MatchString(name) {
			return constraintFailure("The domain attribute is not a domain name")
		}
		return constraintFailure("Unknown domain")
	}

	if on := child(params, ns, "on-network"); on != nil {
		if err := resourcePriorityConstraints(on, ns); err != nil {
			return err
		}
	}
	return serviceConfigValues(params, ns)
}

// ------------------------------------------------------------------------------
// Helper: the resource priorities of an <on-network>: a namespace and a level of RFC 8101, the emergency level at least
// the imminent peril one and that at least the normal one. The MCData document has them in its <anyExt>, which may be
// absent and otherwise contains all three (clause 10.4.2.1 item 4; the schema does not require them).
func resourcePriorityConstraints(on *xmlNode, ns string) error {
	holder := on
	if ns == "urn:3gpp:ns:mcdataServiceConfig:1.0" {
		if holder = child(on, ns, "anyExt"); holder == nil {
			return nil
		}
	}
	previous := 15
	for _, kind := range []string{"emergency", "imminent-peril", "normal"} {
		element := child(holder, ns, kind+"-resource-priority")
		if element == nil {
			return constraintFailure("The " + kind + "-resource-priority element is missing")
		}
		value := ""
		if space, level := child(element, ns, "resource-priority-namespace"), child(element, ns, "resource-priority-priority"); space != nil && level != nil {
			value = space.Text + "." + level.Text
		}
		_, level, err := splitResourcePriority(value)
		if err != nil {
			return constraintFailure(kind + "-resource-priority: " + err.Error())
		}
		if level > previous {
			return constraintFailure("The emergency resource priority must be at least the imminent peril one, which must be at least the normal one")
		}
		previous = level
	}
	return nil
}

// ------------------------------------------------------------------------------
// Helper: the values of the elements below node, each with its own rule, and no element twice in an <anyExt>, the one
// place where the schemas let an element repeat.
func serviceConfigValues(node *xmlNode, ns string) error {
	for index, item := range node.Children {
		if item.Name.Space != ns {
			continue
		}
		if node.Name.Local == "anyExt" && slices.ContainsFunc(node.Children[:index], func(other *xmlNode) bool { return other.Name == item.Name }) {
			return constraintFailure("Duplicate element " + item.Name.Local)
		}
		text := strings.TrimSpace(item.Text)
		switch {
		case slices.Contains(serviceConfigDurations[ns], item.Name.Local):
			// Clause 8.4.2.6: the <max-duration-without-floor-control> of the off-network private call is ignored.
			if item.Name.Local == "max-duration-without-floor-control" && node.Parent != nil && node.Parent.Name.Local == "off-network" {
				continue
			}
			if !serviceConfigDuration(text) {
				return constraintFailure(item.Name.Local + " is not a duration of the form PT<n>S")
			}
		case item.Name.Local == "min-length-alias":
			if value, err := strconv.Atoi(strings.TrimPrefix(text, "+")); err != nil || value > 255 {
				return constraintFailure("min-length-alias is greater than 255")
			}
		case node.Name.Local == "default-prose-per-packet-priority" && len(item.Children) == 0:
			if value, err := strconv.Atoi(strings.TrimPrefix(text, "+")); err != nil || value < 1 || value > 8 {
				return constraintFailure(fmt.Sprintf("%s is not a ProSe per-packet priority (1 to 8)", item.Name.Local))
			}
		case node.Name.Local == "default-pqi" && len(item.Children) == 0:
			value, err := strconv.Atoi(strings.TrimPrefix(text, "+"))
			if err != nil || !(value >= 21 && value <= 26 || value >= 55 && value <= 61 || value >= 90 && value <= 93) {
				return constraintFailure(item.Name.Local + " is not a PQI of 21-26, 55-61 or 90-93")
			}
		}
		if err := serviceConfigValues(item, ns); err != nil {
			return err
		}
	}
	return nil
}

// ------------------------------------------------------------------------------
// Helper: whether a duration is one the servers read: the form above with at least one part, each within 32 bits.
func serviceConfigDuration(text string) bool {
	found := serviceConfigDurationForm.FindStringSubmatch(text)
	if found == nil || text == "PT" {
		return false
	}
	for _, part := range found[1:] {
		if part == "" {
			continue
		}
		if _, err := strconv.ParseUint(part, 10, 32); err != nil {
			return false
		}
	}
	return true
}
