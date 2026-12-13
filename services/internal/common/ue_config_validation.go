//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The validation constraints of an MCPTT UE configuration document an administrator provisions for a UE.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19) clause 8.2.2.6, TS 23.003 clause 13.8, RFC 4122, RFC 4825.
package common

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Helper: an instance ID: the IMEI of TS 23.003 clause 13.8 (TAC, SNR, spare digit), or a UUID (RFC 4122).
var instanceIDForm = regexp.MustCompile(`^(?i:urn:gsma:imei:\d{8}-\d{6}-\d|urn:uuid:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$`)

// Helper: the 8 digits of a TAC and the 6 digits of an SNR (TS 23.003).
var (
	tacForm = regexp.MustCompile(`^\d{8}$`)
	snrForm = regexp.MustCompile(`^\d{6}$`)
)

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.2.2.6: ueConfigConstraints checks the document before its schema, whose types would answer
// some of these values with <schema-validation-error> in place of <constraint-failure>. xui is the XUI of the document
// URI and domain the MC system's. An element or attribute that is missing, other than <common> and <on-network>, is
// left to the schema. The text's conditions for <Max-Simul-Call-N10> ("less than 1 and greater than 4") and
// <group-priority-hierarchy> ("less than 8 and greater than or equal to 0") cannot be meant: 1 to 4 and 0 to 7 are the
// values allowed, as for the master document (MCPTTUEConfig.validate).
func ueConfigConstraints(usage ueConfigUsage, raw []byte, xui, domain string) error {
	root, err := parseXMLTree(raw)
	if err != nil {
		return xcapFail(409, "not-well-formed", err.Error())
	}
	if root.Name.Space != usage.namespace || root.Name.Local != usage.root {
		return nil
	}
	if value, ok := root.attr("XUI-URI"); ok && value != xui {
		return constraintFailure("invalid XUI")
	}
	count := map[string]int{}
	for _, node := range root.Children {
		count[node.Name.Local]++
	}
	if count["common"] != 1 || count["on-network"] != 1 {
		return constraintFailure("semantic error")
	}
	if name, ok := root.attr("domain"); ok && !strings.EqualFold(name, domain) {
		if len(name) > 253 || !domainNameForm.MatchString(name) {
			return constraintFailure("syntactically incorrect domain name")
		}
		return constraintFailure("unknown domain name")
	}
	return ueConfigValues(usage, root)
}

// ------------------------------------------------------------------------------
// Helper: the values of the elements below node, each with its own rule.
func ueConfigValues(usage ueConfigUsage, node *xmlNode) error {
	inRange := func(text string, low, high int) bool {
		value, err := strconv.Atoi(strings.TrimPrefix(text, "+"))
		return err == nil && value >= low && value <= high
	}
	for _, item := range node.Children {
		if item.Name.Space != usage.namespace {
			continue
		}
		text, refused := strings.TrimSpace(item.Text), ""
		switch item.Name.Local {
		case "Instance-ID-URN":
			if !instanceIDForm.MatchString(text) {
				refused = "syntactically incorrect Instance ID URN: " + text
			}
		case "TAC":
			if !tacForm.MatchString(text) {
				refused = "syntactically incorrect Type Allocation Code: " + text
			}
		case "SNR":
			if !snrForm.MatchString(text) {
				refused = "syntactically incorrect Serial Number: " + text
			}
		case "Low-SNR", "High-SNR":
			if !snrForm.MatchString(text) {
				refused = "syntactically incorrect Serial Number range: " + text
			}
		case "Max-Simul-Call-N10":
			if !inRange(text, 1, 4) {
				refused = "element value out of range"
			}
		case "Max-Simul-Call-N4", "Max-Simul-Trans-N5", "Max-Simul-Call-Nc10", "Max-Simul-Call-Nc4", "Max-Simul-Trans-Nc5":
			if !inRange(text, 1, 1<<31-1) {
				refused = "element value out of range"
			}
		case "group-priority-hierarchy":
			if !inRange(text, 0, usage.topPriority) {
				refused = "element value out of range"
			}
		case "MCPTT-Group-ID", "MCVIDEO-Group-ID", "MCData-Group-ID":
			if parsed, err := url.Parse(text); err != nil || parsed.Scheme == "" || parsed.Opaque+parsed.Host+parsed.Path == "" ||
				strings.ContainsAny(text, " \t\r\n") {
				refused = "semantic error"
			}
		case "Relay-Service", "IPv6Preferred":
			if text != "true" && text != "false" {
				refused = "element value out of range"
			}
		}
		if refused != "" {
			return constraintFailure(refused)
		}
		if err := ueConfigValues(usage, item); err != nil {
			return err
		}
	}
	return nil
}
