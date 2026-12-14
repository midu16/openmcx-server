//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The checks the CMS makes on the document URI of an XCAP request before any document is looked up: its application
// usage (AUID) and the tree of a service configuration document.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), RFC 4825.
package common

import (
	"net/http"
	"strings"
)

// ------------------------------------------------------------------------------
// The AUIDs of the configuration management documents of TS 24.484 (clauses 7.2.2.2, 7.4.2.2, x.2.2.2, x.3.2.2 and
// x.4.2.2 of 8 to 10), and "xcap-caps", which RFC 4825 section 12 gives every XCAP server. One this CMS has no document
// of is answered 404: the AUID is right, the document does not exist.
var cmsAUIDs = map[string]bool{
	ueInitConfigAUID: true, locationConfigAUID: true, "xcap-caps": true,
	mcpttUEConfigAUID: true, "org.3gpp.mcptt.user-profile": true, "org.3gpp.mcptt.service-config": true,
	mcvideoUEConfigAUID: true, "org.3gpp.mcvideo.user-profile": true, "org.3gpp.mcvideo.service-config": true,
	mcdataUEConfigAUID: true, "org.3gpp.mcdata.user-profile": true, "org.3gpp.mcdata.service-config": true,
}

// ------------------------------------------------------------------------------
// checkCMSDocumentURI answers a request whose document URI breaks a rule of the validation constraints with 409 and
// <constraint-failure>, once the sender is authenticated, and hands the others to next:
//   - an AUID none of the application usages has (TS 24.484 clauses 7.4.2.6, 8.2.2.6, 8.4.2.6, 9.4.2.6 and 10.4.2.6,
//     first rule);
//   - an XUI for an MCVideo or MCData service configuration document, which is a global document (clauses 9.4.2.6 and
//     10.4.2.6, second rule; clause 8.4.2.6 has no such rule, so MCPTT stays 404);
//   - an XUI other than that of the UE the MCS UE initial configuration document is named by (clause 7.2.2.6, second
//     rule).
func (svc *service) checkCMSDocumentURI(next http.Handler) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		auid, rest, _ := strings.Cut(strings.TrimPrefix(request.URL.Path, "/xcap-root/"), "/")
		var refused error
		if !cmsAUIDs[auid] {
			refused = constraintFailure("invalid application id used")
		} else if (auid == "org.3gpp.mcvideo.service-config" || auid == "org.3gpp.mcdata.service-config") &&
			strings.HasPrefix(rest, "users/") {
			refused = constraintFailure("invalid XUI")
		} else if document, _ := splitXCAP(rest); auid == ueInitConfigAUID {
			if parts := strings.Split(document, "/"); len(parts) == 3 && parts[0] == "users" && parts[1] != ueInitConfigXUI(parts[2]) {
				refused = constraintFailure("invalid XUI")
			}
		}
		if refused == nil {
			next.ServeHTTP(writer, request)
			return
		}
		if _, ok := svc.authenticateBearer(writer, request); ok {
			writeXCAPError(writer, refused)
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.3.2.6 and 9.3.2.6: the document name of a stored user profile document complies with
// <prefix><profile-index>.xml, where the index is an unsigned number; another one is answered 409.
func profileNameConstraint(name, prefix string) error {
	index, ok := strings.CutPrefix(name, prefix)
	if ok {
		index, ok = strings.CutSuffix(index, ".xml")
	}
	if !ok || index == "" || strings.Trim(index, "0123456789") != "" {
		return constraintFailure("The user profile document name does not comply with the format: '" + prefix + "<profile-index>.xml'")
	}
	return nil
}
