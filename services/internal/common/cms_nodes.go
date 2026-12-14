//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// XCAP requests of the CMS that name a part of a configuration management document (a node selector after "/~~/"): the
// fetch, creation, replacement and deletion of an element or an attribute, and the fetch of the namespace bindings
// (TS 24.484 clauses 6.3.6 to 6.3.12). Each is made of the requests for the whole document: the document is read with
// the sender's GET, changed here, and stored with the PUT of the document, which checks the sender's rights, the schema
// and the validation constraints as for any document.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), RFC 4825.
package common

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	xcapElementMIME   = "application/xcap-el+xml"
	xcapAttributeMIME = "application/xcap-att+xml"
)

// ------------------------------------------------------------------------------
// cmsDocumentType gives the MIME type and the schema of the documents of an AUID.
func cmsDocumentType(auid string) (string, *documentSchema) {
	switch auid {
	case mcpttProfileAUID:
		return userProfileMIME, userProfileSchema
	case mcvideoProfileAUID:
		return mcvideoProfileMIME, mcvideoProfileSchema
	case mcdataProfileAUID:
		return mcdataProfileMIME, mcdataProfileSchema
	case locationConfigAUID:
		return locationConfigMIME, locationConfigSchema
	case ueInitConfigAUID:
		return ueInitConfigMIME, ueInitConfigSchema
	case mcpttUEConfigAUID:
		return mcpttUEConfigMIME, mcpttUEConfigSchema
	case mcvideoUEConfigAUID:
		return mcvideoUEConfigMIME, mcvideoUEConfigSchema
	case mcdataUEConfigAUID:
		return mcdataUEConfigMIME, mcdataUEConfigSchema
	case "org.3gpp.mcptt.service-config":
		return "application/vnd.3gpp.mcptt-service-config+xml", mcpttServiceConfigSchema
	case "org.3gpp.mcvideo.service-config":
		return "application/vnd.3gpp.mcvideo-service-config+xml", mcvideoServiceConfigSchema
	case "org.3gpp.mcdata.service-config":
		return "application/vnd.3gpp.mcdata-service-config+xml", mcdataServiceConfigSchema
	}
	return "", nil
}

// ------------------------------------------------------------------------------
// ownAliasKey marks, in the context of the PUT of a user profile document made here, a change of the sender's own
// <alias-entry> elements only (ownAliasChange).
type ownAliasKey struct{}

// ------------------------------------------------------------------------------
// Helper: whether the sender may store the document of a request: a configuration manager, or the user itself for its
// own aliases.
func (svc *service) mayStoreDocument(request *http.Request, claims TokenClaims) bool {
	return request.Context().Value(ownAliasKey{}) != nil || svc.configManager(claims.MCPTTID)
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.3.2.11, 9.3.2.11 and 10.3.2.11, 1): the user of a user profile document may "create, modify, or
// delete <alias-entry> child elements of the <UserAlias> elements" when the access permissions allow operations on
// its own data (<allow-any-operation-own-data>). This system has no Access Permissions document: the user's
// alias_management setting, or <allow-create-delete-user-alias> of the MCPTT user profile stored for it, is that rule. The node must be an <alias-entry> of the profile, or an attribute of one, named
// in full.
func (svc *service) ownAliasChange(request *http.Request, auid, xui string, root *xmlNode, sel nodeSelector) bool {
	service, ok := map[string]string{mcpttProfileAUID: "mcptt_id", mcvideoProfileAUID: "mcvideo_id",
		mcdataProfileAUID: "mcdata_id"}[auid]
	if !ok || len(sel.steps) != 4 {
		return false
	}
	for index, local := range []string{root.Name.Local, "Common", "UserAlias", "alias-entry"} {
		if sel.steps[index].any || sel.steps[index].name != (xml.Name{Space: root.Name.Space, Local: local}) {
			return false
		}
	}
	token, ok := bearerToken(request.Header.Get("Authorization"))
	if !ok {
		return false
	}
	claims, err := VerifyAccessToken(token, svc.verificationKey, svc.cfg.Issuer, svc.cfg.ServerClientID, svc.now())
	own := map[string]string{"mcptt_id": claims.MCPTTID, "mcvideo_id": claims.MCVideoID, "mcdata_id": claims.MCDataID}[service]
	if err != nil || own == "" || own != xui {
		return false
	}
	user, known := svc.siteUser(service, own)
	return known && svc.effectiveUser(user).AliasManagement
}

// ------------------------------------------------------------------------------
// cmsReply keeps the answer to a request made here for a whole document.
type cmsReply struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (reply *cmsReply) Header() http.Header { return reply.header }

func (reply *cmsReply) WriteHeader(status int) {
	if reply.status == 0 {
		reply.status = status
	}
}

func (reply *cmsReply) Write(raw []byte) (int, error) {
	reply.WriteHeader(http.StatusOK)
	return reply.body.Write(raw)
}

// ------------------------------------------------------------------------------
// Helper: gives the answer for the whole document as the answer to the request, for one that failed.
func (reply *cmsReply) forward(writer http.ResponseWriter) {
	for name, values := range reply.header {
		writer.Header()[name] = values
	}
	writer.WriteHeader(reply.status)
	_, _ = writer.Write(reply.body.Bytes())
}

// ------------------------------------------------------------------------------
// Helper: makes a request for the document of a node request, with the sender's credentials.
func documentRequest(documents http.Handler, request *http.Request, ctx context.Context, method string, header http.Header, body []byte) *cmsReply {
	inner := request.Clone(ctx)
	inner.Method, inner.URL.RawQuery = method, ""
	inner.URL.Path, _ = splitXCAP(request.URL.Path)
	inner.URL.RawPath, _ = splitXCAP(request.URL.RawPath)
	inner.RequestURI = ""
	inner.Body, inner.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	for _, name := range []string{"If-Match", "If-None-Match", "Content-Type", "Content-Length"} {
		inner.Header.Del(name)
	}
	for name, values := range header {
		inner.Header[name] = values
	}
	reply := &cmsReply{header: http.Header{}}
	documents.ServeHTTP(reply, inner)
	return reply
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.6.3 to 6.3.12.3: cmsNodes answers a request with a node selector and hands the others to
// documents.
func (svc *service) cmsNodes(documents http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		document, selector := splitXCAP(request.URL.Path)
		if selector == "" {
			documents.ServeHTTP(writer, request)
			return
		}
		if !slices.Contains([]string{http.MethodGet, http.MethodPut, http.MethodDelete}, request.Method) {
			writer.Header().Set("Allow", "GET, PUT, DELETE")
			writeJSON(writer, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, 64<<10))
		if err != nil {
			writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]string{"error": "too_large"})
			return
		}
		// Another change between the read and the store is seen by the entity tag: the request is made on the new document.
		for attempt := 0; ; attempt++ {
			if svc.cmsNode(documents, writer, request, document, selector, body, attempt < 4) {
				return
			}
		}
	})
}

// ------------------------------------------------------------------------------
// Helper: one attempt at a node request; false when the document changed meanwhile and the caller retries (again).
func (svc *service) cmsNode(documents http.Handler, writer http.ResponseWriter, request *http.Request, document, selector string, body []byte, again bool) bool {
	served := documentRequest(documents, request, request.Context(), http.MethodGet, nil, nil)
	if served.status == http.StatusNotFound && request.Method == http.MethodPut {
		// RFC 4825 section 8.2.1: the parent of the node does not exist.
		writeXCAPError(writer, xcapFail(http.StatusConflict, "no-parent", "the document does not exist"))
		return true
	}
	if served.status != http.StatusOK {
		served.forward(writer)
		return true
	}
	raw, etag := served.body.Bytes(), served.header.Get("ETag")
	root, sel, err := cmsSelector(raw, selector, request.URL.RawQuery)
	if err != nil {
		writeXCAPError(writer, err)
		return true
	}
	if !cmsPreconditions(writer, request, raw) {
		return true
	}
	if request.Method == http.MethodGet {
		fetchCMSNode(writer, root, sel, etag)
		return true
	}
	if sel.namespace { // RFC 4825 section 7.10: namespace bindings are only read
		writer.Header().Set("Allow", "GET")
		writeJSON(writer, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return true
	}
	auid, rest, _ := strings.Cut(strings.TrimPrefix(document, "/xcap-root/"), "/")
	mime, schema := cmsDocumentType(auid)
	ctx := request.Context()
	if parts := strings.Split(rest, "/"); len(parts) == 3 && svc.ownAliasChange(request, auid, parts[1], root, sel) {
		ctx = context.WithValue(ctx, ownAliasKey{}, true)
	}
	created := false
	if request.Method == http.MethodPut {
		created, err = putCMSNode(root, sel, body, request.Header.Get("Content-Type"), schema)
	} else if err = xcapDelete(root, sel); err == nil && nodeSelected(root, sel) {
		// RFC 4825 section 8.4: a node selector that then selects another node.
		err = xcapFail(http.StatusConflict, "cannot-delete", "the node selector selects another node after the deletion")
	}
	if err != nil {
		writeXCAPError(writer, err)
		return true
	}
	stored := documentRequest(documents, request, ctx, http.MethodPut,
		http.Header{"Content-Type": {mime}, "If-Match": {etag}}, root.serialize())
	if stored.status == http.StatusPreconditionFailed && again {
		return false
	}
	if stored.status >= http.StatusMultipleChoices {
		stored.forward(writer)
		return true
	}
	writer.Header().Set("ETag", stored.header.Get("ETag"))
	if created {
		writer.WriteHeader(http.StatusCreated)
		return true
	}
	writer.WriteHeader(http.StatusOK)
	return true
}

// ------------------------------------------------------------------------------
// RFC 4825 sections 6.3 and 6.4: the parsed document and the node selector. A name without a prefix is in the default
// document namespace of the application usage (TS 24.484 clauses 7.4.2.4, x.2.2.4, x.3.2.4 and x.4.2.4), the one of
// the root element.
func cmsSelector(raw []byte, selector, query string) (*xmlNode, nodeSelector, error) {
	root, err := parseXMLTree(raw)
	if err != nil {
		return nil, nodeSelector{}, err
	}
	query, err = url.PathUnescape(query)
	if err != nil {
		return nil, nodeSelector{}, xcapFail(http.StatusBadRequest, "", "malformed query")
	}
	bindings, err := parseXMLNSQuery(query)
	if err != nil {
		return nil, nodeSelector{}, err
	}
	sel, err := parseNodeSelector(selector, bindings, root.Name.Space)
	return root, sel, err
}

// ------------------------------------------------------------------------------
// Helper: whether a node selector selects something.
func nodeSelected(root *xmlNode, sel nodeSelector) bool {
	found := sel.locate(root)
	if sel.attribute.Local == "" {
		return len(found) > 0
	}
	return slices.ContainsFunc(found, func(node *xmlNode) bool { _, ok := node.attrNamed(sel.attribute); return ok })
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.8.3, 6.3.11.3 and 6.3.12.3: an element, an attribute (its value as it stands in XML, RFC 4825
// section 7.9) or the namespace bindings, with the entity tag of the document (RFC 4825 section 7.11).
func fetchCMSNode(writer http.ResponseWriter, root *xmlNode, sel nodeSelector, etag string) {
	mime, body, err := xcapFetch(root, sel)
	if err != nil {
		writeXCAPError(writer, err)
		return
	}
	if sel.attribute.Local != "" {
		body = []byte(escapeAttr(string(body)))
	}
	writer.Header().Set("ETag", etag)
	writer.Header().Set("Cache-Control", "private, no-cache")
	writer.Header().Set("Content-Type", mime)
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(body)
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.6.3 and 6.3.9.3 with RFC 4825 section 8.2: creates or replaces an element or an attribute in
// the tree; created reports whether it is new.
func putCMSNode(root *xmlNode, sel nodeSelector, body []byte, contentType string, schema *documentSchema) (created bool, err error) {
	if sel.attribute.Local != "" {
		if mediaType(contentType) != xcapAttributeMIME {
			return false, xcapFail(http.StatusUnsupportedMediaType, "", "unsupported_media_type")
		}
		quoted, err := parseXMLTree([]byte(`<value of="` + strings.ReplaceAll(string(body), `"`, "&#34;") + `"/>`))
		if err != nil || len(quoted.Attr) != 1 {
			return false, xcapFail(http.StatusConflict, "not-xml-att-value", "the body is not an attribute value")
		}
		created, err = xcapPut(root, sel, []byte(quoted.Attr[0].Value))
		if err == nil && !nodeSelected(root, sel) {
			err = xcapFail(http.StatusConflict, "cannot-insert", "the node selector does not select the attribute after the change")
		}
		return created, err
	}
	if mediaType(contentType) != xcapElementMIME {
		return false, xcapFail(http.StatusUnsupportedMediaType, "", "unsupported_media_type")
	}
	fragment, err := parseXMLTree(body)
	if err != nil {
		return false, xcapFail(http.StatusConflict, "not-xml-frag", "the body is not one XML element")
	}
	adoptNamespace(fragment, root.Name.Space)
	if created, err = xcapPut(root, sel, fragment.serialize()); err != nil {
		return false, err
	}
	found := sel.locate(root)
	if len(found) != 1 {
		return false, xcapFail(http.StatusConflict, "cannot-insert", "the node selector does not select the element after the change")
	}
	if created && sel.steps[len(sel.steps)-1].position == 0 {
		placeElement(root, found[0], schema)
	}
	return created, nil
}

// ------------------------------------------------------------------------------
// Helper: an element of a fragment without any namespace is taken in the default document namespace.
func adoptNamespace(node *xmlNode, space string) {
	if node.Name.Space == "" {
		node.Name.Space = space
	}
	for _, childNode := range node.Children {
		adoptNamespace(childNode, space)
	}
}

// ------------------------------------------------------------------------------
// Helper: the place of a new element that its node selector leaves open: after the last sibling of its name, or at the
// end (RFC 4825 section 8.2.3); where the document then does not conform to its schema, whose elements have an order,
// the last place where it does. Without such a place it stays, and the store reports the schema's error.
func placeElement(root, node *xmlNode, schema *documentSchema) {
	parent := node.Parent
	siblings := slices.DeleteFunc(slices.Clone(parent.Children), func(other *xmlNode) bool { return other == node })
	first := len(siblings)
	for index, other := range siblings {
		if other.Name == node.Name {
			first = index + 1
		}
	}
	places := []int{first}
	for index := len(siblings); index >= 0; index-- {
		if index != first {
			places = append(places, index)
		}
	}
	for _, place := range places {
		parent.Children = slices.Insert(slices.Clone(siblings), place, node)
		if schema.validate(root.serialize()) == nil {
			return
		}
	}
	parent.Children = slices.Insert(slices.Clone(siblings), first, node)
}
