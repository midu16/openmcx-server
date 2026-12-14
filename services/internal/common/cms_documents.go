//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Documents an authorised configuration management client stores at the CMS or deletes from it: the HTTP PUT of the
// MCData user profile, the MCPTT UE configuration and the location user configuration data document, and the HTTP
// DELETE of every document the CMS serves. (The PUT of the other documents: documents.go, mcvideo_profile_upload.go,
// service_config.go.)
//
// What a DELETE leaves:
//   - a user profile at another index than the configured one (user_profile_selection.go): nothing;
//   - the configured user profile or a location user configuration data document: no document. A GET is answered 404 and the servers
//     apply none of its rights (effectiveUser), until a PUT creates the document again or the user's configuration
//     changes, as a later change supersedes an uploaded document;
//   - a UE configuration or UE initial configuration document: the one generated from the master document (TS 24.484
//     clause 8.2.1A: "if the MCPTT administrator did not provision a specific MCPTT UE configuration document"; clause
//     7.2.1.1);
//   - a service configuration document: the one of the configuration. An MC service without a service configuration
//     serves nobody, so one request cannot take it away.
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), RFC 4825.
package common

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

const (
	mcpttProfileAUID   = "org.3gpp.mcptt.user-profile"
	mcvideoProfileAUID = "org.3gpp.mcvideo.user-profile"
	mcdataProfileAUID  = "org.3gpp.mcdata.user-profile"
)

// ------------------------------------------------------------------------------
// storedCMSDocument is a document stored through the CMS, or the mark of a deleted one. Base is the entity tag of the
// document of the configuration at that time: once the configuration gives another one, the record is dropped. Empty:
// the record stays whatever the configuration becomes.
type storedCMSDocument struct {
	XML     []byte `json:"xml,omitempty"`
	Base    string `json:"base,omitempty"`
	Deleted bool   `json:"deleted,omitempty"`
}

// ------------------------------------------------------------------------------
// cmsDocument is the document a request names, as the PUT and DELETE handlers need it.
type cmsDocument struct {
	key     string // of the record in svc.cmsDocs
	mime    string
	base    string
	current []byte // the document served; nil when it is deleted
	// Whether an administrator stored the document served; generated: whether one is generated in its place once it is
	// deleted.
	stored, generated bool
	// Whether it is a user profile at another index than the configured one (user_profile_selection.go), and the
	// document of the configured one, which settings_without_effect compares with.
	further     bool
	configured  []byte
	schema      *documentSchema
	constraints func(raw []byte) error
	// Whether the constraints are checked before the schema, whose types would otherwise answer first.
	constraintsFirst bool
	// Removes the document from where documents.go, mcvideo_profile_upload.go or service_config.go keep it.
	drop func() error
}

// ------------------------------------------------------------------------------
// Helper: the key of a document's record.
func cmsDocumentKey(auid, id, name string) string { return auid + "/" + id + "/" + name }

// ------------------------------------------------------------------------------
// Helper: the entity tag of a document of the configuration, the Base of a record.
func configuredETag(doc any) string {
	raw, err := xml.Marshal(doc)
	if err != nil {
		return ""
	}
	return documentETag(append([]byte(xml.Header), raw...))
}

// ------------------------------------------------------------------------------
// Helper: the record of a key while it is the latest change; base is the entity tag of the document of the
// configuration now.
func (svc *service) storedDocument(key, base string) (storedCMSDocument, bool) {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	record, ok := svc.cmsDocs[key]
	if !ok {
		return storedCMSDocument{}, false
	}
	if record.Base == "" || record.Base == base {
		return record, true
	}
	delete(svc.cmsDocs, key)
	if err := svc.saveCMSDocumentsLocked(); err != nil {
		svc.logEvent("cms_document_save_failed", map[string]any{"document": key, "error": err.Error()})
	}
	svc.logEvent("cms_document_superseded", map[string]any{"document": key})
	return storedCMSDocument{}, false
}

// ------------------------------------------------------------------------------
// Helper: stores the record of a key, or removes it (nil); on an error nothing has changed.
func (svc *service) setStoredDocument(key string, record *storedCMSDocument) error {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	previous, had := svc.cmsDocs[key]
	if record == nil && !had {
		return nil
	}
	if svc.cmsDocs == nil {
		svc.cmsDocs = map[string]storedCMSDocument{}
	}
	if record == nil {
		delete(svc.cmsDocs, key)
	} else {
		svc.cmsDocs[key] = *record
	}
	err := svc.saveCMSDocumentsLocked()
	if err != nil {
		if had {
			svc.cmsDocs[key] = previous
		} else {
			delete(svc.cmsDocs, key)
		}
	}
	return err
}

// ------------------------------------------------------------------------------
// Helper: the records persist in the CMS's data directory (atomically); the caller holds svc.mu.
func (svc *service) saveCMSDocumentsLocked() error {
	if svc.dataDir == "" {
		return nil
	}
	raw, err := json.Marshal(svc.cmsDocs)
	if err != nil {
		return fmt.Errorf("CMS documents: %w", err)
	}
	return writeFileAtomic(filepath.Join(svc.dataDir, "cms-documents.json"), raw)
}

// ------------------------------------------------------------------------------
// Helper: loads the records; none stored is not an error, a file that cannot be read or decoded is.
func (svc *service) loadCMSDocuments() error {
	if svc.dataDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(svc.dataDir, "cms-documents.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &svc.cmsDocs)
	}
	if err != nil {
		return fmt.Errorf("CMS documents: %w", err)
	}
	return nil
}

// ------------------------------------------------------------------------------
// Helper: whether an administrator deleted the user's profile document of a service: its AUID, the user's ID there and
// the entity tag of the configured profile.
func (svc *service) profileDeleted(auid, id, base string) bool {
	record, ok := svc.storedDocument(cmsDocumentKey(auid, id, ""), base)
	return ok && record.Deleted
}

// ------------------------------------------------------------------------------
// Helpers: profileDeleted of the MCPTT and the MCVideo user profile.
func (svc *service) mcpttProfileDeleted(user User) bool {
	return svc.profileDeleted(mcpttProfileAUID, user.MCPTTID, configuredETag(svc.servedProfileXML(user)))
}

func (svc *service) mcvideoProfileDeleted(user User) bool {
	if user.MCVideoID == "" {
		return false
	}
	generated, _, err := svc.generatedMCVideoProfile(user)
	return err == nil && svc.profileDeleted(mcvideoProfileAUID, user.MCVideoID, documentETag(generated))
}

// ------------------------------------------------------------------------------
// Helper: the record of the user's MCData user profile document: stored or deleted.
func (svc *service) storedMCDataProfile(user User) (storedCMSDocument, bool) {
	if user.MCDataID == "" {
		return storedCMSDocument{}, false
	}
	return svc.storedDocument(cmsDocumentKey(mcdataProfileAUID, user.MCDataID, ""), configuredETag(svc.mcdataProfileXML(user)))
}

// ------------------------------------------------------------------------------
// Helper: the record of the user's location user configuration data document, one for all MC service IDs of the user.
func (svc *service) storedLocationDocument(user User) (storedCMSDocument, bool) {
	return svc.storedDocument(locationDocumentKey(user), configuredETag(svc.locationConfigXML(user)))
}

func locationDocumentKey(user User) string {
	for _, id := range []string{user.MCPTTID, user.MCVideoID, user.MCDataID} {
		if id != "" {
			return cmsDocumentKey(locationConfigAUID, id, "")
		}
	}
	return ""
}

// ------------------------------------------------------------------------------
// Helper: resolves the document of a user that a request names, by its AUID, its XUI and its document name; false for
// one the CMS does not have.
func (svc *service) userCMSDocument(auid, id, name string) (cmsDocument, bool) {
	doc := cmsDocument{key: cmsDocumentKey(auid, id, "")}
	switch auid {
	case mcpttProfileAUID:
		user, ok := svc.siteUser("mcptt_id", id)
		if !ok {
			return doc, false
		}
		if name != profileDocumentName(user.profileIndex()) {
			return svc.furtherCMSDocument(auid, user, name)
		}
		doc.base = configuredETag(svc.servedProfileXML(user))
		doc.current, _ = svc.userProfileDocument(id)
		doc.drop = func() error {
			svc.mu.Lock()
			defer svc.mu.Unlock()
			delete(svc.profileDocs, id)
			delete(svc.profileBases, id)
			return svc.saveProfileDocumentsLocked()
		}
	case mcvideoProfileAUID:
		user, ok := svc.siteUser("mcvideo_id", id)
		if !ok || user.MCVideoID == "" {
			return doc, false
		}
		if name != mcvideoProfileDocumentName(user.profileIndex()) {
			return svc.furtherCMSDocument(auid, user, name)
		}
		generated, _, err := svc.generatedMCVideoProfile(user)
		if err != nil {
			return doc, false
		}
		doc.base = documentETag(generated)
		doc.current, _, _ = svc.mcvideoProfileDocument(id)
		doc.drop = func() error {
			svc.mu.Lock()
			defer svc.mu.Unlock()
			delete(svc.mcvideoProfileDocs, id)
			delete(svc.mcvideoProfileBases, id)
			return svc.saveMCVideoProfileDocumentsLocked()
		}
	case mcdataProfileAUID:
		user, ok := svc.siteUser("mcdata_id", id)
		if !ok || user.MCDataID == "" {
			return doc, false
		}
		if name != mcdataProfileDocumentName(user.profileIndex()) {
			return svc.furtherCMSDocument(auid, user, name)
		}
		doc.base = configuredETag(svc.mcdataProfileXML(user))
		doc.current, _, _ = svc.mcdataProfileDocument(id)
		doc.mime, doc.schema = mcdataProfileMIME, mcdataProfileSchema
		doc.constraints = func(raw []byte) error {
			if err := mcdataProfileConstraints(raw, id, name); err != nil {
				return err
			}
			return svc.preselectedConstraint(auid, user, name, raw)
		}
	case locationConfigAUID:
		user, ok := svc.userByServiceID(id)
		if !ok || name != locationDocumentName(user.profileIndex()) {
			return doc, false
		}
		doc.key, doc.base = locationDocumentKey(user), configuredETag(svc.locationConfigXML(user))
		doc.current, _ = svc.locationDocument(user)
		doc.mime, doc.schema = locationConfigMIME, locationConfigSchema
	case mcpttUEConfigAUID, mcvideoUEConfigAUID, mcdataUEConfigAUID:
		usage := ueConfigUsages[auid]
		user, ok := svc.siteUser(usage.idKey, id)
		if !ok || id == "" {
			return doc, false
		}
		if _, ok = user.ueDocument(auid, name); !ok {
			return doc, false
		}
		doc.key, doc.generated = cmsDocumentKey(auid, id, name), true
		doc.current, _ = svc.ueConfigFor(auid, id, name)
		doc.mime, doc.schema = cmsDocumentType(auid)
		doc.constraintsFirst = true
		doc.constraints = func(raw []byte) error { return ueConfigConstraints(usage, raw, id, svc.cfg.Domain) }
	case ueInitConfigAUID:
		if id != ueInitConfigXUI(name) {
			return doc, false
		}
		doc.key, doc.generated = cmsDocumentKey(auid, id, name), true
		if doc.current, _ = svc.ueInitConfigFor(name); doc.current == nil {
			return doc, false
		}
		doc.mime, doc.schema = cmsDocumentType(auid)
		doc.constraintsFirst = true
		doc.constraints = func(raw []byte) error { return svc.ueInitConfigConstraints(raw, id) }
	default:
		return doc, false
	}
	_, doc.stored = svc.storedDocument(doc.key, doc.base)
	return doc, true
}

// ------------------------------------------------------------------------------
// Helper: authenticates the sender of a PUT or a DELETE: a configuration manager (project policy), with the
// configuration management scope of the document's MC service (TS 33.180 clause 5.1.3.1); the location document and the
// MCS UE initial configuration document are common to the MC services and need none in particular. Answers the request when it is refused.
func (svc *service) cmsAdministrator(writer http.ResponseWriter, request *http.Request, auid string) (TokenClaims, bool) {
	claims, ok := svc.authenticateBearer(writer, request)
	if !ok {
		return claims, false
	}
	scope := map[string]string{mcpttProfileAUID: scopePTTConfig, mcpttUEConfigAUID: scopePTTConfig,
		mcvideoUEConfigAUID: scopeVideoConfig, mcdataUEConfigAUID: scopeDataConfig,
		mcvideoProfileAUID: scopeVideoConfig, mcdataProfileAUID: scopeDataConfig}[auid]
	if scope == "" {
		scope = serviceConfigScopes[auid]
	}
	if scope != "" && !requireScope(writer, claims, scope) {
		return claims, false
	}
	if !svc.mayStoreDocument(request, claims) {
		writeJSON(writer, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return claims, false
	}
	return claims, true
}

// ------------------------------------------------------------------------------
// Helper: RFC 4825 section 8.5: whether the conditions of a request hold for the document served (nil: none);
// answers 412 when they do not.
func cmsPreconditions(writer http.ResponseWriter, request *http.Request, current []byte) bool {
	match, none := request.Header.Get("If-Match"), request.Header.Get("If-None-Match")
	if (match == "" || current != nil && (match == "*" || match == documentETag(current))) &&
		(none == "" || current == nil || none != "*" && none != documentETag(current)) {
		return true
	}
	writeJSON(writer, http.StatusPreconditionFailed, map[string]string{"error": "precondition_failed"})
	return false
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.2.3 and 6.3.4.3 with RFC 4825 section 8.2: the handler of the PUT of a document of a user: 201
// when there was none, 200 when one is replaced.
func (svc *service) putCMSDocument(auid string) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		claims, ok := svc.cmsAdministrator(writer, request, auid)
		if !ok {
			return
		}
		id, name := request.PathValue("xui"), request.PathValue("document")
		if auid == mcdataProfileAUID {
			if err := profileNameConstraint(name, "mcdata-user-profile-"); err != nil {
				writeXCAPError(writer, err)
				return
			}
		}
		if usage, ok := ueConfigUsages[auid]; ok {
			// TS 24.484 clauses 8.2.2.6, 9.2.2.6 and 10.2.2.6, second rule.
			if _, known := svc.siteUser(usage.idKey, id); !known {
				writeXCAPError(writer, constraintFailure("invalid XUI"))
				return
			}
		}
		doc, ok := svc.userCMSDocument(auid, id, name)
		if !ok {
			writeJSON(writer, http.StatusNotFound, map[string]string{"error": http.StatusText(http.StatusNotFound)})
			return
		}
		if !cmsPreconditions(writer, request, doc.current) {
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, 64<<10))
		if err != nil {
			writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]string{"error": "too_large"})
			return
		}
		if mediaType(request.Header.Get("Content-Type")) != doc.mime {
			writeJSON(writer, http.StatusUnsupportedMediaType, map[string]string{"error": "unsupported_media_type"})
			return
		}
		if doc.constraintsFirst {
			err = doc.constraints(raw)
		}
		if err == nil {
			err = schemaError(doc.schema.validate(raw))
		}
		if err == nil && doc.constraints != nil && !doc.constraintsFirst {
			err = doc.constraints(raw)
		}
		if err != nil {
			svc.logEvent("cms_document_refused", map[string]any{"document": doc.key, "by": claims.MCPTTID, "error": err.Error()})
			writeXCAPError(writer, err)
			return
		}
		if err := svc.setStoredDocument(doc.key, &storedCMSDocument{XML: raw, Base: doc.base}); err != nil {
			svc.logEvent("cms_document_save_failed", map[string]any{"document": doc.key, "error": err.Error()})
			writeJSON(writer, http.StatusInternalServerError, map[string]string{"error": "storage_unavailable"})
			return
		}
		if doc.configured != nil {
			svc.reportSettingsWithoutEffect(doc.key, claims.MCPTTID, raw, doc.configured)
		}
		svc.logEvent("cms_document_updated", map[string]any{"document": doc.key, "by": claims.MCPTTID})
		writer.Header().Set("ETag", documentETag(raw))
		if doc.current == nil {
			writer.WriteHeader(http.StatusCreated)
			return
		}
		writer.WriteHeader(http.StatusOK)
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 6.3.5.3 with RFC 4825 section 8.3: the handler of the DELETE of a document of a user (the head of
// this file says what is left).
func (svc *service) deleteCMSDocument(auid string) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		claims, ok := svc.cmsAdministrator(writer, request, auid)
		if !ok {
			return
		}
		doc, ok := svc.userCMSDocument(auid, request.PathValue("xui"), request.PathValue("document"))
		if !ok || doc.current == nil {
			writeJSON(writer, http.StatusNotFound, map[string]string{"error": http.StatusText(http.StatusNotFound)})
			return
		}
		record := &storedCMSDocument{Base: doc.base, Deleted: true}
		if doc.generated || doc.further {
			record = nil
		}
		svc.finishDelete(writer, request, claims, doc, func() error {
			if err := svc.setStoredDocument(doc.key, record); err != nil {
				return err
			}
			if doc.drop == nil {
				return nil
			}
			return doc.drop()
		})
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 6.3.5.3: deleteServiceConfig: the DELETE of a service configuration document, as deleteCMSDocument.
func (svc *service) deleteServiceConfig(writer http.ResponseWriter, request *http.Request) {
	auid := request.PathValue("auid")
	claims, ok := svc.cmsAdministrator(writer, request, auid)
	if !ok {
		return
	}
	if _, known := serviceConfigScopes[auid]; !known || request.PathValue("document") != serviceConfigName(auid) {
		writeJSON(writer, http.StatusNotFound, map[string]string{"error": http.StatusText(http.StatusNotFound)})
		return
	}
	doc := cmsDocument{key: cmsDocumentKey(auid, "global", serviceConfigName(auid)), generated: true}
	doc.current, _, _, _ = svc.serviceConfigDocument(auid)
	svc.serviceConfigMu.RLock()
	_, doc.stored = svc.serviceConfigDocs[auid]
	svc.serviceConfigMu.RUnlock()
	svc.finishDelete(writer, request, claims, doc, func() error {
		svc.serviceConfigMu.Lock()
		defer svc.serviceConfigMu.Unlock()
		previous, had := svc.serviceConfigDocs[auid]
		delete(svc.serviceConfigDocs, auid)
		err := svc.saveServiceConfigDocumentsLocked()
		if err != nil && had {
			svc.serviceConfigDocs[auid] = previous
		}
		return err
	})
}

// ------------------------------------------------------------------------------
// Helper: the end of a DELETE: the conditions of the request, the removal and the answer. A generated document no
// administrator stored cannot be deleted: 409, as the next GET would still return it.
func (svc *service) finishDelete(writer http.ResponseWriter, request *http.Request, claims TokenClaims, doc cmsDocument, remove func() error) {
	if !cmsPreconditions(writer, request, doc.current) {
		return
	}
	if doc.generated && !doc.stored {
		writeXCAPError(writer, constraintFailure("The document is generated from the configuration"))
		return
	}
	if err := remove(); err != nil {
		svc.logEvent("cms_document_save_failed", map[string]any{"document": doc.key, "error": err.Error()})
		writeJSON(writer, http.StatusInternalServerError, map[string]string{"error": "storage_unavailable"})
		return
	}
	svc.logEvent("cms_document_deleted", map[string]any{"document": doc.key, "by": claims.MCPTTID})
	writer.WriteHeader(http.StatusOK)
}
