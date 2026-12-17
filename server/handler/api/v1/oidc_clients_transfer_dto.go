// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package v1

import (
	"encoding/json"
	"time"

	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

const (
	fieldAccessTokenLifetime  = "access_token_lifetime"
	fieldRefreshTokenLifetime = "refresh_token_lifetime"
	fieldConsentTTL           = "consent_ttl"
)

// oidcClientDocument is a document of managed clients in the syntax of the configuration file: the clients
// sit where the file lists its own, so that a document can be included by a configuration as it is.
type oidcClientDocument struct {
	Identity oidcClientDocumentIdentity `json:"identity"`
}

// oidcClientDocumentIdentity is the identity section of a document.
type oidcClientDocumentIdentity struct {
	OIDC oidcClientDocumentOIDC `json:"oidc"`
}

// oidcClientDocumentOIDC is the OIDC section of a document.
type oidcClientDocumentOIDC struct {
	Clients []oidcClientDocumentEntry `json:"clients"`
}

// oidcClientDocumentEntry is one client of a document, with the keys of the configuration file. The secret is
// present as its digest; client_secret exists only so that an import can say that a document never carries
// one, whatever its value, also an empty string or null, and its value is never read. Durations are written as
// the file writes them, such as 1h0m0s.
type oidcClientDocumentEntry struct {
	ClientSecret         json.RawMessage `json:"client_secret,omitempty"`
	ClientID             string          `json:"client_id"`
	ClientSecretDigest   string          `json:"client_secret_digest,omitempty"`
	AccessTokenLifetime  string          `json:"access_token_lifetime,omitempty"`
	RefreshTokenLifetime string          `json:"refresh_token_lifetime,omitempty"`
	ConsentTTL           string          `json:"consent_ttl,omitempty"`
	oidcClientCommonSettings
}

// newOIDCClientDocument returns the document of exported clients.
func newOIDCClientDocument(clients []managedclient.ExportedClient) oidcClientDocument {
	entries := make([]oidcClientDocumentEntry, 0, len(clients))

	for index := range clients {
		resource := &clients[index].Resource

		entries = append(entries, oidcClientDocumentEntry{
			ClientID:                 clients[index].ID,
			ClientSecretDigest:       resource.ClientSecretDigest,
			AccessTokenLifetime:      documentLifetime(resource.AccessTokenLifetime),
			RefreshTokenLifetime:     documentLifetime(resource.RefreshTokenLifetime),
			ConsentTTL:               documentLifetime(resource.ConsentTTL),
			oidcClientCommonSettings: newOIDCClientCommonSettings(resource),
		})
	}

	return oidcClientDocument{Identity: oidcClientDocumentIdentity{OIDC: oidcClientDocumentOIDC{Clients: entries}}}
}

// oidcClientImportDocument is a document as an import reads it: the document of an export, with a client
// list that is bounded while it is read.
type oidcClientImportDocument struct {
	Identity struct {
		OIDC struct {
			Clients oidcClientImportList `json:"clients"`
		} `json:"oidc"`
	} `json:"identity"`
}

// oidcClientImportList is the client list of a document that is read, bounded while it is read.
type oidcClientImportList = importList[oidcClientDocumentEntry, oidcClientListShape]

// oidcClientListShape names the client list of a document.
type oidcClientListShape struct{}

// listField returns the place of the client list.
func (oidcClientListShape) listField() string { return managedclient.ImportClientsField }

// entryField names a field of one client of the list by its place.
func (oidcClientListShape) entryField(index int, field string) string {
	return managedclient.ImportField(index, field)
}

// boundFinding returns the finding of a list of more clients than an import takes.
func (oidcClientListShape) boundFinding() managedresource.FieldError {
	return managedclient.ImportBoundFinding()
}

// missingDetail says what a document without the client list lacks.
func (oidcClientListShape) missingDetail() string {
	return "must be a list; an empty one names no client"
}

// document returns what the service imports, with what is wrong with the document as it was read: no list of
// clients, more clients than an import takes, or a duration that is not one of whole seconds. A document
// without the list is refused instead of read as an empty one, because an empty one removes every client when
// the import prunes. The service refuses a document with a finding, so that every refused import leaves the
// same trace.
func (d *oidcClientImportDocument) document() managedclient.ImportDocument {
	list := &d.Identity.OIDC.Clients
	if refusal := list.refusal(); refusal != nil {
		return managedclient.ImportDocument{Findings: refusal}
	}

	document := managedclient.ImportDocument{Clients: make([]managedclient.ImportEntry, len(list.entries))}

	for index := range list.entries {
		document.Clients[index] = list.entries[index].entry(index, &document.Findings)
	}

	return document
}

// entry returns one client of a document as the service imports it, and adds a finding for each duration that
// is not one of whole seconds.
func (e *oidcClientDocumentEntry) entry(index int, found *[]managedclient.FieldError) managedclient.ImportEntry {
	resource := e.resource()

	for _, lifetime := range []struct {
		target *int64
		field  string
		text   string
	}{
		{target: &resource.AccessTokenLifetime, field: fieldAccessTokenLifetime, text: e.AccessTokenLifetime},
		{target: &resource.RefreshTokenLifetime, field: fieldRefreshTokenLifetime, text: e.RefreshTokenLifetime},
		{target: &resource.ConsentTTL, field: fieldConsentTTL, text: e.ConsentTTL},
	} {
		seconds, ok := lifetimeOfDocument(lifetime.text)
		if !ok {
			*found = append(*found, managedclient.FieldError{
				Field:  managedclient.ImportField(index, lifetime.field),
				Detail: "must be a duration of whole seconds, such as 1h or 3600s",
			})
		}

		*lifetime.target = seconds
	}

	return managedclient.ImportEntry{
		ClientID:      e.ClientID,
		SecretDigest:  e.ClientSecretDigest,
		CarriesSecret: len(e.ClientSecret) > 0,
		Input:         managedclient.Input{RequirePKCE: e.RequirePKCE, Resource: resource},
	}
}

// documentLifetime writes a lifetime of whole seconds as the configuration file does. Zero, the default of
// the provider, is left out.
func documentLifetime(seconds int64) string {
	if seconds == 0 {
		return ""
	}

	return (time.Duration(seconds) * time.Second).String()
}

// lifetimeOfDocument reads a lifetime of a document in whole seconds. Empty text is zero.
func lifetimeOfDocument(text string) (int64, bool) {
	if text == "" {
		return 0, true
	}

	lifetime, err := time.ParseDuration(text)
	if err != nil || lifetime < 0 || lifetime%time.Second != 0 {
		return 0, false
	}

	return int64(lifetime / time.Second), true
}

// oidcClientImportResponse is the report of an import: what happened to every client, in the order of the
// document and then the pruned ones, and the numbers of it.
type oidcClientImportResponse struct {
	Clients []oidcClientImported `json:"clients"`
	managedImportOutcome
}

// oidcClientImported is what an import did with one client.
type oidcClientImported struct {
	ClientID string `json:"client_id"`
	managedImported
}

// oidcClientImportIncomplete is the problem of an import that did not finish, with its report as extension
// members.
type oidcClientImportIncomplete struct {
	problemDetails
	oidcClientImportResponse
}

// newOIDCClientImportResponse returns the response form of a report.
func newOIDCClientImportResponse(report *managedclient.ImportReport, dryRun bool) oidcClientImportResponse {
	return oidcClientImportResponse{
		Clients: managedImportEntries(oidcClientKind, report, func(entry *managedresource.Imported, outcome managedImported) oidcClientImported {
			return oidcClientImported{ClientID: entry.ID, managedImported: outcome}
		}),
		managedImportOutcome: newManagedImportOutcome(report, dryRun),
	}
}

// incomplete returns the problem of an import that did not finish, with the report as its extension members.
func (r oidcClientImportResponse) incomplete(problem problemDetails) any {
	return oidcClientImportIncomplete{problemDetails: problem, oidcClientImportResponse: r}
}
