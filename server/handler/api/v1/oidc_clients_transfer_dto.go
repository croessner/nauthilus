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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
)

const (
	fieldAccessTokenLifetime  = "access_token_lifetime"
	fieldRefreshTokenLifetime = "refresh_token_lifetime"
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
// one, whatever its value, also an empty string or null, and its value is never read. Lifetimes are durations
// as the file writes them, such as 1h0m0s.
type oidcClientDocumentEntry struct {
	ClientSecret         json.RawMessage `json:"client_secret,omitempty"`
	ClientID             string          `json:"client_id"`
	ClientSecretDigest   string          `json:"client_secret_digest,omitempty"`
	AccessTokenLifetime  string          `json:"access_token_lifetime,omitempty"`
	RefreshTokenLifetime string          `json:"refresh_token_lifetime,omitempty"`
	oidcClientCommonSettings
}

// newOIDCClientDocument returns the document of exported clients.
func newOIDCClientDocument(clients []managedclient.ExportedClient) oidcClientDocument {
	entries := make([]oidcClientDocumentEntry, 0, len(clients))

	for index := range clients {
		resource := &clients[index].Resource

		entries = append(entries, oidcClientDocumentEntry{
			ClientID:                 clients[index].ClientID,
			ClientSecretDigest:       resource.ClientSecretDigest,
			AccessTokenLifetime:      documentLifetime(resource.AccessTokenLifetime),
			RefreshTokenLifetime:     documentLifetime(resource.RefreshTokenLifetime),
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

// oidcClientImportList is the client list of a document that is read. It keeps at most one client more than
// an import takes: a body of empty entries would otherwise grow into memory many times its size before the
// bound is looked at.
type oidcClientImportList struct {
	clients []oidcClientDocumentEntry
	listed  bool
}

// UnmarshalJSON reads the list entry by entry and stops above the bound. A list that is null counts as
// missing. A value of the wrong type is reported by its place in the document.
func (l *oidcClientImportList) UnmarshalJSON(raw []byte) error {
	// The first byte tells the type: reading a token of another type first could fail on its value, such
	// as a number too large for a float, and the error would not name the place.
	value := bytes.TrimLeft(raw, jsonSpace)

	switch {
	case bytes.Equal(value, []byte("null")):
		return nil
	case len(value) == 0 || value[0] != '[':
		return &wrongTypeError{place: managedclient.ImportClientsField}
	}

	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()

	if _, err := decoder.Token(); err != nil {
		return err
	}

	l.listed, l.clients = true, []oidcClientDocumentEntry{}

	for decoder.More() && len(l.clients) <= managedclient.MaxImportClients {
		var (
			entry    oidcClientDocumentEntry
			mismatch *json.UnmarshalTypeError
		)

		// The place is named here: the decoder of the whole document does not name the place of an error of
		// this method the same way every time.
		err := decoder.Decode(&entry)
		if errors.As(err, &mismatch) {
			return &wrongTypeError{place: entryPlace(len(l.clients), mismatch.Field)}
		}

		if err != nil {
			return err
		}

		l.clients = append(l.clients, entry)
	}

	return nil
}

// entryPlace names an entry of the client list, or a field inside it as the decoder names it, by its place in
// the document.
func entryPlace(index int, field string) string {
	place := fmt.Sprintf("%s[%d]", managedclient.ImportClientsField, index)
	if field == "" {
		return place
	}

	return place + "." + fieldPlace(field)
}

// document returns what the service imports, with what is wrong with the document as it was read: no list of
// clients, more clients than an import takes, or a lifetime that is no duration of whole seconds. A document
// without the list is refused instead of read as an empty one, because an empty one removes every client when
// the import prunes. The service refuses a document with a finding, so that every refused import leaves the
// same trace.
func (d *oidcClientImportDocument) document() managedclient.ImportDocument {
	list := &d.Identity.OIDC.Clients

	switch {
	case !list.listed:
		return managedclient.ImportDocument{Findings: []managedclient.FieldError{{
			Field: managedclient.ImportClientsField, Detail: "must be a list; an empty one names no client",
		}}}
	case len(list.clients) > managedclient.MaxImportClients:
		return managedclient.ImportDocument{Findings: []managedclient.FieldError{managedclient.ImportBoundFinding()}}
	}

	document := managedclient.ImportDocument{Clients: make([]managedclient.ImportEntry, len(list.clients))}

	for index := range list.clients {
		document.Clients[index] = list.clients[index].entry(index, &document.Findings)
	}

	return document
}

// entry returns one client of a document as the service imports it, and adds a finding for each lifetime
// that is no duration of whole seconds.
func (e *oidcClientDocumentEntry) entry(index int, found *[]managedclient.FieldError) managedclient.ImportEntry {
	resource := e.resource()

	for _, lifetime := range []struct {
		target *int64
		field  string
		text   string
	}{
		{target: &resource.AccessTokenLifetime, field: fieldAccessTokenLifetime, text: e.AccessTokenLifetime},
		{target: &resource.RefreshTokenLifetime, field: fieldRefreshTokenLifetime, text: e.RefreshTokenLifetime},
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
	Clients  []oidcClientImported    `json:"clients"`
	Summary  oidcClientImportSummary `json:"summary"`
	Revision int64                   `json:"revision"`
	Complete bool                    `json:"complete"`
	DryRun   bool                    `json:"dry_run,omitempty"`
}

// oidcClientImported is what an import did with one client. Problem says why a client failed.
type oidcClientImported struct {
	Problem  *problemDetails `json:"problem,omitempty"`
	ClientID string          `json:"client_id"`
	Outcome  string          `json:"outcome"`
	Revision int64           `json:"revision,omitempty"`
}

// oidcClientImportSummary counts the clients of an import by outcome.
type oidcClientImportSummary struct {
	Created   int `json:"created"`
	Replaced  int `json:"replaced"`
	Unchanged int `json:"unchanged"`
	Deleted   int `json:"deleted"`
	Failed    int `json:"failed"`
	Skipped   int `json:"skipped"`
}

// oidcClientImportIncomplete is the problem of an import that did not finish, with its report as extension
// members.
type oidcClientImportIncomplete struct {
	problemDetails
	oidcClientImportResponse
}

// newOIDCClientImportResponse returns the response form of a report.
func newOIDCClientImportResponse(report *managedclient.ImportReport, dryRun bool) oidcClientImportResponse {
	response := oidcClientImportResponse{
		Clients:  make([]oidcClientImported, 0, len(report.Clients)),
		Revision: report.StoreRevision,
		Complete: report.Complete,
		DryRun:   dryRun,
		Summary: oidcClientImportSummary{
			Created:   report.Count(managedclient.ImportCreated),
			Replaced:  report.Count(managedclient.ImportReplaced),
			Unchanged: report.Count(managedclient.ImportUnchanged),
			Deleted:   report.Count(managedclient.ImportDeleted),
			Failed:    report.Count(managedclient.ImportFailed),
			Skipped:   report.Count(managedclient.ImportSkipped),
		},
	}

	for index := range report.Clients {
		client := &report.Clients[index]
		imported := oidcClientImported{ClientID: client.ClientID, Outcome: string(client.Outcome), Revision: client.Revision}

		if client.Problem != nil {
			problem := oidcClientProblem(client.Problem)
			imported.Problem = &problem
		}

		response.Clients = append(response.Clients, imported)
	}

	return response
}
