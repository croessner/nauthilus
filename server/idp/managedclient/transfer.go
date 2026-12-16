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

package managedclient

import (
	"context"

	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

const (
	// MaxImportClients bounds the clients of one document.
	MaxImportClients = managedresource.MaxImportEntries

	// ImportClientsField is where a document lists its clients, in the syntax of the configuration file.
	ImportClientsField = "identity.oidc.clients"
)

type (
	// ImportOutcome says what an import did with one client.
	ImportOutcome = managedresource.ImportOutcome

	// ExportedClient is a managed client as an export carries it. Unlike a View its resource holds the digest
	// of the secret, so that an import stores the same client again.
	ExportedClient = managedresource.Exported[Resource]

	// ImportOptions names the tenant and the caller of an import and how it runs.
	ImportOptions = managedresource.ImportOptions

	// ImportedClient is what an import did with one client.
	ImportedClient = managedresource.Imported

	// ImportReport is the outcome of an import: every client in the order of the document, then the pruned
	// ones.
	ImportReport = managedresource.ImportReport
)

// The outcomes of an import, as every managed resource reports them.
const (
	ImportCreated   = managedresource.ImportCreated
	ImportReplaced  = managedresource.ImportReplaced
	ImportUnchanged = managedresource.ImportUnchanged
	ImportDeleted   = managedresource.ImportDeleted
	ImportFailed    = managedresource.ImportFailed
	ImportSkipped   = managedresource.ImportSkipped
)

// ImportBoundFinding is the finding of a document that lists more clients than MaxImportClients.
func ImportBoundFinding() FieldError {
	return names.BoundFinding()
}

// ImportField names a field of one client of a document by its place, as the problem of a refused document
// does. An empty field names the client itself.
func ImportField(index int, field string) string {
	return names.DocumentField(index, field)
}

// ImportEntry is one client of a document: its identifier, its settings and the digest of its secret. A
// document never carries a secret itself: CarriesSecret marks an entry that names one with any value, also an
// empty one, and an entry with a secret in Input is refused the same way.
type ImportEntry struct {
	ClientID      string
	SecretDigest  string
	Input         Input
	CarriesSecret bool
}

// entry returns the entry as the lifecycle imports it: the resource it asks for, with the defaults of a create
// and the digest of the entry, and the finding of a secret it carries.
func (e *ImportEntry) entry() managedresource.ImportEntry[Resource] {
	resource := e.Input.resource()
	resource.ClientSecretDigest = e.SecretDigest

	entry := managedresource.ImportEntry[Resource]{ID: e.ClientID, Resource: resource}

	if e.CarriesSecret || e.Input.ClientSecret != "" {
		entry.Findings = []FieldError{{
			Field: fieldSecret, Detail: "a document carries the digest of a secret in " + fieldSecretDigest + ", never the secret",
		}}
	}

	return entry
}

// ImportDocument is what an import works from: the clients of a document in its order, and what its reader
// found wrong with the document before any rule was applied, such as a list that is missing. A document with
// such a finding is refused, and counted, like one that breaks a rule.
type ImportDocument struct {
	Clients  []ImportEntry
	Findings []FieldError
}

// Import brings the managed clients of a tenant to the state a document names; see
// managedresource.Service.Import. A document that carries a secret anywhere is refused before anything is
// written.
func (s *Service) Import(ctx context.Context, options ImportOptions, document ImportDocument) (ImportReport, error) {
	if err := s.RefuseOversized(options, len(document.Clients)); err != nil {
		return ImportReport{}, err
	}

	entries := make([]managedresource.ImportEntry[Resource], len(document.Clients))
	for index := range document.Clients {
		entries[index] = document.Clients[index].entry()
	}

	return s.Service.Import(ctx, options, managedresource.ImportDocument[Resource]{Entries: entries, Findings: document.Findings})
}
