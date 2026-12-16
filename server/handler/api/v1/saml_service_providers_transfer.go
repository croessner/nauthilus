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
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp"
	"github.com/gin-gonic/gin"
)

// samlServiceProviderDocument is a document of managed service providers in the syntax of the configuration
// file: identity.saml.service_providers.
type samlServiceProviderDocument struct {
	Identity samlServiceProviderDocumentIdentity `json:"identity"`
}

// samlServiceProviderDocumentIdentity is the identity section of a document.
type samlServiceProviderDocumentIdentity struct {
	SAML samlServiceProviderDocumentSAML `json:"saml"`
}

// samlServiceProviderDocumentSAML is the SAML section of a document an export writes.
type samlServiceProviderDocumentSAML struct {
	ServiceProviders []managedsp.Settings `json:"service_providers"`
}

// samlServiceProviderImportDocument is a document as an import reads it: the document of an export, with a list
// of service providers that is bounded while it is read.
type samlServiceProviderImportDocument struct {
	Identity struct {
		SAML struct {
			ServiceProviders importList[managedsp.Settings, samlServiceProviderListShape] `json:"service_providers"`
		} `json:"saml"`
	} `json:"identity"`
}

// samlServiceProviderListShape names the list of service providers of a document.
type samlServiceProviderListShape struct{}

// listField returns the place of the list of service providers.
func (samlServiceProviderListShape) listField() string { return managedsp.ImportServiceProvidersField }

// entryField names a field of one service provider of the list by its place.
func (samlServiceProviderListShape) entryField(index int, field string) string {
	return managedsp.ImportField(index, field)
}

// boundFinding returns the finding of a list of more service providers than an import takes.
func (samlServiceProviderListShape) boundFinding() managedresource.FieldError {
	return managedsp.ImportBoundFinding()
}

// missingDetail says what a document without the list of service providers lacks.
func (samlServiceProviderListShape) missingDetail() string {
	return "must be a list; an empty one names no service provider"
}

// newSAMLServiceProviderDocument returns the document of the managed service providers of an export.
func newSAMLServiceProviderDocument(exported []managedresource.Exported[managedsp.Resource]) samlServiceProviderDocument {
	providers := make([]managedsp.Settings, 0, len(exported))
	for index := range exported {
		providers = append(providers, exported[index].Resource.Settings)
	}

	return samlServiceProviderDocument{Identity: samlServiceProviderDocumentIdentity{SAML: samlServiceProviderDocumentSAML{
		ServiceProviders: providers,
	}}}
}

// document returns what the service imports, with the finding of a list the import cannot take.
func (d *samlServiceProviderImportDocument) document() managedresource.ImportDocument[managedsp.Resource] {
	list := &d.Identity.SAML.ServiceProviders
	if refusal := list.refusal(); refusal != nil {
		return managedresource.ImportDocument[managedsp.Resource]{Findings: refusal}
	}

	entries := make([]managedresource.ImportEntry[managedsp.Resource], 0, len(list.entries))
	for _, settings := range list.entries {
		entries = append(entries, managedresource.ImportEntry[managedsp.Resource]{
			ID: managedsp.ID(settings.EntityID), Resource: managedsp.NewResource(settings),
		})
	}

	return managedresource.ImportDocument[managedsp.Resource]{Entries: entries}
}

// samlServiceProviderImportResponse is the report of an import: what happened to every service provider, in
// the order of the document and then the pruned ones, and the numbers of it.
type samlServiceProviderImportResponse struct {
	ServiceProviders []samlServiceProviderImported `json:"service_providers"`
	managedImportOutcome
}

// samlServiceProviderImported is what an import did with one service provider, named by its entity ID.
type samlServiceProviderImported struct {
	EntityID string `json:"entity_id"`
	managedImported
}

// samlServiceProviderImportIncomplete is the problem of an import that did not finish, with its report as
// extension members.
type samlServiceProviderImportIncomplete struct {
	problemDetails
	samlServiceProviderImportResponse
}

// newSAMLServiceProviderImportResponse returns the response form of a report, which names every service provider
// by its entity ID.
func newSAMLServiceProviderImportResponse(report *managedresource.ImportReport, dryRun bool) samlServiceProviderImportResponse {
	return samlServiceProviderImportResponse{
		ServiceProviders: managedImportEntries(samlServiceProviderKind, report,
			func(entry *managedresource.Imported, outcome managedImported) samlServiceProviderImported {
				return samlServiceProviderImported{EntityID: entry.Name, managedImported: outcome}
			}),
		managedImportOutcome: newManagedImportOutcome(report, dryRun),
	}
}

// incomplete returns the problem of an import that did not finish, with the report as its extension members.
func (r samlServiceProviderImportResponse) incomplete(problem problemDetails) any {
	return samlServiceProviderImportIncomplete{problemDetails: problem, samlServiceProviderImportResponse: r}
}

// Export returns the managed service providers of a tenant as a document in the syntax of the configuration
// file.
func (a *SAMLServiceProvidersAPI) Export(ctx *gin.Context) {
	a.export(ctx, func(exported []managedresource.Exported[managedsp.Resource]) any {
		return newSAMLServiceProviderDocument(exported)
	})
}

// Import brings the managed service providers of a tenant to the state of a document. A document that breaks a
// rule is refused as a whole; an import that could not finish answers with a problem that carries its report.
func (a *SAMLServiceProvidersAPI) Import(ctx *gin.Context) {
	runManagedImport(&a.managedAPI, ctx, &samlServiceProviderImportDocument{}, a.service.Import,
		func(report *managedresource.ImportReport, dryRun bool) managedImportAnswer {
			return newSAMLServiceProviderImportResponse(report, dryRun)
		})
}
