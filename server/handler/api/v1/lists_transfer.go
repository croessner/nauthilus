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
	"github.com/croessner/nauthilus/v4/server/managedlist"
	"github.com/gin-gonic/gin"
)

// listDocument is a document of managed lists. The configuration file holds no lists, so the document has a
// syntax of its own: a list of lists under "lists".
type listDocument struct {
	Lists []managedlist.Settings `json:"lists"`
}

// listImportDocument is a document as an import reads it: the document of an export, with a list of lists that
// is bounded while it is read.
type listImportDocument struct {
	Lists importList[managedlist.Settings, listListShape] `json:"lists"`
}

// listListShape names the list of lists of a document.
type listListShape struct{}

// listField returns the place of the list of lists.
func (listListShape) listField() string { return managedlist.ImportListsField }

// entryField names a field of one list of the document by its place.
func (listListShape) entryField(index int, field string) string {
	return managedlist.ImportField(index, field)
}

// boundFinding returns the finding of a document of more lists than an import takes.
func (listListShape) boundFinding() managedresource.FieldError {
	return managedlist.ImportBoundFinding()
}

// missingDetail says what a document without the list of lists lacks.
func (listListShape) missingDetail() string {
	return "must be a list; an empty one names no list"
}

// newListDocument returns the document of the managed lists of an export.
func newListDocument(exported []managedresource.Exported[managedlist.Resource]) listDocument {
	lists := make([]managedlist.Settings, 0, len(exported))
	for index := range exported {
		lists = append(lists, exported[index].Resource.Settings)
	}

	return listDocument{Lists: lists}
}

// document returns what the service imports, with the finding of a list the import cannot take.
func (d *listImportDocument) document() managedresource.ImportDocument[managedlist.Resource] {
	if refusal := d.Lists.refusal(); refusal != nil {
		return managedresource.ImportDocument[managedlist.Resource]{Findings: refusal}
	}

	var findings []managedresource.FieldError

	for index, settings := range d.Lists.entries {
		if settings.Elements == nil {
			findings = append(findings, listElementsRequired(managedlist.ImportField(index, managedlist.FieldElements)))
		}
	}

	if findings != nil {
		return managedresource.ImportDocument[managedlist.Resource]{Findings: findings}
	}

	entries := make([]managedresource.ImportEntry[managedlist.Resource], 0, len(d.Lists.entries))
	for _, settings := range d.Lists.entries {
		entries = append(entries, managedresource.ImportEntry[managedlist.Resource]{
			ID: settings.Name, Resource: managedlist.NewResource(settings),
		})
	}

	return managedresource.ImportDocument[managedlist.Resource]{Entries: entries}
}

// listImportResponse is the report of an import: what happened to every list, in the order of the document
// and then the pruned ones, and the numbers of it.
type listImportResponse struct {
	Lists []listImported `json:"lists"`
	managedImportOutcome
}

// listImported is what an import did with one list, named by its name.
type listImported struct {
	Name string `json:"name"`
	managedImported
}

// listImportIncomplete is the problem of an import that did not finish, with its report as extension members.
type listImportIncomplete struct {
	problemDetails
	listImportResponse
}

// newListImportResponse returns the response form of a report.
func newListImportResponse(report *managedresource.ImportReport, dryRun bool) listImportResponse {
	return listImportResponse{
		Lists: managedImportEntries(listKind, report,
			func(entry *managedresource.Imported, outcome managedImported) listImported {
				return listImported{Name: entry.ID, managedImported: outcome}
			}),
		managedImportOutcome: newManagedImportOutcome(report, dryRun),
	}
}

// incomplete returns the problem of an import that did not finish, with the report as its extension members.
func (r listImportResponse) incomplete(problem problemDetails) any {
	return listImportIncomplete{problemDetails: problem, listImportResponse: r}
}

// Export returns the managed lists as a document.
func (a *ListsAPI) Export(ctx *gin.Context) {
	a.export(ctx, func(exported []managedresource.Exported[managedlist.Resource]) any {
		return newListDocument(exported)
	})
}

// Import brings the managed lists to the state of a document. A document that breaks a rule is refused as a
// whole; an import that could not finish answers with a problem that carries its report.
func (a *ListsAPI) Import(ctx *gin.Context) {
	runManagedImport(&a.managedAPI, ctx, &listImportDocument{}, a.service.Import,
		func(report *managedresource.ImportReport, dryRun bool) managedImportAnswer {
			return newListImportResponse(report, dryRun)
		})
}
