// Copyright (C) 2025 Christian Rößner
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
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/gin-gonic/gin"
)

const (
	// OIDCClientsExportPath is the path of the document of the managed clients below the management API
	// prefix. It lies beside the client collection, where no client identifier can take its place.
	OIDCClientsExportPath = "/identity/oidc/clients-export"

	// OIDCClientsImportPath is the path that takes a document of managed clients.
	OIDCClientsImportPath = "/identity/oidc/clients-import"
)

// Export returns the managed clients of a tenant as a document in the syntax of the configuration file, with
// the digests of their secrets.
func (a *OIDCClientsAPI) Export(ctx *gin.Context) {
	a.export(ctx, func(clients []managedclient.ExportedClient) any { return newOIDCClientDocument(clients) })
}

// Import brings the managed clients of a tenant to the state of a document. A document that breaks a rule is
// refused as a whole; an import that could not finish answers with a problem that carries its report.
func (a *OIDCClientsAPI) Import(ctx *gin.Context) {
	runManagedImport(&a.managedAPI, ctx, &oidcClientImportDocument{}, a.service.Import,
		func(report *managedclient.ImportReport, dryRun bool) managedImportAnswer {
			return newOIDCClientImportResponse(report, dryRun)
		})
}
