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
	"net/http"
	"time"

	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"
	"github.com/gin-gonic/gin"
)

const (
	// OIDCClientsExportPath is the path of the document of the managed clients below the management API
	// prefix. It lies beside the client collection, where no client identifier can take its place.
	OIDCClientsExportPath = "/identity/oidc/clients-export"

	// OIDCClientsImportPath is the path that takes a document of managed clients.
	OIDCClientsImportPath = "/identity/oidc/clients-import"

	oidcClientQueryPrune = "prune"

	// oidcClientImportMaxBodyBytes bounds a document. The number of its clients is bounded as well.
	oidcClientImportMaxBodyBytes = 8 << 20

	// oidcClientImportRetry is the pause a caller is told to keep before it repeats an import that ran out
	// of time.
	oidcClientImportRetry = time.Second
)

// Export returns the managed clients of a tenant as a document in the syntax of the configuration file, with
// the digests of their secrets. The body is the document and nothing else, so that it can be stored as it is.
func (a *OIDCClientsAPI) Export(ctx *gin.Context) {
	if !a.awaitRevision(ctx) {
		return
	}

	clients, err := a.service.Export(a.tenantOf(ctx), mdauth.CallerFromContext(ctx).Identity())
	if err != nil {
		respondOIDCClientProblem(ctx, a.logger, err)

		return
	}

	ctx.JSON(http.StatusOK, newOIDCClientDocument(clients))
}

// Import brings the managed clients of a tenant to the state of a document. A document that breaks a rule is
// refused as a whole; an import that could not finish answers with a problem that carries its report.
func (a *OIDCClientsAPI) Import(ctx *gin.Context) {
	var document oidcClientImportDocument
	if !readBoundedOIDCClientBody(ctx, &document, oidcClientImportMaxBodyBytes, false) {
		return
	}

	options := managedclient.ImportOptions{Tenant: a.tenantOf(ctx), Actor: mdauth.CallerFromContext(ctx).Identity()}

	var ok bool

	if options.DryRun, ok = querySwitch(ctx, oidcClientQueryDryRun); !ok {
		return
	}

	if options.Prune, ok = querySwitch(ctx, oidcClientQueryPrune); !ok {
		return
	}

	report, err := a.service.Import(ctx.Request.Context(), options, document.document())
	if err != nil {
		respondOIDCClientProblem(ctx, a.logger, err)

		return
	}

	response := newOIDCClientImportResponse(&report, options.DryRun)
	if report.Complete {
		ctx.JSON(http.StatusOK, response)

		return
	}

	respondIncompleteImport(ctx, &report, response)
}

// respondIncompleteImport answers an import that left clients failed or skipped: a problem with the report as
// its extension members. A store that is not available and an import that ran out of time are worth
// repeating; a client that failed for a reason of its own needs the caller.
func respondIncompleteImport(ctx *gin.Context, report *managedclient.ImportReport, response oidcClientImportResponse) {
	status, wait := http.StatusConflict, time.Duration(0)
	detail := "A client could not be brought to the state of the document. The report names it and the reason."

	switch {
	case report.Unavailable:
		status, wait = http.StatusServiceUnavailable, oidcClientStoreRetry
		detail = "The managed resource store is not available. Repeat the import; it continues where it stopped."
	case report.Count(managedclient.ImportFailed) == 0 && report.OutOfTime:
		status, wait = http.StatusServiceUnavailable, oidcClientImportRetry
		detail = "The import used up its time. Repeat it; it continues where it stopped."
	}

	if status == http.StatusConflict && report.OutOfTime {
		detail += " The import also used up its time; repeat it for the clients it skipped."
	}

	if wait > 0 {
		retryAfter(ctx, wait)
	}

	ctx.Header("Content-Type", problemContentType)
	ctx.AbortWithStatusJSON(status, oidcClientImportIncomplete{
		problemDetails:           newProblem(status, "import-incomplete", "The import is incomplete", detail),
		oidcClientImportResponse: response,
	})
}
