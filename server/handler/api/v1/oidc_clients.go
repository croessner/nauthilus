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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/tenancy"
	"github.com/gin-gonic/gin"
)

const (
	// OIDCClientsPath is the path of the client collection below the management API prefix.
	OIDCClientsPath = "/identity/oidc/clients"

	oidcClientParamID = "client_id"

	oidcClientQueryDryRun      = "dry_run"
	oidcClientQueryMinRevision = "min_revision"
	oidcClientQuerySource      = "source"
	oidcClientQueryAfter       = "after"
	oidcClientQueryLimit       = "limit"

	headerIfMatch = "If-Match"
	headerETag    = "ETag"
	headerLocate  = "Location"

	oidcClientListDefaultLimit = 100
	oidcClientListMaximumLimit = 500

	// oidcClientMaxBodyBytes bounds a request body; a record of the store is bounded more tightly.
	oidcClientMaxBodyBytes = 128 << 10

	// oidcClientStoreRetry is the pause a caller is told to keep after the store did not answer.
	oidcClientStoreRetry = 5 * time.Second

	anyRevisionTag = "*"

	// unknownFieldPrefix starts the error of the JSON decoder for a field the target does not have.
	unknownFieldPrefix = "json: unknown field "
)

var (
	// oidcClientTagPattern is the form of the entity tag of a client: its revision in one pair of quotes.
	oidcClientTagPattern = regexp.MustCompile(`^"[1-9][0-9]{0,18}"$`)

	// oidcClientFieldNamePattern admits what reads like the name of a setting and is shorter than the shortest
	// secret a caller may supply.
	oidcClientFieldNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)
)

// OIDCClientsAPI serves the managed OIDC clients of the management API. It reads from the copy of the managed
// resource store this instance holds and writes through the store, so a write on one instance reaches the
// others by the store's own notification.
type OIDCClientsAPI struct {
	deps    *deps.Deps
	service *managedclient.Service
	logger  *slog.Logger
}

// NewOIDCClientsAPI returns the API over the service of the dependencies. Without a service, or with managed
// clients off for every tenant, the routes exist and answer that managed clients are not enabled.
func NewOIDCClientsAPI(d *deps.Deps) *OIDCClientsAPI {
	logger := d.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &OIDCClientsAPI{deps: d, service: d.ManagedClients, logger: logger}
}

// Register registers the routes. Reading needs a configuration read scope, every change the configuration
// write scope: a client is configuration. The scope is checked before anything else, so that a caller without
// it does not learn whether the instance has managed clients.
func (a *OIDCClientsAPI) Register(router gin.IRouter) {
	group := router.Group(OIDCClientsPath)
	read := oidcbearer.RequireAnyScope(definitions.ConfigReadScopes()...)
	write := oidcbearer.RequireAnyScope(definitions.ConfigWriteScopes()...)
	one := "/:" + oidcClientParamID

	group.GET("", read, a.guard, a.List)
	group.POST("", write, a.guard, a.Create)
	group.GET(one, read, a.guard, a.Get)
	group.PUT(one, write, a.guard, a.Replace)
	group.DELETE(one, write, a.guard, a.Delete)
	group.POST(one+"/secret", write, a.guard, a.SetSecret)
}

// guard keeps answers out of caches, because a write can return a secret, and ends requests of an instance
// without managed clients.
func (a *OIDCClientsAPI) guard(ctx *gin.Context) {
	ctx.Header("Cache-Control", "no-store")

	if !a.service.Enabled() {
		respondOIDCClientProblem(ctx, a.logger, &managedclient.Problem{Kind: managedclient.ProblemDisabled})

		return
	}

	ctx.Next()
}

// tenantOf returns the tenant of a request: the tenant query parameter, the default tenant without one, or the
// tenant of a pinned listener, which ignores the parameter.
func (a *OIDCClientsAPI) tenantOf(ctx *gin.Context) string {
	return config.EffectiveTenantName(tenancy.AdminTenant(ctx, a.deps.Cfg, ctx.Query(apiQueryTenant)))
}

// List returns one page of the clients of a tenant: those of the configuration file by identifier and owner,
// the managed ones with their settings.
func (a *OIDCClientsAPI) List(ctx *gin.Context) {
	owner := config.OIDCClientSource(ctx.Query(oidcClientQuerySource))
	if owner != "" && owner != config.OIDCClientSourceFile && owner != config.OIDCClientSourceManaged {
		badRequest("source must be file or managed").respond(ctx)

		return
	}

	limit, ok := queryNumber(ctx, oidcClientQueryLimit, oidcClientListDefaultLimit, 1, oidcClientListMaximumLimit)
	if !ok || !a.awaitRevision(ctx) {
		return
	}

	views, next, err := a.service.List(a.tenantOf(ctx), owner, ctx.Query(oidcClientQueryAfter), int(limit))
	if err != nil {
		respondOIDCClientProblem(ctx, a.logger, err)

		return
	}

	response := oidcClientListResponse{Next: next, Clients: make([]oidcClientResponse, 0, len(views))}
	for _, view := range views {
		response.Clients = append(response.Clients, newOIDCClientResponse(view))
	}

	ctx.JSON(http.StatusOK, response)
}

// Get returns one client.
func (a *OIDCClientsAPI) Get(ctx *gin.Context) {
	if !a.awaitRevision(ctx) {
		return
	}

	view, err := a.service.Get(a.tenantOf(ctx), ctx.Param(oidcClientParamID))
	if err != nil {
		respondOIDCClientProblem(ctx, a.logger, err)

		return
	}

	setRevisionTag(ctx, view.Revision)
	ctx.JSON(http.StatusOK, newOIDCClientResponse(view))
}

// Create stores a new managed client. The answer carries the secret when the server generated it.
func (a *OIDCClientsAPI) Create(ctx *gin.Context) {
	var request oidcClientRequest
	if !readOIDCClientBody(ctx, &request, false) {
		return
	}

	write, ok := a.writeOf(ctx, request.ClientID, false)
	if !ok {
		return
	}

	result, err := a.service.Create(ctx.Request.Context(), write, request.input())
	if err != nil {
		respondOIDCClientProblem(ctx, a.logger, err)

		return
	}

	status := http.StatusOK

	if !write.DryRun {
		status = http.StatusCreated
		location := definitions.APIV1PathPrefix + OIDCClientsPath + "/" + url.PathEscape(write.ClientID)

		if write.Tenant != config.DefaultTenantName {
			location += "?" + url.Values{apiQueryTenant: {write.Tenant}}.Encode()
		}

		ctx.Header(headerLocate, location)
	}

	setRevisionTag(ctx, result.View.Revision)
	ctx.JSON(status, newOIDCClientWriteResponse(result, write.DryRun))
}

// Replace stores new settings for a managed client. It needs the revision the caller read.
func (a *OIDCClientsAPI) Replace(ctx *gin.Context) {
	var request oidcClientRequest
	if !readOIDCClientBody(ctx, &request, false) {
		return
	}

	clientID := ctx.Param(oidcClientParamID)
	if request.ClientID != "" && request.ClientID != clientID {
		respondOIDCClientProblem(ctx, a.logger, &managedclient.Problem{
			Kind:   managedclient.ProblemInvalid,
			Fields: []managedclient.FieldError{{Field: oidcClientParamID, Detail: "names another client than the path"}},
		})

		return
	}

	write, ok := a.writeOf(ctx, clientID, true)
	if !ok {
		return
	}

	result, err := a.service.Replace(ctx.Request.Context(), write, request.input())
	a.respondWrite(ctx, write, result, err)
}

// SetSecret gives a client that signs in with a secret a new one: the one of the body, or a generated one.
func (a *OIDCClientsAPI) SetSecret(ctx *gin.Context) {
	var request oidcClientSecretRequest
	if !readOIDCClientBody(ctx, &request, true) {
		return
	}

	write, ok := a.writeOf(ctx, ctx.Param(oidcClientParamID), false)
	if !ok {
		return
	}

	if write.DryRun {
		badRequest("the secret operation has no dry run").respond(ctx)

		return
	}

	result, err := a.service.SetSecret(ctx.Request.Context(), write, request.ClientSecret)
	a.respondWrite(ctx, write, result, err)
}

// Delete removes a managed client. It needs the revision the caller read.
func (a *OIDCClientsAPI) Delete(ctx *gin.Context) {
	write, ok := a.writeOf(ctx, ctx.Param(oidcClientParamID), true)
	if !ok {
		return
	}

	result, err := a.service.Delete(ctx.Request.Context(), write)
	if err != nil {
		respondOIDCClientProblem(ctx, a.logger, err)

		return
	}

	ctx.JSON(http.StatusOK, oidcClientDeletedResponse{Revision: result.StoreRevision, DryRun: write.DryRun})
}

// respondWrite answers a write on an existing client.
func (a *OIDCClientsAPI) respondWrite(ctx *gin.Context, write managedclient.Write, result managedclient.Result, err error) {
	if err != nil {
		respondOIDCClientProblem(ctx, a.logger, err)

		return
	}

	setRevisionTag(ctx, result.View.Revision)
	ctx.JSON(http.StatusOK, newOIDCClientWriteResponse(result, write.DryRun))
}

// writeOf reads what every write names besides its body: the tenant, the caller, the dry-run switch and the
// revision of If-Match. needsRevision makes a request without If-Match fail, so that no caller overwrites or
// removes a client it has not read.
func (a *OIDCClientsAPI) writeOf(ctx *gin.Context, clientID string, needsRevision bool) (managedclient.Write, bool) {
	write := managedclient.Write{
		Tenant:   a.tenantOf(ctx),
		ClientID: clientID,
		Actor:    mdauth.CallerFromContext(ctx).Identity(),
		Revision: managedstore.AnyRevision,
	}

	if raw := ctx.Query(oidcClientQueryDryRun); raw != "" {
		dryRun, err := strconv.ParseBool(raw)
		if err != nil {
			badRequest("dry_run must be true or false").respond(ctx)

			return write, false
		}

		write.DryRun = dryRun
	}

	tag := strings.TrimSpace(ctx.GetHeader(headerIfMatch))

	switch {
	case tag == "" && needsRevision:
		newProblem(http.StatusPreconditionRequired, "revision-required", "The request needs If-Match",
			"Send the ETag of the client in If-Match, or * to change it whatever its revision.").respond(ctx)

		return write, false
	case tag == "" || tag == anyRevisionTag:
		return write, true
	}

	revision, ok := revisionOfTag(tag)
	if !ok {
		badRequest("If-Match must be one ETag of a client or *").respond(ctx)

		return write, false
	}

	write.Revision = revision

	return write, true
}

// revisionOfTag reads the revision out of a strong entity tag of a client: a positive decimal number in one
// pair of quotes, the only form the API hands out.
func revisionOfTag(tag string) (int64, bool) {
	if !oidcClientTagPattern.MatchString(tag) {
		return 0, false
	}

	revision, err := strconv.ParseInt(tag[1:len(tag)-1], 10, 64)

	return revision, err == nil
}

// awaitRevision holds a read back until the copy of this instance has applied the revision the caller named
// in min_revision, so that a caller reads its own write from any instance. It waits a bounded time and then
// answers 412: the caller repeats the read.
func (a *OIDCClientsAPI) awaitRevision(ctx *gin.Context) bool {
	minimum, ok := queryNumber(ctx, oidcClientQueryMinRevision, 0, 0, 0)
	if !ok {
		return false
	}

	if a.service.AwaitApplied(ctx.Request.Context(), minimum) {
		return true
	}

	if ctx.Request.Context().Err() != nil {
		ctx.Abort()

		return false
	}

	retryAfter(ctx, time.Second)
	newProblem(http.StatusPreconditionFailed, "revision-not-applied", "The revision is not applied yet",
		"This instance has not applied the revision of min_revision yet. Repeat the request.").respond(ctx)

	return false
}

// queryNumber reads a whole number of the query. An absent parameter yields the fallback; maximum zero means
// no upper bound.
func queryNumber(ctx *gin.Context, name string, fallback, minimum, maximum int64) (int64, bool) {
	raw := ctx.Query(name)
	if raw == "" {
		return fallback, true
	}

	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < minimum || (maximum > 0 && value > maximum) {
		badRequest(name + " is out of range").respond(ctx)

		return 0, false
	}

	return value, true
}

// setRevisionTag sends the revision of a record as the ETag of its client.
func setRevisionTag(ctx *gin.Context, revision int64) {
	if revision > 0 {
		ctx.Header(headerETag, `"`+strconv.FormatInt(revision, 10)+`"`)
	}
}

// readOIDCClientBody reads the JSON object of a request into target. Unknown fields are refused, so that a
// misspelled setting does not silently fall back to its default. The answer to a body that cannot be read
// names what is wrong and repeats nothing of it but a field name. optional admits a request without a body.
func readOIDCClientBody(ctx *gin.Context, target any, optional bool) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(ctx.Writer, ctx.Request.Body, oidcClientMaxBodyBytes))
	decoder.DisallowUnknownFields()

	err := decoder.Decode(target)
	if err == nil && decoder.More() {
		err = errors.New("trailing data")
	}

	if err == nil || (optional && errors.Is(err, io.EOF)) {
		return true
	}

	var (
		mismatch *json.UnmarshalTypeError
		tooLarge *http.MaxBytesError
	)

	detail := "the body must be one JSON object"

	switch {
	case errors.As(err, &tooLarge):
		detail = fmt.Sprintf("the body must be at most %d bytes", oidcClientMaxBodyBytes)
	case errors.As(err, &mismatch) && mismatch.Field != "":
		detail = mismatch.Field + " has the wrong type"
	case strings.HasPrefix(err.Error(), unknownFieldPrefix):
		detail = unknownFieldDetail(strings.TrimPrefix(err.Error(), unknownFieldPrefix))
	}

	badRequest(detail).respond(ctx)

	return false
}

// unknownFieldDetail names an unknown field of a body when it reads like a field name, and only says that there
// is one otherwise. The name is text of the request: one that is as long as a secret, or made of other
// characters than a setting, may be a value that landed in the place of a key.
func unknownFieldDetail(quoted string) string {
	name, err := strconv.Unquote(quoted)
	if err != nil || !oidcClientFieldNamePattern.MatchString(name) {
		return "the body has a field the API does not know"
	}

	return "unknown field " + strconv.Quote(name)
}

// respondOIDCClientProblem answers with the problem details of a failed operation.
func respondOIDCClientProblem(ctx *gin.Context, logger *slog.Logger, err error) {
	var failed *managedclient.Problem
	if !errors.As(err, &failed) {
		logger.Error("Managed OIDC client request failed", slog.String(definitions.LogKeyError, err.Error()))
		newProblem(http.StatusInternalServerError, "internal", "The request failed", "").respond(ctx)

		return
	}

	problem := oidcClientProblem(failed)

	switch failed.Kind {
	case managedclient.ProblemDeleted:
		retryAfter(ctx, time.Until(failed.FreeAt))
	case managedclient.ProblemUnavailable:
		retryAfter(ctx, oidcClientStoreRetry)
		logger.Warn("The managed resource store did not answer a client request", slog.String(definitions.LogKeyError, failed.Error()))
	}

	problem.respond(ctx)
}

// oidcClientProblem maps a problem of the service to its HTTP form.
func oidcClientProblem(failed *managedclient.Problem) problemDetails {
	switch failed.Kind {
	case managedclient.ProblemDisabled:
		return newProblem(http.StatusNotFound, "managed-clients-disabled", "Managed clients are not enabled",
			"Managed OIDC clients are not enabled for this tenant.")
	case managedclient.ProblemInvalid:
		problem := newProblem(http.StatusUnprocessableEntity, "invalid-client", "The client breaks a rule", "")
		for _, field := range failed.Fields {
			problem.Errors = append(problem.Errors, problemField{Field: field.Field, Detail: field.Detail})
		}

		return problem
	case managedclient.ProblemOwned:
		problem := newProblem(http.StatusConflict, "client-owned", "Another owner holds the client",
			"Only its owner changes a client. A client of the configuration file is changed there.")
		problem.Owner = string(failed.Owner)

		return problem
	case managedclient.ProblemExists:
		return newProblem(http.StatusConflict, "client-exists", "The client exists", "A managed client has this identifier.")
	case managedclient.ProblemDeleted:
		problem := newProblem(http.StatusConflict, "client-deleted", "The identifier is not free yet",
			"A client with this identifier was deleted. The identifier can be used again at the time in free_at.")
		freeAt := failed.FreeAt.UTC()
		problem.FreeAt = &freeAt

		return problem
	case managedclient.ProblemNotFound:
		return newProblem(http.StatusNotFound, "client-not-found", "No such client", "No client has this identifier.")
	case managedclient.ProblemStale:
		return newProblem(http.StatusPreconditionFailed, "revision-mismatch", "The client changed",
			"The client is not at the revision of If-Match any more. Read it again.")
	case managedclient.ProblemUnavailable:
		return newProblem(http.StatusServiceUnavailable, "store-unavailable", "The store does not answer",
			"The managed resource store does not answer. A write may or may not have happened; read the client before repeating it.")
	}

	return newProblem(http.StatusInternalServerError, "internal", "The request failed", "")
}
