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

// Package apppasswords serves the administration of app passwords over the management API.
package apppasswords

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	handlerdeps "github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/tenancy"

	"github.com/gin-gonic/gin"
)

const (
	routeGroup = "/app-passwords"
	routeList  = "/list"

	// maxBodyBytes bounds a request; the largest valid one is far smaller.
	maxBodyBytes = 16 << 10

	answerUsername = "username"

	messageInvalidRequest = "invalid request"
	messageInvalidTenant  = "invalid tenant"
	messageInternal       = "app passwords could not be processed"
)

// Handler lists, creates and deletes app passwords on behalf of an administrator.
type Handler struct {
	deps *handlerdeps.Deps
}

// New constructs the handler with injected dependencies.
func New(deps *handlerdeps.Deps) *Handler {
	return &Handler{deps: deps}
}

// Register adds the routes with their scopes. No answer may be cached, because one of them contains a password.
func (h *Handler) Register(router gin.IRouter) {
	read := oidcbearer.RequireAnyScope(definitions.ScopeAppPasswordRead, definitions.ScopeAdmin)
	write := oidcbearer.RequireAnyScope(definitions.ScopeAppPasswordWrite, definitions.ScopeAdmin)

	group := router.Group(routeGroup, noStore)
	group.POST(routeList, read, h.List)
	group.POST("", write, h.Create)
	group.DELETE("", write, h.Delete)
}

// noStore forbids caching of the answer.
func noStore(ctx *gin.Context) {
	ctx.Header("Cache-Control", "no-store")
	ctx.Next()
}

// accountRequest names the account in the body, so it stays out of URLs and access logs.
type accountRequest struct {
	Username string `json:"username"`
}

// createRequest contains the choices for a new app password.
type createRequest struct {
	Expires *time.Time `json:"expires"`
	accountRequest
	Name  string   `json:"name"`
	Areas []string `json:"areas"`
}

// deleteRequest names one app password or all of them.
type deleteRequest struct {
	accountRequest
	ID  string `json:"id"`
	All bool   `json:"all"`
}

// appPassword describes one app password without its hash.
type appPassword struct {
	Created time.Time  `json:"created"`
	Expires *time.Time `json:"expires,omitempty"`
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Areas   []string   `json:"areas"`
}

// newAppPassword converts a record for the answer.
func newAppPassword(record apppassword.Record) appPassword {
	described := appPassword{
		ID: record.ID, Name: record.Name, Areas: record.Areas, Created: time.Unix(record.Created, 0).UTC(),
	}

	if record.Expires != 0 {
		expires := time.Unix(record.Expires, 0).UTC()
		described.Expires = &expires
	}

	return described
}

// manager is the part of the core service that the handler uses.
type manager interface {
	List() ([]apppassword.Record, error)
	Create(request core.AppPasswordRequest) (core.NewAppPassword, error)
	Delete(selection core.AppPasswordSelection) (int, error)
}

// List answers with the app passwords of one account.
func (h *Handler) List(ctx *gin.Context) {
	var request accountRequest
	if !bind(ctx, &request) || !requireUsername(ctx, request) {
		return
	}

	if manager, ok := h.admit(ctx, request.Username); ok {
		h.writeList(ctx, manager, request.Username)
	}
}

// Create answers with the new app password; this is the only time it is shown.
func (h *Handler) Create(ctx *gin.Context) {
	var request createRequest
	if !bind(ctx, &request) || !requireUsername(ctx, request.accountRequest) {
		return
	}

	if manager, ok := h.admit(ctx, request.Username); ok {
		h.writeCreation(ctx, manager, request)
	}
}

// Delete removes one app password or all of the account.
func (h *Handler) Delete(ctx *gin.Context) {
	var request deleteRequest
	if !bind(ctx, &request) || !requireUsername(ctx, request.accountRequest) {
		return
	}

	if request.All == (request.ID != "") || (!request.All && !apppassword.IsRecordID(request.ID)) {
		writeError(ctx, http.StatusBadRequest, "name either a valid id or all")

		return
	}

	if manager, ok := h.admit(ctx, request.Username); ok {
		h.writeDeletion(ctx, manager, request)
	}
}

// writeList maps the stored records to the answer.
func (h *Handler) writeList(ctx *gin.Context, manager manager, username string) {
	records, err := manager.List()
	if err != nil {
		h.writeFailure(ctx, err)

		return
	}

	listed := make([]appPassword, 0, len(records))
	for _, record := range records {
		listed = append(listed, newAppPassword(record))
	}

	ctx.JSON(http.StatusOK, gin.H{answerUsername: username, "app_passwords": listed})
}

// writeCreation creates the password and shows it once.
func (h *Handler) writeCreation(ctx *gin.Context, manager manager, request createRequest) {
	choices := core.AppPasswordRequest{Name: request.Name, Areas: request.Areas}
	if request.Expires != nil {
		choices.Expires = *request.Expires
	}

	created, err := manager.Create(choices)
	if err != nil {
		h.writeFailure(ctx, err)

		return
	}

	ctx.JSON(http.StatusCreated, gin.H{
		answerUsername: request.Username,
		"app_password": newAppPassword(created.Record),
		"password":     reveal(created.Password),
	})
}

// writeDeletion deletes the selection; an unknown ID is an error, an account without app passwords is not.
func (h *Handler) writeDeletion(ctx *gin.Context, manager manager, request deleteRequest) {
	deleted, err := manager.Delete(core.AppPasswordSelection{ID: request.ID, All: request.All})

	switch {
	case err != nil:
		h.writeFailure(ctx, err)
	case deleted == 0 && !request.All:
		writeError(ctx, http.StatusNotFound, "app password not found")
	default:
		ctx.JSON(http.StatusOK, gin.H{"status": "ok", "deleted": deleted})
	}
}

// admit looks up the account and its backend. The caller never names a backend.
func (h *Handler) admit(ctx *gin.Context, username string) (manager, bool) {
	tenant, ok := tenancy.ResolveHTTP(ctx, h.deps.Cfg)
	if !ok {
		writeError(ctx, http.StatusBadRequest, messageInvalidTenant)

		return nil, false
	}

	lookup, err := idp.NewNauthilusIDP(h.deps).LookupMFAIdentity(ctx, idp.MFAIdentityLookupRequest{
		Username: username, Protocol: definitions.ProtoIDP, Tenant: tenant,
	})
	if err != nil {
		h.writeFailure(ctx, err)

		return nil, false
	}

	auth := lookup.AuthState
	backend := auth.GetBackendManager(auth.Runtime.UsedPassDBBackend, auth.EffectiveBackendName())

	// The unique user ID stays empty on purpose: a name that matches several entries is then refused instead of
	// being narrowed to an account the administrator may not have meant.
	manager, err := core.NewAppPasswordManager(auth, backend, core.AppPasswordSubject{
		Username: username, Account: auth.GetAccount(),
	}, core.AppPasswordActorAdministrator)
	if err != nil {
		h.writeFailure(ctx, err)

		return nil, false
	}

	return manager, true
}

// writeFailure maps known outcomes to a status and hides everything else from the caller.
func (h *Handler) writeFailure(ctx *gin.Context, err error) {
	for _, known := range []struct {
		err    error
		status int
	}{
		{idp.ErrMFAIdentityUnknown, http.StatusNotFound},
		{core.ErrAppPasswordAccountUnknown, http.StatusNotFound},
		{core.ErrAppPasswordAccountAmbiguous, http.StatusConflict},
		{core.ErrAppPasswordLimit, http.StatusConflict},
		{core.ErrAppPasswordsDisabled, http.StatusConflict},
		{core.ErrAppPasswordsUnsupported, http.StatusConflict},
		{core.ErrAppPasswordArea, http.StatusBadRequest},
		{core.ErrAppPasswordExpiry, http.StatusBadRequest},
		{apppassword.ErrInvalidName, http.StatusBadRequest},
	} {
		if errors.Is(err, known.err) {
			writeError(ctx, known.status, known.err.Error())

			return
		}
	}

	level.Error(h.deps.Logger).Log(
		definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
		definitions.LogKeyMsg, "App password administration failed",
		definitions.LogKeyError, err,
	)
	writeError(ctx, http.StatusInternalServerError, messageInternal)
}

// bind reads exactly one JSON object without unknown fields.
func bind(ctx *gin.Context, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(ctx.Writer, ctx.Request.Body, maxBodyBytes))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(target); err != nil {
		writeError(ctx, http.StatusBadRequest, messageInvalidRequest)

		return false
	}

	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		writeError(ctx, http.StatusBadRequest, messageInvalidRequest)

		return false
	}

	return true
}

// requireUsername refuses a request without an account.
func requireUsername(ctx *gin.Context, request accountRequest) bool {
	if strings.TrimSpace(request.Username) == "" {
		writeError(ctx, http.StatusBadRequest, "username is required")

		return false
	}

	return true
}

// writeError answers in the error form of the management API.
func writeError(ctx *gin.Context, status int, message string) {
	ctx.JSON(status, gin.H{"error": cmp.Or(message, messageInternal)})
}

// reveal copies the password into the one answer that shows it.
func reveal(password secret.Value) string {
	var shown string

	password.WithBytes(func(value []byte) { shown = string(value) })

	return shown
}
