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
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/app/reloadfx"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/managedlist"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/tenancy"
	"github.com/gin-gonic/gin"
)

// ConfigController is the narrow configuration control contract used by the management API boundary.
type ConfigController interface {
	ReloadWithReport(ctx context.Context) reloadfx.Report
	Validate(ctx context.Context) reloadfx.Report
	LastReload() (reloadfx.Report, bool)
	Generation() uint64
}

// ConfigAPI handles backchannel API requests for the configuration state of this process. It returns no
// configuration content.
type ConfigAPI struct {
	controller   ConfigController
	managedStore managedstore.StatusSource
	managedLists managedlist.StatusSource
	secrets      config.SecretSourceStatusSource
	logger       *slog.Logger
}

// NewConfigAPI creates a ConfigAPI. A nil controller keeps the routes registered and answers them as unavailable.
func NewConfigAPI(controller ConfigController, logger *slog.Logger) *ConfigAPI {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &ConfigAPI{controller: controller, logger: logger}
}

// WithManagedStore makes the status report the state of the managed resource store.
func (a *ConfigAPI) WithManagedStore(source managedstore.StatusSource) *ConfigAPI {
	a.managedStore = source

	return a
}

// WithManagedLists makes the status report the references of the active configuration to managed lists that
// do not exist.
func (a *ConfigAPI) WithManagedLists(source managedlist.StatusSource) *ConfigAPI {
	a.managedLists = source

	return a
}

// WithSecretSources makes the status report where the secret values of the active configuration come from.
func (a *ConfigAPI) WithSecretSources(source config.SecretSourceStatusSource) *ConfigAPI {
	a.secrets = source

	return a
}

// Register registers the API routes. Reading the status needs a configuration read or write scope; validating
// and reloading need a configuration write scope, because both make the process read and check the document.
func (a *ConfigAPI) Register(router gin.IRouter) {
	group := router.Group("/config")
	read := oidcbearer.RequireAnyScope(definitions.ConfigReadScopes()...)
	write := oidcbearer.RequireAnyScope(definitions.ConfigWriteScopes()...)

	group.GET("/status", read, a.requireProcessControl, a.Status)
	group.POST("/validate", write, a.requireProcessControl, a.Validate)
	group.POST("/reload", write, a.requireProcessControl, a.Reload)
}

// requireProcessControl aborts requests that this entry point cannot serve: the configuration belongs to the
// whole process, so an entry point that belongs to one tenant refuses it, whether its listener is pinned or the
// Host dispatcher selected the tenant, and a process without a controller has none.
func (a *ConfigAPI) requireProcessControl(ctx *gin.Context) {
	if scope, ok := tenancy.ScopeFrom(ctx.Request.Context()); ok {
		if _, bound := scope.BoundTenant(); bound {
			ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{apiResponseKeyError: apiResponseConfigTenantBound})

			return
		}
	}

	if a.controller == nil {
		ctx.AbortWithStatusJSON(
			http.StatusServiceUnavailable, gin.H{apiResponseKeyError: apiResponseConfigControlUnavailable},
		)

		return
	}

	ctx.Next()
}

// Status returns the active configuration generation, the result of the last reload of this process, and the
// state of its copy of the managed resource store. The reasons of the reload result are error text that names
// the document, its keys, and what plugins and components said; only a caller that may reload, and would get
// them from a reload anyway, reads them here. The same holds for what the store and its records were refused
// for. The parts are read one after another; during a reload they can describe neighbouring generations.
func (a *ConfigAPI) Status(ctx *gin.Context) {
	response := configStatusResponse{Generation: a.controller.Generation()}
	reasons := mdauth.CallerFromContext(ctx).Grants(definitions.ConfigWriteScopes()...)

	if report, ok := a.controller.LastReload(); ok {
		last := newConfigReportResponse(report)
		if !reasons {
			last.Errors = nil
		}

		response.LastReload = &last
	}

	if a.managedStore != nil {
		if status, ok := a.managedStore(); ok {
			response.ManagedStore = newManagedStoreStatusResponse(status, time.Now(), reasons)
		}
	}

	if a.managedLists != nil {
		if status, ok := a.managedLists(); ok {
			response.ManagedLists = newManagedListsStatusResponse(status, reasons)
		}
	}

	if a.secrets != nil {
		if status, ok := a.secrets(); ok {
			response.Secrets = newSecretSourcesStatusResponse(status, reasons)
		}
	}

	ctx.JSON(http.StatusOK, response)
}

// Validate checks the on-disk configuration document without publishing it.
func (a *ConfigAPI) Validate(ctx *gin.Context) {
	a.logRequest(ctx, "configuration validation requested through the management API")
	respondConfigReport(ctx, a.controller.Validate(ctx.Request.Context()))
}

// Reload performs the operation of the reload signal. The reload is detached from the request, so that a
// caller that disconnects cannot stop it between its commit and the components that apply it.
func (a *ConfigAPI) Reload(ctx *gin.Context) {
	a.logRequest(ctx, "configuration reload requested through the management API")
	respondConfigReport(ctx, a.controller.ReloadWithReport(context.WithoutCancel(ctx.Request.Context())))
}

// logRequest records who asked the process to read and check its configuration document.
func (a *ConfigAPI) logRequest(ctx *gin.Context, message string) {
	a.logger.Info(message,
		slog.String(definitions.LogKeyClientIP, ctx.ClientIP()),
		slog.String("caller", mdauth.CallerFromContext(ctx).Identity()),
	)
}

type configStatusResponse struct {
	LastReload   *configReportResponse        `json:"last_reload,omitempty"`
	ManagedStore *managedStoreStatusResponse  `json:"managed_store,omitempty"`
	ManagedLists *managedListsStatusResponse  `json:"managed_lists,omitempty"`
	Secrets      *secretSourcesStatusResponse `json:"secrets,omitempty"`
	Generation   uint64                       `json:"generation"`
}

// secretSourcesStatusResponse counts the secret values of the active configuration by origin. The paths of
// inline secrets are configuration keys, so only a caller that may read reasons gets them; no value is ever
// part of it.
type secretSourcesStatusResponse struct {
	InlinePaths *[]string `json:"inline_paths,omitempty"`
	Inline      int       `json:"inline"`
	Env         int       `json:"env"`
	File        int       `json:"file"`
	Vault       int       `json:"vault"`
	Strict      bool      `json:"strict"`
}

// newSecretSourcesStatusResponse renders the secret sources for a caller.
func newSecretSourcesStatusResponse(status config.SecretSourceStatus, reasons bool) *secretSourcesStatusResponse {
	response := &secretSourcesStatusResponse{
		Inline: status.Inline, Env: status.Env, File: status.File, Vault: status.Vault, Strict: status.Strict,
	}

	if reasons {
		paths := append(make([]string, 0, len(status.InlinePaths)), status.InlinePaths...)
		response.InlinePaths = &paths
	}

	return response
}

// managedListsStatusResponse counts the references of the active configuration to managed lists that do not
// exist. The places and names of those references are configuration keys, so only a caller that may read
// reasons gets them.
type managedListsStatusResponse struct {
	References *[]managedListMissingReference `json:"missing_references,omitempty"`
	Missing    int                            `json:"missing"`
}

// managedListMissingReference names one reference to a list that does not exist.
type managedListMissingReference struct {
	Reference string `json:"reference"`
	List      string `json:"list"`
}

// newManagedListsStatusResponse renders the status of the managed lists for a caller.
func newManagedListsStatusResponse(status managedlist.Status, reasons bool) *managedListsStatusResponse {
	response := &managedListsStatusResponse{Missing: len(status.Missing)}
	if !reasons {
		return response
	}

	references := make([]managedListMissingReference, 0, len(status.Missing))
	for _, missing := range status.Missing {
		references = append(references, managedListMissingReference{Reference: missing.Reference, List: missing.List})
	}

	response.References = &references

	return response
}

// managedStoreStatusResponse is the state of this process's copy of the managed resource store. LastError and
// Skipped are absent where the caller may not read reasons. Skipped is a bounded list; SkippedRecords counts
// all of them.
type managedStoreStatusResponse struct {
	LastContact     *time.Time                   `json:"last_contact,omitempty"`
	AgeSeconds      *float64                     `json:"age_seconds,omitempty"`
	LastError       *string                      `json:"last_error,omitempty"`
	Skipped         *[]managedStoreSkippedRecord `json:"skipped,omitempty"`
	AppliedRevision int64                        `json:"applied_revision"`
	Records         int                          `json:"records"`
	SkippedRecords  int                          `json:"skipped_records"`
	FullReads       uint64                       `json:"full_reads"`
	Divergences     uint64                       `json:"divergences"`
	Failures        uint64                       `json:"failures"`
	Synchronized    bool                         `json:"synchronized"`
	Connected       bool                         `json:"connected"`
}

// managedStoreSkippedRecord names one record of the store that this process refused, and why.
type managedStoreSkippedRecord struct {
	Location string `json:"location"`
	Reason   string `json:"reason"`
	Revision int64  `json:"revision"`
}

// newManagedStoreStatusResponse renders the state of the store. The age counts from the last answer of the
// store and is absent before the first one.
func newManagedStoreStatusResponse(status managedstore.Status, now time.Time, reasons bool) *managedStoreStatusResponse {
	response := &managedStoreStatusResponse{
		AppliedRevision: status.AppliedRevision, Records: status.Records, SkippedRecords: status.SkippedRecords,
		FullReads: status.FullReads, Divergences: status.Divergences, Failures: status.Failures,
		Synchronized: status.Synchronized, Connected: status.Connected,
	}

	if !status.LastContact.IsZero() {
		contact := status.LastContact.UTC()
		age := max(now.Sub(contact).Seconds(), 0)
		response.LastContact, response.AgeSeconds = &contact, &age
	}

	if !reasons {
		return response
	}

	skipped := make([]managedStoreSkippedRecord, 0, len(status.Skipped))
	for _, record := range status.Skipped {
		skipped = append(skipped, managedStoreSkippedRecord{Location: record.Location, Reason: record.Reason, Revision: record.Revision})
	}

	response.LastError, response.Skipped = &status.LastError, &skipped

	return response
}

// configReportResponse is one reload or validation report. Errors is absent only where the caller may not read
// the reasons; a report without reasons carries an empty list.
type configReportResponse struct {
	StartedAt       time.Time `json:"started_at"`
	Outcome         string    `json:"outcome"`
	RestartClasses  []string  `json:"restart_classes"`
	Errors          *[]string `json:"errors,omitempty"`
	DurationSeconds float64   `json:"duration_seconds"`
	Generation      uint64    `json:"generation"`
}

// newConfigReportResponse renders a report with empty lists instead of absent ones.
func newConfigReportResponse(report reloadfx.Report) configReportResponse {
	reasons := append([]string{}, report.Messages()...)

	return configReportResponse{
		StartedAt:       report.StartedAt.UTC(),
		Outcome:         string(report.Outcome),
		RestartClasses:  append([]string{}, report.RestartClasses...),
		Errors:          &reasons,
		DurationSeconds: report.Duration.Seconds(),
		Generation:      report.Generation,
	}
}

// respondConfigReport answers with the report under the status of its outcome. A process that could not judge
// the candidate has no verdict on the document and answers as unavailable.
func respondConfigReport(ctx *gin.Context, report reloadfx.Report) {
	if report.Unavailable() && !report.Published() {
		ctx.JSON(http.StatusServiceUnavailable, gin.H{apiResponseKeyError: strings.Join(report.Messages(), "; ")})

		return
	}

	ctx.JSON(configReportStatus(report.Outcome), newConfigReportResponse(report))
}

// configReportStatus maps an outcome to its status: a restart-bound change conflicts with the running process,
// any other rejection is a document the process cannot accept, and a published or valid candidate is a success
// even when a component reported an error afterwards.
func configReportStatus(outcome reloadfx.Outcome) int {
	switch outcome {
	case reloadfx.OutcomeRestartRequired:
		return http.StatusConflict
	case reloadfx.OutcomeRejected:
		return http.StatusUnprocessableEntity
	default:
		return http.StatusOK
	}
}
