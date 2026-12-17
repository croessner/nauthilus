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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/jsonstrict"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"
	"github.com/croessner/nauthilus/v4/server/tenancy"
	"github.com/gin-gonic/gin"
)

const (
	managedQueryDryRun      = "dry_run"
	managedQueryMinRevision = "min_revision"
	managedQuerySource      = "source"
	managedQueryAfter       = "after"
	managedQueryLimit       = "limit"
	managedQueryPrune       = "prune"

	headerIfMatch = "If-Match"
	headerETag    = "ETag"
	headerLocate  = "Location"

	managedListDefaultLimit = 100
	managedListMaximumLimit = 500

	// managedMaxBodyBytes bounds a request body; a record of the store is bounded more tightly.
	managedMaxBodyBytes = 128 << 10

	// managedImportMaxBodyBytes bounds a document. The number of its resources is bounded as well.
	managedImportMaxBodyBytes = 8 << 20

	// managedStoreRetry is the pause a caller is told to keep after the store did not answer.
	managedStoreRetry = 5 * time.Second

	// managedImportRetry is the pause a caller is told to keep before it repeats an import that ran out of
	// time.
	managedImportRetry = time.Second

	// managedHistorySuffix follows the path of a resource for the versions the store keeps of it.
	managedHistorySuffix = "/history"

	// managedRollbackSuffix follows the path of a resource for a rollback to one of its versions.
	managedRollbackSuffix = "/rollback"

	managedFieldRevision = "revision"

	anyRevisionTag = "*"

	// unknownFieldPrefix starts the error of the JSON decoder for a field the target does not have.
	unknownFieldPrefix = "json: unknown field "
)

var (
	// managedTagPattern is the form of the entity tag of a resource: its revision in one pair of quotes.
	managedTagPattern = regexp.MustCompile(`^"[1-9][0-9]{0,18}"$`)

	// managedFieldNamePattern admits what reads like the name of a setting and is shorter than the shortest
	// secret a caller may supply.
	managedFieldNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)
)

// managedKind names a kind of managed resource in the answers of its handlers. The problem types are part of
// the contract of the API.
type managedKind struct {
	// item names one resource in details, such as "client".
	item string
	// slug names one resource in problem types, such as "client".
	slug string
	// disabled is the problem type of a tenant without the kind, such as "managed-clients-disabled".
	disabled string
	// disabledTitle and disabledDetail describe that problem.
	disabledTitle  string
	disabledDetail string
	// logNoun names one resource in log lines, such as "Managed OIDC client".
	logNoun string
}

// managedLifecycle is what the handlers of every kind use of its service.
type managedLifecycle[R any] interface {
	Enabled() bool
	List(tenant string, owner managedresource.Owner, after string, limit int) ([]managedresource.View[R], string, error)
	Get(tenant, id string) (managedresource.View[R], error)
	Delete(ctx context.Context, write managedresource.Write) (managedresource.Result[R], error)
	History(ctx context.Context, tenant, id string) ([]managedresource.HistoryEntry[R], error)
	Rollback(ctx context.Context, write managedresource.Write, revision int64) (managedresource.Result[R], error)
	Export(tenant, actor string) ([]managedresource.Exported[R], error)
	AwaitApplied(ctx context.Context, revision int64) bool
}

// managedAPI holds what the handlers of every kind of managed resource share: the guard, the tenant, the
// revision of a write, reading a body, the problems, and the operations whose request and answer are alike for
// every kind. A kind supplies how it names a resource and how it shows one.
type managedAPI[R any] struct {
	deps    *deps.Deps
	service managedLifecycle[R]
	logger  *slog.Logger
	kind    managedKind
}

// newManagedAPI returns the shared handlers of a kind over the dependencies.
func newManagedAPI[R any](d *deps.Deps, service managedLifecycle[R], kind managedKind) managedAPI[R] {
	logger := d.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return managedAPI[R]{deps: d, service: service, logger: logger, kind: kind}
}

// guard keeps answers out of caches, because a write can return a secret, and ends requests of an instance
// without the kind.
func (a *managedAPI[R]) guard(ctx *gin.Context) {
	ctx.Header("Cache-Control", "no-store")

	if !a.service.Enabled() {
		a.respondProblem(ctx, &managedresource.Problem{Kind: managedresource.ProblemDisabled})

		return
	}

	ctx.Next()
}

// tenantOf returns the tenant of a request: the tenant query parameter, the default tenant without one, or the
// tenant of a pinned listener, which ignores the parameter.
func (a *managedAPI[R]) tenantOf(ctx *gin.Context) string {
	return config.EffectiveTenantName(tenancy.AdminTenant(ctx, a.deps.Cfg, ctx.Query(apiQueryTenant)))
}

// list answers one page of the resources of a tenant: those of the configuration file by identifier and owner,
// the managed ones with their settings. respond builds the body of the page.
func (a *managedAPI[R]) list(ctx *gin.Context, respond func(views []managedresource.View[R], next string) any) {
	owner := managedresource.Owner(ctx.Query(managedQuerySource))
	if owner != "" && owner != managedresource.OwnerFile && owner != managedresource.OwnerManaged {
		badRequest("source must be file or managed").respond(ctx)

		return
	}

	limit, ok := queryNumber(ctx, managedQueryLimit, managedListDefaultLimit, 1, managedListMaximumLimit)
	if !ok || !a.awaitRevision(ctx) {
		return
	}

	views, next, err := a.service.List(a.tenantOf(ctx), owner, ctx.Query(managedQueryAfter), int(limit))
	if err != nil {
		a.respondProblem(ctx, err)

		return
	}

	ctx.JSON(http.StatusOK, respond(views, next))
}

// get answers one resource. respond builds the body.
func (a *managedAPI[R]) get(ctx *gin.Context, id string, respond func(view managedresource.View[R]) any) {
	if !a.awaitRevision(ctx) {
		return
	}

	view, err := a.service.Get(a.tenantOf(ctx), id)
	if err != nil {
		a.respondProblem(ctx, err)

		return
	}

	setRevisionTag(ctx, view.Revision)
	ctx.JSON(http.StatusOK, respond(view))
}

// managedDeletedResponse reports a delete: the store revision of the change, zero for a dry run.
type managedDeletedResponse struct {
	Revision int64 `json:"revision"`
	DryRun   bool  `json:"dry_run,omitempty"`
}

// remove deletes a managed resource. It needs the revision the caller read.
func (a *managedAPI[R]) remove(ctx *gin.Context, id string) {
	write, ok := a.writeOf(ctx, id, true)
	if !ok {
		return
	}

	result, err := a.service.Delete(ctx.Request.Context(), write)
	if err != nil {
		a.respondProblem(ctx, err)

		return
	}

	ctx.JSON(http.StatusOK, managedDeletedResponse{Revision: result.StoreRevision, DryRun: write.DryRun})
}

// history answers the versions the store keeps of a managed resource. respond builds the body.
func (a *managedAPI[R]) history(ctx *gin.Context, id string, respond func(entries []managedresource.HistoryEntry[R]) any) {
	entries, err := a.service.History(ctx.Request.Context(), a.tenantOf(ctx), id)
	if err != nil {
		a.respondProblem(ctx, err)

		return
	}

	ctx.JSON(http.StatusOK, respond(entries))
}

// managedRollbackRequest names the version a rollback restores by its revision.
type managedRollbackRequest struct {
	Revision *int64 `json:"revision"`
}

// rollback stores the settings of an earlier version of a managed resource as its newest version. It needs the
// revision the caller read, as a replace does. respond builds the body of the write.
func (a *managedAPI[R]) rollback(ctx *gin.Context, id string, respond func(result managedresource.Result[R], dryRun bool) any) {
	var request managedRollbackRequest
	if !readManagedBody(ctx, &request, false) {
		return
	}

	if request.Revision == nil || *request.Revision <= 0 {
		a.respondProblem(ctx, managedresource.Invalid(managedresource.FieldError{
			Field: managedFieldRevision, Detail: "must name the revision of a version",
		}))

		return
	}

	write, ok := a.writeOf(ctx, id, true)
	if !ok {
		return
	}

	result, err := a.service.Rollback(ctx.Request.Context(), write, *request.Revision)
	a.respondWrite(ctx, write, result, err, respond)
}

// export answers the managed resources of a tenant as a document in the syntax of the configuration file. The
// body is the document and nothing else, so that it can be stored as it is. document builds it.
func (a *managedAPI[R]) export(ctx *gin.Context, document func(exported []managedresource.Exported[R]) any) {
	if !a.awaitRevision(ctx) {
		return
	}

	exported, err := a.service.Export(a.tenantOf(ctx), mdauth.CallerFromContext(ctx).Identity())
	if err != nil {
		a.respondProblem(ctx, err)

		return
	}

	ctx.JSON(http.StatusOK, document(exported))
}

// importOptions reads what every import names besides its document: the tenant, the caller and what it may
// hand on, and the dry-run and prune switches.
func (a *managedAPI[R]) importOptions(ctx *gin.Context) (managedresource.ImportOptions, bool) {
	caller := mdauth.CallerFromContext(ctx)
	options := managedresource.ImportOptions{Tenant: a.tenantOf(ctx), Actor: caller.Identity(), Authority: caller}

	var ok bool

	if options.DryRun, ok = querySwitch(ctx, managedQueryDryRun); !ok {
		return options, false
	}

	options.Prune, ok = querySwitch(ctx, managedQueryPrune)

	return options, ok
}

// respondWrite answers a write on an existing resource. respond builds the body.
func (a *managedAPI[R]) respondWrite(
	ctx *gin.Context, write managedresource.Write, result managedresource.Result[R], err error,
	respond func(result managedresource.Result[R], dryRun bool) any,
) {
	if err != nil {
		a.respondProblem(ctx, err)

		return
	}

	setRevisionTag(ctx, result.View.Revision)
	ctx.JSON(http.StatusOK, respond(result, write.DryRun))
}

// writeOf reads what every write names besides its body: the tenant, the caller and what it may hand on, the
// dry-run switch and the revision of If-Match. needsRevision makes a request without If-Match fail, so that no caller overwrites or
// removes a resource it has not read.
func (a *managedAPI[R]) writeOf(ctx *gin.Context, id string, needsRevision bool) (managedresource.Write, bool) {
	caller := mdauth.CallerFromContext(ctx)
	write := managedresource.Write{
		Authority: caller,
		Tenant:    a.tenantOf(ctx),
		ID:        id,
		Actor:     caller.Identity(),
		Revision:  managedstore.AnyRevision,
	}

	dryRun, ok := querySwitch(ctx, managedQueryDryRun)
	if !ok {
		return write, false
	}

	write.DryRun = dryRun

	tag := strings.TrimSpace(ctx.GetHeader(headerIfMatch))

	switch {
	case tag == "" && needsRevision:
		newProblem(http.StatusPreconditionRequired, "revision-required", "The request needs If-Match",
			"Send the ETag of the "+a.kind.item+" in If-Match, or * to change it whatever its revision.").respond(ctx)

		return write, false
	case tag == "" || tag == anyRevisionTag:
		return write, true
	}

	revision, ok := revisionOfTag(tag)
	if !ok {
		badRequest("If-Match must be one ETag of a " + a.kind.item + " or *").respond(ctx)

		return write, false
	}

	write.Revision = revision

	return write, true
}

// revisionOfTag reads the revision out of a strong entity tag of a resource: a positive decimal number in one
// pair of quotes, the only form the API hands out.
func revisionOfTag(tag string) (int64, bool) {
	if !managedTagPattern.MatchString(tag) {
		return 0, false
	}

	revision, err := strconv.ParseInt(tag[1:len(tag)-1], 10, 64)

	return revision, err == nil
}

// awaitRevision holds a read back until the copy of this instance has applied the revision the caller named
// in min_revision, so that a caller reads its own write from any instance. It waits a bounded time and then
// answers 412: the caller repeats the read.
func (a *managedAPI[R]) awaitRevision(ctx *gin.Context) bool {
	minimum, ok := queryNumber(ctx, managedQueryMinRevision, 0, 0, 0)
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

// querySwitch reads a switch of the query, which is off without the parameter.
func querySwitch(ctx *gin.Context, name string) (bool, bool) {
	raw := ctx.Query(name)
	if raw == "" {
		return false, true
	}

	enabled, err := strconv.ParseBool(raw)
	if err != nil {
		badRequest(name + " must be true or false").respond(ctx)

		return false, false
	}

	return enabled, true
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

// setRevisionTag sends the revision of a record as the ETag of its resource.
func setRevisionTag(ctx *gin.Context, revision int64) {
	if revision > 0 {
		ctx.Header(headerETag, `"`+strconv.FormatInt(revision, 10)+`"`)
	}
}

// readManagedBody reads the JSON object of a request into target. Unknown fields are refused, so that a
// misspelled setting does not silently fall back to its default. The answer to a body that cannot be read
// names what is wrong and repeats nothing of it but a field name. optional admits a request without a body.
func readManagedBody(ctx *gin.Context, target any, optional bool) bool {
	return readBoundedManagedBody(ctx, target, managedMaxBodyBytes, optional)
}

// readBoundedManagedBody reads a body as readManagedBody does, up to a size of its own.
func readBoundedManagedBody(ctx *gin.Context, target any, limit int64, optional bool) bool {
	body, err := io.ReadAll(http.MaxBytesReader(ctx.Writer, ctx.Request.Body, limit))
	if err == nil {
		err = decodeManagedBody(body, target)
	}

	if err == nil || (optional && errors.Is(err, io.EOF)) {
		return true
	}

	var (
		mismatch  *json.UnmarshalTypeError
		tooLarge  *http.MaxBytesError
		wrongType *wrongTypeError
	)

	detail := "the body must be one JSON object"

	switch {
	case errors.As(err, &tooLarge):
		detail = fmt.Sprintf("the body must be at most %d bytes", limit)
	case errors.Is(err, errRepeatedField):
		detail = "the body names a field more than once"
	case errors.As(err, &wrongType):
		detail = wrongType.Error()
	case errors.As(err, &mismatch) && mismatch.Field != "":
		detail = fieldPlace(mismatch.Field) + " has the wrong type"
	case strings.HasPrefix(err.Error(), unknownFieldPrefix):
		detail = unknownFieldDetail(strings.TrimPrefix(err.Error(), unknownFieldPrefix))
	}

	badRequest(detail).respond(ctx)

	return false
}

// errRepeatedField refuses a body in which an object names a field twice.
var errRepeatedField = errors.New("repeated field")

// wrongTypeError names the place of a value of the wrong type and nothing of the value.
type wrongTypeError struct {
	place string
}

// Error names the place.
func (e *wrongTypeError) Error() string {
	return e.place + " has the wrong type"
}

// errNoObject refuses a body that holds a JSON value other than an object, such as null.
var errNoObject = errors.New("no object")

// jsonSpace is the white space JSON allows between tokens; other space after a body is data.
const jsonSpace = " \t\r\n"

// fieldPlace writes the place of a field as the decoder names it (redirect_uris.1) the way the problems of
// the API name places (redirect_uris[1]).
func fieldPlace(field string) string {
	var place strings.Builder

	for index, part := range strings.Split(field, ".") {
		switch {
		case index == 0:
			place.WriteString(part)
		case part != "" && strings.Trim(part, "0123456789") == "":
			place.WriteString("[" + part + "]")
		default:
			place.WriteString("." + part)
		}
	}

	return place.String()
}

// decodeManagedBody reads one JSON object into target. It refuses a field the target does not know, data
// after the object, and a field that is named twice, also in two spellings that differ only in case: the
// decoder takes those for one field and keeps the last or merges the two, while other readers of the same
// text see something else, so the body would not mean one thing.
func decodeManagedBody(body []byte, target any) error {
	value := bytes.TrimLeft(body, jsonSpace)
	if len(value) > 0 && value[0] != '{' {
		return errNoObject
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(target); err != nil {
		return err
	}

	if len(bytes.TrimLeft(body[decoder.InputOffset():], jsonSpace)) > 0 {
		return errors.New("trailing data")
	}

	if jsonstrict.HasDuplicateNamesFold(body) {
		return errRepeatedField
	}

	return nil
}

// unknownFieldDetail names an unknown field of a body when it reads like a field name, and only says that there
// is one otherwise. The name is text of the request: one that is as long as a secret, or made of other
// characters than a setting, may be a value that landed in the place of a key.
func unknownFieldDetail(quoted string) string {
	name, err := strconv.Unquote(quoted)
	if err != nil || !managedFieldNamePattern.MatchString(name) {
		return "the body has a field the API does not know"
	}

	return "unknown field " + strconv.Quote(name)
}

// respondProblem answers with the problem details of a failed operation.
func (a *managedAPI[R]) respondProblem(ctx *gin.Context, err error) {
	var failed *managedresource.Problem
	if !errors.As(err, &failed) {
		a.logger.Error(a.kind.logNoun+" request failed", slog.String(definitions.LogKeyError, err.Error()))
		newProblem(http.StatusInternalServerError, "internal", "The request failed", "").respond(ctx)

		return
	}

	switch failed.Kind {
	case managedresource.ProblemDeleted:
		retryAfter(ctx, time.Until(failed.FreeAt))
	case managedresource.ProblemUnavailable:
		retryAfter(ctx, managedStoreRetry)
		a.logger.Warn("The managed resource store did not answer a "+a.kind.item+" request",
			slog.String(definitions.LogKeyError, failed.Error()))
	}

	a.kind.problem(failed).respond(ctx)
}

// newFieldProblem returns a problem that lists the fields of a resource it is about.
func newFieldProblem(status int, name, title, detail string, fields []managedresource.FieldError) problemDetails {
	problem := newProblem(status, name, title, detail)

	for _, field := range fields {
		problem.Errors = append(problem.Errors, problemField{Field: field.Field, Detail: field.Detail})
	}

	return problem
}

// problem maps a problem of the service to its HTTP form.
func (k managedKind) problem(failed *managedresource.Problem) problemDetails {
	switch failed.Kind {
	case managedresource.ProblemDisabled:
		return newProblem(http.StatusNotFound, k.disabled, k.disabledTitle, k.disabledDetail)
	case managedresource.ProblemInvalid:
		return newFieldProblem(http.StatusUnprocessableEntity, "invalid-"+k.slug, "The "+k.item+" breaks a rule", "", failed.Fields)
	case managedresource.ProblemForbidden:
		return newFieldProblem(http.StatusForbidden, "forbidden-"+k.slug, "The "+k.item+" would carry rights the caller does not hold",
			"A caller hands on only the scopes of Nauthilus it holds; nauthilus:admin and the unrestricted credential hand on all.",
			failed.Fields)
	case managedresource.ProblemOwned:
		problem := newProblem(http.StatusConflict, k.slug+"-owned", "Another owner holds the "+k.item,
			"Only its owner changes a "+k.item+". A "+k.item+" of the configuration file is changed there.")
		problem.Owner = string(failed.Owner)

		return problem
	case managedresource.ProblemExists:
		return newProblem(http.StatusConflict, k.slug+"-exists", "The "+k.item+" exists", "A managed "+k.item+" has this identifier.")
	case managedresource.ProblemClaimed:
		return newFieldProblem(http.StatusConflict, k.slug+"-claimed", "Another owner holds a name the "+k.item+" claims",
			"A name such as a resource indicator has one owner: the configuration file or one managed "+k.item+". "+
				"Its owner gives it up first.", failed.Fields)
	case managedresource.ProblemDeleted:
		problem := newProblem(http.StatusConflict, k.slug+"-deleted", "The identifier is not free yet",
			"A "+k.item+" with this identifier was deleted. The identifier can be used again at the time in free_at.")
		freeAt := failed.FreeAt.UTC()
		problem.FreeAt = &freeAt

		return problem
	case managedresource.ProblemNotFound:
		return newProblem(http.StatusNotFound, k.slug+"-not-found", "No such "+k.item, "No "+k.item+" has this identifier.")
	case managedresource.ProblemStale:
		return newProblem(http.StatusPreconditionFailed, "revision-mismatch", "The "+k.item+" changed",
			"The "+k.item+" is not at the revision of If-Match any more. Read it again.")
	case managedresource.ProblemUnavailable:
		return newProblem(http.StatusServiceUnavailable, "store-unavailable", "The store does not answer",
			"The managed resource store does not answer. A write may or may not have happened; read the "+k.item+" before repeating it.")
	}

	return newProblem(http.StatusInternalServerError, "internal", "The request failed", "")
}

// managedImportSummary counts the resources of an import by outcome.
type managedImportSummary struct {
	Created   int `json:"created"`
	Replaced  int `json:"replaced"`
	Unchanged int `json:"unchanged"`
	Deleted   int `json:"deleted"`
	Failed    int `json:"failed"`
	Skipped   int `json:"skipped"`
}

// managedImportOutcome is what the report of an import holds beside the list of its resources: the numbers of
// it, the store revision it reached, whether it finished, and whether it was a dry run.
type managedImportOutcome struct {
	Summary  managedImportSummary `json:"summary"`
	Revision int64                `json:"revision"`
	Complete bool                 `json:"complete"`
	DryRun   bool                 `json:"dry_run,omitempty"`
}

// newManagedImportOutcome returns the outcome of a report.
func newManagedImportOutcome(report *managedresource.ImportReport, dryRun bool) managedImportOutcome {
	return managedImportOutcome{
		Revision: report.StoreRevision,
		Complete: report.Complete,
		DryRun:   dryRun,
		Summary: managedImportSummary{
			Created:   report.Count(managedresource.ImportCreated),
			Replaced:  report.Count(managedresource.ImportReplaced),
			Unchanged: report.Count(managedresource.ImportUnchanged),
			Deleted:   report.Count(managedresource.ImportDeleted),
			Failed:    report.Count(managedresource.ImportFailed),
			Skipped:   report.Count(managedresource.ImportSkipped),
		},
	}
}

// managedImported is what an import did with one resource beside naming it. Problem says why it failed.
type managedImported struct {
	Problem  *problemDetails `json:"problem,omitempty"`
	Outcome  string          `json:"outcome"`
	Revision int64           `json:"revision,omitempty"`
}

// imported returns what an import did with one resource.
func (k managedKind) imported(entry *managedresource.Imported) managedImported {
	imported := managedImported{Outcome: string(entry.Outcome), Revision: entry.Revision}

	if entry.Problem != nil {
		problem := k.problem(entry.Problem)
		imported.Problem = &problem
	}

	return imported
}

// managedImportAnswer is the response of an import in the form of one kind. incomplete returns the problem of
// an import that did not finish, with the response as its extension members.
type managedImportAnswer interface {
	incomplete(problem problemDetails) any
}

// managedImportBody is the document of an import as the body of a request: read is decoded from it, and
// document returns what the service of the kind imports.
type managedImportBody[D any] interface {
	document() D
}

// runManagedImport reads the document of an import into body, imports what it returns with run and answers
// the report in the form answer builds. It is a function because a method cannot bring the type of the
// document.
func runManagedImport[R, D any](
	a *managedAPI[R], ctx *gin.Context, body managedImportBody[D],
	run func(context.Context, managedresource.ImportOptions, D) (managedresource.ImportReport, error),
	answer func(report *managedresource.ImportReport, dryRun bool) managedImportAnswer,
) {
	if !readBoundedManagedBody(ctx, body, managedImportMaxBodyBytes, false) {
		return
	}

	options, ok := a.importOptions(ctx)
	if !ok {
		return
	}

	report, err := run(ctx.Request.Context(), options, body.document())
	if err != nil {
		a.respondProblem(ctx, err)

		return
	}

	a.respondImport(ctx, &report, answer(&report, options.DryRun))
}

// managedImportEntries returns every resource of a report in the form of a kind, which entry builds from the
// resource and the outcome shared by every kind.
func managedImportEntries[E any](
	kind managedKind, report *managedresource.ImportReport, entry func(imported *managedresource.Imported, outcome managedImported) E,
) []E {
	entries := make([]E, 0, len(report.Entries))

	for index := range report.Entries {
		imported := &report.Entries[index]
		entries = append(entries, entry(imported, kind.imported(imported)))
	}

	return entries
}

// respondImport answers the report of an import: the report when it finished, otherwise a problem with the
// report as its extension members. A store that is not available and an import that ran out of time are worth
// repeating; a resource that failed for a reason of its own needs the caller.
func (a *managedAPI[R]) respondImport(ctx *gin.Context, report *managedresource.ImportReport, response managedImportAnswer) {
	if report.Complete {
		ctx.JSON(http.StatusOK, response)

		return
	}

	status, wait := http.StatusConflict, time.Duration(0)
	detail := "A " + a.kind.item + " could not be brought to the state of the document. The report names it and the reason."

	switch {
	case report.Unavailable:
		status, wait = http.StatusServiceUnavailable, managedStoreRetry
		detail = "The managed resource store is not available. Repeat the import; it continues where it stopped."
	case report.Count(managedresource.ImportFailed) == 0 && report.OutOfTime:
		status, wait = http.StatusServiceUnavailable, managedImportRetry
		detail = "The import used up its time. Repeat it; it continues where it stopped."
	}

	if status == http.StatusConflict && report.OutOfTime {
		detail += " The import also used up its time; repeat it for the " + a.kind.item + "s it skipped."
	}

	if wait > 0 {
		retryAfter(ctx, wait)
	}

	ctx.Header("Content-Type", problemContentType)
	ctx.AbortWithStatusJSON(status, response.incomplete(newProblem(status, "import-incomplete", "The import is incomplete", detail)))
}

// managedVersion is one version of a resource: who stored it when and how, what the write did to a credential
// the resource holds, and the settings it stored. A deletion has no settings. No version carries a credential.
type managedVersion[S any] struct {
	Time      time.Time `json:"time"`
	Settings  *S        `json:"settings,omitempty"`
	Actor     string    `json:"actor,omitempty"`
	Operation string    `json:"operation"`
	Secret    string    `json:"secret,omitempty"`
	Revision  int64     `json:"revision"`
	Deleted   bool      `json:"deleted,omitempty"`
}

// newManagedVersions returns the versions of a history, oldest first, with the settings each shows.
func newManagedVersions[R, S any](entries []managedresource.HistoryEntry[R], settings func(resource *R) S) []managedVersion[S] {
	versions := make([]managedVersion[S], 0, len(entries))

	for index := range entries {
		entry := &entries[index]
		version := managedVersion[S]{
			Time: entry.Time, Actor: entry.Actor, Operation: entry.Operation, Secret: string(entry.Credential),
			Revision: entry.Revision, Deleted: entry.IsDeletion(),
		}

		if !entry.IsDeletion() {
			shown := settings(entry.Resource)
			version.Settings = &shown
		}

		versions = append(versions, version)
	}

	return versions
}
