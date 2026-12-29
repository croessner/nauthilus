// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/frontend"
	"github.com/croessner/nauthilus/v4/server/middleware/csrf"

	"github.com/gin-gonic/gin"
)

const (
	frontendAppPasswordsPath = definitions.MFARoot + "/app-passwords"
	frontendAppPasswordPath  = definitions.MFARoot + "/app-password"

	appPasswordDateLayout = "2006-01-02"

	appPasswordsUnavailableMessage = "App passwords are not available for your account."
	appPasswordsFailedMessage      = "App passwords could not be processed. Please try again later."
)

// errAppPasswordDate marks an expiry that is not a date.
var errAppPasswordDate = errors.New("invalid app password date")

// appPasswordManager is the part of the core service that the self-service uses.
type appPasswordManager interface {
	List() ([]apppassword.Record, error)
	Create(request core.AppPasswordRequest) (core.NewAppPassword, error)
	Delete(selection core.AppPasswordSelection) (int, error)
}

// appPasswordManagerFactory binds the service to the account and backend of the session.
type appPasswordManagerFactory func(data *UserBackendData) (appPasswordManager, error)

// appPasswordRow is one app password as the page shows it.
type appPasswordRow struct {
	Name           string
	Areas          string
	Created        string
	Expires        string
	DeleteEndpoint string
	Expired        bool
}

// newAppPasswordManager uses only the backend and the unique user ID that belong to the session.
func newAppPasswordManager(data *UserBackendData) (appPasswordManager, error) {
	backend, err := canonicalSelfServiceMFABackend(data)
	if err != nil {
		return nil, err
	}

	manager, err := core.NewAppPasswordManager(data.AuthState, backend, core.AppPasswordSubject{
		Username: data.Username, Account: data.Username, UniqueUserID: data.UniqueUserID,
	}, core.AppPasswordActorUser)
	if err != nil {
		return nil, err
	}

	return manager, nil
}

// registerAuthAppPasswordRoutes registers the protected routes for app passwords.
func (h *FrontendHandler) registerAuthAppPasswordRoutes(router gin.IRouter) {
	router.GET("/app-passwords", h.AppPasswords)
	router.GET("/app-passwords/:languageTag", h.AppPasswords)
	router.POST("/app-passwords", h.CreateAppPassword)
	router.POST("/app-passwords/:languageTag", h.CreateAppPassword)
	router.DELETE("/app-password/:id", h.DeleteAppPassword)
	router.DELETE("/app-password/:id/:languageTag", h.DeleteAppPassword)
}

// applyAppPasswordsCard adds the card of the overview page that leads to the app passwords.
func (h *FrontendHandler) applyAppPasswordsCard(ctx *gin.Context, data gin.H) {
	if !h.appPasswordsSection().IsEnabled() {
		return
	}

	data["AppPasswordsEndpoint"] = localizedPath(ctx, frontendAppPasswordsPath)
	data["AppPasswords"] = h.localized(ctx, "App passwords")
	data["AppPasswordsDescription"] = h.localized(ctx, "App passwords are for mail programs and other apps that do not support a second factor.")
	data["ManageAppPasswords"] = h.localized(ctx, "Manage app passwords")
}

// AppPasswords shows the app passwords of the user and the form for a new one.
func (h *FrontendHandler) AppPasswords(ctx *gin.Context) {
	userData, manager, ok := h.appPasswordAccount(ctx)
	if !ok {
		return
	}

	records, err := manager.List()
	if err != nil {
		h.renderAppPasswordFailure(ctx, err)

		return
	}

	data := h.appPasswordsPageData(ctx)
	data["AppPasswords"] = h.appPasswordRows(ctx, records)
	data["HaveSecondFactor"] = haveSecondFactor(userData)

	ctx.HTML(http.StatusOK, "idp_app_passwords.html", data)
}

// CreateAppPassword creates an app password after a fresh second factor and shows it in this one answer.
func (h *FrontendHandler) CreateAppPassword(ctx *gin.Context) {
	manager, ok := h.authorizeAppPasswordChange(ctx)
	if !ok {
		return
	}

	expires, err := parseAppPasswordExpiry(ctx.PostForm("expires"), time.Now(), h.appPasswordsSection().GetMaxLifetime())
	if err != nil {
		h.renderAppPasswordFailure(ctx, err)

		return
	}

	created, err := manager.Create(core.AppPasswordRequest{
		Name: ctx.PostForm("name"), Areas: ctx.PostFormArray("areas"), Expires: expires,
	})
	if err != nil {
		h.renderAppPasswordFailure(ctx, err)

		return
	}

	data := h.basePageData(ctx)
	data["Title"] = h.localized(ctx, "New app password")
	data["Name"] = created.Record.Name
	data["EnterInApp"] = h.localized(ctx, "Enter this password in your app.")
	data["ShownOnlyOnce"] = h.localized(ctx, "It will be shown only once.")
	data["Copy"] = h.localized(ctx, "Copy")
	data["CopiedToClipboard"] = h.localized(ctx, "Copied to clipboard")
	data["Close"] = h.localized(ctx, "Close")
	data["AppPasswordsEndpoint"] = localizedPath(ctx, frontendAppPasswordsPath)

	created.Password.WithBytes(func(value []byte) { data["AppPassword"] = string(value) })

	ctx.HTML(http.StatusOK, "idp_app_password_modal.html", data)
}

// DeleteAppPassword deletes one app password after a fresh second factor. One that is already gone counts as deleted.
func (h *FrontendHandler) DeleteAppPassword(ctx *gin.Context) {
	manager, ok := h.authorizeAppPasswordChange(ctx)
	if !ok {
		return
	}

	id := ctx.Param("id")
	if !apppassword.IsRecordID(id) {
		h.renderErrorModal(ctx, appPasswordsFailedMessage)

		return
	}

	if _, err := manager.Delete(core.AppPasswordSelection{ID: id}); err != nil {
		h.renderAppPasswordFailure(ctx, err)

		return
	}

	redirectCanonicalBrowserMutation(ctx, localizedPath(ctx, frontendAppPasswordsPath))
}

// authorizeAppPasswordChange requires a second factor that is registered now and was proven recently. A user without
// one returns to the page, which explains what to do.
func (h *FrontendHandler) authorizeAppPasswordChange(ctx *gin.Context) (appPasswordManager, bool) {
	userData, manager, ok := h.appPasswordAccount(ctx)
	if !ok {
		return nil, false
	}

	if !haveSecondFactor(userData) {
		redirectCanonicalBrowserMutation(ctx, localizedPath(ctx, frontendAppPasswordsPath))

		return nil, false
	}

	return manager, h.authorizeCanonicalSelfServiceCaller(ctx, nil)
}

// appPasswordAccount resolves the account of the session and its storage, or answers the request.
func (h *FrontendHandler) appPasswordAccount(ctx *gin.Context) (*UserBackendData, appPasswordManager, bool) {
	ctx.Header("Cache-Control", "no-store")

	if !h.appPasswordsSection().IsEnabled() {
		ctx.AbortWithStatus(http.StatusNotFound)

		return nil, nil, false
	}

	_, _, userData, _, err := h.canonicalSelfServiceBackend(ctx)
	if err != nil {
		h.renderAppPasswordFailure(ctx, err)

		return nil, nil, false
	}

	factory := h.appPasswordManagerFactory
	if factory == nil {
		factory = newAppPasswordManager
	}

	manager, err := factory(userData)
	if err != nil {
		h.renderAppPasswordFailure(ctx, err)

		return nil, nil, false
	}

	return userData, manager, true
}

// appPasswordsSection returns the current settings.
func (h *FrontendHandler) appPasswordsSection() *config.AppPasswordsSection {
	return h.deps.Cfg.GetServer().GetAppPasswords()
}

// haveSecondFactor reports whether the user has registered a factor that a step-up can ask for.
func haveSecondFactor(data *UserBackendData) bool {
	return data != nil && (data.HaveTOTP || data.HaveWebAuthn)
}

// localized translates one page text.
func (h *FrontendHandler) localized(ctx *gin.Context, text string) string {
	return frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, text)
}

// appPasswordsPageData contains texts, areas and links of the page.
func (h *FrontendHandler) appPasswordsPageData(ctx *gin.Context) gin.H {
	section := h.appPasswordsSection()
	data := h.basePageData(ctx)
	data["Title"] = h.localized(ctx, "App passwords")
	data["Description"] = h.localized(ctx, "App passwords are for mail programs and other apps that do not support a second factor.")
	data["KeepValid"] = h.localized(ctx, "They stay valid when you change your main password. Delete the ones you no longer use.")
	data["Existing"] = h.localized(ctx, "Your app passwords")
	data["NoneFound"] = h.localized(ctx, "You have no app passwords.")
	data["CreateTitle"] = h.localized(ctx, "Create app password")
	data["NameLabel"] = h.localized(ctx, "App or device")
	data["AreasLabel"] = h.localized(ctx, "Valid for")
	data["ExpiresLabel"] = h.localized(ctx, "Expires on (optional)")
	data["Created"] = h.localized(ctx, "Created")
	data["Expires"] = h.localized(ctx, "Expires")
	data["Expired"] = h.localized(ctx, "Expired")
	data["Delete"] = h.localized(ctx, "Delete")
	data["DeleteConfirm"] = h.localized(ctx, "Are you sure you want to delete this app password?")
	data["NeedSecondFactor"] = h.localized(ctx, "Set up a second factor before you manage app passwords.")
	data["BackTo2FA"] = h.localized(ctx, "Back to 2FA Overview")
	data["BackTo2FAEndpoint"] = localizedPath(ctx, frontendSelfServiceHomePath)
	data["CreateEndpoint"] = localizedPath(ctx, frontendAppPasswordsPath)
	data["Areas"] = section.GetAreas()
	data["NameMaxLength"] = apppassword.MaxNameLength
	data["CSRFToken"] = csrf.Token(ctx)

	now := time.Now().UTC()
	data["ExpiresMin"] = now.Format(appPasswordDateLayout)

	if maximum := section.GetMaxLifetime(); maximum > 0 {
		data["ExpiresMax"] = now.Add(maximum).Format(appPasswordDateLayout)
	}

	return data
}

// appPasswordRows describes the records with the labels of their areas. An area that is no longer configured keeps
// its name, although it allows nothing.
func (h *FrontendHandler) appPasswordRows(ctx *gin.Context, records []apppassword.Record) []appPasswordRow {
	labels := map[string]string{}
	for _, area := range h.appPasswordsSection().GetAreas() {
		labels[area.Name] = area.GetLabel()
	}

	never := h.localized(ctx, "Never")
	rows := make([]appPasswordRow, 0, len(records))

	for _, record := range records {
		areas := make([]string, 0, len(record.Areas))

		for _, name := range record.Areas {
			if label, known := labels[name]; known {
				name = label
			}

			areas = append(areas, name)
		}

		row := appPasswordRow{
			Name: record.Name, Areas: strings.Join(areas, ", "), Expires: never,
			Created:        time.Unix(record.Created, 0).UTC().Format(appPasswordDateLayout),
			DeleteEndpoint: localizedPath(ctx, frontendAppPasswordPath+"/"+record.ID),
		}

		if record.Expires != 0 {
			// The end lies on the start of the day after the chosen date.
			row.Expires = time.Unix(record.Expires-1, 0).UTC().Format(appPasswordDateLayout)
			row.Expired = time.Now().Unix() >= record.Expires
		}

		rows = append(rows, row)
	}

	return rows
}

// parseAppPasswordExpiry reads the last valid day in UTC. The last day that the maximum lifetime allows ends early,
// because the full day would exceed it.
func parseAppPasswordExpiry(value string, now time.Time, maximum time.Duration) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}

	day, err := time.Parse(appPasswordDateLayout, value)
	if err != nil {
		return time.Time{}, errAppPasswordDate
	}

	expires := day.AddDate(0, 0, 1)
	if latest := now.Add(maximum); maximum > 0 && expires.After(latest) && !day.After(latest) {
		expires = latest
	}

	return expires, nil
}

// renderAppPasswordFailure explains what the user can correct and logs everything else.
func (h *FrontendHandler) renderAppPasswordFailure(ctx *gin.Context, err error) {
	message := appPasswordsFailedMessage

	switch {
	case errors.Is(err, apppassword.ErrInvalidName):
		message = "Please enter a name with at most 64 characters."
	case errors.Is(err, core.ErrAppPasswordArea):
		message = "Please choose what the app password is valid for."
	case errors.Is(err, core.ErrAppPasswordExpiry), errors.Is(err, errAppPasswordDate):
		message = "Please choose a valid expiry date."
	case errors.Is(err, core.ErrAppPasswordLimit):
		message = "You have reached the maximum number of app passwords. Delete one that you no longer need."
	case errors.Is(err, core.ErrAppPasswordsUnsupported):
		message = appPasswordsUnavailableMessage
	default:
		h.deps.Logger.Error("App password self-service failed",
			definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
			definitions.LogKeyError, err,
		)
	}

	h.renderErrorModal(ctx, message)
}
