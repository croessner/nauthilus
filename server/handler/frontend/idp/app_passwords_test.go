// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/sessionstate"

	"github.com/gin-gonic/gin"
)

const (
	testAppPasswordID    = "0123456789abcdef0123456789abcdef"
	testAppPasswordValue = "synthetic-app-password"
)

// fakeAppPasswordManager records changes and answers with fixed values.
type fakeAppPasswordManager struct {
	err     error
	records []apppassword.Record
	created []core.AppPasswordRequest
	deleted []core.AppPasswordSelection
}

// List returns the configured records.
func (m *fakeAppPasswordManager) List() ([]apppassword.Record, error) {
	return m.records, m.err
}

// Create records the request.
func (m *fakeAppPasswordManager) Create(request core.AppPasswordRequest) (core.NewAppPassword, error) {
	m.created = append(m.created, request)

	return core.NewAppPassword{
		Password: secret.New(testAppPasswordValue), Record: apppassword.Record{ID: testAppPasswordID, Name: request.Name},
	}, m.err
}

// Delete records the selection.
func (m *fakeAppPasswordManager) Delete(selection core.AppPasswordSelection) (int, error) {
	m.deleted = append(m.deleted, selection)

	return 1, m.err
}

// appPasswordPortal serves the pages with the shipped templates for one signed-in browser.
type appPasswordPortal struct {
	runtime *cookie.CanonicalRuntime
	browser *http.Cookie
	manager *fakeAppPasswordManager
	data    *UserBackendData
	section *config.AppPasswordsSection
	router  *gin.Engine
}

// newAppPasswordPortal signs in a user with a registered TOTP factor that was not proven recently.
func newAppPasswordPortal(t *testing.T) *appPasswordPortal {
	t.Helper()
	gin.SetMode(gin.TestMode)

	runtime, browser, _ := seedCanonicalIDPFlow(t, nil)
	authenticateCanonicalFixture(t, runtime, browser)

	server := &config.ServerSection{
		AppPasswords: config.AppPasswordsSection{Enabled: true, Areas: []config.AppPasswordArea{
			{Name: "mail", Label: "Read mail", Protocols: []string{definitions.ProtoIMAP}},
			{Name: "submission", Protocols: []string{definitions.ProtoSMTP}},
		}},
	}
	portal := &appPasswordPortal{
		runtime: runtime, browser: browser, section: &server.AppPasswords, manager: &fakeAppPasswordManager{},
		data: &UserBackendData{Username: "alice", UniqueUserID: "identity-42", HaveTOTP: true},
	}

	handler, _ := newMFASelfServiceTestHandler()
	handler.deps.Cfg = &config.FileSettings{Server: server, IDP: &config.IDPSection{}}
	handler.canonicalMFAAvailabilityResolver = canonicalSelfServiceMethodHandler(t, definitions.MFAMethodTOTP).canonicalMFAAvailabilityResolver
	handler.canonicalSelfServiceBackendResolver = func(*gin.Context, *cookie.CanonicalSession, cookie.SessionIdentity) (*UserBackendData, uint8, error) {
		return portal.data, uint8(definitions.BackendLDAP), nil
	}
	handler.appPasswordManagerFactory = func(*UserBackendData) (appPasswordManager, error) { return portal.manager, nil }

	portal.router = gin.New()
	portal.router.SetHTMLTemplate(appPasswordTemplates(t))
	handler.registerAuthAppPasswordRoutes(portal.router.Group(
		definitions.MFARoot,
		cookie.CanonicalMiddleware(runtime, cookie.CanonicalContinuation), handler.CanonicalAuthMiddleware(),
	))

	return portal
}

// appPasswordTemplates loads the shipped pages with an empty frame.
func appPasswordTemplates(t *testing.T) *template.Template {
	t.Helper()

	pages := template.Must(template.New("frame").Parse(`{{ define "idp_header.html" }}{{ end }}{{ define "idp_footer.html" }}{{ end }}`))
	for _, name := range []string{"idp_app_passwords.html", "idp_app_password_modal.html", "idp_error_modal.html"} {
		template.Must(pages.New(name).Parse(loadStaticTemplate(t, name)))
	}

	return pages
}

// call sends one request of the signed-in browser. Every answer must forbid caching.
func (p *appPasswordPortal) call(t *testing.T, method string, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()

	request := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(p.browser)

	recorder := httptest.NewRecorder()
	p.router.ServeHTTP(recorder, request)

	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("%s %s: Cache-Control = %q", method, path, got)
	}

	return recorder
}

// proveFactor completes the step-up that a change started.
func (p *appPasswordPortal) proveFactor(t *testing.T, started *httptest.ResponseRecorder, operation string) {
	t.Helper()

	if started.Code != http.StatusSeeOther || !strings.HasPrefix(started.Header().Get("Location"), frontendMFASelectPath) {
		t.Fatalf("change without fresh factor = %d %q", started.Code, started.Header().Get("Location"))
	}

	handle := sessionstate.Handle(mustSelfServiceTicket(t, started))
	session := openCanonicalFixture(t, p.runtime, p.browser)

	loaded, err := session.Stores.StepUp.Load(context.Background(), sessionstate.Reference{Session: session.Handle, Record: handle})
	if err != nil || loaded.Value.SelfServiceOperation != operation {
		t.Fatalf("step-up = %+v, %v; want operation %q", loaded, err, operation)
	}

	if target, ok := mfaSelfServiceStepUpReturnForAction(operation); !ok || target != frontendAppPasswordsPath {
		t.Fatalf("return target = %q, %t", target, ok)
	}

	if _, err = session.CompleteStepUp(context.Background(), handle, definitions.MFAMethodTOTP, mfaAssuranceFreshness); err != nil {
		t.Fatal(err)
	}
}

// requireBody checks parts of an answer.
func requireBody(t *testing.T, recorder *httptest.ResponseRecorder, wanted []string, unwanted []string) {
	t.Helper()

	body := recorder.Body.String()
	for _, part := range wanted {
		if !strings.Contains(body, part) {
			t.Fatalf("answer %d lacks %q: %s", recorder.Code, part, body)
		}
	}

	for _, part := range unwanted {
		if strings.Contains(body, part) {
			t.Fatalf("answer %d contains %q: %s", recorder.Code, part, body)
		}
	}
}

// TestAppPasswordsPageListsPasswords shows labels, dates and links, but no hash.
func TestAppPasswordsPageListsPasswords(t *testing.T) {
	portal := newAppPasswordPortal(t)
	created := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC).Unix()
	portal.manager.records = []apppassword.Record{
		{ID: testAppPasswordID, Name: "<Phone>", Hash: "synthetic-hash", Areas: []string{"mail", "former"}, Created: created},
		{ID: strings.Repeat("a", 32), Name: "Old", Areas: []string{"submission"}, Created: created, Expires: created + 12*3600},
	}

	requireBody(t, portal.call(t, http.MethodGet, "/mfa/app-passwords/de", nil), []string{
		"&lt;Phone&gt;", "Read mail, former", "2026-03-01", "Expired", `hx-delete="/mfa/app-password/` + testAppPasswordID + `/de"`,
		`hx-post="/mfa/app-passwords/de"`, `value="submission"`,
	}, []string{"synthetic-hash", "app-password-needs-factor", "max=\"20"})
}

// TestAppPasswordFormPreselectsTheOnlyArea pins that a choice of one is no choice.
func TestAppPasswordFormPreselectsTheOnlyArea(t *testing.T) {
	portal := newAppPasswordPortal(t)

	requireBody(t, portal.call(t, http.MethodGet, "/mfa/app-passwords/de", nil), []string{`value="mail"/>`, `value="submission"/>`}, nil)

	portal.section.Areas = portal.section.Areas[:1]

	requireBody(t, portal.call(t, http.MethodGet, "/mfa/app-passwords/de", nil), []string{`value="mail" checked/>`}, nil)
}

// TestAppPasswordCreationNeedsFreshFactor interrupts the first request and shows the password in the second.
func TestAppPasswordCreationNeedsFreshFactor(t *testing.T) {
	portal := newAppPasswordPortal(t)
	form := url.Values{"name": {"Phone"}, "areas": {"mail", "submission"}, "expires": {"2099-12-31"}}

	portal.proveFactor(t, portal.call(t, http.MethodPost, frontendAppPasswordsPath, form), mfaSelfServiceActionAppPasswordCreate)

	if len(portal.manager.created) != 0 {
		t.Fatal("a password was created without a fresh factor")
	}

	requireBody(t, portal.call(t, http.MethodPost, frontendAppPasswordsPath, form), []string{testAppPasswordValue, "Phone"}, nil)

	request := portal.manager.created[0]
	if len(request.Areas) != 2 || !request.Expires.Equal(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("request = %+v", request)
	}

	requireBody(t, portal.call(t, http.MethodGet, frontendAppPasswordsPath, nil), nil, []string{testAppPasswordValue})
}

// TestAppPasswordDeletionNeedsFreshFactor interrupts the first request and deletes one password in the second.
func TestAppPasswordDeletionNeedsFreshFactor(t *testing.T) {
	portal := newAppPasswordPortal(t)
	path := frontendAppPasswordPath + "/" + testAppPasswordID

	portal.proveFactor(t, portal.call(t, http.MethodDelete, path, nil), mfaSelfServiceActionAppPasswordDelete)

	if recorder := portal.call(t, http.MethodDelete, path, nil); recorder.Header().Get("Location") != frontendAppPasswordsPath {
		t.Fatalf("deletion = %d %q", recorder.Code, recorder.Header().Get("Location"))
	}

	portal.call(t, http.MethodDelete, frontendAppPasswordPath+"/unknown", nil)

	if len(portal.manager.deleted) != 1 || portal.manager.deleted[0] != (core.AppPasswordSelection{ID: testAppPasswordID}) {
		t.Fatalf("deletions = %+v", portal.manager.deleted)
	}
}

// TestAppPasswordsNeedRegisteredFactor refuses changes even if a removed factor was proven recently.
func TestAppPasswordsNeedRegisteredFactor(t *testing.T) {
	portal := newAppPasswordPortal(t)
	form := url.Values{"name": {"Phone"}, "areas": {"mail"}}

	portal.proveFactor(t, portal.call(t, http.MethodPost, frontendAppPasswordsPath, form), mfaSelfServiceActionAppPasswordCreate)

	portal.data = &UserBackendData{Username: "alice", UniqueUserID: "identity-42"}
	requireBody(t, portal.call(t, http.MethodGet, frontendAppPasswordsPath, nil), []string{"app-password-needs-factor"}, []string{"app-password-form"})

	for method, path := range map[string]string{
		http.MethodPost: frontendAppPasswordsPath, http.MethodDelete: frontendAppPasswordPath + "/" + testAppPasswordID,
	} {
		if recorder := portal.call(t, method, path, form); recorder.Header().Get("Location") != frontendAppPasswordsPath {
			t.Fatalf("%s without factor = %d %q", method, recorder.Code, recorder.Header().Get("Location"))
		}
	}

	if len(portal.manager.created)+len(portal.manager.deleted) != 0 {
		t.Fatal("a change passed without a registered factor")
	}
}

// TestAppPasswordFailuresAreExplained uses only texts of the catalog and keeps internal errors in the log.
func TestAppPasswordFailuresAreExplained(t *testing.T) {
	catalog := readLocaleCatalog(t, filepath.Join("..", "..", "..", "resources", "en.json"))
	seen := map[string]bool{}

	for _, cause := range []error{
		apppassword.ErrInvalidName, core.ErrAppPasswordArea, core.ErrAppPasswordExpiry, core.ErrAppPasswordLimit,
		core.ErrAppPasswordsUnsupported, errors.New("ldap at 192.0.2.1 is down"),
	} {
		portal := newAppPasswordPortal(t)
		portal.manager.err = cause
		body := portal.call(t, http.MethodGet, frontendAppPasswordsPath, nil).Body.String()

		for text := range catalog {
			if strings.HasSuffix(text, ".") && strings.Contains(body, template.HTMLEscapeString(text)) {
				seen[text] = true
			}
		}

		if strings.Contains(body, "192.0.2.1") {
			t.Fatalf("the answer shows an internal error: %s", body)
		}
	}

	if len(seen) != 6 {
		t.Fatalf("explanations = %v, want one per cause", seen)
	}
}

// TestAppPasswordsPageIsOffWithoutFeature hides the pages when the feature is off.
func TestAppPasswordsPageIsOffWithoutFeature(t *testing.T) {
	portal := newAppPasswordPortal(t)
	portal.section.Enabled = false

	if recorder := portal.call(t, http.MethodGet, frontendAppPasswordsPath, nil); recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d", recorder.Code)
	}
}

// TestParseAppPasswordExpiry includes the chosen day and respects the maximum lifetime.
func TestParseAppPasswordExpiry(t *testing.T) {
	now := time.Date(2026, 5, 10, 15, 0, 0, 0, time.UTC)

	for name, test := range map[string]struct {
		value   string
		maximum time.Duration
		want    time.Time
		err     error
	}{
		"empty":           {value: " "},
		"whole day":       {value: "2026-05-10", want: time.Date(2026, 5, 11, 0, 0, 0, 0, time.UTC)},
		"last day":        {value: "2026-05-12", maximum: 48 * time.Hour, want: now.Add(48 * time.Hour)},
		"beyond the last": {value: "2026-05-13", maximum: 48 * time.Hour, want: time.Date(2026, 5, 14, 0, 0, 0, 0, time.UTC)},
		"no date":         {value: "tomorrow", err: errAppPasswordDate},
	} {
		got, err := parseAppPasswordExpiry(test.value, now, test.maximum)
		if !got.Equal(test.want) || !errors.Is(err, test.err) {
			t.Fatalf("%s: %v, %v; want %v, %v", name, got, err, test.want, test.err)
		}
	}
}
