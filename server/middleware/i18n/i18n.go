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

// Package i18n provides i18n functionality.
package i18n

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/croessner/nauthilus/v4/server/config"
	corelang "github.com/croessner/nauthilus/v4/server/core/language"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
	"github.com/nicksnyder/go-i18n/v2/i18n"
	"golang.org/x/text/language"
)

const languageCookieMaxAgeSeconds = 365 * 24 * 60 * 60

type languageSources struct {
	guid         string
	url          string
	cookie       string
	browser      string
	accept       string
	baseName     string
	lang         string
	needCookie   bool
	needRedirect bool
}

// WithLanguage is a middleware function that handles the language setup for the application.
func WithLanguage(cfg config.File, logger *slog.Logger, langManager corelang.Manager) gin.HandlerFunc {
	return withLanguage(cfg, logger, langManager, util.ShouldSetSecureCookie)
}

// WithLanguageCookieSecurity builds language middleware with explicit cookie transport policy.
func WithLanguageCookieSecurity(
	cfg config.File,
	logger *slog.Logger,
	langManager corelang.Manager,
	secureCookie bool,
) gin.HandlerFunc {
	return withLanguage(cfg, logger, langManager, func() bool { return secureCookie })
}

func withLanguage(
	cfg config.File,
	logger *slog.Logger,
	langManager corelang.Manager,
	secureCookie func() bool,
) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		sources := newLanguageSources(ctx, cfg, langManager)
		if !validateResolvedLanguage(ctx, sources) {
			return
		}

		storeLocalizer(ctx, langManager, sources)
		saveLanguageCookie(ctx, logger, sources, secureCookie())

		if redirectLanguageRequest(ctx, sources) {
			return
		}

		ctx.Next()
	}
}

// Localize stores the localizer of the request language without saving a cookie or redirecting. It serves answers
// that end a request before this middleware runs; an unsupported language falls back to the bundle default.
func Localize(ctx *gin.Context, cfg config.File, langManager corelang.Manager) {
	if ctx == nil || langManager == nil {
		return
	}

	storeLocalizer(ctx, langManager, newLanguageSources(ctx, cfg, langManager))
}

// RequestLanguage returns the supported base language this middleware resolves for a request from its URL segment,
// language cookie, browser preference or the configured default. Answers built before the middleware runs use it to
// link the language the middleware would otherwise redirect to.
func RequestLanguage(ctx *gin.Context, cfg config.File, langManager corelang.Manager) string {
	if ctx == nil || langManager == nil {
		return ""
	}

	return newLanguageSources(ctx, cfg, langManager).baseName
}

// storeLocalizer makes the localizer of the resolved language available to the request.
func storeLocalizer(ctx *gin.Context, langManager corelang.Manager, sources languageSources) {
	ctx.Set(definitions.CtxLocalizedKey, i18n.NewLocalizer(langManager.GetBundle(), sources.lang, sources.accept))
}

// newLanguageSources collects language sources and resolves the final language.
func newLanguageSources(ctx *gin.Context, cfg config.File, langManager corelang.Manager) languageSources {
	sources := languageSources{
		guid:   ctx.GetString(definitions.CtxGUIDKey),
		url:    ctx.Param("languageTag"),
		accept: ctx.GetHeader("Accept-Language"),
	}

	if cookieLang, err := ctx.Cookie(definitions.LanguageCookieName); err == nil {
		sources.cookie = strings.TrimSpace(cookieLang)
	}

	sources.browser = browserLanguage(sources, langManager)
	sources.lang, sources.needCookie, sources.needRedirect = setLanguageDetails(cfg, sources.url, sources.cookie, sources.browser)
	sources.baseName = matchedLanguageBaseName(langManager, sources.lang, sources.accept)

	return sources
}

// browserLanguage resolves the best browser language when no stronger source exists.
func browserLanguage(sources languageSources, langManager corelang.Manager) string {
	if sources.url != "" || sources.cookie != "" || sources.accept == "" {
		return ""
	}

	tag, _ := language.MatchStrings(langManager.GetMatcher(), sources.accept)
	baseName, _ := tag.Base()

	return baseName.String()
}

// URLLanguage returns the supported base language that a URL language segment names, and whether the segment
// names one. It applies the match this middleware uses for the segment, ignoring letter case, so callers that build
// localized URLs produce only segments the middleware accepts.
func URLLanguage(langManager corelang.Manager, lang string) (string, bool) {
	if langManager == nil || strings.TrimSpace(lang) == "" {
		return "", false
	}

	baseName := matchedLanguageBaseName(langManager, lang, "")

	return baseName, strings.EqualFold(baseName, lang)
}

// matchedLanguageBaseName resolves the supported base language name for a candidate language.
func matchedLanguageBaseName(langManager corelang.Manager, lang string, accept string) string {
	tag, _ := language.MatchStrings(langManager.GetMatcher(), lang, accept)
	baseName, _ := tag.Base()

	return baseName.String()
}

// validateResolvedLanguage aborts the request with 404 when the resolved language is unsupported. Like any unknown
// path this is the client's error, so no handler error is attached that would raise the access log to ERROR.
func validateResolvedLanguage(ctx *gin.Context, sources languageSources) bool {
	if sources.lang == "" || sources.lang == sources.baseName {
		return true
	}

	ctx.AbortWithStatus(http.StatusNotFound)

	return false
}

// saveLanguageCookie persists the resolved language when cookie state changed.
func saveLanguageCookie(ctx *gin.Context, logger *slog.Logger, sources languageSources, secureCookie bool) {
	if !sources.needCookie {
		return
	}

	ctx.SetCookie(
		definitions.LanguageCookieName,
		sources.baseName,
		languageCookieMaxAgeSeconds,
		"/",
		"",
		secureCookie,
		true,
	)

	level.Debug(logger).Log(
		definitions.LogKeyGUID, sources.guid,
		definitions.LogKeyMsg, "Language preference saved to language cookie",
		"lang", sources.baseName,
	)
}

// redirectLanguageRequest redirects GET requests to the language-specific path.
func redirectLanguageRequest(ctx *gin.Context, sources languageSources) bool {
	if !sources.needRedirect || ctx.Request.Method != http.MethodGet {
		return false
	}

	ctx.Redirect(http.StatusFound, languageRedirectURL(ctx, sources.baseName))
	ctx.Abort()

	return true
}

// languageRedirectURL returns the current request path with the resolved language suffix.
func languageRedirectURL(ctx *gin.Context, baseName string) string {
	var sb strings.Builder

	path := strings.TrimSuffix(ctx.Request.URL.Path, "/")

	sb.WriteString(path)
	sb.WriteByte('/')
	sb.WriteString(baseName)

	if ctx.Request.URL.RawQuery != "" {
		sb.WriteByte('?')
		sb.WriteString(ctx.Request.URL.RawQuery)
	}

	return sb.String()
}

func setLanguageDetails(cfg config.File, langFromURL string, langFromCookie string, langFromBrowser string) (lang string, needCookie bool, needRedirect bool) {
	if langFromURL != "" {
		return languageDetailsFromURL(langFromURL, langFromCookie)
	}

	if langFromCookie != "" {
		return langFromCookie, false, true
	}

	if langFromBrowser != "" {
		return langFromBrowser, true, true
	}

	return cfg.GetServer().Frontend.GetDefaultLanguage(), true, true
}

// languageDetailsFromURL resolves cookie update needs for URL-bound language tags.
func languageDetailsFromURL(langFromURL string, langFromCookie string) (string, bool, bool) {
	return langFromURL, langFromCookie == "" || langFromURL != langFromCookie, false
}
