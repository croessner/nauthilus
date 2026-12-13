// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package i18n

import (
	"net/http/httptest"
	"testing"

	corelang "github.com/croessner/nauthilus/v4/server/core/language"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/gin-gonic/gin"
	"github.com/nicksnyder/go-i18n/v2/i18n"
	"golang.org/x/text/language"
)

// urlLanguageManager offers English and German, the way a configured frontend does.
type urlLanguageManager struct {
	corelang.Manager
}

func (urlLanguageManager) GetBundle() *i18n.Bundle { return i18n.NewBundle(language.English) }

func (m urlLanguageManager) GetMatcher() language.Matcher { return language.NewMatcher(m.GetTags()) }

func (urlLanguageManager) GetTags() []language.Tag {
	return []language.Tag{language.English, language.German}
}

// TestURLLanguageReturnsTheSegmentTheMiddlewareAccepts pins that a localized URL is built only from a supported
// language and in the spelling the middleware accepts as a URL segment.
func TestURLLanguageReturnsTheSegmentTheMiddlewareAccepts(t *testing.T) {
	for _, tc := range []struct {
		manager corelang.Manager
		input   string
		want    string
		wantOK  bool
	}{
		{manager: urlLanguageManager{}, input: "de", want: "de", wantOK: true},
		{manager: urlLanguageManager{}, input: "DE", want: "de", wantOK: true},
		{manager: urlLanguageManager{}, input: "de-CH"},
		{manager: urlLanguageManager{}, input: "xx"},
		{manager: urlLanguageManager{}, input: ""},
		{input: "de"},
	} {
		got, ok := URLLanguage(tc.manager, tc.input)
		if ok != tc.wantOK || ok && got != tc.want {
			t.Errorf("URLLanguage(%q) = %q, %t; want %q, %t", tc.input, got, ok, tc.want, tc.wantOK)
		}
	}
}

// TestLocalizeStoresLocalizerWithoutCookieOrRedirect pins that Localize only prepares localization.
func TestLocalizeStoresLocalizerWithoutCookieOrRedirect(t *testing.T) {
	gin.SetMode(gin.TestMode)

	writer := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(writer)
	ctx.Request = httptest.NewRequest("GET", "/login/totp/de", nil)

	Localize(ctx, &mockI18nConfig{defaultLang: "en"}, urlLanguageManager{})

	if _, ok := ctx.Get(definitions.CtxLocalizedKey); !ok {
		t.Fatal("Localize did not store a localizer")
	}

	if writer.Header().Get("Set-Cookie") != "" || writer.Header().Get("Location") != "" {
		t.Fatalf("Localize wrote headers: %v", writer.Header())
	}
}
