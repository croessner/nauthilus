// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestShippedLocalesTranslateEveryMessage pins that every shipped locale translates exactly the messages of the
// English catalog, so a new page text cannot fall back to English in some languages unnoticed.
func TestShippedLocalesTranslateEveryMessage(t *testing.T) {
	directory := filepath.Join("..", "..", "..", "resources")
	reference := readLocaleCatalog(t, filepath.Join(directory, "en.json"))

	locales, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil || len(locales) < 2 {
		t.Fatalf("locale catalogs not found: %v", err)
	}

	for _, locale := range locales {
		catalog := readLocaleCatalog(t, locale)

		for message := range reference {
			if strings.TrimSpace(catalog[message]) == "" {
				t.Errorf("%s does not translate %q", filepath.Base(locale), message)
			}
		}

		for message := range catalog {
			if _, known := reference[message]; !known {
				t.Errorf("%s translates %q, which the English catalog does not have", filepath.Base(locale), message)
			}
		}
	}
}

// readLocaleCatalog reads one locale's message catalog.
func readLocaleCatalog(t *testing.T, path string) map[string]string {
	t.Helper()

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var catalog map[string]string
	if err = json.Unmarshal(content, &catalog); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	return catalog
}

// TestIDPUIDropsRestartMarker pins that the page script removes the restart marker of a lost-login restart from the
// address bar, which spares the server a redirect only to drop it.
func TestIDPUIDropsRestartMarker(t *testing.T) {
	script := loadIDPUIScript(t)

	for _, fragment := range []string{
		"function dropRestartMarker()", "url.searchParams.delete('" + lostFlowRestartParameter + "')",
		"window.history.replaceState(", "    dropRestartMarker();",
	} {
		if !strings.Contains(script, fragment) {
			t.Errorf("idp_ui.js lacks %q", fragment)
		}
	}
}
