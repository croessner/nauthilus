// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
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

// TestIDPPageTextsHaveCatalogEntries pins that every page text this package localizes, as a literal or a constant
// passed to frontend.GetLocalized or an error modal, or set as the title, message or action label of an error page, is
// in the English catalog, so no shipped language shows it untranslated. Texts passed on through variables are not
// seen.
func TestIDPPageTextsHaveCatalogEntries(t *testing.T) {
	catalog := readLocaleCatalog(t, filepath.Join("..", "..", "..", "resources", "en.json"))
	texts := localizedIDPPageTexts(t)

	// A scan that finds nothing would pass vacuously.
	if len(texts) == 0 {
		t.Fatal("no localized page texts found in the package source")
	}

	for text, position := range texts {
		if _, known := catalog[text]; !known {
			t.Errorf("%s: %q is not in the English catalog", position, text)
		}
	}
}

// localizedIDPPageTexts collects the localized page texts of the package source with the position of one use.
func localizedIDPPageTexts(t *testing.T) map[string]string {
	t.Helper()

	files := token.NewFileSet()
	constants := map[string]string{}
	uses := map[ast.Expr]token.Pos{}

	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("list package sources: %v", err)
	}

	for _, source := range sources {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}

		file, err := parser.ParseFile(files, source, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", source, err)
		}

		ast.Inspect(file, func(node ast.Node) bool {
			collectLocalizedTextUse(node, constants, uses)

			return true
		})
	}

	texts := map[string]string{}

	for expression, position := range uses {
		if text, ok := localizedTextValue(expression, constants); ok && text != "" {
			texts[text] = files.Position(position).String()
		}
	}

	return texts
}

// localizingCalls maps the functions that localize one of their arguments to that argument's position; -1 stands for
// the last one.
var localizingCalls = map[string]int{"GetLocalized": -1, "localized": -1, "renderErrorModal": 1, "renderErrorModalWithErr": 1}

// collectLocalizedTextUse records string constants and the expressions that name a localized page text.
func collectLocalizedTextUse(node ast.Node, constants map[string]string, uses map[ast.Expr]token.Pos) {
	switch typed := node.(type) {
	case *ast.GenDecl:
		if typed.Tok == token.CONST {
			collectStringConstants(typed, constants)
		}
	case *ast.CallExpr:
		if argument := localizedCallArgument(typed); argument != nil {
			uses[argument] = typed.Pos()
		}
	case *ast.CompositeLit:
		collectErrorPageTexts(typed, uses)
	}
}

// localizedCallArgument returns the argument a localizing call shows localized, or nil for any other call.
func localizedCallArgument(call *ast.CallExpr) ast.Expr {
	var name string

	switch function := call.Fun.(type) {
	case *ast.SelectorExpr:
		name = function.Sel.Name
	case *ast.Ident:
		name = function.Name
	}

	position, ok := localizingCalls[name]
	if !ok || len(call.Args) == 0 {
		return nil
	}

	if position < 0 {
		position = len(call.Args) - 1
	}

	if position >= len(call.Args) {
		return nil
	}

	return call.Args[position]
}

// collectStringConstants records the string literal values of one constant declaration by name.
func collectStringConstants(declaration *ast.GenDecl, constants map[string]string) {
	for _, spec := range declaration.Specs {
		value, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}

		for index, name := range value.Names {
			if index >= len(value.Values) {
				continue
			}

			if literal, ok := value.Values[index].(*ast.BasicLit); ok && literal.Kind == token.STRING {
				constants[name.Name], _ = strconv.Unquote(literal.Value)
			}
		}
	}
}

// collectErrorPageTexts records the shown texts of a frontendErrorPage literal.
func collectErrorPageTexts(literal *ast.CompositeLit, uses map[ast.Expr]token.Pos) {
	if identifier, ok := literal.Type.(*ast.Ident); !ok || identifier.Name != "frontendErrorPage" {
		return
	}

	for _, element := range literal.Elts {
		if field, ok := element.(*ast.KeyValueExpr); ok && localizedErrorPageField(field.Key) {
			uses[field.Value] = field.Pos()
		}
	}
}

// localizedErrorPageField reports whether key names a frontendErrorPage field that is shown localized.
func localizedErrorPageField(key ast.Expr) bool {
	identifier, ok := key.(*ast.Ident)

	return ok && (identifier.Name == "title" || identifier.Name == "message" || identifier.Name == "actionLabel")
}

// localizedTextValue resolves a string literal or a package string constant; other expressions are skipped.
func localizedTextValue(expression ast.Expr, constants map[string]string) (string, bool) {
	switch typed := expression.(type) {
	case *ast.BasicLit:
		if typed.Kind != token.STRING {
			return "", false
		}

		text, err := strconv.Unquote(typed.Value)

		return text, err == nil
	case *ast.Ident:
		text, ok := constants[typed.Name]

		return text, ok
	default:
		return "", false
	}
}
