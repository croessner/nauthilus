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

package managedresource

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/croessner/nauthilus/v4/server/config"
)

const (
	// MaxNameRunes bounds the display name of a managed resource.
	MaxNameRunes = 200

	// MaxURIBytes bounds one URI of a managed resource.
	MaxURIBytes = 2048

	// DetailDuplicate is the rule an entry of a list breaks that occurs twice.
	DetailDuplicate = "occurs twice"

	// FieldName names the display name of a managed resource.
	FieldName = "name"

	// FieldRequireMFA names the methods a resource requires a user to have registered.
	FieldRequireMFA = "require_mfa"

	schemeHTTPS = "https"
)

// parsePatterns returns the patterns of a list of texts and leaves out what does not parse. The patterns were
// validated when the configuration was loaded; one that does not parse here admits nothing.
func parsePatterns(texts []string) []config.OIDCRedirectURIPattern {
	patterns := make([]config.OIDCRedirectURIPattern, 0, len(texts))

	for _, text := range texts {
		if pattern, err := config.ParseOIDCRedirectURIPattern(text); err == nil {
			patterns = append(patterns, pattern)
		}
	}

	return patterns
}

// EqualJSON reports whether two values have the same JSON form. A spec compares records by it, so that a field
// added to a record type takes part in the comparison without further code.
func EqualJSON(a, b any) bool {
	mine, err := json.Marshal(a)
	if err != nil {
		return false
	}

	theirs, err := json.Marshal(b)

	return err == nil && bytes.Equal(mine, theirs)
}

// CheckName records a display name that is too long or holds control characters.
func CheckName(name string, found *Findings) {
	if utf8.RuneCountInString(name) > MaxNameRunes || strings.ContainsFunc(name, unicode.IsControl) {
		found.Add(FieldName, fmt.Sprintf("must be at most %d characters without control characters", MaxNameRunes))
	}
}

// URIBound is what the URIs of one setting of a managed resource have to lie within: the patterns the file names
// for it. An open bound narrows nothing and admits every URI of a valid form.
type URIBound struct {
	patterns []config.OIDCRedirectURIPattern
	open     bool
}

// NarrowingBound returns a bound that the file may leave out: without patterns it admits every URI of a valid
// form.
func NarrowingBound(texts []string) URIBound {
	return URIBound{patterns: parsePatterns(texts), open: len(texts) == 0}
}

// RequiredBound returns a bound that admits only what its patterns admit: without patterns it admits nothing.
// It guards the URIs the server sends requests to.
func RequiredBound(texts []string) URIBound {
	return URIBound{patterns: parsePatterns(texts)}
}

// admits reports whether the bound admits a URI of a valid form.
func (b URIBound) admits(uri string) bool {
	return b.open || slices.ContainsFunc(b.patterns, func(pattern config.OIDCRedirectURIPattern) bool { return pattern.Matches(uri) })
}

// CheckURI reports why one URI is refused: its form, or a bound that does not admit it. form judges the parsed
// URI beyond what every URI of a managed resource keeps.
func CheckURI(uri string, bound URIBound, form func(*url.URL) error) error {
	if len(uri) > MaxURIBytes || strings.Contains(uri, "*") {
		return fmt.Errorf("must be at most %d bytes and contain no wildcard", MaxURIBytes)
	}

	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme == "" || parsed.Opaque != "" || parsed.User != nil || parsed.Fragment != "" || strings.HasSuffix(uri, "#") {
		return errors.New("must be an absolute URI without a user and without a fragment")
	}

	if err = form(parsed); err != nil {
		return err
	}

	if !bound.admits(uri) {
		return errors.New("lies within no pattern the configuration allows")
	}

	return nil
}

// HTTPSForm admits https only. It guards the URIs a browser is sent to or the server requests.
func HTTPSForm(parsed *url.URL) error {
	if strings.ToLower(parsed.Scheme) != schemeHTTPS || parsed.Hostname() == "" {
		return errors.New("must use https")
	}

	return nil
}

// ConfigFindings turns problems of a rule of the configuration file into findings: the setting each names and
// its rule. The rules of a client or service provider name no value of it.
func ConfigFindings(problems []config.Problem) []FieldError {
	findings := make([]FieldError, 0, len(problems))

	for _, problem := range problems {
		findings = append(findings, FieldError{Field: problem.Path, Detail: problem.Message})
	}

	return findings
}

// MFAFindings turns the error of the MFA check of the configuration into findings. An error that carries no
// problem keeps the field of the first MFA setting.
func MFAFindings(err error) []FieldError {
	if findings := ConfigFindings(config.ProblemsOf(err)); len(findings) > 0 {
		return findings
	}

	return []FieldError{{Field: FieldRequireMFA, Detail: "the MFA settings break a rule"}}
}
