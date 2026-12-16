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

// mfaFields are the MFA settings a managed resource carries, as the configuration check names them.
var mfaFields = []string{FieldRequireMFA, "supported_mfa", "required_mfa_level"}

// ParsePatterns returns the patterns of a list of texts and leaves out what does not parse. The patterns were
// validated when the configuration was loaded; one that does not parse here admits nothing.
func ParsePatterns(texts []string) []config.OIDCRedirectURIPattern {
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

// CheckURI reports why one URI is refused: its form, or no pattern of the file that admits it. form judges the
// parsed URI beyond what every URI of a managed resource keeps.
func CheckURI(uri string, patterns []config.OIDCRedirectURIPattern, form func(*url.URL) error) error {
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

	if !slices.ContainsFunc(patterns, func(pattern config.OIDCRedirectURIPattern) bool { return pattern.Matches(uri) }) {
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

// MFAFinding turns the error of the MFA check of the configuration into the setting it names and the rule. The
// rules of that check name no value. A text of another form keeps the field of the first MFA setting.
func MFAFinding(err error) FieldError {
	_, text, _ := strings.Cut(err.Error(), "field '")

	field, rule, ok := strings.Cut(text, "' ")
	if !ok || !slices.Contains(mfaFields, field) {
		return FieldError{Field: FieldRequireMFA, Detail: "the MFA settings break a rule"}
	}

	return FieldError{Field: field, Detail: rule}
}
