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

package managedlist

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

const (
	// maxStringBytes bounds one element of a string list.
	maxStringBytes = 255
	// maxDomainBytes is the bound DNS sets on a domain name.
	maxDomainBytes = 253
	// maxDescriptionRunes bounds the description of a list.
	maxDescriptionRunes = 256

	fieldType        = "type"
	fieldElements    = FieldElements
	fieldDescription = "description"
)

// Check reports every rule a resource breaks. It needs nothing but the resource and the rules, so the instance
// that writes a record and every instance that reads it reach the same verdict.
func (r *Rules) Check(name string, resource *Resource) []managedresource.FieldError {
	var found managedresource.Findings

	switch {
	case !definitions.ValidManagedListName(resource.Name):
		found.Add(FieldName, "must start with a lower-case letter and hold at most 64 lower-case letters and digits, joined by single underscores")
	case resource.Name != name:
		found.Add(FieldName, "must name the list the request names")
	}

	if utf8.RuneCountInString(resource.Description) > maxDescriptionRunes || strings.ContainsFunc(resource.Description, unicode.IsControl) {
		found.Add(fieldDescription, fmt.Sprintf("must be at most %d characters without control characters", maxDescriptionRunes))
	}

	if !slices.Contains(Types, resource.Type) {
		found.Add(fieldType, "must be strings, networks or domains")

		return found
	}

	r.checkElements(resource, &found)

	return found
}

// checkElements bounds the elements and admits each once, in canonical form and valid for the type. A list
// longer than the bound breaks the rule whatever it holds, so its elements are not looked at.
func (r *Rules) checkElements(resource *Resource, found *managedresource.Findings) {
	if len(resource.Elements) > r.maxElements {
		found.Add(fieldElements, fmt.Sprintf("must list at most %d elements", r.maxElements))

		return
	}

	seen := make(map[string]bool, len(resource.Elements))

	for index, element := range resource.Elements {
		path := fmt.Sprintf("%s[%d]", fieldElements, index)

		switch {
		case !validElement(resource.Type, element):
			found.Add(path, elementRule(resource.Type))
		case Canonical(resource.Type, element) != element:
			found.Add(path, "must be written in canonical form")
		case seen[element]:
			found.Add(path, managedresource.DetailDuplicate)
		}

		seen[element] = true
	}
}

// validElement reports whether an element is valid for the type of its list.
func validElement(kind Type, element string) bool {
	switch kind {
	case TypeNetworks:
		_, ok := networkPrefix(element)
		if address, err := netip.ParseAddr(element); err == nil && address.Zone() != "" {
			return false
		}

		return ok
	case TypeDomains:
		return isDomainName(Canonical(TypeDomains, element))
	default:
		return element != "" && len(element) <= maxStringBytes && utf8.ValidString(element) &&
			!strings.ContainsFunc(element, unicode.IsControl)
	}
}

// elementRule describes the rule an element of a type breaks. It repeats no value of the list.
func elementRule(kind Type) string {
	switch kind {
	case TypeNetworks:
		return "must be an IP address or a CIDR network"
	case TypeDomains:
		return fmt.Sprintf("must be a domain name of at most %d bytes with at least two labels", maxDomainBytes)
	default:
		return fmt.Sprintf("must be a non-empty string of at most %d bytes without control characters", maxStringBytes)
	}
}

// domainLabel is one label of a domain name in canonical form: lower-case letters, digits and inner hyphens.
var domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// isDomainName reports whether a text is a domain name of at least two labels in canonical form, the way RFC
// 1123 admits a host name.
func isDomainName(text string) bool {
	if len(text) > maxDomainBytes {
		return false
	}

	labels := strings.Split(text, ".")
	if len(labels) < 2 {
		return false
	}

	for _, label := range labels {
		if !domainLabel.MatchString(label) {
			return false
		}
	}

	return true
}
