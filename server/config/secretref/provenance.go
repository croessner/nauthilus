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

package secretref

import (
	"maps"
	"slices"
)

// Origin names where the value of a secret-typed configuration field came from.
type Origin uint8

const (
	// OriginInline is text written in the document, including text with embedded placeholders.
	OriginInline Origin = iota

	// OriginEnv is one whole-value environment reference, ${NAME} or ${env:NAME}, or a NAUTHILUS_ variable
	// that overrides the field.
	OriginEnv

	// OriginFile is one whole-value file reference, ${file:/path}.
	OriginFile

	// OriginVault is one whole-value reference into a Vault or OpenBao KV v2 secret, ${vault:path#key}.
	OriginVault
)

// Networked reports whether the origin is a server that the configuration itself configures; such a provider never
// delivers the values needed to reach it or the stores the process starts with.
func (o Origin) Networked() bool {
	return o == OriginVault
}

// String returns the stable name of the origin used in status responses.
func (o Origin) String() string {
	switch o {
	case OriginEnv:
		return SchemeEnv
	case OriginFile:
		return SchemeFile
	case OriginVault:
		return SchemeVault
	default:
		return "inline"
	}
}

// Source describes the origin of one secret value. Target is the variable name or the file path; it is
// configuration, never the secret.
type Source struct {
	Target string
	Origin Origin
}

// Provenance records the source of every non-empty secret-typed value of one configuration candidate, keyed
// by configuration path such as storage.redis.password or identity.oidc.clients[0].client_secret.
type Provenance struct {
	sources map[string]Source
	// files keeps every file reference of the document by path, also after an override replaced its value or
	// its source: the next load opens the file again before the override applies.
	files map[string]string
	// loaded keeps every origin the document resolved, also after an override replaced the value: the next load
	// contacts the same providers before the override applies.
	loaded map[Origin]bool
}

// FileReference is one file reference of the document: the configuration path and the file it names.
type FileReference struct {
	Path   string
	Target string
}

// NewProvenance returns an empty provenance record.
func NewProvenance() *Provenance {
	return &Provenance{sources: make(map[string]Source), files: make(map[string]string), loaded: make(map[Origin]bool)}
}

// Record sets the source of one path. A file source is also kept as a file reference.
func (p *Provenance) Record(path string, source Source) {
	p.sources[path] = source
	p.loaded[source.Origin] = true

	if source.Origin == OriginFile {
		p.files[path] = source.Target
	}
}

// Loaded reports whether the document resolved at least one reference of the origin, also one that an override
// replaced afterwards.
func (p *Provenance) Loaded(origin Origin) bool {
	return p != nil && p.loaded[origin]
}

// FileReferences returns every file reference of the document, sorted by path, including those whose value an
// override replaced.
func (p *Provenance) FileReferences() []FileReference {
	if p == nil {
		return nil
	}

	references := make([]FileReference, 0, len(p.files))
	for _, path := range slices.Sorted(maps.Keys(p.files)) {
		references = append(references, FileReference{Path: path, Target: p.files[path]})
	}

	return references
}

// Remove forgets one path, for a value that an override emptied.
func (p *Provenance) Remove(path string) {
	delete(p.sources, path)
}

// Lookup returns the source of one path.
func (p *Provenance) Lookup(path string) (Source, bool) {
	if p == nil {
		return Source{}, false
	}

	source, ok := p.sources[path]

	return source, ok
}

// Counts returns the number of recorded values per origin.
func (p *Provenance) Counts() map[Origin]int {
	counts := make(map[Origin]int, 3)
	if p == nil {
		return counts
	}

	for _, source := range p.sources {
		counts[source.Origin]++
	}

	return counts
}

// Paths returns the sorted paths whose values have the given origin.
func (p *Provenance) Paths(origin Origin) []string {
	if p == nil {
		return nil
	}

	paths := make([]string, 0)

	for _, path := range slices.Sorted(maps.Keys(p.sources)) {
		if p.sources[path].Origin == origin {
			paths = append(paths, path)
		}
	}

	return paths
}
