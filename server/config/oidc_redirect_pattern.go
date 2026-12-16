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

package config

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	redirectPatternWildcard     = "*"
	redirectPatternHostWildcard = "*."
	redirectPatternPathWildcard = "/*"
	redirectPatternRootPath     = "/"
)

var (
	errRedirectPatternForm = errors.New(
		"must be scheme://host[:port]/path or scheme:/path; the host may start with \"*.\", the port may be \"*\", " +
			"the path may end with \"/*\", and no other wildcard, user, query or fragment is allowed",
	)

	// redirectPatternSchemePattern is the scheme rule of RFC 3986 in lower case.
	redirectPatternSchemePattern = regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`)

	// redirectPlainPathPattern admits a path of segments that consist of unreserved characters. It leaves out
	// empty segments, percent-encoding, path parameters and everything else a receiver may read as a separator.
	redirectPlainPathPattern = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)*/?$`)

	// redirectDotSegmentPattern finds a segment that consists of dots only.
	redirectDotSegmentPattern = regexp.MustCompile(`(^|/)\.+(/|$)`)

	// redirectHostLabelsPattern admits the labels of a host name or an IPv4 address, and so what a host has in
	// front of a wildcard suffix: letters, digits and inner hyphens, separated by single dots.
	redirectHostLabelsPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
)

// OIDCRedirectURIPattern bounds the redirect URIs a managed client may register. It compares the parts of a
// URI one by one instead of the text, so that a wildcard never reaches across a part: "*.example.com" admits
// hosts below example.com and nothing a path or a query could spell.
type OIDCRedirectURIPattern struct {
	scheme     string `mapstructure:"-"`
	host       string `mapstructure:"-"`
	port       string `mapstructure:"-"`
	path       string `mapstructure:"-"`
	hostSuffix bool   `mapstructure:"-"`
	anyPort    bool   `mapstructure:"-"`
	pathPrefix bool   `mapstructure:"-"`
}

// ParseOIDCRedirectURIPattern reads a pattern. The scheme is literal. The host is literal or starts with "*.",
// which admits every host below the rest. The port is literal, absent, or "*" for any port. The path is literal
// or ends with "/*", which admits every path below it.
func ParseOIDCRedirectURIPattern(text string) (OIDCRedirectURIPattern, error) {
	scheme, rest, found := strings.Cut(text, ":")
	scheme = strings.ToLower(scheme)

	if !found || !redirectPatternSchemePattern.MatchString(scheme) || strings.ContainsAny(rest, "?#@\\ ") {
		return OIDCRedirectURIPattern{}, errRedirectPatternForm
	}

	pattern := OIDCRedirectURIPattern{scheme: scheme}
	path := rest

	if authority, hasAuthority := strings.CutPrefix(rest, "//"); hasAuthority {
		var hostPort string

		hostPort, path, _ = strings.Cut(authority, redirectPatternRootPath)
		path = redirectPatternRootPath + path

		if err := pattern.parseAuthority(hostPort); err != nil {
			return OIDCRedirectURIPattern{}, err
		}
	}

	if err := pattern.parsePath(path); err != nil {
		return OIDCRedirectURIPattern{}, err
	}

	return pattern, nil
}

// parseAuthority reads the host and the port of a pattern.
func (p *OIDCRedirectURIPattern) parseAuthority(hostPort string) error {
	host, port, literal := splitRedirectPatternAuthority(hostPort)

	switch {
	case port == redirectPatternWildcard:
		p.anyPort = true
	case port != "":
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return errRedirectPatternForm
		}

		p.port = port
	}

	p.host = strings.ToLower(host)

	if literal {
		if address := net.ParseIP(host); address == nil || address.To4() != nil {
			return errRedirectPatternForm
		}

		return nil
	}

	if suffix, wildcard := strings.CutPrefix(p.host, redirectPatternHostWildcard); wildcard {
		p.hostSuffix = true
		p.host = suffix
	}

	if !redirectHostLabelsPattern.MatchString(p.host) {
		return errRedirectPatternForm
	}

	return nil
}

// splitRedirectPatternAuthority separates the host from the port and reports whether the host is an IPv6
// literal. A literal loses its brackets, which is the form url.URL.Hostname reports.
func splitRedirectPatternAuthority(hostPort string) (host string, port string, literal bool) {
	if bracketed, found := strings.CutPrefix(hostPort, "["); found {
		var closed bool

		host, port, closed = strings.Cut(bracketed, "]")
		if !closed || (port != "" && !strings.HasPrefix(port, ":")) {
			return "", "", true
		}

		return host, strings.TrimPrefix(port, ":"), true
	}

	host, port, _ = strings.Cut(hostPort, ":")

	return host, port, false
}

// parsePath reads the path of a pattern. A pattern without a path admits the root path. The prefix of a path
// wildcard has the form the paths below it must have; any other prefix would admit nothing.
func (p *OIDCRedirectURIPattern) parsePath(path string) error {
	if !strings.HasPrefix(path, redirectPatternRootPath) {
		return errRedirectPatternForm
	}

	if prefix, wildcard := strings.CutSuffix(path, redirectPatternPathWildcard); wildcard {
		p.pathPrefix = true
		path = prefix + redirectPatternRootPath

		if !redirectPathStays(path) {
			return errRedirectPatternForm
		}
	}

	if strings.Contains(path, redirectPatternWildcard) || !redirectPathIsCanonical(path) {
		return errRedirectPatternForm
	}

	p.path = path

	return nil
}

// redirectPathIsCanonical reports whether a literal path has the form a parsed URI reports for it. Matches
// compares that form, so a path in any other spelling would admit nothing.
func redirectPathIsCanonical(path string) bool {
	parsed, err := url.Parse(path)

	return err == nil && parsed.EscapedPath() == path
}

// Matches reports whether a redirect URI lies within the pattern. A URI that does not parse, or that carries a
// user or an opaque part, lies within none.
func (p OIDCRedirectURIPattern) Matches(redirectURI string) bool {
	parsed, err := url.Parse(redirectURI)
	if err != nil || parsed.Opaque != "" || parsed.User != nil {
		return false
	}

	if strings.ToLower(parsed.Scheme) != p.scheme || !p.matchesHost(strings.ToLower(parsed.Hostname())) {
		return false
	}

	if !p.matchesPort(parsed.Port()) {
		return false
	}

	path := parsed.EscapedPath()
	if path == "" {
		path = redirectPatternRootPath
	}

	if p.pathPrefix {
		return strings.HasPrefix(path, p.path) && redirectPathStays(path)
	}

	return path == p.path
}

// redirectPathStays reports whether a path cannot leave the prefix it starts with. Below a path wildcard only
// plain segments are admitted: no dot segment, no empty segment, and no percent-encoding or other character a
// receiver may decode or read as a separator.
func redirectPathStays(path string) bool {
	return redirectPlainPathPattern.MatchString(path) && !redirectDotSegmentPattern.MatchString(path)
}

// matchesPort compares the port of a URI with the port of the pattern. A pattern for any port admits a URI
// without a port and every port number, and nothing else url.Parse lets through as a port.
func (p OIDCRedirectURIPattern) matchesPort(port string) bool {
	if !p.anyPort {
		return port == p.port
	}

	if port == "" {
		return true
	}

	number, err := strconv.ParseUint(port, 10, 16)

	return err == nil && number != 0
}

// matchesHost compares a host with the host of the pattern. A wildcard host admits host names below its suffix
// and never the suffix itself. What stands in front of the suffix has to be made of host labels, so that no
// character a lenient receiver treats as a separator can hide another host there.
func (p OIDCRedirectURIPattern) matchesHost(host string) bool {
	if !p.hostSuffix {
		return host == p.host
	}

	labels, found := strings.CutSuffix(host, "."+p.host)

	return found && redirectHostLabelsPattern.MatchString(labels)
}
