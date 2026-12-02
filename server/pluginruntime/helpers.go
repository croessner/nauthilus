// Copyright (C) 2026 Christian Roessner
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

package pluginruntime

import (
	"os"
	"strings"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/pluginapi/v1/helpers"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/ipscoper"
)

var _ pluginapi.DeterministicHelpers = (*deterministicHelperFacade)(nil)

// HelperOptions configures deterministic helper behavior for one host.
type HelperOptions struct {
	// Scoping holds the prefix lengths per scope context, resolved once from the configuration.
	Scoping    map[ipscoper.ScopeContext]helpers.IPScopingOptions
	AccountTag helpers.AccountTagOptions
}

type deterministicHelperFacade struct {
	options HelperOptions
}

// HelperOptionsFromConfig derives helper options from the loaded server configuration and Lua-compatible environment knobs.
func HelperOptionsFromConfig(cfg config.File) HelperOptions {
	return HelperOptions{
		AccountTag: helpers.AccountTagOptions{
			UseHashTags:   envBool("USE_KEY_HASHTAGS", true),
			HashTagPrefix: envString("KEY_HASHTAG_PREFIX", "acm-"),
		},
		Scoping: ipscoper.OptionsTable(cfg),
	}
}

// NewDeterministicHelperFacade creates a helper facade for native plugin ports.
func NewDeterministicHelperFacade(options HelperOptions) pluginapi.DeterministicHelpers {
	if options.AccountTag == (helpers.AccountTagOptions{}) {
		options.AccountTag = helpers.DefaultAccountTagOptions()
	}

	return &deterministicHelperFacade{options: options}
}

// AccountTag returns a Redis Cluster hash tag for account-scoped keys.
func (h *deterministicHelperFacade) AccountTag(username string) string {
	if h == nil {
		return helpers.AccountTag(username, helpers.DefaultAccountTagOptions())
	}

	return helpers.AccountTag(username, h.options.AccountTag)
}

// CountryName returns the Lua-compatible display name for a country code.
func (h *deterministicHelperFacade) CountryName(countryCode string) string {
	return helpers.CountryName(countryCode)
}

// ScopedIP returns a stable address or network identifier for a helper context.
func (h *deterministicHelperFacade) ScopedIP(contextName string, ip string) string {
	if h == nil {
		return helpers.ScopedIP(ip, helpers.IPScopingOptions{})
	}

	return helpers.ScopedIP(ip, h.scopingOptions(contextName))
}

// IsRoutableIP reports whether ip is suitable for public routing decisions.
func (h *deterministicHelperFacade) IsRoutableIP(ip string) bool {
	return helpers.IsRoutableIP(ip)
}

// scopingOptions resolves a Lua/native helper context name through the shared ipscoper table.
func (h *deterministicHelperFacade) scopingOptions(contextName string) helpers.IPScopingOptions {
	return h.options.Scoping[ipscoper.ParseScopeContext(contextName)]
}

// envBool reads a Lua-compatible truthy/falsey environment knob.
func envBool(name string, fallback bool) bool {
	value, ok := os.LookupEnv(name)
	if !ok {
		return fallback
	}

	switch strings.ToLower(value) {
	case "", "0", "false":
		return false
	default:
		return true
	}
}

// envString returns the environment value or fallback when unset.
func envString(name string, fallback string) string {
	value, ok := os.LookupEnv(name)
	if !ok || value == "" {
		return fallback
	}

	return value
}
