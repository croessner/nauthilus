// Copyright (C) 2024 Christian Rößner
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

package core

import (
	"context"
	"net/url"
	"slices"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/util"

	"github.com/go-webauthn/webauthn/webauthn"
)

// InitWebAuthn builds one WebAuthn relying party per tenant: the default tenant from the global configuration and
// every named tenant from its tenant view. The legacy behavior (logging on error) is preserved.
func (b DefaultBootstrap) InitWebAuthn() error {
	parties := make(map[string]*webauthn.WebAuthn)

	for _, tenant := range config.AllTenantsOf(b.cfg) {
		idpCfg := tenant.View(b.cfg).GetIDP()

		if !tenantNeedsRelyingParty(tenant, idpCfg, b.cfg.GetServer()) {
			continue
		}

		party, err := b.newRelyingParty(tenant.Name(), idpCfg)
		if err != nil {
			level.Error(b.logger).Log(
				definitions.LogKeyMsg, "Failed to create WebAuthn from environment",
				definitions.LogKeyTenant, tenant.Name(),
				definitions.LogKeyError, err,
			)

			return err
		}

		parties[tenant.Name()] = party
	}

	webAuthnParties.replace(parties)

	return nil
}

// newRelyingParty builds the WebAuthn relying party of one tenant identity section.
func (b DefaultBootstrap) newRelyingParty(tenant string, idpCfg *config.IDPSection) (*webauthn.WebAuthn, error) {
	rpID := resolvedWebAuthnRPID(idpCfg.WebAuthn.RPID, idpCfg.OIDC.Issuer)
	origins := resolvedWebAuthnOrigins(idpCfg.WebAuthn.AcceptedOrigins(), b.env.GetDevMode())

	logWebAuthnConfig(b, tenant, idpCfg, rpID, origins)

	return webauthn.New(newWebAuthnConfig(idpCfg, rpID, origins))
}

// tenantNeedsRelyingParty reports whether a tenant gets a WebAuthn relying party. A named tenant without a relying
// party ID has no WebAuthn; its ceremonies fail closed with ErrWebAuthnUnavailable.
func tenantNeedsRelyingParty(tenant *config.Tenant, idpCfg *config.IDPSection, serverCfg *config.ServerSection) bool {
	if tenant.IsDefault() {
		return shouldInitWebAuthn(idpCfg, serverCfg)
	}

	return idpCfg.WebAuthn.RPID != ""
}

// shouldInitWebAuthn reports whether configured server features need WebAuthn bootstrap.
func shouldInitWebAuthn(idpCfg *config.IDPSection, serverCfg *config.ServerSection) bool {
	hasFrontend := serverCfg.Frontend.Enabled
	hasIDP := idpCfg.OIDC.Enabled || idpCfg.SAML2.Enabled
	hasWebAuthnConfig := idpCfg.WebAuthn.RPDisplayName != "" || idpCfg.WebAuthn.RPID != "" || len(idpCfg.WebAuthn.RPOrigins) > 0

	return hasFrontend || hasIDP || hasWebAuthnConfig
}

// resolvedWebAuthnRPID derives the RP ID from the issuer when the configured value is local.
func resolvedWebAuthnRPID(rpID string, issuer string) string {
	if rpID != "" && rpID != "localhost" {
		return rpID
	}

	if issuer == "" {
		return rpID
	}

	if u, err := url.Parse(issuer); err == nil {
		return u.Hostname()
	}

	return rpID
}

// resolvedWebAuthnOrigins adds developer localhost origins when dev mode is enabled.
func resolvedWebAuthnOrigins(origins []string, devMode bool) []string {
	if !devMode || slices.Contains(origins, "https://localhost:9443") {
		return origins
	}

	return append(origins, "https://localhost:9443", "http://localhost:9094")
}

// logWebAuthnConfig emits the resolved WebAuthn bootstrap values of one tenant.
func logWebAuthnConfig(b DefaultBootstrap, tenant string, idpCfg *config.IDPSection, rpID string, origins []string) {
	util.DebugModuleWithCfg(
		context.Background(),
		b.cfg,
		b.logger,
		definitions.DbgWebAuthn,
		definitions.LogKeyMsg, "WebAuthn config resolved",
		definitions.LogKeyTenant, tenant,
		"rp_id", rpID,
		"rp_display_name", idpCfg.WebAuthn.RPDisplayName,
		"rp_origins", origins,
		"authenticator_attachment", idpCfg.WebAuthn.GetAuthenticatorAttachment(),
		"resident_key", idpCfg.WebAuthn.GetResidentKey(),
		"user_verification", idpCfg.WebAuthn.GetUserVerification(),
		"oidc_issuer", idpCfg.OIDC.Issuer,
		"dev_mode", b.env.GetDevMode(),
	)
}

// newWebAuthnConfig builds the runtime WebAuthn library configuration.
func newWebAuthnConfig(idpCfg *config.IDPSection, rpID string, origins []string) *webauthn.Config {
	return &webauthn.Config{
		RPDisplayName:          idpCfg.WebAuthn.RPDisplayName,
		RPID:                   rpID,
		RPOrigins:              origins,
		AuthenticatorSelection: buildAuthenticatorSelection(idpCfg.WebAuthn),
		Timeouts: webauthn.TimeoutsConfig{
			Login: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    time.Second * 60,
				TimeoutUVD: time.Second * 60,
			},
			Registration: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    time.Second * 60,
				TimeoutUVD: time.Second * 60,
			},
		},
	}
}
