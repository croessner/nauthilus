// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// webAuthnClientExtensionResultsMember is the JSON member that carries the client extension outputs of a response.
const webAuthnClientExtensionResultsMember = "clientExtensionResults"

// webAuthnLoginRejectedMessage is the localization message ID the browser shows when an assertion does not verify.
// The verification detail is logged only, so library internals never reach the user.
const webAuthnLoginRejectedMessage = "The security key could not be verified. Please try again."

// webAuthnRegistrationRejectedMessage is the generic answer to a registration response that did not parse or verify.
const webAuthnRegistrationRejectedMessage = "The security key could not be registered. Please try again."

// webAuthnLegacyAppIDOutputs names the FIDO AppID extension outputs that browsers may return without a request.
var webAuthnLegacyAppIDOutputs = []string{protocol.ExtensionAppID, protocol.ExtensionAppIDExclude}

// dropUnsolicitedAppIDOutputs removes FIDO AppID extension outputs that the ceremony did not request.
//
// Safari 27 returns an "appid" output on assertions although Nauthilus never requests the extension, and
// go-webauthn rejects every unsolicited client extension output. The AppID outputs decide nothing on their own when
// they were not requested: the RP ID hash of the authenticator data is still verified against the configured RP ID.
// Only these two outputs are dropped, so every other unsolicited output stays rejected by the library. A body that
// is not a JSON object is returned unchanged for the library parser to reject.
func dropUnsolicitedAppIDOutputs(response []byte, requested protocol.SessionExtensions) []byte {
	var members map[string]json.RawMessage

	if err := json.Unmarshal(response, &members); err != nil {
		return response
	}

	for key, value := range members {
		if !strings.EqualFold(key, webAuthnClientExtensionResultsMember) {
			continue
		}

		outputs, changed := withoutUnsolicitedAppIDOutputs(value, requested)
		if !changed {
			continue
		}

		members[key] = outputs

		cleaned, err := json.Marshal(members)
		if err != nil {
			return response
		}

		return cleaned
	}

	return response
}

// withoutUnsolicitedAppIDOutputs deletes unrequested AppID members, matching names case-insensitively like the
// library decoder does. It reports whether anything was removed.
func withoutUnsolicitedAppIDOutputs(
	outputs json.RawMessage,
	requested protocol.SessionExtensions,
) (json.RawMessage, bool) {
	var members map[string]json.RawMessage

	if err := json.Unmarshal(outputs, &members); err != nil || members == nil {
		return outputs, false
	}

	changed := false

	for key := range members {
		for _, name := range webAuthnLegacyAppIDOutputs {
			if strings.EqualFold(key, name) && !slices.Contains(requested.Requested, name) {
				delete(members, key)

				changed = true
			}
		}
	}

	if !changed {
		return outputs, false
	}

	cleaned, err := json.Marshal(members)
	if err != nil {
		return outputs, false
	}

	return cleaned, true
}

// verifyWebAuthnLoginResponse parses one bounded assertion body and validates it against the stored ceremony with
// the relying party of the request tenant.
func verifyWebAuthnLoginResponse(
	ctx context.Context,
	user *backend.User,
	sessionData *webauthn.SessionData,
	body io.Reader,
) (*webauthn.Credential, error) {
	requestBody, err := util.ReadBoundedRequestBody(body, util.DefaultHTTPRequestBodyLimit)
	if err != nil {
		return nil, err
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(
		dropUnsolicitedAppIDOutputs(requestBody, sessionData.Extensions),
	)
	if err != nil {
		return nil, err
	}

	party, err := webAuthnPartyForUser(ctx, user)
	if err != nil {
		return nil, err
	}

	return party.ValidateLogin(user, *sessionData, parsed)
}

// webAuthnErrorDetail returns the loggable text of a WebAuthn verification error. go-webauthn protocol errors print
// only their details, so the developer information that names the failing check is appended when present.
func webAuthnErrorDetail(err error) string {
	if err == nil {
		return ""
	}

	var protocolErr *protocol.Error
	if errors.As(err, &protocolErr) && protocolErr.DevInfo != "" {
		return protocolErr.Details + ": " + protocolErr.DevInfo
	}

	return err.Error()
}
