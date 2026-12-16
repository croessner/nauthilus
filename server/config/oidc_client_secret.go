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
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/croessner/nauthilus/v4/server/secret"
)

// OIDCClientSecretDigestPrefix names the digest algorithm in front of the hexadecimal digest.
const OIDCClientSecretDigestPrefix = "sha256:"

var (
	errOIDCClientSecretDigestForm = errors.New(
		"must be \"" + OIDCClientSecretDigestPrefix + "\" followed by the 64 hexadecimal digits of the SHA-256 digest",
	)
	errOIDCClientSecretDigestEmpty = errors.New("is the digest of an empty secret")
	errOIDCClientSecretBothForms   = errors.New("client_secret and client_secret_digest are mutually exclusive")

	// emptyClientSecretSum is the digest no client may carry: it would accept an empty secret.
	emptyClientSecretSum = sha256.Sum256(nil)
)

// OIDCClientSecretDigest is the digest form of a client secret: "sha256:" followed by the hexadecimal SHA-256
// digest of the secret. No protocol flow needs the plain text, so a client may carry this instead. A plain digest
// is only as strong as the secret behind it, which must be long and random; for the same reason the value is
// kept out of logs and dumps like a secret: formatting, structured logging and the JSON and YAML encoders print a
// placeholder. Code that has to store or transport the digest converts it to a string on purpose. Unlike
// secret.Value the type is a string, so three ways still print it: fmt when it walks a struct that holds a client
// in an unexported field, the TOML encoder, which ignores the text form of a string type, and JSON when the
// digest is a map key.
type OIDCClientSecretDigest string

// NewOIDCClientSecretDigest returns the digest form of a client secret.
func NewOIDCClientSecretDigest(clientSecret string) OIDCClientSecretDigest {
	sum := sha256.Sum256([]byte(clientSecret))

	return OIDCClientSecretDigest(OIDCClientSecretDigestPrefix + hex.EncodeToString(sum[:]))
}

// IsZero reports whether no digest is set.
func (d OIDCClientSecretDigest) IsZero() bool {
	return d == ""
}

// Validate reports why the value is not a usable digest: a wrong form, or the digest of an empty secret.
func (d OIDCClientSecretDigest) Validate() error {
	_, err := d.sum()

	return err
}

// Matches reports whether the presented secret has this digest. The digests are compared in constant time; a
// value that does not validate matches nothing.
func (d OIDCClientSecretDigest) Matches(presented string) bool {
	expected, err := d.sum()
	if err != nil {
		return false
	}

	actual := sha256.Sum256([]byte(presented))

	return subtle.ConstantTimeCompare(expected, actual[:]) == 1
}

// Format prints a placeholder instead of the digest for every formatting verb.
func (d OIDCClientSecretDigest) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, d.redacted())
}

// LogValue keeps the digest out of structured logs.
func (d OIDCClientSecretDigest) LogValue() slog.Value {
	return slog.StringValue(d.redacted())
}

// MarshalText keeps the digest out of what the JSON and YAML encoders write, such as a client logged as JSON.
func (d OIDCClientSecretDigest) MarshalText() ([]byte, error) {
	return []byte(d.redacted()), nil
}

// redacted returns the placeholder of a set digest and nothing for an unset one.
func (d OIDCClientSecretDigest) redacted() string {
	if d.IsZero() {
		return ""
	}

	return secret.Redacted
}

// sum decodes the digest and rejects every value a client must not carry.
func (d OIDCClientSecretDigest) sum() ([]byte, error) {
	encoded, found := strings.CutPrefix(string(d), OIDCClientSecretDigestPrefix)
	if !found || len(encoded) != hex.EncodedLen(sha256.Size) {
		return nil, errOIDCClientSecretDigestForm
	}

	sum, err := hex.DecodeString(encoded)
	if err != nil {
		return nil, errOIDCClientSecretDigestForm
	}

	if subtle.ConstantTimeCompare(sum, emptyClientSecretSum[:]) == 1 {
		return nil, errOIDCClientSecretDigestEmpty
	}

	return sum, nil
}

// HasClientSecret reports whether the client holds a shared secret to authenticate with, as plain text or as a
// digest. A client without one is public, and a secret it presents is not checked at all, so every reader that
// asks "is there a secret" must ask here.
func (c *OIDCClient) HasClientSecret() bool {
	return c != nil && (!c.ClientSecret.IsZero() || !c.ClientSecretDigest.IsZero())
}

// VerifyClientSecret reports whether the presented secret is the shared secret of the client. It is the one
// place that compares client secrets and knows both forms: a digest is compared with the digest of the
// presented secret, plain text directly, in constant time for a presented secret of the right length. A client
// that holds no secret matches nothing, not even an empty one, and neither does a client that carries both
// forms, which validation rejects.
func (c *OIDCClient) VerifyClientSecret(presented string) bool {
	if !c.HasClientSecret() {
		return false
	}

	if !c.ClientSecretDigest.IsZero() {
		return c.ClientSecret.IsZero() && c.ClientSecretDigest.Matches(presented)
	}

	matched := false

	c.ClientSecret.WithBytes(func(expected []byte) {
		matched = subtle.ConstantTimeCompare(expected, []byte(presented)) == 1
	})

	return matched
}

// ClientSecretLength returns the length of the shared secret for mismatch diagnostics, and whether it is known.
// Behind a digest it is not.
func (c *OIDCClient) ClientSecretLength() (int, bool) {
	if c == nil || c.ClientSecret.IsZero() || !c.ClientSecretDigest.IsZero() {
		return 0, false
	}

	return c.ClientSecret.Len(), true
}

// validateSecretForm reports why the secret of the client is not usable as configured: it is given in both
// forms, or its digest does not validate.
func (c *OIDCClient) validateSecretForm() error {
	if c == nil || c.ClientSecretDigest.IsZero() {
		return nil
	}

	if !c.ClientSecret.IsZero() {
		return errOIDCClientSecretBothForms
	}

	return c.ClientSecretDigest.Validate()
}

// validateIDPOIDCClientSecrets rejects a client that carries its secret in both forms or an unusable digest.
func (f *FileSettings) validateIDPOIDCClientSecrets() error {
	if f == nil || f.IDP == nil {
		return nil
	}

	for idx := range f.IDP.OIDC.Clients {
		if err := f.IDP.OIDC.Clients[idx].validateSecretForm(); err != nil {
			return NewValidationProblem(fmt.Sprintf("identity.oidc.clients[%d].client_secret_digest", idx), err.Error())
		}
	}

	return nil
}
