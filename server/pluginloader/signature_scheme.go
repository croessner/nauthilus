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

package pluginloader

import (
	"fmt"

	"github.com/croessner/nauthilus/v4/server/config"
)

// signedArtifact is the verifier-owned snapshot of one artifact whose signature is checked.
type signedArtifact struct {
	path    string
	content []byte
}

// signatureScheme verifies one detached signature file of an artifact with one trusted public key file. Each
// configured signature format has exactly one scheme; the trusted signer and the signature share that format.
type signatureScheme interface {
	verify(artifact signedArtifact, publicKey []byte, signature []byte) error
}

// minisignScheme verifies Ed25519 minisign signatures, including the trusted-comment signature.
type minisignScheme struct{}

// signifyScheme verifies Ed25519 signify-style signatures.
type signifyScheme struct{}

// signatureSchemes maps every supported signature format to its verifier.
var signatureSchemes = map[string]signatureScheme{
	config.PluginSignatureFormatMinisign: minisignScheme{},
	config.PluginSignatureFormatSignify:  signifyScheme{},
	config.PluginSignatureFormatMLDSA:    mldsaScheme{},
}

// signatureSchemeFor returns the verifier of one configured signature format.
func signatureSchemeFor(format string) (signatureScheme, error) {
	scheme, ok := signatureSchemes[format]
	if !ok {
		return nil, fmt.Errorf("%w: unsupported signature format %q", ErrSignatureVerificationFailed, format)
	}

	return scheme, nil
}

// verify checks the artifact and trusted-comment signatures of a minisign file.
func (minisignScheme) verify(artifact signedArtifact, publicKey []byte, signature []byte) error {
	key, err := parseDetachedPublicKey(publicKey)
	if err != nil {
		return err
	}

	parsed, err := parseMinisignSignature(signature)
	if err != nil {
		return err
	}

	return verifyMinisignSignature(artifact.path, artifact.content, key, parsed)
}

// verify checks the artifact signature of a signify file.
func (signifyScheme) verify(artifact signedArtifact, publicKey []byte, signature []byte) error {
	key, err := parseDetachedPublicKey(publicKey)
	if err != nil {
		return err
	}

	parsed, err := parseSignifySignature(signature)
	if err != nil {
		return err
	}

	return verifyPrimaryDetachedSignature(artifact.path, artifact.content, key, parsed)
}
