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

package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/pluginloader"
)

// signingFormat creates and parses the signing keys of one plugin signature format.
type signingFormat interface {
	// generate creates a new random signing key.
	generate() (signingKey, error)
	// parse decodes the base64 private key text of a key file or build secret.
	parse(raw []byte) (signingKey, error)
	// envPrefix names the build secret variables, for example NAUTHILUS_PLUGIN_SIGNING_KEY.
	envPrefix() string
	// signatureExtension is appended to the artifact path when no signature path is given.
	signatureExtension() string
	// trustedComment returns the default trusted comment for an artifact base name.
	trustedComment(base string) string
}

// signingKey signs plugin artifacts and exports its public key in one format.
type signingKey interface {
	seed() []byte
	keyID() ([]byte, error)
	publicKeyText(comment string) ([]byte, error)
	sign(artifact string, signaturePath string, trustedComment string) error
}

// minisignFormat creates Ed25519 keys and minisign signatures.
type minisignFormat struct{}

// mldsaFormat creates ML-DSA-87 keys and mldsa signatures.
type mldsaFormat struct{}

// ed25519SigningKey is an Ed25519 build key.
type ed25519SigningKey struct {
	privateKey ed25519.PrivateKey
}

// mldsaSigningKey is an ML-DSA-87 build key.
type mldsaSigningKey struct {
	privateKey *mldsa.PrivateKey
}

// signingFormats maps every --format value to its key format.
var signingFormats = map[string]signingFormat{
	config.PluginSignatureFormatMinisign: minisignFormat{},
	config.PluginSignatureFormatMLDSA:    mldsaFormat{},
}

// signingFormatByName returns the key format of a --format value.
func signingFormatByName(name string) (signingFormat, error) {
	format, ok := signingFormats[name]
	if !ok {
		return nil, fmt.Errorf("unsupported --format %q, want one of %s", name, strings.Join(signingFormatNames(), ", "))
	}

	return format, nil
}

// signingFormatNames lists the supported --format values in stable order.
func signingFormatNames() []string {
	names := make([]string, 0, len(signingFormats))
	for name := range signingFormats {
		names = append(names, name)
	}

	slices.Sort(names)

	return names
}

// generate creates a random Ed25519 key.
func (minisignFormat) generate() (signingKey, error) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate plugin signing key: %w", err)
	}

	return ed25519SigningKey{privateKey: privateKey}, nil
}

// parse decodes a base64 Ed25519 seed or private key.
func (minisignFormat) parse(raw []byte) (signingKey, error) {
	privateKey, err := pluginloader.ParsePluginSigningPrivateKey(raw)
	if err != nil {
		return nil, err
	}

	return ed25519SigningKey{privateKey: privateKey}, nil
}

// envPrefix names the Ed25519 build secret variables.
func (minisignFormat) envPrefix() string {
	return "NAUTHILUS_PLUGIN_SIGNING_KEY"
}

// signatureExtension is the minisign signature suffix.
func (minisignFormat) signatureExtension() string {
	return ".minisig"
}

// trustedComment marks minisign signatures as prehashed.
func (minisignFormat) trustedComment(base string) string {
	return base + "\thashed"
}

// generate creates a random ML-DSA-87 key.
func (mldsaFormat) generate() (signingKey, error) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("generate plugin ML-DSA signing key: %w", err)
	}

	return mldsaSigningKey{privateKey: privateKey}, nil
}

// parse decodes a base64 ML-DSA-87 seed.
func (mldsaFormat) parse(raw []byte) (signingKey, error) {
	privateKey, err := pluginloader.ParseMLDSAPluginSigningPrivateKey(raw)
	if err != nil {
		return nil, err
	}

	return mldsaSigningKey{privateKey: privateKey}, nil
}

// envPrefix names the ML-DSA build secret variables.
func (mldsaFormat) envPrefix() string {
	return "NAUTHILUS_PLUGIN_MLDSA_SIGNING_KEY"
}

// signatureExtension is the ML-DSA signature suffix.
func (mldsaFormat) signatureExtension() string {
	return ".mldsa"
}

// trustedComment names the ML-DSA parameter set.
func (mldsaFormat) trustedComment(base string) string {
	return base + "\tml-dsa-87"
}

// seed returns the 32-byte Ed25519 seed stored in build secrets.
func (k ed25519SigningKey) seed() []byte {
	return k.privateKey.Seed()
}

// keyID derives the minisign key id.
func (k ed25519SigningKey) keyID() ([]byte, error) {
	return pluginloader.DefaultPluginSigningKeyID(k.publicKey())
}

// publicKeyText formats the trusted signer key file.
func (k ed25519SigningKey) publicKeyText(comment string) ([]byte, error) {
	keyID, err := k.keyID()
	if err != nil {
		return nil, err
	}

	return pluginloader.FormatPluginPublicKey(k.publicKey(), keyID, comment)
}

// sign writes a minisign signature.
func (k ed25519SigningKey) sign(artifact string, signaturePath string, trustedComment string) error {
	keyID, err := k.keyID()
	if err != nil {
		return err
	}

	return pluginloader.WriteMinisignSignatureFile(artifact, signaturePath, k.privateKey, keyID, trustedComment)
}

// publicKey returns the Ed25519 public key component.
func (k ed25519SigningKey) publicKey() ed25519.PublicKey {
	publicKey, _ := k.privateKey.Public().(ed25519.PublicKey)

	return publicKey
}

// seed returns the 32-byte ML-DSA seed stored in build secrets.
func (k mldsaSigningKey) seed() []byte {
	return k.privateKey.Bytes()
}

// keyID derives the ML-DSA key id.
func (k mldsaSigningKey) keyID() ([]byte, error) {
	return pluginloader.MLDSAPluginSigningKeyID(k.privateKey.PublicKey())
}

// publicKeyText formats the trusted signer key file.
func (k mldsaSigningKey) publicKeyText(comment string) ([]byte, error) {
	return pluginloader.FormatMLDSAPluginPublicKey(k.privateKey.PublicKey(), comment)
}

// sign writes an ML-DSA signature.
func (k mldsaSigningKey) sign(artifact string, signaturePath string, trustedComment string) error {
	return pluginloader.WriteMLDSASignatureFile(artifact, signaturePath, k.privateKey, trustedComment)
}
