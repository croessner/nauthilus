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
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
)

// The mldsa signature format signs SHA-512(artifact) || trusted comment with ML-DSA-87 (FIPS 204) under a fixed
// context string. One signature binds the artifact and the trusted comment.
const (
	mldsaSignatureAlgorithm            = "M8"
	mldsaSignatureContext              = "nauthilus-plugin-artifact-v1"
	mldsaSignatureUntrustedComment     = "ML-DSA-87 signature from Nauthilus plugin signing key"
	defaultMLDSAPluginPublicKeyComment = "nauthilus plugin ML-DSA-87 public key"
)

// mldsaScheme verifies ML-DSA-87 plugin signatures.
type mldsaScheme struct{}

// mldsaPublicKey is a parsed trusted ML-DSA signer key.
type mldsaPublicKey struct {
	key   *mldsa.PublicKey
	keyID []byte
}

// mldsaSignature is a parsed ML-DSA signature file.
type mldsaSignature struct {
	keyID          []byte
	signature      []byte
	trustedComment string
}

// mldsaPluginParameters returns the only ML-DSA parameter set accepted for plugin signatures.
func mldsaPluginParameters() mldsa.Parameters {
	return mldsa.MLDSA87()
}

// mldsaSignatureOptions returns the signing and verification options that bind signatures to plugin artifacts.
func mldsaSignatureOptions() *mldsa.Options {
	return &mldsa.Options{Context: mldsaSignatureContext}
}

// ParseMLDSAPluginSigningPrivateKey decodes a base64 ML-DSA-87 seed for build-time signing.
func ParseMLDSAPluginSigningPrivateKey(raw []byte) (*mldsa.PrivateKey, error) {
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return nil, fmt.Errorf("plugin ML-DSA signing private key is empty")
	}

	seed, err := decodePluginSigningPrivateKey(value)
	if err != nil {
		return nil, err
	}
	defer clear(seed)

	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("plugin ML-DSA signing private key has %d bytes, want a %d-byte seed", len(seed), mldsa.PrivateKeySize)
	}

	privateKey, err := mldsa.NewPrivateKey(mldsaPluginParameters(), seed)
	if err != nil {
		return nil, fmt.Errorf("plugin ML-DSA signing private key is invalid: %w", err)
	}

	return privateKey, nil
}

// MLDSAPluginSigningKeyID derives the key id of an ML-DSA plugin signing key.
func MLDSAPluginSigningKeyID(publicKey *mldsa.PublicKey) ([]byte, error) {
	if err := validateMLDSAPluginPublicKey(publicKey); err != nil {
		return nil, err
	}

	return pluginSigningKeyID(publicKey.Bytes()), nil
}

// FormatMLDSAPluginPublicKey formats an ML-DSA-87 public key as a trusted signer key file.
func FormatMLDSAPluginPublicKey(publicKey *mldsa.PublicKey, comment string) ([]byte, error) {
	keyID, err := MLDSAPluginSigningKeyID(publicKey)
	if err != nil {
		return nil, err
	}

	return formatPluginPublicKeyFile(
		comment,
		defaultMLDSAPluginPublicKeyComment,
		taggedDetachedBlob(mldsaSignatureAlgorithm, keyID, publicKey.Bytes()),
	)
}

// FormatMLDSASignature builds an ML-DSA-87 detached signature for an artifact.
func FormatMLDSASignature(artifactPath string, privateKey *mldsa.PrivateKey, trustedComment string) ([]byte, error) {
	if privateKey == nil {
		return nil, fmt.Errorf("plugin ML-DSA signing private key is missing")
	}

	keyID, err := MLDSAPluginSigningKeyID(privateKey.PublicKey())
	if err != nil {
		return nil, err
	}

	if err = validateTrustedComment(trustedComment); err != nil {
		return nil, err
	}

	digest, err := artifactHash(artifactPath, sha512.New())
	if err != nil {
		return nil, err
	}

	// Sign is hedged (randomized) as recommended by FIPS 204; it draws its own randomness.
	signature, err := privateKey.Sign(rand.Reader, mldsaSignedMessage(digest, trustedComment), mldsaSignatureOptions())
	if err != nil {
		return nil, fmt.Errorf("sign plugin artifact %q with ML-DSA: %w", artifactPath, err)
	}

	return []byte(
		minisignCommentPrefix + mldsaSignatureUntrustedComment + "\n" +
			base64.StdEncoding.EncodeToString(taggedDetachedBlob(mldsaSignatureAlgorithm, keyID, signature)) + "\n" +
			minisignTrustedCommentPrefix + trustedComment + "\n",
	), nil
}

// WriteMLDSASignatureFile writes an ML-DSA-87 detached signature for an artifact.
func WriteMLDSASignatureFile(artifactPath string, signaturePath string, privateKey *mldsa.PrivateKey, trustedComment string) error {
	signature, err := FormatMLDSASignature(artifactPath, privateKey, trustedComment)
	if err != nil {
		return err
	}

	return writePluginSignatureFile(signaturePath, signature)
}

// verify checks one ML-DSA signature file against the artifact snapshot and the trusted key.
func (mldsaScheme) verify(artifact signedArtifact, publicKey []byte, signature []byte) error {
	key, err := parseMLDSAPublicKey(publicKey)
	if err != nil {
		return err
	}

	parsed, err := parseMLDSASignature(signature)
	if err != nil {
		return err
	}

	if subtle.ConstantTimeCompare(key.keyID, parsed.keyID) != 1 {
		return fmt.Errorf("%w: signer key id mismatch", ErrSignatureVerificationFailed)
	}

	digest := sha512.Sum512(artifact.content)
	message := mldsaSignedMessage(digest[:], parsed.trustedComment)

	if err = mldsa.Verify(key.key, message, parsed.signature, mldsaSignatureOptions()); err != nil {
		return fmt.Errorf("%w: ML-DSA artifact signature mismatch", ErrSignatureVerificationFailed)
	}

	return nil
}

// parseMLDSAPublicKey decodes a trusted ML-DSA-87 signer key file.
func parseMLDSAPublicKey(raw []byte) (mldsaPublicKey, error) {
	params := mldsaPluginParameters()

	blob, err := decodeDetachedPayload(raw, 2+detachedSignatureKeyIDSize+params.PublicKeySize())
	if err != nil {
		return mldsaPublicKey{}, fmt.Errorf("%w: invalid ML-DSA public key: %v", ErrSignatureVerificationFailed, err)
	}

	if string(blob[:2]) != mldsaSignatureAlgorithm {
		return mldsaPublicKey{}, fmt.Errorf("%w: unsupported ML-DSA public key algorithm", ErrSignatureVerificationFailed)
	}

	key, err := mldsa.NewPublicKey(params, blob[2+detachedSignatureKeyIDSize:])
	if err != nil {
		return mldsaPublicKey{}, fmt.Errorf("%w: invalid ML-DSA public key: %v", ErrSignatureVerificationFailed, err)
	}

	return mldsaPublicKey{
		key:   key,
		keyID: append([]byte{}, blob[2:2+detachedSignatureKeyIDSize]...),
	}, nil
}

// parseMLDSASignature decodes an ML-DSA signature file: untrusted comment, signature payload, trusted comment.
func parseMLDSASignature(raw []byte) (mldsaSignature, error) {
	lines := splitDetachedLines(raw)
	if len(lines) < 3 {
		return mldsaSignature{}, fmt.Errorf("%w: ML-DSA signature must contain three lines", ErrSignatureVerificationFailed)
	}

	if !strings.HasPrefix(lines[0], minisignCommentPrefix) {
		return mldsaSignature{}, fmt.Errorf("%w: ML-DSA untrusted comment missing", ErrSignatureVerificationFailed)
	}

	blob, err := decodeBase64Payload(lines[1], 2+detachedSignatureKeyIDSize+mldsaPluginParameters().SignatureSize())
	if err != nil {
		return mldsaSignature{}, fmt.Errorf("%w: invalid ML-DSA signature payload: %v", ErrSignatureVerificationFailed, err)
	}

	if string(blob[:2]) != mldsaSignatureAlgorithm {
		return mldsaSignature{}, fmt.Errorf("%w: unsupported ML-DSA signature algorithm", ErrSignatureVerificationFailed)
	}

	trustedComment, ok := strings.CutPrefix(lines[2], minisignTrustedCommentPrefix)
	if !ok {
		return mldsaSignature{}, fmt.Errorf("%w: ML-DSA trusted comment missing", ErrSignatureVerificationFailed)
	}

	return mldsaSignature{
		keyID:          append([]byte{}, blob[2:2+detachedSignatureKeyIDSize]...),
		signature:      append([]byte{}, blob[2+detachedSignatureKeyIDSize:]...),
		trustedComment: trustedComment,
	}, nil
}

// mldsaSignedMessage returns the signed message: the artifact digest followed by the trusted comment.
func mldsaSignedMessage(digest []byte, trustedComment string) []byte {
	message := make([]byte, 0, len(digest)+len(trustedComment))
	message = append(message, digest...)

	return append(message, trustedComment...)
}

// validateMLDSAPluginPublicKey checks that a key uses the accepted ML-DSA parameter set.
func validateMLDSAPluginPublicKey(publicKey *mldsa.PublicKey) error {
	if publicKey == nil {
		return fmt.Errorf("plugin ML-DSA signing public key is missing")
	}

	if publicKey.Parameters() != mldsaPluginParameters() {
		return fmt.Errorf("plugin ML-DSA signing key uses %s, want %s", publicKey.Parameters(), mldsaPluginParameters())
	}

	return nil
}
