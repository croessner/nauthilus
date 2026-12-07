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
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
)

const (
	testMLDSASignerID       = "build_pq"
	testMLDSATrustedComment = "timestamp:1760000000\tfile:geoip.so"
)

// writeMLDSAFixture creates a trusted ML-DSA public key file and an ML-DSA signature of artifact.
func writeMLDSAFixture(t *testing.T, root string, artifact string) (string, string) {
	t.Helper()

	privateKey := generateMLDSAPluginSigningKey(t)

	publicKeyText, err := FormatMLDSAPluginPublicKey(privateKey.PublicKey(), "ml-dsa public key")
	if err != nil {
		t.Fatalf("format ML-DSA public key: %v", err)
	}

	keyPath := writePluginArtifact(t, root, "build-mldsa.pub", publicKeyText)
	signaturePath := filepath.Join(root, "geoip.so.mldsa")

	if err = WriteMLDSASignatureFile(artifact, signaturePath, privateKey, testMLDSATrustedComment); err != nil {
		t.Fatalf("write ML-DSA signature: %v", err)
	}

	return keyPath, signaturePath
}

// generateMLDSAPluginSigningKey creates an ML-DSA-87 key through the signing-key parser, as the signer CLI does.
func generateMLDSAPluginSigningKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()

	generated, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("generate ML-DSA key: %v", err)
	}

	privateKey, err := ParseMLDSAPluginSigningPrivateKey([]byte(base64.StdEncoding.EncodeToString(generated.Bytes())))
	if err != nil {
		t.Fatalf("parse ML-DSA seed: %v", err)
	}

	return privateKey
}

func TestVerifier_VerifiesMLDSADetachedSignature(t *testing.T) {
	pluginDir := t.TempDir()
	artifact := writePluginArtifact(t, pluginDir, testPluginArtifactName, []byte(testPluginContent))
	keyPath, signature := writeMLDSAFixture(t, pluginDir, artifact)

	verified, err := verifySignedModule(t, pluginDir, artifact, keyPath, signature, config.PluginSignatureFormatMLDSA)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	if len(verified) != 1 || verified[0].Signer == nil || verified[0].Signer.ID != testPluginSignerID {
		t.Fatalf("Verify() = %#v, want the ML-DSA signer", verified)
	}
}

// TestVerifier_RejectsForgedMLDSASignatures changes one input of a valid ML-DSA signature at a time; every change
// must fail closed.
func TestVerifier_RejectsForgedMLDSASignatures(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string, artifact string, keyPath string, signaturePath string){
		"tampered artifact": func(t *testing.T, _ string, artifact string, _ string, _ string) {
			rewriteFixture(t, artifact, func(string) string { return "tampered plugin" })
		},
		"tampered trusted comment": func(t *testing.T, _ string, _ string, _ string, signaturePath string) {
			rewriteFixture(t, signaturePath, func(text string) string { return strings.Replace(text, "geoip.so", "other.so", 1) })
		},
		"other trusted key": func(t *testing.T, dir string, _ string, keyPath string, _ string) {
			otherKey, _ := writeMLDSAFixture(t, t.TempDir(), writePluginArtifact(t, dir, "other.so", []byte("other")))
			rewriteFixture(t, keyPath, func(string) string { return string(readFixture(t, otherKey)) })
		},
		"other key behind the trusted key id": func(t *testing.T, dir string, _ string, keyPath string, _ string) {
			otherKey, _ := writeMLDSAFixture(t, t.TempDir(), writePluginArtifact(t, dir, "other.so", []byte("other")))
			trustedID := decodeFixturePayload(t, keyPath)[2 : 2+detachedSignatureKeyIDSize]
			forged := decodeFixturePayload(t, otherKey)
			copy(forged[2:], trustedID)
			rewriteFixture(t, keyPath, func(string) string { return "untrusted comment: forged\n" + base64ForTest(forged) + "\n" })
		},
		"garbled signature payload": func(t *testing.T, _ string, _ string, _ string, signaturePath string) {
			rewriteFixture(t, signaturePath, func(text string) string {
				lines := strings.Split(text, "\n")
				lines[1] = lines[1][:len(lines[1])/2]

				return strings.Join(lines, "\n")
			})
		},
		"missing trusted comment": func(t *testing.T, _ string, _ string, _ string, signaturePath string) {
			rewriteFixture(t, signaturePath, func(text string) string { return strings.Join(strings.Split(text, "\n")[:2], "\n") })
		},
		"Ed25519 key in an ML-DSA signer": func(t *testing.T, _ string, artifact string, keyPath string, _ string) {
			edKey, _ := writeMinisignFixture(t, t.TempDir(), artifact)
			rewriteFixture(t, keyPath, func(string) string { return string(readFixture(t, edKey)) })
		},
	}

	for name, forge := range cases {
		t.Run(name, func(t *testing.T) {
			pluginDir := t.TempDir()
			artifact := writePluginArtifact(t, pluginDir, testPluginArtifactName, []byte(testPluginContent))
			keyPath, signature := writeMLDSAFixture(t, pluginDir, artifact)

			forge(t, pluginDir, artifact, keyPath, signature)

			_, err := verifySignedModule(t, pluginDir, artifact, keyPath, signature, config.PluginSignatureFormatMLDSA)
			if !errors.Is(err, ErrSignatureVerificationFailed) {
				t.Fatalf("Verify() error = %v, want ErrSignatureVerificationFailed", err)
			}
		})
	}
}

// TestVerifier_RequiresEveryConfiguredSignature verifies a module with an Ed25519 and an ML-DSA signature: both must
// verify, and both signers are reported.
func TestVerifier_RequiresEveryConfiguredSignature(t *testing.T) {
	for _, tamperMLDSA := range []bool{false, true} {
		pluginDir := t.TempDir()
		artifact := writePluginArtifact(t, pluginDir, testPluginArtifactName, []byte(testPluginContent))
		edKey, edSignature := writeMinisignFixture(t, pluginDir, artifact)
		pqKey, pqSignature := writeMLDSAFixture(t, pluginDir, artifact)

		if tamperMLDSA {
			rewriteFixture(t, pqSignature, func(text string) string { return strings.Replace(text, "geoip.so", "other.so", 1) })
		}

		verified, err := newFilesystemVerifier().Verify(&config.PluginsSection{
			AllowedDirs:              []string{pluginDir},
			VerificationPolicy:       config.PluginVerificationPolicySignatureRequired,
			RequiredSignatureFormats: []string{config.PluginSignatureFormatMinisign, config.PluginSignatureFormatMLDSA},
			Trust: config.PluginTrustSection{Signers: []config.PluginTrustSigner{
				{ID: testPluginSignerID, Format: config.PluginSignatureFormatMinisign, PublicKeyFile: edKey},
				{ID: testMLDSASignerID, Format: config.PluginSignatureFormatMLDSA, PublicKeyFile: pqKey},
			}},
			Modules: []config.PluginModule{{
				Name:       testPluginModuleName,
				Path:       artifact,
				Signature:  config.PluginSignatureFormatMinisign + ":" + edSignature,
				Signer:     testPluginSignerID,
				Signatures: []config.PluginModuleSignature{{Signature: config.PluginSignatureFormatMLDSA + ":" + pqSignature, Signer: testMLDSASignerID}},
			}},
		})

		if tamperMLDSA {
			if !errors.Is(err, ErrSignatureVerificationFailed) {
				t.Fatalf("Verify() with a forged ML-DSA signature error = %v, want ErrSignatureVerificationFailed", err)
			}

			continue
		}

		if err != nil {
			t.Fatalf("Verify() error = %v", err)
		}

		if signers := verified[0].Signers; len(signers) != 2 || signers[0].ID != testPluginSignerID || signers[1].ID != testMLDSASignerID {
			t.Fatalf("Verify() signers = %#v, want the Ed25519 and the ML-DSA signer", signers)
		}

		if verified[0].Signer.ID != testPluginSignerID {
			t.Fatalf("Verify() primary signer = %q, want %q", verified[0].Signer.ID, testPluginSignerID)
		}
	}
}

func TestParseMLDSAPluginSigningPrivateKeyRejectsInvalidSeeds(t *testing.T) {
	for _, raw := range []string{"", "not base64!", base64.StdEncoding.EncodeToString(make([]byte, 31))} {
		if _, err := ParseMLDSAPluginSigningPrivateKey([]byte(raw)); err == nil {
			t.Fatalf("ParseMLDSAPluginSigningPrivateKey(%q) error = nil", raw)
		}
	}
}

func TestFormatMLDSASignatureRejectsMultilineTrustedComment(t *testing.T) {
	pluginDir := t.TempDir()
	artifact := writePluginArtifact(t, pluginDir, testPluginArtifactName, []byte(testPluginContent))

	if _, err := FormatMLDSASignature(artifact, generateMLDSAPluginSigningKey(t), "line one\nline two"); err == nil {
		t.Fatal("FormatMLDSASignature() error = nil for a multiline trusted comment")
	}
}

// rewriteFixture replaces the content of a fixture file.
func rewriteFixture(t *testing.T, path string, rewrite func(string) string) {
	t.Helper()

	if err := os.WriteFile(path, []byte(rewrite(string(readFixture(t, path)))), 0o600); err != nil {
		t.Fatalf("rewrite fixture %s: %v", path, err)
	}
}

// readFixture reads one fixture file.
func readFixture(t *testing.T, path string) []byte {
	t.Helper()

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}

	return content
}

// decodeFixturePayload returns the binary payload of a key or signature file.
func decodeFixturePayload(t *testing.T, path string) []byte {
	t.Helper()

	payload, err := base64.StdEncoding.DecodeString(strings.Split(string(readFixture(t, path)), "\n")[1])
	if err != nil {
		t.Fatalf("decode fixture %s: %v", path, err)
	}

	return payload
}
