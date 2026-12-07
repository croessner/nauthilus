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
	"slices"
	"testing"
)

const (
	pluginSignatureTestEdSigner = "build_ed"
	pluginSignatureTestPQSigner = "build_pq"
)

// pluginSignatureTestSection returns a section with one Ed25519 and one ML-DSA signer and one module whose
// signatures are configured by the caller.
func pluginSignatureTestSection(dir string, policy string, required []string, module PluginModule) *PluginsSection {
	module.Name = pluginConfigModuleName
	module.Path = pluginConfigArtifactPath(dir)

	return &PluginsSection{
		VerificationPolicy:       policy,
		RequiredSignatureFormats: required,
		AllowedDirs:              []string{dir},
		Trust: PluginTrustSection{Signers: []PluginTrustSigner{
			{ID: pluginSignatureTestEdSigner, Format: PluginSignatureFormatMinisign, PublicKeyFile: dir + "/build.pub"},
			{ID: pluginSignatureTestPQSigner, Format: PluginSignatureFormatMLDSA, PublicKeyFile: dir + "/build-mldsa.pub"},
		}},
		Modules: []PluginModule{module},
	}
}

// TestPluginSignaturePolicies checks that a module may carry an Ed25519 and an ML-DSA signature, and that
// required_signature_formats rejects modules without a signature of every required format.
func TestPluginSignaturePolicies(t *testing.T) {
	dir := t.TempDir()
	edSignature := PluginModule{Signature: "minisign:" + dir + "/geoip.so.minisig", Signer: pluginSignatureTestEdSigner}
	pqEntry := PluginModuleSignature{Signature: "mldsa:" + dir + "/geoip.so.mldsa", Signer: pluginSignatureTestPQSigner}
	both := edSignature
	both.Signatures = []PluginModuleSignature{pqEntry}
	pqOnly := PluginModule{Signature: pqEntry.Signature, Signer: pqEntry.Signer}
	pqOnlyAsList := PluginModule{Signatures: []PluginModuleSignature{pqEntry}}

	cases := []struct {
		name     string
		policy   string
		required []string
		module   PluginModule
		wantErr  string
	}{
		{name: "either format, Ed25519 only", policy: PluginVerificationPolicySignatureRequired, module: edSignature},
		{name: "either format, ML-DSA only", policy: PluginVerificationPolicySignatureRequired, module: pqOnly},
		{name: "either format, ML-DSA only as list entry", policy: PluginVerificationPolicySignatureRequired, module: pqOnlyAsList},
		{name: "both required, both present", policy: PluginVerificationPolicySignatureRequired, required: []string{"minisign", "mldsa"}, module: both},
		{name: "both required, ML-DSA missing", policy: PluginVerificationPolicySignatureRequired, required: []string{"minisign", "mldsa"}, module: edSignature, wantErr: "plugins.modules[0].signatures"},
		{name: "ML-DSA required, present", policy: PluginVerificationPolicySignatureRequired, required: []string{"mldsa"}, module: both},
		{name: "ML-DSA required, Ed25519 only", policy: PluginVerificationPolicySignatureRequired, required: []string{"mldsa"}, module: edSignature, wantErr: "plugins.modules[0].signatures"},
		{name: "required formats without signature policy", policy: PluginVerificationPolicyWhenPresent, required: []string{"mldsa"}, module: both, wantErr: "plugins.required_signature_formats"},
		{name: "unknown required format", policy: PluginVerificationPolicySignatureRequired, required: []string{"rsa"}, module: both, wantErr: "plugins.required_signature_formats"},
		{name: "duplicate required format", policy: PluginVerificationPolicySignatureRequired, required: []string{"mldsa", "mldsa"}, module: both, wantErr: "plugins.required_signature_formats"},
		{name: "entry signer of other format", policy: PluginVerificationPolicySignatureRequired, module: PluginModule{
			Signatures: []PluginModuleSignature{{Signature: pqEntry.Signature, Signer: pluginSignatureTestEdSigner}},
		}, wantErr: "plugins.modules[0].signatures[0].signer"},
		{name: "entry without signer", policy: PluginVerificationPolicySignatureRequired, module: PluginModule{
			Signatures: []PluginModuleSignature{{Signature: pqEntry.Signature}},
		}, wantErr: "plugins.modules[0].signatures[0].signer"},
		{name: "entry with relative path", policy: PluginVerificationPolicySignatureRequired, module: PluginModule{
			Signatures: []PluginModuleSignature{{Signature: "mldsa:geoip.so.mldsa", Signer: pluginSignatureTestPQSigner}},
		}, wantErr: "plugins.modules[0].signatures[0].signature"},
		{name: "repeated signature path", policy: PluginVerificationPolicySignatureRequired, module: PluginModule{
			Signature: pqEntry.Signature, Signer: pqEntry.Signer, Signatures: []PluginModuleSignature{pqEntry},
		}, wantErr: "plugins.modules[0].signatures[0].signature"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePlugins(pluginSignatureTestSection(dir, tc.policy, tc.required, tc.module))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidatePlugins() error = %v", err)
				}

				return
			}

			assertPluginConfigError(t, err, tc.wantErr)
		})
	}
}

// TestPluginModuleSignatureEntriesListPrimaryFirst checks that the legacy pair is the primary entry and that the
// artifact manifest records every configured signature file.
func TestPluginModuleSignatureEntriesListPrimaryFirst(t *testing.T) {
	dir := t.TempDir()
	module := PluginModule{
		Path:       pluginConfigArtifactPath(dir),
		Signature:  "minisign:" + dir + "/geoip.so.minisig",
		Signer:     pluginSignatureTestEdSigner,
		Signatures: []PluginModuleSignature{{Signature: "mldsa:" + dir + "/geoip.so.mldsa", Signer: pluginSignatureTestPQSigner}},
	}

	entries := module.SignatureEntries()
	if len(entries) != 2 || entries[0].Signer != pluginSignatureTestEdSigner || entries[1].Signer != pluginSignatureTestPQSigner {
		t.Fatalf("SignatureEntries() = %#v, want the primary pair first", entries)
	}

	paths := artifactRequiredPluginPaths(&PluginsSection{Modules: []PluginModule{module}})
	for _, want := range []string{dir + "/geoip.so.minisig", dir + "/geoip.so.mldsa"} {
		if !slices.Contains(paths, want) {
			t.Fatalf("artifact paths = %v, want %s", paths, want)
		}
	}
}

// TestPluginConfigLoadsAdditionalSignatures loads the new keys through the configuration loader.
func TestPluginConfigLoadsAdditionalSignatures(t *testing.T) {
	pluginDir := t.TempDir()
	for _, path := range []string{pluginConfigArtifactPath(pluginDir), pluginDir + "/build-mldsa.pub", pluginDir + "/geoip.so.mldsa"} {
		writePluginConfigArtifact(t, path)
	}

	cfg, err := loadPluginTestConfig(t, map[string]any{
		pluginConfigKeyVerificationPolicy: PluginVerificationPolicySignatureRequired,
		"required_signature_formats":      []string{PluginSignatureFormatMLDSA},
		pluginConfigKeyAllowedDirs:        []string{pluginDir},
		pluginConfigKeyTrust: map[string]any{pluginConfigKeySigners: []map[string]any{
			{"id": pluginSignatureTestPQSigner, "format": PluginSignatureFormatMLDSA, "public_key_file": pluginDir + "/build-mldsa.pub"},
		}},
		pluginConfigKeyModules: []map[string]any{{
			pluginConfigKeyName: pluginConfigModuleName,
			pluginConfigKeyPath: pluginConfigArtifactPath(pluginDir),
			"signatures": []map[string]any{{
				pluginConfigKeySignature: "mldsa:" + pluginDir + "/geoip.so.mldsa",
				pluginConfigKeySigner:    pluginSignatureTestPQSigner,
			}},
		}},
	})
	if err != nil {
		t.Fatalf("HandleFile() error = %v", err)
	}

	plugins := cfg.GetPlugins()
	if len(plugins.RequiredSignatureFormats) != 1 || len(plugins.Modules[0].Signatures) != 1 {
		t.Fatalf("plugins = %#v, want the required format and the module signature", plugins)
	}
}
