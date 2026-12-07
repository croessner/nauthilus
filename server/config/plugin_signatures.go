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
	"fmt"
	"slices"
)

// PluginModuleSignature references one detached signature of a module artifact and its trusted signer.
type PluginModuleSignature struct {
	Signature string `mapstructure:"signature" validate:"omitempty"`
	Signer    string `mapstructure:"signer" validate:"omitempty"`
}

// pluginModuleSignatureEntry is one signature entry with the configuration path it was read from.
type pluginModuleSignatureEntry struct {
	PluginModuleSignature `mapstructure:"-"`

	path string `mapstructure:"-"`
}

// SignatureEntries returns every configured signature of the module: the legacy signature/signer pair first, then
// the entries of signatures. Every entry must verify.
func (m PluginModule) SignatureEntries() []PluginModuleSignature {
	entries := m.signatureEntries("")
	signatures := make([]PluginModuleSignature, 0, len(entries))

	for _, entry := range entries {
		signatures = append(signatures, entry.PluginModuleSignature)
	}

	return signatures
}

// SignaturePaths returns the detached signature files of every parseable signature entry.
func (m PluginModule) SignaturePaths() []string {
	paths := make([]string, 0, len(m.Signatures)+1)

	for _, entry := range m.SignatureEntries() {
		if reference, err := ParsePluginSignatureRef(entry.Signature); err == nil {
			paths = append(paths, reference.Path)
		}
	}

	return paths
}

// signatureEntries pairs each signature entry with its configuration path below modulePath.
func (m PluginModule) signatureEntries(modulePath string) []pluginModuleSignatureEntry {
	entries := make([]pluginModuleSignatureEntry, 0, len(m.Signatures)+1)

	if m.Signature != "" {
		entries = append(entries, pluginModuleSignatureEntry{
			PluginModuleSignature: PluginModuleSignature{Signature: m.Signature, Signer: m.Signer},
			path:                  modulePath,
		})
	}

	for index, signature := range m.Signatures {
		entries = append(entries, pluginModuleSignatureEntry{
			PluginModuleSignature: signature,
			path:                  fmt.Sprintf("%s.signatures[%d]", modulePath, index),
		})
	}

	return entries
}

// validateRequiredSignatureFormats checks that required formats are supported, unique and backed by the
// signature_required policy.
func (v *pluginConfigValidator) validateRequiredSignatureFormats() error {
	const path = "plugins.required_signature_formats"

	formats := v.plugins.RequiredSignatureFormats
	if len(formats) == 0 {
		return nil
	}

	if v.plugins.VerificationPolicy != PluginVerificationPolicySignatureRequired {
		return newPluginValidationProblem(path, "requires plugins.verification_policy: signature_required")
	}

	for index, format := range formats {
		if !isSupportedPluginSignatureFormat(format) {
			return newPluginValidationProblem(fmt.Sprintf("%s[%d]", path, index), "is not supported")
		}

		if slices.Index(formats, format) != index {
			return newPluginValidationProblem(fmt.Sprintf("%s[%d]", path, index), "duplicates another format")
		}
	}

	return nil
}

// validateModuleSignature checks the detached signature entries of a module, their signer references and the
// formats the configuration requires.
func (v *pluginConfigValidator) validateModuleSignature(path string, module *PluginModule) error {
	if module.Signature == "" && module.Signer != "" {
		return newPluginValidationProblem(path+".signer", "requires a signature")
	}

	entries := module.signatureEntries(path)
	if len(entries) == 0 {
		if v.plugins.VerificationPolicy == PluginVerificationPolicySignatureRequired {
			return newPluginValidationProblem(path+".signature", "is required by plugins.verification_policy")
		}

		return nil
	}

	formats := make(map[string]struct{}, len(entries))
	signaturePaths := make(map[string]struct{}, len(entries))

	for _, entry := range entries {
		reference, err := v.validateSignatureEntry(entry)
		if err != nil {
			return err
		}

		if _, repeated := signaturePaths[reference.Path]; repeated {
			return newPluginValidationProblem(entry.path+".signature", "repeats another signature of the module")
		}

		signaturePaths[reference.Path] = struct{}{}
		formats[reference.Format] = struct{}{}
	}

	for _, required := range v.plugins.RequiredSignatureFormats {
		if _, ok := formats[required]; !ok {
			return newPluginValidationProblem(
				path+".signatures", fmt.Sprintf("lack a %s signature required by plugins.required_signature_formats", required),
			)
		}
	}

	return nil
}

// validateSignatureEntry checks one signature reference and that it names a trusted signer of the same format.
func (v *pluginConfigValidator) validateSignatureEntry(entry pluginModuleSignatureEntry) (PluginSignatureRef, error) {
	reference, err := ParsePluginSignatureRef(entry.Signature)
	if err != nil {
		return PluginSignatureRef{}, newPluginValidationProblem(entry.path+".signature", err.Error())
	}

	if entry.Signer == "" {
		return PluginSignatureRef{}, newPluginValidationProblem(entry.path+".signer", "is required when signature is configured")
	}

	signer, ok := v.signers[entry.Signer]
	if !ok {
		return PluginSignatureRef{}, newPluginValidationProblem(entry.path+".signer", "does not reference a trusted signer")
	}

	if signer.Format != reference.Format {
		return PluginSignatureRef{}, newPluginValidationProblem(entry.path+".signer", "format does not match signature")
	}

	return reference, nil
}
