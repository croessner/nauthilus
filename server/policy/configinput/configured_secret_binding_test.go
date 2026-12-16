// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package configinput

import (
	"context"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config/policyconfig"
	"github.com/croessner/nauthilus/v4/server/secret"
)

// TestPreparePolicyRefusesConfiguredProviderAndEffectSecrets keeps refusing provider and effect secrets, however
// they were delivered, until a typed credential carrier exists; the refusal names the path, never the value.
func TestPreparePolicyRefusesConfiguredProviderAndEffectSecrets(t *testing.T) {
	const value = "resolved-from-a-secret-file"

	tests := []struct {
		namespace policyconfig.NamespaceConfig
		name      string
		wantPath  string
	}{
		{
			name: "provider",
			namespace: policyconfig.NamespaceConfig{Providers: map[string]policyconfig.ProviderConfig{
				"reputation": {Secrets: map[string]secret.Value{"token": secret.New(value)}},
			}},
			wantPath: "policy.namespaces.mail.providers.reputation.secrets",
		},
		{
			name: "effect",
			namespace: policyconfig.NamespaceConfig{Effects: map[string]policyconfig.EffectConfig{
				"notify": {Secrets: map[string]secret.Value{"token": secret.New(value)}},
			}},
			wantPath: "policy.namespaces.mail.effects.notify.secrets",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configured := policyconfig.PolicyConfig{Namespaces: map[string]policyconfig.NamespaceConfig{"mail": test.namespace}}

			_, err := PreparePolicy(context.Background(), 1, configured)
			if err == nil || !strings.Contains(err.Error(), test.wantPath) || strings.Contains(err.Error(), value) {
				t.Fatalf("PreparePolicy() error = %v, want a refusal that names %s and not the value", err, test.wantPath)
			}
		})
	}
}
