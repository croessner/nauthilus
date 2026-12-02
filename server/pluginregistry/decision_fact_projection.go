// Copyright (C) 2026 Christian Roessner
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

package pluginregistry

import (
	"fmt"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	policyregistry "github.com/croessner/nauthilus/v4/server/policy/registry"
)

// ProjectNativeFactProviderCapability projects one validated public fact provider descriptor into the inward native
// capability, so generation preparation and its tests share one projection of targets, outputs, and provenance.
func ProjectNativeFactProviderCapability(
	moduleName string,
	descriptor pluginapi.DecisionFactProviderDescriptor,
) (policyregistry.NativeFactProviderCapability, error) {
	targets, err := nativeDecisionTargets(descriptor.Targets)
	if err != nil {
		return policyregistry.NativeFactProviderCapability{}, err
	}

	outputs, err := ProjectDecisionFactOutputCapabilities(descriptor.Outputs)
	if err != nil {
		return policyregistry.NativeFactProviderCapability{}, err
	}

	return policyregistry.NewNativeFactProviderCapability(policyregistry.NativeFactProviderCapabilityInput{
		Targets: targets, Outputs: outputs, ModuleName: moduleName,
		Namespace: descriptor.Namespace, ComponentName: descriptor.Name,
		MaximumTimeout: descriptor.Timeout,
	})
}

// ProjectDecisionFactOutputCapabilities projects public fact output descriptors into the inward native capability
// vocabulary, including record schemas and provenance, so every host boundary captures the same output contract.
func ProjectDecisionFactOutputCapabilities(
	descriptors []pluginapi.DecisionFactOutputDescriptor,
) ([]policyregistry.NativeFactOutputCapabilityInput, error) {
	outputs := make([]policyregistry.NativeFactOutputCapabilityInput, 0, len(descriptors))
	for _, descriptor := range descriptors {
		recordSchema, err := ProjectDecisionRecordSchema(descriptor.RecordSchema)
		if err != nil {
			return nil, err
		}

		provenance, err := ProjectFactProvenance(descriptor.Provenance)
		if err != nil {
			return nil, err
		}

		outputs = append(outputs, policyregistry.NativeFactOutputCapabilityInput{
			RecordSchema: recordSchema,
			Name:         descriptor.Name,
			Category:     decision.FactCategory(descriptor.Category),
			Kind:         decision.ValueKind(descriptor.Kind),
			Provenance:   provenance,
			MaxLength:    descriptor.MaxLength,
			MaxItems:     descriptor.MaxItems,
			MaxBytes:     descriptor.MaxBytes,
		})
	}

	return outputs, nil
}

// ProjectFactProvenance maps one public plugin provenance declaration to the internal registry vocabulary.
//
// Every host boundary that projects plugin fact outputs or policy attributes uses it, so an unknown value fails the
// plugin load instead of silently weakening to unspecified.
func ProjectFactProvenance(provenance pluginapi.FactProvenance) (policyregistry.FactProvenance, error) {
	switch provenance {
	case pluginapi.FactProvenanceUnspecified:
		return policyregistry.FactProvenanceUnspecified, nil
	case pluginapi.FactProvenanceServerObserved:
		return policyregistry.FactProvenanceServerObserved, nil
	case pluginapi.FactProvenanceRequestDerived:
		return policyregistry.FactProvenanceRequestDerived, nil
	default:
		return "", fmt.Errorf("%w: %q", policyregistry.ErrInvalidFactProvenance, provenance)
	}
}
