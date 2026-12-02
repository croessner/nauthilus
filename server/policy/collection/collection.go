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

// Package collection records request-local authentication observations.
package collection

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"sync"
	"time"

	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	"github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/observability"
	policyregistry "github.com/croessner/nauthilus/v4/server/policy/registry"
	"github.com/croessner/nauthilus/v4/server/policy/report"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// AttributeValue is the request-time policy attribute value shape.
type AttributeValue = report.AttributeValue

// DetailValue is the request-time policy attribute detail shape.
type DetailValue = report.DetailValue

// CheckResult is the internal result produced by one mechanism adapter.
type CheckResult struct {
	Err          error
	Attributes   []AttributeValue
	Tags         []string
	Duration     time.Duration
	Reason       string
	Outcome      string
	Status       policy.CheckStatus
	DecisionHint policy.Decision
	Matched      bool
}

// CheckSelector names one host observation without selecting policy execution.
type CheckSelector struct {
	CheckType string
	Stage     policy.Stage
	Name      string
}

// DecisionContext stores request-local facts collected by authentication host adapters.
type DecisionContext struct {
	recorder   observability.Recorder
	report     *report.DecisionReport
	tracer     monittrace.Tracer
	builtins   map[string]policyregistry.AttributeDefinition
	extensions map[string]policyregistry.AttributeDefinition
	// revisions records, per attribute ID, the revision in which the attribute was last recorded or its
	// definition installed, so consumers can reuse work derived from an unchanged attribute. revision is the
	// latest of them and changes whenever any attribute or definition does.
	revisions  map[string]uint64
	mu         sync.Mutex
	generation uint64
	revision   uint64
}

// NewDecisionContext creates a request-local observation context from builtin host contracts.
func NewDecisionContext(
	operation policy.Operation,
	recorder observability.Recorder,
	generation uint64,
) *DecisionContext {
	policyReport := report.NewDecisionReport()
	policyReport.Operation = operation

	return &DecisionContext{
		recorder:   observability.SafeRecorder(recorder),
		report:     policyReport,
		tracer:     observability.NewTracer(),
		builtins:   builtinDefinitions(),
		generation: generation,
	}
}

// builtinDefinitions returns the immutable Go-owned host fact contract. It is built once per process and shared
// by every request context; nothing writes to the returned map, and readers receive detached clones.
var builtinDefinitions = sync.OnceValue(func() map[string]policyregistry.AttributeDefinition {
	registry, err := policyregistry.NewBuiltinAttributeRegistry()
	if err != nil {
		panic(fmt.Sprintf("build builtin policy attribute registry: %v", err))
	}

	return registry.Snapshot()
})

// Report returns the mutable request report owned by this context.
func (c *DecisionContext) Report() *report.DecisionReport {
	if c == nil || c.report == nil {
		return report.NewDecisionReport()
	}

	return c.report
}

// GenerationID returns the generation captured with this request-local context.
func (c *DecisionContext) GenerationID() uint64 {
	if c == nil {
		return 0
	}

	return c.generation
}

// AttributeDefinition returns one detached builtin or captured extension definition.
func (c *DecisionContext) AttributeDefinition(id string) (policyregistry.AttributeDefinition, bool) {
	if c == nil {
		return policyregistry.AttributeDefinition{}, false
	}

	if definition, ok := c.builtins[id]; ok {
		return policyregistry.CloneDefinition(definition), true
	}

	c.mu.Lock()
	definition, ok := c.extensions[id]
	c.mu.Unlock()

	if !ok {
		return policyregistry.AttributeDefinition{}, false
	}

	return policyregistry.CloneDefinition(definition), true
}

// registeredLocked reports whether id is already a builtin or captured extension definition. The caller holds mu.
func (c *DecisionContext) registeredLocked(id string) bool {
	if _, exists := c.builtins[id]; exists {
		return true
	}

	_, exists := c.extensions[id]

	return exists
}

// installExtensionsLocked adds already detached definitions to the request-local extensions. The caller holds mu.
func (c *DecisionContext) installExtensionsLocked(definitions map[string]policyregistry.AttributeDefinition) {
	if c.extensions == nil {
		c.extensions = make(map[string]policyregistry.AttributeDefinition, len(definitions))
	}

	for id, definition := range definitions {
		c.extensions[id] = definition
		c.bumpRevisionLocked(id)
	}
}

// AddAuthnPolicyAttributes installs exact generation-owned extension definitions before host execution.
func (c *DecisionContext) AddAuthnPolicyAttributes(
	definitions map[string]policyregistry.AttributeDefinition,
) error {
	if c == nil {
		return fmt.Errorf("policy decision context is unavailable")
	}

	detached := make(map[string]policyregistry.AttributeDefinition, len(definitions))
	for id, definition := range definitions {
		if strings.TrimSpace(id) == "" || definition.ID != id {
			return fmt.Errorf("captured authn Policy attribute %q has invalid identity", id)
		}

		detached[id] = policyregistry.CloneDefinition(definition)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for id := range detached {
		if c.registeredLocked(id) {
			return fmt.Errorf("captured authn Policy attribute %q is already registered", id)
		}
	}

	c.installExtensionsLocked(detached)

	return nil
}

// AddAuthnLuaFactDeclarations atomically installs the exact registry-script facts captured by one generation.
func (c *DecisionContext) AddAuthnLuaFactDeclarations(
	declarations []policyregistry.AuthnLuaFactDeclaration,
) error {
	if c == nil {
		return fmt.Errorf("policy decision context is unavailable")
	}

	definitions := make(map[string]policyregistry.AttributeDefinition, len(declarations))
	for index, declaration := range declarations {
		definition, err := authnLuaFactAttributeDefinition(declaration)
		if err != nil {
			return fmt.Errorf("captured authn Lua fact declaration %d: %w", index, err)
		}

		if _, exists := definitions[definition.ID]; exists {
			return fmt.Errorf("duplicate captured authn Lua fact declaration %q", definition.ID)
		}

		definitions[definition.ID] = policyregistry.CloneDefinition(definition)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for id := range definitions {
		if c.registeredLocked(id) {
			return fmt.Errorf("captured authn Lua fact declaration %q is already registered", id)
		}
	}

	c.installExtensionsLocked(definitions)

	return nil
}

// authnLuaFactAttributeDefinition converts one immutable declaration into the host emitter contract.
func authnLuaFactAttributeDefinition(
	declaration policyregistry.AuthnLuaFactDeclaration,
) (policyregistry.AttributeDefinition, error) {
	if strings.TrimSpace(declaration.ID()) == "" || declaration.DeclaredType() == "" {
		return policyregistry.AttributeDefinition{}, fmt.Errorf("declaration identity or type is unavailable")
	}

	category := policyregistry.AttributeCategory(declaration.Category())
	switch category {
	case policyregistry.AttributeCategoryEnvironment,
		policyregistry.AttributeCategorySubject,
		policyregistry.AttributeCategoryResource:
	default:
		return policyregistry.AttributeDefinition{}, fmt.Errorf("declaration %q has invalid category", declaration.ID())
	}

	return policyregistry.AttributeDefinition{
		ID:          declaration.ID(),
		Description: declaration.Description(),
		Stage:       declaration.Stage(),
		Operations:  declaration.Actions(),
		Category:    category,
		Type:        declaration.DeclaredType(),
		Source:      policyregistry.SourceLua,
		Provenance:  declaration.Provenance(),
		Details:     declaration.Details(),
	}, nil
}

// BeginCheck opens metric and tracing collection for one host adapter observation.
func (c *DecisionContext) BeginCheck(ctx context.Context, selector CheckSelector) *ActiveCheck {
	if c == nil || c.report == nil {
		return &ActiveCheck{}
	}

	check := observedCheckFromSelector(selector)
	spanCtx, span := c.tracer.Start(ctx, "policy.check",
		attribute.String("policy.operation", string(c.report.Operation)),
		attribute.String("policy.stage", string(check.stage)),
		attribute.String("policy.check", check.name),
		attribute.String("policy.check_type", check.checkType),
	)

	return &ActiveCheck{
		ctx:     spanCtx,
		parent:  c,
		check:   check,
		span:    span,
		started: time.Now(),
	}
}

// observedCheckFromSelector assigns a stable fallback name for host observations.
func observedCheckFromSelector(selector CheckSelector) observedCheck {
	name := strings.TrimSpace(selector.Name)
	if name == "" {
		name = selector.CheckType
	}

	return observedCheck{name: name, checkType: selector.CheckType, stage: selector.Stage}
}

// MarkUnavailable records a host fact source that could not produce an observation.
func (c *DecisionContext) MarkUnavailable(name string, reason string) {
	if c == nil || c.report == nil || strings.TrimSpace(name) == "" {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.report.Unavailable == nil {
		c.report.Unavailable = make(map[string]report.UnavailableFact)
	}

	c.report.Unavailable[name] = report.UnavailableFact{Name: name, Reason: reason}
}

// RecordAttribute stores one emitted policy attribute.
func (c *DecisionContext) RecordAttribute(value AttributeValue) {
	if c == nil || c.report == nil || value.ID == "" {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.recordAttributeLocked(value)
}

// RecordAttributes stores emitted policy attributes under one request-local lock.
func (c *DecisionContext) RecordAttributes(values []AttributeValue) {
	if c == nil || c.report == nil || len(values) == 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for _, value := range values {
		if value.ID != "" {
			c.recordAttributeLocked(value)
		}
	}
}

// recordAttributeLocked stores one observation while the context mutex is held.
func (c *DecisionContext) recordAttributeLocked(value AttributeValue) {
	if c.report.Attributes == nil {
		c.report.Attributes = make(map[string]report.AttributeValue)
	}

	// Checks record their observations again at every checkpoint. An unchanged value keeps its revision, so work
	// derived from it, such as the projected standard auth facts, stays valid.
	if existing, exists := c.report.Attributes[value.ID]; exists && reflect.DeepEqual(existing, value) {
		return
	}

	c.bumpRevisionLocked(value.ID)
	c.report.Attributes[value.ID] = value
}

// bumpRevisionLocked marks one attribute as changed. The caller holds mu.
func (c *DecisionContext) bumpRevisionLocked(id string) {
	if c.revisions == nil {
		c.revisions = make(map[string]uint64)
	}

	c.revision++
	c.revisions[id] = c.revision
}

// Revision returns the latest attribute or definition revision. An unchanged revision means no attribute value
// and no definition changed in between.
func (c *DecisionContext) Revision() uint64 {
	if c == nil {
		return 0
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.revision
}

// AttributeSnapshot is a consistent view of the recorded attributes: the context revision, the attribute values
// and the revision of every attribute, all taken under one lock. The context never changes a recorded value's
// Details map in place, so readers may use the values without holding the lock.
type AttributeSnapshot struct {
	Attributes map[string]report.AttributeValue
	Revisions  map[string]uint64
	Revision   uint64
}

// AttributeSnapshot returns a consistent copy of the recorded attributes and their revisions.
func (c *DecisionContext) AttributeSnapshot() AttributeSnapshot {
	if c == nil {
		return AttributeSnapshot{}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	snapshot := AttributeSnapshot{Revision: c.revision, Revisions: maps.Clone(c.revisions)}
	if c.report != nil {
		snapshot.Attributes = maps.Clone(c.report.Attributes)
	}

	return snapshot
}

// MarkAttributeDetailSelected records that a public response detail was selected. The Details map is replaced
// rather than changed in place, and the attribute gets a new revision like any other recorded change.
func (c *DecisionContext) MarkAttributeDetailSelected(attributeID string, detailName string) {
	if c == nil || c.report == nil || attributeID == "" || detailName == "" {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	attribute, exists := c.report.Attributes[attributeID]
	if !exists || attribute.Details == nil {
		return
	}

	detail, exists := attribute.Details[detailName]
	if !exists || detail.Selected {
		return
	}

	detail.Selected = true
	attribute.Details = maps.Clone(attribute.Details)
	attribute.Details[detailName] = detail

	c.recordAttributeLocked(attribute)
}

// AttributeRevision returns the revision in which an attribute was last recorded or its definition installed. A
// changed revision means the attribute value or definition may have changed; an unchanged revision means it did not.
func (c *DecisionContext) AttributeRevision(id string) (uint64, bool) {
	if c == nil {
		return 0, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	revision, ok := c.revisions[id]

	return revision, ok
}

// recordCheck stores one completed host check and its emitted observations.
func (c *DecisionContext) recordCheck(result CheckResult, check observedCheck) {
	if c == nil || c.report == nil || check.name == "" {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if result.Status == "" {
		result.Status = policy.CheckStatusOK
	}

	attributeIDs := make([]string, 0, len(result.Attributes))
	for _, value := range result.Attributes {
		if value.ID == "" {
			continue
		}

		attributeIDs = append(attributeIDs, value.ID)
		c.recordAttributeLocked(value)
	}

	c.report.Checks[check.name] = report.CheckResult{
		Name:         check.name,
		Type:         check.checkType,
		Reason:       result.Reason,
		Operation:    c.report.Operation,
		Stage:        check.stage,
		Status:       result.Status,
		DecisionHint: result.DecisionHint,
		Matched:      result.Matched,
		Attributes:   attributeIDs,
	}
}

type observedCheck struct {
	name      string
	checkType string
	stage     policy.Stage
}

// ActiveCheck tracks one running host observation.
type ActiveCheck struct {
	parent   *DecisionContext
	span     trace.Span
	check    observedCheck
	ctx      context.Context
	started  time.Time
	finished bool
}

// Finish stores the check result and records metrics.
func (a *ActiveCheck) Finish(result CheckResult) {
	if a == nil || a.finished {
		return
	}

	a.finished = true
	if a.parent == nil {
		return
	}

	duration := time.Since(a.started)
	if result.Duration > 0 {
		duration = result.Duration
	}

	if result.Status == "" {
		result.Status = policy.CheckStatusOK
	}

	if result.Err != nil {
		result.Status = policy.CheckStatusError
		if result.Reason == "" {
			result.Reason = "technical_error"
		}

		if a.span != nil {
			a.span.RecordError(result.Err)
		}
	}

	a.parent.recordCheck(result, a.check)
	a.parent.recorder.RecordCheck(a.ctx, observability.CheckMeasurement{
		Duration:   duration,
		Operation:  a.parent.report.Operation,
		Stage:      a.check.stage,
		Check:      a.check.name,
		CheckType:  a.check.checkType,
		Status:     result.Status,
		ReasonCode: result.Reason,
	})

	if a.span != nil {
		a.span.SetAttributes(
			attribute.String("policy.status", string(result.Status)),
			attribute.Bool("policy.matched", result.Matched),
		)
		a.span.End()
	}
}

// BoolAttribute creates a bool policy attribute value.
func BoolAttribute(
	id string,
	stage policy.Stage,
	operation policy.Operation,
	value bool,
	details map[string]DetailValue,
) AttributeValue {
	return AttributeValue{ID: id, Stage: stage, Operation: operation, Value: value, Details: details}
}

// NumberAttribute creates a numeric policy attribute value.
func NumberAttribute(
	id string,
	stage policy.Stage,
	operation policy.Operation,
	value float64,
	details map[string]DetailValue,
) AttributeValue {
	return AttributeValue{ID: id, Stage: stage, Operation: operation, Value: value, Details: details}
}

// StringListAttribute creates a string-list policy attribute value.
func StringListAttribute(
	id string,
	stage policy.Stage,
	operation policy.Operation,
	value []string,
	details map[string]DetailValue,
) AttributeValue {
	return AttributeValue{
		ID: id, Stage: stage, Operation: operation,
		Value: append([]string(nil), value...), Details: details,
	}
}

// StringAttribute creates a string policy attribute value.
func StringAttribute(id string, stage policy.Stage, operation policy.Operation, value string) AttributeValue {
	return AttributeValue{ID: id, Stage: stage, Operation: operation, Value: value}
}

// StringAttributeWithDetails creates a string policy attribute value with details.
func StringAttributeWithDetails(
	id string,
	stage policy.Stage,
	operation policy.Operation,
	value string,
	details map[string]DetailValue,
) AttributeValue {
	return AttributeValue{ID: id, Stage: stage, Operation: operation, Value: value, Details: details}
}

// TimeAttribute creates a timestamp policy attribute value.
func TimeAttribute(id string, stage policy.Stage, operation policy.Operation, value time.Time) AttributeValue {
	return AttributeValue{ID: id, Stage: stage, Operation: operation, Value: value}
}

// InternalDetail creates a redacted internal detail value.
func InternalDetail(value any) DetailValue {
	return DetailValue{Value: value, Sensitivity: report.SensitivityInternal}
}

// PublicMessageDetail creates a public response-message candidate detail.
func PublicMessageDetail(value string) DetailValue {
	return DetailValue{
		Value: value, Sensitivity: report.SensitivityPublic, Purpose: report.PurposeResponseMessage,
	}
}

// scriptAttributeID returns the stable callback observation identity.
func scriptAttributeID(kind ScriptKind, name string, suffix string) string {
	if kind == ScriptKindSubject {
		return policy.LuaSubjectAttributeID(name, suffix)
	}

	return policy.LuaEnvironmentAttributeID(name, suffix)
}
