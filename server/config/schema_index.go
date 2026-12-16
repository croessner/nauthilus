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
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/croessner/nauthilus/v4/server/secret"
)

type configSchemaKind uint8

const (
	configSchemaScalar configSchemaKind = iota
	configSchemaObject
	configSchemaList
	configSchemaMap
)

type configSchemaNode struct {
	kind              configSchemaKind             `mapstructure:"-"`
	fieldByConfigName map[string]*configSchemaNode `mapstructure:"-"`
	element           *configSchemaNode            `mapstructure:"-"`
	typeInfo          reflect.Type                 `mapstructure:"-"`
	matchExtraKey     func(string) bool            `mapstructure:"-"`
	opaque            bool                         `mapstructure:"-"`
}

type configSchemaIndex struct {
	root *configSchemaNode `mapstructure:"-"`
}

var (
	configSchemaIndexOnce sync.Once
	configSchemaIndexRef  *configSchemaIndex
	configSchemaIndexErr  error
)

func getConfigSchemaIndex() (*configSchemaIndex, error) {
	configSchemaIndexOnce.Do(func() {
		root, err := buildConfigSchemaNode(reflect.TypeFor[FileSettings]())
		if err != nil {
			configSchemaIndexErr = err

			return
		}

		configSchemaIndexRef = &configSchemaIndex{root: root}
	})

	return configSchemaIndexRef, configSchemaIndexErr
}

// KnownConfigSyntaxKeys returns the known configuration keys grouped for Vim syntax generation.
func KnownConfigSyntaxKeys() ([]string, []string, []string, error) {
	schemaIndex, err := getConfigSchemaIndex()
	if err != nil {
		return nil, nil, nil, err
	}

	roots := make(map[string]struct{})
	level2 := make(map[string]struct{})
	level3 := make(map[string]struct{})

	collectKnownConfigSyntaxKeys(schemaIndex.root, 1, roots, level2, level3)

	return sortedSyntaxKeys(roots), sortedSyntaxKeys(level2), sortedSyntaxKeys(level3), nil
}

func collectKnownConfigSyntaxKeys(
	node *configSchemaNode,
	depth int,
	roots map[string]struct{},
	level2 map[string]struct{},
	level3 map[string]struct{},
) {
	if node == nil {
		return
	}

	switch node.kind {
	case configSchemaObject:
		for key, child := range node.fieldByConfigName {
			addKnownConfigSyntaxKey(depth, key, roots, level2, level3)
			collectKnownConfigSyntaxKeys(child, depth+1, roots, level2, level3)
		}
	case configSchemaList, configSchemaMap:
		collectKnownConfigSyntaxKeys(node.element, depth+1, roots, level2, level3)
	}
}

func addKnownConfigSyntaxKey(
	depth int,
	key string,
	roots map[string]struct{},
	level2 map[string]struct{},
	level3 map[string]struct{},
) {
	switch depth {
	case 1:
		roots[key] = struct{}{}
	case 2:
		level2[key] = struct{}{}
	default:
		level3[key] = struct{}{}
	}
}

func sortedSyntaxKeys(values map[string]struct{}) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}

	sort.Strings(keys)

	return keys
}

func buildConfigSchemaNode(rawType reflect.Type) (*configSchemaNode, error) {
	return buildConfigSchemaNodeWithSeen(rawType, make(map[reflect.Type]struct{}))
}

func buildConfigSchemaNodeWithSeen(rawType reflect.Type, seen map[reflect.Type]struct{}) (*configSchemaNode, error) {
	typ := dereferenceConfigType(rawType)
	if typ == nil {
		return &configSchemaNode{kind: configSchemaScalar}, nil
	}

	if isConfigScalarType(typ) {
		return newScalarSchemaNode(typ), nil
	}

	switch typ.Kind() {
	case reflect.Struct:
		if _, exists := seen[typ]; exists {
			return newScalarSchemaNode(typ), nil
		}

		seen[typ] = struct{}{}

		node, err := buildStructSchemaNode(typ, seen)
		delete(seen, typ)

		return node, err
	case reflect.Slice, reflect.Array:
		return buildCollectionSchemaNode(configSchemaList, typ, seen)
	case reflect.Map:
		return buildCollectionSchemaNode(configSchemaMap, typ, seen)
	default:
		return newScalarSchemaNode(typ), nil
	}
}

func newScalarSchemaNode(typ reflect.Type) *configSchemaNode {
	return &configSchemaNode{
		kind:     configSchemaScalar,
		typeInfo: typ,
	}
}

func buildStructSchemaNode(typ reflect.Type, seen map[reflect.Type]struct{}) (*configSchemaNode, error) {
	node := &configSchemaNode{
		kind:              configSchemaObject,
		fieldByConfigName: make(map[string]*configSchemaNode),
		typeInfo:          typ,
		matchExtraKey:     extraKeyMatcherForType(typ),
	}

	for field := range typ.Fields() {
		if err := addStructFieldSchemaNode(node, field, seen); err != nil {
			return nil, err
		}
	}

	return node, nil
}

func addStructFieldSchemaNode(node *configSchemaNode, field reflect.StructField, seen map[reflect.Type]struct{}) error {
	tagName, tagOptions, err := parseMapstructureTag(field)
	if err != nil {
		return err
	}

	if tagName == "-" || slices.Contains(tagOptions, "remain") {
		return nil
	}

	childNode, err := buildConfigSchemaNodeWithSeen(field.Type, seen)
	if err != nil {
		return err
	}

	childNode.opaque = isOpaqueConfigField(field)
	node.fieldByConfigName[tagName] = childNode

	return nil
}

func buildCollectionSchemaNode(kind configSchemaKind, typ reflect.Type, seen map[reflect.Type]struct{}) (*configSchemaNode, error) {
	element, err := buildConfigSchemaNodeWithSeen(typ.Elem(), seen)
	if err != nil {
		return nil, err
	}

	return &configSchemaNode{
		kind:     kind,
		element:  element,
		typeInfo: typ,
	}, nil
}

func parseMapstructureTag(field reflect.StructField) (string, []string, error) {
	tagValue, ok := field.Tag.Lookup("mapstructure")
	if !ok {
		return "", nil, fmt.Errorf("field %s.%s is missing a mapstructure tag", field.Type, field.Name)
	}

	parts := strings.Split(tagValue, ",")

	name := parts[0]
	if name == "" && len(parts) == 1 {
		return "", nil, fmt.Errorf("field %s.%s has an empty mapstructure tag", field.Type, field.Name)
	}

	return name, parts[1:], nil
}

func unknownConfigParameters(settings map[string]any) ([]string, error) {
	if len(settings) == 0 {
		return nil, nil
	}

	schemaIndex, err := getConfigSchemaIndex()
	if err != nil {
		return nil, err
	}

	unknown := make([]string, 0)
	schemaIndex.root.collectUnknown(settings, "", &unknown, make(map[uintptr]struct{}))

	if len(unknown) == 0 {
		return nil, nil
	}

	sort.Strings(unknown)

	return slices.Compact(unknown), nil
}

func (n *configSchemaNode) collectUnknown(value any, prefix string, out *[]string, visited map[uintptr]struct{}) {
	if n == nil || out == nil || value == nil {
		return
	}

	if n.opaque {
		return
	}

	switch n.kind {
	case configSchemaObject:
		n.collectUnknownObject(value, prefix, out, visited)
	case configSchemaList:
		n.collectUnknownList(value, prefix, out, visited)
	case configSchemaMap:
		n.collectUnknownMap(value, prefix, out, visited)
	}
}

// collectUnknownObject traverses configured object fields and records unknown values.
func (n *configSchemaNode) collectUnknownObject(value any, prefix string, out *[]string, visited map[uintptr]struct{}) {
	entries, ok := configMapEntries(value)
	if !ok {
		return
	}

	for _, entry := range entries {
		n.collectUnknownObjectEntry(entry, prefix, out, visited)
	}
}

// collectUnknownObjectEntry handles one object entry during unknown-field traversal.
func (n *configSchemaNode) collectUnknownObjectEntry(entry configMapEntry, prefix string, out *[]string, visited map[uintptr]struct{}) {
	childPath := joinConfigPath(prefix, entry.key)

	if childNode, ok := n.fieldByConfigName[entry.key]; ok {
		childNode.collectUnknown(entry.value, childPath, out, visited)

		return
	}

	if n.matchExtraKey != nil && n.matchExtraKey(entry.key) {
		return
	}

	collectUnknownConfigValuePaths(childPath, entry.value, out, 0, visited)
}

// collectUnknownList traverses list elements for unknown nested values.
func (n *configSchemaNode) collectUnknownList(value any, prefix string, out *[]string, visited map[uintptr]struct{}) {
	elements, ok := value.([]any)
	if !ok {
		return
	}

	for index := range elements {
		childPath := indexConfigPath(prefix, index)
		n.element.collectUnknown(elements[index], childPath, out, visited)
	}
}

// collectUnknownMap traverses map values for unknown nested values.
func (n *configSchemaNode) collectUnknownMap(value any, prefix string, out *[]string, visited map[uintptr]struct{}) {
	entries, ok := configMapEntries(value)
	if !ok {
		return
	}

	for _, entry := range entries {
		childPath := joinConfigPath(prefix, entry.key)
		n.element.collectUnknown(entry.value, childPath, out, visited)
	}
}

// secretConfigPaths returns the paths of the string values in settings that land in secret-typed fields, such
// as storage.redis.password or identity.oidc.clients[0].client_secret.
func secretConfigPaths(settings map[string]any) (map[string]struct{}, error) {
	paths := make(map[string]struct{})
	if len(settings) == 0 {
		return paths, nil
	}

	schemaIndex, err := getConfigSchemaIndex()
	if err != nil {
		return nil, err
	}

	schemaIndex.root.collectSecretPaths(settings, "", paths)

	return paths, nil
}

// collectSecretPaths walks the tree along the schema and records string values of secret-typed leaves.
func (n *configSchemaNode) collectSecretPaths(value any, prefix string, out map[string]struct{}) {
	n.transformScalars(value, prefix, func(node *configSchemaNode, path string, scalar any) any {
		if node.holdsSecretString(scalar) {
			out[path] = struct{}{}
		}

		return scalar
	})
}

// withSecretValues returns a copy of a settings tree in which the string of every secret-typed field is a
// secret.Value. The dump then redacts secrets by their type, not by a list of key names.
func (n *configSchemaNode) withSecretValues(value any) any {
	return n.transformScalars(value, "", func(node *configSchemaNode, _ string, scalar any) any {
		if node.holdsSecretString(scalar) {
			return secret.New(scalar.(string))
		}

		return scalar
	})
}

// withoutSecretValues returns a copy of a settings tree without the string of any secret-typed field.
func (n *configSchemaNode) withoutSecretValues(value any) any {
	return n.transformScalars(value, "", func(node *configSchemaNode, _ string, scalar any) any {
		if node.holdsSecretString(scalar) {
			return removedSecretValue{}
		}

		return scalar
	})
}

// holdsSecretString reports whether a scalar is the string of a secret-typed field.
func (n *configSchemaNode) holdsSecretString(scalar any) bool {
	_, isString := scalar.(string)

	return isString && n.typeInfo == secretValueType
}

// removedSecretValue marks a scalar that a copy of a settings tree leaves out.
type removedSecretValue struct{}

// scalarTransform returns the value of one scalar of a settings tree in its copy, given the schema and the path.
type scalarTransform func(node *configSchemaNode, path string, scalar any) any

// transformScalars copies a settings tree along the schema and replaces every scalar with what transform returns.
// An object or map entry replaced by removedSecretValue is left out; a list element becomes nil. Opaque subtrees
// and keys outside the schema keep their values and are not visited.
func (n *configSchemaNode) transformScalars(value any, prefix string, transform scalarTransform) any {
	if n == nil || value == nil || n.opaque {
		return value
	}

	switch n.kind {
	case configSchemaScalar:
		return transform(n, prefix, value)
	case configSchemaObject, configSchemaMap:
		return n.transformEntries(value, prefix, transform)
	case configSchemaList:
		return n.transformElements(value, prefix, transform)
	}

	return value
}

// transformEntries copies one object or map node; see transformScalars.
func (n *configSchemaNode) transformEntries(value any, prefix string, transform scalarTransform) any {
	entries, isEntries := configMapEntries(value)
	if !isEntries {
		return value
	}

	copied := make(map[string]any, len(entries))
	for _, entry := range entries {
		replaced := n.entrySchema(entry.key).transformScalars(entry.value, joinConfigPath(prefix, entry.key), transform)
		if _, removed := replaced.(removedSecretValue); !removed {
			copied[entry.key] = replaced
		}
	}

	return copied
}

// transformElements copies one list node; see transformScalars.
func (n *configSchemaNode) transformElements(value any, prefix string, transform scalarTransform) any {
	elements, isList := value.([]any)
	if !isList {
		return value
	}

	copied := make([]any, len(elements))
	for index := range elements {
		replaced := n.element.transformScalars(elements[index], indexConfigPath(prefix, index), transform)
		if _, removed := replaced.(removedSecretValue); !removed {
			copied[index] = replaced
		}
	}

	return copied
}

// entrySchema returns the schema of one entry: the field of an object, or the element of a map. A key outside
// the schema of an object has none.
func (n *configSchemaNode) entrySchema(key string) *configSchemaNode {
	if n.kind == configSchemaObject {
		return n.fieldByConfigName[key]
	}

	return n.element
}

// objectAt returns the object node at a dotted path of object fields, or nil.
func (n *configSchemaNode) objectAt(path string) *configSchemaNode {
	node := n

	for key := range strings.SplitSeq(path, ".") {
		if node == nil || node.kind != configSchemaObject {
			return nil
		}

		node = node.fieldByConfigName[key]
	}

	if node == nil || node.kind != configSchemaObject {
		return nil
	}

	return node
}

// WithoutSecretValues returns a copy of a decoded settings tree without the value of any secret-typed field,
// for views that must not carry credentials, such as the configuration view of native plugins.
func WithoutSecretValues(settings map[string]any) (map[string]any, error) {
	schemaIndex, err := getConfigSchemaIndex()
	if err != nil {
		return nil, err
	}

	stripped, _ := schemaIndex.root.withoutSecretValues(settings).(map[string]any)

	return stripped, nil
}

// isOpaqueConfigField reports whether schema traversal should accept but not inspect a field.
func isOpaqueConfigField(field reflect.StructField) bool {
	return slices.Contains(strings.Split(field.Tag.Get("configschema"), ","), "opaque")
}

func (i *configSchemaIndex) configPathFromStructNamespace(namespace string) string {
	if namespace == "" {
		return ""
	}

	currentType := dereferenceConfigType(reflect.TypeFor[FileSettings]())
	if currentType == nil {
		return namespace
	}

	segments := trimRootStructNamespace(strings.Split(namespace, "."), currentType)
	if len(segments) == 0 {
		return ""
	}

	var path strings.Builder

	for _, segment := range segments {
		nextType, ok := appendConfigPathSegment(&path, currentType, segment)
		if !ok {
			return namespace
		}

		currentType = nextType
	}

	return path.String()
}

// trimRootStructNamespace removes the root FileSettings segment from a validator namespace.
func trimRootStructNamespace(segments []string, currentType reflect.Type) []string {
	if len(segments) > 0 && segments[0] == currentType.Name() {
		return segments[1:]
	}

	return segments
}

// appendConfigPathSegment appends one mapstructure-backed path segment.
func appendConfigPathSegment(path *strings.Builder, currentType reflect.Type, segment string) (reflect.Type, bool) {
	fieldName, suffix := splitStructNamespaceSegment(segment)
	if fieldName == "" {
		return nil, false
	}

	currentType = dereferenceConfigType(currentType)
	if currentType == nil || currentType.Kind() != reflect.Struct {
		return nil, false
	}

	field, ok := currentType.FieldByName(fieldName)
	if !ok {
		return nil, false
	}

	tagName, _, err := parseMapstructureTag(field)
	if err != nil || tagName == "" || tagName == "-" {
		return nil, false
	}

	appendConfigPathPart(path, tagName, suffix)

	return advanceConfigType(field.Type, suffix), true
}

// appendConfigPathPart writes a dot-separated config path component.
func appendConfigPathPart(path *strings.Builder, tagName string, suffix string) {
	if path.Len() > 0 {
		path.WriteByte('.')
	}

	path.WriteString(tagName)
	path.WriteString(suffix)
}

func splitStructNamespaceSegment(segment string) (string, string) {
	index := strings.IndexByte(segment, '[')
	if index == -1 {
		return segment, ""
	}

	return segment[:index], segment[index:]
}

func advanceConfigType(rawType reflect.Type, suffix string) reflect.Type {
	typ := dereferenceConfigType(rawType)
	if typ == nil {
		return nil
	}

	if suffix == "" {
		return typ
	}

	for suffix != "" {
		switch typ.Kind() {
		case reflect.Slice, reflect.Array:
			typ = dereferenceConfigType(typ.Elem())
		case reflect.Map:
			typ = dereferenceConfigType(typ.Elem())
		default:
			return typ
		}

		nextIndex := strings.IndexByte(suffix[1:], '[')
		if nextIndex == -1 {
			break
		}

		suffix = suffix[nextIndex+1:]
	}

	return typ
}

func dereferenceConfigType(rawType reflect.Type) reflect.Type {
	typ := rawType
	for typ != nil && typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}

	return typ
}

// indexConfigPath appends a list index to a configuration path, as in identity.oidc.clients[0].
func indexConfigPath(prefix string, index int) string {
	return fmt.Sprintf("%s[%d]", prefix, index)
}

// joinConfigPath appends an object key to a configuration path.
func joinConfigPath(prefix string, key string) string {
	if prefix == "" {
		return key
	}

	return prefix + "." + key
}

func extraKeyMatcherForType(typ reflect.Type) func(string) bool {
	switch typ {
	case reflect.TypeFor[FileSettings]():
		return isSupportedRootExtraKey
	case reflect.TypeFor[Oauth2CustomScope]():
		return isSupportedCustomScopeExtraKey
	default:
		return nil
	}
}

func isConfigScalarType(typ reflect.Type) bool {
	switch typ {
	case reflect.TypeFor[Backend](),
		reflect.TypeFor[ContentSecurityPolicyValue](),
		reflect.TypeFor[Control](),
		reflect.TypeFor[DbgModule](),
		reflect.TypeFor[RuntimeModule](),
		reflect.TypeFor[LDAPScope](),
		reflect.TypeFor[PermissionsPolicyValue](),
		reflect.TypeFor[Protocol](),
		reflect.TypeFor[secret.Value](),
		reflect.TypeFor[Service](),
		reflect.TypeFor[StrictTransportSecurityValue](),
		reflect.TypeFor[Verbosity]():
		return true
	default:
		return false
	}
}

type configMapEntry struct {
	key   string `mapstructure:"-"`
	value any    `mapstructure:"-"`
}

func configMapEntries(value any) ([]configMapEntry, bool) {
	switch typed := value.(type) {
	case map[string]any:
		entries := make([]configMapEntry, 0, len(typed))
		for key, nested := range typed {
			entries = append(entries, configMapEntry{key: key, value: nested})
		}

		return entries, true
	case map[any]any:
		entries := make([]configMapEntry, 0, len(typed))
		for key, nested := range typed {
			entries = append(entries, configMapEntry{key: fmt.Sprintf("%v", key), value: nested})
		}

		return entries, true
	default:
		return nil, false
	}
}

const maxUnknownConfigTraversalDepth = 64

// collectUnknownConfigValuePaths records the paths of every value below prefix, up to a bounded depth and without
// following a container twice, for the report of settings outside the schema.
func collectUnknownConfigValuePaths(prefix string, value any, out *[]string, depth int, visited map[uintptr]struct{}) {
	if out == nil || value == nil {
		return
	}

	if depth >= maxUnknownConfigTraversalDepth {
		appendUnknownPath(prefix, out)

		return
	}

	switch typed := value.(type) {
	case map[string]any:
		collectUnknownStringMapPaths(prefix, typed, out, depth, visited)
	case map[any]any:
		collectUnknownAnyMapPaths(prefix, typed, out, depth, visited)
	case []any:
		if len(typed) == 0 {
			appendUnknownPath(prefix, out)

			return
		}

		for index := range typed {
			collectUnknownConfigValuePaths(indexConfigPath(prefix, index), typed[index], out, depth+1, visited)
		}
	default:
		appendUnknownPath(prefix, out)
	}
}

func collectUnknownStringMapPaths(
	prefix string,
	value map[string]any,
	out *[]string,
	depth int,
	visited map[uintptr]struct{},
) {
	if !enterUnknownMap(value, prefix, out, visited) {
		return
	}
	defer leaveUnknownMap(value, visited)

	if len(value) == 0 {
		appendUnknownPath(prefix, out)

		return
	}

	for key, nested := range value {
		collectUnknownConfigValuePaths(joinConfigPath(prefix, key), nested, out, depth+1, visited)
	}
}

func collectUnknownAnyMapPaths(
	prefix string,
	value map[any]any,
	out *[]string,
	depth int,
	visited map[uintptr]struct{},
) {
	if !enterUnknownMap(value, prefix, out, visited) {
		return
	}
	defer leaveUnknownMap(value, visited)

	if len(value) == 0 {
		appendUnknownPath(prefix, out)

		return
	}

	for key, nested := range value {
		collectUnknownConfigValuePaths(joinConfigPath(prefix, fmt.Sprintf("%v", key)), nested, out, depth+1, visited)
	}
}

func appendUnknownPath(prefix string, out *[]string) {
	if prefix != "" {
		*out = append(*out, prefix)
	}
}

func enterUnknownMap(value any, prefix string, out *[]string, visited map[uintptr]struct{}) bool {
	pointer := reflect.ValueOf(value).Pointer()
	if _, ok := visited[pointer]; ok {
		appendUnknownPath(prefix, out)

		return false
	}

	visited[pointer] = struct{}{}

	return true
}

func leaveUnknownMap(value any, visited map[uintptr]struct{}) {
	delete(visited, reflect.ValueOf(value).Pointer())
}
