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

package managedlist_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource/managedresourcetest"
	"github.com/croessner/nauthilus/v4/server/managedlist"
	"github.com/croessner/nauthilus/v4/server/managedlist/managedlisttest"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// checkCase is one record and the field the rules refuse it for; an empty field means the record is valid.
type checkCase struct {
	settings managedlist.Settings
	name     string
	field    string
}

// list returns settings of a list called "vip" of a type with elements.
func list(kind managedlist.Type, elements ...string) managedlist.Settings {
	return managedlist.Settings{Name: "vip", Type: kind, Elements: elements}
}

// checkCases are the records TestListsAreHeldToTheirRules checks.
var checkCases = []checkCase{
	{name: "strings", settings: list(managedlist.TypeStrings, "Alice", "bob")},
	{name: "networks", settings: list(managedlist.TypeNetworks, "192.0.2.0/24", "2001:db8::1")},
	{name: "domains", settings: list(managedlist.TypeDomains, "example.com", "mail.example.org")},
	{name: "empty list", settings: list(managedlist.TypeDomains)},
	{name: "name with a dash", settings: managedlist.Settings{Name: "a-b", Type: managedlist.TypeStrings}, field: "name"},
	{name: "name with a capital", settings: managedlist.Settings{Name: "Vip", Type: managedlist.TypeStrings}, field: "name"},
	{name: "name too long", settings: managedlist.Settings{Name: "a" + strings.Repeat("b", 64), Type: managedlist.TypeStrings}, field: "name"},
	{name: "name ending in an underscore", settings: managedlist.Settings{Name: "vip_", Type: managedlist.TypeStrings}, field: "name"},
	{name: "name with two underscores", settings: managedlist.Settings{Name: "vip__users", Type: managedlist.TypeStrings}, field: "name"},
	{name: "name with single underscores", settings: managedlist.Settings{Name: "vip_users_2", Type: managedlist.TypeStrings}},
	{name: "unknown type", settings: managedlist.Settings{Name: "vip", Type: "integers"}, field: "type"},
	{name: "empty string", settings: list(managedlist.TypeStrings, ""), field: "elements[0]"},
	{name: "string too long", settings: list(managedlist.TypeStrings, strings.Repeat("x", 256)), field: "elements[0]"},
	{name: "string with a control character", settings: list(managedlist.TypeStrings, "a\nb"), field: "elements[0]"},
	{name: "duplicate string", settings: list(managedlist.TypeStrings, "a", "a"), field: "elements[1]"},
	{name: "no network", settings: list(managedlist.TypeNetworks, "example.com"), field: "elements[0]"},
	{name: "address with a zone", settings: list(managedlist.TypeNetworks, "fe80::1%eth0"), field: "elements[0]"},
	{name: "duplicate network", settings: list(managedlist.TypeNetworks, "192.0.2.0/24", "192.0.2.7/24"), field: "elements[1]"},
	{name: "single label", settings: list(managedlist.TypeDomains, "localhost"), field: "elements[0]"},
	{name: "domain with a space", settings: list(managedlist.TypeDomains, "a b.example"), field: "elements[0]"},
	{name: "duplicate domain", settings: list(managedlist.TypeDomains, "example.com", "EXAMPLE.com."), field: "elements[1]"},
	{name: "too many elements", settings: list(managedlist.TypeStrings, "a", "b", "c", "d"), field: "elements"},
	{name: "long description", settings: managedlist.Settings{Name: "vip", Type: managedlist.TypeStrings, Description: strings.Repeat("d", 257)}, field: "description"},
}

// TestListsAreHeldToTheirRules pins what the rules refuse, also for elements a caller sent in another spelling.
func TestListsAreHeldToTheirRules(t *testing.T) {
	rules := managedlist.NewRules(managedlisttest.Config(3))

	for _, test := range checkCases {
		t.Run(test.name, func(t *testing.T) {
			resource := managedlist.NewResource(test.settings)
			found := rules.Check(test.settings.Name, &resource)

			if test.field == "" {
				if len(found) > 0 {
					t.Fatalf("findings = %v; want none", found)
				}

				return
			}

			if len(found) == 0 || found[0].Field != test.field {
				t.Fatalf("findings = %v; want the field %s", found, test.field)
			}
		})
	}

	resource := managedlist.NewResource(list(managedlist.TypeStrings))
	if found := rules.Check("other", &resource); len(found) != 1 || found[0].Field != "name" {
		t.Fatalf("a record under another name: findings = %v", found)
	}

	stored := managedlist.Resource{Settings: list(managedlist.TypeDomains, "Example.com")}
	if found := rules.Check("vip", &stored); len(found) != 1 || found[0].Detail != "must be written in canonical form" {
		t.Fatalf("a stored element in another spelling: findings = %v", found)
	}
}

// TestElementsAreStoredInCanonicalForm pins the form NewResource brings elements to.
func TestElementsAreStoredInCanonicalForm(t *testing.T) {
	for _, test := range []struct {
		kind managedlist.Type
		in   string
		want string
	}{
		{managedlist.TypeDomains, "Mail.Example.COM.", "mail.example.com"},
		{managedlist.TypeNetworks, "192.0.2.77/24", "192.0.2.0/24"},
		{managedlist.TypeNetworks, "::ffff:192.0.2.1", "192.0.2.1"},
		{managedlist.TypeNetworks, "::ffff:192.0.2.77/120", "192.0.2.0/24"},
		{managedlist.TypeNetworks, "::ffff:0:0/96", "0.0.0.0/0"},
		{managedlist.TypeNetworks, "2001:DB8::1", "2001:db8::1"},
		{managedlist.TypeStrings, "Mixed Case", "Mixed Case"},
	} {
		if got := managedlist.NewResource(list(test.kind, test.in)).Elements[0]; got != test.want {
			t.Errorf("%s %q = %q; want %q", test.kind, test.in, got, test.want)
		}
	}

	if elements := managedlist.NewResource(managedlist.Settings{Name: "vip"}).Elements; elements == nil {
		t.Fatal("a list without elements stores null instead of an empty list")
	}
}

// TestAListAnswersMembership pins how each type compares a value.
func TestAListAnswersMembership(t *testing.T) {
	service, store := managedlisttest.Start(t, managedlisttest.Config(0))

	for _, settings := range []managedlist.Settings{
		{Name: "users", Type: managedlist.TypeStrings, Elements: []string{"Alice"}},
		{Name: "nets", Type: managedlist.TypeNetworks, Elements: []string{"192.0.2.0/24", "2001:db8::/32", "198.51.100.7"}},
		{Name: "mapped", Type: managedlist.TypeNetworks, Elements: []string{"::ffff:203.0.113.0/120"}},
		{Name: "relay", Type: managedlist.TypeDomains, Elements: []string{"example.com"}},
	} {
		managedlisttest.Create(t, service, store, settings)
	}

	for _, test := range []struct {
		list  string
		value string
		want  bool
	}{
		{"users", "Alice", true},
		{"users", "alice", false},
		{"nets", "192.0.2.200", true},
		{"nets", "::ffff:192.0.2.1", true},
		{"nets", "2001:db8:1::5", true},
		{"nets", "198.51.100.7", true},
		{"nets", "198.51.100.8", false},
		{"nets", "not an address", false},
		{"mapped", "203.0.113.42", true},
		{"mapped", "::ffff:203.0.113.42", true},
		{"mapped", "203.0.114.1", false},
		{"relay", "EXAMPLE.com.", true},
		{"relay", "sub.example.com", false},
	} {
		found, ok := service.Lookup(test.list)
		if !ok {
			t.Fatalf("the list %s is missing", test.list)
		}

		if got := found.Contains(test.value); got != test.want {
			t.Errorf("%s contains %q = %t; want %t", test.list, test.value, got, test.want)
		}
	}

	users, _ := service.Lookup("users")
	if users.ContainsAddr(netip.MustParseAddr("192.0.2.1")) {
		t.Error("a string list contains an address")
	}
}

// TestADeletedListIsGoneForTheConsumers pins that a consumer finds no list once it is deleted, and none while
// lists are off.
func TestADeletedListIsGoneForTheConsumers(t *testing.T) {
	service, store := managedlisttest.Start(t, managedlisttest.Config(0))
	managedlisttest.Create(t, service, store, list(managedlist.TypeStrings, "a"))

	if _, err := service.Delete(context.Background(), managedlisttest.Write("vip")); err != nil {
		t.Fatal(err)
	}

	store.Await(t)

	if _, found := service.Lookup("vip"); found {
		t.Fatal("a deleted list is still served")
	}

	off, _ := managedlisttest.Start(t, &config.FileSettings{})
	if off.Enabled() {
		t.Fatal("lists are on without the switch")
	}

	if _, found := off.Lookup("vip"); found {
		t.Fatal("a service without lists serves one")
	}

	var none *managedlist.Service
	if _, found := none.Lookup("vip"); found {
		t.Fatal("a nil service serves a list")
	}

	_, err := off.Create(context.Background(), managedlisttest.Write("vip"), managedlist.NewResource(list(managedlist.TypeStrings)))
	if !managedresource.IsProblem(err, managedresource.ProblemDisabled) {
		t.Fatalf("a create while lists are off = %v", err)
	}
}

// TestAListKeepsItsType pins that neither a replace nor an import, dry or not, changes the type of a list: a
// consumer reads a list of one type.
func TestAListKeepsItsType(t *testing.T) {
	service, store := managedlisttest.Start(t, managedlisttest.Config(0))
	managedlisttest.Create(t, service, store, list(managedlist.TypeStrings, "a"))

	other := managedlist.NewResource(list(managedlist.TypeNetworks, "192.0.2.0/24"))

	_, err := service.Replace(context.Background(), managedlisttest.Write("vip"), other)
	assertTypeRefused(t, "replace", err, "type")

	for _, dryRun := range []bool{true, false} {
		options := managedresource.ImportOptions{Tenant: managedlist.Tenant, Actor: "operator", DryRun: dryRun}
		document := managedresource.ImportDocument[managedlist.Resource]{
			Entries: []managedresource.ImportEntry[managedlist.Resource]{{ID: "vip", Resource: other}},
		}

		_, err = service.Import(context.Background(), options, document)
		assertTypeRefused(t, "import", err, "lists[0].type")
	}

	same := managedlist.NewResource(list(managedlist.TypeStrings, "a", "b"))
	if _, err = service.Replace(context.Background(), managedlisttest.Write("vip"), same); err != nil {
		t.Fatalf("a replace of the same type: %v", err)
	}
}

// assertTypeRefused fails unless a write was refused for the type of the list in the given field.
func assertTypeRefused(t *testing.T, operation string, err error, field string) {
	t.Helper()

	var problem *managedresource.Problem
	if !errors.As(err, &problem) || problem.Kind != managedresource.ProblemInvalid {
		t.Fatalf("%s of another type = %v; want it refused as invalid", operation, err)
	}

	if len(problem.Fields) != 1 || problem.Fields[0].Field != field {
		t.Fatalf("%s of another type: findings = %v; want the field %s", operation, problem.Fields, field)
	}
}

// TestAReplaceWithoutATypeKeepsTheStoredOne pins that a replace that names no type takes the type of the stored
// list, and brings its elements to the canonical form of that type.
func TestAReplaceWithoutATypeKeepsTheStoredOne(t *testing.T) {
	service, store := managedlisttest.Start(t, managedlisttest.Config(0))
	managedlisttest.Create(t, service, store, list(managedlist.TypeDomains, "example.com"))

	untyped := managedlist.NewResource(managedlist.Settings{Name: "vip", Elements: []string{"Example.ORG."}})

	result, err := service.Replace(context.Background(), managedlisttest.Write("vip"), untyped)
	if err != nil {
		t.Fatalf("a replace without a type: %v", err)
	}

	if result.View.Resource.Type != managedlist.TypeDomains || result.View.Resource.Elements[0] != "example.org" {
		t.Fatalf("stored = %+v; want the domain example.org", result.View.Resource.Settings)
	}
}

// TestAReferenceReadsOnlyAListOfItsType proves that Resolve returns a live list of the type a consumer reads and
// counts a reference to a missing list or a list of another type by consumer and reason.
func TestAReferenceReadsOnlyAListOfItsType(t *testing.T) {
	service, store := managedlisttest.Start(t, managedlisttest.Config(0))
	managedlisttest.Create(t, service, store, list(managedlist.TypeStrings, "alice"))

	if found, ok := service.Resolve(managedlist.ConsumerPolicy, "vip", managedlist.TypeStrings); !ok || !found.Contains("alice") {
		t.Fatal("Resolve() did not return the list of its type")
	}

	if _, ok := service.Resolve(managedlist.ConsumerPolicy, "vip", managedlist.TypeNetworks); ok {
		t.Fatal("Resolve() returned a list of another type")
	}

	if _, ok := service.Resolve(managedlist.ConsumerRelayDomains, "absent", managedlist.TypeDomains); ok {
		t.Fatal("Resolve() returned a missing list")
	}

	expected := `
# HELP managed_list_unresolved_references_total Reads of a managed list reference that found no live list or a list of another type, by consumer and reason.
# TYPE managed_list_unresolved_references_total counter
managed_list_unresolved_references_total{consumer="policy",reason="wrong_type"} 1
managed_list_unresolved_references_total{consumer="relay_domains",reason="missing"} 1
`
	if err := testutil.CollectAndCompare(service.Collector(), strings.NewReader(expected), "managed_list_unresolved_references_total"); err != nil {
		t.Fatal(err)
	}
}

// TestTheStatusNamesReferencesToMissingLists proves that Status names each reference to a list that does not
// exist by its place, in order, without counting it as a read.
func TestTheStatusNamesReferencesToMissingLists(t *testing.T) {
	service, store := managedlisttest.Start(t, managedlisttest.Config(0))
	managedlisttest.Create(t, service, store, list(managedlist.TypeStrings, "alice"))

	status := service.Status(map[string][]string{
		"policy":                             {"vip", "absent"},
		"auth.controls.relay_domains.static": {"hosted"},
	})

	want := []managedlist.MissingReference{
		{Reference: "auth.controls.relay_domains.static", List: "hosted"},
		{Reference: "policy", List: "absent"},
	}
	if !slices.Equal(status.Missing, want) {
		t.Fatalf("Status() = %+v, want %+v", status.Missing, want)
	}

	if count := testutil.CollectAndCount(service.Collector(), "managed_list_unresolved_references_total"); count != 0 {
		t.Fatalf("Status() counted %d unresolved references", count)
	}
}

// TestTheAuditLineNamesOnlyAValidListName proves that the audit line of a refused write repeats no name the
// list rules refuse, even one that has the form of a record key.
func TestTheAuditLineNamesOnlyAValidListName(t *testing.T) {
	var logged bytes.Buffer

	configured := managedlisttest.Config(0)
	rules := managedlist.NewRuleSet(configured)
	store := managedresourcetest.NewStore(t, managedlist.NewKind(rules))
	service := managedlist.NewService(rules, store, slog.New(slog.NewJSONHandler(&logged, nil)))

	const refused = "Customer-Private-Value"

	settings := list(managedlist.TypeStrings, "alice")
	settings.Name = refused

	if _, err := service.Create(context.Background(), managedlisttest.Write(refused), managedlist.NewResource(settings)); err == nil {
		t.Fatal("a list with a refused name was created")
	}

	if text := logged.String(); strings.Contains(text, refused) || !strings.Contains(text, `"list":"(invalid)"`) {
		t.Fatalf("the audit line names the refused name or lacks the placeholder:\n%s", text)
	}
}
