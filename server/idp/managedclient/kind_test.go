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

package managedclient_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/managedstore"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// decodeMarker stands for a value of a record, which no reason of a refusal may repeat.
const decodeMarker = "MARKER-77c1"

// decodeCase is one record of the store and what an instance makes of it.
type decodeCase struct {
	change func(resource map[string]any)
	check  func(t *testing.T, entry *managedclient.Entry)
	name   string
	reason string
	key    managedstore.Key
}

// record returns the stored form of a valid client that was created at the given time, with the change of
// the case applied to its fields.
func (c decodeCase) record(t *testing.T, created time.Time) []byte {
	t.Helper()

	resource := validResource()
	resource.CreatedAt = created

	raw, err := json.Marshal(resource)
	if err != nil {
		t.Fatal(err)
	}

	var fields map[string]any

	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}

	if c.change != nil {
		c.change(fields)
	}

	if raw, err = json.Marshal(fields); err != nil {
		t.Fatal(err)
	}

	return raw
}

// location returns the key of the case, which is the client of the default tenant unless the case names one.
func (c decodeCase) location() managedstore.Key {
	if c.key.ID == "" {
		return managedclient.Key(config.DefaultTenantName, testClientID)
	}

	return c.key
}

// judge compares what the kind made of the record with what the case expects.
func (c decodeCase) judge(t *testing.T, value any, err error) {
	t.Helper()

	if c.reason != "" {
		if err == nil || !strings.Contains(err.Error(), c.reason) || strings.Contains(err.Error(), decodeMarker) {
			t.Fatalf("reason = %v, want one with %q and without a value of the record", err, c.reason)
		}

		return
	}

	if err != nil {
		t.Fatalf("refused: %v", err)
	}

	if c.check != nil {
		c.check(t, value.(*managedclient.Entry))
	}
}

// requireDecodedClient checks the client a valid record becomes: managed, with its creation time and with the
// claim mappings of the file.
func requireDecodedClient(created time.Time) func(t *testing.T, entry *managedclient.Entry) {
	return func(t *testing.T, entry *managedclient.Entry) {
		t.Helper()

		client := entry.Value
		if client == nil || !client.IsManaged() || !client.ManagedSince.Equal(created) || client.ClientID != testClientID {
			t.Fatalf("client = %+v", client)
		}

		if len(client.IDTokenClaims.Mappings) != 1 || client.IDTokenClaims.Mappings[0].Attribute != "mail" {
			t.Fatalf("the claim mappings of the file did not reach the client: %+v", client.IDTokenClaims)
		}
	}
}

// requireDecodedTombstone checks that the record of a deleted client keeps nothing of the client.
func requireDecodedTombstone(t *testing.T, entry *managedclient.Entry) {
	t.Helper()

	if !entry.IsTombstone() || entry.Resource.ClientSecretDigest != "" || len(entry.Resource.RedirectURIs) != 0 {
		t.Fatalf("a tombstone keeps nothing of the client: %+v", entry)
	}
}

// TestKindDecodeJudgesStoreContent covers what an instance accepts from the store, which is not trusted input:
// a record is checked again, and the reason of a refusal names no value of it.
func TestKindDecodeJudgesStoreContent(t *testing.T) {
	configured := testConfig()
	configured.IDP.OIDC.ManagedClients.IDTokenClaims.Mappings = []config.OIDCClaimMapping{{Claim: "email", Attribute: "mail"}}

	kind := managedclient.NewKind(managedclient.NewRuleSet(configured))
	created := time.Date(2026, time.December, 1, 8, 0, 0, 0, time.UTC)

	tests := []decodeCase{
		{name: "valid record", check: requireDecodedClient(created)},
		{
			name:   "tombstone",
			change: func(resource map[string]any) { resource["deleted_at"] = created.Add(time.Hour) },
			check:  requireDecodedTombstone,
		},
		{name: "identifier of a file client", key: managedclient.Key(config.DefaultTenantName, "portal"), reason: "shadowed"},
		{name: "tenant without managed clients", key: managedclient.Key("elsewhere", testClientID), reason: "not enabled"},
		{name: "no creation time", change: func(resource map[string]any) { delete(resource, "created_at") }, reason: "created_at"},
		{name: "wrong type", change: func(resource map[string]any) { resource["redirect_uris"] = decodeMarker }, reason: "redirect_uris: has the wrong type"},
		{name: "redirect outside the patterns", change: func(resource map[string]any) {
			resource["redirect_uris"] = []string{"https://" + decodeMarker + ".example.test/cb"}
		}, reason: "redirect_uris[0]"},
		{name: "grant the provider does not serve", change: func(resource map[string]any) {
			resource["grant_types"] = []string{"authorization_code", "password"}
		}, reason: "grant_types[1]"},
		{name: "unknown field of a later version", change: func(resource map[string]any) { resource["later_field"] = decodeMarker }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value, err := kind.Decode(test.location(), managedclient.SchemaVersion, test.record(t, created))
			test.judge(t, value, err)
		})
	}
}

// expectedWriteMetrics is what the collector reports after one create, one rotation, one stale delete and one
// delete.
const expectedWriteMetrics = `
# HELP managed_oidc_client_tombstones Number of deleted managed OIDC clients whose identifier is not free yet.
# TYPE managed_oidc_client_tombstones gauge
managed_oidc_client_tombstones 1
# HELP managed_oidc_client_writes_total Writes of managed OIDC clients through the management API by operation and outcome.
# TYPE managed_oidc_client_writes_total counter
managed_oidc_client_writes_total{operation="create",outcome="applied"} 1
managed_oidc_client_writes_total{operation="delete",outcome="applied"} 1
managed_oidc_client_writes_total{operation="delete",outcome="stale"} 1
managed_oidc_client_writes_total{operation="secret",outcome="applied"} 1
# HELP managed_oidc_clients Number of managed OIDC clients in the copy of the managed resource store.
# TYPE managed_oidc_clients gauge
managed_oidc_clients 0
`

// requireAuditLog checks that the log names every expected attribute and carries none of the secrets.
func requireAuditLog(t *testing.T, text string, secrets []string, wanted []string) {
	t.Helper()

	for _, secret := range secrets {
		if strings.Contains(text, secret) {
			t.Fatal("the audit log carries secret material")
		}
	}

	for _, want := range wanted {
		if !strings.Contains(text, want) {
			t.Errorf("the audit log lacks %s:\n%s", want, text)
		}
	}
}

// TestWritesAreAuditedAndCounted pins the audit line and the metrics of a write: who, what and how it ended,
// and no secret material.
func TestWritesAreAuditedAndCounted(t *testing.T) {
	var logged bytes.Buffer

	rules := managedclient.NewRuleSet(testConfig())
	_, store := managedclienttest.Start(t, testConfig(), nil)
	service := managedclient.NewService(rules, store, slog.New(slog.NewJSONHandler(&logged, nil)))
	ctx := context.Background()

	supplied := strings.Repeat("q", managedclient.MinimumSecretLength)
	input := managedclienttest.Confidential()
	input.ClientSecret = supplied

	created, err := service.Create(ctx, write(testClientID), input)
	if err != nil {
		t.Fatal(err)
	}

	rotated, err := service.SetSecret(ctx, write(testClientID), "")
	if err != nil {
		t.Fatal(err)
	}

	stale := write(testClientID)
	stale.Revision = created.StoreRevision

	if _, err = service.Delete(ctx, stale); problemKind(t, err) != managedclient.ProblemStale {
		t.Fatalf("stale delete: %v", err)
	}

	store.Await(t)

	if _, err = service.Export(config.DefaultTenantName, "operator"); err != nil {
		t.Fatal(err)
	}

	if _, err = service.Delete(ctx, write(testClientID)); err != nil {
		t.Fatal(err)
	}

	store.Await(t)

	requireAuditLog(t, logged.String(),
		[]string{supplied, rotated.Generated, string(config.NewOIDCClientSecretDigest(supplied))},
		[]string{
			`"operation":"create"`, `"operation":"secret"`, `"operation":"delete"`, `"outcome":"stale"`, `"outcome":"applied"`,
			`"actor":"operator"`, `"client_id":"app-one"`, `"tenant":"default"`, `"operation":"export"`, `"clients":1`,
		})

	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(service.Collector())

	if err = testutil.GatherAndCompare(registry, strings.NewReader(expectedWriteMetrics)); err != nil {
		t.Fatal(err)
	}
}

// TestAuditLineRepeatsNoRefusedIdentifier pins that the audit line names a client only by something that has
// the form of an identifier. What a caller sent in its place may be anything, a secret that landed in the
// wrong field included.
func TestAuditLineRepeatsNoRefusedIdentifier(t *testing.T) {
	var logged bytes.Buffer

	rules := managedclient.NewRuleSet(testConfig())
	_, store := managedclienttest.Start(t, testConfig(), nil)
	service := managedclient.NewService(rules, store, slog.New(slog.NewJSONHandler(&logged, nil)))

	const misplaced = "not an identifier: " + decodeMarker

	if _, err := service.Create(context.Background(), write(misplaced), managedclienttest.Confidential()); problemKind(t, err) != managedclient.ProblemInvalid {
		t.Fatalf("a client without an identifier was accepted: %v", err)
	}

	requireAuditLog(t, logged.String(), []string{decodeMarker}, []string{`"operation":"create"`, `"outcome":"invalid"`, `"client_id":"(invalid)"`})
}
