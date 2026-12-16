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

package commonmapper

import (
	"reflect"
	"testing"

	commonv1 "github.com/croessner/nauthilus/v4/api/common/v1"
	"github.com/croessner/nauthilus/v4/server/model/authdto"
)

// TestOIDCClientFactsCrossTheWireDetached pins both directions of the mapping: every fact survives, the client ID
// comes from the request that carries the facts and not from the facts, and neither side shares a list.
func TestOIDCClientFactsCrossTheWireDetached(t *testing.T) {
	facts := &authdto.OIDCClientFacts{
		ClientID: "dcr_app", Name: "Registered", Source: "dcr",
		AllowedScopes: []string{"openid", "email"}, AllowedGrantTypes: []string{"authorization_code"},
	}

	message := OIDCClientFactsToProto(facts)
	want := &commonv1.OIDCClientFacts{
		Name: "Registered", Source: "dcr",
		AllowedScopes: []string{"openid", "email"}, AllowedGrantTypes: []string{"authorization_code"},
	}

	if !reflect.DeepEqual(message.GetAllowedScopes(), want.GetAllowedScopes()) ||
		!reflect.DeepEqual(message.GetAllowedGrantTypes(), want.GetAllowedGrantTypes()) ||
		message.GetName() != want.GetName() || message.GetSource() != want.GetSource() {
		t.Fatalf("OIDCClientFactsToProto() = %v, want %v", message, want)
	}

	back := OIDCClientFactsFromProto("dcr_app", message)
	if !reflect.DeepEqual(back, facts) {
		t.Fatalf("OIDCClientFactsFromProto() = %+v, want %+v", back, facts)
	}

	message.AllowedScopes[0], back.AllowedGrantTypes[0] = "changed", "changed"

	if facts.AllowedScopes[0] != "openid" || message.GetAllowedGrantTypes()[0] != "authorization_code" {
		t.Fatal("the mapping shares a list between the model and the message")
	}
}

// TestOIDCClientFactsWithoutAClientAreNoFacts covers the absent cases: no facts make no message, and a message
// without a client ID to bind it to makes no facts.
func TestOIDCClientFactsWithoutAClientAreNoFacts(t *testing.T) {
	if message := OIDCClientFactsToProto(nil); message != nil {
		t.Fatalf("OIDCClientFactsToProto(nil) = %v, want nil", message)
	}

	if facts := OIDCClientFactsFromProto("app", nil); facts != nil {
		t.Fatalf("OIDCClientFactsFromProto(nil message) = %+v, want nil", facts)
	}

	if facts := OIDCClientFactsFromProto("", &commonv1.OIDCClientFacts{Name: "Nobody", Source: "dcr"}); facts != nil {
		t.Fatalf("OIDCClientFactsFromProto(no client ID) = %+v, want nil", facts)
	}

	// Every client has an owner, so a message without one describes no client. Taken as facts, an empty
	// message would blank what the receiver knows about the client from its own file.
	for _, message := range []*commonv1.OIDCClientFacts{{}, {Name: "Ownerless", AllowedScopes: []string{"openid"}}} {
		if facts := OIDCClientFactsFromProto("app", message); facts != nil {
			t.Fatalf("OIDCClientFactsFromProto(%v) = %+v, want nil", message, facts)
		}
	}
}
