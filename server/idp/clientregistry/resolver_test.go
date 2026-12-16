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

package clientregistry

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
)

// ownerStub is an owner with a fixed answer that counts how often it was asked.
type ownerStub struct {
	client *config.OIDCClient
	err    error
	asked  int
}

// resolver returns the stub as an owner.
func (o *ownerStub) resolver() ClientResolver {
	return ResolverFunc(func(context.Context, string) (*config.OIDCClient, error) {
		o.asked++

		return o.client, o.err
	})
}

// errOwnerDown stands for an owner whose store cannot answer.
var errOwnerDown = errors.New("store unavailable")

// TestResolverAsksTheFileFirstAndTheOwnersInOrder pins the order of resolution and what ends it: a file client
// wins without any owner being asked, an owner that does not know the ID passes it on, and the first owner
// that knows the ID or cannot answer ends the resolution.
func TestResolverAsksTheFileFirstAndTheOwnersInOrder(t *testing.T) {
	file := []config.OIDCClient{{ClientID: "portal", Name: "File"}}
	managed := &config.OIDCClient{ClientID: "portal", Name: "Managed", Source: config.OIDCClientSourceManaged}
	registered := &config.OIDCClient{ClientID: "dcr_native", Source: config.OIDCClientSourceDCR}
	detail := fmt.Errorf("expired: %w", ErrNotFound)

	tests := []struct {
		name        string
		clientID    string
		first       ownerStub
		second      ownerStub
		want        *config.OIDCClient
		wantErr     error
		firstAsked  int
		secondAsked int
	}{
		{name: "file client shadows an owner", clientID: "portal", first: ownerStub{client: managed}, want: &file[0]},
		{
			name: "first owner knows the ID", clientID: "other", first: ownerStub{client: managed},
			want: managed, firstAsked: 1,
		},
		{
			name: "second owner knows the ID", clientID: "dcr_native",
			first: ownerStub{err: ErrNotFound}, second: ownerStub{client: registered},
			want: registered, firstAsked: 1, secondAsked: 1,
		},
		{
			name: "no owner knows the ID", clientID: "ghost",
			first: ownerStub{err: ErrNotFound}, second: ownerStub{err: detail},
			wantErr: detail, firstAsked: 1, secondAsked: 1,
		},
		{
			name: "an owner that cannot answer ends the resolution", clientID: "ghost",
			first: ownerStub{err: errOwnerDown}, second: ownerStub{client: registered},
			wantErr: errOwnerDown, firstAsked: 1,
		},
		{
			name: "an owner without client and error does not know the ID", clientID: "ghost",
			second:  ownerStub{err: ErrNotFound},
			wantErr: ErrNotFound, firstAsked: 1, secondAsked: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, err := NewResolver(NewStaticClients(file), test.first.resolver(), test.second.resolver()).
				Resolve(context.Background(), test.clientID)

			if client != test.want || !errors.Is(err, test.wantErr) || (test.wantErr == nil && err != nil) {
				t.Fatalf("Resolve() = %+v, %v; want %+v, %v", client, err, test.want, test.wantErr)
			}

			if test.first.asked != test.firstAsked || test.second.asked != test.secondAsked {
				t.Fatalf("owners asked %d and %d times, want %d and %d",
					test.first.asked, test.second.asked, test.firstAsked, test.secondAsked)
			}
		})
	}
}

// TestResolverWithoutOwnersKnowsOnlyTheFile covers a resolver over the file alone and the error a caller tests.
func TestResolverWithoutOwnersKnowsOnlyTheFile(t *testing.T) {
	file := []config.OIDCClient{{ClientID: "portal"}}
	lookups := 0
	resolver := NewResolver(LookupFunc(func(clientID string) (*config.OIDCClient, bool) {
		lookups++

		return Find(file, clientID)
	}))

	if client, err := resolver.Resolve(context.Background(), "portal"); err != nil || client != &file[0] {
		t.Fatalf("Resolve(portal) = %+v, %v; want the file client", client, err)
	}

	if _, err := resolver.Resolve(context.Background(), "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Resolve(ghost) error = %v, want ErrNotFound", err)
	}

	if lookups != 2 {
		t.Fatalf("the file was asked %d times, want once per resolution", lookups)
	}
}
