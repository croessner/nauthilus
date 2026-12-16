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
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
)

// staticTestClients returns three clients of which the last one repeats the ID of the first.
func staticTestClients() []config.OIDCClient {
	return []config.OIDCClient{
		{ClientID: "alpha", Name: "Alpha"}, {ClientID: "bravo", Name: "Bravo"}, {ClientID: "alpha", Name: "Shadowed"},
	}
}

func TestStaticClientsLookUpByIDWithStablePointers(t *testing.T) {
	configured := staticTestClients()
	clients := NewStaticClients(configured)

	alpha, ok := clients.Lookup("alpha")
	if !ok || alpha != &configured[0] {
		t.Fatalf("Lookup(alpha) = %p, %v; want the first client of the list", alpha, ok)
	}

	bravo, ok := clients.Lookup("bravo")
	if !ok || bravo != &configured[1] {
		t.Fatalf("Lookup(bravo) = %p, %v; want the second client of the list", bravo, ok)
	}
}

func TestStaticClientsOfAnEmptyList(t *testing.T) {
	for name, configured := range map[string][]config.OIDCClient{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			if _, ok := NewStaticClients(configured).Lookup("any"); ok {
				t.Fatal("a list without clients yields clients")
			}

			if _, ok := Find(configured, "any"); ok {
				t.Fatal("Find() found a client in a list without clients")
			}
		})
	}
}

// TestFindAndTheIndexAgree pins that a reader without an index gets the client the index returns: the first one
// with the ID, by exact match, and an empty ID only for a client that carries none.
func TestFindAndTheIndexAgree(t *testing.T) {
	configured := append(staticTestClients(), config.OIDCClient{Name: "Nameless"})
	index := NewStaticClients(configured)

	tests := []struct {
		clientID string
		want     *config.OIDCClient
	}{
		{clientID: "alpha", want: &configured[0]},
		{clientID: "bravo", want: &configured[1]},
		{clientID: "", want: &configured[3]},
		{clientID: "Alpha"},
		{clientID: " alpha"},
		{clientID: "missing"},
	}

	for _, test := range tests {
		t.Run("id="+test.clientID, func(t *testing.T) {
			found, foundOK := Find(configured, test.clientID)
			indexed, indexedOK := index.Lookup(test.clientID)

			if found != test.want || foundOK != (test.want != nil) {
				t.Fatalf("Find() = %p, %v; want %p", found, foundOK, test.want)
			}

			if indexed != found || indexedOK != foundOK {
				t.Fatalf("Lookup() = %p, %v; Find() = %p, %v", indexed, indexedOK, found, foundOK)
			}
		})
	}
}

// TestFileViewsAreDerivedOnceFromTheirSection pins the contract of the views: they answer from the section as it
// was when they were built, and a later change of the section does not reach them.
func TestFileViewsAreDerivedOnceFromTheirSection(t *testing.T) {
	section := &config.IDPSection{OIDC: config.OIDCConfig{
		Enabled: true,
		Clients: []config.OIDCClient{{ClientID: "native", RedirectURIs: []string{"http://127.0.0.1/callback"}}},
	}}
	views := NewFileViews(section)

	native, ok := views.Clients().Lookup("native")
	if !ok || native != &section.OIDC.Clients[0] {
		t.Fatalf("Lookup(native) = %p, %v; want the client of the section", native, ok)
	}

	want := []string{"http://127.0.0.1:*"}
	if got := views.FormActionSources(); len(got) != 1 || got[0] != want[0] {
		t.Fatalf("FormActionSources() = %v, want %v", got, want)
	}

	section.OIDC.Clients = []config.OIDCClient{{ClientID: "later"}}

	if _, ok = views.Clients().Lookup("later"); ok {
		t.Fatal("the views follow a section that changed after they were built")
	}

	if got := views.FormActionSources(); len(got) != 1 {
		t.Fatalf("FormActionSources() = %v after the section changed, want the sources it was built with", got)
	}
}

func TestFileViewsOfANilSection(t *testing.T) {
	views := NewFileViews(nil)

	if _, ok := views.Clients().Lookup("any"); ok || len(views.FormActionSources()) != 0 {
		t.Fatal("the views of a missing section yield clients or sources")
	}
}
