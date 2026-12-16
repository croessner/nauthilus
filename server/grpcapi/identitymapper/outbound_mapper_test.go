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

package identitymapper

import (
	"reflect"
	"testing"

	"github.com/croessner/nauthilus/v4/server/grpcapi/commonmapper"
	"github.com/croessner/nauthilus/v4/server/model/authdto/authdtotest"
)

// TestDTOToRequestContextCarriesTheClientFacts covers the identity request context an edge sends: it names the
// OIDC client and carries the facts the edge resolved for it.
func TestDTOToRequestContextCarriesTheClientFacts(t *testing.T) {
	dto := authdtotest.FullRequest()
	requestContext := DTOToRequestContext(dto)

	if requestContext.GetOidcCid() != dto.OIDCCID {
		t.Fatalf("oidc_cid = %q, want %q", requestContext.GetOidcCid(), dto.OIDCCID)
	}

	facts := commonmapper.OIDCClientFactsFromProto(requestContext.GetOidcCid(), requestContext.GetOidcClient())
	if !reflect.DeepEqual(facts, dto.OIDCClient) {
		t.Fatalf("client facts = %+v, want %+v", facts, dto.OIDCClient)
	}

	dto.OIDCClient = nil

	if message := DTOToRequestContext(dto).GetOidcClient(); message != nil {
		t.Fatalf("client facts of a request without them = %v, want none", message)
	}
}
