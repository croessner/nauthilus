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

package idp

import (
	"errors"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/testing/testpki"

	"github.com/golang-jwt/jwt/v5"
)

// TestValidateTokenRejectsForeignIssuer reproduces cross-tenant token reuse: tenants that share a static signing
// key must still reject a JWT whose iss names another tenant, before any Redis token-state read.
func TestValidateTokenRejectsForeignIssuer(t *testing.T) {
	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{Issuer: testIssuer})
	kid := "shared-tenant-key"
	pemData := testpki.RSAPrivateKeyPEM()

	tokenString := signedTestTokenWithClaims(t, kid, pemData, jwt.MapClaims{
		claimIssuer:                     "https://login.other-tenant.test",
		claimSubject:                    testUserID,
		claimAudience:                   testClientID,
		claimIssuedAt:                   time.Now().Add(-time.Minute).Unix(),
		claimExpires:                    time.Now().Add(time.Hour).Unix(),
		claimScope:                      testScopeClaim,
		definitions.ClaimTokenType:      definitions.TokenTypeAccessToken,
		definitions.ClaimUserTokenEpoch: testSubjectEpochFloor,
	})

	mock.ExpectHGet(testOIDCKeysHashKey(), kid).SetVal(redisKeyMetadataJSON(t, kid, pemData))

	claims, err := idp.ValidateToken(t.Context(), tokenString)
	if !errors.Is(err, ErrTokenIssuerMismatch) || claims != nil {
		t.Fatalf("ValidateToken() = (%v, %v), want ErrTokenIssuerMismatch", claims, err)
	}

	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("Redis expectations: %v", err)
	}
}
