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
	"time"

	dsig "github.com/russellhaering/goxmldsig"
)

// samlClock returns the time source shared by the SAML identity provider and the
// handler's own SLO timestamps, time-window checks and XML signature validation.
// A nil clock is valid and reads the real system time.
func (h *SAMLHandler) samlClock() *dsig.Clock {
	if h == nil {
		return nil
	}

	return h.clock
}

// samlNow returns the current UTC time as seen by the handler's SAML clock.
func (h *SAMLHandler) samlNow() time.Time {
	return h.samlClock().Now().UTC()
}
