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

// Package v1 provides v1 functionality.
package v1

const (
	apiResponseKeyError       = "error"
	apiResponseKeyMessage     = "message"
	apiResponseKeyStatus      = "status"
	apiResponseUnauthorized   = "Unauthorized"
	apiResponseStatusSuccess  = "success"
	apiResponseUserIDRequired = "user_id is required"

	// apiResponseConfigControlUnavailable answers configuration requests of a process without a reload manager.
	apiResponseConfigControlUnavailable = "configuration control is not available"

	// apiResponseConfigTenantBound answers configuration requests on an entry point that belongs to one tenant.
	apiResponseConfigTenantBound = "process-wide configuration is not available on a tenant entry point"

	// apiQueryTenant names the optional query parameter that restricts a request to one tenant.
	apiQueryTenant = "tenant"
)
