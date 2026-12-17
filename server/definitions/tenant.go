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

package definitions

// TenantNameExpression is the rule of tenant names as a regular expression. A tenant name becomes a segment of
// Redis keys and of managed resource keys, so the configuration and the stores share this one rule.
const TenantNameExpression = `^[a-z0-9][a-z0-9-]{0,62}$`

// ManagedIdentifierExpression is the rule of the identifier of a managed resource as a regular expression: one to
// 128 characters of letters, digits and "._~-" that start with a letter or a digit, so that an identifier is one
// segment of the location of its record. The configuration uses it to tell which names a managed client can have.
const ManagedIdentifierExpression = `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`
