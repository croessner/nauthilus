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

package mfa

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// aaguidLength is the byte length of an authenticator AAGUID.
const aaguidLength = 16

// ErrInvalidWebAuthnDeviceID is returned for a device ID that is not a base64url-encoded credential ID.
var ErrInvalidWebAuthnDeviceID = errors.New("device_id must be a base64url-encoded credential ID")

// WebAuthnDevice describes one registered WebAuthn credential for device management. It carries no key material.
type WebAuthnDevice struct {
	LastUsed        *time.Time `json:"last_used,omitempty"`
	Transports      []string   `json:"transports,omitempty"`
	ID              string     `json:"id"`
	Name            string     `json:"name,omitempty"`
	RPID            string     `json:"rp_id,omitempty"`
	AAGUID          string     `json:"aaguid,omitempty"`
	AttestationType string     `json:"attestation_type,omitempty"`
	SignCount       uint32     `json:"sign_count"`
	BackupEligible  bool       `json:"backup_eligible"`
	BackupState     bool       `json:"backup_state"`
	CloneWarning    bool       `json:"clone_warning"`
}

// Device returns the device-management view of the credential.
func (p *PersistentCredential) Device() WebAuthnDevice {
	device := WebAuthnDevice{
		ID:              WebAuthnDeviceID(p.ID),
		Name:            p.Name,
		RPID:            p.RPID,
		AAGUID:          formatAAGUID(p.Authenticator.AAGUID),
		AttestationType: p.AttestationType,
		SignCount:       p.Authenticator.SignCount,
		BackupEligible:  p.Flags.BackupEligible,
		BackupState:     p.Flags.BackupState,
		CloneWarning:    p.Authenticator.CloneWarning,
	}

	if !p.LastUsed.IsZero() {
		lastUsed := p.LastUsed

		device.LastUsed = &lastUsed
	}

	for _, transport := range p.Transport {
		device.Transports = append(device.Transports, string(transport))
	}

	return device
}

// WebAuthnDeviceID encodes a credential ID as the unpadded base64url device ID used by device management.
func WebAuthnDeviceID(credentialID []byte) string {
	return base64.RawURLEncoding.EncodeToString(credentialID)
}

// ParseWebAuthnDeviceID decodes a device ID into its credential ID. Padding is accepted.
func ParseWebAuthnDeviceID(deviceID string) ([]byte, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(deviceID), "=")
	if trimmed == "" {
		return nil, ErrInvalidWebAuthnDeviceID
	}

	credentialID, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, ErrInvalidWebAuthnDeviceID
	}

	return credentialID, nil
}

// formatAAGUID renders an AAGUID in UUID notation. A missing or all-zero AAGUID, which attestation "none" reports,
// yields an empty string.
func formatAAGUID(aaguid []byte) string {
	if len(aaguid) != aaguidLength || bytes.Equal(aaguid, make([]byte, aaguidLength)) {
		return ""
	}

	return fmt.Sprintf("%x-%x-%x-%x-%x", aaguid[0:4], aaguid[4:6], aaguid[6:8], aaguid[8:10], aaguid[10:16])
}
