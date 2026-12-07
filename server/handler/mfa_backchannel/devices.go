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

package mfa_backchannel

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"

	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/gin-gonic/gin"
)

// errWebAuthnDeviceNotFound is returned when the identity has no credential with the requested device ID.
var errWebAuthnDeviceNotFound = errors.New("device not found")

// webAuthnDeviceRequest selects an identity, its backend and the devices to manage. The subject travels in the JSON
// body, so it stays out of URLs and access logs.
type webAuthnDeviceRequest struct {
	backendRequest
	Username string `json:"username"`
	DeviceID string `json:"device_id"`
	All      bool   `json:"all"`
}

func (r webAuthnDeviceRequest) getBackend() string           { return r.Backend }
func (r webAuthnDeviceRequest) getBackendName() string       { return r.BackendName }
func (r webAuthnDeviceRequest) getUsername() string          { return r.Username }
func (r webAuthnDeviceRequest) getExternalSessionID() string { return r.ExternalSessionID }

// webAuthnCredentialStore is the part of a backend manager that device management uses.
type webAuthnCredentialStore interface {
	GetWebAuthnCredentials(auth *core.AuthState) ([]mfa.PersistentCredential, error)
	DeleteWebAuthnCredential(auth *core.AuthState, credential *mfa.PersistentCredential) error
}

// webAuthnCacheInvalidator drops cached WebAuthn state of the identity after its credentials changed.
type webAuthnCacheInvalidator interface {
	InvalidateWebAuthnUser() error
}

// webAuthnDevices manages the registered devices of one admitted identity in its selected backend. A device is one
// credential ID; a backend may store several versions of it.
type webAuthnDevices struct {
	store webAuthnCredentialStore
	cache webAuthnCacheInvalidator
	auth  *core.AuthState
}

// newWebAuthnDevices binds device management to the backend manager and state of an admitted identity.
func newWebAuthnDevices(mgr core.BackendManager, authState *core.AuthState) webAuthnDevices {
	return webAuthnDevices{store: mgr, cache: authState, auth: authState}
}

// list describes every registered device once.
func (d webAuthnDevices) list() ([]mfa.WebAuthnDevice, error) {
	credentials, err := d.store.GetWebAuthnCredentials(d.auth)
	if err != nil {
		return nil, err
	}

	devices := make([]mfa.WebAuthnDevice, 0, len(credentials))
	seen := make(map[string]struct{}, len(credentials))

	for index := range credentials {
		if _, ok := seen[string(credentials[index].ID)]; ok {
			continue
		}

		seen[string(credentials[index].ID)] = struct{}{}
		devices = append(devices, credentials[index].Device())
	}

	return devices, nil
}

// delete removes the devices a request selected and returns how many were removed. Whenever a stored credential was
// removed, even of a device a later backend error left in place, the cached WebAuthn user is invalidated, so the
// removed credentials stop working at once.
func (d webAuthnDevices) delete(request webAuthnDeviceRequest) (int, error) {
	match := func([]byte) bool { return true }

	if !request.All {
		credentialID, err := mfa.ParseWebAuthnDeviceID(request.DeviceID)
		if err != nil {
			return 0, err
		}

		match = func(id []byte) bool { return bytes.Equal(id, credentialID) }
	}

	deleted, changed, err := d.deleteMatching(match)
	if changed {
		if cacheErr := d.cache.InvalidateWebAuthnUser(); cacheErr != nil {
			err = errors.Join(err, fmt.Errorf("%s: %w", mfaBackchannelCacheInvalidationFailed, cacheErr))
		}
	}

	if err == nil && deleted == 0 && !request.All {
		return 0, errWebAuthnDeviceNotFound
	}

	return deleted, err
}

// deleteMatching removes every stored credential whose ID matches. It returns the number of devices removed and
// whether any stored credential was deleted. It stops at the first backend error; the device being removed then is
// not counted, although earlier versions of it may be gone.
func (d webAuthnDevices) deleteMatching(match func([]byte) bool) (int, bool, error) {
	credentials, err := d.store.GetWebAuthnCredentials(d.auth)
	if err != nil {
		return 0, false, err
	}

	removed := make(map[string]struct{}, len(credentials))
	changed := false

	for index := range credentials {
		if !match(credentials[index].ID) {
			continue
		}

		if err = d.store.DeleteWebAuthnCredential(d.auth, &credentials[index]); err != nil {
			delete(removed, string(credentials[index].ID))

			return len(removed), changed, err
		}

		removed[string(credentials[index].ID)] = struct{}{}
		changed = true
	}

	return len(removed), changed, nil
}

// ListWebAuthnDevices lists the registered WebAuthn devices of one identity.
func (h *Handler) ListWebAuthnDevices(ctx *gin.Context) {
	_, mgr, authState, ok := bindMFARequest(h, ctx, validateWebAuthnDeviceList)
	if !ok {
		return
	}

	writeWebAuthnDeviceList(ctx, newWebAuthnDevices(mgr, authState), authState.GetUsername())
}

// DeleteWebAuthnDevices deletes one registered WebAuthn device of an identity, or all of them.
func (h *Handler) DeleteWebAuthnDevices(ctx *gin.Context) {
	payload, mgr, authState, ok := bindMFARequest(h, ctx, validateWebAuthnDeviceDeletion)
	if !ok {
		return
	}

	writeWebAuthnDeviceDeletion(ctx, newWebAuthnDevices(mgr, authState), payload)
}

// writeWebAuthnDeviceList answers with the devices of username.
func writeWebAuthnDeviceList(ctx *gin.Context, devices webAuthnDevices, username string) {
	listed, err := devices.list()
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{mfaBackchannelResponseKeyError: err.Error()})

		return
	}

	ctx.JSON(http.StatusOK, gin.H{
		mfaBackchannelResponseKeyUsername: username,
		mfaBackchannelResponseKeyDevices:  listed,
	})
}

// writeWebAuthnDeviceDeletion deletes the selected devices and maps the outcome to a status code.
func writeWebAuthnDeviceDeletion(ctx *gin.Context, devices webAuthnDevices, request webAuthnDeviceRequest) {
	deleted, err := devices.delete(request)

	switch {
	case errors.Is(err, mfa.ErrInvalidWebAuthnDeviceID):
		ctx.JSON(http.StatusBadRequest, gin.H{mfaBackchannelResponseKeyError: err.Error()})
	case errors.Is(err, errWebAuthnDeviceNotFound):
		ctx.JSON(http.StatusNotFound, gin.H{mfaBackchannelResponseKeyError: err.Error()})
	case err != nil:
		ctx.JSON(http.StatusInternalServerError, gin.H{
			mfaBackchannelResponseKeyError:   err.Error(),
			mfaBackchannelResponseKeyDeleted: deleted,
		})
	default:
		ctx.JSON(http.StatusOK, gin.H{
			mfaBackchannelResponseKeyStatus:  mfaBackchannelStatusOK,
			mfaBackchannelResponseKeyDeleted: deleted,
		})
	}
}

// validateWebAuthnDeviceList requires a username and refuses a device selection, which only deletion takes.
func validateWebAuthnDeviceList(request webAuthnDeviceRequest) string {
	if request.Username == "" {
		return mfaBackchannelUsernameRequired
	}

	if request.DeviceID != "" || request.All {
		return mfaBackchannelDeviceSelectionUnexpected
	}

	return ""
}

// validateWebAuthnDeviceDeletion requires a username and exactly one device selection, so that a missing device ID
// never widens into deleting every device.
func validateWebAuthnDeviceDeletion(request webAuthnDeviceRequest) string {
	if request.Username == "" {
		return mfaBackchannelUsernameRequired
	}

	if (request.DeviceID != "") == request.All {
		return mfaBackchannelDeviceSelectionRequired
	}

	return ""
}
