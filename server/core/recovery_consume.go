// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"context"
	"fmt"
	"slices"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
)

// ConsumeRecoveryCode uses backend-owned atomic consumption or, for backends without it such as Lua, a fresh lookup
// under a Redis guard that keeps a concurrently used code single-use.
func ConsumeRecoveryCode(auth *AuthState, manager BackendManager, code string) (valid bool, remaining int, err error) {
	defer func() {
		if valid && err == nil {
			auth.PurgeCacheFor(auth.GetAccount())
		}
	}()

	if consumer, ok := manager.(TOTPRecoveryCodeConsumer); ok {
		return consumer.ConsumeTOTPRecoveryCode(auth, code)
	}

	return consumeGuardedRecoveryCode(auth, manager, code)
}

// consumeGuardedRecoveryCode runs the read-modify-write of a legacy backend under the identity's consume guard, so a
// code used concurrently on any instance is accepted once.
func consumeGuardedRecoveryCode(auth *AuthState, manager BackendManager, code string) (valid bool, remaining int, err error) {
	guard := newRecoveryConsumeGuard(auth)
	if guard == nil {
		return consumeFreshRecoveryCode(auth, manager, code, nil)
	}

	ctx := auth.Ctx()
	if err = guard.acquire(ctx); err != nil {
		return false, 0, err
	}

	defer func() {
		if releaseErr := guard.release(context.WithoutCancel(ctx)); releaseErr != nil {
			level.Warn(auth.Logger()).Log(definitions.LogKeyMsg, "Releasing the recovery-code consume guard failed",
				definitions.LogKeyError, releaseErr)
		}
	}()

	return consumeFreshRecoveryCode(auth, manager, code, func() error { return guard.renew(ctx) })
}

// consumeFreshRecoveryCode bypasses passdb caches for legacy replacement-only backends. A non-nil fence runs after the
// code was found and before the remaining codes are written; its error stops the write-back.
func consumeFreshRecoveryCode(auth *AuthState, manager BackendManager, code string, fence func() error) (bool, int, error) {
	result, err := manager.PassDB(auth)
	if err != nil {
		return false, 0, err
	}

	if result == nil || !result.UserFound {
		return false, 0, nil
	}

	if id := auth.GetUniqueUserID(); id != "" {
		values := result.Attributes[result.UniqueUserIDField]
		if len(values) != 1 || values[0] != id {
			return false, 0, fmt.Errorf("recovery consume: backend identity changed")
		}
	}

	codes := make([]string, 0, len(result.Attributes[result.TOTPRecoveryField]))
	for _, value := range result.Attributes[result.TOTPRecoveryField] {
		if candidate, ok := value.(string); ok {
			codes = append(codes, candidate)
		}
	}

	if !slices.Contains(codes, code) {
		return false, len(codes), nil
	}

	if fence != nil {
		if err = fence(); err != nil {
			return false, 0, err
		}
	}

	remaining := slices.DeleteFunc(slices.Clone(codes), func(candidate string) bool { return candidate == code })
	if len(remaining) == 0 {
		err = manager.DeleteTOTPRecoveryCodes(auth)
	} else {
		err = manager.AddTOTPRecoveryCodes(auth, mfa.NewTOTPRecovery(remaining))
	}

	return err == nil, len(remaining), err
}
