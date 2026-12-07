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
	"context"
	stderrors "errors"
	"fmt"
	"maps"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/rediscli"

	"github.com/redis/go-redis/v9"
)

// TenantTokenStorages fans the administrative token operations out to the token storage of every tenant. Each
// tenant keeps its tokens under its own identity key prefix, so an account flush or a session listing must visit
// all of them to leave no tenant behind.
type TenantTokenStorages struct {
	storages []*RedisTokenStorage
	// tenants holds the tenant name of each storage at the same index.
	tenants []string
}

// NewTenantTokenStorages builds one token storage per tenant, the default tenant first.
func NewTenantTokenStorages(redisClient rediscli.Client, configured config.File) *TenantTokenStorages {
	tenants := config.AllTenantsOf(configured)
	storages := make([]*RedisTokenStorage, 0, len(tenants))
	names := make([]string, 0, len(tenants))

	for _, tenant := range tenants {
		view := tenant.View(configured)
		storages = append(storages, NewRedisTokenStorageWithConfig(redisClient, config.IdentityKeyPrefix(view), view))
		names = append(names, tenant.Name())
	}

	return &TenantTokenStorages{storages: storages, tenants: names}
}

// FlushAccountTokens revokes the tokens of account in every tenant.
func (t *TenantTokenStorages) FlushAccountTokens(ctx context.Context, account string) error {
	return t.each(func(storage *RedisTokenStorage) error { return storage.FlushAccountTokens(ctx, account) })
}

// ErrUnknownTokenTenant reports a tenant without token storage.
var ErrUnknownTokenTenant = stderrors.New("no token storage for tenant")

// FlushTenantAccountTokens revokes the tokens of account in one tenant and keeps those of the other tenants.
func (t *TenantTokenStorages) FlushTenantAccountTokens(ctx context.Context, tenant string, account string) error {
	for index, name := range t.tenants {
		if name == tenant {
			return t.storages[index].FlushAccountTokens(ctx, account)
		}
	}

	return fmt.Errorf("%w %q", ErrUnknownTokenTenant, tenant)
}

// FlushUserTokens revokes the tokens of userID in every tenant.
func (t *TenantTokenStorages) FlushUserTokens(ctx context.Context, userID string) error {
	return t.each(func(storage *RedisTokenStorage) error { return storage.FlushUserTokens(ctx, userID) })
}

// ListUserSessions merges the sessions of userID from every tenant. Management IDs are opaque per token, so they
// do not collide across tenants.
func (t *TenantTokenStorages) ListUserSessions(ctx context.Context, userID string) (map[string]*OIDCSession, error) {
	merged := make(map[string]*OIDCSession)

	for _, storage := range t.storages {
		sessions, err := storage.ListUserSessions(ctx, userID)
		if err != nil {
			return nil, err
		}

		maps.Copy(merged, sessions)
	}

	return merged, nil
}

// DeleteUserSession deletes the session in the tenant that holds it and reports redis.Nil when none does.
func (t *TenantTokenStorages) DeleteUserSession(ctx context.Context, userID string, managementID string) error {
	for _, storage := range t.storages {
		err := storage.DeleteUserSession(ctx, userID, managementID)
		if !stderrors.Is(err, redis.Nil) {
			return err
		}
	}

	return redis.Nil
}

// each runs operation on every tenant storage and joins the errors, so one failing tenant does not stop the others.
func (t *TenantTokenStorages) each(operation func(*RedisTokenStorage) error) error {
	errs := make([]error, 0, len(t.storages))

	for _, storage := range t.storages {
		errs = append(errs, operation(storage))
	}

	return stderrors.Join(errs...)
}
