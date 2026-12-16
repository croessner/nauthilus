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

//go:build managed_store_etcd

package etcdstore

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/managedstore/storetest"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"
	"google.golang.org/grpc/metadata"
)

// The secured etcd that scripts/check-managed-store-etcd.sh starts beside the plain one: TLS with a certificate of
// a throwaway CA, password authentication with a root user, and authentication tokens that expire quickly.
const (
	securedEndpointsVariable    = "NAUTHILUS_TEST_ETCD_SECURED_ENDPOINTS"
	securedCAFileVariable       = "NAUTHILUS_TEST_ETCD_SECURED_CA_FILE"
	securedRootPasswordVariable = "NAUTHILUS_TEST_ETCD_SECURED_ROOT_PASSWORD_FILE"
	securedTokenTTLVariable     = "NAUTHILUS_TEST_ETCD_SECURED_TOKEN_TTL"
)

// securedEtcd reaches the secured etcd as its root user, which creates the users and roles of the tests and
// compacts, as an operator would.
type securedEtcd struct {
	root      *clientv3.Client
	tls       *tls.Config
	endpoints []string
	tokenTTL  time.Duration
}

// openSecuredEtcd connects to the secured etcd as root, trusting only the CA of the script.
func openSecuredEtcd(t *testing.T) *securedEtcd {
	t.Helper()

	authority, err := os.ReadFile(requiredVariable(t, securedCAFileVariable))
	if err != nil {
		t.Fatalf("read the CA of the secured etcd: %v", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(authority) {
		t.Fatal("the CA file of the secured etcd holds no certificate")
	}

	password, err := os.ReadFile(requiredVariable(t, securedRootPasswordVariable))
	if err != nil {
		t.Fatalf("read the root password of the secured etcd: %v", err)
	}

	tokenTTL, err := time.ParseDuration(requiredVariable(t, securedTokenTTLVariable))
	if err != nil || tokenTTL <= 0 {
		t.Fatalf("%s is no positive duration: %v", securedTokenTTLVariable, err)
	}

	secured := &securedEtcd{
		tls:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		endpoints: strings.Split(requiredVariable(t, securedEndpointsVariable), ","),
		tokenTTL:  tokenTTL,
	}

	secured.root, err = clientv3.New(clientv3.Config{
		Endpoints: secured.endpoints, TLS: secured.tls, Username: "root",
		Password: strings.TrimSpace(string(password)), DialTimeout: 5 * time.Second, Logger: zap.NewNop(),
	})
	if err != nil {
		t.Fatalf("connect to the secured etcd as root: %v", err)
	}

	t.Cleanup(func() { _ = secured.root.Close() })

	return secured
}

// securedUser is an etcd user with a role of its own below a root of its own.
type securedUser struct {
	name     string
	password string
	root     string
}

// addUser creates a user whose role may read and write exactly the given segments below a new root, as the
// documentation of the store asks an operator to grant.
func (s *securedEtcd) addUser(t *testing.T, segments ...string) securedUser {
	t.Helper()

	ctx := t.Context()
	suffix := randomHex(t)
	user := securedUser{name: "nauthilus-" + suffix, password: randomHex(t), root: "/nauthilus-secured/" + suffix + "/"}

	if _, err := s.root.RoleAdd(ctx, user.name); err != nil {
		t.Fatalf("RoleAdd() error = %v", err)
	}

	for _, segment := range segments {
		prefix := user.root + segment
		if _, err := s.root.RoleGrantPermission(ctx, user.name, prefix, clientv3.GetPrefixRangeEnd(prefix),
			clientv3.PermissionType(clientv3.PermReadWrite)); err != nil {
			t.Fatalf("RoleGrantPermission(%s) error = %v", prefix, err)
		}
	}

	if _, err := s.root.UserAdd(ctx, user.name, user.password); err != nil {
		t.Fatalf("UserAdd() error = %v", err)
	}

	if _, err := s.root.UserGrantRole(ctx, user.name, user.name); err != nil {
		t.Fatalf("UserGrantRole() error = %v", err)
	}

	return user
}

// open opens a repository below the root of a user, authenticating with a password.
func (s *securedEtcd) open(user securedUser, password string, progress time.Duration) (*Repository, error) {
	return Open(Config{
		TLS: s.tls, Root: user.root, Username: user.name, Password: password, Endpoints: s.endpoints,
		ProgressInterval: progress,
	})
}

// openAs opens a repository as a user and closes it with the test.
func (s *securedEtcd) openAs(t *testing.T, user securedUser, progress time.Duration) *Repository {
	t.Helper()

	repository, err := s.open(user, user.password, progress)
	if err != nil {
		t.Fatalf("Open() as %s error = %v", user.name, err)
	}

	t.Cleanup(func() { _ = repository.Close() })

	return repository
}

// tokenProbe holds a token that a user got by hand and that nothing renews, to show when the server drops an
// unused token. The client that holds it has no credentials, so it never authenticates again on its own.
type tokenProbe struct {
	client *clientv3.Client
	token  string
	key    string
}

// probeToken authenticates as a user and returns the probe of the token, after checking that the token works.
func (s *securedEtcd) probeToken(t *testing.T, user securedUser) *tokenProbe {
	t.Helper()

	client, err := clientv3.New(clientv3.Config{
		Endpoints: s.endpoints, TLS: s.tls, DialTimeout: 5 * time.Second, Logger: zap.NewNop(),
	})
	if err != nil {
		t.Fatalf("connect the token probe: %v", err)
	}

	t.Cleanup(func() { _ = client.Close() })

	response, err := client.Authenticate(t.Context(), user.name, user.password)
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}

	probe := &tokenProbe{client: client, token: response.Token, key: user.root + managedstore.TenantsSegment}
	if err = probe.read(t); err != nil {
		t.Fatalf("a read with a fresh token failed: %v", err)
	}

	return probe
}

// read reads with the probed token alone.
func (p *tokenProbe) read(t *testing.T) error {
	t.Helper()

	ctx := metadata.AppendToOutgoingContext(t.Context(), rpctypes.TokenFieldNameGRPC, p.token)
	_, err := p.client.Get(ctx, p.key, clientv3.WithCountOnly())

	return err
}

// documentedSegments are the prefixes below a root that the documentation tells an operator to grant.
var documentedSegments = []string{managedstore.TenantsSegment, managedstore.HistorySegment}

// TestSecuredRepositoryKeepsTheContract runs the repository contract over TLS as a user whose role holds only
// the documented prefixes. Writes outside the repository and compaction go through root.
func TestSecuredRepositoryKeepsTheContract(t *testing.T) {
	secured := openSecuredEtcd(t)

	storetest.RunContract(t, func(t *testing.T) storetest.Store {
		user := secured.addUser(t, documentedSegments...)
		repository := secured.openAs(t, user, 0)

		return storetest.Store{
			Repository: repository,
			PutOutOfBand: func(t *testing.T, location string, value []byte) {
				t.Helper()

				if _, err := secured.root.Put(t.Context(), user.root+location, string(value)); err != nil {
					t.Fatalf("out-of-band put error = %v", err)
				}
			},
			Compact: func(t *testing.T) {
				t.Helper()

				compactWith(t, secured.root, user.root)
			},
		}
	})
}

// TestSecuredFollowingOutlivesTheToken verifies what no unit test can: a synchronizer that authenticated with a
// password keeps following an idle store for longer than the server keeps an unused token, without a failure
// or a second full read, and its repository still reads and writes afterwards. A token taken by hand at the
// start shows that the server dropped tokens unused for that long.
func TestSecuredFollowingOutlivesTheToken(t *testing.T) {
	secured := openSecuredEtcd(t)
	user := secured.addUser(t, documentedSegments...)
	probe := secured.probeToken(t, user)
	repository := secured.openAs(t, user, 200*time.Millisecond)
	ctx, synchronizer := followRepository(t, repository, time.Minute, managedstore.SynchronizerOptions{})

	time.Sleep(3 * secured.tokenTTL)

	if err := probe.read(t); !errors.Is(err, rpctypes.ErrInvalidAuthToken) {
		t.Fatalf("a read with the token unused for %s = %v, want ErrInvalidAuthToken", 3*secured.tokenTTL, err)
	}

	if _, err := repository.List(ctx); err != nil {
		t.Fatalf("List() after the token expired error = %v", err)
	}

	created, err := repository.Create(ctx, storetest.Key("one"), storetest.Item("x"), managedstore.WithHistory([]byte("{}")))
	if err != nil {
		t.Fatalf("Create() after the token expired error = %v", err)
	}

	waitApplied(ctx, t, synchronizer, created.Revision)

	if status := synchronizer.Status(); status.Failures != 0 || status.FullReads != 1 {
		t.Fatalf("status after the token expired = %+v, want no failure and one full read", status)
	}
}

// TestSecuredOpenRefusesAWrongPassword verifies that a refused password is a setting, not an outage: Open fails
// with the refusal of etcd and not with managedstore.ErrUnavailable, which a starting instance would wait out.
func TestSecuredOpenRefusesAWrongPassword(t *testing.T) {
	secured := openSecuredEtcd(t)
	user := secured.addUser(t, documentedSegments...)

	repository, err := secured.open(user, user.password+"-wrong", 0)
	if err == nil {
		_ = repository.Close()

		t.Fatal("Open() with a wrong password succeeded")
	}

	if strings.Contains(err.Error(), user.password) {
		t.Fatal("the error of Open() repeats the password")
	}

	if !errors.Is(err, rpctypes.ErrAuthFailed) || errors.Is(err, managedstore.ErrUnavailable) {
		t.Fatalf("Open() with a wrong password = %v, want ErrAuthFailed and not ErrUnavailable", err)
	}
}

// TestSecuredRoleWithoutHistory verifies the documented effect of a role that lacks the history prefix: records
// are still read and followed, while a write that records history is denied and reported as unavailable.
func TestSecuredRoleWithoutHistory(t *testing.T) {
	secured := openSecuredEtcd(t)
	user := secured.addUser(t, managedstore.TenantsSegment)
	repository := secured.openAs(t, user, 0)
	ctx, synchronizer := followRepository(t, repository, time.Minute, managedstore.SynchronizerOptions{})

	put, err := secured.root.Put(ctx, user.root+storetest.Key("one").Location(), string(storetest.Item("x")))
	if err != nil {
		t.Fatalf("put as root error = %v", err)
	}

	waitApplied(ctx, t, synchronizer, put.Header.GetRevision())

	if _, found := synchronizer.Index().Lookup(storetest.Key("one")); !found {
		t.Fatal("the record written by root was not followed")
	}

	if status := synchronizer.Status(); status.Failures != 0 || status.FullReads != 1 {
		t.Fatalf("status after following = %+v, want the watch to deliver: no failure and one full read", status)
	}

	listing, err := repository.List(ctx)
	if err != nil || len(listing.Records) != 1 {
		t.Fatalf("List() = %+v, %v, want the record written by root", listing, err)
	}

	_, err = repository.Create(ctx, storetest.Key("two"), storetest.Item("y"), managedstore.WithHistory([]byte("{}")))
	if !errors.Is(err, rpctypes.ErrPermissionDenied) || !errors.Is(err, managedstore.ErrUnavailable) {
		t.Fatalf("Create() with history error = %v, want a denial reported as ErrUnavailable", err)
	}
}
