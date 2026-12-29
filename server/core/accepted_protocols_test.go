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

package core

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	acceptedTestMail  = "jmap"
	acceptedTestGroup = "groupware"
	acceptedTestDAV   = "caldav"
	acceptedTestUser  = "jane"
)

// protocolFakeLogin knows who each protocol finds and which password check is asked for.
type protocolFakeLogin struct {
	found    map[string]*AuthOutcome
	decision AuthDecision
	checked  []string
	probes   []secret.Value
	mu       sync.Mutex
}

// authenticate answers for the account that the protocol finds.
func (l *protocolFakeLogin) authenticate(_ context.Context, input AuthInput) (*AuthOutcome, error) {
	l.checked = append(l.checked, input.Context.Protocol)

	outcome := AuthOutcome{}
	if identity := l.found[input.Context.Protocol]; identity != nil {
		outcome = *identity
	}

	outcome.Decision = l.decision

	return &outcome, nil
}

// LookupIdentity refuses to see the password as a credential.
func (l *protocolFakeLogin) LookupIdentity(_ context.Context, input AuthInput) (*AuthOutcome, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if !input.Credentials.Password.IsZero() || len(input.FurtherProtocols) > 0 || !input.ownSearch {
		return nil, errors.New("the lookup got the password or further protocols, or may use the password cache")
	}

	l.probes = append(l.probes, input.appPasswordProbe)

	if identity := l.found[input.Context.Protocol]; identity != nil {
		return identity, nil
	}

	return &AuthOutcome{Decision: AuthDecisionFail}, nil
}

// person is a found account.
func person(account string, id string) *AuthOutcome {
	return &AuthOutcome{Decision: AuthDecisionOK, Account: account, UniqueUserID: id}
}

// protocolTestInput names three protocols, one of them twice.
func protocolTestInput(password secret.Value) AuthInput {
	return AuthInput{
		Credentials:      Credentials{Username: acceptedTestUser, Password: password},
		Context:          AuthContext{Protocol: acceptedTestMail},
		FurtherProtocols: []string{acceptedTestGroup, acceptedTestMail, acceptedTestDAV},
	}
}

// TestPasswordForSeveralProtocols checks the choice of the deciding protocol and the list in the answer.
func TestPasswordForSeveralProtocols(t *testing.T) {
	jane := person(acceptedTestUser, "id-1")

	for name, test := range map[string]struct {
		found    map[string]*AuthOutcome
		decision AuthDecision
		want     AuthDecision
		checked  []string
		accepted []string
	}{
		"good for all": {
			found:    map[string]*AuthOutcome{acceptedTestMail: jane, acceptedTestGroup: jane, acceptedTestDAV: jane},
			decision: AuthDecisionOK, want: AuthDecisionOK, checked: []string{acceptedTestMail},
			accepted: []string{acceptedTestMail, acceptedTestGroup, acceptedTestDAV},
		},
		"nobody under the first": {
			found:    map[string]*AuthOutcome{acceptedTestGroup: jane, acceptedTestDAV: jane},
			decision: AuthDecisionOK, want: AuthDecisionOK, checked: []string{acceptedTestGroup},
			accepted: []string{acceptedTestGroup, acceptedTestDAV},
		},
		"another person under a further one": {
			found:    map[string]*AuthOutcome{acceptedTestMail: jane, acceptedTestGroup: person(acceptedTestUser, "id-2"), acceptedTestDAV: person("john", "id-1")},
			decision: AuthDecisionOK, want: AuthDecisionOK, checked: []string{acceptedTestMail}, accepted: []string{acceptedTestMail},
		},
		"no stable identifier": {
			found:    map[string]*AuthOutcome{acceptedTestMail: person(acceptedTestUser, ""), acceptedTestGroup: person(acceptedTestUser, "")},
			decision: AuthDecisionOK, want: AuthDecisionOK, checked: []string{acceptedTestMail}, accepted: []string{acceptedTestMail},
		},
		"wrong password": {
			found:    map[string]*AuthOutcome{acceptedTestMail: jane, acceptedTestGroup: jane},
			decision: AuthDecisionFail, want: AuthDecisionFail, checked: []string{acceptedTestMail},
		},
		"unknown everywhere": {
			decision: AuthDecisionFail, want: AuthDecisionFail, checked: []string{acceptedTestMail},
		},
		"outage of a further one": {
			found:    map[string]*AuthOutcome{acceptedTestMail: jane, acceptedTestDAV: {Decision: AuthDecisionTempFail}},
			decision: AuthDecisionOK, want: AuthDecisionTempFail,
		},
	} {
		t.Run(name, func(t *testing.T) {
			login := &protocolFakeLogin{found: test.found, decision: test.decision}

			outcome, err := authenticateForProtocols(t.Context(), login, protocolTestInput(secret.New("main password")))
			if err != nil {
				t.Fatal(err)
			}

			if outcome.Decision != test.want || !slices.Equal(outcome.AcceptedProtocols, test.accepted) {
				t.Fatalf("answer = %v for %v, want %v for %v", outcome.Decision, outcome.AcceptedProtocols, test.want, test.accepted)
			}

			if !slices.Equal(login.checked, test.checked) {
				t.Fatalf("password checks = %v, want %v", login.checked, test.checked)
			}

			if slices.ContainsFunc(login.probes, func(probe secret.Value) bool { return !probe.IsZero() }) {
				t.Fatal("a lookup got the main password")
			}
		})
	}
}

// TestAppPasswordForSeveralProtocolsIsProbed hands an app password to the lookups, which have to find its area.
func TestAppPasswordForSeveralProtocolsIsProbed(t *testing.T) {
	password, _, _ := newTestAppPassword(t, apppassword.Draft{})
	login := &protocolFakeLogin{decision: AuthDecisionFail}

	if _, err := authenticateForProtocols(t.Context(), login, protocolTestInput(password)); err != nil {
		t.Fatal(err)
	}

	if len(login.probes) != 3 || slices.ContainsFunc(login.probes, func(probe secret.Value) bool { return !apppassword.HasForm(probe) }) {
		t.Fatalf("%d lookups, want three that know the app password", len(login.probes))
	}
}

// TestFurtherProtocolsAreBounded refuses empty names and too many of them.
func TestFurtherProtocolsAreBounded(t *testing.T) {
	for name, further := range map[string][]string{
		"empty name": {" "},
		"too many":   slices.Repeat([]string{acceptedTestDAV}, maxFurtherProtocols+1),
	} {
		t.Run(name, func(t *testing.T) {
			input := protocolTestInput(secret.New("main password"))
			input.FurtherProtocols = further

			var invalid *AuthInputError
			if _, err := authenticateForProtocols(t.Context(), &protocolFakeLogin{}, input); !errors.As(err, &invalid) {
				t.Fatalf("error = %v, want an input error", err)
			}
		})
	}
}

// probe runs one identity lookup that asks for the use of an app password.
func (w *appPasswordWorld) probe(t *testing.T, password secret.Value, protocol string) *authnCandidateExecution {
	t.Helper()

	auth, ctx := w.request(t, appPasswordTestLogin, "", "", "198.51.100.7")
	auth.Request.Password = secret.Value{}
	auth.Request.NoAuth = true
	auth.Request.Protocol = config.NewProtocol(protocol)
	auth.Runtime.appPassword.probe = password
	auth.deps.BackendAuthenticationCache = w.cache
	auth.deps.PluginBackendFactory = w.backend

	execution := &authnCandidateExecution{auth: auth, ginCtx: ctx, operation: policy.OperationLookupIdentity}
	if _, err := execution.prepareBuiltinBackendProvider(); err != nil {
		t.Fatal(err)
	}

	return execution
}

// TestAppPasswordProbe finds an account only for a protocol in an area of the app password.
func TestAppPasswordProbe(t *testing.T) {
	valid, _, record := newTestAppPassword(t, apppassword.Draft{})
	unknown, _, _ := newTestAppPassword(t, apppassword.Draft{})

	for name, test := range map[string]struct {
		listErr  error
		protocol string
		password secret.Value
		want     definitions.AuthResult
		found    bool
	}{
		"in its area":      {password: valid, protocol: definitions.ProtoIMAP, want: definitions.AuthResultOK, found: true},
		"outside its area": {password: valid, protocol: acceptedTestDAV, want: definitions.AuthResultFail},
		"unknown":          {password: unknown, protocol: definitions.ProtoIMAP, want: definitions.AuthResultFail},
		"outage":           {password: valid, protocol: definitions.ProtoIMAP, listErr: errAppPasswordTestOutage, want: definitions.AuthResultTempFail},
	} {
		t.Run(name, func(t *testing.T) {
			world := newAppPasswordWorld(t, "plugin(host.fake)")
			world.fake = appPasswordFakeStore{&appPasswordFakeBackend{records: []string{record}, listErr: test.listErr}}

			execution := world.probe(t, test.password, test.protocol)
			if execution.authResult != test.want || execution.backendResult != nil && execution.backendResult.UserFound != test.found {
				t.Fatalf("result = %v, want %v, found %v", execution.authResult, test.want, test.found)
			}

			if world.cache.InvalidateIdentities(appPasswordTestLogin) != 0 {
				t.Fatal("the answer went into the cache")
			}
		})
	}
}

// TestAppPasswordProbeStopsAtTheFirstAccount asks no backend that a login with the password would not reach.
func TestAppPasswordProbeStopsAtTheFirstAccount(t *testing.T) {
	password, _, record := newTestAppPassword(t, apppassword.Draft{})
	world := newAppPasswordWorld(t, "plugin(host.first)", "plugin(host.second)")
	world.fakes = map[string]BackendManager{
		"host.first":  appPasswordFakeStore{&appPasswordFakeBackend{}},
		"host.second": appPasswordFakeStore{&appPasswordFakeBackend{records: []string{record}}},
	}

	probe := world.probe(t, password, definitions.ProtoIMAP)
	login := world.attempt(t, password, nil)

	if probe.authResult != definitions.AuthResultFail || login.authResult != definitions.AuthResultFail {
		t.Fatalf("probe = %v, login = %v, want both to fail", probe.authResult, login.authResult)
	}
}

// TestOwnSearchSkipsThePasswordCache keeps the answer of another protocol's search out of a lookup.
func TestOwnSearchSkipsThePasswordCache(t *testing.T) {
	for _, own := range []bool{false, true} {
		world := newAppPasswordWorld(t, "cache", "test(own-search)")
		auth, ctx := world.request(t, appPasswordTestLogin, "", "", "198.51.100.7")
		auth.Request.NoAuth = true
		auth.Runtime.ownSearch = own
		auth.deps.BackendAuthenticationCache = world.cache

		execution := &authnCandidateExecution{auth: auth, ginCtx: ctx, operation: policy.OperationLookupIdentity}
		if _, err := execution.prepareBuiltinBackendProvider(); err != nil {
			t.Fatal(err)
		}

		if execution.backendPlan.hasPositivePasswordCache == own {
			t.Fatalf("own search %v: password cache %v", own, execution.backendPlan.hasPositivePasswordCache)
		}
	}
}

// TestAppPasswordProbeNeedsTheFeature looks an account up as for any password while app passwords are switched off.
func TestAppPasswordProbeNeedsTheFeature(t *testing.T) {
	password, _, _ := newTestAppPassword(t, apppassword.Draft{})
	world := newAppPasswordWorld(t, "plugin(host.first)")
	world.cfg.Server.AppPasswords.Enabled = false
	world.fake = appPasswordFakeStore{&appPasswordFakeBackend{}}

	if probe := world.probe(t, password, definitions.ProtoIMAP); probe.authResult != definitions.AuthResultOK {
		t.Fatalf("probe = %v, want the account", probe.authResult)
	}
}
