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

package config

import (
	"maps"
	"slices"
	"testing"
	"time"
)

// managedListSettings returns file settings whose managed lists are switched on with the given bounds.
func managedListSettings(managed ManagedListsConfig) *FileSettings {
	managed.Enabled = true

	return &FileSettings{
		Storage: &StorageSection{Etcd: EtcdSection{Endpoints: []string{"etcd-0:2379"}}},
		Auth:    &AuthSection{Controls: AuthControlsSection{ManagedLists: &managed}},
	}
}

// TestManagedListSettingsValidation pins what the switch and the bounds of managed lists refuse.
func TestManagedListSettingsValidation(t *testing.T) {
	tests := map[string]struct {
		change  func(*FileSettings)
		managed ManagedListsConfig
		want    string
	}{
		"valid":             {},
		"valid bound":       {managed: ManagedListsConfig{MaxElements: 20000, DeletionGracePeriod: time.Hour}},
		"bound too large":   {managed: ManagedListsConfig{MaxElements: 20001}, want: "max_elements' must be between 1 and 20000"},
		"negative bound":    {managed: ManagedListsConfig{MaxElements: -1}, want: "max_elements' must be between 1 and 20000"},
		"short grace":       {managed: ManagedListsConfig{DeletionGracePeriod: time.Minute}, want: "deletion_grace_period' must be at least"},
		"without the store": {change: func(f *FileSettings) { f.Storage = nil }, want: "needs the managed resource store"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			settings := managedListSettings(test.managed)
			if test.change != nil {
				test.change(settings)
			}

			assertValidationOutcome(t, settings.validateManagedLists(), test.want)
		})
	}

	assertValidationOutcome(t, (&FileSettings{}).validateManagedLists(), "")
}

// TestManagedListDefaults pins the bounds of managed lists that the file leaves out.
func TestManagedListDefaults(t *testing.T) {
	var managed ManagedListsConfig

	if managed.GetMaxElements() != 10000 || managed.GetDeletionGracePeriod() != 15*time.Minute {
		t.Fatalf("defaults = %d, %s", managed.GetMaxElements(), managed.GetDeletionGracePeriod())
	}

	if got := managedListSettings(ManagedListsConfig{MaxElements: 7}).GetManagedLists().GetMaxElements(); got != 7 {
		t.Fatalf("configured bound = %d", got)
	}
}

// TestManagedListReferencesInAuthControls pins where the auth controls take a managed list reference: the
// brute-force IP allowlist and account allowlists and the static relay domains take one whose name a list can
// have, the RBL and relay domain allowlists take none.
func TestManagedListReferencesInAuthControls(t *testing.T) {
	tests := map[string]struct {
		value   any
		wantErr bool
	}{
		"brute-force IP allowlist": {value: BruteForceControlSection{
			Buckets: []BruteForceRule{}, IPAllowlist: []string{"10.0.0.0/8", "@list.office_networks"},
		}},
		"brute-force IP allowlist with a bad name": {value: BruteForceControlSection{
			Buckets: []BruteForceRule{}, IPAllowlist: []string{"@list.Office"},
		}, wantErr: true},
		"static relay domains": {value: RelayDomainsControl{Static: []string{"example.test", "@list.hosted_domains"}}},
		"static relay domains with a bad name": {value: RelayDomainsControl{
			Static: []string{"@list.hosted__domains"},
		}, wantErr: true},
		"RBL IP allowlist with a network": {value: RBLControlSection{Lists: []RBL{}, IPAllowlist: []string{"10.0.0.0/8"}}},
		"RBL IP allowlist": {value: RBLControlSection{
			Lists: []RBL{}, IPAllowlist: []string{"@list.office_networks"},
		}, wantErr: true},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			assertConfigValidation(t, test.value, test.wantErr)
		})
	}

	allowlist := SoftWhitelist{"monitoring": {"192.0.2.0/24", "@list.monitoring_networks"}}
	assertValidationOutcome(t, allowlist.validate("auth.controls.brute_force.allowlist", true), "")
	assertValidationOutcome(t, allowlist.validate("auth.controls.rbl.allowlist", false), "must be a valid CIDR network")
	assertValidationOutcome(t, SoftWhitelist{"monitoring": {"@list.bad-name"}}.validate("auth.controls.brute_force.allowlist", true),
		"must be a valid CIDR network or a managed list reference")
}

// TestManagedListReferencesNeedManagedLists pins that an auth control referencing a managed list needs managed
// lists on.
func TestManagedListReferencesNeedManagedLists(t *testing.T) {
	references := map[string]func(*FileSettings){
		"brute-force IP allowlist": func(f *FileSettings) {
			f.Auth.Controls.BruteForce = &BruteForceControlSection{IPAllowlist: []string{"@list.office_networks"}}
		},
		"brute-force account allowlist": func(f *FileSettings) {
			f.Auth.Controls.BruteForce = &BruteForceControlSection{Allowlist: SoftWhitelist{"monitoring": {"@list.office_networks"}}}
		},
		"static relay domains": func(f *FileSettings) {
			f.Auth.Controls.RelayDomains = &RelayDomainsControl{Static: []string{"@list.hosted_domains"}}
		},
	}

	for name, reference := range references {
		t.Run(name, func(t *testing.T) {
			off := &FileSettings{Auth: &AuthSection{}}
			reference(off)
			assertValidationOutcome(t, off.validateManagedListReferences(), "references a managed list, but auth.controls.managed_lists is off")

			on := managedListSettings(ManagedListsConfig{})
			reference(on)
			assertValidationOutcome(t, on.validateManagedListReferences(), "")
		})
	}
}

// TestManagedListReferencesAreReportedByPath pins that the references of the auth controls are named by the
// path of their entries.
func TestManagedListReferencesAreReportedByPath(t *testing.T) {
	settings := managedListSettings(ManagedListsConfig{})
	settings.Auth.Controls.BruteForce = &BruteForceControlSection{
		IPAllowlist: []string{"10.0.0.0/8", "@list.office_networks"},
		Allowlist: SoftWhitelist{
			"monitoring": {"@list.monitoring_networks"}, "backup": {"@list.office_networks", "@list.monitoring_networks"},
		},
	}
	settings.Auth.Controls.RelayDomains = &RelayDomainsControl{Static: []string{"example.test"}}

	want := map[string][]string{
		"auth.controls.brute_force.ip_allowlist": {"office_networks"},
		"auth.controls.brute_force.allowlist":    {"monitoring_networks", "office_networks"},
	}
	if got := settings.ManagedListReferences(); !maps.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("ManagedListReferences() = %v, want %v", got, want)
	}
}
