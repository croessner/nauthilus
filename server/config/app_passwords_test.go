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
	"strings"
	"testing"
	"time"
)

// appPasswordTestSearches describes one LDAP pool with a mail search and the management search.
const appPasswordTestSearches = `  backends:
    order: ["ldap"]
    ldap:
      default:
        server_uri: ["ldap://127.0.0.1:389"]
        lookup_pool_size: 4
        lookup_idle_pool_size: 1
        auth_pool_size: 4
        auth_idle_pool_size: 1
      search:
        - protocol: ["imap"]
          cache_name: imap
          base_dn: dc=example,dc=test
          filter:
            user: (uid=%L{user})
            app_password: (objectClass=*)
          mapping:
            account_field: uid
            app_password_field: nauthilusAppPassword
          attribute: ["uid"]
        - protocol: ["idp"]
          cache_name: idp
          base_dn: dc=example,dc=test
          filter:
            user: (uid=%L{user})
            app_password: (objectClass=*)
          mapping:
            account_field: uid
            app_password_field: nauthilusAppPassword
            app_password_object_class: nauthilusAppPasswordAccount
          attribute: ["uid"]
`

const appPasswordTestSection = `auth:
  app_passwords:
    enabled: true
    max_per_account: 3
    max_lifetime: 24h
    areas:
      - name: mail
        label: "E-Mail"
        protocols: ["imap", "smtp"]
      - name: calendar
        protocols: ["caldav"]
`

// TestAppPasswordsAreOffByDefault checks the empty section and its nil receiver.
func TestAppPasswordsAreOffByDefault(t *testing.T) {
	section := loadFileSettingsFromContent(t, authResponseTestStorage).GetServer().GetAppPasswords()

	if section.IsEnabled() || section.GetMaxPerAccount() != 20 || section.GetMaxLifetime() != 0 ||
		(&AppPasswordsSection{MaxLifetime: time.Hour + time.Second/2}).GetMaxLifetime() != time.Hour {
		t.Fatal("unexpected defaults")
	}

	var missing *AppPasswordsSection
	if missing.IsEnabled() || missing.HasArea("mail") || missing.AllowsProtocol([]string{"mail"}, "imap") {
		t.Fatal("nil section grants something")
	}
}

// TestAppPasswordsLoadAreas maps the section and checks which protocols the areas allow.
func TestAppPasswordsLoadAreas(t *testing.T) {
	section := loadFileSettingsFromContent(t, authResponseTestStorage+appPasswordTestSection+appPasswordTestSearches).
		GetServer().GetAppPasswords()

	if !section.IsEnabled() || section.GetMaxPerAccount() != 3 || section.GetMaxLifetime() != 24*time.Hour {
		t.Fatal("section not loaded")
	}

	if section.GetAreas()[0].GetLabel() != "E-Mail" || section.GetAreas()[1].GetLabel() != "calendar" {
		t.Fatal("unexpected labels")
	}

	for _, test := range []struct {
		protocol string
		areas    []string
		allowed  bool
	}{
		{protocol: "imap", areas: []string{"mail"}, allowed: true},
		{protocol: "caldav", areas: []string{"mail", "calendar"}, allowed: true},
		{protocol: "caldav", areas: []string{"mail"}},
		{protocol: "pop3", areas: []string{"mail"}},
		{protocol: "imap", areas: []string{"removed"}},
		{protocol: "", areas: []string{"mail"}},
		{protocol: "imap"},
	} {
		if got := section.AllowsProtocol(test.areas, test.protocol); got != test.allowed {
			t.Errorf("AllowsProtocol(%v, %q) = %t", test.areas, test.protocol, got)
		}
	}
}

// TestAppPasswordsRejectUnsafeConfiguration covers every rule that keeps locks effective and records private.
func TestAppPasswordsRejectUnsafeConfiguration(t *testing.T) {
	valid := authResponseTestStorage + appPasswordTestSection + appPasswordTestSearches

	for name, test := range map[string]struct {
		old  string
		new  string
		want string
	}{
		"browser protocol in area": {old: `["imap", "smtp"]`, new: `["imap", "oidc"]`, want: "must not accept app passwords"},
		"duplicate area":           {old: "name: calendar", new: "name: mail", want: "duplicate area"},
		"area without protocols":   {old: `protocols: ["caldav"]`, new: "protocols: []", want: "protocols"},
		"missing lock filter":      {old: "            app_password: (objectClass=*)\n", new: "", want: "filter.app_password"},
		"record in attribute list": {old: `attribute: ["uid"]`, new: `attribute: ["uid", "nauthilusapppassword"]`, want: "may only be used in"},
		"record as mapped field":   {old: "account_field: uid\n", new: "account_field: uid\n            display_name_field: nauthilusAppPassword;x-a\n", want: "may only be used in"},
		"different attributes":     {old: "app_password_field: nauthilusAppPassword\n          attr", new: "app_password_field: otherAttribute\n          attr", want: "must use the same attribute"},
		"no management search":     {old: `protocol: ["idp"]`, new: `protocol: ["oidc"]`, want: "must use the same attribute"},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(valid, test.old) {
				t.Fatal("test does not change the configuration")
			}

			_, err := handleFileFromContent(t, strings.Replace(valid, test.old, test.new, 1))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}
