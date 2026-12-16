// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/croessner/nauthilus/v4/server/idp/signing"
	"github.com/croessner/nauthilus/v4/server/secret"
)

type sealedCredentialValidator struct {
	configured *FileSettings     `mapstructure:"-"`
	artifacts  *ArtifactSnapshot `mapstructure:"-"`
}

// validateSealedIdentityAuthorityArtifacts parses every lazy identity and remote credential from one exact snapshot.
func validateSealedIdentityAuthorityArtifacts(
	configured *FileSettings,
	artifacts *ArtifactSnapshot,
) error {
	validator := sealedCredentialValidator{configured: configured, artifacts: artifacts}

	if err := validator.validateIdentity(); err != nil {
		return err
	}

	return validator.validateRemoteAuthorities()
}

// validateIdentity parses OIDC and SAML keys and certificates used after startup.
func (v sealedCredentialValidator) validateIdentity() error {
	if v.configured == nil || v.configured.GetIDP() == nil {
		return nil
	}

	if err := v.validateIdentitySection(v.configured.GetIDP()); err != nil {
		return err
	}

	tenants := v.configured.GetTenantSet()
	for _, name := range tenants.Names() {
		tenant, _ := tenants.Lookup(name)
		if err := v.validateIdentitySection(tenant.IDP()); err != nil {
			return fmt.Errorf("%s.%s: %w", tenantsPath, name, err)
		}
	}

	return nil
}

// validateIdentitySection parses the OIDC and SAML credentials of one identity section.
func (v sealedCredentialValidator) validateIdentitySection(identity *IDPSection) error {
	if err := v.validateOIDC(identity.OIDC); err != nil {
		return err
	}

	return v.validateSAML(identity.SAML2)
}

// validateOIDC parses every static signing and private_key_jwt verification key.
func (v sealedCredentialValidator) validateOIDC(oidc OIDCConfig) error {
	for index, key := range oidc.SigningKeys {
		if err := validateSecretOrFile(fmt.Sprintf("identity.oidc.signing_keys[%d].key", index), key.Key, key.KeyFile); err != nil {
			return err
		}

		content, err := v.artifacts.CredentialContent(key.Key, key.KeyFile, "OIDC signing key")
		if err != nil {
			return fmt.Errorf("identity.oidc.signing_keys[%d]: %w", index, err)
		}

		if content == "" {
			continue
		}

		if err = validatePrivateKey(content, key.GetAlgorithm()); err != nil {
			return fmt.Errorf("identity.oidc.signing_keys[%d]: invalid OIDC signing key: %w", index, err)
		}
	}

	for index, client := range oidc.Clients {
		content, err := v.artifacts.CredentialContent(client.ClientPublicKey, client.ClientPublicKeyFile, "OIDC client public key")
		if err != nil {
			return fmt.Errorf("identity.oidc.clients[%d]: %w", index, err)
		}

		if content == "" {
			continue
		}

		if _, err = signing.NewPublicKeyVerifier(content, client.GetClientPublicKeyAlgorithm()); err != nil {
			return fmt.Errorf("identity.oidc.clients[%d]: invalid OIDC client public key: %w", index, err)
		}
	}

	return nil
}

// validateSAML parses the IdP pair and every configured service-provider certificate.
func (v sealedCredentialValidator) validateSAML(saml SAML2Config) error {
	if err := validateSecretOrFile("identity.saml.key", saml.Key, saml.KeyFile); err != nil {
		return err
	}

	if !saml.Enabled {
		return nil
	}

	certificate, err := v.artifacts.CredentialContent(saml.Cert, saml.CertFile, "SAML IdP certificate")
	if err != nil {
		return err
	}

	if _, err = parseFirstPEMCertificate(certificate); err != nil {
		return fmt.Errorf("invalid SAML IdP certificate: %w", err)
	}

	privateKey, err := v.artifacts.CredentialContent(saml.Key, saml.KeyFile, "SAML IdP private key")
	if err != nil {
		return err
	}

	if err = validatePrivateKey(privateKey, signing.AlgorithmRS256); err != nil {
		return fmt.Errorf("invalid SAML IdP private key: %w", err)
	}

	if _, err = tls.X509KeyPair([]byte(certificate), []byte(privateKey)); err != nil {
		return fmt.Errorf("invalid SAML IdP certificate/key pair: %w", err)
	}

	for index, provider := range saml.ServiceProviders {
		content, readErr := v.artifacts.CredentialContent(provider.Cert, provider.CertFile, "SAML SP certificate")
		if readErr != nil {
			return fmt.Errorf("identity.saml.service_providers[%d]: %w", index, readErr)
		}

		if content == "" {
			continue
		}

		if _, parseErr := parseFirstPEMCertificate(content); parseErr != nil {
			return fmt.Errorf("identity.saml.service_providers[%d]: invalid SAML SP certificate: %w", index, parseErr)
		}
	}

	return nil
}

// validateRemoteAuthorities parses remote trust, mTLS identity, and caller credentials deterministically.
func (v sealedCredentialValidator) validateRemoteAuthorities() error {
	if v.configured == nil {
		return nil
	}

	authorities := v.configured.GetNauthilusAuthorityClients()

	names := make([]string, 0, len(authorities))
	for name := range authorities {
		names = append(names, name)
	}

	sort.Strings(names)

	for _, name := range names {
		if err := v.validateRemoteAuthority(name, authorities[name]); err != nil {
			return err
		}
	}

	return nil
}

// validateRemoteAuthority parses one outbound authority's exact TLS and bearer material.
func (v sealedCredentialValidator) validateRemoteAuthority(
	name string,
	authority *NauthilusAuthorityClientSection,
) error {
	if authority == nil {
		return nil
	}

	path := "runtime.clients.grpc.nauthilus_authorities." + name
	if err := v.validateAuthorityTLS(path, authority.GetTLS()); err != nil {
		return err
	}

	return v.validateAuthorityBearer(path, authority)
}

// validateAuthorityTLS parses one remote CA and matching client certificate pair.
func (v sealedCredentialValidator) validateAuthorityTLS(path string, configured *AuthorityTLSSection) error {
	if configured == nil || !configured.IsEnabled() {
		return nil
	}

	if configured.CA != "" {
		ca, err := v.artifacts.ReadCredential(configured.CA, "authority CA")
		if err != nil {
			return fmt.Errorf("%s.tls.ca: %w", path, err)
		}

		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			clear(ca)

			return fmt.Errorf("%s.tls.ca: authority CA file contains no certificates", path)
		}

		clear(ca)
	}

	if configured.Cert == "" && configured.Key == "" {
		return nil
	}

	certificate, err := v.artifacts.ReadCredential(configured.Cert, "authority client certificate")
	if err != nil {
		return fmt.Errorf("%s.tls.cert: %w", path, err)
	}
	defer clear(certificate)

	privateKey, err := v.artifacts.ReadCredential(configured.Key, "authority client key")
	if err != nil {
		return fmt.Errorf("%s.tls.key: %w", path, err)
	}
	defer clear(privateKey)

	if _, err = tls.X509KeyPair(certificate, privateKey); err != nil {
		return fmt.Errorf("%s.tls: invalid authority client certificate/key pair: %w", path, err)
	}

	return nil
}

// validateAuthorityBearer parses static-token and private_key_jwt caller credentials.
func (v sealedCredentialValidator) validateAuthorityBearer(
	path string,
	authority *NauthilusAuthorityClientSection,
) error {
	configured := &authority.GetCallerAuth().OIDCBearer
	if configured.HasStaticToken() {
		field := path + ".caller_auth.oidc_bearer." + credentialFieldName("static_token", configured.StaticToken)

		token, err := v.artifacts.CredentialContent(configured.StaticToken, configured.GetStaticTokenFile(), "authority static token")
		if err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}

		token = strings.TrimSpace(token)
		if token == "" {
			return fmt.Errorf("%s: authority static token is empty", field)
		}

		if authority.IsSplitStrictMode() && strings.Count(token, ".") == 2 {
			return fmt.Errorf("%s: strict split mode rejects JWT caller tokens", field)
		}
	}

	if !configured.IsEnabled() || configured.GetTokenEndpointAuthMethod() != AuthorityPrivateKeyJWTAuth {
		return nil
	}

	field := path + ".caller_auth.oidc_bearer." + credentialFieldName("client_private_key", configured.ClientPrivateKey)

	privateKey, err := v.artifacts.CredentialContent(configured.ClientPrivateKey, configured.ClientPrivateKeyFile, "private_key_jwt key")
	if err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}

	if err = validatePrivateKey(privateKey, configured.ClientAssertionAlg); err != nil {
		return fmt.Errorf("%s: invalid private_key_jwt key: %w", field, err)
	}

	return nil
}

// credentialFieldName names the field that delivered a credential: the inline field when it is set and its
// deprecated *_file variant otherwise.
func credentialFieldName(field string, inline secret.Value) string {
	if inline.IsZero() {
		return field + "_file"
	}

	return field
}

// errPrivateKeyUnparsable replaces every parse error of a private key. Parser errors can carry text of the key,
// such as the algorithm identifier of a PKCS#8 wrapping, and configuration reports repeat validation errors.
var errPrivateKeyUnparsable = errors.New("the key is no PEM private key of the configured algorithm")

// validatePrivateKey type-checks one private key for a supported signing algorithm; RS256 is the default.
func validatePrivateKey(content string, algorithm string) error {
	var err error

	switch strings.ToUpper(algorithm) {
	case "", signing.AlgorithmRS256:
		_, err = signing.ParseRSAPrivateKeyPEM(content)
	case strings.ToUpper(signing.AlgorithmEdDSA):
		_, err = signing.ParseEd25519PrivateKeyPEM(content)
	default:
		return fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	if err != nil {
		return errPrivateKeyUnparsable
	}

	return nil
}
